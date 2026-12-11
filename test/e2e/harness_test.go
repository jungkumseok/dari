// Package e2e holds end-to-end tests that run both roles on one machine,
// with test certificates. They never contact Let's Encrypt.
//
// Some checks in the spec run for minutes. By default they run shortened;
// set DARI_E2E_LONG=1 (and a longer -timeout) for the full durations. Set
// DARI_E2E_VERBOSE=1 to see the server's and client's logs.
package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
)

const domain = "tunnel.example.com"

// The four preset tunnels of step 1.
const (
	web1 = "app1" // web
	web2 = "app3" // web
	pass = "app2" // passthrough
	tcp1 = "ssh1" // TCP
)

const clientID = "k7f2q9"

func host(name string) string { return name + "." + domain }

func longMode() bool { return os.Getenv("DARI_E2E_LONG") == "1" }

// dur picks the spec's duration in long mode and a short one otherwise.
func dur(long, short time.Duration) time.Duration {
	if longMode() {
		return long
	}
	return short
}

func testLogger() *slog.Logger { return loggerTo(io.Discard) }

// loggerTo returns a logger writing to w, and to stderr as well when
// DARI_E2E_VERBOSE=1.
func loggerTo(w io.Writer) *slog.Logger {
	if os.Getenv("DARI_E2E_VERBOSE") == "1" {
		w = io.MultiWriter(w, os.Stderr)
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

// testCA is a certificate authority for tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t testing.TB, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) issue(t testing.TB, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// harness runs a server and a client with the preset key and tunnels.
type harness struct {
	t      *testing.T
	dariCA *testCA
	appCA  *testCA
	srv    *server.Server
	cli    *client.Client
	front  string // the front door's address, standing in for port 443
	port   int    // the TCP tunnel's public port
}

// newHarness starts a server and a client. endpoints maps tunnel names to
// local endpoints; a tunnel left out has no app attached.
func newHarness(t *testing.T, appCA *testCA, endpoints map[string]string) *harness {
	t.Helper()
	h := &harness{t: t, dariCA: newCA(t, "dari test CA"), appCA: appCA}
	cert := h.dariCA.issue(t, domain, "*."+domain)
	src, err := certs.NewStatic(cert)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	h.port = freePort(t)

	h.srv, err = server.New(server.Config{
		Domain:       domain,
		HTTPSAddr:    "127.0.0.1:0",
		TCPHost:      "127.0.0.1",
		Certificates: src,
		Clients:      []server.ClientRecord{{ID: clientID, Label: "thinkpad", PublicKey: pub}},
		Tunnels: []server.TunnelRecord{
			{Name: web1, ClientID: clientID, Kind: proto.KindWeb},
			{Name: web2, ClientID: clientID, Kind: proto.KindWeb},
			{Name: pass, ClientID: clientID, Kind: proto.KindPassthrough},
			{Name: tcp1, ClientID: clientID, Kind: proto.KindTCP, Port: h.port},
		},
		Logger: testLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Start(); err != nil {
		t.Fatal(err)
	}
	h.front = h.srv.Addr().String()

	h.cli, err = client.New(client.Config{
		Server:     h.front,
		ServerName: domain,
		RootCAs:    h.dariCA.pool,
		ClientID:   clientID,
		Key:        priv,
		Endpoints:  endpoints,
		Logger:     testLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.cli.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer scancel()
		h.srv.Shutdown(sctx)
	})

	waitFor(t, 10*time.Second, "client connects", h.cli.Connected)
	for _, name := range []string{web1, web2, pass, tcp1} {
		want := server.StateNoApp
		if _, ok := endpoints[name]; ok {
			want = server.StateLive
		}
		waitFor(t, 10*time.Second, name+" is "+want, func() bool { return h.srv.TunnelState(name) == want })
	}
	return h
}

// dial connects to the front door, as DNS would send a visitor to the VPS.
func (h *harness) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", h.front)
}

// httpClient returns a visitor's HTTP client for HTTP/1.1 or HTTP/2.
func (h *harness) httpClient(http2 bool, roots *x509.CertPool) *http.Client {
	var p http.Protocols
	if http2 {
		p.SetHTTP2(true)
	} else {
		p.SetHTTP1(true)
	}
	return &http.Client{
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return h.dial(ctx) },
			TLSClientConfig:     &tls.Config{RootCAs: roots},
			Protocols:           &p,
			DisableCompression:  true,
			MaxIdleConnsPerHost: 100,
		},
	}
}

func (h *harness) tcpAddr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(h.port)) }

// freePort returns a port that is free now, from blocks of ten below
// 32768: the kernel hands out ports from 32768 up for outgoing connections,
// so one of those could otherwise take the port before the test listens on
// it. Callers may also use the nine ports after it.
func freePort(t testing.TB) int {
	t.Helper()
	portsMu.Lock()
	defer portsMu.Unlock()
	for range 1000 {
		base := 20000 + 10*mrand.IntN(1200)
		if portsGiven[base] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base))
		if err != nil {
			continue
		}
		ln.Close()
		portsGiven[base] = true
		return base
	}
	t.Fatal("no free port")
	return 0
}

var (
	portsMu    sync.Mutex
	portsGiven = make(map[int]bool)
)

func waitFor(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
