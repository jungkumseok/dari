package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/miekg/dns"

	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
)

// fakeDNS answers A queries for a zone and every name under it with
// 127.0.0.1, except names marked missing. Pebble asks it where to send its
// checks, and setup asks it whether the records exist.
type fakeDNS struct {
	addr    string
	zone    string
	ip      string
	missing sync.Map // name → true
}

func startDNS(t *testing.T, zone string) *fakeDNS {
	t.Helper()
	d := &fakeDNS{zone: dns.Fqdn(zone), ip: "127.0.0.1"}
	// The same port for UDP and TCP; the TCP one may be taken.
	var pc net.PacketConn
	var ln net.Listener
	for range 50 {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
		pc = nil
	}
	if pc == nil {
		t.Fatal("no port free for both UDP and TCP")
	}
	d.addr = pc.LocalAddr().String()
	h := dns.HandlerFunc(d.answer)
	udp := &dns.Server{PacketConn: pc, Handler: h}
	tcp := &dns.Server{Listener: ln, Handler: h}
	go udp.ActivateAndServe()
	go tcp.ActivateAndServe()
	t.Cleanup(func() { udp.Shutdown(); tcp.Shutdown() })
	return d
}

func (d *fakeDNS) setMissing(name string, missing bool) {
	if missing {
		d.missing.Store(dns.Fqdn(name), true)
	} else {
		d.missing.Delete(dns.Fqdn(name))
	}
}

func (d *fakeDNS) answer(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	for _, q := range req.Question {
		name := strings.ToLower(q.Name)
		_, gone := d.missing.Load(name)
		if gone || !(name == d.zone || strings.HasSuffix(name, "."+d.zone)) {
			m.Rcode = dns.RcodeNameError
			continue
		}
		// The whole zone is missing when its own name is.
		if _, all := d.missing.Load("*." + d.zone); all && name != d.zone {
			m.Rcode = dns.RcodeNameError
			continue
		}
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
				A:   net.ParseIP(d.ip),
			})
		}
	}
	w.WriteMsg(m)
}

// pebble is Let's Encrypt's test ACME server, run in this process. Its
// checks go to httpPort and tlsPort on whatever address fakeDNS names, so
// they really reach the server under test.
type pebble struct {
	url       string // the directory
	roots     *x509.CertPool
	rootsFile string
	orders    atomic.Int64 // new certificate orders
}

func startPebble(t *testing.T, httpPort, tlsPort int, dnsAddr string) *pebble {
	t.Helper()
	logger := log.New(io.Discard, "", 0)
	if verbose() {
		logger = log.New(os.Stderr, "pebble ", log.LstdFlags)
	}
	store := db.NewMemoryStore()
	authority := ca.New(logger, store, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {Description: "default"}})
	validator := va.New(logger, httpPort, tlsPort, false, dnsAddr, store)
	front := wfe.New(logger, store, validator, authority, []string{"pebble.letsencrypt.org"}, false, false, 0, 0)
	p := &pebble{}
	h := front.Handler()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/order-plz" {
			p.orders.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	p.url = srv.URL + wfe.DirectoryPath

	// Certificate clients trust Pebble's API through its test server
	// certificate; visitors trust the certificates it issues through its
	// root.
	p.roots = x509.NewCertPool()
	p.roots.AddCert(srv.Certificate())
	root := authority.GetRootCert(0).Cert
	p.roots.AddCert(root)
	p.rootsFile = filepath.Join(t.TempDir(), "roots.pem")
	var pemData []byte
	for _, c := range []*x509.Certificate{srv.Certificate(), root} {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(p.rootsFile, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// acmeMu runs ACME tests one at a time. CertMagic keeps the answers to
// certificate checks in one table per process, keyed by name, and every
// test uses the same names.
var acmeMu sync.Mutex

func lockACME(t *testing.T) {
	acmeMu.Lock()
	t.Cleanup(acmeMu.Unlock)
}

func verbose() bool { return os.Getenv("DARI_E2E_VERBOSE") != "" }

func portNum(t testing.TB, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fmt.Sscan(p, &n)
	return n
}

// acmeServer is a store server whose certificates come from Pebble.
type acmeServer struct {
	*storeServer
	pebble *pebble
	dns    *fakeDNS
}

// newACMEServer starts a server on fixed ports, with Pebble checking it by
// one challenge type: "http", "tls-alpn", or "" for either.
func newACMEServer(t *testing.T, only string) *acmeServer {
	t.Helper()
	lockACME(t)
	a := &acmeServer{dns: startDNS(t, domain)}
	httpsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	httpAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	a.pebble = startPebble(t, portNum(t, httpAddr), portNum(t, httpsAddr), a.dns.addr)
	a.storeServer = newStoreServerWith(t, func(s *storeServer) {
		s.addr, s.httpAddr, s.roots = httpsAddr, httpAddr, a.pebble.roots
		s.newCerts = func() server.CertSource {
			m, err := certs.NewACME(certs.ACMEConfig{
				Dir:          certs.Dir(s.dir),
				HTTPSAddr:    httpsAddr,
				HTTPAddr:     httpAddr,
				CA:           a.pebble.url,
				TrustedRoots: a.pebble.roots,
				OnlyHTTP:     only == "http",
				OnlyTLSALPN:  only == "tls-alpn",
				Logger:       loggerTo(s.logs),
			})
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
	})
	return a
}

// visit makes one HTTPS request to name through the front door, trusting
// only Pebble's certificates.
func (a *acmeServer) visit(name string) (int, string, error) {
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", a.addr)
		},
		TLSClientConfig:   &tls.Config{RootCAs: a.pebble.roots},
		DisableKeepAlives: true,
	}}
	resp, err := hc.Get("https://" + name + "/")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

// waitCert waits until name has a certificate, and returns how long that
// took.
func (a *acmeServer) waitCert(t *testing.T, name string, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	waitFor(t, limit, "a certificate for "+name, func() bool {
		for _, p := range a.srv.CertProblems() {
			if p.Name == name {
				return false
			}
		}
		return true
	})
	return time.Since(start)
}

// A new web tunnel gets a certificate at once, by either check, and its
// address works; a restart reuses the saved certificates.
func TestACMECertificates(t *testing.T) {
	t.Parallel()
	for _, only := range []string{"http", "tls-alpn"} {
		t.Run(only, func(t *testing.T) {
			t.Parallel()
			a := newACMEServer(t, only)
			took := a.waitCert(t, domain, 30*time.Second)
			t.Logf("%s: the server's own certificate took %v", only, took.Round(time.Millisecond))

			// The admin registers a client with a web tunnel. Its
			// certificate is requested at once, and the client, trusting
			// only Pebble's root as it would trust only the public roots,
			// joins and attaches an app. The address works with no restart.
			added := time.Now()
			rec, code, err := a.srv.CreateClient("laptop", []server.TunnelSpec{{Name: web1, Kind: proto.KindWeb}}, 0)
			if err != nil {
				t.Fatal(err)
			}
			cfg := a.clientConfig(rec.ID)
			if _, err := client.Join(context.Background(), cfg, code); err != nil {
				t.Fatal(err)
			}
			cfg.Endpoints = map[string]string{web1: endpointOf(startWebApp(t, web1))}
			cli, _ := startClient(t, cfg)
			waitFor(t, 10*time.Second, "the client connects", cli.Connected)
			waitFor(t, 30*time.Second, web1+" answers", func() bool {
				status, body, err := a.visit(host(web1))
				return err == nil && status == 200 && strings.HasPrefix(body, "hello from "+web1)
			})
			t.Logf("%s: %s answered %v after it was added", only, web1, time.Since(added).Round(time.Millisecond))

			// Another web tunnel added while the client is connected gets
			// its certificate too.
			if _, err := a.srv.AddTunnel(rec.ID, server.TunnelSpec{Name: web2, Kind: proto.KindWeb}); err != nil {
				t.Fatal(err)
			}
			took = a.waitCert(t, host(web2), 30*time.Second)
			t.Logf("%s: a tunnel added later had its certificate after %v", only, took.Round(time.Millisecond))

			// A name nobody holds gets no certificate.
			if _, _, err := a.visit(host("nobody")); err == nil {
				t.Fatal("a name that isn't a tunnel got a TLS connection")
			}

			// A restart uses the saved certificates and orders none.
			orders := a.pebble.orders.Load()
			a.restart()
			waitFor(t, 15*time.Second, web1+" answers after a restart", func() bool {
				status, _, err := a.visit(host(web1))
				return err == nil && status == 200
			})
			if n := a.pebble.orders.Load() - orders; n != 0 {
				t.Fatalf("the restart ordered %d certificates", n)
			}
			if p := a.srv.CertProblems(); len(p) != 0 {
				t.Fatalf("problems after a restart: %+v", p)
			}

			// A removed web tunnel's certificate stays on disk, so the
			// name assigned again soon needs no new one.
			if _, err := a.srv.RemoveTunnel(web2); err != nil {
				t.Fatal(err)
			}
			if _, err := a.srv.AddTunnel(rec.ID, server.TunnelSpec{Name: web2, Kind: proto.KindWeb}); err != nil {
				t.Fatal(err)
			}
			a.waitCert(t, host(web2), 10*time.Second)
			if n := a.pebble.orders.Load() - orders; n != 0 {
				t.Fatalf("assigning %s again ordered %d certificates", web2, n)
			}
		})
	}
}

// A name whose check fails shows as a problem on the Clients page, and
// gets its certificate once DNS is fixed. Removing a web tunnel stops
// requests for it.
func TestACMEFailure(t *testing.T) {
	t.Parallel()
	a := newACMEServer(t, "")
	a.waitCert(t, domain, 30*time.Second)
	broken := host("broken")
	a.dns.setMissing(broken, true)
	rec, _, err := a.srv.CreateClient("laptop", []server.TunnelSpec{{Name: "broken", Kind: proto.KindWeb}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 30*time.Second, "the failure shows", func() bool {
		for _, p := range a.srv.CertProblems() {
			if p.Name == broken && p.Error != "" {
				return true
			}
		}
		return false
	})
	pw, secret := a.withAdmin(cheapArgon2)
	b := newBrowser(t, a.storeServer, pw, secret)
	b.signIn()
	_, page := b.get("/")
	if !strings.Contains(page, "There is no certificate for "+broken+" yet") || !strings.Contains(page, `href="/clients/`+rec.ID+`"`) {
		t.Fatalf("the Clients page doesn't show the certificate problem:\n%s", page)
	}
	for _, p := range a.srv.CertProblems() {
		t.Logf("problem: %s: %s", p.Name, p.Error)
	}

	// Once DNS is fixed, the next attempt, a minute later, succeeds.
	if longMode() {
		a.dns.setMissing(broken, false)
		took := a.waitCert(t, broken, 3*time.Minute)
		t.Logf("after DNS was fixed, the certificate came %v later", took.Round(time.Second))
		a.dns.setMissing(broken, true)
	}

	// Removing the tunnel takes the problem away.
	if _, err := a.srv.RemoveTunnel("broken"); err != nil {
		t.Fatal(err)
	}
	if p := a.srv.CertProblems(); len(p) != 0 {
		t.Fatalf("problems after removing the tunnel: %+v", p)
	}
}

// A passthrough app gets its own certificate through the tunnel: the check
// on port 443 passes through to it, as it would to Caddy on a laptop.
func TestACMEPassthroughApp(t *testing.T) {
	t.Parallel()
	a := newACMEServer(t, "tls-alpn")
	a.waitCert(t, domain, 30*time.Second)

	// The app: an HTTPS server whose certificate CertMagic gets for it.
	ln := listenLocal(t)
	appCerts, err := certs.NewACME(certs.ACMEConfig{
		Dir:          t.TempDir(),
		HTTPSAddr:    ln.Addr().String(),
		CA:           a.pebble.url,
		TrustedRoots: a.pebble.roots,
		OnlyTLSALPN:  true,
		Logger:       testLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(appCerts.Stop)
	tlsLn := tls.NewListener(ln, &tls.Config{GetCertificate: appCerts.GetCertificate, NextProtos: []string{"http/1.1", "acme-tls/1"}})
	go http.Serve(tlsLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "the app's own certificate") }))

	rec, code, err := a.srv.CreateClient("laptop", []server.TunnelSpec{{Name: pass, Kind: proto.KindPassthrough}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := a.clientConfig(rec.ID)
	if _, err := client.Join(context.Background(), cfg, code); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoints = map[string]string{pass: ln.Addr().String()}
	cli, _ := startClient(t, cfg)
	waitFor(t, 10*time.Second, "the client connects", cli.Connected)
	waitFor(t, 10*time.Second, pass+" is live", func() bool { return a.srv.TunnelState(pass) == server.StateLive })

	appCerts.Manage([]string{host(pass)})
	waitFor(t, 30*time.Second, "the app gets its certificate", func() bool { return len(appCerts.Problems()) == 0 })
	status, body, err := a.visit(host(pass))
	if err != nil || status != 200 || body != "the app's own certificate" {
		t.Fatalf("visiting %s: %d %q %v", pass, status, body, err)
	}
	// dari itself has no certificate for the name.
	for _, n := range a.srv.CertProblems() {
		if n.Name == host(pass) {
			t.Fatal("dari manages the passthrough tunnel's name")
		}
	}
}
