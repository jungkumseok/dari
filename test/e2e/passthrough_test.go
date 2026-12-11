package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/jungkumseok/dari/internal/proto"
)

func passthroughHarness(t *testing.T) *harness {
	appCA := newCA(t, "app test CA")
	ep := startPassthroughApp(t, appCA)
	return newHarness(t, appCA, map[string]string{pass: ep})
}

// issuer returns the CA name on the certificate a visitor receives for name.
func issuer(t *testing.T, h *harness, name string, roots *x509.CertPool) string {
	t.Helper()
	raw, err := h.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tc := tls.Client(raw, &tls.Config{ServerName: host(name), RootCAs: roots})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake for %s: %v", name, err)
	}
	return tc.ConnectionState().PeerCertificates[0].Issuer.CommonName
}

// The visitor receives the app's own certificate, over both HTTP/1.1 and
// HTTP/2.
func TestPassthroughCertificate(t *testing.T) {
	t.Parallel()
	h := passthroughHarness(t)
	for _, h2 := range []bool{false, true} {
		// Only the app's CA is trusted, so the request succeeds only with
		// the app's certificate.
		c := h.httpClient(h2, h.appCA.pool)
		resp, err := c.Get("https://" + host(pass) + "/")
		if err != nil {
			t.Fatalf("h2=%v: %v", h2, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := "passthrough app over HTTP/1.1"
		if h2 {
			want = "passthrough app over HTTP/2.0"
		}
		if string(body) != want {
			t.Fatalf("h2=%v: got %q, want %q", h2, body, want)
		}
		if got := resp.TLS.PeerCertificates[0].Issuer.CommonName; got != "app test CA" {
			t.Fatalf("h2=%v: certificate issued by %q, want the app's", h2, got)
		}
	}
}

// A gRPC call works.
func TestPassthroughGRPC(t *testing.T) {
	t.Parallel()
	h := passthroughHarness(t)
	conn, err := grpc.NewClient("passthrough:///"+host(pass)+":443",
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: h.appCA.pool, ServerName: host(pass)})),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return h.dial(ctx) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("gRPC call: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("gRPC call: status %v", resp.Status)
	}
}

// byteByByte sends its first write one byte per packet.
type byteByByte struct {
	net.Conn
	done bool
}

func (b *byteByByte) Write(p []byte) (int, error) {
	if b.done {
		return b.Conn.Write(p)
	}
	b.done = true
	for i := range p {
		if _, err := b.Conn.Write(p[i : i+1]); err != nil {
			return i, err
		}
		time.Sleep(time.Millisecond)
	}
	return len(p), nil
}

// A first message split into 1-byte packets is still routed correctly.
func TestPassthroughSplitHello(t *testing.T) {
	t.Parallel()
	h := passthroughHarness(t)
	raw, err := h.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw.(*net.TCPConn).SetNoDelay(true)
	tc := tls.Client(&byteByByte{Conn: raw}, &tls.Config{ServerName: host(pass), RootCAs: h.appCA.pool, NextProtos: []string{"http/1.1"}})
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(20 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake with a split ClientHello: %v", err)
	}
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: "+host(pass)+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "passthrough app over HTTP/1.1" {
		t.Fatalf("got %q", body)
	}
}

// Visitors who connect and send nothing are dropped after 10 seconds and
// don't delay anyone else.
func TestSilentVisitorsDropped(t *testing.T) {
	t.Parallel()
	h := passthroughHarness(t)
	start := time.Now()
	var silent []net.Conn
	for range 20 {
		c, err := h.dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}

	// Others get through at once while the silent ones wait.
	c := h.httpClient(true, h.appCA.pool)
	for i := range 5 {
		t0 := time.Now()
		resp, err := c.Get("https://" + host(pass) + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if d := time.Since(t0); d > time.Second {
			t.Fatalf("request %d took %v while silent visitors waited", i, d)
		}
		c.CloseIdleConnections()
	}

	var wg sync.WaitGroup
	for i, sc := range silent {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc.SetReadDeadline(start.Add(20 * time.Second))
			_, err := sc.Read(make([]byte, 1))
			elapsed := time.Since(start)
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Errorf("silent visitor %d was still connected after %v", i, elapsed)
				return
			}
			if elapsed < 9*time.Second || elapsed > 12*time.Second {
				t.Errorf("silent visitor %d dropped after %v, want 10s", i, elapsed)
			}
		}()
	}
	wg.Wait()
}

// Switching the tunnel to web and back changes which certificate visitors
// receive, with no change on the client.
func TestSwitchPassthroughAndWeb(t *testing.T) {
	t.Parallel()
	h := passthroughHarness(t)
	both := h.appCA.pool.Clone()
	both.AddCert(h.dariCA.cert)

	if got := issuer(t, h, pass, both); got != "app test CA" {
		t.Fatalf("as passthrough: certificate from %q", got)
	}
	if err := h.srv.SetTunnelKind(pass, proto.KindWeb); err != nil {
		t.Fatal(err)
	}
	if got := issuer(t, h, pass, both); got != "dari test CA" {
		t.Fatalf("as web: certificate from %q", got)
	}
	waitFor(t, 5*time.Second, "client sees web", func() bool { return kindOnClient(h, pass) == proto.KindWeb })
	if err := h.srv.SetTunnelKind(pass, proto.KindPassthrough); err != nil {
		t.Fatal(err)
	}
	if got := issuer(t, h, pass, both); got != "app test CA" {
		t.Fatalf("back to passthrough: certificate from %q", got)
	}
	waitFor(t, 5*time.Second, "client sees passthrough", func() bool { return kindOnClient(h, pass) == proto.KindPassthrough })

	// The client kept its endpoint and connection throughout.
	c := h.httpClient(false, h.appCA.pool)
	resp, err := c.Get("https://" + host(pass) + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(string(body), "passthrough app") {
		t.Fatalf("got %q", body)
	}
}

func kindOnClient(h *harness, name string) proto.Kind {
	for _, t := range h.cli.Status().Tunnels {
		if t.Name == name {
			return t.Kind
		}
	}
	return ""
}
