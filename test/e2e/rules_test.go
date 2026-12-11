package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Rules for the code that the step 1 parts enforce. These aren't in the
// step 1 checklist, but the front door and web proxy are built in step 1.
func TestFrontDoorRules(t *testing.T) {
	t.Parallel()
	a1 := startWebApp(t, web1)
	a2 := startWebApp(t, web2)
	h := newHarness(t, nil, map[string]string{web1: endpointOf(a1), web2: endpointOf(a2)})

	// rawRequest sends one HTTP/1.1 request on a connection whose TLS host
	// name is sni.
	rawRequest := func(sni, req string) (*http.Response, string) {
		t.Helper()
		raw, err := h.dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: h.dariCA.pool, NextProtos: []string{"http/1.1"}})
		defer tc.Close()
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(tc, req)
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	t.Run("Host must match the TLS name", func(t *testing.T) {
		for _, other := range []string{host(web2), domain} {
			resp, _ := rawRequest(host(web1), "GET / HTTP/1.1\r\nHost: "+other+"\r\nConnection: close\r\n\r\n")
			if resp.StatusCode != http.StatusMisdirectedRequest {
				t.Errorf("Host %s on a %s connection: status %d, want 421", other, host(web1), resp.StatusCode)
			}
		}
	})

	t.Run("visitor forwarding headers are replaced", func(t *testing.T) {
		resp, body := rawRequest(host(web1), "GET /headers HTTP/1.1\r\nHost: "+host(web1)+"\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: gopher\r\nForwarded: for=6.6.6.6\r\nConnection: close\r\n\r\n")
		want := "X-Forwarded-For=127.0.0.1\nX-Forwarded-Host=" + host(web1) + "\nX-Forwarded-Proto=https\nForwarded=\n"
		if resp.StatusCode != 200 || body != want {
			t.Fatalf("status %d, the app saw:\n%s\nwant:\n%s", resp.StatusCode, body, want)
		}
	})

	t.Run("unknown names fail during the handshake", func(t *testing.T) {
		for _, name := range []string{host("nosuch"), "example.org", "a.b." + domain} {
			raw, err := h.dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			tc := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: h.dariCA.pool})
			tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err == nil {
				t.Errorf("handshake for %s succeeded", name)
			}
			tc.Close()
		}
	})

	t.Run("a connection with no host name is closed", func(t *testing.T) {
		raw, err := h.dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // no ServerName is sent for an IP
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Error("handshake without a host name succeeded")
		}
		tc.Close()
	})

	t.Run("no app attached shows the set-up page", func(t *testing.T) {
		if err := h.cli.Detach(web2); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, "server sees the detach", func() bool { return h.srv.TunnelState(web2) == "no_app" })
		c := h.httpClient(false, h.dariCA.pool)
		resp, body := get(t, c, "https://"+host(web2)+"/")
		if resp.StatusCode != 503 || !strings.Contains(body, "app3 isn&#39;t set up yet") {
			t.Fatalf("status %d, body %q", resp.StatusCode, body)
		}
	})
}
