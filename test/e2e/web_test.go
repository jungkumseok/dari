package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func webHarness(t *testing.T) (*harness, map[string]string) {
	a1 := startWebApp(t, web1)
	a2 := startWebApp(t, web2)
	eps := map[string]string{web1: endpointOf(a1), web2: endpointOf(a2)}
	return newHarness(t, nil, eps), eps
}

func get(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: reading body: %v", url, err)
	}
	return resp, string(b)
}

// Each of two names reaches its own app, over both HTTP/1.1 and HTTP/2.
func TestWebTwoNames(t *testing.T) {
	t.Parallel()
	h, _ := webHarness(t)
	for _, h2 := range []bool{false, true} {
		c := h.httpClient(h2, h.dariCA.pool)
		for _, name := range []string{web1, web2} {
			resp, body := get(t, c, "https://"+host(name)+"/")
			wantMajor := 1
			if h2 {
				wantMajor = 2
			}
			if resp.StatusCode != 200 || resp.ProtoMajor != wantMajor {
				t.Fatalf("%s over HTTP/%d: status %d, protocol %s", name, wantMajor, resp.StatusCode, resp.Proto)
			}
			want := fmt.Sprintf("hello from %s via %s", name, host(name))
			if body != want {
				t.Fatalf("%s over HTTP/%d: got %q, want %q", name, wantMajor, body, want)
			}
		}
	}
}

// A 100 MB upload and a 100 MB download arrive with matching checksums.
func TestWebLargeTransfers(t *testing.T) {
	t.Parallel()
	h, _ := webHarness(t)
	const size = 100 << 20
	wantSum, _, _ := sha(data(7, size))
	for _, h2 := range []bool{false, true} {
		c := h.httpClient(h2, h.dariCA.pool)

		resp, err := c.Post("https://"+host(web1)+"/upload", "application/octet-stream", data(7, size))
		if err != nil {
			t.Fatalf("upload (h2=%v): %v", h2, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if want := fmt.Sprintf("%s %d", wantSum, size); string(body) != want {
			t.Fatalf("upload (h2=%v): app saw %q, want %q", h2, body, want)
		}

		resp, err = c.Get(fmt.Sprintf("https://%s/download?n=%d", host(web1), size))
		if err != nil {
			t.Fatalf("download (h2=%v): %v", h2, err)
		}
		gotSum, n, err := sha(resp.Body)
		resp.Body.Close()
		if err != nil || n != size || gotSum != wantSum {
			t.Fatalf("download (h2=%v): %d bytes, sum %s, err %v; want %d bytes, sum %s", h2, n, gotSum, err, size, wantSum)
		}
	}
}

// A WebSocket echoes messages for 2 minutes, including 60 seconds of silence.
func TestWebSocket(t *testing.T) {
	t.Parallel()
	h, _ := webHarness(t)
	total := dur(2*time.Minute, 6*time.Second)
	silence := dur(60*time.Second, 3*time.Second)

	raw, err := h.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{ServerName: host(web1), RootCAs: h.dariCA.pool, NextProtos: []string{"http/1.1"}})
	cfg, _ := websocket.NewConfig("wss://"+host(web1)+"/ws", "https://"+host(web1))
	ws, err := websocket.NewClient(cfg, tc)
	if err != nil {
		t.Fatalf("WebSocket handshake: %v", err)
	}
	defer ws.Close()

	start := time.Now()
	echo := func(i int) {
		msg := fmt.Sprintf("message %d", i)
		if err := websocket.Message.Send(ws, msg); err != nil {
			t.Fatalf("after %v: send: %v", time.Since(start).Round(time.Second), err)
		}
		var got string
		ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		if err := websocket.Message.Receive(ws, &got); err != nil || got != msg {
			t.Fatalf("after %v: got %q, %v; want %q", time.Since(start).Round(time.Second), got, err, msg)
		}
	}
	active := (total - silence) / 2
	i := 0
	for time.Since(start) < active {
		echo(i)
		i++
		time.Sleep(500 * time.Millisecond)
	}
	time.Sleep(silence)
	for time.Since(start) < total {
		echo(i)
		i++
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("%d messages echoed over %v, with %v of silence", i, time.Since(start).Round(time.Second), silence)
}

// Server-sent events arrive one at a time, not in a batch.
func TestServerSentEvents(t *testing.T) {
	t.Parallel()
	h, _ := webHarness(t)
	for _, h2 := range []bool{false, true} {
		// The app sends each event only after this visitor confirms the one
		// before. If events were held back to be sent in a batch, the
		// visitor would never see the first one, and the stream would stall.
		id := fmt.Sprintf("%s-%v", t.Name(), h2)
		ack := make(chan struct{})
		sseAcks.Store(id, ack)
		defer sseAcks.Delete(id)

		c := h.httpClient(h2, h.dariCA.pool)
		resp, err := c.Get("https://" + host(web1) + "/sse?ack=" + id)
		if err != nil {
			t.Fatal(err)
		}
		lines := make(chan string)
		go func() {
			defer close(lines)
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if strings.HasPrefix(sc.Text(), "data: ") {
					lines <- sc.Text()
				}
			}
		}()
		for i := range 5 {
			select {
			case line := <-lines:
				if want := fmt.Sprintf("data: event %d", i); line != want {
					t.Fatalf("h2=%v: got %q, want %q", h2, line, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("h2=%v: event %d didn't arrive on its own; events are being held back", h2, i)
			}
			ack <- struct{}{}
		}
		resp.Body.Close()
	}
}

// 100 simultaneous requests across both tunnels all succeed.
func TestWebConcurrentRequests(t *testing.T) {
	t.Parallel()
	h, _ := webHarness(t)
	clients := []*http.Client{h.httpClient(false, h.dariCA.pool), h.httpClient(true, h.dariCA.pool)}
	var wg sync.WaitGroup
	errs := make(chan error, 100)
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := []string{web1, web2}[i%2]
			c := clients[(i/2)%2]
			resp, err := c.Get("https://" + host(name) + "/?sleep_ms=300")
			if err != nil {
				errs <- err
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if want := "hello from " + name; resp.StatusCode != 200 || !strings.HasPrefix(string(b), want) {
				errs <- fmt.Errorf("request %d to %s: status %d, body %q", i, name, resp.StatusCode, b)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// With one app stopped, its visitors get the 502 page and the other app is
// unaffected.
func TestWebAppStopped(t *testing.T) {
	t.Parallel()
	a1 := startWebApp(t, web1)
	a2 := startWebApp(t, web2)
	h := newHarness(t, nil, map[string]string{web1: endpointOf(a1), web2: endpointOf(a2)})
	c := h.httpClient(false, h.dariCA.pool)
	get(t, c, "https://"+host(web1)+"/")

	a1.Close()
	resp, body := get(t, c, "https://"+host(web1)+"/")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "app1 is connected, but the app isn&#39;t responding") {
		t.Fatalf("stopped app: status %d, body %q", resp.StatusCode, body)
	}
	resp, body = get(t, c, "https://"+host(web2)+"/")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "hello from "+web2) {
		t.Fatalf("other app: status %d, body %q", resp.StatusCode, body)
	}
}
