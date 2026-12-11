package e2e

import (
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// endlessWriter is an app that sends until its connection fails, and
// reports how much it sent and when it stopped.
type endlessWriter struct {
	sent    atomic.Int64
	stopped chan struct{}
}

func newEndlessWriter() *endlessWriter { return &endlessWriter{stopped: make(chan struct{})} }

func (e *endlessWriter) write(w io.Writer) {
	defer close(e.stopped)
	buf := make([]byte, 64<<10)
	for {
		n, err := w.Write(buf)
		e.sent.Add(int64(n))
		if err != nil {
			return
		}
	}
}

// stopsSoon checks that the app stops within a few seconds of the visitor
// leaving, having sent little more than the visitor read.
func (e *endlessWriter) stopsSoon(t *testing.T, what string, read int64) {
	t.Helper()
	left := time.Now()
	select {
	case <-e.stopped:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: the app still sends 10 s after the visitor left (%d MiB sent, %d MiB read)", what, e.sent.Load()>>20, read>>20)
	}
	sent := e.sent.Load()
	t.Logf("%s: the app stopped %v after the visitor left, having sent %d MiB for the %d MiB read", what, time.Since(left).Round(time.Millisecond), sent>>20, read>>20)
	// The buffers along the way (app socket, stream window, the visitor's
	// socket) hold a few MiB at most.
	if sent > read+32<<20 {
		t.Fatalf("%s: the app sent %d MiB for a visitor who read %d MiB", what, sent>>20, read>>20)
	}
}

// A visitor who abandons a download stops the app sending, so that the rest
// of it doesn't cross the client's link.
func TestResetAbandonedDownload(t *testing.T) {
	t.Parallel()
	web := newEndlessWriter()
	webLn := listenLocal(t)
	go (&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(1<<40, 10))
		web.write(w)
	})}).Serve(webLn)
	tcp := newEndlessWriter()
	tcpLn := listenLocal(t)
	go func() {
		// The client's checks connect too, so the app sends only once a
		// visitor has said something.
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := c.Read(make([]byte, 1)); err == nil {
					tcp.write(c)
				}
			}()
		}
	}()
	h := newHarness(t, nil, map[string]string{web1: webLn.Addr().String(), tcp1: tcpLn.Addr().String()})

	// Web: the visitor reads 4 MiB and hangs up.
	resp, err := h.httpClient(false, h.dariCA.pool).Get("https://" + host(web1) + "/")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.CopyN(io.Discard, resp.Body, 4<<20)
	resp.Body.Close()
	web.stopsSoon(t, web1, n)

	// TCP: the same over a raw connection.
	c, err := net.Dial("tcp", h.tcpAddr())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "go")
	n, err = io.CopyN(io.Discard, c, 4<<20)
	if err != nil {
		t.Fatalf("reading from %s: %v", tcp1, err)
	}
	c.Close()
	tcp.stopsSoon(t, tcp1, n)

	// The tunnels still work afterwards.
	waitFor(t, 5*time.Second, "the server holds no streams", func() bool { return h.srv.Stats().Streams == 0 })
}
