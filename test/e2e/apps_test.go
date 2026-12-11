package e2e

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// data returns a reproducible stream of n pseudo-random bytes.
func data(seed uint64, n int64) io.Reader {
	var s [32]byte
	s[0] = byte(seed)
	s[1] = byte(seed >> 8)
	return io.LimitReader(rand.NewChaCha8(s), n)
}

func sha(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// sseAcks maps an ack ID to the channel a visitor confirms SSE events on.
var sseAcks sync.Map

// startWebApp starts a plain HTTP app, the kind behind a web tunnel.
func startWebApp(t testing.TB, name string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if d, _ := strconv.Atoi(r.URL.Query().Get("sleep_ms")); d > 0 {
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
		fmt.Fprintf(w, "hello from %s via %s", name, r.Host)
	})
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
			fmt.Fprintf(w, "%s=%s\n", k, strings.Join(r.Header.Values(k), ","))
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		sum, n, err := sha(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Fprintf(w, "%s %d", sum, n)
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		io.Copy(w, data(7, n))
	})
	// /sse sends five events. With an ack ID, it sends each event only after
	// the visitor has confirmed the one before, so a proxy that batches
	// events stalls the stream.
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(w)
		var ack chan struct{}
		if v, ok := sseAcks.Load(r.URL.Query().Get("ack")); ok {
			ack = v.(chan struct{})
		}
		for i := range 5 {
			fmt.Fprintf(w, "data: event %d\n\n", i)
			rc.Flush()
			if ack == nil {
				time.Sleep(400 * time.Millisecond)
				continue
			}
			select {
			case <-ack:
			case <-time.After(10 * time.Second):
				return
			}
		}
	})
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		io.Copy(ws, ws)
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func endpointOf(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }

// startPassthroughApp starts an app that holds its own certificate and
// speaks HTTP/1.1, HTTP/2 and gRPC on one port.
func startPassthroughApp(t testing.TB, ca *testCA) string {
	t.Helper()
	gs := grpc.NewServer()
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(gs, hs)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			gs.ServeHTTP(w, r)
			return
		}
		fmt.Fprintf(w, "passthrough app over %s", r.Proto)
	})
	cert := ca.issue(t, host(pass))
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	srv := &http.Server{
		Handler:   handler,
		Protocols: &p,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		// The client's endpoint probe connects and hangs up; don't log it.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close(); gs.Stop() })
	return ln.Addr().String()
}

// startTCPApp starts a TCP app that runs serve for each connection.
func startTCPApp(t testing.TB, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				serve(c)
			}()
		}
	}()
	return ln.Addr().String()
}
