package server

import (
	"bufio"
	"context"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

type proxyTargetKey struct{}

type proxyTarget struct {
	sess *session
	name string
}

// newProxy builds the one reverse proxy for every web tunnel. Each request
// carries its target in its context, and goes out through that client
// connection's own transport.
func (s *Server) newProxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		// Rewrite, unlike Director, starts from a request with the
		// visitor's forwarding headers already removed.
		Rewrite: func(pr *httputil.ProxyRequest) {
			t := pr.In.Context().Value(proxyTargetKey{}).(*proxyTarget)
			pr.Out.URL.Scheme = "http"
			// The tunnel name is the transport's host, so idle streams are
			// never shared between tunnels.
			pr.Out.URL.Host = t.name
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			t := r.Context().Value(proxyTargetKey{}).(*proxyTarget)
			return t.sess.transport.RoundTrip(r)
		}),
		ErrorHandler: s.proxyError,
		ErrorLog:     nil,
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTransport returns the web proxy transport for one client connection.
// It "dials" by opening a stream on that connection.
func (s *Server) newTransport(sess *session) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			name, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return s.openStream(sess, name, nil)
		},
		Proxy:               nil,
		DisableCompression:  true, // responses pass through unchanged
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   false, // the app speaks HTTP/1.1
	}
}

// serveWeb proxies a request to a web tunnel, or shows an error page.
func (s *Server) serveWeb(w http.ResponseWriter, r *http.Request, name string) {
	s.mu.Lock()
	t := s.tunnels[name]
	if t == nil || t.rec.Kind != proto.KindWeb {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	c := s.clients[t.rec.ClientID]
	disabled := t.rec.Disabled || c.rec.Disabled
	sess := c.sess
	s.mu.Unlock()

	switch {
	case disabled:
		errorPage(w, http.StatusServiceUnavailable, name+" is turned off")
		return
	case sess == nil:
		w.Header().Set("Retry-After", "5")
		errorPage(w, http.StatusServiceUnavailable, name+" is offline")
		return
	case !sess.isAttached(name):
		errorPage(w, http.StatusServiceUnavailable, name+" isn't set up yet")
		return
	}
	s.active.Add(1)
	defer s.active.Done()
	ctx := context.WithValue(r.Context(), proxyTargetKey{}, &proxyTarget{sess: sess, name: name})
	s.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() != nil {
		// The visitor has gone.
		return
	}
	t := r.Context().Value(proxyTargetKey{}).(*proxyTarget)
	switch {
	case errors.Is(err, errBusy):
		errorPage(w, http.StatusServiceUnavailable, t.name+" is busy")
	case errors.Is(err, proto.ErrNoApp):
		errorPage(w, http.StatusServiceUnavailable, t.name+" isn't set up yet")
	case errors.Is(err, errNoTunnel):
		errorPage(w, http.StatusServiceUnavailable, t.name+" isn't available")
	default:
		select {
		case <-t.sess.mux.CloseChan():
			w.Header().Set("Retry-After", "5")
			errorPage(w, http.StatusServiceUnavailable, t.name+" is offline")
		default:
			errorPage(w, http.StatusBadGateway, t.name+" is connected, but the app isn't responding")
		}
	}
}

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Code}} · {{.Message}}</title>
<style>
:root { color-scheme: light dark; }
body { margin: 0; font: 16px/1.5 system-ui, sans-serif; display: grid; place-items: center; min-height: 100vh; }
main { padding: 2rem; max-width: 36rem; }
h1 { font-size: 1.5rem; font-weight: 600; margin: 0 0 .5rem; }
p { margin: 0; opacity: .7; }
</style>
</head>
<body><main><h1>{{.Message}}</h1><p>{{.Code}} {{.Status}} · dari</p></main></body>
</html>
`))

// errorPage writes one of dari's error pages.
func errorPage(w http.ResponseWriter, code int, message string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	pageTemplate.Execute(w, struct {
		Code    int
		Status  string
		Message string
	}{code, http.StatusText(code), message})
}

// Request logging. Logs never contain query strings, cookies or bodies.

type logInfoKey struct{}

type logInfo struct{ tunnel string }

func setLogTunnel(r *http.Request, name string) {
	if li, ok := r.Context().Value(logInfoKey{}).(*logInfo); ok {
		li.tunnel = name
	}
}

func (s *Server) logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		li := &logInfo{}
		rec := &statusRecorder{ResponseWriter: w}
		start := time.Now()
		h.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), logInfoKey{}, li)))
		if li.tunnel == "" {
			return
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		s.log.Info("request",
			"visitor", r.RemoteAddr,
			"tunnel", li.tunnel,
			"method", r.Method,
			"path", r.URL.Path,
			"status", status,
			"duration_ms", strconv.FormatInt(time.Since(start).Milliseconds(), 10),
		)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 && code >= 200 || code == http.StatusSwitchingProtocols {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Flush is here too, for code that checks for http.Flusher directly.
func (r *statusRecorder) Flush() { http.NewResponseController(r.ResponseWriter).Flush() }

// Hijack is here too, for code that checks for http.Hijacker directly.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(r.ResponseWriter).Hijack()
}
