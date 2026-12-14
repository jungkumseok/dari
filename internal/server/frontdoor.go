package server

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

// acceptFrontDoor accepts connections on port 443 and sorts each one in a
// goroutine of its own, so that a slow visitor can't hold up the others.
func (s *Server) acceptFrontDoor(ln net.Listener) {
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors or similar: wait a little.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		go s.sortConn(c)
	}
}

// sortConn reads the host name from the TLS ClientHello without answering
// it. A passthrough tunnel's connection goes down the tunnel untouched;
// everything else goes to the HTTPS server, which completes TLS and looks at
// ALPN.
func (s *Server) sortConn(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(helloTimeout))
	name, hello, err := readServerName(c)
	if err != nil || name == "" {
		s.log.Debug("connection closed before a TLS ClientHello with a host name", "remote", c.RemoteAddr().String(), "error", err)
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	pc := &prefixConn{Conn: c, prefix: hello}

	if l, ok := s.label(name); ok {
		s.mu.Lock()
		t := s.tunnels[l]
		passthrough := t != nil && t.rec.Kind == proto.KindPassthrough
		s.mu.Unlock()
		if passthrough {
			s.relayVisitor(pc, l, proto.KindPassthrough)
			return
		}
	}
	if !s.tlsLn.deliver(pc) {
		c.Close()
	}
}

var errSniffed = errors.New("host name read")

// readServerName runs a TLS server handshake on a wrapper that records every
// byte read and discards every byte written, and stops it as soon as the
// ClientHello has been parsed. It returns the host name and the recorded
// bytes, to be replayed. A ClientHello split over many packets is fine.
func readServerName(c net.Conn) (string, []byte, error) {
	rc := &recordingConn{Conn: c}
	var name string
	parsed := false
	cfg := &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name = h.ServerName
			parsed = true
			return nil, errSniffed
		},
	}
	err := tls.Server(rc, cfg).Handshake()
	if !parsed {
		return "", nil, err
	}
	return normalizeName(name), rc.buf.Bytes(), nil
}

type recordingConn struct {
	net.Conn
	buf bytes.Buffer
}

func (r *recordingConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.buf.Write(p[:n])
	return n, err
}

func (r *recordingConn) Write(p []byte) (int, error) { return len(p), nil }

// prefixConn replays bytes already read before reading from the connection.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// CloseWrite ends the sending direction only.
func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Conn.Close()
}

// chanListener hands sorted connections to the HTTPS server.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{ch: make(chan net.Conn, 64), done: make(chan struct{}), addr: addr}
}

func (l *chanListener) deliver(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// serveHTTPS handles browsers: the admin web app on the server's own name,
// and web tunnels below it.
func (s *Server) serveHTTPS(w http.ResponseWriter, r *http.Request) {
	host := normalizeName(hostOnly(r.Host))
	// A Host that differs from the name used in the TLS handshake could
	// otherwise reach the admin web app through a tunnel's name.
	if r.TLS == nil || host != normalizeName(r.TLS.ServerName) {
		http.Error(w, "Misdirected request", http.StatusMisdirectedRequest)
		return
	}
	if host == s.cfg.Domain {
		if s.cfg.Admin != nil {
			s.cfg.Admin.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	l, ok := s.label(host)
	if !ok {
		http.NotFound(w, r)
		return
	}
	setLogTunnel(r, l)
	s.serveWeb(w, r, l)
}

// serveClientConn takes over a connection that negotiated dari/1. Go closes
// the connection when this returns, so it blocks until the client is gone.
func (s *Server) serveClientConn(_ *http.Server, c *tls.Conn, _ http.Handler) {
	// The HTTPS server set a handshake deadline. Tunnels have none.
	c.SetDeadline(time.Time{})
	if normalizeName(c.ConnectionState().ServerName) != s.cfg.Domain {
		return
	}
	// Counted only while the server isn't stopping, so that Shutdown's
	// wait never races a new count.
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.clientConns.Add(1)
	s.mu.Unlock()
	defer s.clientConns.Done()
	s.serveClient(c)
}
