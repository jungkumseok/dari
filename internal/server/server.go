// Package server is the server role: the front door on port 443, the
// registry of tunnels and live client connections, the web proxy and the
// byte relay.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/store"
)

// Timeouts at the front door.
const (
	// helloTimeout is how long a connection on port 443 has to send its
	// host name, and also to finish TLS and to send HTTP headers.
	helloTimeout = 10 * time.Second
	// admitTimeout is how long a client has to sign in.
	admitTimeout = 10 * time.Second
	// visitorKeepAlive finds passthrough and TCP visitors that have vanished.
	visitorKeepAlive = 60 * time.Second
	// portRetry is how often a TCP tunnel whose port is held elsewhere tries again.
	portRetry = 10 * time.Second
	// stopGrace is how long requests get to finish when the server stops.
	stopGrace = 10 * time.Second
)

// CertSource provides the server's certificates: its own name's, and each
// web tunnel's.
type CertSource interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// CertManager is a CertSource that gets its certificates itself, from Let's
// Encrypt. The server tells it which names to manage: its own, and every
// web tunnel's.
type CertManager interface {
	CertSource
	Manage(names []string)
	Unmanage(names []string)
	// HandleHTTPChallenge answers a certificate check on port 80.
	HandleHTTPChallenge(w http.ResponseWriter, r *http.Request) bool
	Problems() []certs.Problem
	Stop()
}

// ClientRecord is a registered client, as saved in clients/ID.json.
type ClientRecord = store.Client

// TunnelRecord is an assigned tunnel, as saved in tunnels/NAME.json.
type TunnelRecord = store.Tunnel

// Config holds the server's settings.
type Config struct {
	// Domain is the server's own name, such as tunnel.example.com.
	// Tunnels live one level below it.
	Domain string
	// HTTPSAddr is where the front door listens, such as ":443".
	HTTPSAddr string
	// HTTPAddr is where plain HTTP is redirected to HTTPS, such as ":80".
	// Empty turns it off.
	HTTPAddr string
	// ProxyProtocol requires the PROXY header that Nginx adds on every
	// connection to HTTPSAddr, and takes the visitor's address from it.
	// HTTPSAddr must then be a loopback address.
	ProxyProtocol bool
	// TCPHost is the address TCP tunnel ports listen on. Empty means all.
	TCPHost string
	// Certificates provides every certificate the server offers.
	Certificates CertSource
	// Admin serves the admin web app at Domain. Nil answers 404.
	Admin http.Handler
	// Store holds the records. The server loads them at start and writes
	// each change before confirming it. Nil keeps records in memory only.
	Store *store.Server
	// Clients and Tunnels are records to start with besides the store's.
	Clients []ClientRecord
	Tunnels []TunnelRecord
	// TCPPorts is the range new TCP tunnels take their public ports from.
	// The zero range allows no TCP tunnels.
	TCPPorts PortRange
	// Now tells the time. Nil uses time.Now; tests move it forward.
	Now func() time.Time
	// Logger receives the server's logs. Nil uses slog.Default().
	Logger *slog.Logger
}

// Tunnel states, as the server sees them.
const (
	StateNoApp     = "no_app"      // the client is connected, but no endpoint is set
	StateWaiting   = "waiting"     // an endpoint is set, but nothing is listening there
	StateLive      = "live"        // the app is answering
	StatePortInUse = "port_in_use" // another program on this machine holds the public port
	StateOffline   = "offline"     // the client isn't connected
	StateDisabled  = "disabled"    // the admin turned off the tunnel or its client
)

// Server is a running dari server.
type Server struct {
	cfg Config
	log *slog.Logger

	mu        sync.Mutex
	clients   map[string]*clientEntry
	tunnels   map[string]*tunnel
	closing   bool
	started   bool
	certNames map[string]bool // names handed to the CertManager

	httpsLn  net.Listener
	httpLn   net.Listener
	tlsLn    *chanListener
	httpSrv  *http.Server
	redirect *http.Server
	proxy    *httputil.ReverseProxy
	limiter  *limiter

	active sync.WaitGroup // web requests and relayed connections in progress
	done   chan struct{}
	// clientConns counts client connections, which write the client's
	// record as they end. Shutdown closes endConns once the clients have
	// been told, which ends those still signing in, then waits for all.
	clientConns sync.WaitGroup
	endConns    chan struct{}
}

type clientEntry struct {
	rec  ClientRecord
	sess *session
	// rival tracks sign-ins refused with client_in_use since the current
	// connection began: another machine using the same key.
	rivalFirst, rivalLast time.Time
	rivalAddr             string
}

type tunnel struct {
	rec       TunnelRecord
	gen       int                    // bumped when the tunnel changes, so that late streams are closed
	streams   int                    // open streams
	conns     map[io.Closer]struct{} // open streams and visitor connections
	ln        net.Listener           // TCP tunnels: the public port, while it is open
	portInUse bool
}

// New checks the settings and records, and returns a server that isn't
// listening yet.
func New(cfg Config) (*Server, error) {
	cfg.Domain = normalizeName(cfg.Domain)
	if cfg.Domain == "" {
		return nil, errors.New("no domain set")
	}
	if cfg.Certificates == nil {
		return nil, errors.New("no certificate source set")
	}
	if cfg.ProxyProtocol && !LoopbackAddr(cfg.HTTPSAddr) {
		return nil, fmt.Errorf("proxy_protocol is on, so the HTTPS listener must use a loopback address such as 127.0.0.1:8443, not %q: anyone who could reach it could fake their address", cfg.HTTPSAddr)
	}
	if cfg.HTTPSAddr == "" {
		cfg.HTTPSAddr = ":443"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Store != nil {
		clients, tunnels, err := cfg.Store.Load()
		if err != nil {
			return nil, err
		}
		cfg.Clients = append(cfg.Clients, clients...)
		cfg.Tunnels = append(cfg.Tunnels, tunnels...)
	}
	s := &Server{
		cfg:      cfg,
		log:      cfg.Logger,
		clients:  make(map[string]*clientEntry),
		tunnels:  make(map[string]*tunnel),
		limiter:  newLimiter(),
		done:     make(chan struct{}),
		endConns: make(chan struct{}),
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	for _, c := range cfg.Clients {
		if proto.CheckClientID(c.ID) != nil || s.clients[c.ID] != nil {
			return nil, fmt.Errorf("client ID %q is empty or used twice", c.ID)
		}
		s.clients[c.ID] = &clientEntry{rec: c}
	}
	ports := make(map[int]string)
	perClient := make(map[string]int)
	for _, t := range cfg.Tunnels {
		if err := proto.CheckName(t.Name); err != nil {
			return nil, err
		}
		if s.tunnels[t.Name] != nil {
			return nil, fmt.Errorf("tunnel %q is assigned twice", t.Name)
		}
		if s.clients[t.ClientID] == nil {
			return nil, fmt.Errorf("tunnel %q belongs to unknown client %q", t.Name, t.ClientID)
		}
		if !t.Kind.Valid() {
			return nil, fmt.Errorf("tunnel %q has unknown type %q", t.Name, t.Kind)
		}
		if t.Kind == proto.KindTCP {
			if t.Port < 1 || t.Port > 65535 {
				return nil, fmt.Errorf("tunnel %q has no valid public port", t.Name)
			}
			if other, ok := ports[t.Port]; ok {
				return nil, fmt.Errorf("tunnels %q and %q share port %d", other, t.Name, t.Port)
			}
			ports[t.Port] = t.Name
		} else {
			t.Port = 0
		}
		perClient[t.ClientID]++
		if perClient[t.ClientID] > proto.MaxTunnelsPerClient {
			return nil, fmt.Errorf("client %q has more than %d tunnels", t.ClientID, proto.MaxTunnelsPerClient)
		}
		s.tunnels[t.Name] = &tunnel{rec: t, conns: make(map[io.Closer]struct{})}
	}
	s.proxy = s.newProxy()
	return s, nil
}

// Start opens the listeners and starts serving.
func (s *Server) Start() error {
	lc := net.ListenConfig{KeepAlive: visitorKeepAlive}
	ln, err := lc.Listen(context.Background(), "tcp", s.cfg.HTTPSAddr)
	if err != nil {
		return err
	}
	if s.cfg.ProxyProtocol {
		ln = proxyListener(ln)
	}
	s.httpsLn = ln
	if s.cfg.HTTPAddr != "" {
		hl, err := lc.Listen(context.Background(), "tcp", s.cfg.HTTPAddr)
		if err != nil {
			ln.Close()
			return err
		}
		s.httpLn = hl
	}

	s.tlsLn = newChanListener(ln.Addr())
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	s.httpSrv = &http.Server{
		Handler:           s.logRequests(http.HandlerFunc(s.serveHTTPS)),
		ReadHeaderTimeout: helloTimeout, // also limits the TLS handshake
		IdleTimeout:       2 * time.Minute,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1", proto.ALPN, acmeTLSALPN},
			GetCertificate: s.getCertificate,
		},
		// One http.Server serves browsers and clients. Filling TLSNextProto
		// turns HTTP/2 off unless Protocols names it explicitly.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			proto.ALPN: s.serveClientConn,
			// A certificate check is over once the handshake is done.
			acmeTLSALPN: func(*http.Server, *tls.Conn, http.Handler) {},
		},
		Protocols: &protocols,
		ErrorLog:  slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	go s.httpSrv.ServeTLS(s.tlsLn, "", "")
	go s.acceptFrontDoor(ln)

	if s.httpLn != nil {
		s.redirect = &http.Server{
			Handler:           http.HandlerFunc(s.serveRedirect),
			ReadHeaderTimeout: helloTimeout,
			IdleTimeout:       time.Minute,
			ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
		}
		go s.redirect.Serve(s.httpLn)
	}

	s.mu.Lock()
	s.started = true
	s.reconcileAllLocked()
	s.syncCertsLocked()
	s.mu.Unlock()
	go s.retryPorts()
	go s.housekeeping()
	return nil
}

// Addr returns the address the front door listens on.
func (s *Server) Addr() net.Addr { return s.httpsLn.Addr() }

// Shutdown tells every client the server is stopping, gives requests in
// progress until ctx ends to finish, and then closes everything.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	close(s.done)
	var sessions []*session
	for _, c := range s.clients {
		if c.sess != nil {
			sessions = append(sessions, c.sess)
		}
	}
	s.reconcileAllLocked() // closes the TCP tunnel ports
	s.mu.Unlock()

	s.httpsLn.Close()
	s.tlsLn.Close()
	if s.redirect != nil {
		s.redirect.Close()
	}
	for _, sess := range sessions {
		sess.send(proto.ErrorMessage(proto.ErrServerStopping, "The server is restarting."))
	}

	finished := make(chan struct{})
	go func() { s.active.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-ctx.Done():
	}
	s.mu.Lock()
	for _, c := range s.clients {
		if c.sess != nil {
			s.touchLastSeenLocked(c)
		}
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.close()
	}
	// Then nothing writes records once Shutdown has returned.
	close(s.endConns)
	ended := make(chan struct{})
	go func() { s.clientConns.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-ctx.Done():
	}
	return s.httpSrv.Close()
}

// resetTunnelLocked takes the tunnel's open connections, to be closed by the
// caller outside the lock.
func (s *Server) resetTunnelLocked(t *tunnel) []io.Closer {
	t.gen++
	closers := make([]io.Closer, 0, len(t.conns))
	for c := range t.conns {
		closers = append(closers, c)
	}
	return closers
}

// TunnelState returns the state of the named tunnel, or "" if there is none.
func (s *Server) TunnelState(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tunnels[name]
	if t == nil {
		return ""
	}
	c := s.clients[t.rec.ClientID]
	switch {
	case t.rec.Disabled || c.rec.Disabled:
		return StateDisabled
	case c.sess == nil:
		return StateOffline
	case t.portInUse:
		return StatePortInUse
	}
	endpoint, state := c.sess.attachment(name)
	switch {
	case endpoint == "":
		return StateNoApp
	case state == proto.StateLive:
		return StateLive
	default:
		return StateWaiting
	}
}

// tunnelList builds the tunnels message for a client.
func (s *Server) tunnelList(clientID string) []proto.TunnelInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[clientID]
	list := []proto.TunnelInfo{}
	if c == nil {
		return list
	}
	for _, t := range s.tunnels {
		if t.rec.ClientID != clientID {
			continue
		}
		list = append(list, proto.TunnelInfo{
			Name:    t.rec.Name,
			Kind:    t.rec.Kind,
			Address: s.publicAddress(t.rec),
			Enabled: !t.rec.Disabled && !c.rec.Disabled,
		})
	}
	sortTunnels(list)
	return list
}

func (s *Server) publicAddress(t TunnelRecord) string {
	host := t.Name + "." + s.cfg.Domain
	if t.Kind == proto.KindTCP {
		return fmt.Sprintf("%s:%d", host, t.Port)
	}
	return "https://" + host
}

// label returns the tunnel name for a host name one level below the domain.
func (s *Server) label(host string) (string, bool) {
	suffix := "." + s.cfg.Domain
	if !strings.HasSuffix(host, suffix) {
		return "", false
	}
	l := strings.TrimSuffix(host, suffix)
	if l == "" || strings.Contains(l, ".") {
		return "", false
	}
	return l, true
}

// getCertificate offers a certificate only for the server's own name and its
// web tunnels. Any other name fails during the handshake.
// acmeTLSALPN is the protocol a certificate check on port 443 offers.
const acmeTLSALPN = "acme-tls/1"

func (s *Server) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := normalizeName(hello.ServerName)
	if name != s.cfg.Domain {
		l, ok := s.label(name)
		if !ok {
			return nil, fmt.Errorf("no certificate for %q", name)
		}
		s.mu.Lock()
		t := s.tunnels[l]
		web := t != nil && t.rec.Kind == proto.KindWeb
		s.mu.Unlock()
		if !web {
			return nil, fmt.Errorf("no certificate for %q", name)
		}
	}
	return s.cfg.Certificates.GetCertificate(hello)
}

// syncCertsLocked tells the CertManager, if there is one, which names need
// certificates: the server's own, and every web tunnel's.
func (s *Server) syncCertsLocked() {
	m, ok := s.cfg.Certificates.(CertManager)
	if !ok || !s.started || s.closing {
		return
	}
	want := map[string]bool{s.cfg.Domain: true}
	for name, t := range s.tunnels {
		if t.rec.Kind == proto.KindWeb {
			want[name+"."+s.cfg.Domain] = true
		}
	}
	if s.certNames == nil {
		s.certNames = make(map[string]bool)
	}
	// The server's own name first: nothing works without it.
	var add, remove []string
	if !s.certNames[s.cfg.Domain] {
		add = append(add, s.cfg.Domain)
	}
	for n := range want {
		if !s.certNames[n] && n != s.cfg.Domain {
			add = append(add, n)
		}
	}
	for n := range s.certNames {
		if !want[n] {
			remove = append(remove, n)
		}
	}
	slices.Sort(add[min(1, len(add)):])
	for _, n := range add {
		s.certNames[n] = true
	}
	for _, n := range remove {
		delete(s.certNames, n)
	}
	if len(remove) > 0 {
		m.Unmanage(remove)
	}
	if len(add) > 0 {
		m.Manage(add)
	}
}

// CertProblems lists names without a certificate yet, and failed renewals.
// It is empty when certificates come from files.
func (s *Server) CertProblems() []certs.Problem {
	if m, ok := s.cfg.Certificates.(CertManager); ok {
		return m.Problems()
	}
	return nil
}

// serveRedirect sends plain HTTP requests for dari's names to HTTPS.
func (s *Server) serveRedirect(w http.ResponseWriter, r *http.Request) {
	if m, ok := s.cfg.Certificates.(CertManager); ok && m.HandleHTTPChallenge(w, r) {
		return
	}
	host := normalizeName(hostOnly(r.Host))
	if _, ok := s.label(host); !ok && host != s.cfg.Domain {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
}

// retryPorts tries again, every 10 seconds, to open TCP tunnel ports that
// another program held.
func (s *Server) retryPorts() {
	t := time.NewTicker(portRetry)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.mu.Lock()
			s.reconcileAllLocked()
			s.mu.Unlock()
		}
	}
}

func normalizeName(n string) string {
	return strings.TrimSuffix(strings.ToLower(n), ".")
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
