// Package client is the client role: it holds one connection to the
// server, accepts a stream per visitor connection, and connects each one to
// its tunnel's local endpoint. It works purely at TCP level and treats every
// tunnel type the same.
//
// It must not use anything specific to one operating system.
package client

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

// Timings.
const (
	dialTimeout      = 10 * time.Second // reaching the server
	signInTimeout    = 10 * time.Second
	endpointTimeout  = 5 * time.Second // connecting to a local app
	probeInterval    = 5 * time.Second // testing a waiting endpoint
	attachTimeout    = 10 * time.Second
	minRetry         = 500 * time.Millisecond
	maxRetry         = 30 * time.Second
	retryReset       = 60 * time.Second // a connection this long resets the delay
	slowRetry        = 5 * time.Minute  // after auth_failed or client_disabled
	rateLimitedRetry = time.Minute
	joinPatience     = time.Minute // how long join retries an unreachable server
)

// Config holds the client's settings.
type Config struct {
	// Server is the host:port to connect to, such as tunnel.example.com:443.
	Server string
	// ServerName is the name the server's certificate must carry. Empty
	// uses the host part of Server.
	ServerName string
	// RootCAs verifies the server's certificate. Nil uses the system's.
	RootCAs *x509.CertPool
	// ClientID and Key identify this machine.
	ClientID string
	Key      ed25519.PrivateKey
	// Tunnels is the last list of tunnels from the server, as saved on this
	// machine, and TunnelsKnown says whether there is one.
	Tunnels      []proto.TunnelInfo
	TunnelsKnown bool
	// Endpoints are the tunnels' local endpoints, as saved on this machine.
	Endpoints map[string]string
	// Save writes the tunnel list and endpoints. It is called after every
	// change, and an attach is confirmed only once it succeeds. Nil saves
	// nothing.
	Save func(tunnels []proto.TunnelInfo, endpoints map[string]string) error
	// Logger receives the client's logs. Nil uses slog.Default().
	Logger *slog.Logger
	// Dial connects to the server. Nil uses a plain TCP dial.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// RetryMin and RetryMax bound the random delay between attempts to
	// connect. Zero uses 0.5 and 30 seconds. Tests shorten them.
	RetryMin, RetryMax time.Duration
}

// Client is a running dari client.
type Client struct {
	cfg      Config
	log      *slog.Logger
	instance string
	saveMu   sync.Mutex
	retryMin time.Duration
	retryMax time.Duration

	mu        sync.Mutex
	tunnels   []proto.TunnelInfo // the last list from the server
	listKnown bool
	label     string            // from the server's welcome
	endpoints map[string]string // tunnel name → local endpoint
	states    map[string]string // tunnel name → waiting or live
	conn      *conn             // the live connection, or nil
	waiters   map[string][]chan error
	lastErr   error
}

// New returns a client that isn't connected yet.
func New(cfg Config) (*Client, error) {
	if cfg.Server == "" || cfg.ClientID == "" || len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("server, client ID and key are required")
	}
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(cfg.Server)
		if err != nil {
			return nil, err
		}
		cfg.ServerName = host
	}
	c := &Client{
		cfg:       cfg,
		log:       cfg.Logger,
		instance:  randomHex(8),
		tunnels:   slices.Clone(cfg.Tunnels),
		listKnown: cfg.TunnelsKnown,
		endpoints: make(map[string]string),
		states:    make(map[string]string),
		waiters:   make(map[string][]chan error),
		retryMin:  cmp.Or(cfg.RetryMin, minRetry),
		retryMax:  cmp.Or(cfg.RetryMax, maxRetry),
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	for name, ep := range cfg.Endpoints {
		ep, err := NormalizeEndpoint(ep)
		if err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", name, err)
		}
		c.endpoints[name] = ep
		c.states[name] = proto.StateWaiting
	}
	return c, nil
}

// Run keeps a connection to the server until ctx ends, reconnecting by
// itself with a random delay that grows from 0.5 to 30 seconds.
func (c *Client) Run(ctx context.Context) error {
	go c.probeLoop(ctx)
	delay := time.Duration(0)
	// One line when the link drops and one when it returns, not one per
	// attempt.
	logged := false
	for {
		start := time.Now()
		admitted, err := c.connectOnce(ctx, func() {
			c.log.Info("connected to the server")
			logged = false
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.mu.Lock()
		c.lastErr = err
		c.mu.Unlock()
		if admitted && time.Since(start) >= retryReset {
			delay = 0
		}
		if !logged {
			if admitted {
				c.log.Info("lost the connection to the server, reconnecting", "reason", err)
			} else {
				c.log.Info("can't sign in to the server, the client keeps trying", "reason", err)
			}
			logged = true
		}

		var wait time.Duration
		switch remoteCode(err) {
		case proto.ErrAuthFailed, proto.ErrClientDisabled:
			wait = slowRetry
		case proto.ErrRateLimited:
			wait = rateLimitedRetry
		default:
			delay = min(max(2*delay, c.retryMin), c.retryMax)
			wait = delay/2 + randDuration(delay/2)
			// The delay counts from the start of a failed attempt, so an
			// attempt that hung until its timeout doesn't add to it. The
			// next attempt starts at most 30 seconds after the last one.
			if !admitted {
				wait -= time.Since(start)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(max(wait, 0)):
		}
	}
}

// JoinResult is what the server tells a machine that joins.
type JoinResult struct {
	Label   string
	Tunnels []proto.TunnelInfo
}

// Join registers this machine with a join code: it connects once, sends
// its public key and the code, and returns its label and tunnels. An
// unreachable server is retried for up to a minute; an answer from the
// server is final.
func Join(ctx context.Context, cfg Config, code string) (*JoinResult, error) {
	c, err := New(cfg)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(joinPatience)
	delay := minRetry
	for {
		si, err := c.signIn(ctx, code)
		if err == nil {
			si.mux.Close()
			return &JoinResult{Label: si.label, Tunnels: si.tunnels}, nil
		}
		switch remoteCode(err) {
		case "", proto.ErrServerStopping, proto.ErrClientInUse:
		default:
			return nil, err
		}
		if ctx.Err() != nil || time.Now().Add(delay).After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(delay):
		}
		delay = min(2*delay, 10*time.Second)
	}
}

func remoteCode(err error) string {
	var re *proto.RemoteError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

// Connected reports whether the client is signed in to the server.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// TunnelStatus describes one tunnel as the client sees it.
type TunnelStatus struct {
	proto.TunnelInfo
	Endpoint string `json:"endpoint,omitempty"`
	State    string `json:"state,omitempty"` // waiting, live, or "" when no app is attached
}

// Status is what list shows.
type Status struct {
	Server    string         `json:"server"`
	Label     string         `json:"label,omitempty"`
	Connected bool           `json:"connected"`
	Problem   string         `json:"problem,omitempty"` // why it isn't connected
	Tunnels   []TunnelStatus `json:"tunnels"`
}

// Status returns the connection and each tunnel with its endpoint and state.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := Status{Server: c.cfg.Server, Label: c.label, Connected: c.conn != nil, Tunnels: []TunnelStatus{}}
	if !st.Connected {
		st.Problem = problemText(c.lastErr)
	}
	for _, t := range c.tunnels {
		ts := TunnelStatus{TunnelInfo: t, Endpoint: c.endpoints[t.Name]}
		if ts.Endpoint != "" {
			ts.State = c.states[t.Name]
		}
		st.Tunnels = append(st.Tunnels, ts)
	}
	return st
}

// problemText explains why the client isn't connected.
func problemText(err error) string {
	var re *proto.RemoteError
	var reach *ReachError
	switch {
	case err == nil:
		return "Connecting to the server."
	case errors.As(err, &reach):
		return reach.Error() + " The client keeps trying."
	case errors.As(err, &re):
		switch re.Code {
		case proto.ErrClientDisabled:
			return "The admin has disabled this client."
		case proto.ErrServerStopping:
			return "The server is restarting. The client keeps trying."
		}
		return re.Error() + " The client keeps trying."
	default:
		return "Lost the connection to the server (" + err.Error() + "). The client keeps trying."
	}
}

// ReachError means the client couldn't reach the server or verify it.
type ReachError struct {
	Server string
	Err    error
}

func (e *ReachError) Error() string {
	return fmt.Sprintf("Can't reach %s (%s).", e.Server, reachReason(e.Err))
}

func (e *ReachError) Unwrap() error { return e.Err }

func reachReason(err error) string {
	var ne net.Error
	var dns *net.DNSError
	var cert *x509.UnknownAuthorityError
	var host x509.HostnameError
	var inv x509.CertificateInvalidError
	switch {
	case errors.As(err, &dns):
		if dns.IsNotFound {
			return "no such host"
		}
		return "name lookup failed"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timed out"
	case strings.Contains(err.Error(), "connection refused"):
		return "connection refused"
	case errors.As(err, &cert):
		return "its certificate isn't from a trusted authority"
	case errors.As(err, &host):
		return "its certificate is for another name"
	case errors.As(err, &inv):
		return "its certificate isn't valid"
	}
	return err.Error()
}

// NotAssignedError is returned when attaching a tunnel that isn't assigned
// to this client.
type NotAssignedError struct {
	Name     string
	Assigned []string
}

func (e *NotAssignedError) Error() string {
	msg := fmt.Sprintf("%q isn't assigned to this client.", e.Name)
	if len(e.Assigned) > 0 {
		msg += " Assigned: " + strings.Join(e.Assigned, ", ") + "."
	}
	return msg + " Ask the admin to add it."
}

// AttachResult describes a tunnel just attached.
type AttachResult struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Endpoint  string `json:"endpoint"`
	State     string `json:"state"`     // waiting or live
	Connected bool   `json:"connected"` // false: claimed at the next connection
}

// Attach sends a tunnel's traffic to a local port or host:port, replacing
// any earlier endpoint. It saves the endpoint, then claims the tunnel. While
// offline it accepts any tunnel in the last list from the server, and claims
// it at the next connection.
func (c *Client) Attach(name, endpoint string) (*AttachResult, error) {
	ep, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if !c.listKnown {
		c.mu.Unlock()
		return nil, errors.New("the client hasn't received its tunnels from the server yet")
	}
	if !c.inListLocked(name) {
		err := c.notAssignedLocked(name)
		c.mu.Unlock()
		return nil, err
	}
	prevEp, hadPrev := c.endpoints[name]
	prevState := c.states[name]
	c.endpoints[name] = ep
	c.states[name] = proto.StateWaiting
	c.mu.Unlock()

	if err := c.save(); err != nil {
		c.mu.Lock()
		if c.endpoints[name] == ep {
			if hadPrev {
				c.endpoints[name], c.states[name] = prevEp, prevState
			} else {
				delete(c.endpoints, name)
				delete(c.states, name)
			}
		}
		c.mu.Unlock()
		return nil, fmt.Errorf("can't save the endpoint: %w", err)
	}

	c.mu.Lock()
	cn := c.conn
	var reply chan error
	if cn != nil {
		reply = make(chan error, 1)
		c.waiters[name] = append(c.waiters[name], reply)
	}
	c.mu.Unlock()
	connected := false
	if cn != nil {
		cn.send(&proto.Message{Type: proto.TypeAttach, Name: name, Endpoint: ep})
		select {
		case err := <-reply:
			if err != nil {
				return nil, err
			}
			connected = true
		case <-cn.done:
			// Claimed again at the next connection.
		case <-time.After(attachTimeout):
		}
	}

	state := c.probe(context.Background(), name, ep)
	c.mu.Lock()
	res := &AttachResult{Name: name, Endpoint: ep, State: state, Connected: connected}
	for _, t := range c.tunnels {
		if t.Name == name {
			res.Address = t.Address
		}
	}
	c.mu.Unlock()
	return res, nil
}

// Detach stops sending traffic to the app. The tunnel stays assigned.
func (c *Client) Detach(name string) error {
	c.mu.Lock()
	_, ok := c.endpoints[name]
	delete(c.endpoints, name)
	delete(c.states, name)
	cn := c.conn
	c.mu.Unlock()
	if !ok {
		return fmt.Errorf("%q has no app attached", name)
	}
	if err := c.save(); err != nil {
		return fmt.Errorf("can't save the change: %w", err)
	}
	if cn != nil {
		cn.send(&proto.Message{Type: proto.TypeDetach, Name: name})
	}
	return nil
}

// save writes the tunnel list and endpoints. Saves happen one at a time,
// each with the newest state.
func (c *Client) save() error {
	if c.cfg.Save == nil {
		return nil
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	tunnels := slices.Clone(c.tunnels)
	endpoints := maps.Clone(c.endpoints)
	c.mu.Unlock()
	return c.cfg.Save(tunnels, endpoints)
}

// Has reports whether a tunnel is in the last list from the server.
func (c *Client) Has(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inListLocked(name)
}

// TunnelNames returns the names in the last list from the server.
func (c *Client) TunnelNames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var names []string
	for _, t := range c.tunnels {
		names = append(names, t.Name)
	}
	return names
}

func (c *Client) inListLocked(name string) bool {
	return slices.ContainsFunc(c.tunnels, func(t proto.TunnelInfo) bool { return t.Name == name })
}

func (c *Client) notAssignedLocked(name string) error {
	e := &NotAssignedError{Name: name}
	for _, t := range c.tunnels {
		e.Assigned = append(e.Assigned, t.Name)
	}
	return e
}

// NormalizeEndpoint turns a port or host:port into host:port. A bare port
// means 127.0.0.1.
func NormalizeEndpoint(s string) (string, error) {
	s = strings.TrimSpace(s)
	if p, err := strconv.Atoi(s); err == nil {
		if p < 1 || p > 65535 {
			return "", fmt.Errorf("%q isn't a valid port", s)
		}
		return net.JoinHostPort("127.0.0.1", s), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return "", fmt.Errorf("%q isn't a port or host:port", s)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("%q has no valid port", s)
	}
	return net.JoinHostPort(host, port), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randDuration(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(max)))
	return time.Duration(n.Int64())
}
