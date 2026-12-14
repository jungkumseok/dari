package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/jungkumseok/dari/internal/proto"
)

// conn is one admitted connection to the server.
type conn struct {
	mux     *yamux.Session
	enc     *proto.Encoder
	done    <-chan struct{}
	streams streamTable
}

// streamTable holds a connection's open streams, so that a reset message
// can find its stream.
type streamTable struct {
	mu   sync.Mutex
	live map[uint32]*relayed
	// early holds resets that came before their stream was accepted, and
	// resets for streams that had already ended, until they are a minute
	// old.
	early map[uint32]time.Time
}

// relayed is one stream and, once connected, its app connection.
type relayed struct {
	sc    *proto.StreamConn
	mu    sync.Mutex
	app   net.Conn
	reset bool
}

const earlyResetLife = time.Minute

// add records an accepted stream. It reports false if the stream was
// already reset.
func (t *streamTable) add(id uint32, r *relayed) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.early[id]; ok {
		delete(t.early, id)
		return false
	}
	if t.live == nil {
		t.live = make(map[uint32]*relayed)
	}
	t.live[id] = r
	return true
}

func (t *streamTable) remove(id uint32) {
	t.mu.Lock()
	delete(t.live, id)
	t.mu.Unlock()
}

// reset closes the stream and its app connection, so that the app stops
// sending to a visitor who has gone.
func (t *streamTable) reset(id uint32) {
	t.mu.Lock()
	r := t.live[id]
	if r == nil {
		now := time.Now()
		for k, at := range t.early {
			if now.Sub(at) > earlyResetLife {
				delete(t.early, k)
			}
		}
		if t.early == nil {
			t.early = make(map[uint32]time.Time)
		}
		t.early[id] = now
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	r.mu.Lock()
	r.reset = true
	app := r.app
	r.mu.Unlock()
	r.sc.Close()
	if app != nil {
		app.Close()
	}
}

// setApp records the app connection. If the stream was reset already, it
// closes app and reports false.
func (r *relayed) setApp(app net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reset {
		app.Close()
		return false
	}
	r.app = app
	return true
}

func (cn *conn) send(m *proto.Message) {
	if err := cn.enc.Send(m); err != nil {
		cn.mux.Close()
	}
}

// signedIn is a connection that got through hello, challenge, proof and
// welcome, with the first tunnels message.
type signedIn struct {
	mux     *yamux.Session
	enc     *proto.Encoder
	dec     *proto.Decoder
	label   string
	tunnels []proto.TunnelInfo
}

// signIn connects to the server and signs in. With a join code, it also
// sends this machine's public key and the code. Failures before the server
// answers are *ReachError; the server's refusals are *proto.RemoteError.
func (c *Client) signIn(ctx context.Context, joinCode string) (*signedIn, error) {
	reach := func(err error) error { return &ReachError{Server: c.cfg.Server, Err: err} }
	dial := c.cfg.Dial
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	raw, err := dial(dctx, "tcp", c.cfg.Server)
	cancel()
	if err != nil {
		return nil, reach(err)
	}

	// The server's certificate is always verified, as a browser would.
	tc := tls.Client(raw, &tls.Config{
		ServerName: c.cfg.ServerName,
		RootCAs:    c.cfg.RootCAs,
		NextProtos: []string{proto.ALPN},
		MinVersion: tls.VersionTLS13,
	})
	// TLS and the sign-in messages share one deadline.
	signInBy := time.Now().Add(signInTimeout)
	hctx, cancel := context.WithDeadline(ctx, signInBy)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		raw.Close()
		return nil, reach(err)
	}
	cs := tc.ConnectionState()
	if cs.NegotiatedProtocol != proto.ALPN {
		tc.Close()
		return nil, reach(fmt.Errorf("it doesn't speak %s", proto.ALPN))
	}

	wc := proto.Watch(tc)
	mux, err := yamux.Client(wc, proto.MuxConfig(nil))
	if err != nil {
		tc.Close()
		return nil, err
	}
	// A link that goes silent is closed within 30 seconds, even while
	// writes are stuck behind a full send buffer.
	go wc.Watchdog(mux.CloseChan(), func() { mux.Close() })
	ok := false
	defer func() {
		if !ok {
			mux.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { mux.Close() })
	defer stop()

	ctrl, err := mux.OpenStream()
	if err != nil {
		return nil, err
	}
	ctrl.SetDeadline(signInBy)
	enc := proto.NewEncoder(ctrl)
	dec := proto.NewDecoder(ctrl)
	// A server that refuses sends why and closes the connection at once.
	// A send can then fail with "session shutdown" although the refusal
	// has arrived, so a failed send reads what the server sent first.
	send := func(m *proto.Message) error {
		err := enc.Send(m)
		if err == nil {
			return nil
		}
		if reply, rerr := dec.Next(); rerr == nil && reply.Type == proto.TypeError {
			return &proto.RemoteError{Code: reply.Code, Message: reply.Message}
		}
		return err
	}

	hello := &proto.Message{
		Type:     proto.TypeHello,
		ClientID: c.cfg.ClientID,
		Instance: c.instance,
		Version:  proto.Version(),
	}
	if joinCode != "" {
		hello.PublicKey = proto.EncodeBytes(c.cfg.Key.Public().(ed25519.PublicKey))
	}
	if err := send(hello); err != nil {
		return nil, err
	}
	ch, err := dec.Expect(proto.TypeChallenge)
	if err != nil {
		return nil, err
	}
	nonce, err := proto.DecodeBytes(ch.Nonce)
	if err != nil {
		return nil, fmt.Errorf("bad challenge: %w", err)
	}
	sig, err := proto.Sign(c.cfg.Key, cs, nonce)
	if err != nil {
		return nil, err
	}
	if err := send(&proto.Message{Type: proto.TypeProof, Signature: proto.EncodeBytes(sig), JoinCode: joinCode}); err != nil {
		return nil, err
	}
	welcome, err := dec.Expect(proto.TypeWelcome)
	if err != nil {
		return nil, err
	}
	tl, err := dec.Expect(proto.TypeTunnels)
	if err != nil {
		return nil, err
	}
	ctrl.SetDeadline(time.Time{})
	ok = true
	return &signedIn{mux: mux, enc: enc, dec: dec, label: welcome.Label, tunnels: tl.Tunnels}, nil
}

// connectOnce signs in, claims the tunnels and serves streams until the
// connection ends. admitted reports whether it got past sign-in.
func (c *Client) connectOnce(ctx context.Context, onAdmitted func()) (admitted bool, err error) {
	si, err := c.signIn(ctx, "")
	if err != nil {
		return false, err
	}
	mux := si.mux
	defer mux.Close()
	stop := context.AfterFunc(ctx, func() { mux.Close() })
	defer stop()

	cn := &conn{mux: mux, enc: si.enc, done: mux.CloseChan()}
	claims := c.connected(cn, si.label, si.tunnels)
	onAdmitted()
	defer c.disconnected(cn)

	for _, m := range claims {
		cn.send(m)
	}
	go c.acceptStreams(cn)

	var remoteErr error
	for {
		m, err := si.dec.Next()
		if err != nil {
			if remoteErr != nil {
				return true, remoteErr
			}
			return true, err
		}
		switch m.Type {
		case proto.TypeTunnels:
			c.applyList(m.Tunnels)
		case proto.TypeAttached:
			c.resolve(m.Name, nil)
		case proto.TypeRefused:
			c.refused(m)
		case proto.TypeReset:
			cn.streams.reset(m.Stream)
		case proto.TypeError:
			remoteErr = &proto.RemoteError{Code: m.Code, Message: m.Message}
			c.log.Info("server says", "code", m.Code, "message", m.Message)
		}
	}
}

// connected records the new connection and the tunnel list, and returns the
// messages that claim each tunnel with an endpoint.
func (c *Client) connected(cn *conn, label string, list []proto.TunnelInfo) []*proto.Message {
	c.mu.Lock()
	c.conn = cn
	c.label = label
	c.lastErr = nil
	c.applyListLocked(list)
	var claims []*proto.Message
	for _, t := range c.tunnels {
		if ep := c.endpoints[t.Name]; ep != "" {
			claims = append(claims, &proto.Message{Type: proto.TypeAttach, Name: t.Name, Endpoint: ep})
			if st := c.states[t.Name]; st != "" {
				claims = append(claims, &proto.Message{Type: proto.TypeState, Name: t.Name, State: st})
			}
		}
	}
	c.mu.Unlock()
	c.saveOrLog()
	return claims
}

func (c *Client) disconnected(cn *conn) {
	c.mu.Lock()
	if c.conn == cn {
		c.conn = nil
	}
	c.mu.Unlock()
}

func (c *Client) applyList(list []proto.TunnelInfo) {
	c.mu.Lock()
	c.applyListLocked(list)
	c.mu.Unlock()
	c.saveOrLog()
}

// applyListLocked follows the server's list exactly: a tunnel that is no
// longer assigned loses its endpoint.
func (c *Client) applyListLocked(list []proto.TunnelInfo) {
	c.tunnels = slices.Clone(list)
	c.listKnown = true
	for name := range c.endpoints {
		if !c.inListLocked(name) {
			delete(c.endpoints, name)
			delete(c.states, name)
			c.log.Info("tunnel removed by the admin, endpoint forgotten", "tunnel", name)
		}
	}
}

func (c *Client) saveOrLog() {
	if err := c.save(); err != nil {
		c.log.Error("can't save the tunnel list", "error", err)
	}
}

func (c *Client) refused(m *proto.Message) {
	c.mu.Lock()
	var err error
	if m.Code == proto.ErrNotAssigned {
		delete(c.endpoints, m.Name)
		delete(c.states, m.Name)
		err = c.notAssignedLocked(m.Name)
	} else {
		err = &proto.RemoteError{Code: m.Code, Message: m.Message}
	}
	c.mu.Unlock()
	c.saveOrLog()
	c.log.Info("tunnel refused", "tunnel", m.Name, "reason", err)
	c.resolve(m.Name, err)
}

// resolve answers whoever is waiting for an attach reply.
func (c *Client) resolve(name string, err error) {
	c.mu.Lock()
	ws := c.waiters[name]
	delete(c.waiters, name)
	c.mu.Unlock()
	for _, w := range ws {
		w <- err
	}
}

// acceptStreams takes each stream the server opens and connects it to its
// tunnel's endpoint.
func (c *Client) acceptStreams(cn *conn) {
	for {
		st, err := cn.mux.AcceptStream()
		if err != nil {
			return
		}
		r := &relayed{sc: proto.NewStreamConn(st)}
		id := st.StreamID()
		if !cn.streams.add(id, r) {
			r.sc.Close()
			continue
		}
		go func() {
			defer cn.streams.remove(id)
			c.handleStream(r)
		}()
	}
}

func (c *Client) handleStream(r *relayed) {
	sc, st := r.sc, r.sc.Stream
	st.SetReadDeadline(time.Now().Add(signInTimeout))
	name, err := proto.ReadStreamHeader(sc)
	st.SetReadDeadline(time.Time{})
	if err != nil {
		sc.Close()
		return
	}
	c.mu.Lock()
	ep := c.endpoints[name]
	c.mu.Unlock()
	if ep == "" {
		st.Write([]byte{proto.StatusNoApp})
		sc.Close()
		return
	}
	app, err := net.DialTimeout("tcp", ep, endpointTimeout)
	if err != nil {
		st.Write([]byte{proto.StatusNothingListening})
		sc.Close()
		c.setState(name, ep, proto.StateWaiting)
		return
	}
	if !r.setApp(app) {
		return
	}
	if _, err := st.Write([]byte{proto.StatusConnected}); err != nil {
		app.Close()
		sc.Close()
		return
	}
	c.setState(name, ep, proto.StateLive)
	proto.Join(app, sc)
}

// setState records a tunnel's state and tells the server when it changes.
// ep guards against a state for an endpoint that was replaced meanwhile.
func (c *Client) setState(name, ep, state string) {
	c.mu.Lock()
	if c.endpoints[name] != ep || c.states[name] == state {
		c.mu.Unlock()
		return
	}
	c.states[name] = state
	cn := c.conn
	c.mu.Unlock()
	if cn != nil {
		cn.send(&proto.Message{Type: proto.TypeState, Name: name, State: state})
	}
}

// probe tests an endpoint once and records the result.
func (c *Client) probe(ctx context.Context, name, ep string) string {
	d := net.Dialer{Timeout: endpointTimeout}
	a, err := d.DialContext(ctx, "tcp", ep)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return proto.StateWaiting
		}
		c.setState(name, ep, proto.StateWaiting)
		return proto.StateWaiting
	}
	a.Close()
	c.setState(name, ep, proto.StateLive)
	return proto.StateLive
}

// probeLoop tests each waiting endpoint every 5 seconds, so a tunnel goes
// live shortly after its app starts. A live tunnel relies on real traffic.
func (c *Client) probeLoop(ctx context.Context) {
	t := time.NewTicker(probeInterval)
	defer t.Stop()
	for {
		c.mu.Lock()
		waiting := make(map[string]string)
		for name, ep := range c.endpoints {
			if c.states[name] != proto.StateLive {
				waiting[name] = ep
			}
		}
		c.mu.Unlock()
		for name, ep := range waiting {
			go c.probe(ctx, name, ep)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
