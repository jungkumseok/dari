package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/jungkumseok/dari/internal/proto"
)

// session is one admitted client connection.
type session struct {
	srv       *Server
	clientID  string
	instance  string
	version   string // the client's program version
	remote    string
	mux       *yamux.Session
	enc       *proto.Encoder
	transport *http.Transport // the web proxy's, so streams never outlive the connection

	mu       sync.Mutex
	ready    bool              // welcome sent; tunnels messages may follow
	attached map[string]string // tunnel name → endpoint, for display
	states   map[string]string // tunnel name → state the client reported
}

// dummyKey is checked against when the client ID is unknown, so that an
// unknown ID and a bad signature take the same steps.
var dummyKey = func() ed25519.PublicKey {
	pub, _, _ := ed25519.GenerateKey(nil)
	return pub
}()

var errClientInUse = errors.New("client in use")

// serveClient admits a client and serves its control stream until the
// connection ends.
func (s *Server) serveClient(c *tls.Conn) {
	cs := c.ConnectionState()
	if cs.Version < tls.VersionTLS13 {
		return
	}
	wc := proto.Watch(c)
	mux, err := yamux.Server(wc, proto.MuxConfig(nil))
	if err != nil {
		return
	}
	defer mux.Close()
	// A link that goes silent is closed within 30 seconds, even while
	// writes are stuck.
	go wc.Watchdog(mux.CloseChan(), func() {
		s.log.Info("client link went silent, closing it", "address", c.RemoteAddr().String())
		mux.Close()
	})
	go func() {
		select {
		case <-s.endConns:
			mux.Close()
		case <-mux.CloseChan():
		}
	}()

	// Signing in must finish within admitTimeout.
	timer := time.AfterFunc(admitTimeout, func() { mux.Close() })
	ctrl, err := mux.AcceptStream()
	if err != nil {
		return
	}
	remote := c.RemoteAddr().String()
	dec := proto.NewDecoder(ctrl)
	enc := proto.NewEncoder(ctrl)
	sess, err := s.admit(cs, remote, mux, dec, enc)
	if err != nil {
		timer.Stop()
		s.log.Info("client refused", "address", remote, "reason", err)
		return
	}
	if !timer.Stop() {
		// Admitted just as the time ran out; the connection is closed.
		s.unregister(sess)
		return
	}
	s.log.Info("client connected", "client", sess.clientID, "address", remote)
	defer func() {
		s.unregister(sess)
		sess.transport.CloseIdleConnections()
		s.log.Info("client disconnected", "client", sess.clientID, "address", remote)
	}()

	sess.mu.Lock()
	sess.ready = true
	sess.mu.Unlock()
	label := ""
	if rec, ok := s.Client(sess.clientID); ok {
		label = rec.Label
	}
	if err := enc.Send(&proto.Message{Type: proto.TypeWelcome, ServerVersion: proto.Version(), Label: label}); err != nil {
		return
	}
	sess.pushTunnels()

	// Only the server opens streams once the control stream is up.
	go func() {
		st, err := mux.AcceptStream()
		if err == nil {
			st.Close()
			s.log.Info("protocol error: client opened a stream", "client", sess.clientID)
			mux.Close()
		}
	}()

	for {
		m, err := dec.Next()
		if err != nil {
			return
		}
		switch m.Type {
		case proto.TypeAttach:
			s.handleAttach(sess, m)
		case proto.TypeDetach:
			s.handleDetach(sess, m.Name)
		case proto.TypeState:
			sess.mu.Lock()
			if _, ok := sess.attached[m.Name]; ok {
				sess.states[m.Name] = m.State
			}
			sess.mu.Unlock()
		}
	}
}

// Messages for refused sign-ins.
const (
	msgAuthFailed  = "This machine isn't registered with this server, or its key doesn't match."
	msgJoinExpired = "This join code has expired or was already used. Ask the admin for a new one."
	msgDisabled    = "The admin has disabled this client."
)

// admit runs hello, challenge and proof. On failure it has already sent the
// client an error message.
//
// A joining client sends its new public key in hello and the join code in
// proof. If that key is already the client's, the code doesn't matter: the
// link dropped after an earlier join got through.
func (s *Server) admit(cs tls.ConnectionState, remote string, mux *yamux.Session, dec *proto.Decoder, enc *proto.Encoder) (*session, error) {
	ip := hostOnly(remote)
	hello, err := dec.Expect(proto.TypeHello)
	if err != nil {
		return nil, err
	}
	if s.limiter.blocked(ip) {
		enc.Send(proto.ErrorMessage(proto.ErrRateLimited, "Too many failed sign-ins from this address. Try again in a minute."))
		return nil, errors.New("rate limited")
	}
	nonce := proto.NewNonce()
	if err := enc.Send(&proto.Message{Type: proto.TypeChallenge, Nonce: proto.EncodeBytes(nonce)}); err != nil {
		return nil, err
	}
	proof, err := dec.Expect(proto.TypeProof)
	if err != nil {
		return nil, err
	}
	sig, _ := proto.DecodeBytes(proof.Signature)
	joining := hello.PublicKey != ""

	s.mu.Lock()
	entry := s.clients[hello.ClientID]
	var rec ClientRecord
	if entry != nil {
		rec = entry.rec
	}
	s.mu.Unlock()

	// Pick the key the signature must match. An unknown client ID and a
	// bad signature take the same steps and get the same answer.
	var key ed25519.PublicKey
	if joining {
		key, _ = proto.DecodePublicKey(hello.PublicKey)
	} else if entry != nil {
		key = rec.PublicKey
	}
	known := len(key) == ed25519.PublicKeySize
	if !known {
		key = dummyKey
	}
	if !proto.Verify(key, cs, nonce, sig) || !known || (!joining && entry == nil) {
		s.limiter.fail(ip)
		enc.Send(proto.ErrorMessage(proto.ErrAuthFailed, msgAuthFailed))
		return nil, errors.New("authentication failed")
	}

	replace := false
	if joining && !bytes.Equal(rec.PublicKey, key) {
		if entry == nil || !s.joinCodeValid(rec, proof.JoinCode) {
			s.limiter.fail(ip)
			enc.Send(proto.ErrorMessage(proto.ErrJoinExpired, msgJoinExpired))
			return nil, errors.New("join code expired, used or wrong")
		}
		replace = true
	}
	if rec.Disabled {
		enc.Send(proto.ErrorMessage(proto.ErrClientDisabled, msgDisabled))
		return nil, errors.New("client disabled")
	}

	sess := &session{
		srv:      s,
		clientID: rec.ID,
		instance: hello.Instance,
		version:  hello.Version,
		remote:   remote,
		mux:      mux,
		enc:      enc,
		attached: make(map[string]string),
		states:   make(map[string]string),
	}
	sess.transport = s.newTransport(sess)
	if replace {
		err = s.join(sess, key, proof.JoinCode)
	} else {
		err = s.register(sess, nil)
	}
	switch {
	case errors.Is(err, errClientInUse):
		enc.Send(proto.ErrorMessage(proto.ErrClientInUse, "Another machine is signed in as this client. Retrying."))
		return nil, err
	case errors.Is(err, errJoinRace):
		enc.Send(proto.ErrorMessage(proto.ErrJoinExpired, msgJoinExpired))
		return nil, err
	case err != nil:
		enc.Send(proto.ErrorMessage(proto.ErrServerStopping, "The server can't accept clients right now."))
		return nil, err
	}
	return sess, nil
}

// joinCodeValid checks a join code against a client's record.
func (s *Server) joinCodeValid(rec ClientRecord, code string) bool {
	id, err := proto.ParseJoinCode(code)
	return err == nil && id == rec.ID &&
		s.cfg.Now().Before(rec.JoinCodeExpires) &&
		proto.JoinCodeMatches(code, rec.JoinCodeHash)
}

var errJoinRace = errors.New("join code used meanwhile")

// join saves a joining machine's key in the client record, deletes the
// code's hash, and makes sess the client's connection. Any older
// connection is closed: the old machine then gets auth_failed.
func (s *Server) join(sess *session, key ed25519.PublicKey, code string) error {
	return s.register(sess, func(c *clientEntry) error {
		// Check again under the lock: another join may have used the code.
		if !s.joinCodeValid(c.rec, code) {
			return errJoinRace
		}
		rec := c.rec
		rec.PublicKey = bytes.Clone(key)
		rec.JoinCodeHash = nil
		rec.JoinCodeExpires = time.Time{}
		if err := s.persistClientLocked(rec); err != nil {
			return err
		}
		c.rec = rec
		s.log.Info("client joined with a new key", "client", rec.ID, "label", rec.Label)
		return nil
	})
}

// register makes sess the client's live connection. An older connection
// from the same instance is replaced at once; one from another instance
// keeps its place until it times out. With a joining function, which runs
// under the lock, any older connection is replaced.
func (s *Server) register(sess *session, joining func(*clientEntry) error) error {
	s.mu.Lock()
	entry := s.clients[sess.clientID]
	if s.closing || entry == nil {
		s.mu.Unlock()
		return errors.New("server stopping")
	}
	old := entry.sess
	if joining != nil {
		if err := joining(entry); err != nil {
			s.mu.Unlock()
			return err
		}
	} else if old != nil && old.instance != sess.instance {
		now := s.cfg.Now()
		if entry.rivalFirst.IsZero() {
			entry.rivalFirst = now
		}
		entry.rivalLast = now
		entry.rivalAddr = sess.remote
		s.mu.Unlock()
		return errClientInUse
	}
	entry.sess = sess
	entry.rivalFirst, entry.rivalLast, entry.rivalAddr = time.Time{}, time.Time{}, ""
	s.reconcileClientLocked(sess.clientID)
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	return nil
}

func (s *Server) unregister(sess *session) {
	s.mu.Lock()
	if entry := s.clients[sess.clientID]; entry != nil && entry.sess == sess {
		entry.sess = nil
		s.touchLastSeenLocked(entry)
		s.reconcileClientLocked(sess.clientID)
	}
	s.mu.Unlock()
}

func (s *Server) handleAttach(sess *session, m *proto.Message) {
	s.mu.Lock()
	t := s.tunnels[m.Name]
	if t == nil || t.rec.ClientID != sess.clientID {
		s.mu.Unlock()
		sess.send(&proto.Message{
			Type:    proto.TypeRefused,
			Name:    m.Name,
			Code:    proto.ErrNotAssigned,
			Message: fmt.Sprintf("%q isn't assigned to this client.", m.Name),
		})
		return
	}
	sess.mu.Lock()
	sess.attached[m.Name] = m.Endpoint
	delete(sess.states, m.Name) // a new endpoint starts out waiting
	sess.mu.Unlock()
	s.reconcileLocked(t)
	s.mu.Unlock()
	sess.send(&proto.Message{Type: proto.TypeAttached, Name: m.Name})
}

func (s *Server) handleDetach(sess *session, name string) {
	s.mu.Lock()
	sess.mu.Lock()
	delete(sess.attached, name)
	delete(sess.states, name)
	sess.mu.Unlock()
	if t := s.tunnels[name]; t != nil && t.rec.ClientID == sess.clientID {
		s.reconcileLocked(t)
	}
	s.mu.Unlock()
}

// attachment returns the endpoint and reported state of a tunnel.
func (sess *session) attachment(name string) (endpoint, state string) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.attached[name], sess.states[name]
}

func (sess *session) isAttached(name string) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	_, ok := sess.attached[name]
	return ok
}

// pushTunnels sends the client its complete list of tunnels.
func (sess *session) pushTunnels() {
	sess.mu.Lock()
	ready := sess.ready
	sess.mu.Unlock()
	if !ready {
		return
	}
	sess.send(&proto.Message{Type: proto.TypeTunnels, Tunnels: sess.srv.tunnelList(sess.clientID)})
}

func (sess *session) send(m *proto.Message) {
	if err := sess.enc.Send(m); err != nil {
		sess.close()
	}
}

func (sess *session) close() { sess.mux.Close() }

func sortTunnels(list []proto.TunnelInfo) {
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
}

// limiter refuses an address for a minute after 10 failed client sign-ins
// within a minute.
type limiter struct {
	mu sync.Mutex
	m  map[string]*failures
}

type failures struct {
	start time.Time
	n     int
	until time.Time
}

const (
	failLimit  = 10
	failWindow = time.Minute
)

func newLimiter() *limiter { return &limiter{m: make(map[string]*failures)} }

func (l *limiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.m[ip]
	return f != nil && time.Now().Before(f.until)
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 10000 {
		for k, f := range l.m {
			if now.Sub(f.start) > failWindow && now.After(f.until) {
				delete(l.m, k)
			}
		}
	}
	f := l.m[ip]
	if f == nil || now.Sub(f.start) > failWindow {
		f = &failures{start: now}
		l.m[ip] = f
	}
	f.n++
	if f.n >= failLimit {
		f.until = now.Add(failWindow)
		f.n = 0
		f.start = now
	}
}
