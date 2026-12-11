package server

import (
	"errors"
	"fmt"
	"io"

	"github.com/jungkumseok/dari/internal/proto"
)

// Changes the admin makes after registration. Each one is written to disk
// before it takes effect, and the client receives its new list of tunnels
// at once.

// Domain returns the server's own name.
func (s *Server) Domain() string { return s.cfg.Domain }

// TCPPorts returns the range public ports are chosen from.
func (s *Server) TCPPorts() PortRange { return s.cfg.TCPPorts }

// SuggestPort returns the lowest free port in the range, or 0 if there is
// none.
func (s *Server) SuggestPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.TCPPorts.Min == 0 {
		return 0
	}
	used := make(map[int]bool)
	for _, t := range s.tunnels {
		if t.rec.Kind == proto.KindTCP {
			used[t.rec.Port] = true
		}
	}
	for p := s.cfg.TCPPorts.Min; p <= s.cfg.TCPPorts.Max; p++ {
		if !used[p] {
			return p
		}
	}
	return 0
}

var errNoClient = errors.New("there is no such client")

// AddTunnel assigns a new tunnel to a client.
func (s *Server) AddTunnel(clientID string, sp TunnelSpec) (TunnelRecord, error) {
	if sp.Kind == "" {
		sp.Kind = proto.KindWeb
	}
	s.mu.Lock()
	c := s.clients[clientID]
	if c == nil {
		s.mu.Unlock()
		return TunnelRecord{}, errNoClient
	}
	n := 0
	for _, t := range s.tunnels {
		if t.rec.ClientID == clientID {
			n++
		}
	}
	if n >= proto.MaxTunnelsPerClient {
		s.mu.Unlock()
		return TunnelRecord{}, fmt.Errorf("a client can have up to %d tunnels", proto.MaxTunnelsPerClient)
	}
	if err := s.checkTunnelLocked(sp); err != nil {
		s.mu.Unlock()
		return TunnelRecord{}, err
	}
	rec := TunnelRecord{Name: sp.Name, ClientID: clientID, Kind: sp.Kind, Port: sp.Port, Created: s.cfg.Now()}
	if sp.Kind != proto.KindTCP {
		rec.Port = 0
	}
	if s.cfg.Store != nil {
		if err := s.cfg.Store.PutTunnel(rec); err != nil {
			s.mu.Unlock()
			return TunnelRecord{}, err
		}
	}
	t := &tunnel{rec: rec, conns: make(map[io.Closer]struct{})}
	s.tunnels[rec.Name] = t
	s.reconcileLocked(t)
	s.syncCertsLocked()
	sess := c.sess
	s.mu.Unlock()
	if sess != nil {
		sess.pushTunnels()
	}
	return rec, nil
}

// RemoveTunnel takes a tunnel away from its client. Its traffic stops at
// once, and its name and port are free for another tunnel.
func (s *Server) RemoveTunnel(name string) (TunnelRecord, error) {
	s.mu.Lock()
	t := s.tunnels[name]
	if t == nil {
		s.mu.Unlock()
		return TunnelRecord{}, fmt.Errorf("there is no tunnel named %q", name)
	}
	if s.cfg.Store != nil {
		if err := s.cfg.Store.DeleteTunnel(name); err != nil {
			s.mu.Unlock()
			return TunnelRecord{}, err
		}
	}
	delete(s.tunnels, name)
	s.syncCertsLocked()
	closers := s.resetTunnelLocked(t)
	if t.ln != nil {
		closers = append(closers, t.ln)
		t.ln = nil
	}
	var sess *session
	if c := s.clients[t.rec.ClientID]; c != nil {
		sess = c.sess
	}
	s.mu.Unlock()

	closeAll(closers)
	if sess != nil {
		sess.mu.Lock()
		delete(sess.attached, name)
		delete(sess.states, name)
		sess.mu.Unlock()
		sess.pushTunnels()
	}
	return t.rec, nil
}

// SetTunnelDisabled turns a tunnel off or on. A tunnel that is off stays
// assigned, and its visitors get the "turned off" answer.
func (s *Server) SetTunnelDisabled(name string, disabled bool) error {
	s.mu.Lock()
	t := s.tunnels[name]
	if t == nil {
		s.mu.Unlock()
		return fmt.Errorf("there is no tunnel named %q", name)
	}
	if t.rec.Disabled == disabled {
		s.mu.Unlock()
		return nil
	}
	rec := t.rec
	rec.Disabled = disabled
	if err := s.persistTunnelLocked(rec); err != nil {
		s.mu.Unlock()
		return err
	}
	t.rec = rec
	var closers []io.Closer
	if disabled {
		closers = s.resetTunnelLocked(t)
	}
	s.reconcileLocked(t)
	sess := s.clients[rec.ClientID].sess
	s.mu.Unlock()

	closeAll(closers)
	if sess != nil {
		sess.pushTunnels()
	}
	return nil
}

// SetTunnelKind switches a tunnel between web and passthrough. The public
// address stays the same. Its open connections are closed, and the client
// receives the new list.
func (s *Server) SetTunnelKind(name string, kind proto.Kind) error {
	if kind != proto.KindWeb && kind != proto.KindPassthrough {
		return errors.New("a tunnel can only switch between web and passthrough")
	}
	s.mu.Lock()
	t := s.tunnels[name]
	if t == nil {
		s.mu.Unlock()
		return fmt.Errorf("there is no tunnel named %q", name)
	}
	if t.rec.Kind == proto.KindTCP {
		s.mu.Unlock()
		return errors.New("a TCP tunnel can't change type")
	}
	if t.rec.Kind == kind {
		s.mu.Unlock()
		return nil
	}
	rec := t.rec
	rec.Kind = kind
	if err := s.persistTunnelLocked(rec); err != nil {
		s.mu.Unlock()
		return err
	}
	t.rec = rec
	s.syncCertsLocked()
	closers := s.resetTunnelLocked(t)
	sess := s.clients[rec.ClientID].sess
	s.mu.Unlock()

	closeAll(closers)
	if sess != nil {
		sess.pushTunnels()
	}
	return nil
}

// SetClientDisabled turns a client off or on. Disabling closes its
// connection at once, and its tunnels stay assigned. An enabled client
// reconnects by itself within 5 minutes.
func (s *Server) SetClientDisabled(id string, disabled bool) error {
	s.mu.Lock()
	c := s.clients[id]
	if c == nil {
		s.mu.Unlock()
		return errNoClient
	}
	if c.rec.Disabled == disabled {
		s.mu.Unlock()
		return nil
	}
	rec := c.rec
	rec.Disabled = disabled
	if err := s.persistClientLocked(rec); err != nil {
		s.mu.Unlock()
		return err
	}
	c.rec = rec
	var closers []io.Closer
	var sess *session
	if disabled {
		closers = s.clientConnsLocked(id)
		sess = c.sess
	}
	s.reconcileClientLocked(id)
	s.mu.Unlock()

	closeAll(closers)
	if sess != nil {
		sess.send(proto.ErrorMessage(proto.ErrClientDisabled, msgDisabled))
		sess.close()
	}
	return nil
}

// DeleteClient deletes a client and its tunnels. Its connection closes, its
// key is gone, and its names and ports are free.
func (s *Server) DeleteClient(id string) (ClientRecord, error) {
	s.mu.Lock()
	c := s.clients[id]
	if c == nil {
		s.mu.Unlock()
		return ClientRecord{}, errNoClient
	}
	var names []string
	for _, t := range s.tunnels {
		if t.rec.ClientID == id {
			names = append(names, t.rec.Name)
		}
	}
	if s.cfg.Store != nil {
		if err := s.cfg.Store.DeleteClient(id, names); err != nil {
			s.mu.Unlock()
			return ClientRecord{}, err
		}
	}
	closers := s.clientConnsLocked(id)
	for _, n := range names {
		if t := s.tunnels[n]; t.ln != nil {
			closers = append(closers, t.ln)
			t.ln = nil
		}
		delete(s.tunnels, n)
	}
	delete(s.clients, id)
	s.syncCertsLocked()
	sess := c.sess
	s.mu.Unlock()

	closeAll(closers)
	if sess != nil {
		sess.send(proto.ErrorMessage(proto.ErrAuthFailed, msgAuthFailed))
		sess.close()
	}
	return c.rec, nil
}

// clientConnsLocked resets every tunnel of a client, and returns their open
// connections for the caller to close outside the lock.
func (s *Server) clientConnsLocked(id string) []io.Closer {
	var closers []io.Closer
	for _, t := range s.tunnels {
		if t.rec.ClientID == id {
			closers = append(closers, s.resetTunnelLocked(t)...)
		}
	}
	return closers
}

func (s *Server) persistTunnelLocked(rec TunnelRecord) error {
	if s.cfg.Store == nil {
		return nil
	}
	return s.cfg.Store.PutTunnel(rec)
}

func closeAll(cs []io.Closer) {
	for _, c := range cs {
		c.Close()
	}
}

// Stats counts what the server holds open, so that tests can check that
// nothing leaks.
type Stats struct {
	Sessions     int // admitted client connections
	Streams      int // streams open to clients
	Conns        int // streams and visitor connections tracked per tunnel
	TCPListeners int // public ports open
}

// Stats returns the current counts.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	var st Stats
	for _, c := range s.clients {
		if c.sess != nil {
			st.Sessions++
		}
	}
	for _, t := range s.tunnels {
		st.Streams += t.streams
		st.Conns += len(t.conns)
		if t.ln != nil {
			st.TCPListeners++
		}
	}
	return st
}
