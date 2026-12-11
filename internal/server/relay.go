package server

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

var (
	errBusy     = errors.New("tunnel is at its stream limit")
	errNoTunnel = errors.New("tunnel isn't available")
	errOffline  = errors.New("client is offline")
	errDisabled = errors.New("tunnel is disabled")
)

// tunnelConn is a stream opened for one visitor connection or one idle web
// proxy connection. It reads the client's status byte just before the first
// data coming back, so the visitor's first bytes go out without waiting.
type tunnelConn struct {
	*proto.StreamConn
	statusOnce sync.Once
	statusErr  error
	closeOnce  sync.Once
	release    func()
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	c.statusOnce.Do(func() {
		var b [1]byte
		if _, err := io.ReadFull(c.StreamConn, b[:]); err != nil {
			c.statusErr = err
			return
		}
		c.statusErr = proto.StatusError(b[0])
	})
	if c.statusErr != nil {
		return 0, c.statusErr
	}
	return c.StreamConn.Read(p)
}

func (c *tunnelConn) Close() error {
	err := c.StreamConn.Close()
	c.closeOnce.Do(c.release)
	return err
}

// openStream opens a stream to the client for the named tunnel and writes
// the stream header. extra is closed along with the stream if the tunnel
// changes while the stream is open.
func (s *Server) openStream(sess *session, name string, extra io.Closer) (*tunnelConn, error) {
	s.mu.Lock()
	t := s.tunnels[name]
	if t == nil || t.rec.ClientID != sess.clientID {
		s.mu.Unlock()
		return nil, errNoTunnel
	}
	if t.streams >= proto.StreamsPerTunnel {
		s.mu.Unlock()
		return nil, errBusy
	}
	t.streams++
	gen := t.gen
	s.mu.Unlock()

	tc := &tunnelConn{}
	tc.release = func() {
		s.mu.Lock()
		t.streams--
		delete(t.conns, tc)
		if extra != nil {
			delete(t.conns, extra)
		}
		s.mu.Unlock()
	}
	st, err := sess.mux.OpenStream()
	if err != nil {
		tc.release()
		return nil, err
	}
	tc.StreamConn = proto.NewStreamConn(st)
	id := st.StreamID()
	tc.StreamConn.OnReset(func() {
		// In a goroutine, so that closing a visitor's connection never
		// waits on the control stream.
		go sess.send(&proto.Message{Type: proto.TypeReset, Stream: id})
	})
	if err := proto.WriteStreamHeader(st, name); err != nil {
		tc.Close()
		return nil, err
	}

	s.mu.Lock()
	if t.gen != gen {
		// The tunnel changed while the stream opened.
		s.mu.Unlock()
		tc.Close()
		return nil, errNoTunnel
	}
	t.conns[tc] = struct{}{}
	if extra != nil {
		t.conns[extra] = struct{}{}
	}
	s.mu.Unlock()
	return tc, nil
}

// relayVisitor carries one passthrough or TCP visitor connection down its
// tunnel, copying bytes both ways without looking at them.
func (s *Server) relayVisitor(c net.Conn, name string, kind proto.Kind) {
	s.active.Add(1)
	defer s.active.Done()
	if tc, ok := underlyingTCP(c); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(visitorKeepAlive)
	}
	sess, err := s.relayTarget(name, kind)
	if err != nil {
		c.Close()
		return
	}
	tc, err := s.openStream(sess, name, c)
	if err != nil {
		s.log.Info("visitor refused", "visitor", c.RemoteAddr().String(), "tunnel", name, "reason", err)
		c.Close()
		return
	}
	up, down := proto.Join(c, tc)
	s.log.Info("connection", "visitor", c.RemoteAddr().String(), "tunnel", name, "bytes_in", up, "bytes_out", down)
}

func (s *Server) relayTarget(name string, kind proto.Kind) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tunnels[name]
	if t == nil || t.rec.Kind != kind {
		return nil, errNoTunnel
	}
	c := s.clients[t.rec.ClientID]
	if t.rec.Disabled || c.rec.Disabled {
		return nil, errDisabled
	}
	if c.sess == nil {
		return nil, errOffline
	}
	return c.sess, nil
}

func underlyingTCP(c net.Conn) (*net.TCPConn, bool) {
	for {
		switch v := c.(type) {
		case *net.TCPConn:
			return v, true
		case *prefixConn:
			c = v.Conn
		default:
			return nil, false
		}
	}
}

// reconcileLocked opens or closes a TCP tunnel's public port. The server
// listens on it only while the tunnel is enabled, its client is connected
// and an app is attached.
func (s *Server) reconcileLocked(t *tunnel) {
	want := false
	if t.rec.Kind == proto.KindTCP && !s.closing && !t.rec.Disabled {
		c := s.clients[t.rec.ClientID]
		want = !c.rec.Disabled && c.sess != nil && c.sess.isAttached(t.rec.Name)
	}
	switch {
	case want && t.ln == nil:
		lc := net.ListenConfig{KeepAlive: visitorKeepAlive}
		addr := net.JoinHostPort(s.cfg.TCPHost, strconv.Itoa(t.rec.Port))
		ln, err := lc.Listen(context.Background(), "tcp", addr)
		if err != nil {
			if !t.portInUse {
				s.log.Warn("public port is in use, trying again every 10 seconds", "tunnel", t.rec.Name, "port", t.rec.Port, "error", err)
			}
			t.portInUse = true
			return
		}
		t.portInUse = false
		t.ln = ln
		go s.serveTCPTunnel(t.rec.Name, ln)
	case !want:
		if t.ln != nil {
			t.ln.Close()
			t.ln = nil
		}
		t.portInUse = false
	}
}

func (s *Server) reconcileClientLocked(clientID string) {
	for _, t := range s.tunnels {
		if t.rec.ClientID == clientID {
			s.reconcileLocked(t)
		}
	}
}

func (s *Server) reconcileAllLocked() {
	for _, t := range s.tunnels {
		s.reconcileLocked(t)
	}
}

func (s *Server) serveTCPTunnel(name string, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go s.relayVisitor(c, name, proto.KindTCP)
	}
}
