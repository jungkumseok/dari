package server

import (
	"errors"
	"net"
	"net/netip"

	"github.com/pires/go-proxyproto"
)

// loopbackAddr reports whether a listen address only takes connections from
// the same machine.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// proxyListener requires the PROXY header that Nginx adds, on connections
// from the same machine only. The header is read with the first read, which
// the front door makes under its own deadline, so a slow sender can't hold
// up others.
func proxyListener(ln net.Listener) net.Listener {
	return &proxyConnListener{Listener: &proxyproto.Listener{
		Listener: ln,
		ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if ap, err := netip.ParseAddrPort(o.Upstream.String()); err != nil || !ap.Addr().Unmap().IsLoopback() {
				return proxyproto.REJECT, proxyproto.ErrInvalidUpstream
			}
			return proxyproto.REQUIRE, nil
		},
		ReadHeaderTimeout: helloTimeout,
	}}
}

type proxyConnListener struct{ net.Listener }

func (l *proxyConnListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc, ok := c.(*proxyproto.Conn)
	if !ok {
		return c, nil
	}
	return &proxiedConn{Conn: pc}, nil
}

// proxiedConn adds CloseWrite, so that passthrough tunnels behind Nginx can
// still end one direction at a time.
type proxiedConn struct{ *proxyproto.Conn }

func (c *proxiedConn) CloseWrite() error {
	if tc, ok := c.Conn.TCPConn(); ok {
		return tc.CloseWrite()
	}
	return errors.New("not a TCP connection")
}
