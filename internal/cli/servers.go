package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/control"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/store"
)

const msgNotJoined = "This machine hasn't joined a server. Run: sudo dari join SERVER CODE"

// serverName turns a server as a person gives it into dari's name for it,
// which list shows and which names its folder: in lower case and without
// :443. addr is the host:port to connect to.
func serverName(s string) (name, addr string, err error) {
	addr = serverAddr(strings.ToLower(strings.TrimSpace(s)))
	host, port, err := net.SplitHostPort(addr)
	if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 ||
		host == "" || host == "." || host == ".." || strings.ContainsAny(host, "/\\ ") {
		return "", "", fmt.Errorf("%q isn't a server. Give its name, such as tunnel.example.com, with :PORT if it isn't 443.", s)
	}
	return serverDisplay(addr), addr, nil
}

// serverAddr adds the default port to a server name.
func serverAddr(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "443")
}

// serverDisplay shows a server address without the default port.
func serverDisplay(addr string) string {
	if h, p, err := net.SplitHostPort(addr); err == nil && p == "443" {
		return h
	}
	return addr
}

// serverFlag reads a --server value. Empty stays empty.
func serverFlag(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	name, _, err := serverName(s)
	return name, err
}

// joinAnd lists names as "a", "a and b" or "a, b and c".
func joinAnd(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// migrate moves a version 0.1 client's files into servers/SERVER/:
// tunnels.json first and identity.json last, so that a crash in between
// redoes the move. The key and client ID stay, so the server sees the same
// client. ca is the PEM that version 0.1's client run was given with
// --ca-file; it is saved with the server, as join --ca-file now does.
func (e *env) migrate(ca []byte) error {
	id, ok, err := store.ReadIdentity(e.legacyIdentity())
	if err != nil || !ok {
		return err
	}
	name, _, err := serverName(id.Server)
	if err != nil {
		return fmt.Errorf("%s: %w", e.legacyIdentity(), err)
	}
	dir := e.serverDir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Rename(e.legacyTunnels(), tunnelsFile(dir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(ca) > 0 && id.CA == "" {
		id.CA = string(ca)
		if err := store.WriteJSON(identityFile(dir), id); err != nil {
			return err
		}
		if err := os.Remove(e.legacyIdentity()); err != nil {
			return err
		}
	} else if err := os.Rename(e.legacyIdentity(), identityFile(dir)); err != nil {
		return err
	}
	// A root command made the folders; the service runs as its own user.
	if os.Geteuid() == 0 {
		paths := []string{e.serversDir(), dir, identityFile(dir)}
		if _, err := os.Stat(tunnelsFile(dir)); err == nil {
			paths = append(paths, tunnelsFile(dir))
		}
		return e.ownByService(paths...)
	}
	return nil
}

// joinedServers returns the names of the joined servers, sorted, after
// moving a version 0.1 client's files.
func (e *env) joinedServers() ([]string, error) {
	if err := e.migrate(nil); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(e.serversDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		if _, err := os.Stat(identityFile(e.serverDir(ent.Name()))); err == nil {
			names = append(names, ent.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// notJoinedError says that a server isn't among the joined ones.
func notJoinedError(name string, joined []string) error {
	if len(joined) == 0 {
		return errors.New(msgNotJoined)
	}
	return fmt.Errorf("This machine hasn't joined %s. It has joined: %s.", name, strings.Join(joined, ", "))
}

// connect sets how a client reaches a server: its certificate authority
// and, in tests, another address to dial.
func connect(cfg *client.Config, id *store.Identity) error {
	if id.CA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(id.CA)) {
			return errors.New("the saved certificate authority holds no PEM certificates")
		}
		cfg.RootCAs = pool
	}
	if id.Dial != "" {
		addr := id.Dial
		cfg.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	return nil
}

// service is the client service: one connection for each joined server.
type service struct {
	e   *env
	log *slog.Logger
	ctx context.Context

	mu      sync.Mutex
	servers map[string]*connection
}

type connection struct {
	c      *client.Client
	cancel context.CancelFunc
	done   chan struct{}
}

func newService(ctx context.Context, e *env, log *slog.Logger) *service {
	return &service{e: e, log: log, ctx: ctx, servers: make(map[string]*connection)}
}

// start reads a joined server's files and connects to it.
func (s *service) start(name string) error {
	dir := s.e.serverDir(name)
	id, ok, err := store.ReadIdentity(identityFile(dir))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("This machine hasn't joined %s.", name)
	}
	key, err := id.Key()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	saved, known, err := store.ReadTunnels(tunnelsFile(dir))
	if err != nil {
		return err
	}
	cfg := client.Config{
		Server:       id.Server,
		ClientID:     id.ClientID,
		Key:          key,
		TunnelsKnown: known,
		Endpoints:    make(map[string]string),
		Logger:       s.log.With("server", name),
		Save: func(tunnels []proto.TunnelInfo, endpoints map[string]string) error {
			out := store.ClientTunnels{Tunnels: []store.SavedTunnel{}}
			for _, t := range tunnels {
				out.Tunnels = append(out.Tunnels, store.SavedTunnel{TunnelInfo: t, Endpoint: endpoints[t.Name]})
			}
			return store.WriteJSON(tunnelsFile(dir), out)
		},
	}
	for _, t := range saved.Tunnels {
		cfg.Tunnels = append(cfg.Tunnels, t.TunnelInfo)
		if t.Endpoint != "" {
			cfg.Endpoints[t.Name] = t.Endpoint
		}
	}
	if err := connect(&cfg, id); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	c, err := client.New(cfg)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.servers[name]; ok {
		return fmt.Errorf("The client is already connected to %s.", name)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	cn := &connection{c: c, cancel: cancel, done: make(chan struct{})}
	s.servers[name] = cn
	go func() {
		defer close(cn.done)
		c.Run(ctx)
	}()
	s.log.Info("connecting", "server", name, "client", id.ClientID)
	return nil
}

// stop closes a server's connection and forgets the server. Once it
// returns, nothing writes to the server's folder.
func (s *service) stop(name string) error {
	s.mu.Lock()
	cn := s.servers[name]
	delete(s.servers, name)
	s.mu.Unlock()
	if cn == nil {
		return notJoinedError(name, s.names())
	}
	cn.cancel()
	<-cn.done
	s.log.Info("left the server", "server", name)
	return nil
}

// wait returns once every connection has stopped, after ctx ends.
func (s *service) wait() {
	s.mu.Lock()
	var all []*connection
	for _, cn := range s.servers {
		all = append(all, cn)
	}
	s.mu.Unlock()
	for _, cn := range all {
		<-cn.done
	}
}

func (s *service) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.servers))
	for name := range s.servers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (s *service) get(name string) *client.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cn := s.servers[name]; cn != nil {
		return cn.c
	}
	return nil
}

// pick finds the server a tunnel command is for: the one named, or else
// the one with a tunnel of that name.
func (s *service) pick(server, tunnel string) (*client.Client, error) {
	names := s.names()
	if server != "" {
		if c := s.get(server); c != nil {
			return c, nil
		}
		return nil, notJoinedError(server, names)
	}
	var on []string
	for _, n := range names {
		if c := s.get(n); c != nil && c.Has(tunnel) {
			on = append(on, n)
		}
	}
	switch {
	case len(on) == 1:
		return s.get(on[0]), nil
	case len(on) > 1:
		return nil, fmt.Errorf("%q is a tunnel on %s. Say which with --server.", tunnel, joinAnd(on))
	case len(names) == 0:
		return nil, errors.New(msgNotJoined)
	case len(names) == 1:
		// The server's own answer, as with one server in version 0.1.
		return s.get(names[0]), nil
	}
	var assigned []string
	for _, n := range names {
		if c := s.get(n); c != nil {
			if t := c.TunnelNames(); len(t) > 0 {
				assigned = append(assigned, joinAnd(t)+" on "+n)
			}
		}
	}
	msg := fmt.Sprintf("%q isn't assigned to this machine.", tunnel)
	if len(assigned) > 0 {
		msg += " Assigned: " + strings.Join(assigned, ", ") + "."
	}
	return nil, errors.New(msg + " Ask the admin to add it.")
}

// serverStatus is one server in list's answer.
type serverStatus struct {
	Name string `json:"name"`
	client.Status
}

func (s *service) list(server string) ([]serverStatus, error) {
	names := s.names()
	if server != "" {
		if !slices.Contains(names, server) {
			return nil, notJoinedError(server, names)
		}
		names = []string{server}
	}
	out := []serverStatus{}
	for _, n := range names {
		if c := s.get(n); c != nil {
			out = append(out, serverStatus{Name: n, Status: c.Status()})
		}
	}
	return out, nil
}

// handle answers the commands on the control socket.
func (s *service) handle(req control.Request) (any, error) {
	switch req.Command {
	case "list":
		return s.list(req.Server)
	case "attach":
		c, err := s.pick(req.Server, req.Name)
		if err != nil {
			return nil, err
		}
		return c.Attach(req.Name, req.Endpoint)
	case "detach":
		c, err := s.pick(req.Server, req.Name)
		if err != nil {
			return nil, err
		}
		return nil, c.Detach(req.Name)
	case "add_server":
		return nil, s.start(req.Server)
	case "remove_server":
		return nil, s.stop(req.Server)
	}
	return nil, fmt.Errorf("unknown command %q", req.Command)
}
