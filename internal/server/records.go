package server

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

// PortRange is the range public ports for TCP tunnels are chosen from. The
// zero value is empty.
type PortRange struct{ Min, Max int }

// ParsePortRange reads a range such as "20000-20099". "" is the empty range.
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PortRange{}, nil
	}
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		hi = lo
	}
	min, err1 := strconv.Atoi(strings.TrimSpace(lo))
	max, err2 := strconv.Atoi(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || min < 1 || max > 65535 || min > max {
		return PortRange{}, fmt.Errorf("%q isn't a port range such as 20000-20099", s)
	}
	return PortRange{min, max}, nil
}

// Contains reports whether port is in the range.
func (r PortRange) Contains(port int) bool { return r.Min > 0 && port >= r.Min && port <= r.Max }

func (r PortRange) String() string {
	if r.Min == 0 {
		return ""
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

// TunnelSpec is a tunnel the admin asks for.
type TunnelSpec struct {
	Name string
	Kind proto.Kind
	Port int // TCP tunnels only
}

// MaxLabelLength is the longest client label.
const MaxLabelLength = 64

// CreateClient registers a client with its tunnels, and returns its record
// and its join code. The code works for lifetime, or for
// proto.JoinCodeLifetime if that is 0. It is shown once: only its hash is
// kept.
func (s *Server) CreateClient(label string, specs []TunnelSpec, lifetime time.Duration) (ClientRecord, string, error) {
	lifetime, err := joinLifetime(lifetime)
	if err != nil {
		return ClientRecord{}, "", err
	}
	label = strings.TrimSpace(label)
	if label == "" || len(label) > MaxLabelLength {
		return ClientRecord{}, "", fmt.Errorf("a label is 1 to %d characters long", MaxLabelLength)
	}
	if len(specs) > proto.MaxTunnelsPerClient {
		return ClientRecord{}, "", fmt.Errorf("a client can have up to %d tunnels", proto.MaxTunnelsPerClient)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	names := make(map[string]bool)
	ports := make(map[int]bool)
	for i := range specs {
		sp := &specs[i]
		if sp.Kind == "" {
			sp.Kind = proto.KindWeb
		}
		if err := s.checkTunnelLocked(*sp); err != nil {
			return ClientRecord{}, "", err
		}
		if names[sp.Name] {
			return ClientRecord{}, "", fmt.Errorf("%q is listed twice", sp.Name)
		}
		names[sp.Name] = true
		if sp.Kind == proto.KindTCP {
			if ports[sp.Port] {
				return ClientRecord{}, "", fmt.Errorf("port %d is listed twice", sp.Port)
			}
			ports[sp.Port] = true
		}
	}

	id := proto.NewClientID()
	for s.clients[id] != nil {
		id = proto.NewClientID()
	}
	now := s.cfg.Now()
	code := proto.NewJoinCode(id)
	rec := ClientRecord{
		ID:              id,
		Label:           label,
		JoinCodeHash:    proto.HashJoinCode(code),
		JoinCodeExpires: now.Add(lifetime),
	}
	if err := s.persistClientLocked(rec); err != nil {
		return ClientRecord{}, "", err
	}
	var written []TunnelRecord
	for _, sp := range specs {
		t := TunnelRecord{Name: sp.Name, ClientID: id, Kind: sp.Kind, Port: sp.Port, Created: now}
		if sp.Kind != proto.KindTCP {
			t.Port = 0
		}
		if s.cfg.Store != nil {
			if err := s.cfg.Store.PutTunnel(t); err != nil {
				// Undo, so that no half-made client is left behind.
				names := make([]string, len(written))
				for i, w := range written {
					names[i] = w.Name
				}
				s.cfg.Store.DeleteClient(id, names)
				return ClientRecord{}, "", err
			}
		}
		written = append(written, t)
	}
	s.clients[id] = &clientEntry{rec: rec}
	for _, t := range written {
		s.tunnels[t.Name] = &tunnel{rec: t, conns: make(map[io.Closer]struct{})}
	}
	s.syncCertsLocked()
	return rec, code, nil
}

// checkTunnelLocked checks a requested tunnel against the naming rules and
// the tunnels already assigned.
func (s *Server) checkTunnelLocked(sp TunnelSpec) error {
	if err := proto.CheckName(sp.Name); err != nil {
		return err
	}
	if !sp.Kind.Valid() {
		return fmt.Errorf("%q isn't a tunnel type", sp.Kind)
	}
	if s.tunnels[sp.Name] != nil {
		return fmt.Errorf("%q is already in use", sp.Name)
	}
	if sp.Kind != proto.KindTCP {
		return nil
	}
	if s.cfg.TCPPorts.Min == 0 {
		return errors.New("no TCP tunnels can be added: the port range is empty")
	}
	if !s.cfg.TCPPorts.Contains(sp.Port) {
		return fmt.Errorf("port %d is outside the allowed range %s", sp.Port, s.cfg.TCPPorts)
	}
	for _, t := range s.tunnels {
		if t.rec.Kind == proto.KindTCP && t.rec.Port == sp.Port {
			return fmt.Errorf("port %d is already in use by %q", sp.Port, t.rec.Name)
		}
	}
	return nil
}

// IssueJoinCode makes a new join code for a client, working for lifetime,
// or for proto.JoinCodeLifetime if that is 0. The current key keeps working
// until a machine joins with the new code, which then replaces it.
func (s *Server) IssueJoinCode(clientID string, lifetime time.Duration) (string, error) {
	lifetime, err := joinLifetime(lifetime)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[clientID]
	if c == nil {
		return "", fmt.Errorf("no client %q", clientID)
	}
	code := proto.NewJoinCode(clientID)
	rec := c.rec
	rec.JoinCodeHash = proto.HashJoinCode(code)
	rec.JoinCodeExpires = s.cfg.Now().Add(lifetime)
	if err := s.persistClientLocked(rec); err != nil {
		return "", err
	}
	c.rec = rec
	return code, nil
}

// joinLifetime checks how long a new join code is to work. 0 means the
// default.
func joinLifetime(d time.Duration) (time.Duration, error) {
	switch {
	case d == 0:
		return proto.JoinCodeLifetime, nil
	case d < 0 || d > proto.MaxJoinCodeLifetime:
		return 0, fmt.Errorf("a join code can work for up to %d days", proto.MaxJoinCodeLifetime/(24*time.Hour))
	}
	return d, nil
}

// Client returns a client's record.
func (s *Server) Client(id string) (ClientRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[id]
	if c == nil {
		return ClientRecord{}, false
	}
	return c.rec, true
}

// persistClientLocked writes a client record. The caller updates memory
// only once this succeeds.
func (s *Server) persistClientLocked(rec ClientRecord) error {
	if s.cfg.Store == nil {
		return nil
	}
	return s.cfg.Store.PutClient(rec)
}

// touchLastSeenLocked records that a client was seen now.
func (s *Server) touchLastSeenLocked(c *clientEntry) {
	rec := c.rec
	rec.LastSeen = s.cfg.Now()
	if err := s.persistClientLocked(rec); err != nil {
		s.log.Error("can't save a client record", "client", rec.ID, "error", err)
		return
	}
	c.rec = rec
}

const housekeepingInterval = time.Hour

// housekeeping runs once an hour: it writes last seen for connected
// clients, and forgets the hashes of expired join codes.
func (s *Server) housekeeping() {
	t := time.NewTicker(housekeepingInterval)
	defer t.Stop()
	for {
		s.mu.Lock()
		s.expireCodesLocked()
		s.mu.Unlock()
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		s.mu.Lock()
		for _, c := range s.clients {
			if c.sess != nil {
				s.touchLastSeenLocked(c)
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) expireCodesLocked() {
	now := s.cfg.Now()
	for _, c := range s.clients {
		if len(c.rec.JoinCodeHash) > 0 && !now.Before(c.rec.JoinCodeExpires) {
			rec := c.rec
			rec.JoinCodeHash = nil
			rec.JoinCodeExpires = time.Time{}
			if err := s.persistClientLocked(rec); err == nil {
				c.rec = rec
			}
		}
	}
}

// ClientStatus describes a client for server status and the admin web app.
type ClientStatus struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	State       string    `json:"state"` // connected, offline, disabled or not_joined
	Address     string    `json:"address,omitempty"`
	Version     string    `json:"version,omitempty"`
	LastSeen    time.Time `json:"last_seen,omitzero"`
	JoinPending bool      `json:"join_pending,omitempty"`
	// JoinExpires is when the waiting join code stops working.
	JoinExpires time.Time `json:"join_expires,omitzero"`
	// KeyConflict is set while another machine with the same key keeps
	// trying to sign in, as after copying a disk image.
	KeyConflict *KeyConflict   `json:"key_conflict,omitempty"`
	Tunnels     []TunnelStatus `json:"tunnels"`
}

// KeyConflict describes a second machine signing in with a client's key.
type KeyConflict struct {
	Address string    `json:"address"`
	Since   time.Time `json:"since"`
	Last    time.Time `json:"last"`
}

// A key conflict is reported once a second machine has kept trying for a
// minute, which a reconnect after a dead link never does, and until it has
// been quiet for two minutes.
const (
	conflictAfter  = time.Minute
	conflictExpiry = 2 * time.Minute
)

// TunnelStatus describes a tunnel.
type TunnelStatus struct {
	Name     string     `json:"name"`
	Kind     proto.Kind `json:"kind"`
	Address  string     `json:"address"`
	Endpoint string     `json:"endpoint,omitempty"`
	State    string     `json:"state"`
	// Disabled is the tunnel's own switch, apart from its client's.
	Disabled bool `json:"disabled,omitempty"`
}

// Status returns every client and tunnel with its state, by label.
func (s *Server) Status() []ClientStatus {
	s.mu.Lock()
	ids := make([]string, 0, len(s.clients))
	for id := range s.clients {
		ids = append(ids, id)
	}
	s.mu.Unlock()

	out := []ClientStatus{}
	for _, id := range ids {
		if cs, ok := s.ClientStatus(id); ok {
			out = append(out, cs)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ClientStatus returns one client with its tunnels and their states.
func (s *Server) ClientStatus(id string) (ClientStatus, bool) {
	s.mu.Lock()
	c := s.clients[id]
	if c == nil {
		s.mu.Unlock()
		return ClientStatus{}, false
	}
	cs := ClientStatus{
		ID:          c.rec.ID,
		Label:       c.rec.Label,
		LastSeen:    c.rec.LastSeen,
		JoinPending: len(c.rec.JoinCodeHash) > 0 && s.cfg.Now().Before(c.rec.JoinCodeExpires),
	}
	if cs.JoinPending {
		cs.JoinExpires = c.rec.JoinCodeExpires
	}
	if !c.rivalFirst.IsZero() && c.rivalLast.Sub(c.rivalFirst) >= conflictAfter && s.cfg.Now().Sub(c.rivalLast) <= conflictExpiry {
		cs.KeyConflict = &KeyConflict{Address: c.rivalAddr, Since: c.rivalFirst, Last: c.rivalLast}
	}
	switch {
	case c.rec.Disabled:
		cs.State = "disabled"
	case c.sess != nil:
		cs.State = "connected"
		cs.Address = c.sess.remote
		cs.Version = c.sess.version
	case len(c.rec.PublicKey) == 0:
		cs.State = "not_joined"
	default:
		cs.State = "offline"
	}
	var names []string
	for _, t := range s.tunnels {
		if t.rec.ClientID == id {
			names = append(names, t.rec.Name)
		}
	}
	sess := c.sess
	s.mu.Unlock()

	sort.Strings(names)
	for _, n := range names {
		s.mu.Lock()
		t := s.tunnels[n]
		if t == nil {
			s.mu.Unlock()
			continue
		}
		ts := TunnelStatus{Name: n, Kind: t.rec.Kind, Address: s.publicAddress(t.rec), Disabled: t.rec.Disabled}
		s.mu.Unlock()
		if sess != nil {
			ts.Endpoint, _ = sess.attachment(n)
		}
		ts.State = s.TunnelState(n)
		cs.Tunnels = append(cs.Tunnels, ts)
	}
	if cs.Tunnels == nil {
		cs.Tunnels = []TunnelStatus{}
	}
	return cs, true
}
