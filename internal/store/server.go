package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

// Client is one registered client: clients/ID.json.
type Client struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// PublicKey is empty until a machine joins.
	PublicKey []byte `json:"public_key,omitempty"`
	// JoinCodeHash is the SHA-256 of the current join code, kept until the
	// code is used or expires. The code itself is never stored.
	JoinCodeHash    []byte    `json:"join_code_hash,omitempty"`
	JoinCodeExpires time.Time `json:"join_code_expires,omitzero"`
	Disabled        bool      `json:"disabled"`
	LastSeen        time.Time `json:"last_seen,omitzero"`
}

// Tunnel is one assigned tunnel: tunnels/NAME.json. A file per name means
// two tunnels can't share a name.
type Tunnel struct {
	Name     string     `json:"name"`
	ClientID string     `json:"client_id"`
	Kind     proto.Kind `json:"type"`
	Port     int        `json:"port,omitempty"` // TCP tunnels only
	Disabled bool       `json:"disabled"`
	Created  time.Time  `json:"created"`
}

// Server is the server's state folder.
type Server struct {
	dir string
}

// OpenServer opens the state folder, creating its subfolders if needed.
func OpenServer(dir string) (*Server, error) {
	for _, sub := range []string{"clients", "tunnels"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	return &Server{dir: dir}, nil
}

// Dir returns the state folder.
func (s *Server) Dir() string { return s.dir }

func (s *Server) clientPath(id string) string {
	return filepath.Join(s.dir, "clients", id+".json")
}

func (s *Server) tunnelPath(name string) string {
	return filepath.Join(s.dir, "tunnels", name+".json")
}

// Load reads every record. It removes temporary files left by a crash, and
// tunnels whose client no longer exists.
func (s *Server) Load() ([]Client, []Tunnel, error) {
	var clients []Client
	var tunnels []Tunnel
	byID := make(map[string]bool)

	cdir := filepath.Join(s.dir, "clients")
	if err := removeTemps(cdir); err != nil {
		return nil, nil, err
	}
	names, err := jsonFiles(cdir)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range names {
		var c Client
		if err := ReadJSON(filepath.Join(cdir, n), &c); err != nil {
			return nil, nil, err
		}
		if c.ID+".json" != n || proto.CheckClientID(c.ID) != nil {
			return nil, nil, fmt.Errorf("%s holds client %q", filepath.Join(cdir, n), c.ID)
		}
		clients = append(clients, c)
		byID[c.ID] = true
	}

	tdir := filepath.Join(s.dir, "tunnels")
	if err := removeTemps(tdir); err != nil {
		return nil, nil, err
	}
	names, err = jsonFiles(tdir)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range names {
		var t Tunnel
		path := filepath.Join(tdir, n)
		if err := ReadJSON(path, &t); err != nil {
			return nil, nil, err
		}
		if t.Name+".json" != n {
			return nil, nil, fmt.Errorf("%s holds tunnel %q", path, t.Name)
		}
		if !byID[t.ClientID] {
			if err := Remove(path); err != nil {
				return nil, nil, err
			}
			continue
		}
		tunnels = append(tunnels, t)
	}
	return clients, tunnels, nil
}

// PutClient writes a client record.
func (s *Server) PutClient(c Client) error {
	if err := proto.CheckClientID(c.ID); err != nil {
		return err
	}
	return WriteJSON(s.clientPath(c.ID), c)
}

// DeleteClient deletes a client, after deleting its tunnels.
func (s *Server) DeleteClient(id string, tunnels []string) error {
	for _, name := range tunnels {
		if err := s.DeleteTunnel(name); err != nil {
			return err
		}
	}
	return Remove(s.clientPath(id))
}

// PutTunnel writes a tunnel record.
func (s *Server) PutTunnel(t Tunnel) error {
	if err := proto.CheckName(t.Name); err != nil {
		return err
	}
	return WriteJSON(s.tunnelPath(t.Name), t)
}

// DeleteTunnel deletes a tunnel record.
func (s *Server) DeleteTunnel(name string) error {
	if err := proto.CheckName(name); err != nil {
		return err
	}
	return Remove(s.tunnelPath(name))
}

func jsonFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}
