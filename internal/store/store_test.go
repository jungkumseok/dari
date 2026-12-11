package store

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
)

func TestRoundTrip(t *testing.T) {
	s, err := OpenServer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	c := Client{ID: "k7f2q9", Label: "thinkpad", PublicKey: []byte("0123456789abcdef0123456789abcdef"), LastSeen: now}
	tn := Tunnel{Name: "app1", ClientID: c.ID, Kind: proto.KindWeb, Created: now}
	if err := s.PutClient(c); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTunnel(tn); err != nil {
		t.Fatal(err)
	}
	clients, tunnels, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(clients) != 1 || clients[0].Label != "thinkpad" || !clients[0].LastSeen.Equal(now) || string(clients[0].PublicKey) != string(c.PublicKey) {
		t.Fatalf("clients: %+v", clients)
	}
	if len(tunnels) != 1 || tunnels[0] != tn {
		t.Fatalf("tunnels: %+v", tunnels)
	}
	info, _ := os.Stat(s.clientPath(c.ID))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("client file mode %v, want 0600", info.Mode().Perm())
	}
}

// At start, a tunnel whose client no longer exists is removed, and so are
// temporary files left by a crash.
func TestLoadCleansUp(t *testing.T) {
	s, _ := OpenServer(t.TempDir())
	s.PutTunnel(Tunnel{Name: "orphan", ClientID: "gone00", Kind: proto.KindWeb})
	tmp := filepath.Join(s.dir, "clients", tempPrefix+"abc.json-123")
	os.WriteFile(tmp, []byte("{half"), 0o600)
	_, tunnels, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(tunnels) != 0 {
		t.Fatalf("orphan tunnel kept: %+v", tunnels)
	}
	if _, err := os.Stat(s.tunnelPath("orphan")); !os.IsNotExist(err) {
		t.Fatal("orphan tunnel file is still there")
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("temporary file is still there")
	}
}

func TestDeleteClientDeletesTunnelsFirst(t *testing.T) {
	s, _ := OpenServer(t.TempDir())
	s.PutClient(Client{ID: "abc123", Label: "x"})
	s.PutTunnel(Tunnel{Name: "app1", ClientID: "abc123", Kind: proto.KindWeb})
	if err := s.DeleteClient("abc123", []string{"app1"}); err != nil {
		t.Fatal(err)
	}
	clients, tunnels, _ := s.Load()
	if len(clients)+len(tunnels) != 0 {
		t.Fatalf("left behind: %v %v", clients, tunnels)
	}
}

// writerEnv makes this test binary a process that writes records forever.
const writerEnv = "DARI_STORE_CRASH_WRITER"

func TestCrashWriterHelper(t *testing.T) {
	dir := os.Getenv(writerEnv)
	if dir == "" {
		t.Skip("only runs as a helper process")
	}
	s, err := OpenServer(dir)
	if err != nil {
		os.Exit(2)
	}
	for i := 0; ; i++ {
		// Records of varying size, so a torn write would show.
		label := strings.Repeat(fmt.Sprintf("label-%d-", i), 1+i%200)
		s.PutClient(Client{ID: fmt.Sprintf("c%d", i%5), Label: label, LastSeen: time.Now()})
		s.PutTunnel(Tunnel{Name: fmt.Sprintf("t%d", i%5), ClientID: fmt.Sprintf("c%d", i%5), Kind: proto.KindTCP, Port: 20000 + i%100})
	}
}

// Killing the server during writes never corrupts a record.
func TestKillDuringWrites(t *testing.T) {
	dir := t.TempDir()
	for round := range 25 {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCrashWriterHelper$")
		cmd.Env = append(os.Environ(), writerEnv+"="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(20+rand.IntN(150)) * time.Millisecond)
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()

		s, err := OpenServer(dir)
		if err != nil {
			t.Fatal(err)
		}
		clients, tunnels, err := s.Load()
		if err != nil {
			t.Fatalf("round %d: after a kill: %v", round, err)
		}
		for _, c := range clients {
			if !strings.HasPrefix(c.Label, "label-") {
				t.Fatalf("round %d: client %s has label %.40q", round, c.ID, c.Label)
			}
		}
		_ = tunnels
	}
}

func TestActivityLog(t *testing.T) {
	dir := t.TempDir()
	l := OpenActivity(dir)
	now := time.Now().UTC()
	for i, age := range []time.Duration{100 * 24 * time.Hour, 91 * 24 * time.Hour, 89 * 24 * time.Hour, time.Hour} {
		if err := l.Append(Event{Time: now.Add(-age), Kind: "action", Detail: fmt.Sprint("event ", i)}); err != nil {
			t.Fatal(err)
		}
	}
	// A crash in the middle of a write leaves a torn last line.
	f, _ := os.OpenFile(filepath.Join(dir, "activity.log"), os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"time":"2026-`)
	f.Close()

	events, err := l.Read(0)
	if err != nil || len(events) != 4 || events[0].Detail != "event 3" {
		t.Fatalf("read: %v %+v", err, events)
	}
	if err := l.Prune(now); err != nil {
		t.Fatal(err)
	}
	events, _ = l.Read(0)
	if len(events) != 2 || events[0].Detail != "event 3" || events[1].Detail != "event 2" {
		t.Fatalf("after pruning: %+v", events)
	}
	if events, _ := l.Read(1); len(events) != 1 {
		t.Fatalf("limit: %d events", len(events))
	}
	info, _ := os.Stat(filepath.Join(dir, "activity.log"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}
