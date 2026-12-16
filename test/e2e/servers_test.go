package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

const workDomain = "work.example.org"

// connects counts the service's log lines for connections to a server.
func (c *cli) connects(server string) int {
	return strings.Count(c.svcLog.String(), `msg="connected to the server" server=`+server+"\n")
}

// visit fetches a web tunnel through a server's front door.
func visit(t *testing.T, s *storeServer, host string) string {
	t.Helper()
	_, body := get(t, (&harness{front: s.addr}).httpClient(false, s.ca.pool), "https://"+host+"/")
	return body
}

// One machine joins two servers, each with a tunnel named app1.
func TestSeveralServers(t *testing.T) {
	t.Parallel()
	home := newStoreServer(t)
	work := newStoreServerWith(t, func(s *storeServer) { s.domain = workDomain })
	_, homeCode, err := home.srv.CreateClient("laptop", []server.TunnelSpec{
		{Name: "app1", Kind: proto.KindWeb},
		{Name: "echo", Kind: proto.KindTCP, Port: home.ports.Min},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, workCode, err := work.srv.CreateClient("work-laptop", []server.TunnelSpec{
		{Name: "app1", Kind: proto.KindWeb},
		{Name: "files", Kind: proto.KindTCP, Port: work.ports.Min},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := newCLI(t, home)
	c.addServer(work)
	if os.Getenv("DARI_E2E_VERBOSE") == "1" {
		t.Cleanup(func() { t.Logf("command output:\n%s\nclient service log:\n%s", c.outputs, c.svcLog) })
	}

	t.Log("join one server, start the service, then join another")
	c.mustRun("join", domain, homeCode)
	c.startService()
	waitFor(t, 15*time.Second, "the service connects to the first server", func() bool { return c.connects(domain) == 1 })
	out := c.mustRun("join", workDomain, workCode)
	mustContain(t, "joining a second server", out, `✓ Joined work.example.org as "work-laptop"`, "The dari client service is connecting to it too.")
	waitFor(t, 15*time.Second, "the service connects to the second server", func() bool { return c.connects(workDomain) == 1 })
	if n := c.connects(domain); n != 1 {
		t.Fatalf("joining a second server reconnected to the first: %d connections", n)
	}
	out, err = c.run("join", domain, homeCode)
	if err == nil {
		t.Fatal("joined the same server twice")
	}
	mustContain(t, "joining a server twice", out, "This machine has already joined tunnel.example.com. To join it again, run: sudo dari leave tunnel.example.com")

	t.Log("a name on both servers needs --server")
	homeApp, workApp := startWebApp(t, "the home app"), startWebApp(t, "the work app")
	out, err = c.run("attach", "app1", endpointOf(homeApp))
	if err == nil {
		t.Fatal("attached app1 without saying which server")
	}
	mustContain(t, "attach app1 without --server", out, `"app1" is a tunnel on tunnel.example.com and work.example.org. Say which with --server.`)
	out = c.mustRun("attach", "app1", endpointOf(homeApp), "--server", domain)
	mustContain(t, "attach on the first server", out, "✓ https://app1.tunnel.example.com → "+endpointOf(homeApp)+"   live")
	out = c.mustRun("attach", "app1", endpointOf(workApp), "--server", "WORK.example.org:443")
	mustContain(t, "attach on the second server", out, "✓ https://app1.work.example.org → "+endpointOf(workApp)+"   live")
	waitFor(t, 5*time.Second, "both app1 tunnels are live", func() bool {
		return home.srv.TunnelState("app1") == server.StateLive && work.srv.TunnelState("app1") == server.StateLive
	})
	if body := visit(t, home, "app1."+domain); !strings.HasPrefix(body, "hello from the home app") {
		t.Fatalf("app1 on the first server: %q", body)
	}
	if body := visit(t, work, "app1."+workDomain); !strings.HasPrefix(body, "hello from the work app") {
		t.Fatalf("app1 on the second server: %q", body)
	}

	t.Log("a name on one server needs no --server")
	files := echoApp(t)
	c.mustRun("attach", "files", files)
	waitFor(t, 5*time.Second, "files is live", func() bool { return work.srv.TunnelState("files") == server.StateLive })
	stream, r := openEcho(t, work.ports.Min)

	t.Log("errors")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"attach", "app9", "80"}, `"app9" isn't assigned to this machine. Assigned: app1 and echo on tunnel.example.com, app1 and files on work.example.org. Ask the admin to add it.`},
		{[]string{"attach", "app1", "80", "--server", "example.net"}, "This machine hasn't joined example.net. It has joined: tunnel.example.com, work.example.org."},
		{[]string{"list", "--server", "example.net"}, "This machine hasn't joined example.net."},
		{[]string{"leave", "example.net"}, "This machine hasn't joined example.net. It has joined: tunnel.example.com, work.example.org."},
		{[]string{"leave"}, "This machine has joined tunnel.example.com and work.example.org. Say which to leave: sudo dari leave SERVER"},
	} {
		out, err := c.run(tc.args...)
		if err == nil {
			t.Fatalf("dari %s succeeded:\n%s", strings.Join(tc.args, " "), out)
		}
		mustContain(t, "dari "+strings.Join(tc.args, " "), out, tc.want)
	}

	t.Log("list")
	out = c.list()
	mustContain(t, "list", out,
		"tunnel.example.com: connected as \"laptop\"\n",
		"https://app1.tunnel.example.com → "+endpointOf(homeApp),
		"work.example.org: connected as \"work-laptop\"\n",
		"https://app1.work.example.org → "+endpointOf(workApp))
	if strings.Index(out, "tunnel.example.com:") > strings.Index(out, "work.example.org:") {
		t.Fatalf("list doesn't sort servers by name:\n%s", out)
	}
	out = c.mustRun("list", "--server", workDomain)
	if strings.Contains(out, "tunnel.example.com") || !strings.Contains(out, "work.example.org: connected") {
		t.Fatalf("list --server work.example.org:\n%s", out)
	}

	t.Log("cutting one server's connection leaves the other's streams open")
	home.stop()
	waitFor(t, 30*time.Second, "the service notices the first server is gone", func() bool {
		return strings.HasPrefix(c.list(), "tunnel.example.com: not connected.")
	})
	checkEcho(t, stream, r)
	mustContain(t, "list with one server down", c.list(), "work.example.org: connected")
	home.start()
	waitFor(t, 40*time.Second, "the service reconnects to the first server", func() bool { return c.connects(domain) == 2 })

	t.Log("leaving one server keeps the other connected")
	out = c.mustRun("leave", domain)
	mustContain(t, "leave tunnel.example.com", out, "✓ This machine has left tunnel.example.com. Its key is deleted. The connection to work.example.org stays up.")
	if _, err := os.Stat(filepath.Join(c.root, "var/lib/dari-client/servers", domain)); !os.IsNotExist(err) {
		t.Fatal("the server's folder is still there after leave")
	}
	waitFor(t, 10*time.Second, "the first server sees the client go", func() bool { return home.srv.TunnelState("app1") == server.StateOffline })
	checkEcho(t, stream, r)
	if n := c.connects(workDomain); n != 1 {
		t.Fatalf("the second server's connection dropped: %d connections", n)
	}
	out = c.list()
	if strings.Contains(out, "tunnel.example.com") || !strings.HasPrefix(out, "work.example.org: connected") {
		t.Fatalf("list after leaving the first server:\n%s", out)
	}
	if body := visit(t, work, "app1."+workDomain); !strings.HasPrefix(body, "hello from the work app") {
		t.Fatalf("app1 on the second server after leaving the first: %q", body)
	}

	t.Log("leave without SERVER, with one server left")
	out = c.mustRun("leave")
	mustContain(t, "leave the last server", out, "✓ This machine has left work.example.org. Its key is deleted and the client service is stopped.")
	mustContain(t, "list after leaving every server", c.list(), "This machine hasn't joined a server.")
}

// A version 0.1 client's files move into servers/SERVER/ at the first
// start, and the client signs in with the same key, needing no join code.
func TestClientUpgradeFromV01(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	rec, code, err := s.srv.CreateClient("old-laptop", []server.TunnelSpec{{Name: "app1", Kind: proto.KindWeb}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := newCLI(t, s)
	if os.Getenv("DARI_E2E_VERBOSE") == "1" {
		t.Cleanup(func() { t.Logf("command output:\n%s\nclient service log:\n%s", c.outputs, c.svcLog) })
	}
	c.mustRun("join", domain, code)
	c.startService()
	waitFor(t, 15*time.Second, "the service connects", func() bool { return c.connects(domain) == 1 })
	app := startWebApp(t, "app1")
	c.mustRun("attach", "app1", endpointOf(app))
	waitFor(t, 5*time.Second, "app1 is live", func() bool { return s.srv.TunnelState("app1") == server.StateLive })
	c.stopService()

	state := filepath.Join(c.root, "var/lib/dari-client")
	dir := filepath.Join(state, "servers", domain)
	id, _, err := store.ReadIdentity(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Version 0.1's files: identity.json had no certificate authority,
	// which client run took with --ca-file. The dial address stays, as
	// tests need it.
	legacy := func(moveTunnels bool) {
		t.Helper()
		v01 := *id
		v01.CA = ""
		b, _ := json.Marshal(v01)
		if err := os.WriteFile(filepath.Join(state, "identity.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(dir, "identity.json"))
		if moveTunnels {
			if err := os.Rename(filepath.Join(dir, "tunnels.json"), filepath.Join(state, "tunnels.json")); err != nil {
				t.Fatal(err)
			}
			os.RemoveAll(filepath.Join(state, "servers"))
		}
	}
	check := func(when string) {
		t.Helper()
		c.startService("--ca-file", c.caFile(s))
		waitFor(t, 15*time.Second, when+": the client signs in", func() bool {
			return strings.HasPrefix(c.list(), "tunnel.example.com: connected as \"old-laptop\"")
		})
		mustContain(t, when+": list", c.list(), "https://app1.tunnel.example.com → "+endpointOf(app))
		waitFor(t, 10*time.Second, when+": app1 is live", func() bool { return s.srv.TunnelState("app1") == server.StateLive })
		for _, f := range []string{"identity.json", "tunnels.json"} {
			if _, err := os.Stat(filepath.Join(state, f)); !os.IsNotExist(err) {
				t.Fatalf("%s: %s is still in the old place", when, f)
			}
		}
		moved, ok, err := store.ReadIdentity(filepath.Join(dir, "identity.json"))
		if err != nil || !ok {
			t.Fatalf("%s: the moved identity.json: %v", when, err)
		}
		if moved.ClientID != rec.ID || string(moved.PrivateKey) != string(id.PrivateKey) || moved.CA != id.CA {
			t.Fatalf("%s: the moved identity.json differs from the old one", when)
		}
		c.stopService()
	}

	t.Log("a version 0.1 folder")
	legacy(true)
	check("after the move")

	t.Log("a folder where only tunnels.json moved")
	legacy(false)
	check("after completing the move")
}
