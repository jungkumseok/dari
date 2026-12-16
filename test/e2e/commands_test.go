package e2e

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// cli runs the dari binary as the client machine would, with every file
// under one folder.
type cli struct {
	t       *testing.T
	s       *storeServer
	servers map[string]*storeServer // by domain, s among them
	bin     string
	root    string
	outputs *syncBuffer // everything the commands printed
	svc     *exec.Cmd   // the running client service, if any
	svcLog  *syncBuffer
}

func newCLI(t *testing.T, s *storeServer) *cli {
	c := &cli{t: t, s: s, servers: map[string]*storeServer{}, bin: dariBin(t), root: t.TempDir(), outputs: &syncBuffer{}, svcLog: &syncBuffer{}}
	c.addServer(s)
	t.Cleanup(c.stopService)
	return c
}

// addServer makes another server joinable, by its domain.
func (c *cli) addServer(s *storeServer) { c.servers[cmp.Or(s.domain, domain)] = s }

// caFile writes a server's certificate authority for join --ca-file.
func (c *cli) caFile(s *storeServer) string {
	f := filepath.Join(c.t.TempDir(), "ca.pem")
	os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ca.cert.Raw}), 0o600)
	return f
}

// run runs one command and returns what it printed. join trusts the
// server's certificate authority and dials it, as DNS would.
func (c *cli) run(args ...string) (string, error) {
	c.t.Helper()
	args = append(args, "--root-dir", c.root)
	if s := c.servers[args[1]]; args[0] == "join" && s != nil {
		args = append(args, "--ca-file", c.caFile(s), "--dial", s.addr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, c.bin, args...).CombinedOutput()
	fmt.Fprintf(c.outputs, "$ dari %s\n%s", strings.Join(args, " "), out)
	return string(out), err
}

func (c *cli) mustRun(args ...string) string {
	c.t.Helper()
	out, err := c.run(args...)
	if err != nil {
		c.t.Fatalf("dari %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (c *cli) startService(args ...string) {
	c.t.Helper()
	cmd := exec.Command(c.bin, append([]string{"client", "run", "--root-dir", c.root}, args...)...)
	cmd.Stdout = c.svcLog
	cmd.Stderr = c.svcLog
	if err := cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	c.svc = cmd
}

func (c *cli) stopService() {
	if c.svc == nil {
		return
	}
	c.svc.Process.Signal(syscall.SIGTERM)
	c.svc.Wait()
	c.svc = nil
}

func (c *cli) list() string {
	out, _ := c.run("list")
	return out
}

func mustContain(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Fatalf("%s: output doesn't contain %q:\n%s", what, w, got)
		}
	}
}

// The step 2 commands, run as a person would on the client machine.
func TestCommands(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	rec, code, err := s.srv.CreateClient("thinkpad", []server.TunnelSpec{
		{Name: "app1", Kind: proto.KindWeb},
		{Name: "app2", Kind: proto.KindPassthrough},
		{Name: "ssh1", Kind: proto.KindTCP, Port: s.ports.Min},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := newCLI(t, s)
	if os.Getenv("DARI_E2E_VERBOSE") == "1" {
		t.Cleanup(func() { t.Logf("command output:\n%s\nclient service log:\n%s", c.outputs, c.svcLog) })
	}

	t.Log("commands need the service")
	out, err := c.run("list")
	if err == nil {
		t.Fatal("list succeeded with no service running")
	}
	mustContain(t, "list without a service", out, "The dari client isn't running. Start it with: sudo systemctl start dari-client")

	t.Log("join")
	out, err = c.run("join", domain, "not-a-code")
	if err == nil {
		t.Fatal("join accepted a malformed code")
	}
	mustContain(t, "join with a malformed code", out, "That isn't a dari join code.")
	out = c.mustRun("join", domain, code)
	mustContain(t, "join", out,
		"✓ Joined tunnel.example.com as \"thinkpad\"",
		"  Your tunnels:\n"+
			"    app1   web           no app attached\n"+
			"    app2   passthrough   no app attached\n"+
			"    ssh1   tcp           no app attached\n",
		"Attach an app with: dari attach NAME PORT")
	out, err = c.run("join", domain, code)
	if err == nil {
		t.Fatal("a second join succeeded")
	}
	mustContain(t, "joining twice", out, "This machine has already joined tunnel.example.com. To join it again, run: sudo dari leave tunnel.example.com")

	c.startService()
	waitFor(t, 15*time.Second, "the service connects", func() bool { return strings.HasPrefix(c.list(), "tunnel.example.com: connected as \"thinkpad\"") })
	if info, err := os.Stat(filepath.Join(c.root, "run/dari-client/control.sock")); err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("control socket: %v, mode %v; want 0660 for root and the dari group", err, info.Mode().Perm())
	}

	t.Log("attach a tunnel that isn't assigned")
	out, err = c.run("attach", "app9", "8080")
	if err == nil {
		t.Fatal("attached a tunnel that isn't assigned")
	}
	mustContain(t, "attach app9", out, `"app9" isn't assigned to this client. Assigned: app1, app2, ssh1. Ask the admin to add it.`)

	t.Log("an app that starts before attach")
	web := startWebApp(t, "app1")
	webEP := endpointOf(web)
	out = c.mustRun("attach", "app1", webEP)
	mustContain(t, "attach app1", out, "✓ https://app1.tunnel.example.com → "+webEP+"   live")
	waitFor(t, 5*time.Second, "app1 is live", func() bool { return s.srv.TunnelState("app1") == server.StateLive })
	visitor := (&harness{front: s.addr}).httpClient(false, s.ca.pool)
	if resp, body := get(t, visitor, "https://app1."+domain+"/"); resp.StatusCode != 200 || !strings.HasPrefix(body, "hello from app1") {
		t.Fatalf("visiting app1: %d %q", resp.StatusCode, body)
	}

	t.Log("an app that starts after attach")
	tcpPort := freePort(t)
	tcpEP := fmt.Sprintf("127.0.0.1:%d", tcpPort)
	out = c.mustRun("attach", "ssh1", fmt.Sprint(tcpPort))
	mustContain(t, "attach ssh1 before its app", out,
		fmt.Sprintf("✓ ssh1.tunnel.example.com:%d → %s   waiting for an app on this port", s.ports.Min, tcpEP),
		fmt.Sprintf("Nothing is listening on %s yet. The tunnel goes live when your app starts.", tcpEP))
	ln, err := net.Listen("tcp", tcpEP)
	if err != nil {
		t.Fatalf("the app can't start on its endpoint's port after attach: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	waitFor(t, 10*time.Second, "ssh1 goes live after its app starts", func() bool { return s.srv.TunnelState("ssh1") == server.StateLive })
	pub, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.ports.Min), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pub.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(pub, "ping\n")
	if line, _ := bufio.NewReader(pub).ReadString('\n'); line != "ping\n" {
		t.Fatalf("through ssh1: %q", line)
	}
	pub.Close()

	out = c.list()
	mustContain(t, "list while connected", out,
		"tunnel.example.com: connected as \"thinkpad\"\n",
		"app1   web",
		"https://app1.tunnel.example.com → "+webEP,
		"app2   passthrough   https://app2.tunnel.example.com",
		"no app attached",
		fmt.Sprintf("ssh1.tunnel.example.com:%d → %s", s.ports.Min, tcpEP))

	t.Log("the client service holds no listening network port")
	if socks, err := networkSockets(c.svc.Process.Pid); err != nil {
		t.Fatal(err)
	} else if len(socks) > 0 {
		t.Fatalf("the client service holds listening or bound sockets: %v", socks)
	}
	if socks, _ := networkSockets(os.Getpid()); len(socks) == 0 {
		t.Fatal("the socket check sees nothing in this test process, which holds listeners: the check is broken")
	}

	t.Log("attach, detach and list while offline")
	s.stop()
	waitFor(t, 30*time.Second, "the service notices the server is gone", func() bool {
		return strings.HasPrefix(c.list(), "tunnel.example.com: not connected.")
	})
	passEP := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	out = c.mustRun("attach", "app2", passEP)
	mustContain(t, "attach while offline", out, "✓ https://app2.tunnel.example.com → "+passEP, "It claims the tunnel when it reconnects.")
	out, err = c.run("attach", "app9", "80")
	if err == nil {
		t.Fatal("attached an unassigned tunnel while offline")
	}
	mustContain(t, "attach app9 while offline", out, `"app9" isn't assigned to this client.`)
	c.mustRun("detach", "app1")
	out = c.list()
	mustContain(t, "list while offline", out, "tunnel.example.com: not connected.", "The client keeps trying.", "https://app2.tunnel.example.com → "+passEP)
	if strings.Contains(out, "→ "+webEP) {
		t.Fatalf("app1 still shows its endpoint after detach:\n%s", out)
	}

	s.start()
	waitFor(t, 40*time.Second, "the service reconnects and claims app2", func() bool { return s.srv.TunnelState("app2") == server.StateWaiting })
	if st := s.srv.TunnelState("app1"); st != server.StateNoApp {
		t.Fatalf("app1 after an offline detach: %s, want no_app", st)
	}

	t.Log("detach while connected")
	c.mustRun("detach", "ssh1")
	waitFor(t, 5*time.Second, "server sees the detach", func() bool { return s.srv.TunnelState("ssh1") == server.StateNoApp })
	out, err = c.run("detach", "ssh1")
	if err == nil {
		t.Fatal("detached a tunnel with no app")
	}
	mustContain(t, "detach twice", out, `"ssh1" has no app attached`)

	t.Log("endpoints survive a service restart")
	c.stopService()
	c.startService()
	waitFor(t, 15*time.Second, "the service reconnects", func() bool { return strings.HasPrefix(c.list(), "tunnel.example.com: connected") })
	mustContain(t, "list after a service restart", c.list(), "https://app2.tunnel.example.com → "+passEP)

	t.Log("no private key or join code in the server's files or any log")
	id, _, err := store.ReadIdentity(filepath.Join(c.root, "var/lib/dari-client/servers/tunnel.example.com/identity.json"))
	if err != nil || id == nil {
		t.Fatalf("reading identity.json: %v", err)
	}
	code2, _ := s.srv.IssueJoinCode(rec.ID, 0) // a code that is still waiting
	c.stopService()
	secrets := map[string]string{
		"join code":                  code,
		"join code's secret":         code[strings.LastIndex(code, "_")+1:],
		"pending join code":          code2,
		"private key (base64)":       base64.StdEncoding.EncodeToString(id.PrivateKey),
		"private key seed (base64)":  base64.StdEncoding.EncodeToString(id.PrivateKey[:32]),
		"private key seed (hex)":     hex.EncodeToString(id.PrivateKey[:32]),
		"private key (raw seed)":     string(id.PrivateKey[:32]),
		"private key (raw, url b64)": base64.RawURLEncoding.EncodeToString(id.PrivateKey[:32]),
	}
	places := map[string]string{
		"server log":         s.logs.String(),
		"client service log": c.svcLog.String(),
		// The commands' own output, without the command lines that carry
		// the code as an argument.
		"command output": dropCommandLines(c.outputs.String()),
	}
	filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			places["server file "+strings.TrimPrefix(p, s.dir)] = string(b)
		}
		return nil
	})
	for what, secret := range secrets {
		for where, text := range places {
			if strings.Contains(text, secret) {
				t.Errorf("the %s appears in the %s", what, where)
			}
		}
	}

	t.Log("leave")
	out = c.mustRun("leave")
	mustContain(t, "leave", out, "✓ This machine has left tunnel.example.com. Its key is deleted and the client service is stopped.")
	if _, err := os.Stat(filepath.Join(c.root, "var/lib/dari-client/servers/tunnel.example.com")); !os.IsNotExist(err) {
		t.Fatal("the server's folder is still there after leave")
	}
	out, err = c.run("leave")
	if err == nil {
		t.Fatal("leave succeeded twice")
	}
	mustContain(t, "leave twice", out, "This machine hasn't joined a server.")
	// After leaving, the machine can join again with a new code, and its
	// tunnels are still assigned.
	out = c.mustRun("join", domain, code2)
	mustContain(t, "joining again", out, "✓ Joined tunnel.example.com as \"thinkpad\"", "app1   web")
}

func dropCommandLines(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(line, "$ dari ") {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// networkSockets lists the TCP sockets a process holds that are listening,
// and the UDP sockets it holds at all, from /proc.
func networkSockets(pid int) ([]string, error) {
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, err
	}
	inodes := make(map[string]bool)
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	var found []string
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, table))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || !inodes[f[9]] {
				continue
			}
			listening := f[3] == "0A" // TCP_LISTEN
			if strings.HasPrefix(table, "udp") || listening {
				found = append(found, table+" "+f[1])
			}
		}
	}
	return found, nil
}
