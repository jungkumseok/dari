package e2e

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/store"
)

// dari server run and dari server status, with the settings file, records
// created directly through the store, and a server killed and started again.
func TestServerCommands(t *testing.T) {
	t.Parallel()
	bin := dariBin(t)
	root := t.TempDir()
	ca := newCA(t, "dari test CA")
	leaf := ca.issue(t, domain, "*."+domain)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(root, "cert.pem"), filepath.Join(root, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	httpsAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	tcpPort := freePort(t)
	os.MkdirAll(filepath.Join(root, "etc/dari"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/dari/server.toml"), fmt.Appendf(nil, `domain = %q
tcp_ports = "%d-%d"

[listen]
https = %q
http = "127.0.0.1:%d"

[tls]
cert_file = %q
key_file = %q
`, domain, tcpPort, tcpPort, httpsAddr, freePort(t), certFile, keyFile), 0o644)

	// The admin web app comes in step 3, so the record is made here.
	db, err := store.OpenServer(filepath.Join(root, "var/lib/dari-server"))
	if err != nil {
		t.Fatal(err)
	}
	id := proto.NewClientID()
	code := proto.NewJoinCode(id)
	db.PutClient(store.Client{ID: id, Label: "laptop", JoinCodeHash: proto.HashJoinCode(code), JoinCodeExpires: time.Now().Add(proto.JoinCodeLifetime)})
	db.PutTunnel(store.Tunnel{Name: "blog", ClientID: id, Kind: proto.KindWeb, Created: time.Now()})
	db.PutTunnel(store.Tunnel{Name: "ssh", ClientID: id, Kind: proto.KindTCP, Port: tcpPort, Created: time.Now()})

	logs := &syncBuffer{}
	var srv *exec.Cmd
	start := func() {
		srv = exec.Command(bin, "server", "run", "--root-dir", root)
		srv.Stdout, srv.Stderr = logs, logs
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
	}
	status := func() string {
		out, _ := exec.Command(bin, "server", "status", "--root-dir", root).CombinedOutput()
		return string(out)
	}
	start()
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	waitFor(t, 15*time.Second, "server answers status", func() bool {
		return strings.Contains(status(), "laptop ("+id+"): hasn't joined yet")
	})

	// No admin account yet: the sign-in page says how to make one, and
	// reset-admin makes it through the running server.
	web := (&harness{front: httpsAddr}).httpClient(false, ca.pool)
	if _, body := get(t, web, adminURL+"/signin"); !strings.Contains(body, "There is no admin account yet. On the server, run: sudo dari server reset-admin") {
		t.Fatalf("the sign-in page without an account:\n%s", body)
	}
	secret := runResetAdmin(t, bin, root, "first admin password")
	signInReal(t, httpsAddr, ca, "first admin password", secret)

	c := newCLI(t, &storeServer{ca: ca, addr: httpsAddr})
	out := c.mustRun("join", domain, code)
	mustContain(t, "join", out, `✓ Joined tunnel.example.com as "laptop"`, "blog   web", "ssh    tcp")
	c.startService()
	waitFor(t, 15*time.Second, "status shows the client connected", func() bool {
		return strings.Contains(status(), "laptop ("+id+"): connected from 127.0.0.1")
	})
	st := status()
	mustContain(t, "server status", st, "  blog   web   https://blog.tunnel.example.com   no app attached",
		fmt.Sprintf("  ssh    tcp   ssh.tunnel.example.com:%d", tcpPort))

	// Kill the server without warning, then start it again.
	srv.Process.Signal(syscall.SIGKILL)
	srv.Wait()
	start()
	waitFor(t, 40*time.Second, "the client is back after the server was killed", func() bool {
		return strings.Contains(status(), "laptop ("+id+"): connected")
	})

	c.stopService()
	waitFor(t, 10*time.Second, "status shows the client offline", func() bool {
		return strings.Contains(status(), "laptop ("+id+"): offline, last seen ")
	})

	srv.Process.Signal(syscall.SIGTERM)
	if err := srv.Wait(); err != nil {
		t.Fatalf("server didn't stop cleanly: %v\n%s", err, logs)
	}
	out2, err := exec.Command(bin, "server", "status", "--root-dir", root).CombinedOutput()
	if err == nil || !strings.Contains(string(out2), "The dari server isn't running. Start it with: sudo systemctl start dari-server") {
		t.Fatalf("status with the server stopped: %v\n%s", err, out2)
	}
	if strings.Contains(logs.String(), code) || strings.Contains(c.svcLog.String(), code) {
		t.Fatal("the join code appears in a log")
	}

	// With the server stopped, reset-admin writes the account itself.
	secret2 := runResetAdmin(t, bin, root, "second admin password")
	acct, ok, err := store.ReadAdmin(filepath.Join(root, "var/lib/dari-server"))
	if err != nil || !ok || acct.TOTPSecret != secret2 || acct.TOTPSecret == secret {
		t.Fatalf("admin.json after reset-admin with the server stopped: %v %v", ok, err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "var/lib/dari-server/activity.log"))
	if n := strings.Count(string(b), "were reset on the server"); n != 2 {
		t.Fatalf("activity.log has %d resets, want 2:\n%s", n, b)
	}
	for _, f := range []string{"admin.json", "activity.log"} {
		if info, _ := os.Stat(filepath.Join(root, "var/lib/dari-server", f)); info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", f, info.Mode().Perm())
		}
	}
	for _, secretText := range []string{"first admin password", "second admin password"} {
		if strings.Contains(logs.String(), secretText) || strings.Contains(string(b), secretText) {
			t.Errorf("an admin password appears in a log")
		}
	}
	if os.Getenv("DARI_E2E_VERBOSE") == "1" {
		t.Logf("server status:\n%s\nserver log:\n%s", st, logs)
	}
}

// runResetAdmin runs dari server reset-admin as a person would: it types
// the password twice, reads the new secret, and types a code from it.
func runResetAdmin(t *testing.T, bin, root, password string) (secret string) {
	t.Helper()
	cmd := exec.Command(bin, "server", "reset-admin", "--root-dir", root)
	stdin, _ := cmd.StdinPipe()
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); pw.Close() }()
	fmt.Fprintf(stdin, "%s\n%s\n", password, password)
	var out strings.Builder
	r := bufio.NewReader(pr)
	for {
		line, err := r.ReadString('\n')
		out.WriteString(line)
		if _, s, ok := strings.Cut(line, "Or enter this secret by hand: "); ok {
			secret = strings.TrimSpace(s)
			break
		}
		if err != nil {
			t.Fatalf("reset-admin showed no secret:\n%s", out.String())
		}
	}
	code, _ := admin.TOTPCode(secret, time.Now())
	fmt.Fprintf(stdin, "%s\n", code)
	rest, _ := io.ReadAll(r)
	out.Write(rest)
	if err := <-done; err != nil {
		t.Fatalf("reset-admin: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "✓ The admin account is reset, and everyone is signed out.") {
		t.Fatalf("reset-admin:\n%s", out.String())
	}
	if strings.Contains(out.String(), password) {
		t.Fatal("reset-admin printed the password")
	}
	return secret
}

// signInReal signs in to a server running in its own process, on the real
// clock. The confirming code's step is used up, so it signs in with the
// next step's code, which the server also accepts.
func signInReal(t *testing.T, addr string, ca *testCA, password, secret string) {
	t.Helper()
	c := (&harness{front: addr}).httpClient(false, ca.pool)
	c.Jar, _ = cookiejar.New(nil)
	code, _ := admin.TOTPCode(secret, time.Now().Add(30*time.Second))
	form := url.Values{"password": {password}, "code": {code}}
	req, _ := http.NewRequest("POST", adminURL+"/signin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "<h1>Overview</h1>") {
		t.Fatalf("signing in after reset-admin: %d %s", resp.StatusCode, pageError(string(body)))
	}
}
