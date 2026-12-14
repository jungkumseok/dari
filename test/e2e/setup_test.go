package e2e

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/store"
)

// answer replies to one prompt of an interactive command.
type answer struct {
	prompt string
	reply  func(out string) string
}

func say(s string) func(string) string { return func(string) string { return s } }

// totpReply answers with a code for the secret that the command printed.
func totpReply(out string) string {
	_, rest, _ := strings.Cut(out, "Or enter this secret by hand: ")
	secret, _, _ := strings.Cut(rest, "\n")
	code, _ := admin.TOTPCode(strings.TrimSpace(secret), time.Now())
	return code
}

// adminAnswers creates an admin account.
func adminAnswers(password string) []answer {
	return []answer{
		{"Admin password", say(password)},
		{"The same password again", say(password)},
		{"Enter the code your app shows", totpReply},
	}
}

// runInteractive runs a command, answering its prompts in order, and
// returns everything it printed.
func runInteractive(t *testing.T, bin string, args []string, answers []answer) (string, error) {
	t.Helper()
	return runInteractiveCmd(t, exec.Command(bin, args...), answers)
}

func runInteractiveCmd(t *testing.T, cmd *exec.Cmd, answers []answer) (string, error) {
	t.Helper()
	stdin, _ := cmd.StdinPipe()
	out := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	pos := 0
	for _, a := range answers {
		deadline := time.Now().Add(30 * time.Second)
		for {
			s := out.String()
			if i := strings.Index(s[pos:], a.prompt); i >= 0 {
				pos += i + len(a.prompt)
				io.WriteString(stdin, a.reply(s)+"\n")
				break
			}
			select {
			case err := <-done:
				return out.String(), fmt.Errorf("exited before %q: %v", a.prompt, err)
			default:
			}
			if time.Now().After(deadline) {
				cmd.Process.Kill()
				t.Fatalf("no prompt %q:\n%s", a.prompt, out.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	stdin.Close()
	select {
	case err := <-done:
		return out.String(), err
	case <-time.After(60 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("still running:\n%s", out.String())
	}
	return "", nil
}

// server setup, run twice: the second run leaves the same settings and the
// same admin account. The first prints the DNS records that are missing.
func TestServerSetup(t *testing.T) {
	t.Parallel()
	bin := dariBin(t)
	root := t.TempDir()
	d := startDNS(t, domain)
	d.setMissing(domain, true)
	d.setMissing("*."+domain, true)
	https := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	http := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	tcp := freePort(t)
	args := []string{"server", "setup", "--root-dir", root, "--domain", "Tunnel.Example.com.", "--email", "admin@example.org",
		"--tcp-ports", fmt.Sprintf("%d-%d", tcp, tcp+4), "--public-https", https, "--https-addr", https, "--http-addr", http, "--dns-server", d.addr}

	// The admin turns on Let's Encrypt's staging service before the first
	// run, in a file of its own.
	os.MkdirAll(filepath.Join(root, "etc/dari"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/dari/server.toml"), []byte("acme_staging = true\n"), 0o644)
	out, err := runInteractive(t, bin, args, adminAnswers("correct horse battery"))
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Warning: " + domain + " and *." + domain + " don't resolve yet",
		"  A    " + domain + "     ",
		"  A    *." + domain + "   ",
		"Admin web app: https://" + domain,
		fmt.Sprintf("Open these TCP ports in your VPS provider's firewall: 80 and 443, and %d-%d for TCP tunnels.", tcp, tcp+4),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("setup didn't print %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Nginx") {
		t.Errorf("standalone setup mentions Nginx:\n%s", out)
	}
	settings := filepath.Join(root, "etc/dari/server.toml")
	first, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	wantSettings := fmt.Sprintf(`domain = %q
email = "admin@example.org"   # optional, sent to Let's Encrypt
acme_staging = true
tcp_ports = "%d-%d"   # public ports for TCP tunnels, "" for none

[listen]
https = %q
http = %q
proxy_protocol = false
`, domain, tcp, tcp+4, https, http)
	if !strings.Contains(string(first), wantSettings) {
		t.Fatalf("server.toml:\n%s\nwant it to contain:\n%s", first, wantSettings)
	}
	if fi, _ := os.Stat(settings); fi.Mode().Perm() != 0o644 {
		t.Fatalf("server.toml has mode %v", fi.Mode().Perm())
	}
	adminFile := filepath.Join(root, "var/lib/dari-server/admin.json")
	acct, err := os.ReadFile(adminFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Dir(adminFile)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("the state folder has mode %v", fi.Mode().Perm())
	}

	// The records exist now. A second run asks nothing, keeps the account
	// and changes no setting.
	d.setMissing(domain, false)
	d.setMissing("*."+domain, false)
	staged := first
	out, err = runInteractive(t, bin, args, nil)
	if err != nil {
		t.Fatalf("second setup: %v\n%s", err, out)
	}
	if !strings.Contains(out, "The admin account already exists") || strings.Contains(out, "Warning") {
		t.Fatalf("second setup:\n%s", out)
	}
	if !strings.Contains(out, "DNS: "+domain+" and the names under it point to 127.0.0.1.") {
		t.Fatalf("second setup didn't confirm DNS:\n%s", out)
	}
	second, _ := os.ReadFile(settings)
	if !bytes.Equal(second, staged) {
		t.Fatalf("the second run changed server.toml:\n%s\nfrom:\n%s", second, staged)
	}
	if acct2, _ := os.ReadFile(adminFile); !bytes.Equal(acct, acct2) {
		t.Fatal("the second run changed the admin account")
	}

	// The server that setup configured gets its certificates and lets the
	// admin sign in.
	lockACME(t)
	peb := startPebble(t, portNum(t, http), portNum(t, https), d.addr)
	logs := startServerRun(t, bin, root, peb)
	waitFor(t, 30*time.Second, "server status shows no certificate problems", func() bool {
		st := serverStatus(bin, root)
		return strings.Contains(st, "No clients yet") && !strings.Contains(st, "Certificates:")
	})
	signInWith(t, https, peb.roots, "correct horse battery", secretOf(t, root))

	// Setup again while dari holds the port goes through.
	out, err = runInteractive(t, bin, args, nil)
	if err != nil || !strings.Contains(out, "The dari server is running") {
		t.Fatalf("setup while the server runs: %v\n%s\nserver logs:\n%s", err, out, logs.String())
	}

	// --listen is only for running behind Nginx.
	out, err = runInteractive(t, bin, append(args, "--listen", "127.0.0.1:8444"), nil)
	if err == nil || !strings.Contains(out, "--listen is for running behind Nginx") {
		t.Fatalf("standalone setup with --listen: %v\n%s", err, out)
	}

	// Another program on the port stops setup, and is named.
	ln := listenLocal(t)
	blocked := append([]string{}, args...)
	blocked[len(blocked)-7] = ln.Addr().String() // --public-https
	out, err = runInteractive(t, bin, blocked, nil)
	ln.Close() // also keeps the listener from being collected before this
	if err == nil || !strings.Contains(out, "is in use by e2e.test (process ") {
		t.Fatalf("setup with the port held: %v\n%s", err, out)
	}
}

// startServerRun runs dari server run, with certificates from Pebble.
func startServerRun(t *testing.T, bin, root string, peb *pebble) *syncBuffer {
	t.Helper()
	logs := &syncBuffer{}
	cmd := exec.Command(bin, "server", "run", "--root-dir", root, "--acme-ca", peb.url, "--acme-roots", peb.rootsFile, "--debug")
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		if t.Failed() || verbose() {
			t.Logf("server logs:\n%s", logs.String())
		}
	})
	return logs
}

func serverStatus(bin, root string) string {
	out, _ := exec.Command(bin, "server", "status", "--root-dir", root).CombinedOutput()
	return string(out)
}

// secretOf reads the admin's TOTP secret from the state folder.
func secretOf(t *testing.T, root string) string {
	a, ok, err := store.ReadAdmin(filepath.Join(root, "var/lib/dari-server"))
	if err != nil || !ok {
		t.Fatalf("reading admin.json: %v", err)
	}
	return a.TOTPSecret
}

// signInWith signs in to the admin web app at addr, trusting roots.
func signInWith(t *testing.T, addr string, roots *x509.CertPool, password, secret string) {
	t.Helper()
	c := (&harness{front: addr}).httpClient(false, roots)
	c.Jar, _ = cookiejar.New(nil)
	code, _ := admin.TOTPCode(secret, time.Now().Add(30*time.Second))
	resp, err := c.PostForm(adminURL+"/signin", url.Values{"password": {password}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "<h1>Overview</h1>") {
		t.Fatalf("signing in: %d %s", resp.StatusCode, pageError(string(body)))
	}
}
