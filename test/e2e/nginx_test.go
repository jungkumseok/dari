package e2e

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// visitorIP is where test visitors come from, so that the address apps and
// logs see can be told apart from Nginx's own, 127.0.0.1.
const visitorIP = "127.0.0.2"

func visitorDialer() *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(visitorIP)}}
}

// nginx runs a real Nginx as this user, in a folder of its own.
type nginx struct {
	t      *testing.T
	dir    string
	cmd    *exec.Cmd
	module string // the line that loads the stream module, if it isn't built in
}

func startNginx(t *testing.T, conf string) *nginx {
	t.Helper()
	bin, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx isn't installed")
	}
	n := &nginx{t: t, dir: t.TempDir(), module: streamModule(t, bin)}
	os.MkdirAll(filepath.Join(n.dir, "logs"), 0o755)
	n.write(conf)
	n.cmd = exec.Command(bin, "-p", n.dir, "-c", filepath.Join(n.dir, "nginx.conf"), "-e", filepath.Join(n.dir, "logs/error.log"), "-g", "daemon off;")
	n.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if out, err := exec.Command(bin, "-t", "-p", n.dir, "-c", filepath.Join(n.dir, "nginx.conf"), "-e", filepath.Join(n.dir, "logs/error.log")).CombinedOutput(); err != nil {
		t.Fatalf("nginx -t: %v\n%s\n%s", err, out, conf)
	}
	if err := n.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		syscall.Kill(-n.cmd.Process.Pid, syscall.SIGKILL)
		n.cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(n.dir, "logs/error.log"))
			t.Logf("nginx error log:\n%s", b)
		}
	})
	return n
}

// streamModule returns the load_module line for Nginx's stream module, or
// "" when it is built in. nginx.org's packages build it in. Debian's and
// Ubuntu's ship it in libnginx-mod-stream, which their own nginx.conf loads,
// but this test's config is its own.
func streamModule(t *testing.T, bin string) string {
	out, err := exec.Command(bin, "-V").CombinedOutput()
	if err != nil {
		t.Fatalf("nginx -V: %v\n%s", err, out)
	}
	opts := strings.Fields(string(out))
	if !slices.Contains(opts, "--with-stream=dynamic") {
		if !slices.Contains(opts, "--with-stream") {
			t.Skip("nginx is built without the stream module")
		}
		return ""
	}
	dir := "/usr/lib/nginx/modules"
	for _, o := range opts {
		if p, ok := strings.CutPrefix(o, "--modules-path="); ok {
			dir = p
		}
	}
	so := filepath.Join(dir, "ngx_stream_module.so")
	if _, err := os.Stat(so); err != nil {
		t.Skipf("nginx's stream module isn't installed at %s (package libnginx-mod-stream)", so)
	}
	return fmt.Sprintf("load_module %s;\n", so)
}

func (n *nginx) write(conf string) {
	// At info level the log also has each stream session's end, which
	// shows where a failed connection went.
	full := fmt.Sprintf("%spid %s;\nerror_log %s info;\nevents {}\n%s", n.module, filepath.Join(n.dir, "nginx.pid"), filepath.Join(n.dir, "logs/error.log"), conf)
	if err := os.WriteFile(filepath.Join(n.dir, "nginx.conf"), []byte(full), 0o644); err != nil {
		n.t.Fatal(err)
	}
}

// reload checks a new config and has Nginx load it.
func (n *nginx) reload(conf string) {
	n.t.Helper()
	n.write(conf)
	if out, err := exec.Command(n.cmd.Path, "-t", "-p", n.dir, "-c", filepath.Join(n.dir, "nginx.conf"), "-e", filepath.Join(n.dir, "logs/error.log")).CombinedOutput(); err != nil {
		n.t.Fatalf("nginx -t: %v\n%s\n%s", err, out, conf)
	}
	n.cmd.Process.Signal(syscall.SIGHUP)
}

// writeCertFiles writes a certificate and key as PEM files.
func writeCertFiles(t *testing.T, dir string, c tls.Certificate) (string, string) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "site.pem"), filepath.Join(dir, "site.key")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	return cert, key
}

// Behind Nginx: setup offers Nginx mode, prints the config, and with that
// config in place every tunnel type works, the existing site still works,
// certificates come through Nginx, and apps and logs see the visitor's real
// address.
func TestNginxMode(t *testing.T) {
	t.Parallel()
	bin := dariBin(t)
	root := t.TempDir()
	d := startDNS(t, domain)
	pub := freePort(t)     // Nginx's port 443
	pubHTTP := freePort(t) // Nginx's port 80
	dariAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	existing := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	tcpPort := freePort(t)

	// Before: Nginx serves an existing site on port 443 itself.
	siteCA := newCA(t, "existing site CA")
	certFile, keyFile := writeCertFiles(t, t.TempDir(), siteCA.issue(t, "www.example.org"))
	site := func(listen string) string {
		return fmt.Sprintf(`server {
    %s
    server_name www.example.org;
    ssl_certificate %s;
    ssl_certificate_key %s;
    return 200 "existing site, visitor $remote_addr\n";
}
`, listen, certFile, keyFile)
	}
	ng := startNginx(t, fmt.Sprintf("http {\naccess_log off;\n%s}\n", site(fmt.Sprintf("listen 127.0.0.1:%d ssl;", pub))))
	existingSite := func() (string, error) {
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return visitorDialer().DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", pub))
			},
			TLSClientConfig: &tls.Config{RootCAs: siteCA.pool}, DisableKeepAlives: true,
		}}
		resp, err := hc.Get("https://www.example.org/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	waitFor(t, 10*time.Second, "the existing site answers", func() bool { _, err := existingSite(); return err == nil })

	// Setup sees Nginx on the port and offers Nginx mode. --listen must be
	// an address only this machine can reach.
	args := []string{"server", "setup", "--root-dir", root, "--domain", domain, "--tcp-ports", fmt.Sprintf("%d-%d", tcpPort, tcpPort),
		"--public-https", fmt.Sprintf("127.0.0.1:%d", pub), "--dns-server", d.addr}
	for _, bad := range []string{"0.0.0.0:8444", "192.0.2.1:8444", "localhost:8444", "127.0.0.1", "127.0.0.1:0"} {
		out, err := runInteractive(t, bin, append(args, "--listen", bad), nil)
		if err == nil || !strings.Contains(out, "isn't a loopback address with a port") {
			t.Fatalf("setup with --listen %s: %v\n%s", bad, err, out)
		}
	}
	out, err := runInteractive(t, bin, append(args, "--listen", dariAddr), append([]answer{{"Set dari up behind it? [Y/n]", say("")}}, adminAnswers("correct horse battery")...))
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	settingsFile := filepath.Join(root, "etc/dari/server.toml")
	settings, _ := os.ReadFile(settingsFile)
	if !strings.Contains(string(settings), fmt.Sprintf("https = %q\nhttp = \"\"\nproxy_protocol = true\n", dariAddr)) {
		t.Fatalf("server.toml in Nginx mode:\n%s", settings)
	}

	// Setup again without --listen keeps the address, and prints it in
	// the config again.
	again, err := runInteractive(t, bin, args, nil)
	if err != nil {
		t.Fatalf("second setup: %v\n%s", err, again)
	}
	if b, _ := os.ReadFile(settingsFile); string(b) != string(settings) {
		t.Fatalf("the second run changed server.toml:\n%s\nfrom:\n%s", b, settings)
	}
	if !strings.Contains(again, "  "+dariAddr+";  # dari") {
		t.Fatalf("second setup printed another address:\n%s", again)
	}

	// The printed config, with this test's ports in place of 443, 80 and
	// 9443, goes into Nginx as the admin would put it there.
	_, printed, ok := strings.Cut(out, "Add this to Nginx. dari doesn't edit Nginx files itself.\n\n")
	if !ok {
		t.Fatalf("setup printed no Nginx config:\n%s", out)
	}
	_, stream, _ := strings.Cut(printed, "# 1.")
	stream, siteLines, _ := strings.Cut(stream, "# 2.")
	siteLines, port80, _ := strings.Cut(siteLines, "# 3.")
	port80, _, _ = strings.Cut(port80, "All existing HTTPS sites")
	ports := strings.NewReplacer(
		"listen 443;", fmt.Sprintf("listen 127.0.0.1:%d;", pub),
		"listen [::]:443;", fmt.Sprintf("listen [::1]:%d;", pub),
		"listen 80;", fmt.Sprintf("listen 127.0.0.1:%d;", pubHTTP),
		"listen [::]:80;", fmt.Sprintf("listen [::1]:%d;", pubHTTP),
		"127.0.0.1:9443", existing,
	)
	body := func(s string) string {
		// Drop the rest of the heading line, and the comment lines.
		_, s, _ = strings.Cut(s, "\n")
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") && !strings.Contains(l, "(package libnginx-mod-stream") {
				keep = append(keep, l)
			}
		}
		return ports.Replace(strings.Join(keep, "\n"))
	}
	siteListen := strings.TrimSpace(body(siteLines))
	after := fmt.Sprintf("%s\nhttp {\naccess_log off;\n%s%s}\n", body(stream), site(siteListen), body(port80))
	ng.reload(after)
	waitFor(t, 10*time.Second, "the existing site answers through the stream block", func() bool {
		b, err := existingSite()
		return err == nil && strings.Contains(b, "visitor "+visitorIP)
	})

	// Records for a client, as the admin web app would make them.
	db, err := store.OpenServer(filepath.Join(root, "var/lib/dari-server"))
	if err != nil {
		t.Fatal(err)
	}
	id := proto.NewClientID()
	code := proto.NewJoinCode(id)
	db.PutClient(store.Client{ID: id, Label: "laptop", JoinCodeHash: proto.HashJoinCode(code), JoinCodeExpires: time.Now().Add(time.Hour)})
	db.PutTunnel(store.Tunnel{Name: web1, ClientID: id, Kind: proto.KindWeb, Created: time.Now()})
	db.PutTunnel(store.Tunnel{Name: pass, ClientID: id, Kind: proto.KindPassthrough, Created: time.Now()})
	db.PutTunnel(store.Tunnel{Name: tcp1, ClientID: id, Kind: proto.KindTCP, Port: tcpPort, Created: time.Now()})

	// The server's certificates come through Nginx: Pebble checks on
	// Nginx's ports, and only the check on port 443 is used.
	lockACME(t)
	peb := startPebble(t, pubHTTP, pub, d.addr)
	logs := startServerRun(t, bin, root, peb)
	// A failed check is tried again after a minute, so this allows one.
	// It happened once on GitHub's runner, where the first check through
	// Nginx failed and the second passed; the logs then didn't say why.
	waitFor(t, 90*time.Second, "certificates for the server and "+web1, func() bool {
		st := serverStatus(bin, root)
		return strings.Contains(st, "laptop (") && !strings.Contains(st, "Certificates:")
	})

	// The client joins and connects through Nginx.
	appCA := newCA(t, "app CA")
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cfg := client.Config{Server: fmt.Sprintf("127.0.0.1:%d", pub), ServerName: domain, RootCAs: peb.roots, ClientID: id, Key: key, Logger: testLogger()}
	if _, err := client.Join(context.Background(), cfg, code); err != nil {
		t.Fatalf("joining through Nginx: %v\n%s", err, logs.String())
	}
	cfg.Endpoints = map[string]string{
		web1: endpointOf(startWebApp(t, web1)),
		pass: startPassthroughApp(t, appCA),
		tcp1: echoApp(t),
	}
	cli, _ := startClient(t, cfg)
	waitFor(t, 15*time.Second, "the client connects through Nginx", cli.Connected)

	via := func(roots *x509.CertPool) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return visitorDialer().DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", pub))
			},
			TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true, ForceAttemptHTTP2: true,
		}}
	}
	get := func(c *http.Client, u string) string {
		t.Helper()
		var body string
		waitFor(t, 15*time.Second, "GET "+u, func() bool {
			resp, err := c.Get(u)
			if err != nil {
				return false
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			return resp.StatusCode == 200
		})
		return body
	}

	// Web: the app sees the visitor's address, not Nginx's.
	if h := get(via(peb.roots), "https://"+host(web1)+"/headers"); !strings.Contains(h, "X-Forwarded-For="+visitorIP+"\n") {
		t.Fatalf("the web app saw:\n%s", h)
	}
	// Passthrough: the app's own certificate, end to end.
	if b := get(via(appCA.pool), "https://"+host(pass)+"/"); b == "" {
		t.Fatal("the passthrough app answered nothing")
	}
	// TCP bypasses Nginx.
	c, err := visitorDialer().Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "ping\n")
	if line, _ := bufio.NewReader(c).ReadString('\n'); line != "ping\n" {
		t.Fatalf("TCP echo: %q", line)
	}
	c.Close()
	// The existing site still works, and sees the visitor's address too.
	if b, err := existingSite(); err != nil || !strings.Contains(b, "visitor "+visitorIP) {
		t.Fatalf("the existing site: %q %v", b, err)
	}
	// Port 80 sends dari's names to HTTPS.
	nc := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return visitorDialer().DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", pubHTTP))
		}}}
	resp, err := nc.Get("http://" + host(web1) + "/a?b=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != 301 || loc != "https://"+host(web1)+"/a?b=1" {
		t.Fatalf("port 80: %d %q", resp.StatusCode, loc)
	}
	// The server's logs have the visitor's address for web and passthrough
	// visits, and the client's connection.
	waitFor(t, 5*time.Second, "the logs show the visitor's address", func() bool {
		l := logs.String()
		return strings.Contains(l, "tunnel="+web1) && strings.Count(l, visitorIP) >= 2
	})

	// dari's own listener refuses connections without the PROXY header.
	raw, err := tls.Dial("tcp", dariAddr, &tls.Config{ServerName: domain, RootCAs: peb.roots})
	if err == nil {
		raw.Close()
		t.Fatal("dari's listener completed TLS without a PROXY header")
	}
}

// The server refuses to take addresses from PROXY headers on a listener
// that anyone could reach, since anyone could then fake their address.
func TestProxyProtocolNeedsLoopback(t *testing.T) {
	t.Parallel()
	src, err := certs.NewStatic(newCA(t, "ca").issue(t, domain))
	if err != nil {
		t.Fatal(err)
	}
	for addr, ok := range map[string]bool{":8443": false, "0.0.0.0:8443": false, "192.0.2.1:8443": false, "127.0.0.1:8443": true, "[::1]:8443": true, "localhost:8443": true} {
		_, err := server.New(server.Config{Domain: domain, HTTPSAddr: addr, ProxyProtocol: true, Certificates: src})
		if (err == nil) != ok {
			t.Errorf("proxy_protocol on %s: %v", addr, err)
		}
	}
}
