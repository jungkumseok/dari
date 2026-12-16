package e2e

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
)

const adminURL = "https://" + domain

// cheapArgon2 keeps tests fast. The stored hash carries its own settings,
// so the server checks it with these.
var cheapArgon2 = admin.Argon2Params{Memory: 1024, Time: 1, Threads: 1}

// withAdmin gives a test server an admin account, and returns its password
// and TOTP secret.
func (s *storeServer) withAdmin(params admin.Argon2Params) (password, secret string) {
	s.t.Helper()
	password = "correct horse battery staple"
	key, err := admin.NewTOTP(domain)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := s.admin.Reset(admin.HashPasswordWith(password, params), key.Secret(), 0); err != nil {
		s.t.Fatal(err)
	}
	return password, key.Secret()
}

// browser talks to the admin web app as a browser on the admin page would:
// with a cookie jar, and the headers a browser adds to a form post.
type browser struct {
	t        *testing.T
	s        *storeServer
	c        *http.Client
	password string
	secret   string
	// origin is the page the requests come from. Empty sends no
	// Origin or Sec-Fetch-Site headers, like a program.
	origin    string
	fetchSite string
}

func newBrowser(t *testing.T, s *storeServer, password, secret string) *browser {
	jar, _ := cookiejar.New(nil)
	c := (&harness{front: s.addr}).httpClient(false, s.trust())
	c.Jar = jar
	c.Timeout = 30 * time.Second
	return &browser{t: t, s: s, c: c, password: password, secret: secret, origin: adminURL, fetchSite: "same-origin"}
}

// code returns a TOTP code that hasn't been used yet, moving the server's
// clock on to the next 30-second step.
func (b *browser) code() string {
	b.s.clock.advance(30 * time.Second)
	c, err := admin.TOTPCode(b.secret, b.s.clock.now())
	if err != nil {
		b.t.Fatal(err)
	}
	return c
}

func (b *browser) do(method, path string, form url.Values) (int, string) {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, adminURL+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if method == http.MethodPost && b.origin != "" {
		req.Header.Set("Origin", b.origin)
		if b.fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", b.fetchSite)
		}
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (b *browser) get(path string) (int, string) { return b.do(http.MethodGet, path, nil) }

func (b *browser) post(path string, form url.Values) (int, string) {
	return b.do(http.MethodPost, path, form)
}

// mustPost posts and fails the test unless the final page is a 200.
func (b *browser) mustPost(path string, form url.Values) string {
	b.t.Helper()
	status, body := b.post(path, form)
	if status != http.StatusOK {
		b.t.Fatalf("POST %s: %d\n%s", path, status, pageError(body))
	}
	return body
}

func (b *browser) signIn() {
	b.t.Helper()
	status, body := b.post("/signin", url.Values{"password": {b.password}, "code": {b.code()}})
	if status != http.StatusOK || !strings.Contains(body, "<h1>Clients</h1>") {
		b.t.Fatalf("signing in: %d\n%s", status, pageError(body))
	}
}

var (
	errorRE   = regexp.MustCompile(`(?s)<p class="error" role="alert">(.*?)</p>`)
	commandRE = regexp.MustCompile(`sudo dari join (\S+) (dari_[0-9a-z]+_[0-9A-Z]+)`)
	clientRE  = regexp.MustCompile(`/clients/([0-9a-z]{6})"`)
)

// pageError returns the error a page shows, or the page if it shows none.
func pageError(body string) string {
	if m := errorRE.FindStringSubmatch(body); m != nil {
		return unescape(m[1])
	}
	return body
}

func unescape(s string) string {
	return strings.NewReplacer("&#34;", `"`, "&#39;", "'", "&quot;", `"`, "&amp;", "&", "&lt;", "<", "&gt;", ">").Replace(s)
}

// createClient registers a client through the New client page, and
// returns its ID and join code.
func (b *browser) createClient(label string, rows ...server.TunnelSpec) (id, code string) {
	b.t.Helper()
	form := url.Values{"label": {label}}
	for _, r := range rows {
		form.Add("name", r.Name)
		form.Add("kind", string(r.Kind))
		form.Add("port", portText(r.Port))
	}
	body := b.mustPost("/clients/new", form)
	m := commandRE.FindStringSubmatch(body)
	if m == nil {
		b.t.Fatalf("no join command on the page:\n%s", body)
	}
	if m[1] != domain {
		b.t.Fatalf("the join command names %q, want %q", m[1], domain)
	}
	id, err := proto.ParseJoinCode(m[2])
	if err != nil {
		b.t.Fatal(err)
	}
	// The command is shown once.
	if _, again := b.get("/clients/" + id + "/join"); strings.Contains(again, m[2]) {
		b.t.Fatal("the join command is shown a second time")
	}
	return id, m[2]
}

func portText(p int) string {
	if p == 0 {
		return ""
	}
	return fmt.Sprint(p)
}

// echoApp is a TCP app that echoes lines.
func echoApp(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// openEcho opens a connection through a TCP tunnel's public port and checks
// that it echoes.
func openEcho(t *testing.T, port int) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r := bufio.NewReader(c)
	checkEcho(t, c, r)
	return c, r
}

func checkEcho(t *testing.T, c net.Conn, r *bufio.Reader) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "ping\n")
	if line, err := r.ReadString('\n'); line != "ping\n" {
		t.Fatalf("echo: %q, %v", line, err)
	}
	c.SetDeadline(time.Time{})
}

// closedWithin reports how long a connection took to close, waiting at
// most limit.
func closedWithin(c net.Conn, r *bufio.Reader, limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	c.SetReadDeadline(start.Add(limit))
	_, err := r.ReadByte()
	d := time.Since(start)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return d, false
	}
	return d, err != nil
}

// Registering a client in the browser and running the printed command
// admits that client with its tunnels. Then the admin changes them.
func TestAdminRegisterAndChange(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	b := newBrowser(t, s, pw, secret)

	// Signed out, every page sends the browser to sign in.
	if status, body := b.get("/"); status != 200 || !strings.Contains(body, "Sign in to dari") {
		t.Fatalf("the overview, signed out: %d", status)
	}
	b.signIn()
	if _, body := b.get("/"); !strings.Contains(body, "No clients yet.") {
		t.Fatal("the overview doesn't say there are no clients")
	}

	// The New client page suggests the first free port.
	if _, body := b.get("/clients/new"); !strings.Contains(body, fmt.Sprintf(`name="port" value="%d"`, s.ports.Min)) {
		t.Fatalf("the New client page doesn't suggest port %d", s.ports.Min)
	}
	id, code := b.createClient("thinkpad",
		server.TunnelSpec{Name: "app1", Kind: proto.KindWeb},
		server.TunnelSpec{Name: "app2", Kind: proto.KindPassthrough},
		server.TunnelSpec{Name: "ssh1", Kind: proto.KindTCP, Port: s.ports.Min},
		server.TunnelSpec{Name: "ssh2", Kind: proto.KindTCP, Port: s.ports.Min + 1},
	)

	c := newCLI(t, s)
	out := c.mustRun("join", domain, code)
	mustContain(t, "join", out, `✓ Joined tunnel.example.com as "thinkpad"`, "app1   web", "app2   passthrough", "ssh1   tcp", "ssh2   tcp")
	web := startWebApp(t, "app1")
	c.startService()
	waitFor(t, 15*time.Second, "the client connects", func() bool { return strings.HasPrefix(c.list(), "tunnel.example.com: connected") })
	c.mustRun("attach", "app1", endpointOf(web))
	c.mustRun("attach", "ssh1", echoApp(t))
	c.mustRun("attach", "ssh2", echoApp(t))
	waitFor(t, 10*time.Second, "the tunnels are live", func() bool {
		return s.srv.TunnelState("app1") == server.StateLive && s.srv.TunnelState("ssh1") == server.StateLive && s.srv.TunnelState("ssh2") == server.StateLive
	})
	_, page := b.get("/clients/" + id)
	mustContain(t, "client page", page, "Connected", "app1", "Live", "https://app2.tunnel.example.com", "No app attached",
		fmt.Sprintf("ssh1.tunnel.example.com:%d", s.ports.Min), endpointOf(web))

	t.Log("a tunnel added in the browser appears in dari list within 1 second")
	b.mustPost("/clients/"+id+"/tunnels", url.Values{"name": {"app4"}, "kind": {"web"}})
	added := time.Now()
	for !strings.Contains(c.list(), "app4   web") {
		if time.Since(added) > time.Second {
			t.Fatalf("app4 isn't in dari list after 1 second:\n%s", c.list())
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("app4 appeared in dari list after %v", time.Since(added).Round(time.Millisecond))

	t.Log("removing a tunnel stops its traffic within 1 second, and leaves the others alone")
	conn1, r1 := openEcho(t, s.ports.Min)
	conn2, r2 := openEcho(t, s.ports.Min+1)
	vis := (&harness{front: s.addr}).httpClient(false, s.ca.pool)
	b.mustPost("/clients/"+id+"/tunnels/ssh1/remove", nil)
	if d, ok := closedWithin(conn1, r1, time.Second); !ok {
		t.Fatal("ssh1's connection is still open 1 second after the tunnel was removed")
	} else {
		t.Logf("ssh1's connection closed %v after removal", d.Round(time.Millisecond))
	}
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.ports.Min), time.Second); err == nil {
		t.Fatal("ssh1's public port still accepts connections")
	}
	checkEcho(t, conn2, r2)
	if resp, body := get(t, vis, "https://app1."+domain+"/"); resp.StatusCode != 200 || !strings.HasPrefix(body, "hello from app1") {
		t.Fatalf("app1 after removing ssh1: %d %q", resp.StatusCode, body)
	}
	waitFor(t, time.Second, "dari list drops ssh1", func() bool { return !strings.Contains(c.list(), "ssh1") })
	// The name and the port are free for another client.
	b.createClient("other", server.TunnelSpec{Name: "ssh1", Kind: proto.KindTCP, Port: s.ports.Min})

	t.Log("switching, disabling and enabling a tunnel")
	b.mustPost("/clients/"+id+"/tunnels/app4/passthrough", nil)
	waitFor(t, time.Second, "app4 is passthrough on the client", func() bool { return strings.Contains(c.list(), "app4   passthrough") })
	b.mustPost("/clients/"+id+"/tunnels/app4/web", nil)
	b.mustPost("/clients/"+id+"/tunnels/app1/disable", nil)
	if resp, _ := get(t, vis, "https://app1."+domain+"/"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("app1 turned off: %d, want 503", resp.StatusCode)
	}
	b.mustPost("/clients/"+id+"/tunnels/app1/enable", nil)
	waitFor(t, 5*time.Second, "app1 answers again", func() bool { return s.srv.TunnelState("app1") == server.StateLive })
	if status, body := b.post("/clients/"+id+"/tunnels/ssh2/web", nil); status != http.StatusUnprocessableEntity || !strings.Contains(pageError(body), "TCP tunnel can't change type") {
		t.Fatalf("switching a TCP tunnel: %d %s", status, pageError(body))
	}

	t.Log("disabling the client closes its connection within 1 second")
	b.mustPost("/clients/"+id+"/join-code", nil)
	disabled := time.Now()
	b.mustPost("/clients/"+id+"/disable", nil)
	if d, ok := closedWithin(conn2, r2, time.Second); !ok {
		t.Fatal("a connection through ssh2 is still open 1 second after the client was disabled")
	} else {
		t.Logf("ssh2's connection closed %v after disabling", d.Round(time.Millisecond))
	}
	for {
		st, _ := s.srv.ClientStatus(id)
		if st.Address == "" {
			break
		}
		if time.Since(disabled) > time.Second {
			t.Fatal("the client is still connected 1 second after it was disabled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitFor(t, 5*time.Second, "the client says it's disabled", func() bool {
		return strings.Contains(c.list(), "The admin has disabled this client.")
	})
	b.mustPost("/clients/"+id+"/enable", nil)
	// The client waits 5 minutes after being disabled; restarting its
	// service shows the client is let in again.
	c.stopService()
	c.startService()
	waitFor(t, 15*time.Second, "the enabled client connects", func() bool { return strings.HasPrefix(c.list(), "tunnel.example.com: connected") })

	t.Log("deleting the client closes its connection within 1 second")
	waitFor(t, 10*time.Second, "app1 is live again", func() bool { return s.srv.TunnelState("app1") == server.StateLive })
	conn3, r3 := openEcho(t, s.ports.Min+1)
	if status, body := b.get("/clients/" + id + "/delete"); status != 200 || !strings.Contains(body, "This can't be undone.") {
		t.Fatalf("the delete page: %d", status)
	}
	b.mustPost("/clients/"+id+"/delete", nil)
	if d, ok := closedWithin(conn3, r3, time.Second); !ok {
		t.Fatal("a connection is still open 1 second after the client was deleted")
	} else {
		t.Logf("the connection closed %v after deleting", d.Round(time.Millisecond))
	}
	if _, ok := s.srv.ClientStatus(id); ok {
		t.Fatal("the client still exists")
	}
	for _, n := range []string{"app1", "app2", "ssh2", "app4"} {
		if _, err := os.Stat(filepath.Join(s.dir, "tunnels", n+".json")); !os.IsNotExist(err) {
			t.Fatalf("tunnels/%s.json is still there", n)
		}
	}
	if _, err := os.Stat(filepath.Join(s.dir, "clients", id+".json")); !os.IsNotExist(err) {
		t.Fatal("the client's record is still there")
	}
	waitFor(t, 10*time.Second, "the deleted client is refused", func() bool {
		return strings.Contains(c.list(), "isn't registered with this server")
	})

	t.Log("every admin action appears on the Activity page")
	b.mustPost("/account/signout-everywhere", nil)
	b.signIn()
	_, act := b.get("/activity")
	act = unescape(act)
	for _, want := range []string{
		"Signed in",
		`Created client "thinkpad" (` + id + `) with tunnels app1 (web), app2 (passthrough), ssh1 (tcp, port ` + fmt.Sprint(s.ports.Min),
		`Added tunnel app4 (web) to client "thinkpad"`,
		`Removed tunnel ssh1 from client "thinkpad"`,
		`Created client "other"`,
		`Switched tunnel app4 of client "thinkpad" (` + id + `) to passthrough`,
		`Switched tunnel app4 of client "thinkpad" (` + id + `) to web`,
		`Disabled tunnel app1 of client "thinkpad"`,
		`Enabled tunnel app1 of client "thinkpad"`,
		`Issued a new join code for client "thinkpad"`,
		`Disabled client "thinkpad"`,
		`Enabled client "thinkpad"`,
		`Deleted client "thinkpad" (` + id + `) and its tunnels app1, app2, app4, ssh2`,
		"Signed out everywhere",
	} {
		if !strings.Contains(act, want) {
			t.Errorf("the Activity page doesn't show %q", want)
		}
	}
	// Newest first.
	if strings.Index(act, "Signed out everywhere") > strings.Index(act, `Created client "thinkpad"`) {
		t.Error("the Activity page isn't newest first")
	}
	if strings.Contains(act, code) {
		t.Error("the Activity page shows a join code")
	}
}

// A name or port can't be assigned twice, even from two browser tabs at
// once.
// The New client page and the Issue a join code button let the admin pick
// how long the code works.
func TestAdminJoinCodeLifetime(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	b := newBrowser(t, s, pw, secret)
	b.signIn()

	// The default is 24 hours, and it's chosen on the form.
	if _, page := b.get("/clients/new"); !strings.Contains(page, `<option value="24h" selected>24 hours</option>`) {
		t.Fatal("the New client page doesn't offer 24 hours by default")
	}
	expiresIn := func(id string) time.Duration {
		t.Helper()
		st, _ := s.srv.ClientStatus(id)
		return st.JoinExpires.Sub(s.clock.now()).Round(time.Hour)
	}
	id, _ := b.createClient("default", server.TunnelSpec{Name: "default1"})
	if d := expiresIn(id); d != 24*time.Hour {
		t.Fatalf("a code from a form without a lifetime expires in %v, want 24h", d)
	}

	// A week, for a colleague.
	body := b.mustPost("/clients/new", url.Values{"label": {"colleague"}, "name": {"colleague1"}, "kind": {"web"}, "port": {""}, "expires": {"7d"}})
	m := commandRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no join command on the page:\n%s", body)
	}
	id, _ = proto.ParseJoinCode(m[2])
	if d := expiresIn(id); d != 7*24*time.Hour {
		t.Fatalf("a 7-day code expires in %v", d)
	}
	st, _ := s.srv.ClientStatus(id)
	until := st.JoinExpires.UTC().Format("2006-01-02 15:04:05 UTC")
	if !strings.Contains(body, "The code works once, for 7 days, until "+until+".") {
		t.Fatalf("the join page doesn't say how long the code works:\n%s", body)
	}
	if _, page := b.get("/clients/" + id); !strings.Contains(page, "A join code is waiting to be used, until "+until+".") {
		t.Fatal("the client's page doesn't say until when its code works")
	}

	// A new code for 30 days, from the client's page.
	b.mustPost("/clients/"+id+"/join-code", url.Values{"expires": {"30d"}})
	if d := expiresIn(id); d != 30*24*time.Hour {
		t.Fatalf("a 30-day code expires in %v", d)
	}

	// Anything else is refused, and the form keeps what was typed.
	status, body := b.post("/clients/new", url.Values{"label": {"odd"}, "name": {"odd1"}, "kind": {"web"}, "port": {""}, "expires": {"365d"}})
	if status != http.StatusUnprocessableEntity || pageError(body) != "Pick how long the join code works." || !strings.Contains(body, `value="odd1"`) {
		t.Fatalf("a 365-day code: %d %q", status, pageError(body))
	}
	if _, ok := s.srv.ClientStatus("odd"); ok || strings.Contains(fmt.Sprint(s.srv.Status()), "odd") {
		t.Fatal("a client was created with a 365-day code")
	}
	status, body = b.post("/clients/"+id+"/join-code", url.Values{"expires": {"1y"}})
	if status != http.StatusUnprocessableEntity || pageError(body) != "Pick how long the join code works." {
		t.Fatalf("a 1-year code: %d %q", status, pageError(body))
	}
	if d := expiresIn(id); d != 30*24*time.Hour {
		t.Fatalf("after a refused new code, the code expires in %v, want the 30 days from before", d)
	}

	// The activity log says how long each code works.
	_, page := b.get("/activity")
	for _, want := range []string{"and a join code that works for 7 days", "which works for 30 days"} {
		if !strings.Contains(unescape(page), want) {
			t.Fatalf("the activity log doesn't say %q", want)
		}
	}
}

func TestAdminTwoTabs(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	b := newBrowser(t, s, pw, secret)
	b.signIn()
	id, _ := b.createClient("base", server.TunnelSpec{Name: "base1"})

	try := func(n int, post func(i int) (int, string)) []string {
		var mu sync.Mutex
		var wg sync.WaitGroup
		var ok, refused []string
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				status, body := post(i)
				mu.Lock()
				defer mu.Unlock()
				if status == http.StatusOK {
					ok = append(ok, fmt.Sprint(i))
				} else {
					refused = append(refused, pageError(body))
				}
			}()
		}
		wg.Wait()
		if len(ok) != 1 {
			t.Fatalf("%d of %d tabs succeeded, want 1; refusals: %q", len(ok), n, refused)
		}
		return refused
	}

	// The same name from ten tabs at once, on the New client page.
	refused := try(10, func(i int) (int, string) {
		return b.post("/clients/new", url.Values{"label": {fmt.Sprintf("tab%d", i)}, "name": {"shared"}, "kind": {"web"}, "port": {""}})
	})
	if !strings.Contains(refused[0], `"shared" is already in use`) {
		t.Fatalf("refusal: %q", refused[0])
	}
	// The same port, with different names, added to a client.
	refused = try(10, func(i int) (int, string) {
		return b.post("/clients/"+id+"/tunnels", url.Values{"name": {fmt.Sprintf("tcp%d", i)}, "kind": {"tcp"}, "port": {fmt.Sprint(s.ports.Min)}})
	})
	if !strings.Contains(refused[0], fmt.Sprintf("Port %d is already in use", s.ports.Min)) {
		t.Fatalf("refusal: %q", refused[0])
	}
	// And the same name across both pages.
	try(10, func(i int) (int, string) {
		if i%2 == 0 {
			return b.post("/clients/"+id+"/tunnels", url.Values{"name": {"racer"}, "kind": {"web"}})
		}
		return b.post("/clients/new", url.Values{"label": {"x"}, "name": {"racer"}, "kind": {"passthrough"}})
	})

	// The rules: names, ports and the range.
	for _, c := range []struct{ name, kind, port, want string }{
		{"Bad_Name", "web", "", "lowercase"},
		{"admin", "web", "", "reserved"},
		{"far", "tcp", "1", "outside the allowed range"},
		{"noport", "tcp", "", "Pick a public port for noport."},
	} {
		status, body := b.post("/clients/"+id+"/tunnels", url.Values{"name": {c.name}, "kind": {c.kind}, "port": {c.port}})
		if status != http.StatusUnprocessableEntity || !strings.Contains(pageError(body), c.want) {
			t.Errorf("%s: %d %q, want an error containing %q", c.name, status, pageError(body), c.want)
		}
	}
	// Ten tunnels were attempted per race; each race left exactly one.
	st, _ := s.srv.ClientStatus(id)
	var names []string
	for _, tn := range st.Tunnels {
		names = append(names, tn.Name)
	}
	if !slices.Contains(names, "base1") || len(s.srv.Status()) > 3 {
		t.Fatalf("after the races: %v, %d clients", names, len(s.srv.Status()))
	}
}

// A public port held by another program shows as "Port in use", and
// recovers once it is free.
func TestAdminPortInUse(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	b := newBrowser(t, s, pw, secret)
	b.signIn()
	port := s.ports.Min + 5
	_, code := b.createClient("box", server.TunnelSpec{Name: "db", Kind: proto.KindTCP, Port: port})

	squatter, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.clientConfig("")
	cfg.ClientID, _ = proto.ParseJoinCode(code)
	if _, err := client.Join(context.Background(), cfg, code); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoints = map[string]string{"db": echoApp(t)}
	runClient(t, cfg)
	waitFor(t, 10*time.Second, "the tunnel reports the port in use", func() bool { return s.srv.TunnelState("db") == server.StatePortInUse })
	_, page := b.get("/")
	mustContain(t, "overview", page, "Port in use", fmt.Sprintf("Another program on the server holds port %d, so db can&#39;t open it.", port))
	if _, state := b.get("/state.json"); !strings.Contains(state, `"state_text":"Port in use"`) {
		t.Fatalf("state.json: %s", state)
	}

	squatter.Close()
	waitFor(t, 15*time.Second, "the tunnel recovers once the port is free", func() bool { return s.srv.TunnelState("db") == server.StateLive })
	_, page = b.get("/")
	if strings.Contains(page, "Port in use") {
		t.Fatal("the overview still shows the port in use")
	}
	openEcho(t, port)
}
