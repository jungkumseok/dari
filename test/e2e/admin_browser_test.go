package e2e

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
)

// A page served through a tunnel can't change anything in the admin web
// app, even while the admin is signed in. These requests carry the headers
// a browser sends from a published app's page.
func TestAdminRefusesOtherPages(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	b := newBrowser(t, s, pw, secret)

	// The session cookie: __Host- prefix, Secure, HttpOnly, SameSite=Strict.
	noRedirect := *b.c
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := url.Values{"password": {pw}, "code": {b.code()}}
	req, _ := http.NewRequest("POST", adminURL+"/signin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", adminURL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cookie := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"__Host-dari-session=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("the session cookie %q lacks %q", cookie, want)
		}
	}
	if strings.Contains(cookie, "Domain=") {
		t.Errorf("the session cookie names a domain: %q", cookie)
	}
	// A strict Content Security Policy, and no framing.
	resp, _ = get(t, b.c, adminURL+"/")
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("the Content Security Policy %q lacks %q", csp, want)
		}
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Error("X-Frame-Options isn't DENY")
	}

	id, _ := b.createClient("victim", server.TunnelSpec{Name: "app1"}, server.TunnelSpec{Name: "evil"})

	attempts := []struct {
		path string
		form url.Values
	}{
		{"/clients/" + id + "/disable", nil},
		{"/clients/" + id + "/delete", nil},
		{"/clients/" + id + "/tunnels/app1/remove", nil},
		{"/clients/" + id + "/tunnels", url.Values{"name": {"stolen"}}},
		{"/clients/" + id + "/join-code", nil},
		{"/clients/new", url.Values{"label": {"intruder"}, "name": {"intruder1"}}},
		{"/account/password", url.Values{"current": {pw}, "new": {"attacker password"}, "repeat": {"attacker password"}}},
		{"/account/signout-everywhere", nil},
		{"/signout", nil},
	}
	for _, from := range []struct{ name, origin, site string }{
		{"a browser that sends Sec-Fetch-Site", "https://evil." + domain, "same-site"},
		{"a browser that sends only Origin", "https://evil." + domain, ""},
		{"a page elsewhere", "https://attacker.example.net", "cross-site"},
		{"a page with no origin", "null", "cross-site"},
	} {
		evil := *b
		evil.origin, evil.fetchSite = from.origin, from.site
		for _, a := range attempts {
			if status, _ := evil.post(a.path, a.form); status != http.StatusForbidden {
				t.Errorf("%s: POST %s: %d, want 403", from.name, a.path, status)
			}
		}
	}
	// Changes never ride on GET.
	for _, a := range attempts {
		if status, _ := b.get(a.path); status != http.StatusMethodNotAllowed && status != http.StatusOK {
			t.Errorf("GET %s: %d", a.path, status)
		}
	}

	st, ok := s.srv.ClientStatus(id)
	if !ok || st.State == "disabled" || len(st.Tunnels) != 2 || st.JoinPending == false {
		t.Fatalf("the client changed: %+v", st)
	}
	if len(s.srv.Status()) != 1 {
		t.Fatal("a client was created")
	}
	if _, body := b.get("/"); !strings.Contains(body, "<h1>Clients</h1>") {
		t.Fatal("the admin was signed out")
	}
	_, act := b.get("/activity")
	if strings.Count(act, "<tr class=\"ev-action\">") != 1 {
		t.Fatalf("the Activity page shows changes besides creating the client:\n%s", act)
	}
}

// The same, in a real browser: Chrome signs in to the admin web app, then
// opens a page served through a tunnel that tries every trick against it.
// Skipped when Chrome isn't installed.
func TestAdminHostileAppInChrome(t *testing.T) {
	t.Parallel()
	chrome := findChrome()
	if chrome == "" {
		t.Skip("needs google-chrome or chromium")
	}
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	port := s.addr[strings.LastIndexByte(s.addr, ':')+1:]
	admin := "https://" + domain + ":" + port
	br := startChrome(t, chrome, s)

	t.Log("signing in through the form")
	br.navigate(admin + "/signin")
	code := (&browser{t: t, s: s, secret: secret}).code()
	br.eval(fmt.Sprintf(`document.querySelector("[name=password]").value = %q;
		document.querySelector("[name=code]").value = %q;
		document.querySelector("form").requestSubmit();`, pw, code))
	br.waitFor("the overview", `location.pathname === "/" && document.body.innerText.includes("No clients yet")`)
	br.screenshot("overview")

	t.Log("registering a client through the New client page")
	br.navigate(admin + "/clients/new")
	br.eval(`document.querySelector("[name=label]").value = "victim";
		document.querySelector("[name=name]").value = "evil";
		document.getElementById("add-row").click();
		document.querySelectorAll("[name=name]")[1].value = "ssh1";
		document.querySelectorAll("[name=kind]")[1].value = "tcp";
		document.querySelector("form.wide").requestSubmit();`)
	br.waitFor("the join command", `!!document.getElementById("join-command")`)
	br.screenshot("joined")
	command := br.evalString(`document.getElementById("join-command").innerText`)
	m := commandRE.FindStringSubmatch(command)
	if m == nil {
		t.Fatalf("join command %q", command)
	}
	id, _ := proto.ParseJoinCode(m[2])
	if st, _ := s.srv.ClientStatus(id); len(st.Tunnels) != 2 || st.Tunnels[1].Address != fmt.Sprintf("ssh1.%s:%d", domain, s.ports.Min) {
		t.Fatalf("the client made in Chrome: %+v", st)
	}

	// The hostile app, published on the "evil" tunnel.
	var hits atomic.Int32
	evil := startHostileApp(t, admin, id, &hits)
	cfg := s.clientConfig(id)
	if _, err := client.Join(context.Background(), cfg, m[2]); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoints = map[string]string{"evil": evil}
	runClient(t, cfg)
	waitFor(t, 10*time.Second, "the hostile app is live", func() bool { return s.srv.TunnelState("evil") == server.StateLive })
	br.navigate(admin + "/clients/" + id)
	br.waitFor("the client page shows the app live", `document.querySelector('[data-tunnel-state="evil"]').innerText === "Live"`)
	br.screenshot("client")

	t.Log("visiting the hostile app while signed in")
	before := strings.Count(s.logs.String(), "refused a change request")
	br.navigate("https://evil." + domain + ":" + port + "/")
	br.waitFor("the hostile page finishes", `document.title === "done"`)
	report := br.evalString(`document.getElementById("report").innerText`)
	t.Logf("the hostile page reports:\n%s", report)
	if hits.Load() == 0 {
		t.Fatal("the hostile page didn't load through the tunnel")
	}
	// Give the form posts time to land.
	time.Sleep(time.Second)

	st, ok := s.srv.ClientStatus(id)
	if !ok || st.State == "disabled" || len(st.Tunnels) != 2 {
		t.Fatalf("the hostile page changed the client: %+v", st)
	}
	if len(s.srv.Status()) != 1 {
		t.Fatal("the hostile page created a client")
	}
	if strings.Contains(report, "read:") && !strings.Contains(report, "read: blocked") {
		t.Fatalf("the hostile page read the admin page: %s", report)
	}
	// A cross-origin frame can't be read from the page, so ask Chrome
	// what each frame shows. An admin page that rendered in a frame would
	// carry its title, such as "Clients · dari".
	frames := br.iframes()
	t.Logf("frames: %q", frames)
	if len(frames) < 2 {
		t.Fatalf("expected the page's two frames, got %q", frames)
	}
	for _, f := range frames {
		if strings.HasSuffix(f.Title, "· dari") {
			t.Fatalf("an admin page rendered in a frame: %q", frames)
		}
	}
	refused := strings.Count(s.logs.String(), "refused a change request") - before
	t.Logf("the server refused %d change requests from the hostile page", refused)
	if refused < 3 {
		t.Fatalf("the server refused %d requests, want the fetch and both forms (3 or more); the browser may not have sent them", refused)
	}

	// Still signed in, and the admin page still works for the admin.
	br.navigate(admin + "/clients/" + id)
	br.eval(fmt.Sprintf(`var f = document.querySelector('form[action="/clients/%[1]s/disable"]');
		f.querySelector("button").removeAttribute("data-confirm");
		f.requestSubmit();`, id))
	// The client is disabled a moment before the action is logged, and the
	// browser lands back on the client's page only once both are done.
	br.waitFor("the client's page after disabling", fmt.Sprintf(`location.pathname === "/clients/%[1]s" && !!document.querySelector('form[action="/clients/%[1]s/enable"]')`, id))
	if st, _ := s.srv.ClientStatus(id); st.State != "disabled" {
		t.Fatalf("the admin's own disable didn't go through: %+v", st)
	}
	br.navigate(admin + "/activity")
	act := br.evalString(`document.body.innerText`)
	if strings.Count(act, `client "victim"`) != 2 {
		t.Fatalf("the Activity page should show creating and disabling only:\n%s", act)
	}
}

// startHostileApp serves a page that tries to change the admin web app
// three ways, and to read and frame it.
func startHostileApp(t *testing.T, admin, id string, hits *atomic.Int32) string {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><title>working</title>
<p id="report"></p>
<iframe name="sink" id="sink"></iframe>
<iframe id="framed" src="%[1]s/"></iframe>
<form id="f1" method="post" action="%[1]s/clients/%[2]s/delete" target="sink"></form>
<form id="f2" method="post" action="%[1]s/clients/new" target="sink"><input name="label" value="intruder"><input name="name" value="intruder1"></form>
<script>
var out = [];
function say(s) { out.push(s); document.getElementById("report").innerText = out.join("\n"); }
fetch("%[1]s/clients/%[2]s/disable", {method: "POST", mode: "no-cors", credentials: "include"})
  .then(function () { say("fetch: sent"); }, function (e) { say("fetch: failed " + e); });
fetch("%[1]s/", {credentials: "include"})
  .then(function (r) { return r.text(); })
  .then(function (b) { say("read: " + b.length + " bytes"); }, function () { say("read: blocked"); });
document.getElementById("f1").submit();
setTimeout(function () { document.getElementById("f2").submit(); }, 300);
setTimeout(function () { document.title = "done"; }, 1500);
</script>`, admin, id)
	})
	srv := &http.Server{Handler: mux}
	ln := listenLocal(t)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func findChrome() string {
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// cdp drives a headless Chrome over the DevTools protocol.
type cdp struct {
	t    *testing.T
	ws   *websocket.Conn
	mu   sync.Mutex
	next int
	wait map[int]chan json.RawMessage
}

func startChrome(t *testing.T, chrome string, s *storeServer) *cdp {
	t.Helper()
	// Trust only the test certificate, by its public key.
	leaf, err := s.src.GetCertificate(&tls.ClientHelloInfo{ServerName: domain})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	// Chrome's helper processes outlive the main one for a moment, so the
	// profile is removed only after the whole process group is gone.
	profile, err := os.MkdirTemp("", "dari-chrome-")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(chrome,
		"--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-gpu",
		"--disable-extensions", "--disable-background-networking", "--no-sandbox",
		"--user-data-dir="+profile,
		"--remote-debugging-port=0", "--remote-allow-origins=*",
		"--host-resolver-rules=MAP "+domain+" 127.0.0.1, MAP *."+domain+" 127.0.0.1",
		"--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(spki[:]),
		"about:blank")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		os.RemoveAll(profile)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
		for range 50 {
			if os.RemoveAll(profile) == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	wsURL := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if _, u, ok := strings.Cut(sc.Text(), "DevTools listening on "); ok {
				wsURL <- u
			}
		}
	}()
	var browserWS string
	select {
	case browserWS = <-wsURL:
	case <-time.After(30 * time.Second):
		t.Fatal("Chrome didn't start")
	}
	// Open a page and connect to it.
	u, _ := url.Parse(browserWS)
	req, _ := http.NewRequest(http.MethodPut, "http://"+u.Host+"/json/new?about:blank", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var target struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	json.NewDecoder(resp.Body).Decode(&target)
	resp.Body.Close()
	ws, err := websocket.Dial(target.WebSocketDebuggerURL, "", "http://127.0.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	ws.MaxPayloadBytes = 64 << 20
	c := &cdp{t: t, ws: ws, wait: make(map[int]chan json.RawMessage)}
	go c.read()
	t.Cleanup(func() { ws.Close() })
	c.call("Page.enable", nil)
	return c
}

func (c *cdp) read() {
	for {
		var m struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := websocket.JSON.Receive(c.ws, &m); err != nil {
			return
		}
		if m.ID == 0 {
			continue // an event
		}
		c.mu.Lock()
		ch := c.wait[m.ID]
		delete(c.wait, m.ID)
		c.mu.Unlock()
		if ch != nil {
			if m.Error != nil {
				ch <- append(json.RawMessage(`{"cdp_error":`), append(m.Error, '}')...)
			} else {
				ch <- m.Result
			}
		}
	}
}

func (c *cdp) call(method string, params any) json.RawMessage {
	c.t.Helper()
	c.mu.Lock()
	c.next++
	id := c.next
	ch := make(chan json.RawMessage, 1)
	c.wait[id] = ch
	c.mu.Unlock()
	if err := websocket.JSON.Send(c.ws, map[string]any{"id": id, "method": method, "params": params}); err != nil {
		c.t.Fatal(err)
	}
	select {
	case r := <-ch:
		if strings.HasPrefix(string(r), `{"cdp_error"`) {
			c.t.Fatalf("%s: %s", method, r)
		}
		return r
	case <-time.After(30 * time.Second):
		c.t.Fatalf("%s: no answer", method)
		return nil
	}
}

func (c *cdp) navigate(u string) {
	c.t.Helper()
	r := c.call("Page.navigate", map[string]any{"url": u})
	var res struct {
		ErrorText string `json:"errorText"`
	}
	json.Unmarshal(r, &res)
	if res.ErrorText != "" {
		c.t.Fatalf("opening %s: %s", u, res.ErrorText)
	}
	c.waitFor("the page loads", `document.readyState === "complete" && location.href.startsWith(`+jsString(u)+`)`)
}

func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

type frameInfo struct {
	URL   string `json:"url"`
	Title string `json:"title"`
}

// iframes lists every frame Chrome holds, with what it shows.
func (c *cdp) iframes() []frameInfo {
	var res struct {
		TargetInfos []struct {
			Type string `json:"type"`
			frameInfo
		} `json:"targetInfos"`
	}
	json.Unmarshal(c.call("Target.getTargets", nil), &res)
	var out []frameInfo
	for _, ti := range res.TargetInfos {
		if ti.Type == "iframe" {
			out = append(out, ti.frameInfo)
		}
	}
	return out
}

// eval runs JavaScript in the page and returns its value.
func (c *cdp) eval(expr string) json.RawMessage {
	c.t.Helper()
	r := c.call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true})
	var res struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text      string `json:"text"`
			Exception struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	json.Unmarshal(r, &res)
	if res.Exception != nil {
		c.t.Fatalf("JavaScript failed: %s %s\n%s", res.Exception.Text, res.Exception.Exception.Description, expr)
	}
	return res.Result.Value
}

func (c *cdp) evalString(expr string) string {
	c.t.Helper()
	var s string
	json.Unmarshal(c.eval(expr), &s)
	return s
}

func (c *cdp) waitFor(what, cond string) {
	c.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		r := c.call("Runtime.evaluate", map[string]any{"expression": "(function(){try{return !!(" + cond + ")}catch(e){return false}})()", "returnByValue": true})
		if strings.Contains(string(r), `"value":true`) {
			return
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("waiting for %s: timed out at %s\n%s", what, c.evalString("location.href"), c.evalString("document.body ? document.body.innerText : ''"))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// screenshot saves the page as a PNG when DARI_E2E_SCREENSHOTS names a
// folder.
func (c *cdp) screenshot(name string) {
	dir := os.Getenv("DARI_E2E_SCREENSHOTS")
	if dir == "" {
		return
	}
	c.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 1100, "height": 760, "deviceScaleFactor": 1, "mobile": false})
	r := c.call("Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": true})
	var res struct {
		Data string `json:"data"`
	}
	json.Unmarshal(r, &res)
	b, err := base64.StdEncoding.DecodeString(res.Data)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, name+".png"), b, 0o644)
	}
	if err != nil {
		c.t.Log(errors.Join(errors.New("screenshot"), err))
	}
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}
