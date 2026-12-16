package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"image/png"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"

	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// Messages people see.
const (
	msgWrongSignIn = "The password or the code is wrong."
	msgBlocked     = "Too many failed sign-ins from your address. Try again in 15 minutes."
	msgNoAccount   = "There is no admin account yet. On the server, run: sudo dari server reset-admin"
)

type pageData struct {
	Title    string
	Domain   string
	SignedIn bool
	Error    string
	Notice   string
	Data     any
	Nav      string // the top menu item to mark: clients, activity or account
}

// navSection maps each page to the top menu item it belongs under.
var navSection = map[string]string{
	"overview":  "clients",
	"newclient": "clients",
	"client":    "clients",
	"joined":    "clients",
	"delete":    "clients",
	"activity":  "activity",
	"account":   "account",
	"totp":      "account",
}

var pageNames = []string{"signin", "overview", "newclient", "client", "joined", "delete", "activity", "account", "totp", "notfound"}

func (a *App) parsePages() error {
	funcs := template.FuncMap{
		"stateText":       stateText,
		"clientStateText": clientStateText,
		"kindText":        kindText,
		"when":            when,
		"hasPrefix":       strings.HasPrefix,
		"keyConflictText": keyConflictText,
	}
	a.pages = make(map[string]*template.Template)
	for _, n := range pageNames {
		t, err := template.New(n).Funcs(funcs).ParseFS(webFS, "web/layout.html", "web/"+n+".html")
		if err != nil {
			return err
		}
		a.pages[n] = t
	}
	return nil
}

func (a *App) render(w http.ResponseWriter, status int, page string, pd pageData) {
	pd.Domain = a.cfg.Backend.Domain()
	pd.Nav = navSection[page]
	var buf bytes.Buffer
	if err := a.pages[page].ExecuteTemplate(&buf, "layout", pd); err != nil {
		a.log.Error("admin: can't render a page", "page", page, "error", err)
		http.Error(w, "The page can't be shown.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (a *App) notFound(w http.ResponseWriter, what string) {
	a.render(w, http.StatusNotFound, "notfound", pageData{Title: "Not found", SignedIn: true, Error: what})
}

// State texts, as the spec names them.
func stateText(s string) string {
	switch s {
	case server.StateNoApp:
		return "No app attached"
	case server.StateWaiting:
		return "Waiting for app"
	case server.StateLive:
		return "Live"
	case server.StatePortInUse:
		return "Port in use"
	case server.StateOffline:
		return "Offline"
	case server.StateDisabled:
		return "Disabled"
	}
	return s
}

func clientStateText(s string) string {
	switch s {
	case "connected":
		return "Connected"
	case "offline":
		return "Offline"
	case "disabled":
		return "Disabled"
	case "not_joined":
		return "Hasn't joined yet"
	}
	return s
}

func kindText(k proto.Kind) string {
	switch k {
	case proto.KindWeb:
		return "Web"
	case proto.KindPassthrough:
		return "Passthrough"
	case proto.KindTCP:
		return "TCP"
	}
	return string(k)
}

func when(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// Signing in.

func (a *App) signInPage(w http.ResponseWriter, r *http.Request) {
	if a.sessions.get(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	pd := pageData{Title: "Sign in"}
	a.acctMu.Lock()
	if a.acct == nil {
		pd.Error = msgNoAccount
	}
	a.acctMu.Unlock()
	a.render(w, http.StatusOK, "signin", pd)
}

func (a *App) signIn(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if a.limiter.blocked(ip) {
		a.record(r, evSignInFailed, "Sign-in refused: too many failed sign-ins from this address")
		a.render(w, http.StatusTooManyRequests, "signin", pageData{Title: "Sign in", Error: msgBlocked})
		return
	}
	pw := r.PostFormValue("password")
	code := strings.ReplaceAll(strings.TrimSpace(r.PostFormValue("code")), " ", "")

	// At most two checks run at once, which bounds Argon2's memory.
	a.checks <- struct{}{}
	defer func() { <-a.checks }()

	a.acctMu.Lock()
	acct := a.acct
	a.acctMu.Unlock()
	if acct == nil {
		a.render(w, http.StatusServiceUnavailable, "signin", pageData{Title: "Sign in", Error: msgNoAccount})
		return
	}
	// Both parts are always checked, so a failure takes the same time
	// whichever part was wrong.
	pwOK, err := checkPassword(acct.PasswordHash, pw)
	if err != nil {
		a.log.Error("admin: can't check the password", "error", err)
	}
	step, codeOK := matchTOTP(acct.TOTPSecret, code, a.cfg.Now())

	ok := false
	if pwOK && codeOK {
		// Each code works once.
		a.acctMu.Lock()
		if a.acct != nil && step > a.acct.LastTOTPStep {
			next := *a.acct
			next.LastTOTPStep = step
			if err := a.saveAccountLocked(&next); err != nil {
				a.log.Error("admin: can't save the account", "error", err)
			} else {
				ok = true
			}
		}
		a.acctMu.Unlock()
	}
	if !ok {
		a.limiter.fail(ip)
		a.record(r, evSignInFailed, "Failed sign-in")
		a.render(w, http.StatusUnauthorized, "signin", pageData{Title: "Sign in", Error: msgWrongSignIn})
		return
	}
	a.limiter.succeed(ip)
	s := a.sessions.create()
	setCookie(w, s.token, 0)
	a.record(r, evSignIn, "Signed in")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) saveAccountLocked(acct *store.Admin) error {
	if err := store.WriteAdmin(a.cfg.StateDir, acct); err != nil {
		return err
	}
	a.acct = acct
	return nil
}

func (a *App) signOut(w http.ResponseWriter, r *http.Request, s *session) {
	a.sessions.end(s)
	setCookie(w, "", -1)
	a.record(r, evSignOut, "Signed out")
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

// The Clients page and states.

type problem struct {
	ClientID, Label, Tunnel, Text string
}

func (a *App) overview(w http.ResponseWriter, r *http.Request, s *session) {
	clients := a.cfg.Backend.Status()
	var problems []problem
	for _, c := range clients {
		if k := c.KeyConflict; k != nil {
			problems = append(problems, problem{c.ID, c.Label, "", keyConflictText(k)})
		}
		for _, t := range c.Tunnels {
			if t.State == server.StatePortInUse {
				problems = append(problems, problem{c.ID, c.Label, t.Name,
					fmt.Sprintf("Another program on the server holds port %s, so %s can't open it. dari tries again every 10 seconds.", portOf(t.Address), t.Name)})
			}
		}
	}
	problems = append(problems, a.certProblems(clients)...)
	a.render(w, http.StatusOK, "overview", pageData{Title: "Clients", SignedIn: true, Data: struct {
		Clients  []server.ClientStatus
		Problems []problem
	}{clients, problems}})
}

// certProblems lists certificates that couldn't be got or renewed, under
// the client whose tunnel needs them, or under the server for its own name.
func (a *App) certProblems(clients []server.ClientStatus) []problem {
	owner := make(map[string]server.ClientStatus)
	for _, c := range clients {
		for _, t := range c.Tunnels {
			owner[t.Name+"."+a.cfg.Backend.Domain()] = c
		}
	}
	var out []problem
	for _, p := range a.cfg.Backend.CertProblems() {
		if p.Error == "" {
			continue // the first attempt is still running
		}
		pr := problem{Label: "Server", Text: certProblemText(p)}
		if c, ok := owner[p.Name]; ok {
			pr.ClientID, pr.Label, pr.Tunnel = c.ID, c.Label, strings.TrimSuffix(p.Name, "."+a.cfg.Backend.Domain())
		}
		out = append(out, pr)
	}
	return out
}

// certProblemText explains a failed certificate request or renewal.
func certProblemText(p certs.Problem) string {
	if p.HasCert {
		return fmt.Sprintf("The certificate for %s couldn't be renewed (since %s): %s. The current one works until it expires, and dari keeps trying.", p.Name, when(p.Since), p.Error)
	}
	return fmt.Sprintf("There is no certificate for %s yet. Let's Encrypt refused it (since %s): %s. Check that DNS points %s at this server and that ports 80 and 443 are open. dari tries again by itself, waiting longer each time.", p.Name, when(p.Since), p.Error, p.Name)
}

// keyConflictText explains a second machine signing in with a client's key.
func keyConflictText(k *server.KeyConflict) string {
	return fmt.Sprintf("Another machine, at %s, has kept trying to sign in with this client's key since %s. Two machines may share one key, for example after copying a disk image. The connected machine keeps its place. To move the client to the other machine, issue a new join code and join with it there.", k.Address, when(k.Since))
}

func portOf(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return addr[i+1:]
	}
	return addr
}

type stateTunnel struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	StateText string `json:"state_text"`
	Endpoint  string `json:"endpoint"`
}

type stateClient struct {
	ID        string        `json:"id"`
	State     string        `json:"state"`
	StateText string        `json:"state_text"`
	Address   string        `json:"address"`
	Version   string        `json:"version"`
	LastSeen  string        `json:"last_seen"`
	Tunnels   []stateTunnel `json:"tunnels"`
}

// stateJSON feeds the script that refreshes states every 5 seconds.
func (a *App) stateJSON(w http.ResponseWriter, r *http.Request, s *session) {
	out := []stateClient{}
	for _, c := range a.cfg.Backend.Status() {
		sc := stateClient{ID: c.ID, State: c.State, StateText: clientStateText(c.State), Address: c.Address, Version: c.Version, LastSeen: when(c.LastSeen), Tunnels: []stateTunnel{}}
		for _, t := range c.Tunnels {
			sc.Tunnels = append(sc.Tunnels, stateTunnel{t.Name, t.State, stateText(t.State), t.Endpoint})
		}
		out = append(out, sc)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// New client.

type tunnelRow struct {
	Name string
	Kind proto.Kind
	Port string
}

type newClientData struct {
	Label       string
	Rows        []tunnelRow
	SuggestPort int
	Ports       string
	Lifetimes   []joinLifetime
	Lifetime    string // the chosen joinLifetime's Value
}

// A joinLifetime is one of the lifetimes the forms offer for a join code. A
// longer one gives someone else time to run the join command; the code still
// works only once.
type joinLifetime struct {
	Value string // the form value
	Text  string
	D     time.Duration
}

var joinLifetimes = []joinLifetime{
	{"24h", "24 hours", proto.JoinCodeLifetime},
	{"3d", "3 days", 3 * 24 * time.Hour},
	{"7d", "7 days", 7 * 24 * time.Hour},
	{"30d", "30 days", proto.MaxJoinCodeLifetime},
}

// parseLifetime reads the lifetime picked on a form. A form sent without one
// gets the default.
func parseLifetime(v string) (joinLifetime, error) {
	if v == "" {
		return joinLifetimes[0], nil
	}
	for _, l := range joinLifetimes {
		if l.Value == v {
			return l, nil
		}
	}
	return joinLifetimes[0], fmt.Errorf("Pick how long the join code works.")
}

func (a *App) newClientData() newClientData {
	d := newClientData{SuggestPort: a.cfg.Backend.SuggestPort(), Ports: a.cfg.Backend.TCPPorts().String(), Lifetimes: joinLifetimes, Lifetime: joinLifetimes[0].Value}
	d.Rows = []tunnelRow{{Kind: proto.KindWeb, Port: portText(d.SuggestPort)}}
	return d
}

func portText(p int) string {
	if p == 0 {
		return ""
	}
	return strconv.Itoa(p)
}

func (a *App) newClientPage(w http.ResponseWriter, r *http.Request, s *session) {
	a.render(w, http.StatusOK, "newclient", pageData{Title: "New client", SignedIn: true, Data: a.newClientData()})
}

// parseSpec reads one requested tunnel.
func parseSpec(name, kind, port string) (server.TunnelSpec, error) {
	sp := server.TunnelSpec{Name: strings.ToLower(strings.TrimSpace(name)), Kind: proto.Kind(kind)}
	if sp.Kind == "" {
		sp.Kind = proto.KindWeb
	}
	if sp.Kind == proto.KindTCP {
		p, err := strconv.Atoi(strings.TrimSpace(port))
		if err != nil {
			return sp, fmt.Errorf("Pick a public port for %s.", sp.Name)
		}
		sp.Port = p
	}
	return sp, nil
}

func (a *App) createClient(w http.ResponseWriter, r *http.Request, s *session) {
	r.ParseForm()
	d := a.newClientData()
	d.Label = strings.TrimSpace(r.PostFormValue("label"))
	life, formErr := parseLifetime(r.PostFormValue("expires"))
	d.Lifetime = life.Value
	names, kinds, ports := r.PostForm["name"], r.PostForm["kind"], r.PostForm["port"]
	d.Rows = nil
	var specs []server.TunnelSpec
	for i := range names {
		row := tunnelRow{Name: names[i]}
		if i < len(kinds) {
			row.Kind = proto.Kind(kinds[i])
		}
		if i < len(ports) {
			row.Port = ports[i]
		}
		d.Rows = append(d.Rows, row)
		if strings.TrimSpace(row.Name) == "" {
			continue
		}
		sp, err := parseSpec(row.Name, string(row.Kind), row.Port)
		if err != nil && formErr == nil {
			formErr = err
		}
		specs = append(specs, sp)
	}
	if len(d.Rows) == 0 {
		d.Rows = a.newClientData().Rows
	}
	if formErr == nil && len(specs) == 0 {
		formErr = fmt.Errorf("Add at least one tunnel.")
	}
	var rec server.ClientRecord
	var code string
	if formErr == nil {
		rec, code, formErr = a.cfg.Backend.CreateClient(d.Label, specs, life.D)
	}
	if formErr != nil {
		a.render(w, http.StatusUnprocessableEntity, "newclient", pageData{Title: "New client", SignedIn: true, Error: sentence(formErr), Data: d})
		return
	}
	var parts []string
	for _, sp := range specs {
		if sp.Kind == proto.KindTCP {
			parts = append(parts, fmt.Sprintf("%s (tcp, port %d)", sp.Name, sp.Port))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%s)", sp.Name, sp.Kind))
		}
	}
	a.record(r, evAction, "Created client %q (%s) with tunnels %s, and a join code that works for %s", rec.Label, rec.ID, strings.Join(parts, ", "), life.Text)
	a.showJoinCode(w, r, s, rec.ID, code, life.Text)
}

// sentence makes an error read as a sentence on the page.
func sentence(err error) string {
	m := err.Error()
	if m == "" {
		return m
	}
	m = strings.ToUpper(m[:1]) + m[1:]
	if !strings.HasSuffix(m, ".") {
		m += "."
	}
	return m
}

// showJoinCode keeps the code in the session and sends the browser to the
// page that shows it once.
func (a *App) showJoinCode(w http.ResponseWriter, r *http.Request, s *session, id, code, life string) {
	a.sessions.update(s, func(s *session) { s.joinClient, s.joinCode, s.joinLife = id, code, life })
	http.Redirect(w, r, "/clients/"+id+"/join", http.StatusSeeOther)
}

func (a *App) joinPage(w http.ResponseWriter, r *http.Request, s *session) {
	id := r.PathValue("id")
	var code, life string
	a.sessions.update(s, func(s *session) {
		if s.joinClient == id {
			code, life = s.joinCode, s.joinLife
		}
		s.joinClient, s.joinCode, s.joinLife = "", "", ""
	})
	c, ok := a.cfg.Backend.ClientStatus(id)
	if !ok {
		a.notFound(w, "There is no such client.")
		return
	}
	if code == "" {
		http.Redirect(w, r, "/clients/"+id, http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, "joined", pageData{Title: "Join command", SignedIn: true, Data: struct {
		Client   server.ClientStatus
		Command  string
		Lifetime string
	}{c, fmt.Sprintf("sudo dari join %s %s", a.cfg.Backend.Domain(), code), life}})
}

// The client page.

type clientData struct {
	Client      server.ClientStatus
	SuggestPort int
	Ports       string
	Add         tunnelRow
	Lifetimes   []joinLifetime
}

func (a *App) clientPage(w http.ResponseWriter, r *http.Request, s *session) {
	a.showClient(w, http.StatusOK, r.PathValue("id"), "", nil)
}

func (a *App) showClient(w http.ResponseWriter, status int, id, errText string, add *tunnelRow) {
	c, ok := a.cfg.Backend.ClientStatus(id)
	if !ok {
		a.notFound(w, "There is no such client.")
		return
	}
	d := clientData{Client: c, SuggestPort: a.cfg.Backend.SuggestPort(), Ports: a.cfg.Backend.TCPPorts().String(), Lifetimes: joinLifetimes}
	d.Add = tunnelRow{Kind: proto.KindWeb, Port: portText(d.SuggestPort)}
	if add != nil {
		d.Add = *add
	}
	a.render(w, status, "client", pageData{Title: c.Label, SignedIn: true, Error: errText, Data: d})
}

// client looks up the client a change is for.
func (a *App) client(w http.ResponseWriter, r *http.Request) (server.ClientStatus, bool) {
	c, ok := a.cfg.Backend.ClientStatus(r.PathValue("id"))
	if !ok {
		a.notFound(w, "There is no such client.")
	}
	return c, ok
}

func (a *App) issueJoinCode(w http.ResponseWriter, r *http.Request, s *session) {
	c, ok := a.client(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	life, err := parseLifetime(r.PostFormValue("expires"))
	if err != nil {
		a.showClient(w, http.StatusUnprocessableEntity, c.ID, err.Error(), nil)
		return
	}
	code, err := a.cfg.Backend.IssueJoinCode(c.ID, life.D)
	if err != nil {
		a.showClient(w, http.StatusInternalServerError, c.ID, sentence(err), nil)
		return
	}
	a.record(r, evAction, "Issued a new join code for client %q (%s), which works for %s", c.Label, c.ID, life.Text)
	a.showJoinCode(w, r, s, c.ID, code, life.Text)
}

func (a *App) setClientDisabled(disabled bool) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, s *session) {
		c, ok := a.client(w, r)
		if !ok {
			return
		}
		if err := a.cfg.Backend.SetClientDisabled(c.ID, disabled); err != nil {
			a.showClient(w, http.StatusInternalServerError, c.ID, sentence(err), nil)
			return
		}
		verb := "Enabled"
		if disabled {
			verb = "Disabled"
		}
		a.record(r, evAction, "%s client %q (%s)", verb, c.Label, c.ID)
		http.Redirect(w, r, "/clients/"+c.ID, http.StatusSeeOther)
	}
}

func (a *App) deleteClientPage(w http.ResponseWriter, r *http.Request, s *session) {
	c, ok := a.client(w, r)
	if !ok {
		return
	}
	a.render(w, http.StatusOK, "delete", pageData{Title: "Delete " + c.Label, SignedIn: true, Data: c})
}

func (a *App) deleteClient(w http.ResponseWriter, r *http.Request, s *session) {
	c, ok := a.client(w, r)
	if !ok {
		return
	}
	if _, err := a.cfg.Backend.DeleteClient(c.ID); err != nil {
		a.showClient(w, http.StatusInternalServerError, c.ID, sentence(err), nil)
		return
	}
	var names []string
	for _, t := range c.Tunnels {
		names = append(names, t.Name)
	}
	detail := fmt.Sprintf("Deleted client %q (%s)", c.Label, c.ID)
	if len(names) > 0 {
		detail += " and its tunnels " + strings.Join(names, ", ")
	}
	a.record(r, evAction, "%s", detail)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) addTunnel(w http.ResponseWriter, r *http.Request, s *session) {
	c, ok := a.client(w, r)
	if !ok {
		return
	}
	row := tunnelRow{Name: r.PostFormValue("name"), Kind: proto.Kind(r.PostFormValue("kind")), Port: r.PostFormValue("port")}
	sp, err := parseSpec(row.Name, string(row.Kind), row.Port)
	if err == nil {
		_, err = a.cfg.Backend.AddTunnel(c.ID, sp)
	}
	if err != nil {
		a.showClient(w, http.StatusUnprocessableEntity, c.ID, sentence(err), &row)
		return
	}
	if sp.Kind == proto.KindTCP {
		a.record(r, evAction, "Added tunnel %s (tcp, port %d) to client %q (%s)", sp.Name, sp.Port, c.Label, c.ID)
	} else {
		a.record(r, evAction, "Added tunnel %s (%s) to client %q (%s)", sp.Name, sp.Kind, c.Label, c.ID)
	}
	http.Redirect(w, r, "/clients/"+c.ID, http.StatusSeeOther)
}

func (a *App) changeTunnel(w http.ResponseWriter, r *http.Request, s *session) {
	c, ok := a.client(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	found := false
	for _, t := range c.Tunnels {
		found = found || t.Name == name
	}
	if !found {
		a.notFound(w, fmt.Sprintf("%s has no tunnel named %q.", c.Label, name))
		return
	}
	var err error
	var detail string
	switch r.PathValue("action") {
	case "remove":
		_, err = a.cfg.Backend.RemoveTunnel(name)
		detail = fmt.Sprintf("Removed tunnel %s from client %q (%s)", name, c.Label, c.ID)
	case "disable":
		err = a.cfg.Backend.SetTunnelDisabled(name, true)
		detail = fmt.Sprintf("Disabled tunnel %s of client %q (%s)", name, c.Label, c.ID)
	case "enable":
		err = a.cfg.Backend.SetTunnelDisabled(name, false)
		detail = fmt.Sprintf("Enabled tunnel %s of client %q (%s)", name, c.Label, c.ID)
	case "web", "passthrough":
		kind := proto.Kind(r.PathValue("action"))
		err = a.cfg.Backend.SetTunnelKind(name, kind)
		detail = fmt.Sprintf("Switched tunnel %s of client %q (%s) to %s", name, c.Label, c.ID, kind)
	default:
		a.notFound(w, "There is no such change.")
		return
	}
	if err != nil {
		a.showClient(w, http.StatusUnprocessableEntity, c.ID, sentence(err), nil)
		return
	}
	a.record(r, evAction, "%s", detail)
	http.Redirect(w, r, "/clients/"+c.ID, http.StatusSeeOther)
}

// Activity.

func (a *App) activityPage(w http.ResponseWriter, r *http.Request, s *session) {
	events, err := a.activity.Read(1000)
	pd := pageData{Title: "Activity", SignedIn: true, Data: events}
	if err != nil {
		pd.Error = "The activity log can't be read: " + err.Error()
	}
	a.render(w, http.StatusOK, "activity", pd)
}

// Account.

func (a *App) accountPage(w http.ResponseWriter, r *http.Request, s *session) {
	a.render(w, http.StatusOK, "account", pageData{Title: "Settings", SignedIn: true})
}

// checkCurrent checks the current password on an account page, as a
// sign-in check.
func (a *App) checkCurrent(r *http.Request, pw string) bool {
	a.checks <- struct{}{}
	defer func() { <-a.checks }()
	a.acctMu.Lock()
	acct := a.acct
	a.acctMu.Unlock()
	if acct == nil {
		return false
	}
	ok, _ := checkPassword(acct.PasswordHash, pw)
	if !ok {
		a.limiter.fail(remoteIP(r))
	}
	return ok
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request, s *session) {
	fail := func(msg string) {
		a.render(w, http.StatusUnprocessableEntity, "account", pageData{Title: "Settings", SignedIn: true, Error: msg})
	}
	if !a.checkCurrent(r, r.PostFormValue("current")) {
		fail("The current password is wrong.")
		return
	}
	pw := r.PostFormValue("new")
	if err := CheckPasswordRules(pw); err != nil {
		fail(err.Error())
		return
	}
	if pw != r.PostFormValue("repeat") {
		fail("The two new passwords don't match.")
		return
	}
	hash := HashPassword(pw)
	a.acctMu.Lock()
	next := *a.acct
	next.PasswordHash = hash
	next.Changed = a.cfg.Now().UTC()
	err := a.saveAccountLocked(&next)
	a.acctMu.Unlock()
	if err != nil {
		fail("The new password can't be saved: " + err.Error())
		return
	}
	a.sessions.endOthers(s)
	a.record(r, evAction, "Changed the admin password, and signed out every other session")
	a.render(w, http.StatusOK, "account", pageData{Title: "Settings", SignedIn: true, Notice: "The password is changed. Every other session is signed out."})
}

func (a *App) startTOTP(w http.ResponseWriter, r *http.Request, s *session) {
	key, err := NewTOTP(a.cfg.Backend.Domain())
	if err != nil {
		a.render(w, http.StatusInternalServerError, "account", pageData{Title: "Settings", SignedIn: true, Error: sentence(err)})
		return
	}
	a.sessions.update(s, func(s *session) { s.pendingTOTP = key.String() })
	a.renderTOTP(w, http.StatusOK, key, "")
}

func (a *App) renderTOTP(w http.ResponseWriter, status int, key *otp.Key, errText string) {
	a.render(w, status, "totp", pageData{Title: "Replace TOTP", SignedIn: true, Error: errText, Data: key.Secret()})
}

func (a *App) pendingKey(s *session) *otp.Key {
	var u string
	a.sessions.update(s, func(s *session) { u = s.pendingTOTP })
	if u == "" {
		return nil
	}
	key, err := otp.NewKeyFromURL(u)
	if err != nil {
		return nil
	}
	return key
}

func (a *App) totpImage(w http.ResponseWriter, r *http.Request, s *session) {
	key := a.pendingKey(s)
	if key == nil {
		http.NotFound(w, r)
		return
	}
	img, err := key.Image(240, 240)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	png.Encode(w, img)
}

func (a *App) confirmTOTP(w http.ResponseWriter, r *http.Request, s *session) {
	key := a.pendingKey(s)
	if key == nil {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	if !a.checkCurrent(r, r.PostFormValue("current")) {
		a.renderTOTP(w, http.StatusUnprocessableEntity, key, "The current password is wrong.")
		return
	}
	step, ok := matchTOTP(key.Secret(), strings.TrimSpace(r.PostFormValue("code")), a.cfg.Now())
	if !ok {
		a.renderTOTP(w, http.StatusUnprocessableEntity, key, "That code doesn't match. Check the time on your phone, and enter the code the app shows now.")
		return
	}
	a.acctMu.Lock()
	next := *a.acct
	next.TOTPSecret = key.Secret()
	next.LastTOTPStep = step
	next.Changed = a.cfg.Now().UTC()
	err := a.saveAccountLocked(&next)
	a.acctMu.Unlock()
	if err != nil {
		a.renderTOTP(w, http.StatusInternalServerError, key, "The new secret can't be saved: "+err.Error())
		return
	}
	a.sessions.update(s, func(s *session) { s.pendingTOTP = "" })
	a.sessions.endOthers(s)
	a.record(r, evAction, "Replaced the TOTP secret, and signed out every other session")
	a.render(w, http.StatusOK, "account", pageData{Title: "Settings", SignedIn: true, Notice: "The TOTP secret is replaced. Use the new entry in your authenticator app from now on. Every other session is signed out."})
}

func (a *App) signOutEverywhere(w http.ResponseWriter, r *http.Request, s *session) {
	a.sessions.endOthers(nil)
	setCookie(w, "", -1)
	a.record(r, evAction, "Signed out everywhere")
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}
