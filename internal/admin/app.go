// Package admin is the admin web app: a handful of plain pages at the
// server's own name, rendered on the server and embedded in the binary.
// It has one admin account, signed in with a password and a TOTP code.
package admin

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// Backend is the running server, as the admin web app sees it.
type Backend interface {
	Domain() string
	TCPPorts() server.PortRange
	SuggestPort() int
	Status() []server.ClientStatus
	ClientStatus(id string) (server.ClientStatus, bool)
	CreateClient(label string, specs []server.TunnelSpec, lifetime time.Duration) (server.ClientRecord, string, error)
	IssueJoinCode(clientID string, lifetime time.Duration) (string, error)
	SetClientDisabled(id string, disabled bool) error
	DeleteClient(id string) (server.ClientRecord, error)
	AddTunnel(clientID string, sp server.TunnelSpec) (server.TunnelRecord, error)
	RemoveTunnel(name string) (server.TunnelRecord, error)
	SetTunnelDisabled(name string, disabled bool) error
	SetTunnelKind(name string, kind proto.Kind) error
	CertProblems() []certs.Problem
}

// Config holds the admin web app's settings.
type Config struct {
	// StateDir is the server's state folder, holding admin.json and
	// activity.log.
	StateDir string
	Backend  Backend
	// Now tells the time. Nil uses time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// App is the admin web app.
type App struct {
	cfg      Config
	log      *slog.Logger
	handler  http.Handler
	sessions *sessions
	limiter  *signInLimiter
	checks   chan struct{} // at most two sign-in checks at once
	activity *store.ActivityLog
	pages    map[string]*template.Template

	acctMu    sync.Mutex
	acct      *store.Admin // nil until an account exists
	lastPrune time.Time
}

//go:embed web
var webFS embed.FS

// New loads the admin account, if there is one, and returns the app.
func New(cfg Config) (*App, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	acct, ok, err := store.ReadAdmin(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if !ok {
		acct = nil
	}
	a := &App{
		cfg:      cfg,
		log:      cfg.Logger,
		sessions: newSessions(cfg.Now),
		limiter:  newSignInLimiter(cfg.Now),
		checks:   make(chan struct{}, 2),
		activity: store.OpenActivity(cfg.StateDir),
		acct:     acct,
	}
	if err := a.parsePages(); err != nil {
		return nil, err
	}
	a.prune()
	a.handler = a.routes()
	return a, nil
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.handler.ServeHTTP(w, r) }

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))

	mux.HandleFunc("GET /signin", a.signInPage)
	mux.HandleFunc("POST /signin", a.signIn)
	mux.HandleFunc("POST /signout", a.auth(a.signOut))

	mux.HandleFunc("GET /{$}", a.auth(a.overview))
	mux.HandleFunc("GET /state.json", a.auth(a.stateJSON))
	mux.HandleFunc("GET /clients/new", a.auth(a.newClientPage))
	mux.HandleFunc("POST /clients/new", a.auth(a.createClient))
	mux.HandleFunc("GET /clients/{id}", a.auth(a.clientPage))
	mux.HandleFunc("GET /clients/{id}/join", a.auth(a.joinPage))
	mux.HandleFunc("POST /clients/{id}/join-code", a.auth(a.issueJoinCode))
	mux.HandleFunc("POST /clients/{id}/disable", a.auth(a.setClientDisabled(true)))
	mux.HandleFunc("POST /clients/{id}/enable", a.auth(a.setClientDisabled(false)))
	mux.HandleFunc("GET /clients/{id}/delete", a.auth(a.deleteClientPage))
	mux.HandleFunc("POST /clients/{id}/delete", a.auth(a.deleteClient))
	mux.HandleFunc("POST /clients/{id}/tunnels", a.auth(a.addTunnel))
	mux.HandleFunc("POST /clients/{id}/tunnels/{name}/{action}", a.auth(a.changeTunnel))

	mux.HandleFunc("GET /activity", a.auth(a.activityPage))
	mux.HandleFunc("GET /account", a.auth(a.accountPage))
	mux.HandleFunc("POST /account/password", a.auth(a.changePassword))
	mux.HandleFunc("POST /account/totp", a.auth(a.startTOTP))
	mux.HandleFunc("GET /account/totp.png", a.auth(a.totpImage))
	mux.HandleFunc("POST /account/totp/confirm", a.auth(a.confirmTOTP))
	mux.HandleFunc("POST /account/signout-everywhere", a.auth(a.signOutEverywhere))

	// Published apps live on subdomains, which browsers treat as the same
	// site: SameSite cookies don't stop their requests. Change requests
	// must come from the admin page itself.
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.log.Warn("admin: refused a change request from another page", "address", remoteIP(r), "path", r.URL.Path)
		http.Error(w, "This request didn't come from the admin page, so it was refused.", http.StatusForbidden)
	}))
	return securityHeaders(cop.Handler(mux))
}

// securityHeaders sets a strict Content Security Policy: only the page's
// own scripts, styles and images, and no framing.
func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

type ctxHandler func(w http.ResponseWriter, r *http.Request, s *session)

// auth lets signed-in requests through, and sends the rest to sign in.
func (a *App) auth(h ctxHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := a.sessions.get(r)
		if s == nil {
			if r.Method == http.MethodGet && r.URL.Path != "/state.json" {
				http.Redirect(w, r, "/signin", http.StatusSeeOther)
				return
			}
			http.Error(w, "You're signed out. Sign in again.", http.StatusUnauthorized)
			return
		}
		h(w, r, s)
	}
}

// remoteIP is the visitor's address without the port.
func remoteIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// Activity kinds.
const (
	evSignIn       = "signin"
	evSignInFailed = "signin_failed"
	evSignOut      = "signout"
	evAction       = "action"
	evReset        = "admin_reset"
)

// record adds an event to the activity log.
func (a *App) record(r *http.Request, kind, format string, args ...any) {
	e := store.Event{Time: a.cfg.Now().UTC(), Kind: kind, Detail: fmt.Sprintf(format, args...)}
	if r != nil {
		e.Address = remoteIP(r)
	}
	if err := a.activity.Append(e); err != nil {
		a.log.Error("admin: can't write the activity log", "error", err)
	}
	a.prune()
}

// prune drops activity older than 90 days, at most once a day.
func (a *App) prune() {
	now := a.cfg.Now()
	a.acctMu.Lock()
	due := now.Sub(a.lastPrune) >= 24*time.Hour
	if due {
		a.lastPrune = now
	}
	a.acctMu.Unlock()
	if due {
		if err := a.activity.Prune(now); err != nil {
			a.log.Error("admin: can't prune the activity log", "error", err)
		}
	}
}

// Reset sets a new password hash and TOTP secret and signs everyone out.
// server reset-admin calls it through the control socket. step is the
// TOTP step of the code that confirmed the secret, which can't be used
// again.
func (a *App) Reset(passwordHash, totpSecret string, step int64) error {
	if _, err := checkPassword(passwordHash, ""); errors.Is(err, errBadHash) {
		return err
	}
	acct := &store.Admin{PasswordHash: passwordHash, TOTPSecret: totpSecret, LastTOTPStep: step, Changed: a.cfg.Now().UTC()}
	a.acctMu.Lock()
	if err := store.WriteAdmin(a.cfg.StateDir, acct); err != nil {
		a.acctMu.Unlock()
		return err
	}
	a.acct = acct
	a.acctMu.Unlock()
	a.sessions.endOthers(nil)
	a.record(nil, evReset, "The admin password and TOTP secret were reset on the server, and everyone was signed out")
	return nil
}

// WriteAccount writes a new admin account straight to the state folder,
// for server reset-admin while the server is stopped.
func WriteAccount(stateDir, passwordHash, totpSecret string, step int64, now time.Time) error {
	acct := &store.Admin{PasswordHash: passwordHash, TOTPSecret: totpSecret, LastTOTPStep: step, Changed: now.UTC()}
	if err := store.WriteAdmin(stateDir, acct); err != nil {
		return err
	}
	return store.OpenActivity(stateDir).Append(store.Event{
		Time: now.UTC(), Kind: evReset,
		Detail: "The admin password and TOTP secret were reset on the server, and everyone was signed out",
	})
}

// StepOf returns the TOTP step of the code a secret gives now, if code
// matches. server reset-admin uses it to confirm the new secret.
func StepOf(secret, code string, now time.Time) (int64, bool) {
	return matchTOTP(secret, code, now)
}
