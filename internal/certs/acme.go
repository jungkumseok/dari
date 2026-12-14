package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
)

// ACMEConfig holds the settings for certificates from Let's Encrypt.
type ACMEConfig struct {
	// Dir is where certificates and account keys are kept.
	Dir string
	// Email is sent to Let's Encrypt, if set.
	Email string
	// Staging uses Let's Encrypt's staging service.
	Staging bool
	// HTTPSAddr is the address the front door listens on. Certificate
	// checks on port 443 arrive there, also when Nginx passes them through.
	HTTPSAddr string
	// HTTPAddr is the address of the plain HTTP listener. Empty means
	// there is none, and only the check on port 443 is used.
	HTTPAddr string
	// Logger receives CertMagic's logs. Nil uses slog.Default().
	Logger *slog.Logger

	// For tests: another ACME directory, the roots it is served under, and
	// one challenge type only.
	CA           string
	TrustedRoots *x509.CertPool
	OnlyHTTP     bool
	OnlyTLSALPN  bool
	Now          func() time.Time
}

// Problem is a name whose certificate isn't there yet, or couldn't be
// renewed.
type Problem struct {
	Name string `json:"name"`
	// Error is the last failure. Empty means the first attempt is still
	// running.
	Error string    `json:"error,omitempty"`
	Since time.Time `json:"since"`
	// HasCert is true when an older certificate is still being served.
	HasCert bool `json:"has_cert"`
}

// ACME gets certificates from Let's Encrypt for the names it is told to
// manage, keeps them on disk and renews them.
type ACME struct {
	cache  *certmagic.Cache
	magic  *certmagic.Config
	issuer *certmagic.ACMEIssuer
	log    *slog.Logger
	now    func() time.Time

	ctx    context.Context
	cancel context.CancelFunc

	mu    sync.Mutex
	names map[string]*nameState
}

type nameState struct {
	cancel  context.CancelFunc
	hasCert bool
	err     string
	since   time.Time
}

// NewACME sets up CertMagic. Nothing is requested until Manage.
func NewACME(c ACMEConfig) (*ACME, error) {
	log := c.Logger
	if log == nil {
		log = slog.Default()
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	a := &ACME{log: log, now: now, names: make(map[string]*nameState)}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	zl := zapLogger(log.With("part", "certificates"))

	a.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return a.magic, nil },
		Logger:           zl,
	})
	a.magic = certmagic.New(a.cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: c.Dir},
		Logger:  zl,
		OnEvent: a.onEvent,
	})

	ca := certmagic.LetsEncryptProductionCA
	if c.Staging {
		ca = certmagic.LetsEncryptStagingCA
	}
	if c.CA != "" {
		ca = c.CA
	}
	httpsHost, httpsPort, err := splitPort(c.HTTPSAddr)
	if err != nil {
		return nil, fmt.Errorf("https address: %w", err)
	}
	tmpl := certmagic.ACMEIssuer{
		CA: ca,
		// After a failure CertMagic checks against the staging service
		// before trying again, which spares the production limits. For any
		// other directory there is nothing to check against.
		TestCA:       certmagic.LetsEncryptStagingCA,
		Email:        c.Email,
		Agreed:       true,
		TrustedRoots: c.TrustedRoots,
		// CertMagic tries to listen on the check ports itself. The server
		// holds them already, so it hands the checks to the server.
		ListenHost:              httpsHost,
		AltTLSALPNPort:          httpsPort,
		DisableHTTPChallenge:    c.HTTPAddr == "" || c.OnlyTLSALPN,
		DisableTLSALPNChallenge: c.OnlyHTTP,
		Logger:                  zl,
	}
	if ca != certmagic.LetsEncryptProductionCA {
		tmpl.TestCA = ca
	}
	if c.HTTPAddr != "" {
		_, httpPort, err := splitPort(c.HTTPAddr)
		if err != nil {
			return nil, fmt.Errorf("http address: %w", err)
		}
		tmpl.AltHTTPPort = httpPort
	}
	a.issuer = certmagic.NewACMEIssuer(a.magic, tmpl)
	a.magic.Issuers = []certmagic.Issuer{a.issuer}
	return a, nil
}

func splitPort(addr string) (string, int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return "", 0, err
	}
	return host, n, nil
}

// Manage starts getting and renewing certificates for names. Certificates
// already on disk are used as they are.
func (a *ACME) Manage(names []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, name := range names {
		if _, ok := a.names[name]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(a.ctx)
		a.names[name] = &nameState{cancel: cancel, since: a.now()}
		go func() {
			// ManageAsync loads a saved certificate before it returns,
			// and requests a new one in the background, retrying with
			// growing delays.
			if err := a.magic.ManageAsync(ctx, []string{name}); err != nil && ctx.Err() == nil {
				a.setFailed(name, err)
			}
		}()
	}
}

// Unmanage stops renewing the names' certificates. They stay on disk until
// they expire, so assigning a name again soon needs no new certificate.
func (a *ACME) Unmanage(names []string) {
	a.mu.Lock()
	var subjects []certmagic.SubjectIssuer
	for _, name := range names {
		st, ok := a.names[name]
		if !ok {
			continue
		}
		st.cancel()
		delete(a.names, name)
		subjects = append(subjects, certmagic.SubjectIssuer{Subject: name})
	}
	a.mu.Unlock()
	if len(subjects) > 0 {
		a.cache.RemoveManaged(subjects)
	}
}

// Managed returns the names being managed, sorted.
func (a *ACME) Managed() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var names []string
	for n := range a.names {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// GetCertificate returns the certificate for a managed name, or answers a
// certificate check on port 443.
func (a *ACME) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	a.mu.Lock()
	_, ok := a.names[strings.ToLower(hello.ServerName)]
	a.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
	}
	return a.magic.GetCertificate(hello)
}

// HandleHTTPChallenge answers a certificate check on port 80, and reports
// whether the request was one.
func (a *ACME) HandleHTTPChallenge(w http.ResponseWriter, r *http.Request) bool {
	return a.issuer.HandleHTTPChallenge(w, r)
}

// Problems lists the names without a valid certificate, and those whose
// renewal failed.
func (a *ACME) Problems() []Problem {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Problem
	for name, st := range a.names {
		if st.hasCert && st.err == "" {
			continue
		}
		out = append(out, Problem{Name: name, Error: st.err, Since: st.since, HasCert: st.hasCert})
	}
	slices.SortFunc(out, func(x, y Problem) int { return strings.Compare(x.Name, y.Name) })
	return out
}

// Stop ends renewals and background requests.
func (a *ACME) Stop() {
	a.cancel()
	a.cache.Stop()
}

func (a *ACME) onEvent(_ context.Context, event string, data map[string]any) error {
	switch event {
	case "cached_managed_cert":
		// Only now can handshakes get the certificate: from a saved one
		// at start, or from a new one, just after cert_obtained.
		names, _ := data["sans"].([]string)
		a.mu.Lock()
		for _, n := range names {
			if st, ok := a.names[n]; ok {
				st.hasCert = true
			}
		}
		a.mu.Unlock()
	case "cert_obtained":
		// The certificate is saved but not yet served: a first one is
		// served after cached_managed_cert, and a renewal replaces the
		// served one without an event, the old one serving meanwhile.
		// So this clears a failure but doesn't set hasCert.
		name, _ := data["identifier"].(string)
		a.mu.Lock()
		if st, ok := a.names[name]; ok {
			st.err, st.since = "", a.now()
		}
		a.mu.Unlock()
		a.log.Info("certificate obtained", "name", name)
	case "cert_failed":
		name, _ := data["identifier"].(string)
		err, _ := data["error"].(error)
		a.setFailed(name, err)
	}
	return nil
}

func (a *ACME) setFailed(name string, err error) {
	msg := describe(err)
	a.mu.Lock()
	st, ok := a.names[name]
	if ok {
		if st.err == "" {
			st.since = a.now()
		}
		st.err = msg
	}
	a.mu.Unlock()
	if ok {
		a.log.Warn("couldn't get a certificate; trying again later", "name", name, "error", msg)
	}
}

// describe shortens an ACME failure to what the admin needs: Let's
// Encrypt's own explanation where there is one.
func describe(err error) string {
	if err == nil {
		return "unknown error"
	}
	var p acme.Problem
	if errors.As(err, &p) {
		if p.Detail != "" {
			return p.Detail
		}
		return p.Error()
	}
	return err.Error()
}

// Dir returns where certificates are kept below a state folder.
func Dir(stateDir string) string { return filepath.Join(stateDir, "certs") }
