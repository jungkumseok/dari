package admin

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

// Session limits. Sessions live in memory, so a restart signs the admin out.
const (
	sessionIdle  = 30 * time.Minute
	sessionTotal = 12 * time.Hour
	// cookieName has the __Host- prefix, so no subdomain can set or
	// replace it.
	cookieName = "__Host-dari-session"
)

type session struct {
	token   string
	created time.Time
	used    time.Time
	// pendingTOTP is a new TOTP secret waiting for its first code.
	pendingTOTP string
	// joinCode is a join command to show once, for joinClient. joinLife
	// says how long it works, as the form offered it.
	joinCode   string
	joinClient string
	joinLife   string
}

type sessions struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]*session
}

func newSessions(now func() time.Time) *sessions {
	return &sessions{now: now, m: make(map[string]*session)}
}

func (ss *sessions) create() *session {
	b := make([]byte, 32)
	rand.Read(b)
	now := ss.now()
	s := &session{token: base64.RawURLEncoding.EncodeToString(b), created: now, used: now}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for t, old := range ss.m {
		if ss.expired(old, now) {
			delete(ss.m, t)
		}
	}
	ss.m[s.token] = s
	return s
}

func (ss *sessions) expired(s *session, now time.Time) bool {
	return now.Sub(s.used) >= sessionIdle || now.Sub(s.created) >= sessionTotal
}

// get returns the request's session, and marks it used.
func (ss *sessions) get(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s := ss.m[c.Value]
	if s == nil {
		return nil
	}
	now := ss.now()
	if ss.expired(s, now) {
		delete(ss.m, s.token)
		return nil
	}
	s.used = now
	return s
}

// update runs f on a session under the lock.
func (ss *sessions) update(s *session, f func(*session)) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	f(s)
}

func (ss *sessions) end(s *session) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	delete(ss.m, s.token)
}

// endOthers ends every session but keep, which may be nil.
func (ss *sessions) endOthers(keep *session) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for t, s := range ss.m {
		if s != keep {
			delete(ss.m, t)
		}
	}
}

func setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// signInLimiter blocks an address for 15 minutes after five failed
// sign-ins.
type signInLimiter struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]*signInFailures
}

type signInFailures struct {
	n     int
	last  time.Time
	until time.Time
}

const (
	signInFailLimit = 5
	signInBlock     = 15 * time.Minute
)

func newSignInLimiter(now func() time.Time) *signInLimiter {
	return &signInLimiter{now: now, m: make(map[string]*signInFailures)}
}

func (l *signInLimiter) blocked(addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.m[addr]
	return f != nil && l.now().Before(f.until)
}

func (l *signInLimiter) fail(addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.m) > 10000 {
		for k, f := range l.m {
			if now.Sub(f.last) > signInBlock {
				delete(l.m, k)
			}
		}
	}
	f := l.m[addr]
	if f == nil || now.Sub(f.last) > signInBlock {
		f = &signInFailures{}
		l.m[addr] = f
	}
	f.n++
	f.last = now
	if f.n >= signInFailLimit {
		f.until = now.Add(signInBlock)
		f.n = 0
	}
}

func (l *signInLimiter) succeed(addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, addr)
}
