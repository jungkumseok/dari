package e2e

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/admin"
)

// A wrong password and a wrong TOTP code get the same response, and a code
// can't be used twice. The sixth failed sign-in from one address is
// refused.
func TestAdminSignIn(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	// The real cost settings, so that the timing check means something.
	pw, secret := s.withAdmin(admin.DefaultArgon2)
	b := newBrowser(t, s, pw, secret)

	wrongCode := func() string {
		c, _ := admin.TOTPCode(secret, s.clock.now().Add(-time.Hour))
		return c
	}
	attempt := func(password, code string) (int, string, time.Duration) {
		start := time.Now()
		status, body := b.post("/signin", url.Values{"password": {password}, "code": {code}})
		return status, body, time.Since(start)
	}

	// hashTime times one hash at the same settings, next to the attempts.
	hashTime := func() time.Duration {
		start := time.Now()
		admin.HashPasswordWith(pw, admin.DefaultArgon2)
		return time.Since(start)
	}

	var badPW, badCode, hashes []time.Duration
	var pages []string
	for range 2 {
		hashes = append(hashes, hashTime())
		status, body, d := attempt("wrong password!!", b.code())
		if status != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", status)
		}
		badPW = append(badPW, d)
		pages = append(pages, body)
		status, body, d = attempt(pw, wrongCode())
		if status != http.StatusUnauthorized {
			t.Fatalf("wrong code: %d", status)
		}
		badCode = append(badCode, d)
		pages = append(pages, body)
	}
	for _, p := range pages[1:] {
		if p != pages[0] {
			t.Fatalf("failed sign-ins got different pages:\n%s\n---\n%s", pages[0], p)
		}
	}
	if got := pageError(pages[0]); got != "The password or the code is wrong." {
		t.Fatalf("message %q", got)
	}
	// Both failures must hash the password: a check that stopped early on
	// one of them would answer in a millisecond, telling which part was
	// wrong. Other tests running at once only make the attempts slower,
	// so the check is a lower bound against the quickest hash seen.
	hashes = append(hashes, hashTime())
	h, a, c := slices.Min(hashes), slices.Min(badPW), slices.Min(badCode)
	t.Logf("a hash took %v, a wrong password %v, a wrong code %v", h.Round(time.Millisecond), a.Round(time.Millisecond), c.Round(time.Millisecond))
	if a < h/4 || c < h/4 {
		t.Errorf("a wrong password took %v and a wrong code %v, while a hash takes %v: both should hash the password", a, c, h)
	}

	// Four failures so far. A good sign-in clears them.
	code := b.code()
	if status, body, _ := attempt(pw, code); status != http.StatusOK || !strings.Contains(body, "<h1>Clients</h1>") {
		t.Fatalf("a good sign-in: %d %s", status, pageError(body))
	}
	b.mustPost("/signout", nil)
	// The same code again, still within its 30 seconds, is refused.
	if status, body, _ := attempt(pw, code); status != http.StatusUnauthorized || pageError(body) != "The password or the code is wrong." {
		t.Fatalf("a code used twice: %d %s", status, pageError(body))
	}
	// So is the code of the step before, which one sign-in already passed.
	prev, _ := admin.TOTPCode(secret, s.clock.now().Add(-30*time.Second))
	if status, _, _ := attempt(pw, prev); status != http.StatusUnauthorized {
		t.Fatalf("an older code after a newer one was used: %d", status)
	}

	// Two failures above; three more make five.
	for range 3 {
		if status, _, _ := attempt(pw, wrongCode()); status != http.StatusUnauthorized {
			t.Fatalf("a failure: %d", status)
		}
	}
	status, body, _ := attempt(pw, b.code())
	if status != http.StatusTooManyRequests || pageError(body) != "Too many failed sign-ins from your address. Try again in 15 minutes." {
		t.Fatalf("the sixth sign-in, with the right password and code: %d %q", status, pageError(body))
	}
	s.clock.advance(15 * time.Minute)
	b.signIn()

	// Sessions end after 30 minutes idle.
	if status, body := b.get("/"); status != 200 || !strings.Contains(body, "<h1>Clients</h1>") {
		t.Fatal("not signed in")
	}
	s.clock.advance(31 * time.Minute)
	if _, body := b.get("/"); !strings.Contains(body, "Sign in to dari") {
		t.Fatal("a session idle for 31 minutes still works")
	}
	// And after 12 hours in all, however busy.
	b.signIn()
	for range 25 {
		s.clock.advance(29 * time.Minute)
		b.get("/")
	}
	if _, body := b.get("/"); !strings.Contains(body, "Sign in to dari") {
		t.Fatal("a session 12 hours old still works")
	}

	// The activity log has the sign-ins and failures, and no secrets.
	b.signIn()
	_, act := b.get("/activity")
	for _, want := range []string{"Signed in", "Failed sign-in", "Signed out", "Sign-in refused: too many failed sign-ins from this address"} {
		if !strings.Contains(act, want) {
			t.Errorf("the Activity page doesn't show %q", want)
		}
	}
	if strings.Contains(act, pw) || strings.Contains(act, code) {
		t.Error("the Activity page shows a password or code")
	}
}

// The account page: change the password, replace TOTP, sign out
// everywhere.
func TestAdminAccount(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	pw, secret := s.withAdmin(cheapArgon2)
	b := newBrowser(t, s, pw, secret)
	other := newBrowser(t, s, pw, secret)
	b.signIn()
	other.signIn()

	if status, body := b.post("/account/password", url.Values{"current": {"nope nope nope"}, "new": {"a new password here"}, "repeat": {"a new password here"}}); status != 422 || pageError(body) != "The current password is wrong." {
		t.Fatalf("wrong current password: %d %s", status, pageError(body))
	}
	if _, body := b.post("/account/password", url.Values{"current": {pw}, "new": {"short"}, "repeat": {"short"}}); pageError(body) != "The password needs at least 12 characters." {
		t.Fatalf("short password: %s", pageError(body))
	}
	b.mustPost("/account/password", url.Values{"current": {pw}, "new": {"a new password here"}, "repeat": {"a new password here"}})
	b.password = "a new password here"
	if _, body := other.get("/"); !strings.Contains(body, "Sign in to dari") {
		t.Fatal("the other session survived a password change")
	}
	if _, body := b.get("/"); !strings.Contains(body, "<h1>Clients</h1>") {
		t.Fatal("changing the password signed out the session that did it")
	}

	page := b.mustPost("/account/totp", nil)
	m := regexpSecret.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no secret on the page:\n%s", page)
	}
	if status, _ := b.get("/account/totp.png"); status != 200 {
		t.Fatalf("the QR code: %d", status)
	}
	newSecret := m[1]
	s.clock.advance(30 * time.Second)
	code, _ := admin.TOTPCode(newSecret, s.clock.now())
	b.mustPost("/account/totp/confirm", url.Values{"current": {b.password}, "code": {code}})
	b.secret = newSecret
	b.mustPost("/signout", nil)
	b.signIn()

	other.password, other.secret = b.password, b.secret
	other.signIn()
	b.mustPost("/account/signout-everywhere", nil)
	if _, body := other.get("/"); !strings.Contains(body, "Sign in to dari") {
		t.Fatal("sign out everywhere left a session")
	}
	_, act := func() (int, string) { b.signIn(); return b.get("/activity") }()
	for _, want := range []string{"Changed the admin password", "Replaced the TOTP secret", "Signed out everywhere", "Signed out"} {
		if !strings.Contains(act, want) {
			t.Errorf("the Activity page doesn't show %q", want)
		}
	}
}

var regexpSecret = regexp.MustCompile(`<code class="secret">([A-Z2-7]+)</code>`)
