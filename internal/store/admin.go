package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Admin is the admin account: admin.json. It holds a password hash and the
// TOTP secret, which checking a code needs in full.
type Admin struct {
	// PasswordHash is an Argon2id hash in the usual $argon2id$... form.
	PasswordHash string `json:"password_hash"`
	// TOTPSecret is base32, as authenticator apps take it.
	TOTPSecret string `json:"totp_secret"`
	// LastTOTPStep is the 30-second step of the last code accepted, so
	// that each code works once, across restarts too.
	LastTOTPStep int64     `json:"last_totp_step,omitempty"`
	Changed      time.Time `json:"changed"`
}

// AdminPath is where the admin account lives in a state folder.
func AdminPath(dir string) string { return filepath.Join(dir, "admin.json") }

// ReadAdmin reads admin.json. ok is false if there is none.
func ReadAdmin(dir string) (a *Admin, ok bool, err error) {
	a = new(Admin)
	if err := ReadJSON(AdminPath(dir), a); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return a, true, nil
}

// WriteAdmin writes admin.json atomically.
func WriteAdmin(dir string, a *Admin) error { return WriteJSON(AdminPath(dir), a) }

// ActivityRetention is how long activity.log keeps an entry.
const ActivityRetention = 90 * 24 * time.Hour

// Event is one line of activity.log: a sign-in, a failed sign-in, or an
// admin action. It never holds a password, code or key.
type Event struct {
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"`
	Address string    `json:"address,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// ActivityLog is activity.log: one JSON line per event, oldest first.
type ActivityLog struct {
	mu   sync.Mutex
	path string
}

// OpenActivity returns the activity log in a state folder.
func OpenActivity(dir string) *ActivityLog {
	return &ActivityLog{path: filepath.Join(dir, "activity.log")}
}

// Append adds an event and flushes it to disk.
func (l *ActivityLog) Append(e Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Read returns the events, newest first, up to limit of them (0 for all).
// A line that can't be read, such as one cut short by a crash, is skipped.
func (l *ActivityLog) Read(limit int) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	events, err := l.readLocked()
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	if limit > 0 && len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

func (l *ActivityLog) readLocked() ([]Event, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var events []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && !e.Time.IsZero() {
			events = append(events, e)
		}
	}
	return events, sc.Err()
}

// Prune drops events older than the retention period, rewriting the file
// atomically. It does nothing when nothing is old enough.
func (l *ActivityLog) Prune(now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	events, err := l.readLocked()
	if err != nil {
		return err
	}
	cut := now.Add(-ActivityRetention)
	keep := events[:0]
	for _, e := range events {
		if !e.Time.Before(cut) {
			keep = append(keep, e)
		}
	}
	if len(keep) == len(events) {
		return nil
	}
	var b []byte
	for _, e := range keep {
		line, _ := json.Marshal(e)
		b = append(append(b, line...), '\n')
	}
	return WriteFile(l.path, b)
}
