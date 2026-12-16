package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// clock is a server clock that tests can move forward.
type clock struct{ offset atomic.Int64 }

func (c *clock) now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *clock) advance(d time.Duration) { c.offset.Add(int64(d)) }

// storeServer is a server with a state folder, for the step 2 tests. It can
// be stopped and started again on the same address.
type storeServer struct {
	t      *testing.T
	domain string // the server's domain; tunnel.example.com unless set
	ca     *testCA
	src    *certs.Files
	dir    string
	clock  *clock
	ports  server.PortRange
	logs   *syncBuffer
	used   int // TCP ports handed out
	addr   string
	srv    *server.Server
	admin  *admin.App
	stopMu sync.Mutex

	// For certificates from an ACME server: a new source for each start,
	// and the plain HTTP address for its checks.
	newCerts func() server.CertSource
	certs    server.CertSource
	httpAddr string
	roots    *x509.CertPool // what visitors and clients trust; nil means ca's
}

// trust returns the roots that the server's certificates chain to.
func (s *storeServer) trust() *x509.CertPool {
	if s.roots != nil {
		return s.roots
	}
	return s.ca.pool
}

// syncBuffer collects logs from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newStoreServer(t *testing.T) *storeServer {
	t.Helper()
	return newStoreServerWith(t, nil)
}

// newStoreServerWith lets setup change the server before it first starts.
func newStoreServerWith(t *testing.T, setup func(*storeServer)) *storeServer {
	t.Helper()
	p := freePort(t)
	s := &storeServer{
		t: t, ca: newCA(t, "dari test CA"), dir: t.TempDir(), clock: &clock{},
		ports: server.PortRange{Min: p, Max: p + 9}, logs: &syncBuffer{},
		addr: "127.0.0.1:0", domain: domain,
	}
	if setup != nil {
		setup(s)
	}
	src, err := certs.NewStatic(s.ca.issue(t, s.domain, "*."+s.domain))
	if err != nil {
		t.Fatal(err)
	}
	s.src = src
	s.start()
	t.Cleanup(s.stop)
	return s
}

func (s *storeServer) start() {
	s.t.Helper()
	db, err := store.OpenServer(s.dir)
	if err != nil {
		s.t.Fatal(err)
	}
	var app *admin.App
	var src server.CertSource = s.src
	if s.newCerts != nil {
		s.certs = s.newCerts()
		src = s.certs
	}
	srv, err := server.New(server.Config{
		Domain:       s.domain,
		HTTPSAddr:    s.addr,
		HTTPAddr:     s.httpAddr,
		TCPHost:      "127.0.0.1",
		Certificates: src,
		Admin:        http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { app.ServeHTTP(w, r) }),
		Store:        db,
		TCPPorts:     s.ports,
		Now:          s.clock.now,
		Logger:       loggerTo(s.logs),
	})
	if err != nil {
		s.t.Fatal(err)
	}
	app, err = admin.New(admin.Config{StateDir: s.dir, Backend: srv, Now: s.clock.now, Logger: loggerTo(s.logs)})
	if err != nil {
		s.t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.stopMu.Lock()
	s.srv = srv
	s.admin = app
	s.addr = srv.Addr().String()
	s.stopMu.Unlock()
}

func (s *storeServer) stop() {
	s.stopMu.Lock()
	srv := s.srv
	s.srv = nil
	s.stopMu.Unlock()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	if m, ok := s.certs.(server.CertManager); ok {
		m.Stop()
	}
}

func (s *storeServer) restart() {
	s.stop()
	s.start()
}

// clientConfig is a client config for a machine with a new key.
func (s *storeServer) clientConfig(clientID string) client.Config {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	return client.Config{
		Server:     s.addr,
		ServerName: domain,
		RootCAs:    s.trust(),
		ClientID:   clientID,
		Key:        key,
		Logger:     testLogger(),
	}
}

// createClient registers a client with the usual three tunnels.
func (s *storeServer) createClient(label string) (server.ClientRecord, string) {
	s.t.Helper()
	port := s.ports.Min + s.used
	s.used++
	rec, code, err := s.srv.CreateClient(label, []server.TunnelSpec{
		{Name: label + "-web", Kind: proto.KindWeb},
		{Name: label + "-pass", Kind: proto.KindPassthrough},
		{Name: label + "-tcp", Kind: proto.KindTCP, Port: port},
	}, 0)
	if err != nil {
		s.t.Fatal(err)
	}
	return rec, code
}

func runClient(t *testing.T, cfg client.Config) *client.Client {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return c
}

func joinErrCode(err error) string {
	var re *proto.RemoteError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

// A join code works once, and fails after use or after 24 hours.
func TestJoinCodeOnce(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	rec, code := s.createClient("thinkpad")

	a := s.clientConfig(rec.ID)
	res, err := client.Join(context.Background(), a, code)
	if err != nil {
		t.Fatalf("first join: %v", err)
	}
	if res.Label != "thinkpad" || len(res.Tunnels) != 3 {
		t.Fatalf("first join: label %q, %d tunnels", res.Label, len(res.Tunnels))
	}

	// The same code from another machine fails.
	b := s.clientConfig(rec.ID)
	_, err = client.Join(context.Background(), b, code)
	if joinErrCode(err) != proto.ErrJoinExpired {
		t.Fatalf("second join with a used code: %v, want join_expired", err)
	}
	if want := "This join code has expired or was already used. Ask the admin for a new one."; err.Error() != want {
		t.Fatalf("message %q, want %q", err.Error(), want)
	}

	// The first machine joining again, as after a dropped link, is fine:
	// its key already matches the record.
	if _, err := client.Join(context.Background(), a, code); err != nil {
		t.Fatalf("first machine joining again: %v", err)
	}

	saved, _ := s.srv.Client(rec.ID)
	if !bytes.Equal(saved.PublicKey, a.Key.Public().(ed25519.PublicKey)) || len(saved.JoinCodeHash) != 0 {
		t.Fatalf("record after join: key saved %v, code hash kept %v", len(saved.PublicKey) > 0, len(saved.JoinCodeHash) > 0)
	}
}

func TestJoinCodeExpires(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	rec, _ := s.createClient("laptop")

	s.clock.advance(24*time.Hour - time.Minute)
	other, _ := s.srv.IssueJoinCode(rec.ID, 0) // a fresh code, to show the clock works
	s.clock.advance(2 * time.Minute)
	_, err := client.Join(context.Background(), s.clientConfig(rec.ID), other)
	if err != nil {
		t.Fatalf("a code 2 minutes old: %v", err)
	}

	rec2, code2 := s.createClient("desktop")
	s.clock.advance(24*time.Hour + time.Second)
	_, err = client.Join(context.Background(), s.clientConfig(rec2.ID), code2)
	if joinErrCode(err) != proto.ErrJoinExpired {
		t.Fatalf("a code 24 hours old: %v, want join_expired", err)
	}
	// A wrong code and an unknown client get the same answer.
	_, err = client.Join(context.Background(), s.clientConfig("zzzzzz"), proto.NewJoinCode("zzzzzz"))
	if joinErrCode(err) != proto.ErrJoinExpired {
		t.Fatalf("an unknown client: %v, want join_expired", err)
	}
}

// An admin can give a join code a longer or shorter life than 24 hours, up
// to 30 days.
func TestJoinCodeLifetime(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	week := 7 * 24 * time.Hour
	rec, code, err := s.srv.CreateClient("colleague", []server.TunnelSpec{{Name: "colleague-web"}}, week)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := s.srv.ClientStatus(rec.ID)
	if d := st.JoinExpires.Sub(s.clock.now()); !st.JoinPending || d < week-time.Minute || d > week {
		t.Fatalf("a week-long code: pending %v, expires in %v", st.JoinPending, d)
	}
	other, _ := s.createClient("short")
	short, err := s.srv.IssueJoinCode(other.ID, 3*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Past 3 days, the 3-day code no longer works, and the week-long one does.
	s.clock.advance(3*24*time.Hour + time.Second)
	if _, err := client.Join(context.Background(), s.clientConfig(other.ID), short); joinErrCode(err) != proto.ErrJoinExpired {
		t.Fatalf("a 3-day code after 3 days: %v, want join_expired", err)
	}
	if st, _ := s.srv.ClientStatus(other.ID); st.JoinPending || !st.JoinExpires.IsZero() {
		t.Fatalf("after its code expired: pending %v, expires %v", st.JoinPending, st.JoinExpires)
	}
	s.clock.advance(4*24*time.Hour - 2*time.Minute)
	if _, err := client.Join(context.Background(), s.clientConfig(rec.ID), code); err != nil {
		t.Fatalf("a week-long code after 6 days and 23 hours: %v", err)
	}
	if st, _ := s.srv.ClientStatus(rec.ID); st.JoinPending || !st.JoinExpires.IsZero() {
		t.Fatalf("after joining: pending %v, expires %v", st.JoinPending, st.JoinExpires)
	}

	// 30 days is the most.
	if _, err := s.srv.IssueJoinCode(rec.ID, proto.MaxJoinCodeLifetime); err != nil {
		t.Fatalf("a 30-day code: %v", err)
	}
	for _, d := range []time.Duration{proto.MaxJoinCodeLifetime + time.Second, -time.Hour} {
		if _, err := s.srv.IssueJoinCode(rec.ID, d); err == nil || err.Error() != "a join code can work for up to 30 days" {
			t.Fatalf("a code lasting %v: %v", d, err)
		}
		if _, _, err := s.srv.CreateClient("too-long", []server.TunnelSpec{{Name: "too-long"}}, d); err == nil {
			t.Fatalf("a client whose code lasts %v was created", d)
		}
	}
}

// rawSignIn runs hello, challenge and proof by hand, with sign choosing the
// signature to send, and returns the server's answer.
func rawSignIn(t *testing.T, s *storeServer, clientID string, sign func(cs tls.ConnectionState, nonce []byte) []byte) (*proto.Message, error) {
	t.Helper()
	tc, err := tls.Dial("tcp", s.addr, &tls.Config{ServerName: domain, RootCAs: s.ca.pool, NextProtos: []string{proto.ALPN}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	mux, err := yamux.Client(tc, proto.MuxConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	st, err := mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(10 * time.Second))
	enc, dec := proto.NewEncoder(st), proto.NewDecoder(st)
	enc.Send(&proto.Message{Type: proto.TypeHello, ClientID: clientID, Instance: "raw", Version: "test"})
	ch, err := dec.Expect(proto.TypeChallenge)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := proto.DecodeBytes(ch.Nonce)
	enc.Send(&proto.Message{Type: proto.TypeProof, Signature: proto.EncodeBytes(sign(tc.ConnectionState(), nonce))})
	return dec.Expect(proto.TypeWelcome)
}

// A signature replayed on a second connection is rejected.
func TestReplayedSignature(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	rec, code := s.createClient("thinkpad")
	cfg := s.clientConfig(rec.ID)
	if _, err := client.Join(context.Background(), cfg, code); err != nil {
		t.Fatal(err)
	}

	var captured []byte
	if _, err := rawSignIn(t, s, rec.ID, func(cs tls.ConnectionState, nonce []byte) []byte {
		captured, _ = proto.Sign(cfg.Key, cs, nonce)
		return captured
	}); err != nil {
		t.Fatalf("honest sign-in: %v", err)
	}
	_, err := rawSignIn(t, s, rec.ID, func(tls.ConnectionState, []byte) []byte { return captured })
	if joinErrCode(err) != proto.ErrAuthFailed {
		t.Fatalf("replayed signature: %v, want auth_failed", err)
	}
	// An unknown client ID gets the same answer as a bad signature.
	_, err = rawSignIn(t, s, "nosuch", func(tls.ConnectionState, []byte) []byte { return captured })
	if joinErrCode(err) != proto.ErrAuthFailed {
		t.Fatalf("unknown client: %v, want auth_failed", err)
	}
}

// Joining with a new code while the old machine is online replaces it,
// and client and tunnel records survive a server restart.
func TestJoinReplacesOldMachine(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	rec, code := s.createClient("thinkpad")

	old := s.clientConfig(rec.ID)
	if _, err := client.Join(context.Background(), old, code); err != nil {
		t.Fatal(err)
	}
	oldClient := runClient(t, old)
	waitFor(t, 10*time.Second, "old machine connects", oldClient.Connected)

	code2, err := s.srv.IssueJoinCode(rec.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The current key keeps working until a machine joins with the new code.
	if !oldClient.Connected() {
		t.Fatal("issuing a code disconnected the old machine")
	}
	newer := s.clientConfig(rec.ID)
	if _, err := client.Join(context.Background(), newer, code2); err != nil {
		t.Fatalf("joining with the new code: %v", err)
	}
	waitFor(t, 5*time.Second, "old machine is pushed off", func() bool { return !oldClient.Connected() })
	waitFor(t, 10*time.Second, "old machine gets auth_failed", func() bool {
		return strings.Contains(oldClient.Status().Problem, "key doesn't match")
	})

	app := startWebApp(t, "web")
	newer.Endpoints = map[string]string{"thinkpad-web": endpointOf(app)}
	newClient := runClient(t, newer)
	waitFor(t, 10*time.Second, "new machine connects", newClient.Connected)
	waitFor(t, 10*time.Second, "new machine's app is live", func() bool { return s.srv.TunnelState("thinkpad-web") == server.StateLive })

	// Restart the server. Records come back from disk, and the new machine
	// reconnects by itself with its tunnels.
	s.restart()
	waitFor(t, 15*time.Second, "new machine reconnects after a restart", func() bool { return s.srv.TunnelState("thinkpad-web") == server.StateLive })
	got, ok := s.srv.Client(rec.ID)
	if !ok || got.Label != "thinkpad" || !bytes.Equal(got.PublicKey, newer.Key.Public().(ed25519.PublicKey)) || got.LastSeen.IsZero() {
		t.Fatalf("client record after restart: %+v", got)
	}
	status := s.srv.Status()
	if len(status) != 1 || len(status[0].Tunnels) != 3 || status[0].State != "connected" {
		t.Fatalf("status after restart: %+v", status)
	}
	if oldClient.Connected() {
		t.Fatal("the old machine got back in after the restart")
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, "tunnels", "*.json"))
	if len(files) != 3 {
		t.Fatalf("%d tunnel files on disk, want 3", len(files))
	}
	if _, err := os.Stat(filepath.Join(s.dir, "clients", rec.ID+".json")); err != nil {
		t.Fatal(err)
	}
}

// A name or port can't be assigned twice, and names follow the rules.
func TestCreateClientChecks(t *testing.T) {
	t.Parallel()
	s := newStoreServer(t)
	s.createClient("first")
	cases := []struct {
		spec server.TunnelSpec
		want string
	}{
		{server.TunnelSpec{Name: "first-web"}, "already in use"},
		{server.TunnelSpec{Name: "other", Kind: proto.KindTCP, Port: s.ports.Min}, "already in use"},
		{server.TunnelSpec{Name: "other", Kind: proto.KindTCP, Port: 1}, "outside the allowed range"},
		{server.TunnelSpec{Name: "Bad_Name"}, "lowercase"},
		{server.TunnelSpec{Name: "admin"}, "reserved"},
	}
	for _, c := range cases {
		_, _, err := s.srv.CreateClient("second", []server.TunnelSpec{c.spec}, 0)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want an error containing %q", c.spec, err, c.want)
		}
	}
	if n := len(s.srv.Status()); n != 1 {
		t.Fatalf("%d clients after refused attempts, want 1", n)
	}
}

// Once Shutdown returns, the server writes nothing more: every client
// connection has ended and saved its record. A late write once came after
// Shutdown, in a test's folder being deleted. Not parallel: the check of
// running goroutines must see this test's server only.
func TestShutdownWritesNothingAfter(t *testing.T) {
	s := newStoreServer(t)
	rec, code := s.createClient("thinkpad")
	cfg := s.clientConfig(rec.ID)
	if _, err := client.Join(context.Background(), cfg, code); err != nil {
		t.Fatal(err)
	}
	c, _ := startClient(t, cfg)
	waitFor(t, 10*time.Second, "the client connects", c.Connected)
	// A second connection with the same key, refused while the first is in.
	startClient(t, cfg)
	waitFor(t, 10*time.Second, "the copy is refused", func() bool { return strings.Contains(s.logs.String(), "client in use") })

	srv := s.srv
	s.stop()
	buf := make([]byte, 1<<20)
	if stacks := string(buf[:runtime.Stack(buf, true)]); strings.Contains(stacks, "server.(*Server).serveClient(") {
		t.Fatalf("a client connection is still being served after Shutdown returned:\n%s", stacks)
	}
	if st := srv.Stats(); st.Sessions != 0 {
		t.Fatalf("%d clients still registered after Shutdown returned", st.Sessions)
	}
	files := func() string {
		var b strings.Builder
		filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				info, _ := d.Info()
				fmt.Fprintf(&b, "%s %v\n", p, info.ModTime().UnixNano())
			}
			return nil
		})
		return b.String()
	}
	before := files()
	time.Sleep(500 * time.Millisecond)
	if after := files(); after != before {
		t.Fatalf("the server's files changed after Shutdown returned:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
