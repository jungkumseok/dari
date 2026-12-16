package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
)

// relay sits between client and server, like a phone hotspot. It can go
// down silently: nothing gets through and nothing is refused, as when the
// hotspot loses signal. Bytes already sent wait, as TCP would retransmit
// them, and a sender whose buffers fill up blocks. It can also cut every
// connection at once.
type relay struct {
	t      testing.TB
	ln     net.Listener
	target string

	mu     sync.Mutex
	up     *sync.Cond
	down   bool
	closed bool
	conns  map[net.Conn]struct{}
}

func newRelay(t testing.TB, target string) *relay {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{t: t, ln: ln, target: target, conns: make(map[net.Conn]struct{})}
	r.up = sync.NewCond(&r.mu)
	go r.serve()
	t.Cleanup(r.close)
	return r
}

func (r *relay) addr() string { return r.ln.Addr().String() }

// dial is a client.Config.Dial that goes through the relay.
func (r *relay) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, r.addr())
}

func (r *relay) setDown(down bool) {
	r.mu.Lock()
	r.down = down
	r.mu.Unlock()
	r.up.Broadcast()
}

// cut closes every connection through the relay.
func (r *relay) cut() {
	r.mu.Lock()
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
}

func (r *relay) close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.up.Broadcast()
	r.ln.Close()
	r.cut()
}

// waitUp blocks while the link is down. It reports false once the relay is
// closed.
func (r *relay) waitUp() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.down && !r.closed {
		r.up.Wait()
	}
	return !r.closed
}

func (r *relay) track(c net.Conn, add bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if add {
		r.conns[c] = struct{}{}
	} else {
		delete(r.conns, c)
	}
}

func (r *relay) serve() {
	for {
		a, err := r.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			r.track(a, true)
			defer func() { r.track(a, false); a.Close() }()
			// While the link is down, a new connection gets nowhere.
			if !r.waitUp() {
				return
			}
			b, err := net.Dial("tcp", r.target)
			if err != nil {
				return
			}
			r.track(b, true)
			defer func() { r.track(b, false); b.Close() }()
			done := make(chan struct{}, 2)
			go func() { r.pump(b, a); done <- struct{}{} }()
			go func() { r.pump(a, b); done <- struct{}{} }()
			<-done
		}()
	}
}

func (r *relay) pump(dst, src net.Conn) {
	defer dst.Close()
	defer src.Close()
	buf := make([]byte, 32*1024)
	for {
		if !r.waitUp() {
			return
		}
		n, err := src.Read(buf)
		if n > 0 {
			if !r.waitUp() {
				return
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// fleet is a server with one client that has a web, a passthrough and a
// TCP tunnel, each with an app.
type fleet struct {
	t     *testing.T
	s     *storeServer
	id    string
	cfg   client.Config
	cli   *client.Client
	stop  func()
	appCA *testCA
	tcpPt int
}

func newFleet(t *testing.T, via *relay, tune func(*client.Config)) *fleet {
	f := &fleet{t: t, s: newStoreServer(t), appCA: newCA(t, "app CA")}
	return f.with(via, tune)
}

func (f *fleet) with(via *relay, tune func(*client.Config)) *fleet {
	t, s := f.t, f.s
	f.tcpPt = s.ports.Min
	rec, code, err := s.srv.CreateClient("laptop", []server.TunnelSpec{
		{Name: web1, Kind: proto.KindWeb},
		{Name: pass, Kind: proto.KindPassthrough},
		{Name: tcp1, Kind: proto.KindTCP, Port: f.tcpPt},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.id = rec.ID
	f.cfg = s.clientConfig(rec.ID)
	if _, err := client.Join(context.Background(), f.cfg, code); err != nil {
		t.Fatal(err)
	}
	f.cfg.Endpoints = map[string]string{
		web1: endpointOf(startWebApp(t, web1)),
		pass: startPassthroughApp(t, f.appCA),
		tcp1: echoApp(t),
	}
	if via != nil {
		f.cfg.Dial = via.dial
	}
	if tune != nil {
		tune(&f.cfg)
	}
	f.cli, f.stop = startClient(t, f.cfg)
	f.waitAnswering(15 * time.Second)
	return f
}

// startClient runs a client until stop is called or the test ends.
func startClient(t *testing.T, cfg client.Config) (*client.Client, func()) {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return c, stop
}

// answering reports which tunnels don't answer a visitor right now.
func (f *fleet) notAnswering() []string {
	var bad []string
	front := f.s.addr
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", front)
	}
	// Web: one request on a fresh connection.
	hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: f.s.ca.pool}, DisableKeepAlives: true,
	}}
	if resp, err := hc.Get("https://" + host(web1) + "/"); err != nil {
		bad = append(bad, web1+": "+err.Error())
	} else {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.HasPrefix(string(b), "hello from "+web1) {
			bad = append(bad, fmt.Sprintf("%s: %d", web1, resp.StatusCode))
		}
	}
	// Passthrough: the app's own certificate, end to end.
	pc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: f.appCA.pool}, DisableKeepAlives: true,
	}}
	if resp, err := pc.Get("https://" + host(pass) + "/"); err != nil {
		bad = append(bad, pass+": "+err.Error())
	} else {
		resp.Body.Close()
		if resp.StatusCode != 200 {
			bad = append(bad, fmt.Sprintf("%s: %d", pass, resp.StatusCode))
		}
	}
	// TCP: an echo.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", f.tcpPt), 3*time.Second)
	if err != nil {
		bad = append(bad, tcp1+": "+err.Error())
	} else {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "ping\n")
		if line, err := bufio.NewReader(c).ReadString('\n'); line != "ping\n" {
			bad = append(bad, fmt.Sprintf("%s: %q %v", tcp1, line, err))
		}
		c.Close()
	}
	return bad
}

// waitAnswering waits until every tunnel answers, and returns how long that
// took.
func (f *fleet) waitAnswering(limit time.Duration) time.Duration {
	f.t.Helper()
	start := time.Now()
	for {
		bad := f.notAnswering()
		if len(bad) == 0 {
			return time.Since(start)
		}
		if time.Since(start) > limit {
			f.t.Fatalf("tunnels still not answering after %v: %q", limit, bad)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (f *fleet) serverConnected() bool {
	st, _ := f.s.srv.ClientStatus(f.id)
	return st.State == "connected"
}

// Both sides notice silent loss within 30 seconds, and all tunnels answer
// again within 35 seconds of the link returning.
func TestSilentLoss(t *testing.T) {
	t.Parallel()
	var r *relay
	f := &fleet{t: t, s: newStoreServer(t), appCA: newCA(t, "app CA")}
	r = newRelay(t, f.s.addr)
	f.with(r, nil)

	// A download is in flight when the link goes silent, so the server's
	// writes back up behind a full buffer, as on a real dead link.
	vis := (&harness{front: f.s.addr}).httpClient(false, f.s.ca.pool)
	go func() {
		resp, err := vis.Get("https://" + host(web1) + "/download?n=" + fmt.Sprint(int64(1)<<34))
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	time.Sleep(500 * time.Millisecond)

	lost := time.Now()
	r.setDown(true)
	var clientSaw, serverSaw time.Duration
	for clientSaw == 0 || serverSaw == 0 {
		if time.Since(lost) > 31*time.Second {
			t.Fatalf("after 31 s of silence: client noticed %v, server noticed %v (0 = not yet)", clientSaw, serverSaw)
		}
		if clientSaw == 0 && !f.cli.Connected() {
			clientSaw = time.Since(lost)
		}
		if serverSaw == 0 && !f.serverConnected() {
			serverSaw = time.Since(lost)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("silent loss noticed by the client after %v, by the server after %v", clientSaw.Round(time.Millisecond), serverSaw.Round(time.Millisecond))
	if clientSaw > 30*time.Second || serverSaw > 30*time.Second {
		t.Fatalf("noticed after %v and %v, want within 30 s", clientSaw, serverSaw)
	}
	if st, _ := f.s.srv.ClientStatus(f.id); st.Tunnels[0].State != server.StateOffline {
		t.Fatalf("%s after the loss: %s, want offline", web1, st.Tunnels[0].State)
	}

	// Long enough down that the client's delay has grown to its limit.
	outage := dur(4*time.Minute, 45*time.Second)
	time.Sleep(outage - time.Since(lost))
	back := time.Now()
	r.setDown(false)
	took := f.waitAnswering(35 * time.Second)
	t.Logf("after %v down, every tunnel answered %v after the link returned", outage, took.Round(time.Millisecond))
	_ = back
}

// All tunnels answer again within 35 seconds of a server restart.
func TestServerRestartReturn(t *testing.T) {
	t.Parallel()
	f := newFleet(t, nil, nil)
	// The client says why for a moment only: its next attempt, a quarter
	// second or more later, finds no server and says so instead. Stopping
	// can take as long, so the watch starts before it.
	sawRestarting := make(chan struct{})
	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if !f.cli.Connected() && strings.Contains(f.cli.Status().Problem, "restarting") {
				close(sawRestarting)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	f.s.stop()
	select {
	case <-sawRestarting:
	case <-time.After(10 * time.Second):
		t.Fatalf("the client never said the server is restarting; it says: %q", f.cli.Status().Problem)
	}
	// Long enough down, in long mode, that the delay has grown to its limit.
	time.Sleep(dur(2*time.Minute, 3*time.Second))
	started := time.Now()
	f.s.start()
	took := f.waitAnswering(35 * time.Second)
	t.Logf("every tunnel answered %v after the server started again", took.Round(time.Millisecond))
	_ = started
}

// Two machines with the same key don't push each other off, and the admin
// web app warns about them.
func TestSameKeyTwoMachines(t *testing.T) {
	t.Parallel()
	f := newFleet(t, nil, nil)
	pw, secret := f.s.withAdmin(cheapArgon2)

	// A copy of the first machine: same ID and key, its own instance.
	copyCfg := f.cfg
	copyCfg.Logger = testLogger()
	second, stopSecond := startClient(t, copyCfg)
	_ = stopSecond

	refusals := func() int { return strings.Count(f.s.logs.String(), "client in use") }
	connects := func() int {
		return strings.Count(f.s.logs.String(), `msg="client connected" client=`+f.id)
	}
	before := connects()
	waitFor(t, 10*time.Second, "the copy is refused", func() bool { return refusals() >= 1 })
	// The server logs the refusal as it sends it, a moment before the copy
	// reads it.
	waitFor(t, 5*time.Second, "the copy says why it was refused", func() bool {
		return strings.Contains(second.Status().Problem, "Another machine is signed in as this client")
	})

	// The copy keeps trying for a while. Move the server's clock past a
	// minute of it, so that the admin web app warns.
	window := dur(3*time.Minute, 12*time.Second)
	deadline := time.Now().Add(window)
	advanced := false
	for time.Now().Before(deadline) {
		if second.Connected() {
			t.Fatal("the copy got in while the first machine was connected")
		}
		if !f.cli.Connected() {
			t.Fatal("the first machine was pushed off")
		}
		if !advanced && refusals() >= 2 {
			f.s.clock.advance(61 * time.Second)
			advanced = true
		}
		time.Sleep(100 * time.Millisecond)
	}
	if n := connects() - before; n != 0 {
		t.Fatalf("the first machine reconnected %d times while the copy tried", n)
	}
	t.Logf("the copy was refused %d times in %v; the first machine stayed connected", refusals(), window)
	if len(f.notAnswering()) != 0 {
		t.Fatalf("tunnels while the copy tries: %q", f.notAnswering())
	}

	waitFor(t, 40*time.Second, "the copy tries again after the clock moved", func() bool {
		st, _ := f.s.srv.ClientStatus(f.id)
		return st.KeyConflict != nil
	})
	b := newBrowser(t, f.s, pw, secret)
	b.signIn()
	_, page := b.get("/")
	if !strings.Contains(page, "has kept trying to sign in with this client&#39;s key") {
		t.Fatalf("the overview doesn't warn about the copy:\n%s", page)
	}
	_, page = b.get("/clients/" + f.id)
	if !strings.Contains(page, `class="warning-box"`) {
		t.Fatal("the client page doesn't warn about the copy")
	}

	// Once the first machine leaves, the copy gets in by itself.
	f.stop()
	waitFor(t, 35*time.Second, "the copy gets in once the first machine leaves", second.Connected)
	if st, _ := f.s.srv.ClientStatus(f.id); st.KeyConflict != nil {
		t.Fatal("the warning stays after the copy got in")
	}
}

// After 100 reconnects, neither side has leaked goroutines or streams. Not
// parallel: it counts every goroutine in the process.
func TestReconnectLeaks(t *testing.T) {
	r := (*relay)(nil)
	f := &fleet{t: t, s: newStoreServer(t), appCA: newCA(t, "app CA")}
	r = newRelay(t, f.s.addr)
	f.with(r, func(c *client.Config) { c.RetryMin, c.RetryMax = 10*time.Millisecond, 50*time.Millisecond })

	// Each round leaves visitors mid-way: a TCP connection open, a web
	// response half read, and a passthrough connection open.
	busy := func() []io.Closer {
		var open []io.Closer
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.tcpPt)); err == nil {
			io.WriteString(c, "ping\n")
			open = append(open, c)
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", f.s.addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: f.s.ca.pool},
		}
		if resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://" + host(web1) + "/download?n=100000000"); err == nil {
			io.CopyN(io.Discard, resp.Body, 1<<20)
			open = append(open, resp.Body, closerFunc(tr.CloseIdleConnections))
		}
		if c, err := tls.Dial("tcp", f.s.addr, &tls.Config{ServerName: host(pass), RootCAs: f.appCA.pool}); err == nil {
			open = append(open, c)
		}
		return open
	}
	// settle waits until the counts stop changing.
	settle := func() (int, server.Stats) {
		var g, same int
		var st server.Stats
		for range 60 {
			runtime.GC()
			time.Sleep(250 * time.Millisecond)
			g2, st2 := runtime.NumGoroutine(), f.s.srv.Stats()
			if g2 == g && st2 == st {
				if same++; same == 3 {
					break
				}
			} else {
				same = 0
			}
			g, st = g2, st2
		}
		return g, st
	}

	// One round first, so that pools and lazily started goroutines exist
	// before the baseline.
	connects := func() int { return strings.Count(f.s.logs.String(), `msg="client connected" client=`+f.id) }
	round := func() {
		open := busy()
		before := connects()
		r.cut()
		for _, c := range open {
			c.Close()
		}
		// Connected alone could still be the old connection, before either
		// side has seen the cut.
		waitFor(t, 10*time.Second, "the client reconnects", func() bool {
			return connects() > before && f.cli.Connected() && f.serverConnected()
		})
		waitFor(t, 10*time.Second, "the tunnels are live", func() bool {
			return f.s.srv.TunnelState(web1) == server.StateLive && f.s.srv.TunnelState(tcp1) == server.StateLive
		})
	}
	// The baseline and the end both follow one visit to every tunnel, which
	// leaves the web proxy one idle stream to reuse.
	round()
	f.notAnswering()
	baseG, baseSt := settle()
	start := time.Now()
	for range 100 {
		round()
	}
	if bad := f.notAnswering(); len(bad) != 0 {
		t.Fatalf("after 100 reconnects: %q", bad)
	}
	g, st := settle()
	t.Logf("100 reconnects in %v; goroutines %d → %d; server %+v → %+v", time.Since(start).Round(time.Millisecond), baseG, g, baseSt, st)
	if g > baseG+10 {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		t.Fatalf("goroutines grew from %d to %d after 100 reconnects:\n%s", baseG, g, buf[:n])
	}
	if st != baseSt || st.Sessions != 1 || st.TCPListeners != 1 {
		t.Fatalf("the server holds %+v after 100 reconnects, and held %+v before", st, baseSt)
	}
}

type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }
