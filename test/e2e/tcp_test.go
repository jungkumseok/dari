package e2e

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func dialTCP(t *testing.T, h *harness) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", h.tcpAddr(), 5*time.Second)
	if err != nil {
		t.Fatalf("connecting to the public port: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

// A protocol where the app speaks first works, and so does one where the
// visitor speaks first.
func TestTCPWhoSpeaksFirst(t *testing.T) {
	t.Parallel()
	t.Run("app first", func(t *testing.T) {
		ep := startTCPApp(t, func(c net.Conn) {
			io.WriteString(c, "220 banner from the app\r\n")
			line, _ := bufio.NewReader(c).ReadString('\n')
			io.WriteString(c, "250 got "+line)
		})
		h := newHarness(t, nil, map[string]string{tcp1: ep})
		c := dialTCP(t, h)
		c.SetDeadline(time.Now().Add(10 * time.Second))
		r := bufio.NewReader(c)
		banner, err := r.ReadString('\n')
		if err != nil || banner != "220 banner from the app\r\n" {
			t.Fatalf("banner %q, %v", banner, err)
		}
		io.WriteString(c, "HELO visitor\r\n")
		if reply, _ := r.ReadString('\n'); reply != "250 got HELO visitor\r\n" {
			t.Fatalf("reply %q", reply)
		}
	})
	t.Run("visitor first", func(t *testing.T) {
		ep := startTCPApp(t, func(c net.Conn) { io.Copy(c, c) })
		h := newHarness(t, nil, map[string]string{tcp1: ep})
		c := dialTCP(t, h)
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, "ping\n")
		if reply, err := bufio.NewReader(c).ReadString('\n'); reply != "ping\n" {
			t.Fatalf("echo %q, %v", reply, err)
		}
	})
}

// When the visitor stops sending, the app can still send a long reply.
func TestTCPHalfClose(t *testing.T) {
	t.Parallel()
	// Longer than yamux's default StreamCloseTimeout of 5 minutes in long mode.
	replyFor := dur(6*time.Minute, 3*time.Second)
	const chunks = 12
	ep := startTCPApp(t, func(c net.Conn) {
		req, _ := io.ReadAll(c) // until the visitor stops sending
		for i := range chunks {
			fmt.Fprintf(c, "chunk %d of reply to %q\n", i, req)
			time.Sleep(replyFor / chunks)
		}
	})
	h := newHarness(t, nil, map[string]string{tcp1: ep})
	c := dialTCP(t, h)
	io.WriteString(c, "request")
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(replyFor + 30*time.Second))
	reply, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("reading the reply: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(reply)), "\n")
	if len(lines) != chunks || lines[chunks-1] != fmt.Sprintf("chunk %d of reply to \"request\"", chunks-1) {
		t.Fatalf("got %d lines of reply, want %d: %q", len(lines), chunks, reply)
	}
}

// An idle connection is still usable after 15 minutes.
func TestTCPIdle(t *testing.T) {
	t.Parallel()
	idle := dur(15*time.Minute, 3*time.Second)
	ep := startTCPApp(t, func(c net.Conn) { io.Copy(c, c) })
	h := newHarness(t, nil, map[string]string{tcp1: ep})
	c := dialTCP(t, h)
	r := bufio.NewReader(c)
	for i, wait := range []time.Duration{0, idle} {
		time.Sleep(wait)
		c.SetDeadline(time.Now().Add(10 * time.Second))
		msg := fmt.Sprintf("message %d\n", i)
		io.WriteString(c, msg)
		if got, err := r.ReadString('\n'); got != msg {
			t.Fatalf("after %v idle: got %q, %v", wait, got, err)
		}
	}
}

// With no app attached, the public port refuses connections.
func TestTCPNoAppRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil)
	refused := func() bool {
		c, err := net.DialTimeout("tcp", h.tcpAddr(), 2*time.Second)
		if err == nil {
			c.Close()
			return false
		}
		return errors.Is(err, syscall.ECONNREFUSED)
	}
	if !refused() {
		t.Fatal("the public port accepted a connection with no app attached")
	}

	// Attaching opens the port, and detaching closes it again.
	ep := startTCPApp(t, func(c net.Conn) { io.Copy(c, c) })
	if _, err := h.cli.Attach(tcp1, ep); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "port opens after attach", func() bool { return !refused() })
	if err := h.cli.Detach(tcp1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "port refuses after detach", refused)
}

// An SSH login works, and scp copies a 100 MB file each way with matching
// checksums.
func TestSSH(t *testing.T) {
	t.Parallel()
	sshd := "/usr/sbin/sshd"
	for _, tool := range []string{sshd, "ssh", "scp", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s isn't installed", tool)
		}
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	path := func(f string) string { return filepath.Join(dir, f) }
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("host_key"))
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("user_key"))
	pub, _ := os.ReadFile(path("user_key.pub"))
	os.WriteFile(path("authorized_keys"), pub, 0o600)

	port := freePort(t)
	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile %s
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
Subsystem sftp internal-sftp
LogLevel ERROR
`, port, path("host_key"), path("sshd.pid"), path("authorized_keys"))
	os.WriteFile(path("sshd_config"), []byte(cfg), 0o600)
	cmd := exec.Command(sshd, "-D", "-e", "-f", path("sshd_config"))
	var sshdLog strings.Builder
	cmd.Stderr = &sshdLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	sshdAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	waitFor(t, 5*time.Second, "sshd listens", func() bool {
		c, err := net.Dial("tcp", sshdAddr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	h := newHarness(t, nil, map[string]string{tcp1: sshdAddr})
	opts := []string{"-F", "/dev/null", "-i", path("user_key"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"}
	target := me.Username + "@127.0.0.1"
	pstr := strconv.Itoa(h.port)

	if out := run("ssh", append(append([]string{"-p", pstr}, opts...), target, "echo dari-ok")...); strings.TrimSpace(out) != "dari-ok" {
		t.Fatalf("ssh login: %q\nsshd: %s", out, sshdLog.String())
	}

	const size = 100 << 20
	writeFile := func(name string, seed uint64) string {
		f, err := os.Create(path(name))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(f, data(seed, size))
		f.Close()
		sum, _, _ := sha(data(seed, size))
		return sum
	}
	fileSum := func(name string) string {
		f, err := os.Open(path(name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sum, n, _ := sha(f)
		if n != size {
			t.Fatalf("%s is %d bytes, want %d", name, n, size)
		}
		return sum
	}
	scp := append([]string{"-P", pstr, "-q"}, opts...)

	upSum := writeFile("up-src.bin", 1)
	run("scp", append(scp, path("up-src.bin"), target+":"+path("up-dst.bin"))...)
	if got := fileSum("up-dst.bin"); got != upSum {
		t.Fatalf("upload checksum %s, want %s", got, upSum)
	}
	downSum := writeFile("down-src.bin", 2)
	run("scp", append(scp, target+":"+path("down-src.bin"), path("down-dst.bin"))...)
	if got := fileSum("down-dst.bin"); got != downSum {
		t.Fatalf("download checksum %s, want %s", got, downSum)
	}
}
