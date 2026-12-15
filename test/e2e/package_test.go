package e2e

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// The .deb's checks run in containers with systemd, one per distribution,
// so that units, users and reboots are real. They need Docker, network
// access for apt, and a built package:
//
//	DARI_VERSION=0.1.0 goreleaser release --snapshot --clean -f packaging/goreleaser.yaml
//	DARI_E2E_DEB=$PWD/dist/dari_0.1.0_amd64.deb go test ./test/e2e/ -run TestPackage
//
// DARI_E2E_OLD_DEB is a released .deb to upgrade from; without it, the
// test upgrades from the package under test. If the older package keeps
// the client's files in servers/, as version 0.2 does, the test moves them
// back to where version 0.1 kept them, so that the upgrade moves them.
//
// The containers run privileged, which systemd needs to manage its cgroups.
var distributions = []struct{ name, image string }{
	{"debian", "debian:stable"},
	{"ubuntu", "ubuntu:26.04"}, // the current LTS
}

func packageUnderTest(t *testing.T) string {
	deb := os.Getenv("DARI_E2E_DEB")
	if deb == "" {
		t.Skip("set DARI_E2E_DEB to a built .deb to test the package")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("the package tests need Docker")
	}
	if _, err := os.Stat(deb); err != nil {
		t.Fatal(err)
	}
	return deb
}

// box is a container running systemd.
type box struct {
	t  *testing.T
	id string
}

// sh runs a shell command as root in the container, and fails the test if
// it fails.
func (b *box) sh(script string) string {
	b.t.Helper()
	out, err := b.try(script)
	if err != nil {
		b.t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return out
}

func (b *box) try(script string) (string, error) {
	out, err := exec.Command("docker", "exec", b.id, "sh", "-ec", script).CombinedOutput()
	return string(out), err
}

func (b *box) ip() string {
	b.t.Helper()
	out, err := exec.Command("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", b.id).Output()
	if err != nil {
		b.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func (b *box) waitBooted() {
	b.t.Helper()
	waitFor(b.t, 60*time.Second, "systemd to finish starting", func() bool {
		out, _ := exec.Command("docker", "exec", b.id, "systemctl", "is-system-running").Output()
		s := strings.TrimSpace(string(out))
		return s == "running" || s == "degraded"
	})
}

func (b *box) copy(src, dst string) {
	b.t.Helper()
	if out, err := exec.Command("docker", "cp", src, b.id+":"+dst).CombinedOutput(); err != nil {
		b.t.Fatalf("docker cp: %v\n%s", err, out)
	}
}

func (b *box) write(path, content string) {
	b.t.Helper()
	f := filepath.Join(b.t.TempDir(), "f")
	os.WriteFile(f, []byte(content), 0o644)
	b.copy(f, path)
}

// startBox starts a container from an image with systemd added.
func startBox(t *testing.T, base string) *box {
	t.Helper()
	image := "dari-test-" + strings.NewReplacer(":", "-", "/", "-").Replace(base)
	// Docker's Debian and Ubuntu images carry a policy-rc.d that stops
	// packages from starting and stopping services; real systems don't.
	dockerfile := `FROM ` + base + `
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-modules-load.service getty.target console-getty.service \
 && rm -f /usr/sbin/policy-rc.d
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
`
	build := exec.Command("docker", "build", "-q", "-t", image, "-")
	build.Stdin = strings.NewReader(dockerfile)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", image, err, out)
	}
	out, err := exec.Command("docker", "run", "-d", "--privileged", "--cgroupns=private",
		"--tmpfs", "/run", "--tmpfs", "/run/lock",
		// The client reaches the server on this machine by its name.
		"--add-host", domain+":127.0.0.1",
		image).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	b := &box{t: t, id: strings.TrimSpace(string(out))}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := b.try("journalctl --no-pager -u dari-server -u dari-client | tail -40")
			t.Logf("service logs:\n%s", logs)
		}
		exec.Command("docker", "rm", "-f", b.id).Run()
	})
	b.waitBooted()
	return b
}

// The .deb installs, upgrades, removes and purges cleanly; an upgrade keeps
// records, tunnels and certificates; after a reboot, server and client both
// come back by themselves.
func TestPackage(t *testing.T) {
	deb := packageUnderTest(t)
	for _, d := range distributions {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			testPackageOn(t, d.image, deb)
		})
	}
}

func testPackageOn(t *testing.T, image, deb string) {
	b := startBox(t, image)
	b.copy(deb, "/root/new.deb")
	// An older version, to upgrade from, numbered below any release.
	oldDeb := os.Getenv("DARI_E2E_OLD_DEB")
	b.copy(cmp.Or(oldDeb, deb), "/root/released.deb")
	b.sh(`cd /root && dpkg-deb -R released.deb old && sed -i 's/^Version: .*/Version: 0.0.1/' old/DEBIAN/control && dpkg-deb -b old old.deb >/dev/null`)
	b.sh("apt-get update -qq")

	// Install: the program, the units and the user, with nothing running.
	t.Log("installing")
	out := b.sh("apt-get install -y -q /root/old.deb 2>&1")
	if strings.Contains(strings.ToLower(out), "warning:") && !strings.Contains(out, "apt does not have a stable CLI") {
		t.Errorf("installing printed a warning:\n%s", out)
	}
	b.sh("dari version && getent passwd dari && getent group dari")
	for _, unit := range []string{"dari-server", "dari-client"} {
		if st, _ := b.try("systemctl is-enabled " + unit); strings.TrimSpace(st) != "disabled" {
			t.Errorf("%s after install: %q, want disabled", unit, st)
		}
		if st, _ := b.try("systemctl is-active " + unit); strings.TrimSpace(st) != "inactive" {
			t.Errorf("%s after install: %q, want inactive", unit, st)
		}
	}

	// The server, with its own certificate so that nothing asks Let's
	// Encrypt, and with the client on the same machine.
	ca := newCA(t, "package test CA")
	certFile, keyFile := writeCertFiles(t, t.TempDir(), ca.issue(t, domain, "*."+domain))
	b.sh("mkdir -p /etc/dari")
	b.copy(certFile, "/etc/dari/cert.pem")
	b.copy(keyFile, "/etc/dari/key.pem")
	b.write("/etc/dari/ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})))
	b.sh("chgrp dari /etc/dari/key.pem && chmod 640 /etc/dari/key.pem && chmod 644 /etc/dari/cert.pem /etc/dari/ca.pem")
	b.write("/etc/dari/server.toml", "[tls]\ncert_file = \"/etc/dari/cert.pem\"\nkey_file = \"/etc/dari/key.pem\"\n")

	t.Log("server setup")
	const password = "correct horse battery staple"
	cmd := exec.Command("docker", "exec", "-i", b.id, "dari", "server", "setup", "--domain", domain)
	out, err := runInteractiveCmd(t, cmd, adminAnswers(password))
	if err != nil {
		t.Fatalf("server setup: %v\n%s", err, out)
	}
	_, rest, _ := strings.Cut(out, "Or enter this secret by hand: ")
	secret, _, _ := strings.Cut(rest, "\n")
	secret = strings.TrimSpace(secret)
	b.sh("systemctl is-enabled dari-server && systemctl is-active dari-server")

	// A client with a web tunnel, joined through the admin web app.
	t.Log("joining")
	br := packageBrowser(t, b.ip(), ca.pool, password, secret)
	_, code := br.createClient("box", server.TunnelSpec{Name: "app1", Kind: "web"})
	b.sh(`mkdir -p /etc/systemd/system/dari-client.service.d && printf '[Service]\nExecStart=\nExecStart=/usr/bin/dari client run --ca-file /etc/dari/ca.pem\n' > /etc/systemd/system/dari-client.service.d/ca.conf && systemctl daemon-reload`)
	b.sh("dari join " + domain + " " + code + " --ca-file /etc/dari/ca.pem")
	b.write("/etc/systemd/system/app.service", "[Service]\nExecStart=/usr/bin/python3 -m http.server --bind 127.0.0.1 --directory /usr/share/doc/dari 8080\n[Install]\nWantedBy=multi-user.target\n")
	b.sh("systemctl enable --now app.service")
	b.sh("dari attach app1 8080")
	visit := func(when string) {
		t.Helper()
		c := (&harness{front: b.ip() + ":443"}).httpClient(false, ca.pool)
		c.Timeout = 5 * time.Second
		var last string
		ok := false
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := c.Get("https://" + host("app1") + "/")
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 && strings.Contains(string(body), "copyright") {
					ok = true
					break
				}
				last = fmt.Sprintf("%d %s", resp.StatusCode, body)
			} else {
				last = err.Error()
			}
			time.Sleep(500 * time.Millisecond)
		}
		if !ok {
			t.Fatalf("%s: the web tunnel doesn't work: %s", when, last)
		}
	}
	visit("after joining")

	// The client's files as version 0.1 kept them: the certificate
	// authority in client run's --ca-file, not with the server.
	const clientDir = "/var/lib/dari-client/servers/" + domain
	if _, err := b.try("test -e /var/lib/dari-client/identity.json"); err != nil {
		// The running service rewrites nothing while its tunnels stay
		// the same, so the upgrade's restart finds these.
		b.sh(`cd /var/lib/dari-client && python3 -c '
import json, os
id = json.load(open("` + clientDir + `/identity.json"))
del id["ca"]
fd = os.open("identity.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, json.dumps(id).encode())
os.close(fd)
' && mv ` + clientDir + `/tunnels.json tunnels.json && rm -r servers && chown dari:dari identity.json tunnels.json`)
	}
	var v01 store.Identity
	if err := json.Unmarshal([]byte(b.sh("cat /var/lib/dari-client/identity.json")), &v01); err != nil || v01.ClientID == "" {
		t.Fatalf("the client's identity.json isn't where version 0.1 kept it: %v", err)
	}

	// State that an upgrade must keep. Certificates from Let's Encrypt live
	// in certs/; a stand-in file there must survive.
	b.sh("install -d -o dari -g dari -m 700 /var/lib/dari-server/certs && echo kept > /var/lib/dari-server/certs/stand-in && chown dari:dari /var/lib/dari-server/certs/stand-in")
	// Settings, tunnels, keys and certificates must stay as they were;
	// the admin account and client records must still be there (the
	// services update them as they run, with the time a client was last
	// seen, for example).
	snapshot := func() string {
		return b.sh("cd / && sha256sum etc/dari/server.toml var/lib/dari-server/certs/stand-in var/lib/dari-server/tunnels/* && ls var/lib/dari-server/admin.json var/lib/dari-server/clients/")
	}
	before := snapshot()
	pid := func(unit string) string {
		return strings.TrimSpace(b.sh("systemctl show -p MainPID --value " + unit))
	}
	serverPID, clientPID := pid("dari-server"), pid("dari-client")

	// Upgrade: everything kept, both services restarted on the new program.
	t.Log("upgrading")
	b.sh("apt-get install -y -q /root/new.deb 2>&1")
	if after := snapshot(); after != before {
		t.Errorf("the upgrade changed state:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if pid("dari-server") == serverPID || pid("dari-client") == clientPID {
		t.Error("the upgrade didn't restart the services")
	}
	b.sh("systemctl is-active dari-server dari-client && systemctl is-enabled dari-server dari-client")
	if l := b.sh("dari list"); !strings.Contains(l, "app1") {
		t.Errorf("dari list after the upgrade:\n%s", l)
	}
	visit("after the upgrade")

	// The restarted client moved its files, keeping its key, and saved the
	// certificate authority with the server.
	var moved store.Identity
	if err := json.Unmarshal([]byte(b.sh("cat "+clientDir+"/identity.json")), &moved); err != nil {
		t.Fatalf("the moved identity.json: %v", err)
	}
	if moved.ClientID != v01.ClientID || string(moved.PrivateKey) != string(v01.PrivateKey) {
		t.Error("the upgrade changed the client's ID or key")
	}
	if !strings.Contains(moved.CA, "BEGIN CERTIFICATE") {
		t.Error("the upgrade didn't save client run's --ca-file with the server")
	}
	if _, err := b.try("test ! -e /var/lib/dari-client/identity.json && test ! -e /var/lib/dari-client/tunnels.json"); err != nil {
		t.Error("the client's version 0.1 files are still in the old place")
	}
	if owners := b.sh("stat -c %U /var/lib/dari-client/servers " + clientDir + " " + clientDir + "/*"); strings.TrimSpace(strings.ReplaceAll(owners, "dari\n", "")) != "" {
		t.Errorf("moved client files not owned by the dari user:\n%s", owners)
	}

	// Reboot.
	t.Log("rebooting")
	if out, err := exec.Command("docker", "restart", b.id).CombinedOutput(); err != nil {
		t.Fatalf("docker restart: %v\n%s", err, out)
	}
	b.waitBooted()
	b.sh("systemctl is-active dari-server dari-client")
	visit("after a reboot")

	// Leaving the last server stops the client service.
	t.Log("leaving")
	b.sh("dari leave")
	if st, _ := b.try("systemctl is-active dari-client"); strings.TrimSpace(st) != "inactive" {
		t.Errorf("dari-client after leaving: %q, want inactive", st)
	}
	if st, _ := b.try("systemctl is-enabled dari-client"); strings.TrimSpace(st) != "disabled" {
		t.Errorf("dari-client after leaving: %q, want disabled", st)
	}
	if _, err := b.try("test ! -e " + clientDir); err != nil {
		t.Error("the server's folder is still there after leaving")
	}

	// Remove: the program and units go, settings and state stay.
	t.Log("removing")
	b.sh("apt-get remove -y -q dari 2>&1")
	if _, err := b.try("test -e /usr/bin/dari || test -e /usr/lib/systemd/system/dari-server.service"); err == nil {
		t.Error("the program or a unit is still there after removing")
	}
	if out, _ := b.try("for p in /proc/[0-9]*; do readlink $p/exe; done | grep dari || true"); strings.TrimSpace(out) != "" {
		t.Errorf("dari still runs after removing: %s", out)
	}
	if after := snapshot(); after != before {
		t.Errorf("removing changed settings or state:\n%s", after)
	}

	// Purge: settings and state go too, with the links that enabled the units.
	t.Log("purging")
	b.sh("apt-get purge -y -q dari 2>&1")
	if out, err := b.try("ls -d /etc/dari /var/lib/dari-server /var/lib/dari-client /etc/systemd/system/multi-user.target.wants/dari-* 2>/dev/null"); err == nil || strings.TrimSpace(out) != "" {
		t.Errorf("left after purging:\n%s", out)
	}
	if out := b.sh("dpkg -l dari 2>&1 || true"); strings.Contains(out, "\nrc ") || strings.Contains(out, "\nii ") {
		t.Errorf("dpkg still lists the package:\n%s", out)
	}
	if out := b.sh("dpkg --audit"); strings.TrimSpace(out) != "" {
		t.Errorf("dpkg --audit:\n%s", out)
	}
}

// lintian, Debian's package checker, reports no errors.
func TestPackageLintian(t *testing.T) {
	deb := packageUnderTest(t)
	b := startBox(t, "debian:stable")
	b.copy(deb, "/root/dari.deb")
	b.sh("apt-get update -qq && apt-get install -y -q --no-install-recommends lintian >/dev/null 2>&1")
	out, err := b.try("lintian --fail-on error --display-info --pedantic /root/dari.deb")
	t.Logf("lintian:\n%s", out)
	if err != nil {
		t.Fatalf("lintian found errors: %v", err)
	}
}

// packageBrowser signs in to the admin web app in a container.
func packageBrowser(t *testing.T, ip string, roots *x509.CertPool, password, secret string) *browser {
	t.Helper()
	c := (&harness{front: ip + ":443"}).httpClient(false, roots)
	c.Jar, _ = cookiejar.New(nil)
	c.Timeout = 30 * time.Second
	br := &browser{t: t, c: c, password: password, secret: secret, origin: adminURL, fetchSite: "same-origin"}
	// setup used this 30-second step's code; the next one is accepted too.
	code, _ := admin.TOTPCode(secret, time.Now().Add(30*time.Second))
	waitFor(t, 30*time.Second, "the admin web app", func() bool {
		d := net.Dialer{Timeout: time.Second}
		conn, err := d.DialContext(context.Background(), "tcp", ip+":443")
		if err == nil {
			conn.Close()
		}
		return err == nil
	})
	// The upgrade test signs in to the released version too, so this
	// looks for what every version's pages have once signed in.
	if status, body := br.post("/signin", url.Values{"password": {password}, "code": {code}}); status != http.StatusOK || !strings.Contains(body, `action="/signout"`) {
		t.Fatalf("signing in: %d\n%s", status, pageError(body))
	}
	return br
}
