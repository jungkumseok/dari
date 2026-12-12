package e2e

import (
	"html"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The apt repository that packaging/apt-repo.sh builds installs dari, and,
// rebuilt with a newer release, upgrades it. A container builds and serves
// the repository with a throwaway key, and one container per distribution
// uses it as a user would: on Debian with install.sh, on Ubuntu with the
// manual commands from the front page. Needs the same as TestPackage, with
// the .debs for both architectures side by side.
func TestAptRepo(t *testing.T) {
	deb := packageUnderTest(t)
	debs, err := filepath.Glob(strings.Replace(deb, "_amd64.deb", "_*.deb", 1))
	if err != nil || len(debs) < 2 {
		t.Fatalf("want the amd64 and arm64 .debs side by side, found %v", debs)
	}

	repo := startBox(t, "debian:stable")
	repo.sh("apt-get update -qq && apt-get install -y -q --no-install-recommends reprepro gnupg >/dev/null 2>&1")
	repo.copy("../../packaging/apt-repo.sh", "/root/apt-repo.sh")
	repo.copy("../../packaging/install.sh", "/root/install.sh")
	repo.sh("mkdir /root/debs")
	for _, d := range debs {
		repo.copy(d, "/root/debs/"+filepath.Base(d))
	}
	// Older packages of the same files, to upgrade from.
	repo.sh(`cd /root/debs && mkdir ../old && for d in *.deb; do
		dpkg-deb -R "$d" x && sed -i 's/^Version: .*/Version: 0.0.1/' x/DEBIAN/control && dpkg-deb -b x "../old/$d" >/dev/null && rm -r x
	done`)
	repo.sh(`gpg --batch --passphrase '' --quick-gen-key 'dari test <test@dari.invalid>' ed25519 sign never 2>&1 && gpg --batch --check-trustdb 2>&1`)
	newVersion := strings.TrimSpace(repo.sh("dpkg-deb -f /root/debs/*amd64.deb Version"))

	repo.sh("/root/apt-repo.sh /root/check /root/debs/*.deb")
	if _, err := repo.try("/root/apt-repo.sh /root/check /root/debs/*.deb"); err == nil {
		t.Error("apt-repo.sh wrote into a folder that wasn't empty")
	}
	if _, err := repo.try("/root/apt-repo.sh /root/check-amd64 /root/debs/*amd64.deb"); err == nil {
		t.Error("apt-repo.sh published a repository without arm64")
	}
	repo.sh("mkdir /srv/apt && systemd-run --unit=repo python3 -m http.server -d /srv/apt 8000")
	url := "http://" + repo.ip() + ":8000"

	for _, d := range distributions {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			repo := &box{t: t, id: repo.id}
			// Each distribution gets its own repository at its own address, so
			// that upgrading one leaves the other's alone.
			base := url + "/" + d.name
			site := "/srv/apt/" + d.name
			build := func(dir, debs string) {
				t.Helper()
				out := repo.sh("APT_URL=" + base + " /root/apt-repo.sh " + dir + " " + debs + " 2>&1")
				if strings.TrimSpace(out) != "" {
					t.Errorf("apt-repo.sh printed:\n%s", out)
				}
			}
			old, cur := "/root/"+d.name+"-old", "/root/"+d.name+"-new"
			build(old, "/root/old/*.deb")
			build(cur, "/root/debs/*.deb")
			// cp -r, not -a: a published file is newer than the one it replaces.
			repo.sh("cp -r " + old + " " + site)

			// The front page's two ways to install: the one-line install.sh,
			// and the same by hand.
			var steps []string
			for _, m := range regexp.MustCompile(`(?s)<pre>\n(.*?)</pre>`).FindAllStringSubmatch(repo.sh("cat "+site+"/index.html"), -1) {
				steps = append(steps, html.UnescapeString(m[1]))
			}
			if len(steps) != 2 || !strings.Contains(steps[0], base+"/install.sh") || !strings.Contains(steps[1], "URIs: "+base+"\\n") {
				t.Fatalf("the front page doesn't give the commands for %s:\n%q", base, steps)
			}
			install := steps[0]
			if d.name != "debian" {
				install = steps[1]
			}

			// A user with sudo, as on a fresh machine.
			b := startBox(t, d.image)
			b.sh("apt-get update -qq && apt-get install -y -q --no-install-recommends curl sudo >/dev/null 2>&1")
			b.sh("useradd -m user && echo 'user ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/user")
			b.write("/home/user/install", install)
			// yes answers apt's "Continue?", as the user at a terminal would.
			asUser := func(script string) string {
				t.Helper()
				return b.sh("su - user -c 'yes | sh -e " + script + "' 2>&1")
			}
			version := func() string {
				return strings.TrimSpace(b.sh("dpkg-query -W -f '${Version}' dari"))
			}
			out := asUser("/home/user/install")
			if v := version(); v != "0.0.1" {
				t.Fatalf("installed %q, want 0.0.1\n%s", v, out)
			}
			if strings.Contains(out, "W:") || strings.Contains(out, "E:") {
				t.Errorf("installing printed warnings:\n%s", out)
			}
			if d.name == "debian" && !strings.Contains(out, "sudo dari join SERVER CODE") {
				t.Errorf("install.sh didn't say what to do next:\n%s", out)
			}

			// A new release replaces the repository's contents. install.sh run
			// again upgrades, and so does apt.
			repo.sh("rm -rf " + site + " && cp -r " + cur + " " + site)
			upgrade := "sudo apt-get update && sudo apt-get upgrade -y"
			if d.name == "debian" {
				upgrade = install
			}
			b.write("/home/user/upgrade", upgrade)
			out = asUser("/home/user/upgrade")
			if v := version(); v != newVersion {
				t.Errorf("after upgrading: %q, want %q\n%s", v, newVersion, out)
			}
			if out := strings.TrimSpace(b.sh("apt-cache madison dari")); strings.Count(out, "\n") != 0 {
				t.Errorf("the repository should hold only the newest release:\n%s", out)
			}
			b.sh("dari version")

			// A repository signed by another key is refused.
			repo.sh(`cp -a ` + site + ` ` + site + `-forged && cd ` + site + `-forged &&
				GNUPGHOME=$(mktemp -d) && export GNUPGHOME &&
				gpg --batch --passphrase '' --quick-gen-key 'forger <f@dari.invalid>' ed25519 sign never 2>/dev/null &&
				cd dists/stable && rm InRelease Release.gpg && gpg --batch --clearsign -o InRelease Release`)
			b.sh("sed -i 's#^URIs: .*#URIs: " + base + "-forged#' /etc/apt/sources.list.d/dari.sources")
			out, _ = b.try("apt-get update 2>&1")
			if !strings.Contains(out, "E:") && !strings.Contains(out, "W:") {
				t.Errorf("apt-get update didn't object to a repository signed by another key:\n%s", out)
			}
			if madison := b.sh("apt-cache madison dari"); strings.Contains(madison, "-forged") {
				t.Errorf("apt uses a repository signed by another key:\n%s", madison)
			}
		})
	}
}
