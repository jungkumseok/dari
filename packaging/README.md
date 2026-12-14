# Packaging

dari ships as one `.deb` (and a `.tar.gz`) for amd64 and arm64, built by
GoReleaser. The same package serves both roles. Each release is attached to
a GitHub Release and published in the signed apt repository at
https://apt.jungabyte.com/dari.

```text
packaging/
  goreleaser.yaml            builds the binaries, .deb and .tar.gz
  systemd/
    dari-server.service      installed, not started; server setup enables it
    dari-client.service      installed, not started; join enables it
  scripts/
    postinst                 creates the dari user and group; restarts running services after an upgrade
    prerm                    stops the services on removal
    postrm                   purge deletes /etc/dari and /var/lib/dari-*
  changelog.yml              the package's changelog; add an entry per release
  copyright                  machine-readable copyright, with the libraries' licences
  Apache-2.0                 the Apache License's text, for the .tar.gz
  copyright.go               writes copyright and Apache-2.0 from Go's module cache
  apt-repo.sh                builds the signed apt repository from released .debs
  install.sh                 the one-line installer, published beside the repository
```

`.github/workflows/release.yml` runs it all when a version tag is pushed.

## Building

GoReleaser 2 (the free edition) builds everything into `dist/`. Without a
release tag, build a snapshot and give its version:

```bash
DARI_VERSION=0.1.0 goreleaser release --snapshot --clean -f packaging/goreleaser.yaml
```

The package's version is `0.1.0-1`: dari 0.1.0, packaged the first time.

Before building, GoReleaser checks that `copyright` lists exactly the
libraries linked into the program. After changing dependencies, rewrite it:

```bash
go run packaging/copyright.go
```

The maintainer address is set in `goreleaser.yaml` and `changelog.yml`, and the
upstream contact in `copyright.go`; change all three together.

## Testing

`TestPackage` installs, sets up, joins, upgrades, reboots, leaves, removes and
purges the `.deb` in Debian stable and Ubuntu LTS containers running systemd.
Set `DARI_E2E_OLD_DEB` to a released `.deb` to upgrade from it, as the
release workflow does with the published one; without it, the test upgrades
from the package under test. Either way the upgrade moves a client's files
from where version 0.1 kept them, and the test puts them there first if the
older package didn't. `TestPackageLintian` runs lintian, and
`TestPackageLintian` runs lintian. `TestAptRepo` builds the apt repository
with `apt-repo.sh` and a throwaway key, then installs from it and upgrades
from it as a user with sudo would: with `install.sh` on Debian, and with the
front page's manual commands on Ubuntu. It needs the arm64 `.deb`
beside the amd64 one, as `dist/` has them. All three need Docker and network
access for apt, and run privileged containers, which systemd needs:

```bash
DARI_E2E_DEB=$PWD/dist/dari_0.1.0-1_amd64.deb DARI_E2E_OLD_DEB=$HOME/dari_0.1.1-1_amd64.deb go test ./test/e2e/ -run 'TestPackage|TestAptRepo' -v
```

lintian reports no errors. One is overridden: `statically-linked-binary`,
since Go programs are statically linked on purpose. Its warnings are
`no-manual-page` (dari has none yet) and `initial-upload-closes-no-bugs`,
which only applies to uploads to Debian itself.

## Where the package puts things

| Path | Contents |
| --- | --- |
| `/usr/bin/dari` | The program |
| `/usr/lib/systemd/system/dari-server.service`, `dari-client.service` | Service units |
| `/etc/dari/server.toml` | Server settings, written by `server setup`; not part of the package, so purge deletes it |
| `/var/lib/dari-server/`, `/var/lib/dari-client/` | State, created by systemd's `StateDirectory` |
| `/usr/share/doc/dari/copyright` | Licence texts, dari's and the libraries' |

Removing the package keeps settings and state. Purging deletes both.

## Releasing

1. Add an entry for the new version to `changelog.yml`, at the top.
2. Tag the commit and push the tag:

   ```bash
   git tag v0.2.0 && git push origin v0.2.0
   ```

The release workflow then checks that the changelog has the version, runs
the tests, builds the packages into a draft GitHub Release, and runs the
package tests on them. It then builds the apt repository, publishes it to
GitHub Pages, and finally publishes the release. If any step fails, nothing
becomes public. Fix the problem and run the workflow again; it replaces its
own draft.

Started by hand from the Actions tab, the workflow does a dry run: the same
steps with a snapshot version, and nothing published.

## The apt repository

`apt-repo.sh` builds it from scratch on every release with reprepro, so it
holds only the newest version. The layout is suite `stable`, component
`main`, and amd64 and arm64, plus `dari.asc` (the public key), `install.sh`
with the repository's address filled in, and a front page with the install
commands. It is never committed to this source tree.

To build one by hand, with the signing key in the GnuPG keyring:

```bash
packaging/apt-repo.sh site dist/*.deb
```

### One-time setup

These are done once, by the repository owner:

- **The signing key.** Create it, used for nothing else:

  ```bash
  gpg --batch --passphrase '' --quick-gen-key "dari apt repository <dev@jungabyte.com>" ed25519 sign never
  ```

  Keep a backup of `gpg --armor --export-secret-keys KEY_ID` offline, for
  example in a password manager. If it is lost, every user has to install a
  new key by hand. The workflow refuses to publish with a key that differs
  from the one already at https://apt.jungabyte.com/dari/dari.asc.
- **The `APT_SIGNING_KEY` secret.** In the GitHub repository's Settings →
  Secrets and variables → Actions, add the output of
  `gpg --armor --export-secret-keys KEY_ID`. The key has no passphrase,
  since the workflow can't type one; the secret store and the offline backup
  protect it instead.
- **GitHub Pages.** `apt.jungabyte.com` is the custom domain of the
  account's user site, the `jungkumseok.github.io` repository. Every project
  site of the account without a domain of its own appears under it, so this
  repository's Pages site is served at `apt.jungabyte.com/dari`, and other
  packages can sit beside it. In this repository's Settings → Pages, set
  Source to GitHub Actions and leave the custom domain empty. In DNS, the
  `CNAME` record for `apt.jungabyte.com` points to `jungkumseok.github.io`.
- **The `github-pages` environment.** In Settings → Environments →
  github-pages → Deployment branches and tags, add a tag rule for `v*`.
  Without it, Pages refuses deployments from tags.
