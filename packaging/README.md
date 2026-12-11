# Packaging

dari ships as one `.deb` (and a `.tar.gz`) for amd64 and arm64, built by
GoReleaser. The same package serves both roles. v0.1 offers the `.deb` as a
download; v0.2 publishes it through an apt repository. The package follows
Debian's conventions from the start, so moving to the apt repository needs
no changes for users.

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
```

## Building

GoReleaser 2 (the free edition) builds everything into `dist/`. Without a
release tag, build a snapshot and give its version:

```bash
DARI_VERSION=0.1.0 goreleaser release --snapshot --clean -f packaging/goreleaser.yaml
```

The package's version is `0.1.0-1`: dari 0.1.0, packaged the first time.
Releases come from a tag (`v0.1.0`) with `goreleaser release --clean`.

Before building, GoReleaser checks that `copyright` lists exactly the
libraries linked into the program. After changing dependencies, rewrite it:

```bash
go run packaging/copyright.go
```

The maintainer address is set in `goreleaser.yaml` and `changelog.yml`, and the
upstream contact in `copyright.go`; change all three together.

## Testing

`TestPackage` installs, sets up, joins, upgrades, reboots, removes and purges
the `.deb` in Debian stable and Ubuntu LTS containers running systemd, and
`TestPackageLintian` runs lintian. Both need Docker and network access for
apt, and run privileged containers, which systemd needs:

```bash
DARI_E2E_DEB=$PWD/dist/dari_0.1.0-1_amd64.deb go test ./test/e2e/ -run TestPackage -v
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

## The apt repository

The repository itself (`dists/`, `pool/`, signing key) is generated from
released `.deb` files and published separately. It is never committed to
this source tree.
