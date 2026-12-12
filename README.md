# dari

dari publishes services that run behind a hotspot or home router on public
internet addresses, using a VPS you control. Websites share port 443 under
their own host names, and any other TCP service gets a public port. It is one
Go program with two roles: the **server** on the VPS, and the **client** on
the machine with the services.

Status: v0.1 in progress. Steps 1 (tunnel core), 2 (records, joining and
commands), 3 (admin web app), 4 (reconnecting), 5 (certificates, setup and
Nginx) and 6 (packages) of 7 are built and tested. Step 5's Nginx mode is
tested here with a real Nginx, but not yet on a VPS. Commands: `server setup`, `server run`, `server status`,
`server reset-admin`, `join`, `attach`, `detach`, `list`, `leave`,
`client run` and `version`.

## Installing

On Debian or Ubuntu, amd64 or arm64:

```bash
curl -fsSL https://apt.jungabyte.com/dari/install.sh | sh
```

The script, [packaging/install.sh](packaging/install.sh), adds dari's apt
repository and installs dari. To do the same by hand:

```bash
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/dari.asc https://apt.jungabyte.com/dari/dari.asc
printf 'Types: deb\nURIs: https://apt.jungabyte.com/dari\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/dari.asc\n' | sudo tee /etc/apt/sources.list.d/dari.sources
sudo apt update && sudo apt install dari
```

`apt upgrade` then brings new releases. Or download the `.deb` for your
machine from the [releases](https://github.com/jungkumseok/dari/releases) and
run `sudo apt install ./dari_*.deb`.

## Building and testing

Go 1.25 or newer.

```bash
go build ./cmd/dari
go test ./...
```

The end-to-end tests in `test/e2e` run both roles on one machine with test
certificates. Some checks run for minutes at their full length (long-lived
streams, and links or servers down long enough for the client's retry delay
to reach its limit), so by default they run shortened. For the full
durations:

```bash
DARI_E2E_LONG=1 go test ./test/e2e/ -timeout 30m
```

Certificate tests run Pebble, Let's Encrypt's test server, inside the test
process, with a small DNS server that sends its checks to the server under
test. They never contact Let's Encrypt. `TestNginxMode` runs a real Nginx
(with the stream module) as the current user, and skips without it.
`TestSSH` needs `sshd`, `ssh`, `scp` and `ssh-keygen`, and skips without them.
`TestAdminHostileAppInChrome` needs Google Chrome or Chromium, and skips
without it. The package tests need a built `.deb` and Docker; see
[packaging/README.md](packaging/README.md). Set `DARI_E2E_VERBOSE=1` to see the server's and client's logs,
and `DARI_E2E_SCREENSHOTS=DIR` to save screenshots of the admin pages.

## Layout

```text
cmd/dari/            main.go only
internal/cli/        commands, flags and their text
internal/proto/      control messages, stream header, error codes, name rules
internal/server/     front door, registry, join checks, web proxy, byte relay, error pages
internal/admin/      admin web app: pages, sessions, password, TOTP, activity
internal/client/     connection loop, sign-in, joining, tunnels, forwarding
internal/store/      atomic JSON records, admin account and activity log; the client's identity and tunnels
internal/control/    local socket between commands and a running service
internal/certs/      CertMagic setup and certificate-file mode
packaging/           service units, package scripts, GoReleaser config, apt repository script; see packaging/README.md
test/e2e/            end-to-end tests that run both roles, and Nginx
.github/workflows/   release workflow
```

`internal/client` and `internal/proto` use nothing specific to Linux.

## Licence

MIT. See [LICENSE](LICENSE).
