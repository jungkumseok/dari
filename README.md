# dari

dari publishes services that run behind a hotspot or home router on public
internet addresses, using a VPS you control. Websites share port 443 under
their own host names, and any other TCP service gets a public port. It is one
Go program with two roles: the **server** on the VPS, and the **client** on
the machine with the services.

For what dari protects and how (the encrypted link between client and
server, what each tunnel type exposes to the VPS, the admin web app, keys
and files), see [docs/security.md](docs/security.md).

Status: v0.1 is complete. All seven build steps pass, including the test on
a real phone hotspot, with the server behind Nginx on a VPS. Version 0.2.0
adds step 8: one client can join several servers. Commands:
`server setup`, `server run`, `server status`, `server reset-admin`, `join`,
`attach`, `detach`, `list`, `leave`, `client run` and `version`.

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

## Setting up the server on its own

Use this when nothing else on the VPS uses ports 80 and 443. dari then
listens on both itself and gets certificates from Let's Encrypt. The
examples use the domain `tunnel.example.com` and the VPS address
`203.0.113.10`; use your own.

1. At your DNS provider, point the domain and every name under it at the
   VPS. Both records are needed, because a wildcard record doesn't cover the
   name above it:

   | Type | Name                   | Value          |
   |------|------------------------|----------------|
   | A    | `tunnel.example.com`   | `203.0.113.10` |
   | A    | `*.tunnel.example.com` | `203.0.113.10` |

2. Open TCP ports 80, 443 and 20000–20099 (for TCP tunnels) in your VPS
   provider's firewall. If the VPS runs `ufw`, open them there too:

   ```bash
   sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && sudo ufw allow 20000:20099/tcp
   ```

3. Install dari on the VPS:

   ```bash
   curl -fsSL https://apt.jungabyte.com/dari/install.sh | sh
   ```

4. Run setup. `--email` is optional; Let's Encrypt uses it for urgent
   notices about your certificates.

   ```bash
   sudo dari server setup --domain tunnel.example.com --email admin@example.com
   ```

   Setup checks that ports 80 and 443 are free and that DNS works, then
   creates the admin account for the admin web app:

   - Type a password of at least 12 characters, twice.
   - Scan the QR code it prints with an authenticator app (such as Google
     Authenticator, 1Password or Aegis), then type the 6-digit code the app
     shows.

   It writes `/etc/dari/server.toml`, then starts the `dari-server` service,
   which also starts on boot:

   ```text
   ✓ The dari server is running.
     Admin web app: https://tunnel.example.com
   ```

5. The first certificate can take a minute. Check on it, and on clients
   later, with:

   ```bash
   sudo dari server status
   ```

   It prints `No clients yet` and no certificate problems once
   `https://tunnel.example.com` works. If it shows a certificate problem,
   check the DNS records and the firewall; dari keeps trying.

To change the domain, the email or the TCP ports, run setup again with new
flags, for example `--tcp-ports 30000-30049`, or `--tcp-ports ""` for no TCP
tunnels. It keeps the admin account. If you lose the password or the
authenticator, run `sudo dari server reset-admin`.

## Setting up the server behind Nginx

Use this when Nginx already serves websites on ports 80 and 443 of the VPS.
Nginx keeps port 443 and passes connections for `tunnel.example.com` and the
names under it to dari, still encrypted. Your existing sites keep working
and keep their certificates. dari still gets its own certificates from Let's
Encrypt.

1. Create the two DNS records and open ports 80, 443 and 20000–20099, as in
   steps 1 and 2 of [Setting up the server on its own](#setting-up-the-server-on-its-own).

2. Install dari, and Nginx's stream module, which lets Nginx pass
   connections on by name:

   ```bash
   curl -fsSL https://apt.jungabyte.com/dari/install.sh | sh
   ```
   ```bash
   sudo apt install libnginx-mod-stream
   ```

3. Run setup with `--behind-nginx`. Without the flag, setup sees Nginx on
   port 443 and asks whether to set dari up behind it.

   ```bash
   sudo dari server setup --domain tunnel.example.com --email admin@example.com --behind-nginx
   ```

   It creates the admin account as in step 4 above, and starts dari on
   `127.0.0.1:8443`, where only Nginx can reach it. It then prints the Nginx
   configuration to add. dari doesn't edit Nginx's files itself. For
   `tunnel.example.com` it is as follows.

4. Give port 443 to Nginx's stream module. It reads the name each visitor
   asks for, sends dari's names to dari, and sends every other name to your
   existing sites, which move to `127.0.0.1:9443`. The `stream` block goes at
   the top level of Nginx's configuration, outside the `http` block:

   ```bash
   sudo tee /etc/nginx/dari-stream.conf >/dev/null <<'CONF'
   stream {
       map $ssl_preread_server_name $backend {
           ~(^|\.)tunnel\.example\.com$  127.0.0.1:8443;  # dari
           default  127.0.0.1:9443;  # existing sites
       }
       server {
           listen 443;
           listen [::]:443;
           ssl_preread on;
           proxy_protocol on;
           proxy_timeout 1h;
           proxy_pass $backend;
       }
   }
   CONF
   ```
   ```bash
   echo 'include /etc/nginx/dari-stream.conf;' | sudo tee -a /etc/nginx/nginx.conf
   ```

5. Move every existing HTTPS site off port 443. In each file under
   `/etc/nginx/sites-enabled/` (and `/etc/nginx/conf.d/`), replace

   ```nginx
   listen 443 ssl;
   listen [::]:443 ssl;
   ```

   with

   ```nginx
   listen 127.0.0.1:9443 ssl proxy_protocol;
   set_real_ip_from 127.0.0.1;
   real_ip_header proxy_protocol;
   ```

   Keep any other words on the old `listen` line, such as `http2` or
   `default_server`, on the new one. The last two lines keep visitors' real
   addresses in your sites' logs. Every site must move in the same change,
   because only one program can listen on port 443. To find them all:

   ```bash
   grep -rn "listen.*443" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/
   ```

6. Send plain HTTP for dari's names to HTTPS:

   ```bash
   sudo tee /etc/nginx/conf.d/dari.conf >/dev/null <<'CONF'
   server {
       listen 80;
       listen [::]:80;
       server_name tunnel.example.com *.tunnel.example.com;
       return 301 https://$host$request_uri;
   }
   CONF
   ```

7. Check the configuration, and reload Nginx:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

   If `nginx -t` complains about `stream`, the stream module from step 2
   isn't installed. dari's certificates follow within a minute once Nginx
   passes connections on. Check with `sudo dari server status`.

Restarting Nginx drops every tunnel for a few seconds; clients reconnect by
themselves. Nginx closes a connection that has been silent for an hour
(`proxy_timeout`), so a long-lived WebSocket or TCP connection through a
tunnel needs some traffic at least that often. To use another address than
`127.0.0.1:8443` for dari, add `--listen 127.0.0.1:8444` to setup, and use
that address in the stream block.

## Creating a client in the admin web app

A client is a machine with services to publish, such as a laptop or a
Raspberry Pi. You register it in the admin web app, choose its tunnels, and
get a one-time command to run on it. The examples register a laptop labelled
`thinkpad` with two tunnels: a website, `blog`, and SSH, on public port
`20022`.

1. Open `https://tunnel.example.com` in a browser. Sign in with the admin
   password and the 6-digit code from your authenticator app.

2. On the **Clients** page, click **New client**.

3. Fill in the form:

   - **Label**: `thinkpad`. The label is only for you.
   - **Join code works for**: 24 hours unless you change it. Pick 3, 7 or
     30 days if someone else will run the join command later.
   - First tunnel: **Subdomain** `blog`, **Type** Web.
   - Click **Add another tunnel**. **Subdomain** `ssh`, **Type** TCP,
     **Public port** `20022`. The port must be in the server's TCP range,
     20000–20099 by default; the form suggests a free one.

4. Click **Create client**. The page shows the join command:

   ```text
   sudo dari join tunnel.example.com dari_k7f2q9_4XJ9TQ2M8RVN6WBCHD3PJ5KAEY
   ```

   Copy it now. It is shown only once, works once, and expires after the
   time you picked. If it's lost or expires, open the client's page, pick
   how long the new code works, and click **Issue a join code**.

The tunnels get these public addresses:

| Tunnel | Type | Public address                     |
|--------|------|------------------------------------|
| `blog` | Web  | `https://blog.tunnel.example.com`  |
| `ssh`  | TCP  | `ssh.tunnel.example.com:20022`     |

The three types:

- **Web**: dari holds the certificate for the name, and passes requests to
  the app as plain HTTP. Use it for websites and web apps.
- **Passthrough**: the app gets the encrypted connection and must serve its
  own certificate for the name, such as `vault.tunnel.example.com`. dari
  never sees the traffic.
- **TCP**: any protocol, such as SSH or a database, on a public port.

The link between the server and the client is always encrypted, but a Web
tunnel's traffic is decrypted on the VPS. See
[What each tunnel type exposes](docs/security.md#what-each-tunnel-type-exposes).

You can add, switch, turn off and remove tunnels later on the client's page,
which you reach from the **Clients** page. The client sees the changes at once.

## Setting up a client

On the client machine, with the join command from the admin web app. The
example publishes a web app on port 8080 as `blog`, and SSH (port 22) as
`ssh`.

1. Install dari:

   ```bash
   curl -fsSL https://apt.jungabyte.com/dari/install.sh | sh
   ```

2. Run the join command you copied. It creates this machine's key, registers
   it with the server, and starts the `dari-client` service, which also
   starts on boot:

   ```bash
   sudo dari join tunnel.example.com dari_k7f2q9_4XJ9TQ2M8RVN6WBCHD3PJ5KAEY
   ```
   ```text
   ✓ Joined tunnel.example.com as "thinkpad"
     The dari client service is running and starts on boot.

     Your tunnels:
       blog   web   no app attached
       ssh    tcp   no app attached

     Attach an app with: dari attach NAME PORT
   ```

   The client connects out to the server on port 443, so it works behind a
   hotspot, a home router or a firewall that allows outgoing HTTPS.

3. Attach each tunnel to the local port its app listens on:

   ```bash
   sudo dari attach blog 8080
   ```
   ```bash
   sudo dari attach ssh 22
   ```

   A bare port means `127.0.0.1`. To reach an app on another machine of the
   local network, give its address: `sudo dari attach blog 192.168.1.20:8080`.
   You can attach before the app starts; the tunnel goes live when it does.

4. Check the connection and the tunnels:

   ```bash
   sudo dari list
   ```
   ```text
   tunnel.example.com: connected as "thinkpad"
     blog   web   https://blog.tunnel.example.com → 127.0.0.1:8080   live
     ssh    tcp   ssh.tunnel.example.com:20022 → 127.0.0.1:22        live
   ```

5. Try them from anywhere:

   ```bash
   curl https://blog.tunnel.example.com
   ```
   ```bash
   ssh -p 20022 you@ssh.tunnel.example.com
   ```

To use `attach`, `detach` and `list` without `sudo`, add yourself to the
`dari` group, then log out and back in:

```bash
sudo usermod -aG dari $USER
```

Other client commands:

- `sudo dari detach blog` stops sending `blog`'s traffic to the app. The
  tunnel stays assigned, and `attach` turns it back on.
- To join a second server, run its join command too. The one service keeps
  a connection to each. If both servers have a tunnel with the same name,
  add `--server tunnel.example.com` to `attach`, `detach` or `list`.
- `sudo dari leave tunnel.example.com` leaves a server and deletes this
  machine's key for it. To join again, issue a new join code in the admin
  web app.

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
docs/                security model
packaging/           service units, package scripts, GoReleaser config, apt repository script; see packaging/README.md
test/e2e/            end-to-end tests that run both roles, and Nginx
.github/workflows/   release workflow
```

`internal/client` and `internal/proto` use nothing specific to Linux.

## Licence

MIT. See [LICENSE](LICENSE).
