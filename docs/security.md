# dari's security model

This document describes what dari protects, from whom, and how. It covers
the link between a client and the server, joining, the three tunnel types,
the admin web app, running behind Nginx, files and keys on each machine, and
what dari doesn't do. The examples use the server name `tunnel.example.com`.

## In short

- The client connects to the server over TLS 1.3, checks the server's
  certificate like a browser, and signs in with its own Ed25519 key. All
  tunnel traffic travels inside that encrypted connection.
- **Web** tunnels are decrypted on the VPS: the dari server sees requests
  and responses in full. **Passthrough** tunnels stay encrypted from the
  visitor to the app; the VPS sees only encrypted bytes. **TCP** tunnels
  are carried as they are, so they're as private as their own protocol.
- The server can only send connections to the tunnels a client has
  attached, at the endpoints the client chose. It can't make the client
  connect anywhere else, run anything, or read its files.
- A client can only serve its own tunnels. It can't reach the admin web
  app's session or other clients' tunnels.
- The admin web app needs a password and a code from an authenticator app,
  and is built to withstand a hostile app published on a tunnel.
- dari puts no access control in front of published apps. Anyone on the
  internet can reach a tunnel's address.

## Who is trusted with what

| Party | Trusted with | Not trusted with |
|-------|--------------|------------------|
| The VPS (and anyone with root on it) | Everything that passes through the server, including the plaintext of Web tunnels. The admin account and every client's record. | The client machines' files, keys and other services. Passthrough traffic. |
| A client machine (and anyone with root on it) | Its own tunnels and its own key for each server. | Other clients' tunnels. The admin web app. |
| The admin (password and authenticator) | Creating, changing and deleting clients and tunnels. Issuing join codes. | Nothing on the client machines: the admin can't attach tunnels or choose endpoints. |
| Visitors | Nothing. They reach published apps, and the admin sign-in page. | Everything else. |
| The network between them | Nothing. Everything crosses it encrypted, except what a Web tunnel's client sends to an app on another machine of its local network. | |

## The link between a client and the server

The client opens a TCP connection to the server on port 443 and starts TLS.

- **TLS 1.3 only.** The client asks for TLS 1.3, and the server refuses a
  client connection that negotiated anything older.
- **The server's certificate is always checked.** The client verifies it
  against the system's certificate authorities, as a browser would, for the
  server's name. dari never skips this check. A server with a certificate
  from a private authority is joined with `--ca-file`, and the client then
  trusts that authority for that server only.
- **Its own protocol name.** The client asks for the ALPN protocol `dari/1`.
  Only connections that agree on it reach the client handler; browsers on
  the same port reach the admin web app or a tunnel instead.
- **One encrypted connection carries everything.** After TLS, the client and
  the server multiplex streams over the connection with yamux: one control
  stream, and one stream per visitor connection or web request. Only the
  server opens streams; a client that tries is disconnected.

### Signing in

Each client has an Ed25519 key pair for each server it joins. The private key
never leaves the client machine; the server keeps only the public key.

1. The client sends `hello` with its client ID.
2. The server sends a random 32-byte challenge.
3. The client signs a value derived from the TLS connection itself (a TLS
   exporter value, with the challenge as context) and sends the signature.
4. The server checks it against the client's public key.

Because the signed value comes from this TLS connection, a signature is
useless on any other connection. Someone who intercepts or relays a sign-in,
even with a certificate the client trusted by mistake, can't use it to sign
in to the real server.

An unknown client ID and a wrong signature take the same steps and get the
same answer, so the server doesn't reveal which client IDs exist. Signing in
must finish within 10 seconds.

### One machine per client

A client ID can have one connection at a time. If a second machine signs in
with the same key while the first is connected, the server refuses it, and
both `sudo dari server status` and the admin web app warn that another
machine, at its address, keeps signing in with this client's key. That is
the sign of a copied key; see [If something is compromised](#if-something-is-compromised).

## Joining

The admin registers a client in the admin web app and gets a join command:

```text
sudo dari join tunnel.example.com dari_k7f2q9_4XJ9TQ2M8RVN6WBCHD3PJ5KAEY
```

- The code is the client ID and 128 random bits.
- The server stores only a SHA-256 hash of it, and compares in constant time.
- It works **once**, and expires after **24 hours**. The admin can pick
  3, 7 or 30 days instead, for someone who will join later. A longer life
  gives anyone who intercepts the code longer to use it first, so pick the
  shortest that works.
- The page shows it once. A new code can be issued on the client's page.

To join, the client makes a new key pair, saves it, and signs in with the
new public key and the code. The server then saves that public key in the
client's record and deletes the code's hash. From then on the machine signs
in with its key alone.

Issuing a new code for a client that has already joined doesn't stop the
current machine. When a machine joins with the new code, its key replaces
the old one, and the old machine is disconnected and refused from then on.
This is how a client moves to a new machine, or recovers from a copied key.

Whoever uses a code first gets the client. If someone else uses a code that
was intercepted, the real join fails with "This join code has expired or was
already used". The admin should then delete that client, or issue a new code
and join again, which shuts the other machine out.

## What each tunnel type exposes

The link between the server and the client is encrypted for every tunnel
type. What differs is where the visitor's own encryption ends.

### Web

dari holds the certificate for the tunnel's name, such as
`blog.tunnel.example.com`, and ends the visitor's HTTPS on the VPS. The
request goes to the client inside the encrypted link, and the client passes
it to the app as plain HTTP.

```text
visitor ──HTTPS──▶ dari server ──TLS (tunnel)──▶ dari client ──plain HTTP──▶ app
                   (decrypts here)                              (loopback or LAN)
```

So a Web tunnel's traffic is in plaintext in two places:

1. **In memory on the VPS.** The dari server process sees every request and
   response in full, and so could anyone with root on the VPS. A Web tunnel
   trusts the VPS.
2. **Between the client and the app.** With `dari attach blog 8080` the app
   is at `127.0.0.1:8080`, so this hop never leaves the machine. With
   `dari attach blog 192.168.1.20:8080` it crosses the local network
   unencrypted.

The server removes any `X-Forwarded-*` headers the visitor sent, and adds
its own `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`. An app
should trust those headers only if dari is the only way to reach it.

### Passthrough

The visitor's TLS session goes all the way to the app, inside the tunnel's
TLS. The server reads only the name the visitor asks for (from the TLS
ClientHello) to pick the tunnel, then relays bytes it can't decrypt. The app
holds its own certificate for the name.

```text
visitor ══════════════ TLS, end to end ══════════════▶ app
          dari server ──TLS (tunnel)──▶ dari client
          (can't decrypt)
```

Use Passthrough when the VPS shouldn't see the traffic.

### TCP

The bytes on the tunnel's public port, such as
`ssh.tunnel.example.com:20022`, are carried as they are, inside the tunnel's
TLS. Whether they're private from the VPS depends on the protocol: SSH is
encrypted end to end; a plain database or Redis protocol isn't, and the VPS
would see it.

For Passthrough and TCP tunnels, the app sees connections coming from the
client machine, not the visitor's address.

## What the server can make a client do

The client decides where each tunnel's traffic goes. `dari attach NAME
ENDPOINT` is run on the client machine; the admin web app can't set or
change an endpoint.

When the server opens a stream, it names a tunnel, and the client connects
it to the endpoint attached to that tunnel, if there is one. So a server,
even a compromised one, can:

- send any number of connections or requests to the attached endpoints;
- read and change Web tunnel traffic;
- see the client's public address and dari version, and each tunnel's
  endpoint as the client reports it (such as `127.0.0.1:8080`).

It can't:

- make the client connect to any other host or port;
- run commands on the client, or read or write its files;
- learn the client's private key.

A client that has joined several servers keeps a separate key, tunnel list
and endpoints for each. One server can't reach another server's tunnels.

## What a client can do on the server

A client can only claim, attach and serve the tunnels the admin assigned to
it; requests for any other tunnel are refused. It can't open streams to the
server, and it can't reach the admin web app through its connection.

A client can still serve anything on its own tunnels, including a hostile
web page. Every Web tunnel is a subdomain of the server's name, which
browsers treat as the same site as the admin web app. The admin web app is
built for that:

- Its session cookie is `__Host-dari-session`: `Secure`, `HttpOnly`,
  `SameSite=Strict`, and with the `__Host-` prefix, so no subdomain can set
  or replace it.
- Every change request must come from the admin page itself (Go's
  cross-origin protection); requests from a tunnel's page are refused and
  logged.
- A strict Content Security Policy allows only the page's own scripts,
  styles and images, and no framing.
- The server answers a request only if its `Host` matches the name used in
  the TLS handshake, so a request can't reach the admin web app through a
  tunnel's connection, or the other way round.

The end-to-end test `TestAdminHostileAppInChrome` runs a hostile app on a
tunnel against a signed-in admin in a real browser.

Tunnel apps also share a site with each other. Cookies an app sets for the
whole domain (`Domain=tunnel.example.com`) reach every other tunnel. Don't
publish apps that mustn't trust each other under one server if they rely on
such cookies.

## The admin web app

The admin web app is at the server's own name, `https://tunnel.example.com`.

- **Password and authenticator.** Signing in needs a password of at least 12
  characters and a 6-digit code from an authenticator app (TOTP: 30-second
  steps, SHA-1, the standard settings). Both are always checked, so a
  failure takes the same time either way. A code can't be used twice.
- **Password storage.** Argon2id, 64 MiB and 3 passes (RFC 9106's second
  recommended setting), with a random salt. At most two checks run at once.
- **Sessions.** Kept in memory only. A session ends after 30 minutes unused
  or 12 hours in all, and every session ends when the server restarts.
  **Sign out everywhere** under Account → Settings ends them all.
- **Failed sign-ins.** Five failures from one address block it for 15
  minutes.
- **Activity log.** Sign-ins, failed sign-ins, sign-outs and every change
  are logged with the address they came from, and kept for 90 days. The
  Activity page shows them.
- **Lost access.** `sudo dari server reset-admin` on the VPS sets a new
  password and authenticator.

There is one admin account. Plain HTTP on port 80 only redirects to HTTPS;
dari doesn't send an HSTS header.

## Behind Nginx

Behind Nginx, Nginx keeps port 443 and passes connections on by the name in
the TLS ClientHello (`ssl_preread`), without decrypting them. dari still
holds its own certificates and ends TLS itself, so Nginx never sees dari's
traffic.

Nginx adds a PROXY protocol header with the visitor's address to each
connection, and dari believes it: that address goes into logs, the sign-in
limits and `X-Forwarded-For`. So anyone who could connect to dari's
listener directly could claim any address. dari therefore refuses to start
with the PROXY protocol on unless its listener is a loopback address, such
as `127.0.0.1:8443`, which only programs on the VPS can reach.

## Files, keys and services

| Machine | Path | Holds | Access |
|---------|------|-------|--------|
| Server | `/etc/dari/server.toml` | Settings: domain, email, ports | Readable by everyone; no secrets |
| Server | `/var/lib/dari-server/` | Admin account (password hash, TOTP secret), client records (public keys, join code hashes), activity log, certificates | Folder `0700`, files `0600`, owned by `dari` |
| Client | `/var/lib/dari-client/servers/NAME/identity.json` | This machine's private key for server NAME | Folder `0700`, file `0600`, owned by `dari` |
| Client | `/var/lib/dari-client/servers/NAME/tunnels.json` | Assigned tunnels and their endpoints | `0600`, owned by `dari` |
| Both | `/run/dari-server/control.sock`, `/run/dari-client/control.sock` | Local commands to the running service | `0660`: root and the `dari` group; resetting the admin account needs root |

Both services run as the `dari` system user, which can't log in. systemd
confines them with `NoNewPrivileges`, `ProtectSystem=strict` (read-only
system folders), `ProtectHome` and a private `/tmp`. The server may bind
ports below 1024 (`CAP_NET_BIND_SERVICE`) and has no other capabilities; the
client has none.

The package installs both services but enables neither: `dari server setup`
enables the server, and `dari join` the client.

### Root and the `dari` group

Commands that change who a machine is (`server setup`, `server reset-admin`,
`join`, `leave`) need root. The others talk to the running service through
its control socket, which root and members of the `dari` group can use:

- On a client, a member of the `dari` group can attach any tunnel to any
  endpoint the machine can reach, which publishes that service. Add only
  people who may publish services from that machine.
- On the server, a member of the `dari` group can run `server status`. A
  running server also takes `server reset-admin`'s request through the
  socket, so the server checks who sent it: the kernel reports the user ID
  of the process at the other end of the socket (`SO_PEERCRED`), and the
  server refuses the reset unless that is root. A member of the `dari`
  group can't replace the admin password or authenticator, even by writing
  to the socket directly.

## Limits on failed sign-ins

| What | Limit |
|------|-------|
| Client sign-ins and joins | 10 failures from one address in a minute block it for a minute |
| Admin sign-ins | 5 failures from one address block it for 15 minutes |
| Signing in (client) | Must finish within 10 seconds |

The limits count by visitor address, which behind Nginx is the address from
the PROXY header.

## Certificates and public names

By default dari gets certificates from Let's Encrypt: one for the server's
name, and one for each Web tunnel's name. Every certificate a public
authority issues is published in Certificate Transparency logs, so **Web
tunnel names are public** as soon as they're created, for example
`blog.tunnel.example.com`. Don't put secrets in tunnel names.

dari gets no certificates for Passthrough and TCP tunnels. Their names still
resolve, through the wildcard DNS record, and a Passthrough app's own
certificate is logged if it comes from a public authority.

## What dari doesn't do

- **No access control for visitors.** A published app is open to the whole
  internet. Put authentication in the app, or don't publish it.
- **No IP allow-lists or per-tunnel rate limits.** The only rate limits are
  on sign-ins.
- **No HSTS** for the admin web app or Web tunnels.
- **No end-to-end encryption for Web tunnels.** Use Passthrough for that.
- **No protection from root on the VPS.** It holds the admin account and
  sees Web traffic.
- **One admin account**, without roles.

## If something is compromised

- **A client machine is lost or its key copied.** In the admin web app, open
  the client and click **Disable client**: its connection closes, and it's
  refused until enabled. To move it to a new machine, click **Issue a join
  code** and join on the new machine; the old key stops working. Or delete
  the client.
- **The status shows another machine signing in with a client's key.** The
  key has been copied. Issue a new join code and join again on the real
  machine.
- **A join code leaked.** If it hasn't been used, issue a new one: only the
  newest code works. If someone used it first, delete the client, or issue a
  new code and join with it.
- **The admin password or authenticator leaked.** Change the password, set
  up a new authenticator under Account → Settings, and click **Sign out
  everywhere**. If you can't sign in, run `sudo dari server reset-admin` on
  the VPS. Check the Activity page for changes you didn't make.
- **The VPS is compromised.** Assume Web traffic and the admin account are
  exposed. Set up a new server, issue new join codes, and join each client
  again (`sudo dari leave tunnel.example.com`, then the new join command).
  Passthrough traffic, and the clients' other services, weren't exposed.
