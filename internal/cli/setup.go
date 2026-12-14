package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/spf13/cobra"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// Listen addresses for each mode.
const (
	standaloneHTTPS = ":443"
	standaloneHTTP  = ":80"
	nginxHTTPS      = "127.0.0.1:8443" // unless --listen says otherwise
	nginxExisting   = "127.0.0.1:9443" // where existing sites move to
	defaultTCPPorts = "20000-20099"
)

type setupFlags struct {
	domain, email, tcpPorts, listen string
	behindNginx                     bool
	// For tests only, with --root-dir: the port to look at in place of
	// 443, the listen addresses to write, and the DNS server to ask.
	publicHTTPS, httpsAddr, httpAddr, dnsServer string
}

func serverSetupCmd(e *env) *cobra.Command {
	var f setupFlags
	cmd := &cobra.Command{
		Use:   "setup --domain D [--email E] [--behind-nginx [--listen ADDR]] [--tcp-ports RANGE]",
		Short: "First-time setup",
		Long: `First-time setup. It checks port 443 and DNS, creates the admin account,
writes /etc/dari/server.toml, and starts the server service. Running it again
is safe: it keeps the admin account and any settings it has no flag for.

Behind Nginx, dari takes Nginx's connections on 127.0.0.1:8443. --listen
picks another address on this machine, such as 127.0.0.1:8444.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			if (f.publicHTTPS != "" || f.httpsAddr != "" || f.httpAddr != "" || f.dnsServer != "") && !e.testMode() {
				return errors.New("--public-https, --https-addr, --http-addr and --dns-server are for tests only")
			}
			if cmd.Flags().Changed("listen") {
				if err := checkListen(f.listen); err != nil {
					return fmt.Errorf("--listen: %w", err)
				}
			}
			return runSetup(e, cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.domain, "domain", "", "the server's name, such as tunnel.example.com")
	fl.StringVar(&f.email, "email", "", "sent to Let's Encrypt, which uses it for urgent notices")
	fl.BoolVar(&f.behindNginx, "behind-nginx", false, "run behind Nginx on port 443")
	fl.StringVar(&f.listen, "listen", "", `behind Nginx, the address on this machine where dari takes Nginx's connections (default "`+nginxHTTPS+`", or the address set before)`)
	fl.StringVar(&f.tcpPorts, "tcp-ports", "", `public ports for TCP tunnels, such as "20000-20099", or "" for none (default "`+defaultTCPPorts+`")`)
	fl.StringVar(&f.publicHTTPS, "public-https", "", "the address to look at in place of :443 (tests only)")
	fl.StringVar(&f.httpsAddr, "https-addr", "", "HTTPS listen address (tests only)")
	fl.StringVar(&f.httpAddr, "http-addr", "", "HTTP listen address (tests only)")
	fl.StringVar(&f.dnsServer, "dns-server", "", "DNS server to ask (tests only)")
	for _, n := range []string{"public-https", "https-addr", "http-addr", "dns-server"} {
		fl.MarkHidden(n)
	}
	cmd.MarkFlagRequired("domain")
	return cmd
}

func runSetup(e *env, cmd *cobra.Command, f setupFlags) error {
	out := cmd.OutOrStdout()
	in := newPrompter(cmd.InOrStdin(), out)

	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.domain), "."))
	if err := checkDomain(domain); err != nil {
		return err
	}

	// Settings from an earlier run are kept, except what the flags change.
	st := &serverSettings{TCPPorts: defaultTCPPorts}
	_, statErr := os.Stat(e.serverConfig())
	existing := statErr == nil
	if existing {
		// Read loosely: a file holding only acme_staging = true, written
		// by hand before the first run, is fine.
		st.Listen.HTTPS, st.Listen.HTTP = standaloneHTTPS, standaloneHTTP
		md, err := toml.DecodeFile(e.serverConfig(), st)
		if err == nil && len(md.Undecoded()) > 0 {
			err = fmt.Errorf("unknown setting %q", md.Undecoded()[0].String())
		}
		if err != nil {
			return fmt.Errorf("%s: %w\nFix or remove the file, then run setup again", e.serverConfig(), err)
		}
	}
	st.Domain = domain
	if cmd.Flags().Changed("email") {
		st.Email = f.email
	}
	if cmd.Flags().Changed("tcp-ports") {
		st.TCPPorts = f.tcpPorts
	}
	ports, err := server.ParsePortRange(st.TCPPorts)
	if err != nil {
		return fmt.Errorf("--tcp-ports: %w", err)
	}

	// Behind Nginx, dari listens on an address of this machine: the one set
	// before, unless --listen changes it.
	wasNginx := existing && st.Listen.ProxyProtocol
	listen := cmp(f.httpsAddr, f.listen)
	if listen == "" && wasNginx {
		if err := checkListen(st.Listen.HTTPS); err != nil {
			return fmt.Errorf("%s: https under [listen]: %w\nFix the file, or run setup again with --listen", e.serverConfig(), err)
		}
		listen = st.Listen.HTTPS
	}
	listen = cmp(listen, nginxHTTPS)

	// 1. Port 443.
	nginx, err := chooseMode(e, in, out, f, wasNginx, listen)
	if err != nil {
		return err
	}
	if nginx {
		st.Listen.HTTPS, st.Listen.HTTP, st.Listen.ProxyProtocol = listen, "", true
	} else if f.listen != "" {
		return errors.New("--listen is for running behind Nginx, and port 443 is free, so dari would listen on it itself. To set dari up behind Nginx anyway, add --behind-nginx")
	} else {
		st.Listen.HTTPS, st.Listen.HTTP, st.Listen.ProxyProtocol = cmp(f.httpsAddr, standaloneHTTPS), cmp(f.httpAddr, standaloneHTTP), false
	}

	// 2. DNS.
	checkDNS(out, domain, f.dnsServer)

	// 3 and 4. The admin account, unless there is one already.
	var acct *resetAdmin
	if _, ok, err := store.ReadAdmin(e.serverState()); err != nil {
		return err
	} else if ok {
		fmt.Fprintln(out, "The admin account already exists, and stays as it is. To replace it, run: sudo dari server reset-admin")
	} else {
		fmt.Fprintln(out, "\nCreate the admin account for the admin web app.")
		if acct, err = askAdminAccount(in, out, domain); err != nil {
			return err
		}
	}

	// 5. Files, then the service. Only the service writes its files while
	// it runs, so it is stopped first.
	if e.serviceActive(serverService) {
		if err := e.systemctl("stop", serverService); err != nil {
			return err
		}
	}
	if err := writeServerSettings(e.serverConfig(), st); err != nil {
		return err
	}
	dir := e.serverState()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	owned := []string{dir}
	if acct != nil {
		if err := admin.WriteAccount(dir, acct.PasswordHash, acct.TOTPSecret, acct.Step, time.Now()); err != nil {
			return err
		}
		owned = append(owned, store.AdminPath(dir), filepath.Join(dir, "activity.log"))
	}
	if err := e.ownByService(owned...); err != nil {
		return err
	}
	if err := e.systemctl("enable", serverService); err != nil {
		return fmt.Errorf("%w\nIs the dari package installed? It provides the service", err)
	}
	if err := e.systemctl("restart", serverService); err != nil {
		return err
	}

	// 6. What to do next.
	fmt.Fprintf(out, "\n✓ The dari server is running.\n  Admin web app: https://%s\n", domain)
	fmt.Fprintln(out, "  The first certificate from Let's Encrypt can take a minute. Check with: sudo dari server status")
	firewall := "80 and 443"
	if ports.Min != 0 {
		firewall += ", and " + ports.String() + " for TCP tunnels"
	}
	fmt.Fprintf(out, "\nOpen these TCP ports in your VPS provider's firewall: %s.\n", firewall)
	if nginx {
		fmt.Fprintf(out, "\nAdd this to Nginx. dari doesn't edit Nginx files itself.\n\n%s", nginxConfig(nginxParams{Domain: domain, Dari: st.Listen.HTTPS}))
	}
	return nil
}

// cmp returns the first value that isn't empty.
func cmp(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// checkListen checks an address for dari's listener behind Nginx. dari
// believes the visitor addresses that come with each connection there, so
// only programs on this machine may reach it. It must be an IP address, as
// Nginx looks up names in its map only with a resolver set.
func checkListen(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().Unmap().IsLoopback() || ap.Port() == 0 {
		return fmt.Errorf("%q isn't a loopback address with a port, such as %s. dari trusts the visitor addresses that Nginx passes on, so only this machine may connect to it", addr, nginxHTTPS)
	}
	return nil
}

// checkDomain checks that a domain is a plausible host name with a dot.
func checkDomain(d string) error {
	if d == "" || !strings.Contains(d, ".") || len(d) > 200 {
		return fmt.Errorf("%q isn't a domain name such as tunnel.example.com", d)
	}
	for _, label := range strings.Split(d, ".") {
		if proto.CheckName(label) != nil && !isNumeric(label) {
			return fmt.Errorf("%q isn't a domain name such as tunnel.example.com", d)
		}
	}
	return nil
}

func isNumeric(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil && s != ""
}

// chooseMode looks at port 443: free means standalone, Nginx means Nginx
// mode, and anything else stops setup.
func chooseMode(e *env, in *prompter, out io.Writer, f setupFlags, wasNginx bool, listen string) (bool, error) {
	if f.behindNginx {
		return true, checkFree(listen, "dari's HTTPS listener behind Nginx")
	}
	addr := cmp(f.publicHTTPS, standaloneHTTPS)
	owner, err := portOwner(addr)
	if err != nil {
		return false, err
	}
	switch {
	case owner == nil || owner.isDari():
		if err := checkFree(cmp(f.httpsAddr, standaloneHTTPS), "HTTPS"); err != nil {
			return false, err
		}
		if err := checkFree(cmp(f.httpAddr, standaloneHTTP), "plain HTTP, which redirects to HTTPS and answers Let's Encrypt's checks"); err != nil {
			return false, err
		}
		return false, nil
	case owner.name == "nginx":
		if !wasNginx {
			answer, err := in.line(fmt.Sprintf("Nginx is using port %s. Set dari up behind it? [Y/n] ", portOf(addr)))
			if err != nil {
				return false, err
			}
			if a := strings.ToLower(strings.TrimSpace(answer)); a != "" && a != "y" && a != "yes" {
				return false, errors.New("Setup stopped. dari needs port 443, or Nginx in front of it. Run setup again with --behind-nginx, or stop Nginx first")
			}
		}
		fmt.Fprintln(out, "dari will run behind Nginx.")
		return true, checkFree(listen, "dari's HTTPS listener behind Nginx")
	default:
		return false, fmt.Errorf("Port %s is in use by %s. dari needs port 443, or Nginx in front of it. Stop %s, or put it behind Nginx, then run setup again", portOf(addr), owner, owner.name)
	}
}

// checkFree stops setup if a program other than dari holds addr.
func checkFree(addr, what string) error {
	owner, err := portOwner(addr)
	if err != nil {
		return err
	}
	if owner != nil && !owner.isDari() {
		return fmt.Errorf("Port %s, which dari needs for %s, is in use by %s. Stop it, then run setup again", portOf(addr), what, owner)
	}
	return nil
}

func portOf(addr string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return p
}

// checkDNS looks up the domain and a random name under it, and prints the
// records to create if either fails.
func checkDNS(out io.Writer, domain, dnsServer string) {
	r := net.DefaultResolver
	if dnsServer != "" {
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dnsServer)
		}}
	}
	b := make([]byte, 4)
	rand.Read(b)
	probe := "dari-check-" + hex.EncodeToString(b) + "." + domain
	lookup := func(name string) []netip.Addr {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addrs, err := r.LookupNetIP(ctx, "ip4", name)
		if err != nil {
			return nil
		}
		return addrs
	}
	own, wild := lookup(domain), lookup(probe)
	if len(own) > 0 && len(wild) > 0 {
		fmt.Fprintf(out, "DNS: %s and the names under it point to %s.\n", domain, own[0])
		return
	}
	ip := publicIPv4()
	switch {
	case ip != "":
	case len(own) > 0:
		ip = own[0].String()
	case len(wild) > 0:
		ip = wild[0].String()
	default:
		ip = "<this server's public IPv4 address>"
	}
	var missing []string
	if len(own) == 0 {
		missing = append(missing, domain)
	}
	if len(wild) == 0 {
		missing = append(missing, "*."+domain)
	}
	verb := "doesn't"
	if len(missing) > 1 {
		verb = "don't"
	}
	fmt.Fprintf(out, "\nWarning: %s %s resolve yet. Create these DNS records at your DNS provider:\n\n", strings.Join(missing, " and "), verb)
	w := len("*."+domain) + 2
	fmt.Fprintf(out, "  %-4s %-*s %s\n", "Type", w, "Name", "Value")
	fmt.Fprintf(out, "  %-4s %-*s %s\n", "A", w, domain, ip)
	fmt.Fprintf(out, "  %-4s %-*s %s\n", "A", w, "*."+domain, ip)
	fmt.Fprintln(out, "\nBoth are needed, because a wildcard record doesn't cover the name above it. Add matching AAAA records only if this server accepts IPv6 connections. Setup carries on; certificates follow once the records work.")
}

// publicIPv4 returns this machine's public IPv4 address, if one of its
// interfaces has one. Behind a cloud provider's NAT there is none.
func publicIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	for _, a := range addrs {
		pfx, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := pfx.Addr()
		if ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip) {
			return ip.String()
		}
	}
	return ""
}

// writeServerSettings writes server.toml, readable by everyone, as the
// settings hold no secrets.
func writeServerSettings(path string, st *serverSettings) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# dari server settings, written by dari server setup.\n\n")
	fmt.Fprintf(&b, "domain = %s\n", tomlString(st.Domain))
	fmt.Fprintf(&b, "email = %s   # optional, sent to Let's Encrypt\n", tomlString(st.Email))
	fmt.Fprintf(&b, "acme_staging = %t\n", st.ACMEStaging)
	fmt.Fprintf(&b, "tcp_ports = %s   # public ports for TCP tunnels, \"\" for none\n\n", tomlString(st.TCPPorts))
	fmt.Fprintf(&b, "[listen]\n")
	fmt.Fprintf(&b, "https = %s\n", tomlString(st.Listen.HTTPS))
	fmt.Fprintf(&b, "http = %s\n", tomlString(st.Listen.HTTP))
	fmt.Fprintf(&b, "proxy_protocol = %t\n", st.Listen.ProxyProtocol)
	if st.TLS.CertFile != "" {
		fmt.Fprintf(&b, "\n[tls]\ncert_file = %s\nkey_file = %s\n", tomlString(st.TLS.CertFile), tomlString(st.TLS.KeyFile))
	} else {
		fmt.Fprintf(&b, "\n# To use your own certificate instead of Let's Encrypt:\n# [tls]\n# cert_file = \"/path/cert.pem\"\n# key_file  = \"/path/key.pem\"\n")
	}
	// Check that the file reads back as written.
	var back serverSettings
	if _, err := toml.Decode(b.String(), &back); err != nil {
		return fmt.Errorf("writing settings: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := store.WriteFile(path, b.Bytes()); err != nil {
		return err
	}
	return os.Chmod(path, 0o644)
}

func tomlString(s string) string { return strconv.Quote(s) }
