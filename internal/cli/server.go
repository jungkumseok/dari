package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/spf13/cobra"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/certs"
	"github.com/jungkumseok/dari/internal/control"
	"github.com/jungkumseok/dari/internal/server"
	"github.com/jungkumseok/dari/internal/store"
)

// serverSettings is /etc/dari/server.toml.
type serverSettings struct {
	Domain      string `toml:"domain"`
	Email       string `toml:"email"`
	ACMEStaging bool   `toml:"acme_staging"`
	TCPPorts    string `toml:"tcp_ports"`
	Listen      struct {
		HTTPS         string `toml:"https"`
		HTTP          string `toml:"http"`
		ProxyProtocol bool   `toml:"proxy_protocol"`
	} `toml:"listen"`
	TLS struct {
		CertFile string `toml:"cert_file"`
		KeyFile  string `toml:"key_file"`
	} `toml:"tls"`
}

// ephemeralPortStart is where Linux starts handing out ports for outgoing
// connections by default.
const ephemeralPortStart = 32768

func loadServerSettings(path string) (*serverSettings, server.PortRange, error) {
	st := &serverSettings{}
	st.Listen.HTTPS = ":443"
	st.Listen.HTTP = ":80"
	md, err := toml.DecodeFile(path, st)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, server.PortRange{}, fmt.Errorf("%s doesn't exist. Set up the server with: sudo dari server setup --domain DOMAIN", path)
		}
		return nil, server.PortRange{}, fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, server.PortRange{}, fmt.Errorf("%s: unknown setting %q", path, und[0].String())
	}
	if !md.IsDefined("tcp_ports") {
		st.TCPPorts = "20000-20099"
	}
	ports, err := server.ParsePortRange(st.TCPPorts)
	if err != nil {
		return nil, server.PortRange{}, fmt.Errorf("%s: tcp_ports: %w", path, err)
	}
	if st.Domain == "" {
		return nil, server.PortRange{}, fmt.Errorf("%s: domain isn't set", path)
	}
	if (st.TLS.CertFile == "") != (st.TLS.KeyFile == "") {
		return nil, server.PortRange{}, fmt.Errorf("%s: set both cert_file and key_file under [tls], or neither to use Let's Encrypt", path)
	}
	return st, ports, nil
}

// statusReply is what a running server answers to status.
type statusReply struct {
	Clients      []server.ClientStatus `json:"clients"`
	Certificates []certs.Problem       `json:"certificates"`
}

func serverCmd(e *env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Commands for the server, on the VPS",
	}
	cmd.AddCommand(serverSetupCmd(e), serverRunCmd(e), serverStatusCmd(e), resetAdminCmd(e))
	return cmd
}

func serverRunCmd(e *env) *cobra.Command {
	// For tests only, with --root-dir: another ACME directory and the root
	// certificate it is served under.
	var acmeCA, acmeRoots string
	// debug also logs failed TLS handshakes and connections dropped before
	// one. It is hidden: they are mostly scanners and noise.
	var debug bool
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Runs in the foreground. The service uses this",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			level := slog.LevelInfo
			if debug {
				level = slog.LevelDebug
			}
			log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
			st, ports, err := loadServerSettings(e.serverConfig())
			if err != nil {
				return err
			}
			if ports.Max >= ephemeralPortStart {
				log.Warn("the TCP port range reaches 32768, where Linux hands out ports for outgoing connections; an unrelated connection could hold a tunnel's port", "tcp_ports", ports.String())
			}
			if (acmeCA != "" || acmeRoots != "") && !e.testMode() {
				return errors.New("--acme-ca and --acme-roots are for tests only")
			}
			var src server.CertSource
			var acme *certs.ACME
			if st.TLS.CertFile != "" {
				src, err = certs.LoadFiles(st.TLS.CertFile, st.TLS.KeyFile)
				if err != nil {
					return err
				}
			} else {
				ac := certs.ACMEConfig{
					Dir:       certs.Dir(e.serverState()),
					Email:     st.Email,
					Staging:   st.ACMEStaging,
					HTTPSAddr: st.Listen.HTTPS,
					HTTPAddr:  st.Listen.HTTP,
					Logger:    log,
					CA:        acmeCA,
				}
				if acmeRoots != "" {
					pem, err := os.ReadFile(acmeRoots)
					if err != nil {
						return err
					}
					ac.TrustedRoots = x509.NewCertPool()
					ac.TrustedRoots.AppendCertsFromPEM(pem)
				}
				acme, err = certs.NewACME(ac)
				if err != nil {
					return err
				}
				defer acme.Stop()
				src = acme
			}
			db, err := store.OpenServer(e.serverState())
			if err != nil {
				return err
			}
			// The admin web app and the server each need the other, so the
			// server gets a handler that reaches the app once it exists.
			var app *admin.App
			srv, err := server.New(server.Config{
				Domain:        st.Domain,
				HTTPSAddr:     st.Listen.HTTPS,
				HTTPAddr:      st.Listen.HTTP,
				ProxyProtocol: st.Listen.ProxyProtocol,
				Certificates:  src,
				Admin:         http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { app.ServeHTTP(w, r) }),
				Store:         db,
				TCPPorts:      ports,
				Logger:        log,
			})
			if err != nil {
				return err
			}
			app, err = admin.New(admin.Config{StateDir: e.serverState(), Backend: srv, Logger: log})
			if err != nil {
				return err
			}
			if err := os.MkdirAll(e.serverRuntime(), 0o755); err != nil {
				return err
			}
			ln, err := control.Listen(e.serverSocket())
			if err != nil {
				return err
			}
			defer ln.Close()
			go control.Serve(ln, serverControl(e, srv, app))
			if err := srv.Start(); err != nil {
				return err
			}
			log.Info("server running", "domain", st.Domain, "https", st.Listen.HTTPS, "http", st.Listen.HTTP, "proxy_protocol", st.Listen.ProxyProtocol)

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			<-ctx.Done()
			log.Info("stopping")
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(sctx)
		},
	}
	cmd.Flags().StringVar(&acmeCA, "acme-ca", "", "ACME directory URL (tests only)")
	cmd.Flags().StringVar(&acmeRoots, "acme-roots", "", "PEM file of the ACME directory's roots (tests only)")
	cmd.Flags().MarkHidden("acme-ca")
	cmd.Flags().MarkHidden("acme-roots")
	cmd.Flags().BoolVar(&debug, "debug", false, "also log failed TLS handshakes")
	cmd.Flags().MarkHidden("debug")
	return cmd
}

// serverControl answers the server's control socket. Root and the dari
// group can use the socket, but only root may reset the admin account:
// that request replaces the password and authenticator.
func serverControl(e *env, srv *server.Server, app *admin.App) control.Handler {
	return func(req control.Request) (any, error) {
		switch req.Command {
		case "status":
			return statusReply{Clients: srv.Status(), Certificates: srv.CertProblems()}, nil
		case "reset-admin":
			if !e.rootPeer(req.PeerUID) {
				return nil, errors.New("Only root can reset the admin account. Run: sudo dari server reset-admin")
			}
			var ra resetAdmin
			if err := json.Unmarshal(req.Data, &ra); err != nil {
				return nil, err
			}
			return nil, app.Reset(ra.PasswordHash, ra.TOTPSecret, ra.Step)
		}
		return nil, fmt.Errorf("unknown command %q", req.Command)
	}
}

func serverStatusCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Shows clients, tunnels and certificate problems",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			var reply statusReply
			if err := control.Call(e.serverSocket(), control.Request{Command: "status"}, &reply); err != nil {
				return socketError(err, "The dari server isn't running. Start it with: sudo systemctl start dari-server")
			}
			printCertProblems(cmd.OutOrStdout(), reply.Certificates)
			printServerStatus(cmd.OutOrStdout(), reply.Clients)
			return nil
		},
	}
}

func printCertProblems(out io.Writer, problems []certs.Problem) {
	if len(problems) == 0 {
		return
	}
	fmt.Fprintln(out, "Certificates:")
	for _, p := range problems {
		since := p.Since.Local().Format("2006-01-02 15:04")
		switch {
		case p.Error == "":
			fmt.Fprintf(out, "  %s: requesting one from Let's Encrypt (since %s)\n", p.Name, since)
		case p.HasCert:
			fmt.Fprintf(out, "  %s: renewal failing since %s: %s\n    The current certificate works until it expires. dari keeps trying.\n", p.Name, since, p.Error)
		default:
			fmt.Fprintf(out, "  %s: no certificate; failing since %s: %s\n    Check that DNS points %s at this server and that ports 80 and 443 are open. dari keeps trying.\n", p.Name, since, p.Error, p.Name)
		}
	}
	fmt.Fprintln(out)
}

func printServerStatus(out io.Writer, clients []server.ClientStatus) {
	if len(clients) == 0 {
		fmt.Fprintln(out, "No clients yet. Register one in the admin web app.")
		return
	}
	for i, c := range clients {
		if i > 0 {
			fmt.Fprintln(out)
		}
		line := fmt.Sprintf("%s (%s): ", c.Label, c.ID)
		switch c.State {
		case "connected":
			line += fmt.Sprintf("connected from %s, dari %s", c.Address, c.Version)
		case "not_joined":
			line += "hasn't joined yet"
		case "disabled":
			line += "disabled"
		default:
			line += "offline"
			if !c.LastSeen.IsZero() {
				line += ", last seen " + c.LastSeen.Local().Format("2006-01-02 15:04")
			}
		}
		if c.JoinPending && c.State != "not_joined" {
			line += "; a new join code is waiting to be used"
		}
		fmt.Fprintln(out, line)
		if k := c.KeyConflict; k != nil {
			fmt.Fprintf(out, "  Warning: another machine, at %s, keeps signing in with this client's key (since %s).\n", k.Address, k.Since.Local().Format("2006-01-02 15:04"))
		}
		tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
		for _, t := range c.Tunnels {
			target := t.Address
			if t.Endpoint != "" {
				target += " → " + t.Endpoint
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", t.Name, t.Kind, target, stateText(t.State))
		}
		tw.Flush()
	}
}

// stateText is a tunnel state as people read it.
func stateText(s string) string {
	switch s {
	case server.StateNoApp, "":
		return "no app attached"
	case server.StateWaiting:
		return "waiting for an app on this port"
	case server.StatePortInUse:
		return "port in use"
	case server.StateDisabled:
		return "turned off by the admin"
	}
	return strings.ReplaceAll(s, "_", " ")
}
