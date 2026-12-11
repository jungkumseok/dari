package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/control"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/store"
)

const msgClientNotRunning = "The dari client isn't running. Start it with: sudo systemctl start dari-client"

// connFlags are the flags join and client run share. dial is hidden: tests
// use it to reach a server whose name doesn't resolve to it.
type connFlags struct {
	caFile string
	dial   string
}

func (f *connFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.caFile, "ca-file", "", "trust this PEM certificate authority for the server's certificate, instead of the system's")
	cmd.Flags().StringVar(&f.dial, "dial", "", "connect to this host:port instead of the server's address")
	cmd.Flags().MarkHidden("dial")
}

// apply sets the trust and dial settings on a client config.
func (f *connFlags) apply(cfg *client.Config) error {
	if f.caFile != "" {
		pem, err := os.ReadFile(f.caFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no PEM certificates", f.caFile)
		}
		cfg.RootCAs = pool
	}
	if f.dial != "" {
		addr := f.dial
		cfg.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	return nil
}

// serverAddr adds the default port to a server name.
func serverAddr(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "443")
}

// serverDisplay shows a server address without the default port.
func serverDisplay(addr string) string {
	if h, p, err := net.SplitHostPort(addr); err == nil && p == "443" {
		return h
	}
	return addr
}

func joinCmd(e *env) *cobra.Command {
	var f connFlags
	cmd := &cobra.Command{
		Use:   "join SERVER CODE",
		Short: "Registers this machine and starts the client service",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			addr, code := serverAddr(args[0]), strings.TrimSpace(args[1])
			if id, ok, err := store.ReadIdentity(e.identityFile()); err != nil {
				return err
			} else if ok {
				return fmt.Errorf("This machine has already joined %s. To join again, run: sudo dari leave", serverDisplay(id.Server))
			}
			clientID, err := proto.ParseJoinCode(code)
			if err != nil {
				return errors.New("That isn't a dari join code. Copy the whole command from the admin web app.")
			}

			// The key is saved before connecting.
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(e.clientState(), 0o700); err != nil {
				return err
			}
			id := store.Identity{Server: addr, ClientID: clientID, PrivateKey: priv}
			if err := store.WriteJSON(e.identityFile(), id); err != nil {
				return err
			}
			cfg := client.Config{
				Server:   addr,
				ClientID: clientID,
				Key:      priv,
				Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			if err := f.apply(&cfg); err != nil {
				os.Remove(e.identityFile())
				return err
			}
			res, err := client.Join(cmd.Context(), cfg, code)
			if err != nil {
				os.Remove(e.identityFile())
				return err
			}

			saved := store.ClientTunnels{Tunnels: []store.SavedTunnel{}}
			for _, t := range res.Tunnels {
				saved.Tunnels = append(saved.Tunnels, store.SavedTunnel{TunnelInfo: t})
			}
			if err := store.WriteJSON(e.tunnelsFile(), saved); err != nil {
				return err
			}
			if err := e.ownByService(e.clientState(), e.identityFile(), e.tunnelsFile()); err != nil {
				return err
			}
			if err := e.systemctl("enable", "--now", clientService); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "✓ Joined %s as %q\n", serverDisplay(addr), res.Label)
			if e.testMode() {
				fmt.Fprintln(out, "  Test mode: the client service wasn't started.")
			} else {
				fmt.Fprintln(out, "  The dari client service is running and starts on boot.")
			}
			fmt.Fprintln(out)
			if len(res.Tunnels) == 0 {
				fmt.Fprintln(out, "  No tunnels are assigned to this client yet. Ask the admin to add some.")
				return nil
			}
			fmt.Fprintln(out, "  Your tunnels:")
			tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
			for _, t := range res.Tunnels {
				fmt.Fprintf(tw, "    %s\t%s\tno app attached\n", t.Name, t.Kind)
			}
			tw.Flush()
			fmt.Fprintln(out)
			fmt.Fprintln(out, "  Attach an app with: dari attach NAME PORT")
			return nil
		},
	}
	f.add(cmd)
	return cmd
}

func attachCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "attach NAME ENDPOINT",
		Short: "Sends a tunnel's traffic to a local port or host:port",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var res client.AttachResult
			err := control.Call(e.clientSocket(), control.Request{Command: "attach", Name: args[0], Endpoint: args[1]}, &res)
			if err != nil {
				return socketError(err, msgClientNotRunning)
			}
			out := cmd.OutOrStdout()
			state := "live"
			if res.State != proto.StateLive {
				state = "waiting for an app on this port"
			}
			fmt.Fprintf(out, "✓ %s → %s   %s\n", res.Address, res.Endpoint, state)
			if res.State != proto.StateLive {
				fmt.Fprintf(out, "  Nothing is listening on %s yet. The tunnel goes live when your app starts.\n", res.Endpoint)
			}
			if !res.Connected {
				fmt.Fprintln(out, "  The client isn't connected to the server. It claims the tunnel when it reconnects.")
			}
			return nil
		},
	}
}

func detachCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "detach NAME",
		Short: "Stops sending traffic to the app. The tunnel stays assigned",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := control.Call(e.clientSocket(), control.Request{Command: "detach", Name: args[0]}, nil); err != nil {
				return socketError(err, msgClientNotRunning)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "✓ %s is detached. The tunnel stays assigned to this client.\n", args[0])
			return nil
		},
	}
}

func listCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Shows the connection, and each tunnel with its endpoint and state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st client.Status
			if err := control.Call(e.clientSocket(), control.Request{Command: "list"}, &st); err != nil {
				return socketError(err, msgClientNotRunning)
			}
			printList(cmd.OutOrStdout(), st)
			return nil
		},
	}
}

func printList(out io.Writer, st client.Status) {
	name := serverDisplay(st.Server)
	switch {
	case st.Connected && st.Label != "":
		fmt.Fprintf(out, "Connected to %s as %q.\n", name, st.Label)
	case st.Connected:
		fmt.Fprintf(out, "Connected to %s.\n", name)
	default:
		fmt.Fprintf(out, "Not connected to %s. %s\n", name, st.Problem)
	}
	if len(st.Tunnels) == 0 {
		fmt.Fprintln(out, "\nNo tunnels are assigned to this client. Ask the admin to add some.")
		return
	}
	fmt.Fprintln(out)
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	for _, t := range st.Tunnels {
		target := t.Address
		state := "no app attached"
		if t.Endpoint != "" {
			target += " → " + t.Endpoint
			state = "waiting for an app on this port"
			if t.State == proto.StateLive {
				state = "live"
			}
		}
		if !t.Enabled {
			state = "turned off by the admin"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", t.Name, t.Kind, target, state)
	}
	tw.Flush()
}

func leaveCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "leave",
		Short: "Deletes this machine's key and stops the service",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			id, ok, err := store.ReadIdentity(e.identityFile())
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("This machine hasn't joined a server.")
			}
			if err := e.systemctl("disable", "--now", clientService); err != nil {
				return err
			}
			if err := store.Remove(e.identityFile()); err != nil {
				return err
			}
			if err := store.Remove(e.tunnelsFile()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "✓ This machine has left %s. Its key is deleted and the client service is stopped.\n", serverDisplay(id.Server))
			return nil
		},
	}
}

func clientCmd(e *env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "Commands for the client service",
	}
	var f connFlags
	run := &cobra.Command{
		Use:   "run",
		Short: "Runs in the foreground. The service uses this",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			id, ok, err := store.ReadIdentity(e.identityFile())
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("This machine hasn't joined a server. Run: sudo dari join SERVER CODE")
			}
			key, err := id.Key()
			if err != nil {
				return err
			}
			saved, known, err := store.ReadTunnels(e.tunnelsFile())
			if err != nil {
				return err
			}
			cfg := client.Config{
				Server:       id.Server,
				ClientID:     id.ClientID,
				Key:          key,
				TunnelsKnown: known,
				Endpoints:    make(map[string]string),
				Logger:       log,
				Save: func(tunnels []proto.TunnelInfo, endpoints map[string]string) error {
					out := store.ClientTunnels{Tunnels: []store.SavedTunnel{}}
					for _, t := range tunnels {
						out.Tunnels = append(out.Tunnels, store.SavedTunnel{TunnelInfo: t, Endpoint: endpoints[t.Name]})
					}
					return store.WriteJSON(e.tunnelsFile(), out)
				},
			}
			for _, t := range saved.Tunnels {
				cfg.Tunnels = append(cfg.Tunnels, t.TunnelInfo)
				if t.Endpoint != "" {
					cfg.Endpoints[t.Name] = t.Endpoint
				}
			}
			if err := f.apply(&cfg); err != nil {
				return err
			}
			c, err := client.New(cfg)
			if err != nil {
				return err
			}

			if err := os.MkdirAll(e.clientRuntime(), 0o755); err != nil {
				return err
			}
			ln, err := control.Listen(e.clientSocket())
			if err != nil {
				return err
			}
			defer ln.Close()
			go control.Serve(ln, func(req control.Request) (any, error) {
				switch req.Command {
				case "list":
					return c.Status(), nil
				case "attach":
					return c.Attach(req.Name, req.Endpoint)
				case "detach":
					return nil, c.Detach(req.Name)
				}
				return nil, fmt.Errorf("unknown command %q", req.Command)
			})

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			log.Info("client running", "server", id.Server, "client", id.ClientID)
			c.Run(ctx)
			return nil
		},
	}
	f.add(run)
	cmd.AddCommand(run)
	return cmd
}
