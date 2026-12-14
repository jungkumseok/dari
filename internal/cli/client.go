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
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/jungkumseok/dari/internal/client"
	"github.com/jungkumseok/dari/internal/control"
	"github.com/jungkumseok/dari/internal/proto"
	"github.com/jungkumseok/dari/internal/store"
)

const msgClientNotRunning = "The dari client isn't running. Start it with: sudo systemctl start dari-client"

// readCA reads a PEM certificate authority given with --ca-file.
func readCA(path string) ([]byte, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificates", path)
	}
	return pem, nil
}

func joinCmd(e *env) *cobra.Command {
	var caFile, dial string
	cmd := &cobra.Command{
		Use:   "join SERVER CODE",
		Short: "Registers this machine with a server and connects to it",
		Long: `Registers this machine with a server and connects to it.

A machine can join several servers. Each gets its own key, and the one
client service keeps a connection to each. If the service is already
running, it connects to the new server without dropping the others.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			name, addr, err := serverName(args[0])
			if err != nil {
				return err
			}
			code := strings.TrimSpace(args[1])
			joined, err := e.joinedServers()
			if err != nil {
				return err
			}
			if slices.Contains(joined, name) {
				return fmt.Errorf("This machine has already joined %s. To join it again, run: sudo dari leave %s", name, name)
			}
			clientID, err := proto.ParseJoinCode(code)
			if err != nil {
				return errors.New("That isn't a dari join code. Copy the whole command from the admin web app.")
			}
			id := store.Identity{Server: addr, ClientID: clientID, Dial: dial}
			if caFile != "" {
				pem, err := readCA(caFile)
				if err != nil {
					return err
				}
				id.CA = string(pem)
			}

			// The key is saved before connecting.
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			id.PrivateKey = priv
			dir := e.serverDir(name)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			fail := func(err error) error {
				os.RemoveAll(dir)
				return err
			}
			if err := store.WriteJSON(identityFile(dir), id); err != nil {
				return fail(err)
			}
			cfg := client.Config{
				Server:   addr,
				ClientID: clientID,
				Key:      priv,
				Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			if err := connect(&cfg, &id); err != nil {
				return fail(err)
			}
			res, err := client.Join(cmd.Context(), cfg, code)
			if err != nil {
				return fail(err)
			}

			saved := store.ClientTunnels{Tunnels: []store.SavedTunnel{}}
			for _, t := range res.Tunnels {
				saved.Tunnels = append(saved.Tunnels, store.SavedTunnel{TunnelInfo: t})
			}
			if err := store.WriteJSON(tunnelsFile(dir), saved); err != nil {
				return err
			}
			if err := e.ownByService(e.clientState(), e.serversDir(), dir, identityFile(dir), tunnelsFile(dir)); err != nil {
				return err
			}
			// A running service learns of the new server; otherwise the
			// service starts, and reads every joined server.
			added := false
			switch err := control.Call(e.clientSocket(), control.Request{Command: "add_server", Server: name}, nil); {
			case err == nil:
				added = true
			case errors.Is(err, control.ErrNotRunning):
				if err := e.systemctl("enable", "--now", clientService); err != nil {
					return err
				}
			default:
				return fmt.Errorf("Joined %s, but the running client service didn't take it: %v. Restart it with: sudo systemctl restart dari-client", name, err)
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "✓ Joined %s as %q\n", name, res.Label)
			switch {
			case added:
				fmt.Fprintln(out, "  The dari client service is connecting to it too.")
			case e.testMode():
				fmt.Fprintln(out, "  Test mode: the client service wasn't started.")
			default:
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
	cmd.Flags().StringVar(&caFile, "ca-file", "", "trust this PEM certificate authority for the server's certificate, instead of the system's")
	cmd.Flags().StringVar(&dial, "dial", "", "connect to this host:port instead of the server's address")
	cmd.Flags().MarkHidden("dial")
	return cmd
}

const serverFlagUsage = "the server the tunnel is on, needed only when several servers have a tunnel of that name"

func attachCmd(e *env) *cobra.Command {
	var server string
	cmd := &cobra.Command{
		Use:   "attach NAME ENDPOINT",
		Short: "Sends a tunnel's traffic to a local port or host:port",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			server, err := serverFlag(server)
			if err != nil {
				return err
			}
			var res client.AttachResult
			err = control.Call(e.clientSocket(), control.Request{Command: "attach", Server: server, Name: args[0], Endpoint: args[1]}, &res)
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
	cmd.Flags().StringVar(&server, "server", "", serverFlagUsage)
	return cmd
}

func detachCmd(e *env) *cobra.Command {
	var server string
	cmd := &cobra.Command{
		Use:   "detach NAME",
		Short: "Stops sending traffic to the app. The tunnel stays assigned",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			server, err := serverFlag(server)
			if err != nil {
				return err
			}
			if err := control.Call(e.clientSocket(), control.Request{Command: "detach", Server: server, Name: args[0]}, nil); err != nil {
				return socketError(err, msgClientNotRunning)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "✓ %s is detached. The tunnel stays assigned to this client.\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", serverFlagUsage)
	return cmd
}

func listCmd(e *env) *cobra.Command {
	var server string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "Shows each server's connection, and each tunnel with its endpoint and state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			server, err := serverFlag(server)
			if err != nil {
				return err
			}
			var sts []serverStatus
			if err := control.Call(e.clientSocket(), control.Request{Command: "list", Server: server}, &sts); err != nil {
				return socketError(err, msgClientNotRunning)
			}
			printList(cmd.OutOrStdout(), sts)
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "show this server only")
	return cmd
}

func printList(out io.Writer, sts []serverStatus) {
	if len(sts) == 0 {
		fmt.Fprintln(out, msgNotJoined)
		return
	}
	// The tunnels' columns line up across servers, so the widths come
	// from every row first.
	type row [4]string
	var widths [3]int
	rows := make([][]row, len(sts))
	for i, st := range sts {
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
			r := row{t.Name, string(t.Kind), target, state}
			for j := range widths {
				widths[j] = max(widths[j], utf8.RuneCountInString(r[j]))
			}
			rows[i] = append(rows[i], r)
		}
	}
	pad := func(s string, w int) string { return s + strings.Repeat(" ", w-utf8.RuneCountInString(s)+3) }
	for i, st := range sts {
		switch {
		case st.Connected && st.Label != "":
			fmt.Fprintf(out, "%s: connected as %q\n", st.Name, st.Label)
		case st.Connected:
			fmt.Fprintf(out, "%s: connected\n", st.Name)
		default:
			fmt.Fprintf(out, "%s: not connected. %s\n", st.Name, st.Problem)
		}
		if len(rows[i]) == 0 {
			fmt.Fprintln(out, "  No tunnels are assigned to this client. Ask the admin to add some.")
		}
		for _, r := range rows[i] {
			fmt.Fprintf(out, "  %s%s%s%s\n", pad(r[0], widths[0]), pad(r[1], widths[1]), pad(r[2], widths[2]), r[3])
		}
	}
}

func leaveCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "leave [SERVER]",
		Short: "Leaves a server and deletes this machine's key for it",
		Long: `Leaves a server and deletes this machine's key for it. The connections
to other servers stay up. SERVER may be left out when the machine has
joined only one. Leaving the last server stops the client service.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			joined, err := e.joinedServers()
			if err != nil {
				return err
			}
			if len(joined) == 0 {
				return errors.New("This machine hasn't joined a server.")
			}
			var name string
			switch {
			case len(args) == 1:
				if name, _, err = serverName(args[0]); err != nil {
					return err
				}
				if !slices.Contains(joined, name) {
					return notJoinedError(name, joined)
				}
			case len(joined) == 1:
				name = joined[0]
			default:
				return fmt.Errorf("This machine has joined %s. Say which to leave: sudo dari leave SERVER", joinAnd(joined))
			}
			last := len(joined) == 1

			// The service closes the connection first, so that nothing
			// writes to the folder once it is gone. A service that doesn't
			// know the server has nothing to close.
			var re *control.RemoteError
			if err := control.Call(e.clientSocket(), control.Request{Command: "remove_server", Server: name}, nil); err != nil &&
				!errors.Is(err, control.ErrNotRunning) && !errors.As(err, &re) {
				return err
			}
			if last {
				if err := e.systemctl("disable", "--now", clientService); err != nil {
					return err
				}
			}
			dir := e.serverDir(name)
			if err := store.Remove(identityFile(dir)); err != nil {
				return err
			}
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if last {
				fmt.Fprintf(out, "✓ This machine has left %s. Its key is deleted and the client service is stopped.\n", name)
			} else {
				others := slices.DeleteFunc(slices.Clone(joined), func(n string) bool { return n == name })
				fmt.Fprintf(out, "✓ This machine has left %s. Its key is deleted. The connection to %s stays up.\n", name, joinAnd(others))
			}
			return nil
		},
	}
}

func clientCmd(e *env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "Commands for the client service",
	}
	var caFile string
	run := &cobra.Command{
		Use:   "run",
		Short: "Runs in the foreground, connected to every joined server. The service uses this",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			// Version 0.1 took the server's certificate authority here. It
			// now lives with the server, and moves there at the first start.
			var ca []byte
			if caFile != "" {
				var err error
				if ca, err = readCA(caFile); err != nil {
					return err
				}
			}
			if err := e.migrate(ca); err != nil {
				return err
			}
			joined, err := e.joinedServers()
			if err != nil {
				return err
			}
			if len(joined) == 0 {
				return errors.New(msgNotJoined)
			}

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			svc := newService(ctx, e, log)
			for _, name := range joined {
				if err := svc.start(name); err != nil {
					stop()
					svc.wait()
					return err
				}
			}

			if err := os.MkdirAll(e.clientRuntime(), 0o755); err != nil {
				return err
			}
			ln, err := control.Listen(e.clientSocket())
			if err != nil {
				return err
			}
			defer ln.Close()
			go control.Serve(ln, svc.handle)

			log.Info("client running", "servers", strings.Join(joined, " "))
			<-ctx.Done()
			svc.wait()
			return nil
		},
	}
	run.Flags().StringVar(&caFile, "ca-file", "", "the certificate authority of a server joined by dari 0.1 with --ca-file; it is saved with that server at the first start")
	run.Flags().MarkHidden("ca-file")
	cmd.AddCommand(run)
	return cmd
}
