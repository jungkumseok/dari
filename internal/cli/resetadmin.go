package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mdp/qrterminal/v3"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jungkumseok/dari/internal/admin"
	"github.com/jungkumseok/dari/internal/control"
	"github.com/jungkumseok/dari/internal/store"
)

// resetAdmin is what server reset-admin sends a running server. The
// password itself never leaves the command; only its hash does.
type resetAdmin struct {
	PasswordHash string `json:"password_hash"`
	TOTPSecret   string `json:"totp_secret"`
	Step         int64  `json:"step"`
}

func resetAdminCmd(e *env) *cobra.Command {
	return &cobra.Command{
		Use:   "reset-admin",
		Short: "Sets a new password and TOTP secret, and signs everyone out",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := e.requireRoot(); err != nil {
				return err
			}
			st, _, err := loadServerSettings(e.serverConfig())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			in := newPrompter(cmd.InOrStdin(), out)
			ra, err := askAdminAccount(in, out, st.Domain)
			if err != nil {
				return err
			}

			// A running server makes the change itself, since only it
			// writes its files while it runs.
			err = control.Call(e.serverSocket(), control.Request{Command: "reset-admin", Data: mustJSON(ra)}, nil)
			switch {
			case err == nil:
			case errors.Is(err, control.ErrNotRunning):
				dir := e.serverState()
				if err := os.MkdirAll(dir, 0o700); err != nil {
					return err
				}
				if err := admin.WriteAccount(dir, ra.PasswordHash, ra.TOTPSecret, ra.Step, time.Now()); err != nil {
					return err
				}
				if err := e.ownByService(dir, store.AdminPath(dir), filepath.Join(dir, "activity.log")); err != nil {
					return err
				}
			default:
				return socketError(err, "")
			}
			fmt.Fprintf(out, "\n✓ The admin account is reset, and everyone is signed out.\n  Sign in at https://%s\n", st.Domain)
			return nil
		},
	}
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// askAdminAccount asks for a password, shows a new TOTP secret as a QR
// code, and asks for one code to confirm that the authenticator app works.
func askAdminAccount(in *prompter, out io.Writer, domain string) (*resetAdmin, error) {
	var pw string
	for {
		p, err := in.secret(fmt.Sprintf("Admin password (at least %d characters): ", admin.MinPasswordLength))
		if err != nil {
			return nil, err
		}
		if err := admin.CheckPasswordRules(p); err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		again, err := in.secret("The same password again: ")
		if err != nil {
			return nil, err
		}
		if again != p {
			fmt.Fprintln(out, "The two passwords don't match. Try again.")
			continue
		}
		pw = p
		break
	}

	key, err := admin.NewTOTP(domain)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(out, "\nScan this QR code with your authenticator app:")
	qrterminal.GenerateWithConfig(key.String(), qrterminal.Config{
		Level: qrterminal.L, Writer: out, HalfBlocks: true,
		BlackChar: qrterminal.BLACK_BLACK, WhiteBlackChar: qrterminal.WHITE_BLACK,
		WhiteChar: qrterminal.WHITE_WHITE, BlackWhiteChar: qrterminal.BLACK_WHITE,
		QuietZone: 2,
	})
	fmt.Fprintf(out, "Or enter this secret by hand: %s\n\n", key.Secret())
	for tries := 0; ; tries++ {
		code, err := in.line("Enter the code your app shows: ")
		if err != nil {
			return nil, err
		}
		if step, ok := admin.StepOf(key.Secret(), strings.ReplaceAll(code, " ", ""), time.Now()); ok {
			fmt.Fprintln(out, "Setting the password. This takes a moment.")
			return &resetAdmin{PasswordHash: admin.HashPassword(pw), TOTPSecret: key.Secret(), Step: step}, nil
		}
		if tries == 2 {
			return nil, errors.New("The code didn't match three times. Check the time on the server and on your phone, then run this again.")
		}
		fmt.Fprintln(out, "That code doesn't match. Check the time on your phone, and enter the code the app shows now.")
	}
}

// prompter reads answers from a terminal without echoing secrets, or line
// by line from a pipe.
type prompter struct {
	in  io.Reader
	out io.Writer
	r   *bufio.Reader
	fd  int
	tty bool
}

func newPrompter(in io.Reader, out io.Writer) *prompter {
	p := &prompter{in: in, out: out, r: bufio.NewReader(in), fd: -1}
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		p.fd, p.tty = int(f.Fd()), true
	}
	return p
}

func (p *prompter) line(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt)
	s, err := p.r.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		if errors.Is(err, io.EOF) {
			return "", errors.New("no answer: the input ended")
		}
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func (p *prompter) secret(prompt string) (string, error) {
	if !p.tty {
		return p.line(prompt)
	}
	fmt.Fprint(p.out, prompt)
	b, err := term.ReadPassword(p.fd)
	fmt.Fprintln(p.out)
	return string(b), err
}
