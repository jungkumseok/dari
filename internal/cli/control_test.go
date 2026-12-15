package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jungkumseok/dari/internal/control"
)

// Members of the dari group can use the server's control socket, but a
// reset-admin request from anyone other than root is refused before it
// reaches the admin web app.
func TestResetAdminNeedsRootPeer(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("runs as root, so every request comes from root")
	}
	path := filepath.Join(t.TempDir(), "control.sock")
	ln, err := control.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// A real system (no --root-dir), with no server or admin app behind
	// it: a request that got past the check would crash the test.
	go control.Serve(ln, serverControl(&env{}, nil, nil))

	err = control.Call(path, control.Request{Command: "reset-admin", Data: mustJSON(resetAdmin{PasswordHash: "x", TOTPSecret: "y"})}, nil)
	var re *control.RemoteError
	if !errors.As(err, &re) || !strings.Contains(re.Message, "Only root can reset the admin account") {
		t.Fatalf("reset-admin from user %d: %v; want a refusal", os.Getuid(), err)
	}
}

func TestRootPeer(t *testing.T) {
	real, test := &env{}, &env{rootDir: "/tmp/x"}
	for _, tc := range []struct {
		e    *env
		uid  int
		want bool
	}{
		{real, 0, true},
		{real, 1000, false},
		{real, -1, false},
		{test, 0, true},
		{test, os.Getuid(), true},
		{test, -1, false},
	} {
		if got := tc.e.rootPeer(tc.uid); got != tc.want {
			t.Errorf("rootPeer(%d) with rootDir %q = %v, want %v", tc.uid, tc.e.rootDir, got, tc.want)
		}
	}
}
