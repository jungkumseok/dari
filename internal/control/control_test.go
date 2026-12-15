package control

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The service learns who sent each request from the socket itself, not
// from anything in the request.
func TestServeSetsPeerUID(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("peer credentials are read on Linux only")
	}
	path := filepath.Join(t.TempDir(), "control.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int, 1)
	go Serve(ln, func(req Request) (any, error) {
		got <- req.PeerUID
		return nil, nil
	})
	// A PeerUID in the request is ignored: the field is never sent.
	if err := Call(path, Request{Command: "x", PeerUID: 0}, nil); err != nil {
		t.Fatal(err)
	}
	if uid := <-got; uid != os.Getuid() {
		t.Fatalf("PeerUID = %d, want this process's user ID, %d", uid, os.Getuid())
	}
}
