package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// Service names and the user they run as.
const (
	serverService = "dari-server.service"
	clientService = "dari-client.service"
	serviceUser   = "dari"
)

// env holds where dari keeps its files. rootDir is empty on a real system.
// Tests set the hidden --root-dir flag, which puts every path under one
// folder, and skips root checks, file ownership and systemd.
type env struct {
	rootDir string
}

func (e *env) path(p string) string {
	if e.rootDir == "" {
		return p
	}
	return filepath.Join(e.rootDir, p)
}

func (e *env) testMode() bool { return e.rootDir != "" }

func (e *env) serverConfig() string  { return e.path("/etc/dari/server.toml") }
func (e *env) serverState() string   { return e.path("/var/lib/dari-server") }
func (e *env) serverRuntime() string { return e.path("/run/dari-server") }
func (e *env) clientState() string   { return e.path("/var/lib/dari-client") }
func (e *env) clientRuntime() string { return e.path("/run/dari-client") }

func (e *env) serverSocket() string { return filepath.Join(e.serverRuntime(), "control.sock") }
func (e *env) clientSocket() string { return filepath.Join(e.clientRuntime(), "control.sock") }

// A client keeps one folder for each joined server, named as serverName
// names it. Version 0.1 kept the one server's files in clientState itself.
func (e *env) serversDir() string           { return filepath.Join(e.clientState(), "servers") }
func (e *env) serverDir(name string) string { return filepath.Join(e.serversDir(), name) }
func (e *env) legacyIdentity() string       { return filepath.Join(e.clientState(), "identity.json") }
func (e *env) legacyTunnels() string        { return filepath.Join(e.clientState(), "tunnels.json") }
func identityFile(serverDir string) string  { return filepath.Join(serverDir, "identity.json") }
func tunnelsFile(serverDir string) string   { return filepath.Join(serverDir, "tunnels.json") }

// requireRoot stops a command that needs root.
func (e *env) requireRoot() error {
	if e.testMode() || os.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("This command needs root. Run: sudo %s", strings.Join(os.Args, " "))
}

// rootPeer reports whether a control socket request came from root. In
// test mode, which runs as one ordinary user, that user counts as root.
func (e *env) rootPeer(uid int) bool {
	return uid == 0 || e.testMode() && uid == os.Getuid()
}

// systemctl runs systemctl, unless in test mode.
func (e *env) systemctl(args ...string) error {
	if e.testMode() {
		return nil
	}
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v\n%s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ownByService hands files to the service user, so that the service can
// use what a root command wrote. Not in test mode.
func (e *env) ownByService(paths ...string) error {
	if e.testMode() {
		return nil
	}
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return errors.New("the dari user doesn't exist. Reinstall the dari package")
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for _, p := range paths {
		if err := os.Chown(p, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// socketError turns a control socket error into advice.
func socketError(err error, notRunning string) error {
	switch {
	case errors.Is(err, errNotRunning):
		return errors.New(notRunning)
	case errors.Is(err, errPermission):
		return errors.New("You need to be root or in the dari group to run this.")
	}
	return err
}

// serviceActive reports whether a service is running. Never in test mode.
func (e *env) serviceActive(name string) bool {
	if e.testMode() {
		return false
	}
	return exec.Command("systemctl", "is-active", "--quiet", name).Run() == nil
}
