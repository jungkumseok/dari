package cli

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// program is a process that holds a port.
type program struct {
	name string // empty if it couldn't be found
	pid  int
}

func (p *program) String() string {
	if p.name == "" {
		return "another program"
	}
	return fmt.Sprintf("%s (process %d)", p.name, p.pid)
}

// isDari reports whether the program is dari itself, as on a second run of
// setup while the server is running.
func (p *program) isDari() bool { return p.name == "dari" }

// portOwner reports which program listens on addr's TCP port, or nil if the
// port is free. It tries to listen there itself, and if that fails, looks
// the listener up in /proc.
func portOwner(addr string) (*program, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		ln.Close()
		return nil, nil
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		return nil, fmt.Errorf("checking port %s: %w", portOf(addr), err)
	}
	port, _ := strconv.Atoi(portOf(addr))
	inodes := listeningInodes(port)
	p := &program{}
	if len(inodes) > 0 {
		p.pid = findSocketOwner(inodes)
		if p.pid > 0 {
			if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p.pid)); err == nil {
				p.name = strings.TrimSpace(string(b))
			}
		}
	}
	return p, nil
}

// listeningInodes returns the socket inodes listening on port, from
// /proc/net/tcp and tcp6.
func listeningInodes(port int) map[string]bool {
	inodes := make(map[string]bool)
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" { // 0A is LISTEN
				continue
			}
			_, hexPort, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			if p, err := strconv.ParseUint(hexPort, 16, 16); err == nil && int(p) == port {
				inodes[fields[9]] = true
			}
		}
		f.Close()
	}
	return inodes
}

// findSocketOwner returns the process holding one of the socket inodes.
// Root sees every process; others see only their own.
func findSocketOwner(inodes map[string]bool) int {
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		target, err := os.Readlink(fd)
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		if inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] {
			pid, _ := strconv.Atoi(strings.Split(fd, "/")[2])
			return pid
		}
	}
	return 0
}
