// Package control is the local socket between commands and a running
// service: one JSON request and one JSON response per connection.
//
// The socket lives in the service's runtime folder with mode 0660, so root
// and members of the service's group can use it.
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"syscall"
	"time"
)

// Request asks the service to do something.
type Request struct {
	Command string `json:"command"`
	// Server is the server a client request is for, as list names it.
	Server   string `json:"server,omitempty"`
	Name     string `json:"name,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	// Data carries anything else a command needs.
	Data json.RawMessage `json:"data,omitempty"`
	// PeerUID is the user ID of the process that sent the request, which
	// Serve reads from the socket, or -1 if it can't tell. Never sent.
	PeerUID int `json:"-"`
}

// Response is the service's answer. Error is a message for the person who
// ran the command.
type Response struct {
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// Handler answers one request. Its error text is shown to the person.
type Handler func(Request) (any, error)

const timeout = 30 * time.Second

// Listen creates the socket, replacing one a stopped service left behind.
func Listen(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers requests until ln is closed.
func Serve(ln net.Listener, h Handler) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go serveConn(c, h)
	}
}

func serveConn(c net.Conn, h Handler) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	var req Request
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&req); err != nil {
		return
	}
	req.PeerUID = peerUID(c)
	var resp Response
	data, err := h(req)
	if err != nil {
		resp.Error = err.Error()
	} else if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.Data = b
		}
	}
	json.NewEncoder(c).Encode(resp)
}

// ErrNotRunning means nothing answers on the socket.
var ErrNotRunning = errors.New("the service isn't running")

// ErrPermission means this user may not use the socket.
var ErrPermission = errors.New("permission denied")

// RemoteError is an error the service answered with.
type RemoteError struct{ Message string }

func (e *RemoteError) Error() string { return e.Message }

// Call sends one request and decodes the answer's data into out, if out
// isn't nil.
func Call(path string, req Request, out any) error {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
			return ErrNotRunning
		case errors.Is(err, fs.ErrPermission):
			return ErrPermission
		}
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return err
	}
	var resp Response
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&resp); err != nil {
		return err
	}
	if resp.Error != "" {
		return &RemoteError{Message: resp.Error}
	}
	if out != nil && resp.Data != nil {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}
