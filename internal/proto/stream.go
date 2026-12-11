package proto

import (
	"errors"
	"fmt"
	"io"
)

// Status bytes the client sends on a new stream, after it tries the
// tunnel's endpoint.
const (
	StatusConnected        byte = 0
	StatusNothingListening byte = 1
	StatusNoApp            byte = 2
)

// ErrNothingListening means the client found nothing on the endpoint.
var ErrNothingListening = errors.New("nothing is listening on the endpoint")

// ErrNoApp means the client has no endpoint for the tunnel.
var ErrNoApp = errors.New("no app is attached to the tunnel")

// StatusError turns a status byte into an error, or nil for StatusConnected.
func StatusError(b byte) error {
	switch b {
	case StatusConnected:
		return nil
	case StatusNothingListening:
		return ErrNothingListening
	case StatusNoApp:
		return ErrNoApp
	default:
		return fmt.Errorf("unknown stream status %d", b)
	}
}

// WriteStreamHeader writes the header the server puts on a new stream: one
// length byte and the tunnel name.
func WriteStreamHeader(w io.Writer, name string) error {
	if len(name) == 0 || len(name) > 255 {
		return errors.New("bad tunnel name length")
	}
	b := make([]byte, 0, 1+len(name))
	b = append(b, byte(len(name)))
	b = append(b, name...)
	_, err := w.Write(b)
	return err
}

// ReadStreamHeader reads the header from a new stream and returns the
// tunnel name.
func ReadStreamHeader(r io.Reader) (string, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return "", err
	}
	if n[0] == 0 {
		return "", errors.New("empty tunnel name in stream header")
	}
	name := make([]byte, n[0])
	if _, err := io.ReadFull(r, name); err != nil {
		return "", err
	}
	return string(name), nil
}
