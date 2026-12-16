// Package proto holds everything the server and the client must agree on:
// the protocol name, control messages, the stream header, error codes,
// tunnel name rules and the stream multiplexer settings.
//
// It must not use anything specific to one operating system.
package proto

import (
	"runtime/debug"
	"strings"
)

// ProtocolVersion is the number in the ALPN name. A breaking change becomes
// dari/2.
const ProtocolVersion = 1

// ALPN is the protocol name a client offers in its TLS handshake.
const ALPN = "dari/1"

// ExporterLabel is the TLS exporter label for the value a client signs.
const ExporterLabel = "EXPORTER-dari-client-auth"

// NonceSize is the length of a challenge nonce, and of the exported value
// that the client signs.
const NonceSize = 32

// MaxMessageSize is the longest control message, newline included.
const MaxMessageSize = 16 * 1024

// MaxTunnelsPerClient is how many tunnels one client can have.
const MaxTunnelsPerClient = 32

// StreamsPerTunnel is how many streams one tunnel can have open at once.
const StreamsPerTunnel = 256

// baseVersion is the program version when the build carries none.
const baseVersion = "0.2.3"

// Version returns the program version. A release build takes it from the
// module version that the Go toolchain stamps from the git tag.
func Version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		v := bi.Main.Version
		if v != "" && v != "(devel)" && !strings.Contains(v, "+dirty") {
			return strings.TrimPrefix(v, "v")
		}
	}
	return baseVersion
}

// Kind is a tunnel type.
type Kind string

// Tunnel kinds. The client handles them all the same way.
const (
	KindWeb         Kind = "web"
	KindPassthrough Kind = "passthrough"
	KindTCP         Kind = "tcp"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	return k == KindWeb || k == KindPassthrough || k == KindTCP
}

// Tunnel states the client reports for an attached tunnel.
const (
	StateWaiting = "waiting" // an endpoint is set, but nothing is listening there
	StateLive    = "live"    // the app is answering
)

// Error codes.
const (
	ErrAuthFailed     = "auth_failed"
	ErrJoinExpired    = "join_expired"
	ErrClientDisabled = "client_disabled"
	ErrClientInUse    = "client_in_use"
	ErrRateLimited    = "rate_limited"
	ErrServerStopping = "server_stopping"
	ErrNotAssigned    = "not_assigned"
)
