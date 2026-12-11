package proto

import (
	"io"
	"time"

	"github.com/hashicorp/yamux"
)

// Multiplexer settings, the same on both sides.
const (
	// HeartbeatInterval keeps carrier NAT mappings alive and finds dead links.
	HeartbeatInterval = 10 * time.Second
	// HeartbeatTimeout allows for a busy cellular uplink delaying a
	// heartbeat by several seconds. yamux uses it for writes too.
	HeartbeatTimeout = 20 * time.Second
	// StreamWindow lets one download fill a fast, high-latency link.
	StreamWindow = 1 << 20
)

// MuxConfig returns the yamux settings for either side.
func MuxConfig(logOutput io.Writer) *yamux.Config {
	if logOutput == nil {
		logOutput = io.Discard
	}
	c := yamux.DefaultConfig()
	c.EnableKeepAlive = true
	c.KeepAliveInterval = HeartbeatInterval
	c.ConnectionWriteTimeout = HeartbeatTimeout
	c.MaxStreamWindowSize = StreamWindow
	c.AcceptBacklog = 1024
	// Zero turns off the timer that force-closes a stream closed in one
	// direction only. With it, a long reply after the visitor stops
	// sending would be cut off after five minutes. dari sets no idle limit.
	c.StreamCloseTimeout = 0
	c.LogOutput = logOutput
	return c
}
