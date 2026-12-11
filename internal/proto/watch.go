package proto

import (
	"io"
	"sync/atomic"
	"time"
)

// SilenceLimit is how long a connection may go without receiving a single
// byte before it counts as dead. The peer sends a heartbeat every 10
// seconds, so a live link is never this quiet. With the check below, a dead
// link is noticed within 30 seconds of its last sign of life, whether or
// not writes are stuck behind a full send buffer.
const SilenceLimit = HeartbeatInterval + HeartbeatTimeout - time.Second

const watchTick = 250 * time.Millisecond

// WatchedConn notes when it last received data.
type WatchedConn struct {
	io.ReadWriteCloser
	last atomic.Int64 // UnixNano of the last read that returned data
}

// Watch wraps a connection so that Watchdog can tell when it went quiet.
func Watch(c io.ReadWriteCloser) *WatchedConn {
	w := &WatchedConn{ReadWriteCloser: c}
	w.last.Store(time.Now().UnixNano())
	return w
}

func (w *WatchedConn) Read(p []byte) (int, error) {
	n, err := w.ReadWriteCloser.Read(p)
	if n > 0 {
		w.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// Silence returns how long ago data last arrived.
func (w *WatchedConn) Silence() time.Duration {
	return time.Since(time.Unix(0, w.last.Load()))
}

// Watchdog calls dead once the connection has received nothing for
// SilenceLimit, and returns. It returns without calling dead when done is
// closed.
func (w *WatchedConn) Watchdog(done <-chan struct{}, dead func()) {
	t := time.NewTicker(watchTick)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if w.Silence() >= SilenceLimit {
				dead()
				return
			}
		}
	}
}
