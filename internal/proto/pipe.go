package proto

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/hashicorp/yamux"
)

// StreamConn is a yamux stream as one end of a relayed connection.
//
// yamux's Close only ends this side's direction, which is what CloseWrite
// means on a TCP connection. yamux can't reset a stream, so Close here ends
// this side's direction and then discards whatever the peer still sends,
// until it ends its direction too. Without that, a peer still writing would
// block forever once the stream window filled. A Close before the peer has
// ended its direction also calls the function set with OnReset, which on the
// server sends the client a reset message so that it stops sending.
//
// Reads are serialized: yamux takes its stream locks in a different order
// in Read and in its window updates, so two goroutines reading one stream
// at once can deadlock. The discarding after Close therefore waits until
// no one else is reading.
type StreamConn struct {
	*yamux.Stream
	rmu      sync.Mutex
	once     sync.Once
	peerDone atomic.Bool
	onReset  func()
}

// Read reads from the stream, one reader at a time.
func (s *StreamConn) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	n, err := s.Stream.Read(p)
	if errors.Is(err, io.EOF) {
		s.peerDone.Store(true)
	}
	return n, err
}

// OnReset sets the function that Close calls if the peer is still sending.
// Call it before the stream is in use.
func (s *StreamConn) OnReset(f func()) { s.onReset = f }

// NewStreamConn wraps a stream.
func NewStreamConn(s *yamux.Stream) *StreamConn { return &StreamConn{Stream: s} }

// CloseWrite ends this side's direction. The peer can keep sending.
func (s *StreamConn) CloseWrite() error { return s.Stream.Close() }

// Close ends both directions.
func (s *StreamConn) Close() error {
	err := s.Stream.Close()
	s.once.Do(func() {
		if s.onReset != nil && !s.peerDone.Load() {
			s.onReset()
		}
		go func() {
			s.rmu.Lock()
			defer s.rmu.Unlock()
			io.Copy(io.Discard, s.Stream)
		}()
	})
	return err
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 64<<10); return &b }}

// Join copies bytes both ways between a and b until both directions have
// ended, passing on the end of each direction separately, then closes both.
// It returns the bytes copied each way. If either copy fails, both
// connections are closed at once.
func Join(a, b net.Conn) (aToB, bToA int64) {
	var wg sync.WaitGroup
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			a.Close()
			b.Close()
		})
	}
	pump := func(dst, src net.Conn, n *int64) {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		var err error
		*n, err = io.CopyBuffer(writerOnly{dst}, readerOnly{src}, *bp)
		if err != nil {
			abort()
			return
		}
		if hc, ok := dst.(interface{ CloseWrite() error }); ok {
			if hc.CloseWrite() == nil {
				return
			}
		}
		abort()
	}
	wg.Add(2)
	go pump(b, a, &aToB)
	go pump(a, b, &bToA)
	wg.Wait()
	abort()
	return aToB, bToA
}

// writerOnly and readerOnly hide ReadFrom and WriteTo so that the copy uses
// the pooled buffer. A TCP connection's ReadFrom would otherwise fall back to
// its own small buffer for a non-TCP source.
type writerOnly struct{ io.Writer }
type readerOnly struct{ io.Reader }
