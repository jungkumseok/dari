package proto

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Control message types.
const (
	TypeHello     = "hello"
	TypeChallenge = "challenge"
	TypeProof     = "proof"
	TypeWelcome   = "welcome"
	TypeTunnels   = "tunnels"
	TypeAttach    = "attach"
	TypeAttached  = "attached"
	TypeRefused   = "refused"
	TypeState     = "state"
	TypeDetach    = "detach"
	TypeReset     = "reset"
	TypeError     = "error"
)

// Message is one control message. Only the fields its type uses are set.
// Binary values (public key, nonce, signature) are standard base64.
type Message struct {
	Type string `json:"type"`

	// hello
	ClientID  string `json:"client_id,omitempty"`
	PublicKey string `json:"public_key,omitempty"` // only when joining
	Instance  string `json:"instance,omitempty"`
	Version   string `json:"version,omitempty"`

	// challenge
	Nonce string `json:"nonce,omitempty"`

	// proof
	Signature string `json:"signature,omitempty"`
	JoinCode  string `json:"join_code,omitempty"` // only when joining

	// welcome
	ServerVersion string `json:"server_version,omitempty"`
	Label         string `json:"label,omitempty"` // the client's label, for display

	// tunnels. Always the full list; an empty list is sent as [].
	Tunnels []TunnelInfo `json:"tunnels,omitzero"`

	// attach, attached, refused, state, detach
	Name     string `json:"name,omitempty"`
	Endpoint string `json:"endpoint,omitempty"` // attach: for display only
	State    string `json:"state,omitempty"`

	// reset: the yamux ID of the stream to drop
	Stream uint32 `json:"stream,omitempty"`

	// refused, error
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// TunnelInfo describes one tunnel in a tunnels message. Kind and Address are
// for display.
type TunnelInfo struct {
	Name    string `json:"name"`
	Kind    Kind   `json:"kind"`
	Address string `json:"address"`
	Enabled bool   `json:"enabled"`
}

// ErrMessageTooLong is returned for a control message over MaxMessageSize.
var ErrMessageTooLong = errors.New("control message too long")

// Encoder writes control messages, one JSON object per line. It is safe for
// concurrent use.
type Encoder struct {
	mu sync.Mutex
	w  io.Writer
}

// NewEncoder returns an Encoder that writes to w.
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w} }

// Send writes one message.
func (e *Encoder) Send(m *Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > MaxMessageSize {
		return ErrMessageTooLong
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err = e.w.Write(b)
	return err
}

// Decoder reads control messages. Unknown fields are ignored.
type Decoder struct {
	r *bufio.Reader
}

// NewDecoder returns a Decoder that reads from r.
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{r: bufio.NewReaderSize(r, MaxMessageSize)}
}

// Next reads one message.
func (d *Decoder) Next() (*Message, error) {
	line, err := d.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, ErrMessageTooLong
	}
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, fmt.Errorf("bad control message: %w", err)
	}
	if m.Type == "" {
		return nil, errors.New("bad control message: no type")
	}
	return &m, nil
}

// Expect reads one message and checks its type. An error message from the
// peer is returned as a *RemoteError.
func (d *Decoder) Expect(typ string) (*Message, error) {
	m, err := d.Next()
	if err != nil {
		return nil, err
	}
	if m.Type == TypeError {
		return nil, &RemoteError{Code: m.Code, Message: m.Message}
	}
	if m.Type != typ {
		return nil, fmt.Errorf("protocol error: expected %q, got %q", typ, m.Type)
	}
	return m, nil
}

// RemoteError is an error message received from the peer.
type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// ErrorMessage builds an error message.
func ErrorMessage(code, text string) *Message {
	return &Message{Type: TypeError, Code: code, Message: text}
}
