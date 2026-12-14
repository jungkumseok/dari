package store

import (
	"crypto/ed25519"
	"errors"
	"io/fs"

	"github.com/jungkumseok/dari/internal/proto"
)

// Identity is a joined server's identity.json: the server's address, the
// client ID and the private key, with the certificate authority given to
// join --ca-file, if any. Readable by the service user only.
type Identity struct {
	Server     string `json:"server"` // host:port
	ClientID   string `json:"client_id"`
	PrivateKey []byte `json:"private_key"`
	// CA is a PEM certificate authority to trust for the server's
	// certificate, in place of the system's. Empty uses the system's.
	CA string `json:"ca,omitempty"`
	// Dial is a host:port to connect to in place of Server. For tests,
	// where the server's name doesn't lead to it.
	Dial string `json:"dial,omitempty"`
}

// Key returns the private key.
func (id *Identity) Key() (ed25519.PrivateKey, error) {
	if len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("identity.json holds no valid private key")
	}
	return ed25519.PrivateKey(id.PrivateKey), nil
}

// ReadIdentity reads identity.json. ok is false if there is none.
func ReadIdentity(path string) (id *Identity, ok bool, err error) {
	id = new(Identity)
	if err := ReadJSON(path, id); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return id, true, nil
}

// SavedTunnel is one tunnel in tunnels.json: as the server last described
// it, with this machine's endpoint.
type SavedTunnel struct {
	proto.TunnelInfo
	Endpoint string `json:"endpoint,omitempty"`
}

// ClientTunnels is a joined server's tunnels.json: the last list of
// tunnels from the server, and each one's endpoint.
type ClientTunnels struct {
	Tunnels []SavedTunnel `json:"tunnels"`
}

// ReadTunnels reads tunnels.json. ok is false if there is none.
func ReadTunnels(path string) (t ClientTunnels, ok bool, err error) {
	if err := ReadJSON(path, &t); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ClientTunnels{}, false, nil
		}
		return ClientTunnels{}, false, err
	}
	return t, true, nil
}
