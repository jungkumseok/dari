package proto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
)

// NewNonce returns a random challenge nonce.
func NewNonce() []byte {
	b := make([]byte, NonceSize)
	rand.Read(b)
	return b
}

// SignedValue returns the value a client signs: the TLS exporter output for
// this connection, with the challenge nonce as context. A signature over it
// is useless on any other connection.
func SignedValue(cs tls.ConnectionState, nonce []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes", NonceSize)
	}
	return cs.ExportKeyingMaterial(ExporterLabel, nonce, NonceSize)
}

// Sign signs the value for this connection and nonce.
func Sign(key ed25519.PrivateKey, cs tls.ConnectionState, nonce []byte) ([]byte, error) {
	v, err := SignedValue(cs, nonce)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, v), nil
}

// Verify checks a signature for this connection and nonce.
func Verify(pub ed25519.PublicKey, cs tls.ConnectionState, nonce, sig []byte) bool {
	v, err := SignedValue(cs, nonce)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, v, sig)
}

// EncodeBytes encodes a binary value for a control message.
func EncodeBytes(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// DecodeBytes decodes a binary value from a control message.
func DecodeBytes(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// DecodePublicKey decodes an Ed25519 public key from a control message.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := DecodeBytes(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, errors.New("bad public key length")
	}
	return ed25519.PublicKey(b), nil
}
