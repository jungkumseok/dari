package proto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
	"time"
)

// JoinCodeLifetime is how long a join code works, unless the admin picks
// another lifetime when issuing it.
const JoinCodeLifetime = 24 * time.Hour

// MaxJoinCodeLifetime is the longest lifetime an admin can pick. A code that
// works longer is a longer window for anyone who intercepts it.
const MaxJoinCodeLifetime = 30 * 24 * time.Hour

// idAlphabet is Crockford's base32 alphabet: no I, L, O or U, so codes read
// aloud or copied by hand don't mix up characters.
const idAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var codeEncoding = base32.NewEncoding(idAlphabet).WithPadding(base32.NoPadding)

const joinPrefix = "dari_"

// NewClientID returns a random client ID, such as k7f2q9.
func NewClientID() string {
	b := make([]byte, 6)
	rand.Read(b)
	id := make([]byte, len(b))
	for i, c := range b {
		id[i] = strings.ToLower(idAlphabet)[c%32]
	}
	return string(id)
}

// CheckClientID reports whether id is a well-formed client ID. IDs name
// files, so only lowercase letters and digits are allowed.
func CheckClientID(id string) error {
	if len(id) == 0 || len(id) > 32 {
		return errors.New("bad client ID")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return errors.New("bad client ID")
		}
	}
	return nil
}

// NewJoinCode returns a join code for a client: the client ID and 128
// random bits, such as dari_k7f2q9_4XJ9TQ2M8RVN6WBC....
func NewJoinCode(clientID string) string {
	b := make([]byte, 16)
	rand.Read(b)
	return joinPrefix + clientID + "_" + codeEncoding.EncodeToString(b)
}

// ErrBadJoinCode means a string isn't a join code at all.
var ErrBadJoinCode = errors.New("that isn't a dari join code. It looks like dari_k7f2q9_4XJ9TQ2M8RVN6WBC…")

// ParseJoinCode returns the client ID a join code holds.
func ParseJoinCode(code string) (clientID string, err error) {
	rest, ok := strings.CutPrefix(code, joinPrefix)
	if !ok {
		return "", ErrBadJoinCode
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || CheckClientID(id) != nil {
		return "", ErrBadJoinCode
	}
	if b, err := codeEncoding.DecodeString(secret); err != nil || len(b) != 16 {
		return "", ErrBadJoinCode
	}
	return id, nil
}

// HashJoinCode returns the hash the server keeps instead of the code.
func HashJoinCode(code string) []byte {
	h := sha256.Sum256([]byte(code))
	return h[:]
}

// JoinCodeMatches reports whether code matches a saved hash.
func JoinCodeMatches(code string, hash []byte) bool {
	return len(hash) == sha256.Size && subtle.ConstantTimeCompare(HashJoinCode(code), hash) == 1
}
