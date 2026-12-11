package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the cost settings of a password hash.
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}

// DefaultArgon2 is RFC 9106's second recommended setting: 64 MiB, 3 passes.
// With at most two checks at once, sign-ins use at most 128 MiB.
var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Time: 3, Threads: 4}

// Password length limits.
const (
	MinPasswordLength = 12
	MaxPasswordLength = 1024
)

// CheckPasswordRules returns a message if a new password breaks the rules.
func CheckPasswordRules(pw string) error {
	switch {
	case len([]rune(pw)) < MinPasswordLength:
		return fmt.Errorf("The password needs at least %d characters.", MinPasswordLength)
	case len(pw) > MaxPasswordLength:
		return fmt.Errorf("The password can have at most %d characters.", MaxPasswordLength)
	}
	return nil
}

// HashPassword hashes a password with Argon2id and the default settings.
func HashPassword(pw string) string { return HashPasswordWith(pw, DefaultArgon2) }

// HashPasswordWith hashes a password with the given settings, in the
// $argon2id$v=19$m=...,t=...,p=...$salt$hash form.
func HashPasswordWith(pw string, p Argon2Params) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, enc.EncodeToString(salt), enc.EncodeToString(key))
}

var errBadHash = errors.New("the stored password hash can't be read")

// checkPassword reports whether pw matches the hash.
func checkPassword(hash, pw string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errBadHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errBadHash
	}
	var p Argon2Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil || p.Time == 0 || p.Threads == 0 {
		return false, errBadHash
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[4])
	want, err2 := enc.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false, errBadHash
	}
	if len(pw) > MaxPasswordLength {
		pw = pw[:MaxPasswordLength]
	}
	got := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
