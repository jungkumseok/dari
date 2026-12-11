package admin

import (
	"crypto/subtle"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTP uses the standard settings: 6 digits, 30 seconds, SHA-1.
const totpPeriod = 30

var totpOpts = totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// NewTOTP makes a new TOTP secret for the admin of domain. The key's URL is
// what authenticator apps read from the QR code.
func NewTOTP(domain string) (*otp.Key, error) {
	return totp.Generate(totp.GenerateOpts{
		Issuer:      "dari",
		AccountName: "admin@" + domain,
		Period:      totpPeriod,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
}

// TOTPCode returns the code for a secret at time t. Tests use it.
func TOTPCode(secret string, t time.Time) (string, error) {
	return totp.GenerateCodeCustom(secret, t, totpOpts)
}

// totpStep is the 30-second step a time falls in.
func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// matchTOTP checks a code against the current step and one either side,
// and returns the step it matched. Every candidate is computed and
// compared, whatever matches, so the check takes the same time.
func matchTOTP(secret, code string, now time.Time) (step int64, ok bool) {
	if len(code) != 6 {
		code = "------"
	}
	for d := int64(-1); d <= 1; d++ {
		t := now.Add(time.Duration(d*totpPeriod) * time.Second)
		want, err := totp.GenerateCodeCustom(secret, t, totpOpts)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && !ok {
			step, ok = totpStep(t), true
		}
	}
	return step, ok
}
