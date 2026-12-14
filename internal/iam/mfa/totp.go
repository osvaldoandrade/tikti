package mfa

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP interoperability requires HMAC-SHA-1.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238 defaults understood by every authenticator app).
const (
	totpDigits     = 6
	totpPeriod     = 30
	totpSkewSteps  = 1
	totpSecretSize = 20
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// hotp implements RFC 4226 §5.3 for a 6-digit code.
func hotp(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, value%1_000_000)
}

// step returns the RFC 6238 time step for t.
func step(t time.Time) int64 { return t.Unix() / totpPeriod }

// matchTOTP returns the matching time step within the skew window, or -1.
// Every candidate is compared so timing does not reveal the matching offset.
func matchTOTP(secret []byte, code string, now time.Time) int64 {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return -1
	}
	current := step(now)
	matched := int64(-1)
	for offset := -totpSkewSteps; offset <= totpSkewSteps; offset++ {
		candidate := current + int64(offset)
		if candidate < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(secret, uint64(candidate))), []byte(code)) == 1 && candidate > matched {
			matched = candidate
		}
	}
	return matched
}

// provisioningURI renders the otpauth:// URI consumed by authenticator apps.
func provisioningURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer + ":" + account)
	query := url.Values{}
	query.Set("secret", base32NoPad.EncodeToString(secret))
	query.Set("issuer", issuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", fmt.Sprint(totpDigits))
	query.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + query.Encode()
}

// TOTPForTest returns the current code for secret. It exists for black-box
// tests in other packages and must not be used by production code. A clock
// before the Unix epoch has no RFC 6238 step and yields "", which matchTOTP
// never accepts.
func TOTPForTest(secret []byte, now time.Time) string {
	counter := step(now)
	if counter < 0 {
		return ""
	}
	return hotp(secret, uint64(counter))
}
