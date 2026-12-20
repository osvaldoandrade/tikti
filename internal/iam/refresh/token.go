package refresh

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"strings"
)

const (
	tokenPrefix = "rt_"
	// boundTokenPrefix marks tokens of bound families. Code that predates
	// bound families accepts only tokenPrefix, so after an image rollback it
	// refuses these tokens instead of rotating them as interactive ones.
	boundTokenPrefix = "rtb_"
	familyBytes      = 16
	secretBytes      = 32
)

func randomString(random io.Reader, size int) (string, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// formatToken renders rt_<family>.<secret>, or rtb_<family>.<secret> for a
// bound family.
func formatToken(familyID, secret string, bound bool) string {
	if bound {
		return boundTokenPrefix + familyID + "." + secret
	}
	return tokenPrefix + familyID + "." + secret
}

// parseToken splits a refresh token and reports whether it names a bound
// family; it never returns partial results.
func parseToken(raw string) (familyID, secret string, bound, ok bool) {
	rest, found := strings.CutPrefix(raw, boundTokenPrefix)
	if found {
		bound = true
	} else if rest, found = strings.CutPrefix(raw, tokenPrefix); !found {
		return "", "", false, false
	}
	familyID, secret, found = strings.Cut(rest, ".")
	if !found || !decodes(familyID, familyBytes) || !decodes(secret, secretBytes) {
		return "", "", false, false
	}
	return familyID, secret, bound, true
}

func decodes(value string, size int) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == size
}

func hashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

func equal(a, b []byte) bool { return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1 }
