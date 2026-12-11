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
	familyBytes = 16
	secretBytes = 32
)

func randomString(random io.Reader, size int) (string, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// formatToken renders rt_<family>.<secret>.
func formatToken(familyID, secret string) string { return tokenPrefix + familyID + "." + secret }

// parseToken splits a refresh token; it never returns partial results.
func parseToken(raw string) (familyID, secret string, ok bool) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return "", "", false
	}
	familyID, secret, found := strings.Cut(strings.TrimPrefix(raw, tokenPrefix), ".")
	if !found || !decodes(familyID, familyBytes) || !decodes(secret, secretBytes) {
		return "", "", false
	}
	return familyID, secret, true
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
