package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"io"
	"strings"
)

const (
	credentialPrefix = "tk_"
	idPrefix         = "ak_"
	idRandomChars    = 20
	secretBytes      = 32
	secretChars      = 43 // base64url(32 bytes) without padding
)

var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// newID returns a public, URL-safe key identifier.
func newID(random io.Reader) (string, error) {
	buf := make([]byte, 13)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", err
	}
	return idPrefix + idEncoding.EncodeToString(buf)[:idRandomChars], nil
}

// newSecret returns a 256-bit random secret encoded as base64url.
func newSecret(random io.Reader) (string, error) {
	buf := make([]byte, secretBytes)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// FormatCredential renders the wire credential tk_<id>.<secret>.
func FormatCredential(id, secret string) string {
	return credentialPrefix + id + "." + secret
}

// ParseCredential splits a wire credential. It never returns partial results.
func ParseCredential(raw string) (id, secret string, ok bool) {
	if !strings.HasPrefix(raw, credentialPrefix) {
		return "", "", false
	}
	id, secret, found := strings.Cut(strings.TrimPrefix(raw, credentialPrefix), ".")
	if !found || !ValidID(id) || len(secret) != secretChars {
		return "", "", false
	}
	if _, err := base64.RawURLEncoding.DecodeString(secret); err != nil {
		return "", "", false
	}
	return id, secret, true
}

// ValidID reports whether id has the canonical key-id shape.
func ValidID(id string) bool {
	if len(id) != len(idPrefix)+idRandomChars || !strings.HasPrefix(id, idPrefix) {
		return false
	}
	for _, r := range id[len(idPrefix):] {
		if !(r >= 'a' && r <= 'z' || r >= '2' && r <= '7') {
			return false
		}
	}
	return true
}

// HashSecret returns the stored verifier for a high-entropy secret.
func HashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

func constantTimeEqual(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

var defaultRandom io.Reader = rand.Reader
