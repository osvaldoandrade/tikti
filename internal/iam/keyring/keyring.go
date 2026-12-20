// Package keyring holds Tikti's overlapping signing material and selects
// verification keys by kid (spec: docs/iam/01-signing-key-rotation.md).
//
// The keyring never decides which key signs: the active RS256 key, HS256
// secret and installation API key are always index 0. Extra entries are only
// published and accepted, each optionally bounded by NotAfter.
package keyring

import (
	"crypto/rsa"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/utils"
)

// Minimum strengths accepted for any keyring entry.
const (
	MinRSABits      = 2048
	MinHMACBytes    = 32
	MaxExtraEntries = 4
)

// ErrInvalidToken is returned for every verification failure.
var ErrInvalidToken = errors.New("invalid token")

// RSAKey is a published RS256 verification key.
type RSAKey struct {
	KID      string
	Public   *rsa.PublicKey
	NotAfter time.Time // zero = no expiry
}

// HMACSecret is an accepted HS256 secret.
type HMACSecret struct {
	KID      string // optional
	Secret   []byte
	NotAfter time.Time
}

// APIKey is an accepted installation API key.
type APIKey struct {
	Value    string
	NotAfter time.Time
}

// Keyring is immutable after construction and safe for concurrent use.
type Keyring struct {
	rsa     []RSAKey // [0] active
	hmac    []HMACSecret
	apiKeys []APIKey
	now     func() time.Time
}

// New validates and assembles a keyring. active* are the signing entries.
func New(activeRSA RSAKey, extraRSA []RSAKey, activeHMAC HMACSecret, previousHMAC []HMACSecret, activeAPIKey string, previousAPIKeys []APIKey, now func() time.Time) (*Keyring, error) {
	if now == nil {
		now = time.Now
	}
	if len(extraRSA) > MaxExtraEntries || len(previousHMAC) > MaxExtraEntries || len(previousAPIKeys) > MaxExtraEntries {
		return nil, errors.New("keyring: too many overlapping entries")
	}
	activeRSA.NotAfter = time.Time{}
	rsaKeys := append([]RSAKey{activeRSA}, extraRSA...)
	seen := map[string]struct{}{}
	for _, key := range rsaKeys {
		if key.KID == "" || key.Public == nil || key.Public.N.BitLen() < MinRSABits {
			return nil, errors.New("keyring: RSA entries require a kid and at least 2048 bits")
		}
		if _, duplicate := seen[key.KID]; duplicate {
			return nil, errors.New("keyring: duplicate RSA kid " + key.KID)
		}
		seen[key.KID] = struct{}{}
	}
	activeHMAC.NotAfter = time.Time{}
	hmacSecrets := append([]HMACSecret{activeHMAC}, previousHMAC...)
	seenHMAC := map[string]struct{}{}
	for _, secret := range hmacSecrets {
		if len(secret.Secret) < MinHMACBytes {
			return nil, errors.New("keyring: HS256 secrets must be at least 32 bytes")
		}
		if secret.KID == "" {
			continue
		}
		if _, duplicate := seenHMAC[secret.KID]; duplicate {
			return nil, errors.New("keyring: duplicate HS256 kid " + secret.KID)
		}
		seenHMAC[secret.KID] = struct{}{}
	}
	apiKeys := append([]APIKey{{Value: activeAPIKey}}, previousAPIKeys...)
	for _, key := range apiKeys[1:] {
		if len(key.Value) < 16 {
			return nil, errors.New("keyring: previous API keys must be at least 16 characters")
		}
	}
	return &Keyring{rsa: rsaKeys, hmac: hmacSecrets, apiKeys: apiKeys, now: now}, nil
}

func live(notAfter, now time.Time) bool { return notAfter.IsZero() || now.Before(notAfter) }

// ActiveKID returns the kid of the RS256 signing key.
func (k *Keyring) ActiveKID() string { return k.rsa[0].KID }

// ActiveHMACKID returns the kid stamped on new HS256 tokens ("" for none).
func (k *Keyring) ActiveHMACKID() string { return k.hmac[0].KID }

// HMACSecrets returns copies of the HS256 secrets still in use: the active
// one first, then each previous one before its NotAfter.
func (k *Keyring) HMACSecrets() [][]byte {
	now := k.now()
	out := make([][]byte, 0, len(k.hmac))
	for index, secret := range k.hmac {
		if index > 0 && !secret.NotAfter.IsZero() && !now.Before(secret.NotAfter) {
			continue
		}
		out = append(out, append([]byte(nil), secret.Secret...))
	}
	return out
}

// rsaKey selects a live RS256 key. An empty kid selects the active key so
// tokens minted before kid stamping keep validating.
func (k *Keyring) rsaKey(kid string) (*rsa.PublicKey, bool) {
	if kid == "" {
		return k.rsa[0].Public, true
	}
	now := k.now()
	for _, key := range k.rsa {
		if key.KID == kid && live(key.NotAfter, now) {
			return key.Public, true
		}
	}
	return nil, false
}

// VerifyRS256 validates an RS256 token with the key selected by its kid.
func (k *Keyring) VerifyRS256(token, issuer, audience string) (jwt.MapClaims, error) {
	claims, err := utils.ValidateRS256WithKeySelector(token, k.rsaKey, issuer, audience)
	if err != nil {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// ParseHS256 validates an HS256 token. A kid selects exactly one live secret;
// without a kid the active secret is tried first, then live previous secrets.
func (k *Keyring) ParseHS256(token string) (jwt.MapClaims, error) {
	now := k.now()
	for _, secret := range k.hmac {
		if !live(secret.NotAfter, now) {
			continue
		}
		candidate := secret
		claims, err := utils.ParseHS256WithSecret(token, func(kid string) ([]byte, bool) {
			if kid != "" && kid != candidate.KID {
				return nil, false
			}
			return candidate.Secret, true
		})
		if err == nil {
			return claims, nil
		}
	}
	return nil, ErrInvalidToken
}

// JWKS publishes the active key first, then every live extra key.
func (k *Keyring) JWKS() *utils.JWKS {
	now := k.now()
	out := &utils.JWKS{Keys: make([]utils.JWK, 0, len(k.rsa))}
	for _, key := range k.rsa {
		if !live(key.NotAfter, now) {
			continue
		}
		jwks, err := utils.BuildJWKS(&rsa.PrivateKey{PublicKey: *key.Public}, key.KID)
		if err == nil {
			out.Keys = append(out.Keys, jwks.Keys...)
		}
	}
	return out
}

// AcceptedAPIKeys returns the active installation API key and every live
// previous key.
func (k *Keyring) AcceptedAPIKeys() []string {
	now := k.now()
	out := make([]string, 0, len(k.apiKeys))
	for _, key := range k.apiKeys {
		if key.Value != "" && live(key.NotAfter, now) {
			out = append(out, key.Value)
		}
	}
	return out
}
