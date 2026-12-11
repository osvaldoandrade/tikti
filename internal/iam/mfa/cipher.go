package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
)

// Sealer encrypts TOTP secrets and hashes recovery codes with keys derived
// from one configured master key (domain-separated).
type Sealer struct {
	aead     cipher.AEAD
	codeHMAC []byte
	random   io.Reader
}

// NewSealer derives the AEAD and HMAC keys from master (≥ 32 bytes).
func NewSealer(master []byte, random io.Reader) (*Sealer, error) {
	if len(master) < 32 {
		return nil, errors.New("mfa: encryption key must be at least 32 bytes")
	}
	block, err := aes.NewCipher(derive(master, "tikti/mfa/totp-secret/v1"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead, codeHMAC: derive(master, "tikti/mfa/recovery-code/v1"), random: random}, nil
}

func derive(master []byte, label string) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

// Seal encrypts secret bound to userID (AEAD associated data).
func (s *Sealer) Seal(userID string, secret []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, secret, []byte(userID)), nil
}

// Open decrypts a secret sealed for userID.
func (s *Sealer) Open(userID string, sealed []byte) ([]byte, error) {
	size := s.aead.NonceSize()
	if len(sealed) <= size {
		return nil, errors.New("mfa: sealed secret is malformed")
	}
	return s.aead.Open(nil, sealed[:size], sealed[size:], []byte(userID))
}

// HashRecoveryCode returns the stored verifier of a normalized code bound to
// userID.
func (s *Sealer) HashRecoveryCode(userID, code string) []byte {
	mac := hmac.New(sha256.New, s.codeHMAC)
	mac.Write([]byte(userID))
	mac.Write([]byte{0})
	mac.Write([]byte(code))
	return mac.Sum(nil)
}
