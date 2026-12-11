package keyring

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
)

const maxKeyFileBytes = 1 << 20

// FromConfig builds the keyring declared by iam.keyRotation. It returns
// (nil, nil) when rotation is disabled so callers keep the legacy single-key
// behavior byte for byte.
func FromConfig(cfg *config.Config) (*Keyring, error) {
	if cfg == nil || !cfg.IAM.KeyRotation.Enabled {
		return nil, nil
	}
	rotation := cfg.IAM.KeyRotation
	activeKey, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("keyring: active RS256 key: %w", err)
	}
	extra := make([]RSAKey, 0, len(rotation.AdditionalVerificationKeys))
	for _, entry := range rotation.AdditionalVerificationKeys {
		public, err := loadPublicKey(entry)
		if err != nil {
			return nil, fmt.Errorf("keyring: key %q: %w", entry.KID, err)
		}
		extra = append(extra, RSAKey{KID: entry.KID, Public: public, NotAfter: entry.NotAfter})
	}
	previousHMAC := make([]HMACSecret, 0, len(rotation.PreviousJWTSecrets))
	for _, entry := range rotation.PreviousJWTSecrets {
		value, err := material(entry)
		if err != nil {
			return nil, fmt.Errorf("keyring: previous HS256 secret: %w", err)
		}
		previousHMAC = append(previousHMAC, HMACSecret{KID: entry.KID, Secret: []byte(value), NotAfter: entry.NotAfter})
	}
	previousAPIKeys := make([]APIKey, 0, len(rotation.PreviousAPIKeys))
	for _, entry := range rotation.PreviousAPIKeys {
		value, err := material(entry)
		if err != nil {
			return nil, fmt.Errorf("keyring: previous API key: %w", err)
		}
		previousAPIKeys = append(previousAPIKeys, APIKey{Value: value, NotAfter: entry.NotAfter})
	}
	kid := cfg.JwksKeyID
	if kid == "" {
		kid = "tikti-local-1"
	}
	return New(
		RSAKey{KID: kid, Public: &activeKey.PublicKey}, extra,
		HMACSecret{KID: rotation.JWTSecretKeyID, Secret: []byte(cfg.JwtSecret)}, previousHMAC,
		cfg.ApiKey, previousAPIKeys, time.Now,
	)
}

var cache sync.Map // *config.Config -> *Keyring

// ForConfig memoizes FromConfig per configuration instance. It is used by
// stateless guards that only receive *config.Config.
func ForConfig(cfg *config.Config) (*Keyring, error) {
	if cfg == nil || !cfg.IAM.KeyRotation.Enabled {
		return nil, nil
	}
	if cached, ok := cache.Load(cfg); ok {
		return cached.(*Keyring), nil
	}
	ring, err := FromConfig(cfg)
	if err != nil {
		return nil, err
	}
	actual, _ := cache.LoadOrStore(cfg, ring)
	return actual.(*Keyring), nil
}

func loadPublicKey(entry config.VerificationKeyConfig) (*rsa.PublicKey, error) {
	switch {
	case entry.PrivateKeyPEM != "":
		return publicFromPrivatePEM(entry.PrivateKeyPEM)
	case entry.PrivateKeyFile != "":
		raw, err := readBounded(entry.PrivateKeyFile)
		if err != nil {
			return nil, err
		}
		return publicFromPrivatePEM(raw)
	case entry.PublicKeyPEM != "":
		return publicFromPEM(entry.PublicKeyPEM)
	case entry.PublicKeyFile != "":
		raw, err := readBounded(entry.PublicKeyFile)
		if err != nil {
			return nil, err
		}
		return publicFromPEM(raw)
	}
	return nil, errors.New("no key material")
}

// publicFromPrivatePEM keeps only the public half: extra keys never sign.
func publicFromPrivatePEM(raw string) (*rsa.PublicKey, error) {
	key, err := utils.ParseRSAPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return &key.PublicKey, nil
}

func publicFromPEM(raw string) (*rsa.PublicKey, error) {
	if key, err := jwt.ParseRSAPublicKeyFromPEM([]byte(raw)); err == nil {
		return key, nil
	}
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("invalid public key PEM")
	}
	key, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid public key PEM")
	}
	return key, nil
}

func material(entry config.PreviousSecretConfig) (string, error) {
	inline, file := entry.Material()
	if inline != "" {
		return inline, nil
	}
	return readBounded(file)
}

// ReadKeyFile reads a bounded, non-empty secret file (≤ 1 MiB), trimmed.
func ReadKeyFile(path string) (string, error) { return readBounded(path) }

func readBounded(path string) (string, error) {
	// #nosec G304 -- paths come from the trusted deployment configuration.
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxKeyFileBytes {
		return "", errors.New("key file must be a regular, non-empty file no larger than 1 MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxKeyFileBytes+1))
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return "", errors.New("key file is empty")
	}
	return value, nil
}
