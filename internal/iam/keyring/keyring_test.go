package keyring

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/pkg/config"
)

var (
	activeKey = mustKey()
	nextKey   = mustKey()
	oldKey    = mustKey()
	t0        = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
)

func mustKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

const (
	activeSecret = "active-secret-active-secret-0123456789"
	oldSecret    = "old-secret-old-secret-old-secret-0123456"
)

func newRing(t *testing.T, now *time.Time) *Keyring {
	t.Helper()
	ring, err := New(
		RSAKey{KID: "active", Public: &activeKey.PublicKey},
		[]RSAKey{{KID: "next", Public: &nextKey.PublicKey}, {KID: "old", Public: &oldKey.PublicKey, NotAfter: t0.Add(time.Hour)}},
		HMACSecret{KID: "hs-2", Secret: []byte(activeSecret)},
		[]HMACSecret{{KID: "hs-1", Secret: []byte(oldSecret), NotAfter: t0.Add(time.Hour)}},
		"api-key-active-0001",
		[]APIKey{{Value: "api-key-previous-0001", NotAfter: t0.Add(time.Hour)}},
		func() time.Time { return *now },
	)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func rs256(t *testing.T, key *rsa.PrivateKey, kid string, now time.Time) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": "iss", "aud": "aud", "sub": "u", "exp": now.Add(time.Hour).Unix()})
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func hs256(t *testing.T, secret, kid string, now time.Time) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "u", "exp": now.Add(time.Hour).Unix()})
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestVerifyRS256SelectsByKid(t *testing.T) {
	now := t0
	ring := newRing(t, &now)
	// Tokens are signed "in real time" (exp relative to wall clock).
	wall := time.Now()
	cases := []struct {
		name  string
		token string
		ok    bool
	}{
		{"active with kid", rs256(t, activeKey, "active", wall), true},
		{"legacy without kid", rs256(t, activeKey, "", wall), true},
		{"next key published", rs256(t, nextKey, "next", wall), true},
		{"previous key in grace", rs256(t, oldKey, "old", wall), true},
		{"unknown kid", rs256(t, activeKey, "ghost", wall), false},
		{"kid confusion", rs256(t, nextKey, "active", wall), false},
		{"legacy kidless signed by non-active key", rs256(t, nextKey, "", wall), false},
		{"hs256 presented as rs256", hs256(t, activeSecret, "active", wall), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ring.VerifyRS256(tc.token, "iss", "aud")
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v err=%v", tc.ok, err)
			}
		})
	}
	now = t0.Add(2 * time.Hour)
	if _, err := ring.VerifyRS256(rs256(t, oldKey, "old", wall), "iss", "aud"); err == nil {
		t.Fatal("expired previous key still accepted")
	}
}

func TestJWKSPublishesLiveKeysActiveFirst(t *testing.T) {
	now := t0
	ring := newRing(t, &now)
	kids := func() string {
		out := []string{}
		for _, key := range ring.JWKS().Keys {
			out = append(out, key.Kid)
		}
		return strings.Join(out, ",")
	}
	if got := kids(); got != "active,next,old" {
		t.Fatalf("jwks %s", got)
	}
	now = t0.Add(2 * time.Hour)
	if got := kids(); got != "active,next" {
		t.Fatalf("expired key still published: %s", got)
	}
}

func TestParseHS256AcceptsPreviousSecretUntilNotAfter(t *testing.T) {
	now := t0
	ring := newRing(t, &now)
	wall := time.Now()
	for name, token := range map[string]string{
		"active kid":      hs256(t, activeSecret, "hs-2", wall),
		"active no kid":   hs256(t, activeSecret, "", wall),
		"previous kid":    hs256(t, oldSecret, "hs-1", wall),
		"previous no kid": hs256(t, oldSecret, "", wall),
	} {
		if _, err := ring.ParseHS256(token); err != nil {
			t.Fatalf("%s rejected: %v", name, err)
		}
	}
	if _, err := ring.ParseHS256(hs256(t, oldSecret, "hs-2", wall)); err == nil {
		t.Fatal("kid pointing to another secret accepted")
	}
	if _, err := ring.ParseHS256(rs256(t, activeKey, "", wall)); err == nil {
		t.Fatal("rs256 token accepted as hs256")
	}
	now = t0.Add(2 * time.Hour)
	if _, err := ring.ParseHS256(hs256(t, oldSecret, "hs-1", wall)); err == nil {
		t.Fatal("previous secret outlived notAfter")
	}
}

func TestAcceptedAPIKeysExpire(t *testing.T) {
	now := t0
	ring := newRing(t, &now)
	if got := strings.Join(ring.AcceptedAPIKeys(), ","); got != "api-key-active-0001,api-key-previous-0001" {
		t.Fatalf("accepted %s", got)
	}
	now = t0.Add(2 * time.Hour)
	if got := strings.Join(ring.AcceptedAPIKeys(), ","); got != "api-key-active-0001" {
		t.Fatalf("previous key outlived notAfter: %s", got)
	}
}

func TestNewRejectsWeakOrAmbiguousMaterial(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	cases := map[string]func() error{
		"duplicate kid": func() error {
			_, err := New(RSAKey{KID: "a", Public: &activeKey.PublicKey}, []RSAKey{{KID: "a", Public: &nextKey.PublicKey}}, HMACSecret{Secret: []byte(activeSecret)}, nil, "k", nil, nil)
			return err
		},
		"weak rsa": func() error {
			_, err := New(RSAKey{KID: "a", Public: &activeKey.PublicKey}, []RSAKey{{KID: "b", Public: &weak.PublicKey}}, HMACSecret{Secret: []byte(activeSecret)}, nil, "k", nil, nil)
			return err
		},
		"short hmac": func() error {
			_, err := New(RSAKey{KID: "a", Public: &activeKey.PublicKey}, nil, HMACSecret{Secret: []byte(activeSecret)}, []HMACSecret{{Secret: []byte("short")}}, "k", nil, nil)
			return err
		},
		"short previous api key": func() error {
			_, err := New(RSAKey{KID: "a", Public: &activeKey.PublicKey}, nil, HMACSecret{Secret: []byte(activeSecret)}, nil, "k", []APIKey{{Value: "x"}}, nil)
			return err
		},
	}
	for name, build := range cases {
		if build() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func pemOf(key *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestFromConfigLoadsFilesAndKeepsOnlyPublicHalf(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "next.pem")
	secretFile := filepath.Join(dir, "hs")
	if err := os.WriteFile(keyFile, []byte(pemOf(nextKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(oldSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	publicDER, _ := x509.MarshalPKIXPublicKey(&oldKey.PublicKey)
	cfg := &config.Config{JwksPrivateKey: pemOf(activeKey), JwksKeyID: "active", JwtSecret: activeSecret, ApiKey: "api-key-active-0001"}
	cfg.IAM.KeyRotation = config.KeyRotationConfig{
		Enabled: true,
		AdditionalVerificationKeys: []config.VerificationKeyConfig{
			{KID: "next", PrivateKeyFile: keyFile},
			{KID: "old", PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})), NotAfter: time.Now().Add(time.Hour)},
		},
		PreviousJWTSecrets: []config.PreviousSecretConfig{{SecretFile: secretFile, NotAfter: time.Now().Add(time.Hour)}},
	}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	ring, err := FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ring.JWKS().Keys) != 3 {
		t.Fatalf("expected 3 published keys, got %d", len(ring.JWKS().Keys))
	}
	if _, err := ring.ParseHS256(hs256(t, oldSecret, "", time.Now())); err != nil {
		t.Fatalf("file secret not loaded: %v", err)
	}
	if again, _ := ForConfig(cfg); again == nil {
		t.Fatal("ForConfig returned nil for enabled rotation")
	}
	disabled := &config.Config{}
	if ring, err := FromConfig(disabled); ring != nil || err != nil {
		t.Fatal("disabled rotation must yield a nil keyring")
	}
}

func TestConfigValidationRejectsPastNotAfterAndDuplicates(t *testing.T) {
	base := func() *config.Config {
		c := &config.Config{JwksKeyID: "active"}
		c.IAM.KeyRotation.Enabled = true
		return c
	}
	c := base()
	c.IAM.KeyRotation.AdditionalVerificationKeys = []config.VerificationKeyConfig{{KID: "active", PublicKeyPEM: "x"}}
	if c.ValidateIAM() == nil {
		t.Fatal("duplicate active kid accepted")
	}
	c = base()
	c.IAM.KeyRotation.PreviousAPIKeys = []config.PreviousSecretConfig{{Value: "0123456789abcdef", NotAfter: time.Now().Add(-time.Minute)}}
	if c.ValidateIAM() == nil {
		t.Fatal("past notAfter accepted")
	}
	c = base()
	c.IAM.KeyRotation.PreviousJWTSecrets = []config.PreviousSecretConfig{{NotAfter: time.Now().Add(time.Hour)}}
	if c.ValidateIAM() == nil {
		t.Fatal("entry without material accepted")
	}
}

func TestHMACSecretsListsTheActiveThenLivePreviousSecrets(t *testing.T) {
	now := t0
	ring := newRing(t, &now)
	secrets := ring.HMACSecrets()
	if len(secrets) != 2 || string(secrets[0]) != activeSecret || string(secrets[1]) != oldSecret {
		t.Fatalf("secrets = %q", secrets)
	}
	secrets[0][0] = 'X'
	if string(ring.HMACSecrets()[0]) != activeSecret {
		t.Fatal("callers must receive copies")
	}
	now = t0.Add(2 * time.Hour)
	if secrets := ring.HMACSecrets(); len(secrets) != 1 || string(secrets[0]) != activeSecret {
		t.Fatalf("a previous secret past notAfter must be dropped: %q", secrets)
	}
}
