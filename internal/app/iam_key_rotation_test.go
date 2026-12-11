package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/internal/iam/keyring"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
)

func TestKeyRotationJWKSAndInstallationAPIKeyOverlap(t *testing.T) {
	gin.SetMode(gin.TestMode)
	activePEM, _ := testRSAKeyPEM(t)
	nextPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{
		ApiKey: "active-installation-key", JwtSecret: "0123456789abcdef0123456789abcdef",
		JwksPrivateKey: activePEM, JwksKeyID: "k-2026", IssuerBaseURL: "https://issuer.example",
	}
	cfg.IAM.KeyRotation = config.KeyRotationConfig{
		Enabled:                    true,
		AdditionalVerificationKeys: []config.VerificationKeyConfig{{KID: "k-2027", PrivateKeyPEM: nextPEM}},
		PreviousAPIKeys:            []config.PreviousSecretConfig{{Value: "previous-installation-key", NotAfter: time.Now().Add(time.Hour)}},
	}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.ForConfig(cfg)
	if err != nil || ring == nil {
		t.Fatalf("keyring: %v", err)
	}
	users := services.NewUserService(nil, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, "tikti", cfg.JwksPrivateKey, cfg.JwksKeyID, keyringOption(ring))
	jwks, err := users.JWKS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := jwks["keys"].([]any)
	if len(keys) != 2 {
		t.Fatalf("JWKS should publish active and next keys: %v", jwks)
	}

	router := gin.New()
	router.GET("/guarded", installationAPIKey(cfg), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	for key, want := range map[string]int{
		"active-installation-key":   http.StatusNoContent,
		"previous-installation-key": http.StatusNoContent,
		"unknown-installation-key":  http.StatusUnauthorized,
		"":                          http.StatusUnauthorized,
	} {
		req := httptest.NewRequest(http.MethodGet, "/guarded", nil)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("key %q: got %d want %d", key, rec.Code, want)
		}
	}
}
