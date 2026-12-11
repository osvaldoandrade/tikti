package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/apikey"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type stubClientCatalog struct {
	services.ClientService
	clients map[string]*domain.Client
}

func (s stubClientCatalog) GetClient(_ context.Context, tenantID, id string) (*domain.Client, error) {
	if client, ok := s.clients[tenantID+"/"+id]; ok {
		return client, nil
	}
	return nil, domain.ErrNotFound
}

type scopedAdminTokens struct {
	services.UserService
	claims map[string]jwt.MapClaims
}

func (s scopedAdminTokens) ValidateAccessToken(_ context.Context, token, _, _ string) (jwt.MapClaims, error) {
	if claims, ok := s.claims[token]; ok {
		return claims, nil
	}
	return nil, domain.ErrInvalidToken
}

func testRSAKeyPEM(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), key
}

func newAPIKeyRouter(t *testing.T) (*gin.Engine, *rsa.PrivateKey) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	keyPEM, key := testRSAKeyPEM(t)
	cfg := &config.Config{
		ApiKey: "server-key", IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti",
		JwksPrivateKey: keyPEM, JwksKeyID: "k1",
	}
	cfg.IAM.APIKeys.Enabled = true
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	router := gin.New()
	err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client,
		clients: stubClientCatalog{clients: map[string]*domain.Client{
			"acme/orders-api": {Id: "orders-api", TenantId: "acme", Status: domain.ClientStatusActive, AllowedGrantTypes: []string{"client_credentials"}, DefaultScopes: []string{"orders:read", "orders:write"}},
			"acme/tikti":      {Id: "tikti", TenantId: "acme", Status: domain.ClientStatusActive, AllowedGrantTypes: []string{"client_credentials"}, DefaultScopes: []string{"code-admin:identity:write"}},
		}},
		users: scopedAdminTokens{claims: map[string]jwt.MapClaims{
			"writer": {"sub": "alice", "tid": "acme", "scope": "code-admin:identity:write"},
			"reader": {"sub": "bob", "tid": "acme", "scope": "code-admin:identity:read"},
			"other":  {"sub": "eve", "tid": "globex", "scope": "code-admin:identity:write"},
		}},
		audit:    audit.Discard,
		clientIP: func(c *gin.Context) string { return "198.51.100.7" },
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, key
}

func adminCall(router *gin.Engine, method, path, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", "server-key")
	req.Header.Set("Authorization", "Bearer "+bearer)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func tokenCall(router *gin.Engine, form url.Values, basicID, basicSecret, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/oauth2/token"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		req.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestPartnerAPIKeyEndToEnd(t *testing.T) {
	router, signingKey := newAPIKeyRouter(t)
	const base = "/v1/admin/tenants/acme/api-keys"

	if rec := adminCall(router, http.MethodPost, base, "reader", `{"name":"p","audience":"orders-api","scopes":["orders:read"],"ttlDays":30}`); rec.Code != http.StatusForbidden {
		t.Fatalf("read scope created a key: %d", rec.Code)
	}
	if rec := adminCall(router, http.MethodPost, base, "other", `{"name":"p","audience":"orders-api","scopes":["orders:read"],"ttlDays":30}`); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant admin created a key: %d", rec.Code)
	}
	if rec := adminCall(router, http.MethodPost, base, "writer", `{"name":"p","audience":"tikti","scopes":["code-admin:identity:write"],"ttlDays":30}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("admin audience accepted: %d %s", rec.Code, rec.Body)
	}

	rec := adminCall(router, http.MethodPost, base, "writer", `{"name":"Partner A","audience":"orders-api","scopes":["orders:read","orders:write"],"ttlDays":30}`)
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created apikey.IssuedSecret
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.CreatedBy != "alice" {
		t.Fatalf("actor not recorded: %+v", created)
	}

	if rec := adminCall(router, http.MethodGet, base, "reader", ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "hash") || strings.Contains(rec.Body.String(), "credential") {
		t.Fatalf("list leaks verifiers or fails: %d %s", rec.Code, rec.Body)
	}

	// Basic authentication, down-scoped.
	rec = tokenCall(router, url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}, created.ID, created.Credential, "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	claims, err := utils.ValidateRS256(body.AccessToken, &signingKey.PublicKey, "https://issuer.example", "orders-api")
	if err != nil {
		t.Fatalf("token does not verify with JWKS key: %v", err)
	}
	if claims["sub"] != "apikey:"+created.ID || claims["tid"] != "acme" || claims["scope"] != "orders:read" || claims["token_use"] != "partner" {
		t.Fatalf("unexpected claims %v", claims)
	}
	if _, err := utils.ValidateRS256(body.AccessToken, &signingKey.PublicKey, "https://issuer.example", "tikti"); err == nil {
		t.Fatal("partner token accepted for the administrative audience")
	}

	// Form authentication.
	if rec := tokenCall(router, url.Values{"grant_type": {"client_credentials"}, "client_id": {created.ID}, "client_secret": {created.Credential}}, "", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("form auth: %d %s", rec.Code, rec.Body)
	}
	// Protocol rejections.
	if rec := tokenCall(router, url.Values{"grant_type": {"client_credentials"}}, created.ID, created.Credential, "?client_secret=x"); rec.Code != http.StatusBadRequest {
		t.Fatalf("query credentials accepted: %d", rec.Code)
	}
	if rec := tokenCall(router, url.Values{"grant_type": {"password"}}, created.ID, created.Credential, ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unsupported_grant_type") {
		t.Fatalf("grant type: %d %s", rec.Code, rec.Body)
	}
	if rec := tokenCall(router, url.Values{"grant_type": {"client_credentials"}, "client_secret": {created.Credential}}, created.ID, created.Credential, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("double client authentication accepted: %d", rec.Code)
	}
	if rec := tokenCall(router, url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:delete"}}, created.ID, created.Credential, ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
		t.Fatalf("scope escalation: %d %s", rec.Code, rec.Body)
	}

	// Rotate: both credentials work during overlap.
	rec = adminCall(router, http.MethodPost, base+"/"+created.ID+"/rotate", "writer", `{"overlapSeconds":3600}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	var rotated apikey.IssuedSecret
	_ = json.Unmarshal(rec.Body.Bytes(), &rotated)
	for _, credential := range []string{created.Credential, rotated.Credential} {
		if rec := tokenCall(router, url.Values{"grant_type": {"client_credentials"}}, created.ID, credential, ""); rec.Code != http.StatusOK {
			t.Fatalf("credential rejected during overlap: %d", rec.Code)
		}
	}

	// Revoke: immediate 401 with the generic body.
	if rec := adminCall(router, http.MethodDelete, base+"/"+created.ID, "writer", ""); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	rec = tokenCall(router, url.Values{"grant_type": {"client_credentials"}}, created.ID, rotated.Credential, "")
	if rec.Code != http.StatusUnauthorized || strings.TrimSpace(rec.Body.String()) != `{"error":"invalid_client"}` {
		t.Fatalf("revoked key: %d %s", rec.Code, rec.Body)
	}
}
