package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/apikey"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func introspectCall(router *gin.Engine, clientID, secret, token string) (int, map[string]any) {
	form := url.Values{"token": {token}}
	req := httptest.NewRequest(http.MethodPost, "/v1/oauth2/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestDiscoveryAndIntrospectionWithPartnerKeys(t *testing.T) {
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{ApiKey: "server-key", IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	cfg.IAM.APIKeys.Enabled = true
	cfg.IAM.Introspection.Enabled = true
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	rsSecret, _ := bcrypt.GenerateFromPassword([]byte("orders-rs-secret"), bcrypt.MinCost)
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.20" },
		clients: stubClientCatalog{clients: map[string]*domain.Client{
			"acme/orders-api":  {Id: "orders-api", TenantId: "acme", Status: domain.ClientStatusActive, SecretHash: string(rsSecret), AllowedGrantTypes: []string{"client_credentials"}, DefaultScopes: []string{"orders:read"}},
			"acme/billing-api": {Id: "billing-api", TenantId: "acme", Status: domain.ClientStatusActive, SecretHash: string(rsSecret), AllowedGrantTypes: []string{"client_credentials"}, DefaultScopes: []string{"billing:read"}},
		}},
		users: scopedAdminTokens{claims: map[string]jwt.MapClaims{"writer": {"sub": "alice", "tid": "acme", "scope": "code-admin:identity:write"}}},
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var discovery map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &discovery)
	if rec.Code != http.StatusOK || discovery["issuer"] != "https://issuer.example" || discovery["introspection_endpoint"] != "https://issuer.example/v1/oauth2/introspect" || discovery["token_endpoint"] == nil {
		t.Fatalf("discovery: %d %v", rec.Code, discovery)
	}

	created := adminCall(router, http.MethodPost, "/v1/admin/tenants/acme/api-keys", "writer", `{"name":"p","audience":"orders-api","scopes":["orders:read"],"ttlDays":1}`)
	var key apikey.IssuedSecret
	_ = json.Unmarshal(created.Body.Bytes(), &key)
	tokenRec := tokenCall(router, url.Values{"grant_type": {"client_credentials"}}, key.ID, key.Credential, "")
	var token struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokenRec.Body.Bytes(), &token)

	if code, body := introspectCall(router, "orders-api@acme", "orders-rs-secret", token.AccessToken); code != http.StatusOK || body["active"] != true || body["sub"] != "apikey:"+key.ID || body["scope"] != "orders:read" {
		t.Fatalf("active partner token: %d %v", code, body)
	}
	if code, body := introspectCall(router, "billing-api@acme", "orders-rs-secret", token.AccessToken); code != http.StatusOK || body["active"] != false {
		t.Fatalf("another resource server could introspect the token: %v", body)
	}
	if code, _ := introspectCall(router, "orders-api@acme", "wrong", token.AccessToken); code != http.StatusUnauthorized {
		t.Fatalf("bad client secret: %d", code)
	}
	if code, _ := introspectCall(router, "orders-api@globex", "orders-rs-secret", token.AccessToken); code != http.StatusUnauthorized {
		t.Fatalf("client of another tenant: %d", code)
	}
	if code, body := introspectCall(router, "orders-api@acme", "orders-rs-secret", "garbage"); code != http.StatusOK || body["active"] != false {
		t.Fatalf("garbage token: %v", body)
	}
	adminCall(router, http.MethodDelete, "/v1/admin/tenants/acme/api-keys/"+key.ID, "writer", "")
	if _, body := introspectCall(router, "orders-api@acme", "orders-rs-secret", token.AccessToken); body["active"] != false {
		t.Fatalf("revoked partner key still active: %v", body)
	}
}

func TestOIDCRoutesAreWiredWhenEnabled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{ApiKey: "server-key", IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti"}
	cfg.IAM.OIDC = config.OIDCConfig{Enabled: true, EncryptionKey: strings.Repeat("o", 32)}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	router := gin.New()
	userService := scopedAdminTokens{claims: map[string]jwt.MapClaims{"reader": {"sub": "bob", "tid": "acme", "scope": "code-admin:identity:read"}}}
	err := setupIAMFeatures(router, cfg, iamDependencies{redis: client, userRepo: nil, users: userService, audit: audit.Discard, clientIP: func(*gin.Context) string { return "x" }})
	if err == nil || !strings.Contains(err.Error(), "oidc") {
		t.Fatalf("OIDC must refuse to start without a session issuer and user repository: %v", err)
	}
}
