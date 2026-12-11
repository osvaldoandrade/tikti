package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// tlsIdP is a minimal OpenID Provider served over TLS: discovery, JWKS and
// a token endpoint that enforces PKCE and the client secret.
type tlsIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	nonce  string
	pkce   string
	email  string
}

func newTLSIdP(t *testing.T) *tlsIdP {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp := &tlsIdP{key: key, email: "alice@acme.com"}
	mux := http.NewServeMux()
	idp.server = httptest.NewTLSServer(mux)
	t.Cleanup(idp.server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		base := idp.server.URL
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "idp-1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		idp.mu.Lock()
		defer idp.mu.Unlock()
		digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "good-code" || r.PostForm.Get("client_secret") != "idp-secret" ||
			base64.RawURLEncoding.EncodeToString(digest[:]) != idp.pkce {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": idp.server.URL, "aud": "tikti-client", "sub": "idp-user-1", "email": idp.email, "email_verified": true,
			"nonce": idp.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		})
		token.Header["kid"] = "idp-1"
		signed, _ := token.SignedString(key)
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "token_type": "Bearer"})
	})
	return idp
}

// oidcFlowUsers is the real UserService plus a fixed administrator token,
// so the admin route can be exercised without minting RS256 tokens.
type oidcFlowUsers struct {
	services.UserService
	issuer oidc.SessionIssuer
}

func (u oidcFlowUsers) IssueIDTokenWithAMR(user *domain.User, amr []string, privilege string) (string, int, error) {
	return u.issuer.IssueIDTokenWithAMR(user, amr, privilege)
}

func (u oidcFlowUsers) ValidateAccessToken(_ context.Context, token, _, _ string) (jwt.MapClaims, error) {
	if token == "writer" {
		return jwt.MapClaims{"sub": "admin-1", "tid": "acme", "scope": "code-admin:identity:write"}, nil
	}
	return nil, domain.ErrInvalidToken
}

// TestOIDCFederatedLoginOverHTTP drives login → IdP → callback through the
// composition root with the real UserService and Redis user repository.
func TestOIDCFederatedLoginOverHTTP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	idp := newTLSIdP(t)
	cfg := &config.Config{ApiKey: "server-key", JwtSecret: strings.Repeat("j", 32), IssuerBaseURL: "https://tikti.example", DefaultAudience: "tikti"}
	cfg.IAM.OIDC = config.OIDCConfig{Enabled: true, EncryptionKey: strings.Repeat("o", 32)}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	userRepo := repository.NewRedisRepo(client)
	real := services.NewUserService(userRepo, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, "", "")
	issuer, ok := real.(oidc.SessionIssuer)
	if !ok {
		t.Fatal("user service is not a session issuer")
	}
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, userRepo: userRepo, users: oidcFlowUsers{UserService: real, issuer: issuer},
		audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.5" }, oidcHTTP: idp.server.Client(),
	}); err != nil {
		t.Fatal(err)
	}
	call := func(method, target string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	admin := map[string]string{"X-API-Key": "server-key", "Authorization": "Bearer writer", "Content-Type": "application/json"}
	configure, _ := json.Marshal(map[string]any{"issuer": idp.server.URL, "clientId": "tikti-client", "clientSecret": "idp-secret", "allowedDomains": []string{"acme.com"}})
	if rec := call(http.MethodPut, "/v1/admin/tenants/acme/oidc/idp", configure, admin); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "idp-secret") {
		t.Fatalf("configure: %d %s", rec.Code, rec.Body)
	}

	login := func() url.Values {
		t.Helper()
		rec := call(http.MethodGet, "/oidc/acme/login?returnTo=/dashboard", nil, nil)
		location, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusFound || err != nil || !strings.HasPrefix(location.String(), idp.server.URL+"/authorize?") {
			t.Fatalf("login redirect: %d %s", rec.Code, rec.Header().Get("Location"))
		}
		q := location.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "https://tikti.example/oidc/acme/callback" || q.Get("client_id") != "tikti-client" {
			t.Fatalf("authorization request: %v", q)
		}
		idp.mu.Lock()
		idp.nonce, idp.pkce = q.Get("nonce"), q.Get("code_challenge")
		idp.mu.Unlock()
		return q
	}

	q := login()
	callback := "/oidc/acme/callback?code=good-code&state=" + url.QueryEscape(q.Get("state"))
	rec := call(http.MethodGet, callback, nil, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("callback: %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.IAM.OIDC.CookieName {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie: %+v", cookie)
	}
	claims, err := real.ValidateIDToken(t.Context(), cookie.Value, cfg.IssuerBaseURL, cfg.DefaultAudience)
	if err != nil {
		t.Fatalf("issued idToken does not validate: %v", err)
	}
	amr, _ := claims["amr"].([]any)
	if !slices.Contains(amr, any("oidc")) || !slices.Contains(amr, any("fed")) {
		t.Fatalf("amr: %v", claims["amr"])
	}
	user, err := userRepo.(repository.UserIDRepository).FindByID(t.Context(), claims["sub"].(string))
	if err != nil || user == nil || user.Email != "alice@acme.com" || user.CompanyId == nil || *user.CompanyId != "acme" || user.AuthSource != domain.AuthSourceSAML {
		t.Fatalf("federated principal: %+v %v", user, err)
	}

	// The state is single use.
	if rec := call(http.MethodGet, callback, nil, nil); rec.Code < 400 {
		t.Fatalf("state replay accepted: %d", rec.Code)
	}
	// A wrong code fails at the IdP token endpoint.
	q = login()
	if rec := call(http.MethodGet, "/oidc/acme/callback?code=bad&state="+url.QueryEscape(q.Get("state")), nil, nil); rec.Code < 400 {
		t.Fatalf("bad code accepted: %d", rec.Code)
	}
	// An e-mail outside the allowed domains is refused.
	idp.mu.Lock()
	idp.email = "mallory@evil.example"
	idp.mu.Unlock()
	q = login()
	if rec := call(http.MethodGet, "/oidc/acme/callback?code=good-code&state="+url.QueryEscape(q.Get("state")), nil, nil); rec.Code < 400 {
		t.Fatalf("foreign domain accepted: %d", rec.Code)
	}
}
