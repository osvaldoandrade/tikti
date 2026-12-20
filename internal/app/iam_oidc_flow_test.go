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
	hd     string
	sub    string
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
		subject := idp.sub
		if subject == "" {
			subject = "idp-user-1"
		}
		claims := jwt.MapClaims{
			"iss": idp.server.URL, "aud": "tikti-client", "sub": subject, "email": idp.email, "email_verified": true,
			"nonce": idp.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		}
		if idp.hd != "" {
			claims["hd"] = idp.hd
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "idp-1"
		signed, _ := token.SignedString(key)
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "token_type": "Bearer"})
	})
	return idp
}

// realUserPorts is the set of ports the composition root takes from the
// concrete user service.
type realUserPorts interface {
	services.UserService
	services.AccountCodes
	services.PasswordReauthenticator
	oidc.SessionIssuer
	fullSessionIssuer
}

// oidcFlowUsers is the real UserService plus a fixed administrator token,
// so the admin route can be exercised without minting RS256 tokens.
type oidcFlowUsers struct {
	services.UserService
	issuer oidc.SessionIssuer
	real   realUserPorts
}

func newOIDCFlowUsers(t *testing.T, real services.UserService) oidcFlowUsers {
	t.Helper()
	ports, ok := real.(realUserPorts)
	if !ok {
		t.Fatal("the user service lacks a composition port")
	}
	return oidcFlowUsers{UserService: real, issuer: ports, real: ports}
}

func (u oidcFlowUsers) IssueIDTokenWithAMR(user *domain.User, amr []string, privilege string) (string, int, error) {
	return u.issuer.IssueIDTokenWithAMR(user, amr, privilege)
}
func (u oidcFlowUsers) FindAccountByID(ctx context.Context, id string) (*domain.User, error) {
	return u.real.FindAccountByID(ctx, id)
}
func (u oidcFlowUsers) FindRecoverableAccount(ctx context.Context, email string) (*domain.User, error) {
	return u.real.FindRecoverableAccount(ctx, email)
}
func (u oidcFlowUsers) IssueAccountCode(ctx context.Context, user *domain.User, purpose string) (string, time.Time, error) {
	return u.real.IssueAccountCode(ctx, user, purpose)
}
func (u oidcFlowUsers) PeekAccountCode(ctx context.Context, code, purpose string) (*domain.User, error) {
	return u.real.PeekAccountCode(ctx, code, purpose)
}
func (u oidcFlowUsers) RejectAccountCode(ctx context.Context, code, purpose string) error {
	return u.real.RejectAccountCode(ctx, code, purpose)
}
func (u oidcFlowUsers) ConsumeAccountCode(ctx context.Context, code, purpose string) (*domain.User, error) {
	return u.real.ConsumeAccountCode(ctx, code, purpose)
}
func (u oidcFlowUsers) CheckRecoveredPassword(ctx context.Context, user *domain.User, password string) error {
	return u.real.CheckRecoveredPassword(ctx, user, password)
}
func (u oidcFlowUsers) SetRecoveredPassword(ctx context.Context, user *domain.User, password string) (*domain.User, error) {
	return u.real.SetRecoveredPassword(ctx, user, password)
}
func (u oidcFlowUsers) ReauthenticatePassword(ctx context.Context, user *domain.User, password string) error {
	return u.real.ReauthenticatePassword(ctx, user, password)
}
func (u oidcFlowUsers) IssueMFASession(ctx context.Context, id string, version int, amr []string) (*domain.SignInResp, error) {
	return u.real.IssueMFASession(ctx, id, version, amr)
}

// bindingCookie returns the browser-binding cookie a login set.
func bindingCookie(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidc.BindingCookie {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
				t.Fatalf("binding cookie attributes: %+v", c)
			}
			return c.Name + "=" + c.Value
		}
	}
	t.Fatalf("login did not bind the browser: %v", rec.Result().Cookies())
	return ""
}

func (u oidcFlowUsers) ValidateAccessToken(_ context.Context, token, _, _ string) (jwt.MapClaims, error) {
	switch token {
	case "writer":
		return jwt.MapClaims{"sub": "admin-1", "tid": "acme", "scope": "code-admin:identity:write"}, nil
	case "reader":
		return jwt.MapClaims{"sub": "admin-2", "tid": "acme", "scope": "code-admin:identity:read"}, nil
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
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, userRepo: userRepo, userByID: userRepo.(repository.UserIDRepository), users: newOIDCFlowUsers(t, real),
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

	browser := ""
	login := func() url.Values {
		t.Helper()
		rec := call(http.MethodGet, "/oidc/acme/login?returnTo=/dashboard", nil, nil)
		browser = bindingCookie(t, rec)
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
	// The callback is refused in a browser that did not start the login.
	if rec := call(http.MethodGet, callback, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("callback without the binding cookie: %d", rec.Code)
	}
	q = login()
	callback = "/oidc/acme/callback?code=good-code&state=" + url.QueryEscape(q.Get("state"))
	rec := call(http.MethodGet, callback, nil, map[string]string{"Cookie": browser})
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
	if rec := call(http.MethodGet, callback, nil, map[string]string{"Cookie": browser}); rec.Code < 400 {
		t.Fatalf("state replay accepted: %d", rec.Code)
	}
	// A wrong code fails at the IdP token endpoint.
	q = login()
	if rec := call(http.MethodGet, "/oidc/acme/callback?code=bad&state="+url.QueryEscape(q.Get("state")), nil, map[string]string{"Cookie": browser}); rec.Code < 400 {
		t.Fatalf("bad code accepted: %d", rec.Code)
	}
	// An e-mail outside the allowed domains is refused.
	idp.mu.Lock()
	idp.email = "mallory@evil.example"
	idp.mu.Unlock()
	q = login()
	if rec := call(http.MethodGet, "/oidc/acme/callback?code=good-code&state="+url.QueryEscape(q.Get("state")), nil, map[string]string{"Cookie": browser}); rec.Code < 400 {
		t.Fatalf("foreign domain accepted: %d", rec.Code)
	}
	// The IAM-08 provider is reachable only through its own routes.
	if rec := call(http.MethodGet, "/federation/acme/default/login?response=code", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("IAM-08 provider through /federation: %d", rec.Code)
	}
	if rec := call(http.MethodGet, "/oidc/ACME:x/login", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("non-canonical tenant path: %d", rec.Code)
	}
	// Tikti's own origin can never receive federation credentials.
	own := &config.Config{IssuerBaseURL: "https://tikti.example"}
	own.IAM.OIDC = config.OIDCConfig{Enabled: true, EncryptionKey: strings.Repeat("o", 32), AllowedReturnOrigins: []string{"https://tikti.example/"}}
	if err := own.ValidateIAM(); err == nil || !strings.Contains(err.Error(), "own origin") {
		t.Fatalf("Tikti's origin accepted as a return origin: %v", err)
	}
}
