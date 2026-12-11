package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func newGitHubStub(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code") != "gh-code" || r.PostForm.Get("client_secret") != "gh-secret" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-token"})
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "login": "alice-gh"})
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "alice@gh.example", "primary": true, "verified": true}})
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestSocialLoginOverHTTP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	idp := newTLSIdP(t)
	github := newGitHubStub(t)
	cfg := &config.Config{ApiKey: "server-key", JwtSecret: strings.Repeat("j", 32), IssuerBaseURL: "https://tikti.example", DefaultAudience: "tikti"}
	cfg.IAM.OIDC = config.OIDCConfig{Enabled: true, EncryptionKey: strings.Repeat("o", 32)}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	userRepo := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("alice pass phrase"), bcrypt.MinCost)
	if err := userRepo.CreateUser(t.Context(), &domain.User{Id: "u-alice", Email: "alice@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}); err != nil {
		t.Fatal(err)
	}
	real := services.NewUserService(userRepo, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, "", "")
	issuer := real.(oidc.SessionIssuer)
	presets := oidc.DefaultPresets()
	google := presets[oidc.PresetGoogle]
	google.Issuer = idp.server.URL
	presets[oidc.PresetGoogle] = google
	gh := presets[oidc.PresetGitHub]
	gh.AuthorizeURL, gh.TokenURL, gh.ProfileURL, gh.EmailsURL = github.URL+"/login/oauth/authorize", github.URL+"/login/oauth/access_token", github.URL+"/user", github.URL+"/user/emails"
	presets[oidc.PresetGitHub] = gh
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, userRepo: userRepo, userByID: userRepo.(repository.UserIDRepository),
		users: socialUsers{oidcFlowUsers: oidcFlowUsers{UserService: real, issuer: issuer}, codes: real.(services.AccountCodes), sessions: real.(fullSessionIssuer)},
		audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.5" }, oidcHTTP: idp.server.Client(), oidcPresets: presets,
	}); err != nil {
		t.Fatal(err)
	}
	// One TLS client trusts both test servers' certificates.
	call := func(method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, target, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	admin := map[string]string{"X-API-Key": "server-key", "Authorization": "Bearer writer"}
	for provider, body := range map[string]map[string]any{
		"google": {"preset": "google", "clientId": "tikti-client", "clientSecret": "idp-secret", "signup": "open"},
		"github": {"preset": "github", "clientId": "gh-client", "clientSecret": "gh-secret", "signup": "existing"},
	} {
		if rec := call(http.MethodPut, "/v1/admin/tenants/acme/identity-providers/"+provider, body, admin); rec.Code != http.StatusOK {
			t.Fatalf("configure %s: %d %s", provider, rec.Code, rec.Body)
		}
	}
	if rec := call(http.MethodGet, "/v1/admin/tenants/acme/identity-providers", nil, admin); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"providerId":"github"`) || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	// Google, open signup, delivered to an SPA through a PKCE-bound login code.
	verifier := strings.Repeat("v", 50)
	digest := sha256.Sum256([]byte(verifier))
	rec := call(http.MethodGet, "/federation/acme/google/login?response=code&returnTo=/done&code_challenge="+base64.RawURLEncoding.EncodeToString(digest[:]), nil, nil)
	location, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || location.Query().Get("redirect_uri") != "https://tikti.example/federation/acme/google/callback" {
		t.Fatalf("google login: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	idp.mu.Lock()
	idp.nonce, idp.pkce = location.Query().Get("nonce"), location.Query().Get("code_challenge")
	idp.mu.Unlock()
	rec = call(http.MethodGet, "/federation/acme/google/callback?code=good-code&state="+url.QueryEscape(location.Query().Get("state")), nil, nil)
	back, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || back.Path != "/done" || back.Query().Get("login_code") == "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("google callback: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = call(http.MethodPost, "/v1/accounts/federated/token", map[string]string{"loginCode": back.Query().Get("login_code"), "codeVerifier": verifier}, nil)
	var tokens oidc.SessionTokens
	_ = json.Unmarshal(rec.Body.Bytes(), &tokens)
	claims, err := real.ValidateIDToken(t.Context(), tokens.IDToken, cfg.IssuerBaseURL, cfg.DefaultAudience)
	if rec.Code != http.StatusOK || err != nil {
		t.Fatalf("redeem: %d %s %v", rec.Code, rec.Body, err)
	}
	if amr, _ := claims["amr"].([]any); !slices.Contains(amr, any("google")) {
		t.Fatalf("amr: %v", claims["amr"])
	}

	// GitHub with signup=existing refuses an unknown identity...
	githubLogin := func() *httptest.ResponseRecorder {
		rec := call(http.MethodGet, "/federation/acme/github/login", nil, nil)
		location, _ := url.Parse(rec.Header().Get("Location"))
		return call(http.MethodGet, "/federation/acme/github/callback?code=gh-code&state="+url.QueryEscape(location.Query().Get("state")), nil, nil)
	}
	if rec := githubLogin(); rec.Code != http.StatusUnauthorized {
		t.Fatalf("existing-only signup admitted a stranger: %d %s", rec.Code, rec.Body)
	}
	// ...until alice, with a verified e-mail, links it to her password account.
	session, err := real.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "alice pass phrase"})
	if err != nil {
		t.Fatal(err)
	}
	link := map[string]string{"idToken": session.IdToken, "tenantId": "acme", "provider": "github", "returnTo": "/settings"}
	if rec := call(http.MethodPost, "/v1/accounts/identities/link", link, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("unverified e-mail linked: %d %s", rec.Code, rec.Body)
	}
	_ = recovery.NewRedisVerificationStore(client).Put(t.Context(), "u-alice", recovery.Verification{Email: "alice@example.com", VerifiedAt: time.Now()})
	rec = call(http.MethodPost, "/v1/accounts/identities/link", link, nil)
	var begin map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)
	authorize, _ := url.Parse(begin["authorizationUrl"])
	if rec.Code != http.StatusOK || !strings.HasPrefix(begin["authorizationUrl"], github.URL) {
		t.Fatalf("begin link: %d %s", rec.Code, rec.Body)
	}
	rec = call(http.MethodGet, "/federation/acme/github/callback?code=gh-code&state="+url.QueryEscape(authorize.Query().Get("state")), nil, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/settings?linked=github" {
		t.Fatalf("link callback: %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	// Now GitHub signs alice in.
	rec = githubLogin()
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cfg.IAM.OIDC.CookieName {
			cookie = c
		}
	}
	if rec.Code != http.StatusFound || cookie == nil {
		t.Fatalf("linked login: %d %s", rec.Code, rec.Body)
	}
	claims, err = real.ValidateIDToken(t.Context(), cookie.Value, cfg.IssuerBaseURL, cfg.DefaultAudience)
	if err != nil || claims["sub"] != "u-alice" {
		t.Fatalf("linked login must sign in the password account: %v %v", claims, err)
	}
	if rec := call(http.MethodPost, "/v1/accounts/identities/list", map[string]string{"idToken": session.IdToken}, nil); !strings.Contains(rec.Body.String(), `"provider":"github"`) {
		t.Fatalf("list links: %s", rec.Body)
	}
}

// socialUsers exposes the real service's account and session ports next to
// the fixed administrator token of oidcFlowUsers.
type socialUsers struct {
	oidcFlowUsers
	codes    services.AccountCodes
	sessions fullSessionIssuer
}

func (u socialUsers) FindAccountByID(ctx context.Context, id string) (*domain.User, error) {
	return u.codes.FindAccountByID(ctx, id)
}
func (u socialUsers) FindRecoverableAccount(ctx context.Context, email string) (*domain.User, error) {
	return u.codes.FindRecoverableAccount(ctx, email)
}
func (u socialUsers) IssueAccountCode(ctx context.Context, user *domain.User, purpose string) (string, time.Time, error) {
	return u.codes.IssueAccountCode(ctx, user, purpose)
}
func (u socialUsers) ConsumeAccountCode(ctx context.Context, code, purpose string) (*domain.User, error) {
	return u.codes.ConsumeAccountCode(ctx, code, purpose)
}
func (u socialUsers) SetRecoveredPassword(ctx context.Context, user *domain.User, password string) (*domain.User, error) {
	return u.codes.SetRecoveredPassword(ctx, user, password)
}
func (u socialUsers) IssueMFASession(ctx context.Context, id string, version int, amr []string) (*domain.SignInResp, error) {
	return u.sessions.IssueMFASession(ctx, id, version, amr)
}
