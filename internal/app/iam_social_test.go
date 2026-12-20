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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// newGitHubStub serves GitHub's OAuth2 token endpoint and REST API over TLS.
// The authenticated user id is settable so several identities can be used.
func newGitHubStub(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	userID := &atomic.Int64{}
	userID.Store(7)
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code") != "gh-code" || r.PostForm.Get("client_secret") != "gh-secret" || r.PostForm.Get("code_verifier") == "" {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-token", "token_type": "bearer"})
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": userID.Load(), "login": "gh-user"})
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "someone@gh.example", "primary": true, "verified": true}})
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return server, userID
}

type captureSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *captureSink) Record(_ context.Context, e audit.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}

func (c *captureSink) json() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, _ := json.Marshal(c.events)
	return string(raw)
}

type socialHTTP struct {
	t         *testing.T
	router    *gin.Engine
	cfg       *config.Config
	real      services.UserService
	users     repository.UserRepository
	tenants   repository.TenantRepository
	idp       *tlsIdP
	github    *httptest.Server
	ghUser    *atomic.Int64
	publisher *capturePublisher
	recovery  *recovery.Service
	sink      *captureSink
	verified  recovery.VerificationStore
	client    *redis.Client
}

func newSocialHTTP(t *testing.T) *socialHTTP {
	t.Helper()
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	f := &socialHTTP{t: t, idp: newTLSIdP(t), publisher: &capturePublisher{}, sink: &captureSink{}}
	f.github, f.ghUser = newGitHubStub(t)
	cfg := &config.Config{ApiKey: "server-key", JwtSecret: strings.Repeat("j", 32), IssuerBaseURL: "https://tikti.example", DefaultAudience: "tikti",
		JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	cfg.IAM.OIDC = config.OIDCConfig{Enabled: true, EncryptionKey: strings.Repeat("o", 32), AllowedReturnOrigins: []string{"https://app.example"}}
	cfg.IAM.MFA = config.MFAConfig{Enabled: true, EncryptionKey: strings.Repeat("e", 32), RequiredForAdmins: true}
	cfg.IAM.Credentials.Enabled = true
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "identity-notifications"}
	cfg.IAM.AccountRecovery = config.AccountRecoveryConfig{Enabled: true, ResetURL: "https://app.example/reset", VerifyEmailURL: "https://app.example/verify"}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	f.cfg = cfg
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f.client = client
	f.users = repository.NewRedisRepo(client)
	f.tenants = repository.NewTenantRepo(client)
	for _, tenant := range []domain.Tenant{{Id: "acme", Slug: "acme", Name: "Acme", Status: domain.TenantStatusActive}, {Id: "globex", Slug: "globex", Name: "Globex", Status: domain.TenantStatusActive}} {
		if err := f.tenants.Create(t.Context(), &tenant); err != nil {
			t.Fatal(err)
		}
	}
	acme := "acme"
	hash, _ := bcrypt.GenerateFromPassword([]byte("alice pass phrase"), bcrypt.MinCost)
	for _, u := range []*domain.User{
		{Id: "u-alice", Email: "alice@example.com", Role: domain.RoleCompanyEmployee},
		{Id: "u-bob", Email: "bob@example.com", Role: domain.RoleCompanyEmployee},
		{Id: "u-carol", Email: "carol@example.com", Role: domain.RoleCompanyEmployee},
	} {
		u.Password, u.Status, u.AuthSource, u.CompanyId = string(hash), domain.UserStatusActive, domain.AuthSourcePassword, &acme
		if err := f.users.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	features, err := newCredentialFeatures(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	gate := &lazyMFAGate{}
	options := append([]services.UserServiceOption{mfaGateOption(cfg, gate)}, credentialUserOptions(features)...)
	f.real = services.NewUserService(f.users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, options...)
	presets := oidc.DefaultPresets()
	google := presets[oidc.PresetGoogle]
	google.Issuer = f.idp.server.URL
	presets[oidc.PresetGoogle] = google
	gh := presets[oidc.PresetGitHub]
	gh.AuthorizeURL, gh.TokenURL, gh.ProfileURL, gh.EmailsURL = f.github.URL+"/login/oauth/authorize", f.github.URL+"/login/oauth/access_token", f.github.URL+"/user", f.github.URL+"/user/emails"
	presets[oidc.PresetGitHub] = gh
	f.router = gin.New()
	f.router.POST("/v1/accounts/signIn", controllers.NewSignInController(f.real, cfg).Handle)
	if err := setupIAMFeatures(f.router, cfg, iamDependencies{
		redis: client, userRepo: f.users, userByID: f.users.(repository.UserIDRepository), users: newOIDCFlowUsers(t, f.real),
		limiter: repository.NewIdentityDirectoryRepository(client), tenants: f.tenants, mfaGate: gate, credentialGuard: credentialGuardOf(features),
		audit: f.sink, clientIP: func(*gin.Context) string { return "203.0.113.5" }, oidcHTTP: f.idp.server.Client(), oidcPresets: presets,
		notifications: f.publisher, recoveryReady: func(svc *recovery.Service) { f.recovery = svc },
	}); err != nil {
		t.Fatal(err)
	}
	f.verified = recovery.NewRedisVerificationStore(client)
	return f
}

func (f *socialHTTP) call(method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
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
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *socialHTTP) admin() map[string]string {
	return map[string]string{"X-API-Key": "server-key", "Authorization": "Bearer writer"}
}

func (f *socialHTTP) signIn(email string) string {
	f.t.Helper()
	session, err := f.real.SignIn(f.t.Context(), domain.SignInReq{Email: email, Password: "alice pass phrase"})
	if err != nil {
		f.t.Fatalf("sign in %s: %v", email, err)
	}
	return session.IdToken
}

// startLogin follows a login redirect and wires the fake IdP. It returns the
// state, the browser-binding cookie and the authorization URL.
func (f *socialHTTP) startLogin(target string) (string, string) {
	f.t.Helper()
	rec := f.call(http.MethodGet, target, nil, nil)
	location, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || err != nil {
		f.t.Fatalf("login %s: %d %s", target, rec.Code, rec.Body)
	}
	// An empty fragment stops the browser from carrying the current URL's
	// fragment to the provider.
	if !strings.HasSuffix(rec.Header().Get("Location"), "#") {
		f.t.Fatalf("provider redirect without an empty fragment: %s", rec.Header().Get("Location"))
	}
	q := location.Query()
	if strings.HasPrefix(location.String(), f.idp.server.URL) {
		f.idp.mu.Lock()
		f.idp.nonce, f.idp.pkce = q.Get("nonce"), q.Get("code_challenge")
		f.idp.mu.Unlock()
	}
	return q.Get("state"), bindingCookie(f.t, rec)
}

func (f *socialHTTP) callback(provider, code, state, cookie string) *httptest.ResponseRecorder {
	headers := map[string]string{}
	if cookie != "" {
		headers["Cookie"] = cookie
	}
	return f.call(http.MethodGet, "/federation/acme/"+provider+"/callback?code="+code+"&state="+url.QueryEscape(state), nil, headers)
}

func fragmentOf(t *testing.T, rec *httptest.ResponseRecorder) (string, url.Values) {
	t.Helper()
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.RawQuery != "" && strings.Contains(location.RawQuery, "code") {
		t.Fatalf("a credential travelled in the query: %s", location)
	}
	values, _ := url.ParseQuery(location.Fragment)
	location.Fragment = ""
	return location.String(), values
}

// link runs the whole linking flow for idToken over HTTP and returns the
// confirmation answer.
func (f *socialHTTP) link(idToken, confirmToken string) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := f.call(http.MethodPost, "/v1/accounts/identities/link", map[string]string{"idToken": idToken, "password": "alice pass phrase", "tenantId": "acme", "provider": "github", "returnTo": "https://app.example/settings"}, nil)
	var begin map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)
	if rec.Code != http.StatusOK || !strings.HasPrefix(begin["authorizationUrl"], f.github.URL) {
		f.t.Fatalf("begin link: %d %s", rec.Code, rec.Body)
	}
	authorize, _ := url.Parse(begin["authorizationUrl"])
	// The provider leg of a link needs no binding cookie: the confirmation
	// binds it to the account.
	rec = f.callback("github", "gh-code", authorize.Query().Get("state"), "")
	target, values := fragmentOf(f.t, rec)
	if rec.Code != http.StatusFound || target != "https://app.example/settings" || values.Get("link_code") == "" || values.Get("provider") != "github" {
		f.t.Fatalf("link callback: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	return f.call(http.MethodPost, "/v1/accounts/identities/link/confirm", map[string]string{"idToken": confirmToken, "linkCode": values.Get("link_code")}, nil)
}

func (f *socialHTTP) githubLogin(returnTo ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	target := "/federation/acme/github/login"
	if len(returnTo) > 0 {
		target += "?returnTo=" + url.QueryEscape(returnTo[0])
	}
	state, cookie := f.startLogin(target)
	return f.callback("github", "gh-code", state, cookie)
}

func sessionCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func amrOf(t *testing.T, f *socialHTTP, idToken string) []string {
	t.Helper()
	claims, err := f.real.ValidateIDToken(t.Context(), idToken, f.cfg.IssuerBaseURL, f.cfg.DefaultAudience)
	if err != nil {
		t.Fatalf("idToken: %v", err)
	}
	var amr []string
	for _, v := range claims["amr"].([]any) {
		amr = append(amr, v.(string))
	}
	slices.Sort(amr)
	return amr
}

func TestSocialLoginOverHTTP(t *testing.T) {
	f := newSocialHTTP(t)
	admin := f.admin()
	for provider, body := range map[string]map[string]any{
		"google": {"preset": "google", "clientId": "tikti-client", "clientSecret": "idp-secret", "signup": "domains", "allowedDomains": []string{"acme.com"}},
		"github": {"preset": "github", "clientId": "gh-client", "clientSecret": "gh-secret"},
	} {
		if rec := f.call(http.MethodPut, "/v1/admin/tenants/acme/identity-providers/"+provider, body, admin); rec.Code != http.StatusOK {
			t.Fatalf("configure %s: %d %s", provider, rec.Code, rec.Body)
		}
	}
	// Admin authorization and validation of the provider routes.
	if rec := f.call(http.MethodPut, "/v1/admin/tenants/acme/identity-providers/gh2", map[string]any{"preset": "github", "clientId": "c", "clientSecret": "s", "signup": "open"}, admin); rec.Code != http.StatusBadRequest {
		t.Fatalf("open signup for a social preset: %d", rec.Code)
	}
	if rec := f.call(http.MethodGet, "/v1/admin/tenants/globex/identity-providers", nil, admin); rec.Code != http.StatusForbidden {
		t.Fatalf("acme admin listed globex providers: %d", rec.Code)
	}
	if rec := f.call(http.MethodPut, "/v1/admin/tenants/acme/identity-providers/gh3", map[string]any{"preset": "github", "clientId": "c", "clientSecret": "s"}, map[string]string{"X-API-Key": "server-key", "Authorization": "Bearer reader"}); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only admin configured a provider: %d", rec.Code)
	}
	if rec := f.call(http.MethodGet, "/v1/admin/tenants/acme/identity-providers", nil, map[string]string{"Authorization": "Bearer writer"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing installation key: %d", rec.Code)
	}
	if rec := f.call(http.MethodGet, "/v1/admin/tenants/acme/identity-providers", nil, admin); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	// The IAM-08 provider is managed only through /oidc/idp.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if rec := f.call(method, "/v1/admin/tenants/acme/identity-providers/default", map[string]any{"issuer": f.idp.server.URL, "clientId": "c", "clientSecret": "s"}, admin); rec.Code != http.StatusNotFound {
			t.Fatalf("%s identity-providers/default: %d", method, rec.Code)
		}
	}
	// A browser that already has the binding cookie gets it renewed.
	first := f.call(http.MethodGet, "/federation/acme/github/login", nil, nil)
	again := f.call(http.MethodGet, "/federation/acme/github/login", nil, map[string]string{"Cookie": bindingCookie(t, first)})
	if bindingCookie(t, again) != bindingCookie(t, first) {
		t.Fatal("the binding secret changed for the same browser")
	}

	// Google Workspace (hd) to an SPA: the login code travels in the
	// fragment and needs the app's PKCE verifier.
	verifier := strings.Repeat("v", 50)
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	f.idp.mu.Lock()
	f.idp.hd = "acme.com"
	f.idp.mu.Unlock()
	state, cookie := f.startLogin("/federation/acme/google/login?response=code&returnTo=" + url.QueryEscape("https://app.example/cb") + "&code_challenge=" + challenge)
	// The provider refusing the login does not consume the state.
	if rec := f.call(http.MethodGet, "/federation/acme/google/callback?error=access_denied&state="+url.QueryEscape(state), nil, map[string]string{"Cookie": cookie}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("IdP error: %d", rec.Code)
	}
	rec := f.callback("google", "good-code", state, cookie)
	target, values := fragmentOf(t, rec)
	if rec.Code != http.StatusFound || target != "https://app.example/cb" || values.Get("login_code") == "" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("google callback: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("callback headers: %v", rec.Header())
	}
	if rec := f.call(http.MethodPost, "/v1/accounts/federated/token", map[string]string{"loginCode": values.Get("login_code")}, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("redeem without the verifier: %d", rec.Code)
	}
	state, cookie = f.startLogin("/federation/acme/google/login?response=code&returnTo=" + url.QueryEscape("https://app.example/cb") + "&code_challenge=" + challenge)
	_, values = fragmentOf(t, f.callback("google", "good-code", state, cookie))
	rec = f.call(http.MethodPost, "/v1/accounts/federated/token", map[string]string{"loginCode": values.Get("login_code"), "codeVerifier": verifier}, nil)
	var tokens oidc.SessionTokens
	_ = json.Unmarshal(rec.Body.Bytes(), &tokens)
	if rec.Code != http.StatusOK || !slices.Contains(amrOf(t, f, tokens.IDToken), "google") {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	}
	// Open redirects, a missing challenge and the IAM-08 provider are refused
	// before any state is written.
	for _, target := range []string{
		"/federation/acme/google/login?response=code&returnTo=%2F%09%2Fevil.example&code_challenge=" + challenge,
		"/federation/acme/google/login?returnTo=%2F%09%2Fevil.example",
		"/federation/acme/google/login?returnTo=https%3A%2F%2Fapp.example%40evil.example%2F",
		"/federation/acme/google/login?response=code&returnTo=" + url.QueryEscape("https://app.example/cb"),
	} {
		if rec := f.call(http.MethodGet, target, nil, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
		}
	}
	// A consumer Google account with a verified acme.com address is refused.
	f.idp.mu.Lock()
	f.idp.hd = ""
	f.idp.mu.Unlock()
	state, cookie = f.startLogin("/federation/acme/google/login")
	if rec := f.callback("google", "good-code", state, cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("consumer account admitted by domains: %d", rec.Code)
	}

	// GitHub, signup=existing by default: a stranger is refused...
	if rec := f.githubLogin(); rec.Code != http.StatusUnauthorized {
		t.Fatalf("existing-only signup admitted a stranger: %d %s", rec.Code, rec.Body)
	}
	// ...until alice links it: password re-entry, verified e-mail, then
	// confirmation with her own session.
	alice := f.signIn("alice@example.com")
	if rec := f.call(http.MethodPost, "/v1/accounts/identities/link", map[string]string{"idToken": alice, "password": "wrong", "tenantId": "acme", "provider": "github"}, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("link without the password: %d %s", rec.Code, rec.Body)
	}
	if rec := f.call(http.MethodPost, "/v1/accounts/identities/link", map[string]string{"idToken": alice, "password": "alice pass phrase", "tenantId": "acme", "provider": "github"}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("unverified e-mail linked: %d %s", rec.Code, rec.Body)
	}
	for _, id := range []string{"u-alice", "u-bob", "u-carol"} {
		u, _ := f.users.(repository.UserIDRepository).FindByID(t.Context(), id)
		_ = f.verified.Put(t.Context(), id, recovery.Verification{Email: u.Email, VerifiedAt: time.Now()})
	}
	bob := f.signIn("bob@example.com")
	if rec := f.link(alice, bob); rec.Code != http.StatusForbidden {
		t.Fatalf("bob confirmed alice's link: %d %s", rec.Code, rec.Body)
	}
	if rec := f.link(alice, alice); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"linked":"github"`) {
		t.Fatalf("confirm link: %d %s", rec.Code, rec.Body)
	}
	if events := f.publisher.take(); len(events) != 1 || events[0].Type != notify.TypeFederationLinked || events[0].UserID != "u-alice" {
		t.Fatalf("link notification: %+v", events)
	}
	// GitHub now signs alice in (cookie mode).
	rec = f.githubLogin()
	session := sessionCookie(rec, f.cfg.IAM.OIDC.CookieName)
	if rec.Code != http.StatusFound || session == nil || rec.Header().Get("Location") != "/" {
		t.Fatalf("linked login: %d %s", rec.Code, rec.Body)
	}
	if amr := amrOf(t, f, session.Value); !slices.Equal(amr, []string{"fed", "github"}) {
		t.Fatalf("linked login amr: %v", amr)
	}
	// A callback in another browser (login CSRF) is refused.
	state, _ = f.startLogin("/federation/acme/github/login")
	if rec := f.callback("github", "gh-code", state, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("callback without the binding cookie: %d", rec.Code)
	}

	// MFA is never skipped, and the session names the federated factor.
	_, start := postJSON(f.router, "/v1/accounts/mfa/totp/enroll", map[string]string{"idToken": alice})
	_, activated := postJSON(f.router, "/v1/accounts/mfa/totp/activate", map[string]string{"idToken": alice, "code": totpNow(t, start["secret"].(string))})
	recoveryCode := activated["recoveryCodes"].([]any)[0].(string)
	// The continuation never goes to a path of Tikti's own origin, where a
	// redirect route could carry the fragment off-site.
	if rec := f.githubLogin(); rec.Code != http.StatusUnauthorized || sessionCookie(rec, f.cfg.IAM.OIDC.CookieName) != nil {
		t.Fatalf("MFA continuation to Tikti's origin: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = f.githubLogin("https://app.example/cb")
	target, values = fragmentOf(t, rec)
	if rec.Code != http.StatusFound || target != "https://app.example/cb" || values.Get("mfaPendingCredential") == "" || values.Get("code") != domain.MFAChallengeRequired || sessionCookie(rec, f.cfg.IAM.OIDC.CookieName) != nil {
		t.Fatalf("MFA redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec, body := postJSON(f.router, "/v1/accounts/mfa/finalize", map[string]string{"mfaPendingCredential": values.Get("mfaPendingCredential"), "method": "recovery_code", "code": recoveryCode})
	if rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %v", rec.Code, body)
	}
	if amr := amrOf(t, f, body["idToken"].(string)); !slices.Equal(amr, []string{"fed", "github", "mfa"}) {
		t.Fatalf("amr after MFA must name the federated factor, not pwd: %v", amr)
	}

	// An administrator who must enrol receives an enrolment ticket under its
	// own name and enrols from it.
	carol := f.signIn("carol@example.com")
	f.ghUser.Store(9)
	if rec := f.link(carol, carol); rec.Code != http.StatusOK {
		t.Fatalf("carol link: %d %s", rec.Code, rec.Body)
	}
	carolUser, _ := f.users.(repository.UserIDRepository).FindByID(t.Context(), "u-carol")
	carolUser.Role = domain.RoleAdmin
	if err := f.users.UpdateUser(t.Context(), carolUser); err != nil {
		t.Fatal(err)
	}
	rec = f.githubLogin("https://app.example/cb")
	_, values = fragmentOf(t, rec)
	ticket := values.Get("mfaEnrollmentTicket")
	if rec.Code != http.StatusFound || ticket == "" || values.Get("code") != domain.MFAChallengeEnrollmentRequired || values.Get("mfaPendingCredential") != "" {
		t.Fatalf("enrolment redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	_, start = postJSON(f.router, "/v1/accounts/mfa/totp/enroll", map[string]string{"mfaEnrollmentTicket": ticket})
	rec, body = postJSON(f.router, "/v1/accounts/mfa/totp/activate", map[string]string{"mfaEnrollmentTicket": ticket, "code": totpNow(t, start["secret"].(string))})
	if rec.Code != http.StatusOK {
		t.Fatalf("activate with ticket: %d %v", rec.Code, body)
	}
	enrolled, _ := body["session"].(map[string]any)
	if enrolled == nil || enrolled["idToken"] == nil {
		t.Fatalf("forced enrolment returned no session: %v", body)
	}
	if amr := amrOf(t, f, enrolled["idToken"].(string)); !slices.Equal(amr, []string{"fed", "github", "mfa", "otp"}) {
		t.Fatalf("amr after forced enrolment: %v", amr)
	}

	// Leaving the tenant ends sign-in through its providers.
	f.ghUser.Store(7)
	aliceUser, _ := f.users.(repository.UserIDRepository).FindByID(t.Context(), "u-alice")
	globex := "globex"
	aliceUser.CompanyId = &globex
	_ = f.users.UpdateUser(t.Context(), aliceUser)
	if rec := f.githubLogin(); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a former member signed in through the tenant: %d", rec.Code)
	}
	acme := "acme"
	aliceUser, _ = f.users.(repository.UserIDRepository).FindByID(t.Context(), "u-alice")
	aliceUser.CompanyId = &acme
	_ = f.users.UpdateUser(t.Context(), aliceUser)

	// Account recovery drops every linked identity.
	f.publisher.take()
	if rec := f.call(http.MethodPost, "/v1/accounts/password-reset/request", map[string]string{"email": "alice@example.com"}, nil); rec.Code != http.StatusAccepted {
		t.Fatalf("reset request: %d", rec.Code)
	}
	f.recovery.Drain()
	code := codeFrom(t, f.publisher.take()[0], "https://app.example/reset")
	if rec := f.call(http.MethodPost, "/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "a brand new pass phrase"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset confirm: %d %s", rec.Code, rec.Body)
	}
	if rec := f.githubLogin(); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a linked identity survived account recovery: %d", rec.Code)
	}

	// A disabled tenant federates nobody.
	disabled, _ := f.tenants.Get(t.Context(), "acme")
	disabled.Status = domain.TenantStatusDisabled
	raw, _ := json.Marshal(disabled)
	if err := f.client.HSet(t.Context(), "tenants", "acme", raw).Err(); err != nil {
		t.Fatal(err)
	}
	if stored, _ := f.tenants.Get(t.Context(), "acme"); stored == nil || stored.Status != domain.TenantStatusDisabled {
		t.Fatalf("tenant not disabled: %+v", stored)
	}
	if rec := f.call(http.MethodGet, "/federation/acme/github/login", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled tenant: %d", rec.Code)
	}

	// Nothing secret reached the audit trail.
	trail := f.sink.json()
	for _, secret := range []string{"gh-secret", "idp-secret", "gh-token", verifier, recoveryCode, "alice pass phrase", code} {
		if strings.Contains(trail, secret) {
			t.Fatalf("%q leaked into the audit trail", secret)
		}
	}
}
