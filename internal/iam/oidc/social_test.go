package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// ---- provider fakes that reproduce each real provider's contract ----

// fakeGitHub serves the OAuth2 token endpoint and the REST APIs. Like the
// real one, a bad code answers 200 with an error body.
type fakeGitHub struct {
	server   *httptest.Server
	mu       sync.Mutex
	verified bool
	userID   int
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	gh := &fakeGitHub{verified: true, userID: 42}
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Header.Get("Accept") != "application/json" || r.PostForm.Get("client_secret") != "gh-secret" || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("code") != "gh-code" {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code", "error_description": "The code passed is incorrect or expired."})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-token", "token_type": "bearer", "scope": "read:user,user:email"})
	})
	auth := func(r *http.Request) bool {
		return r.Header.Get("Authorization") == "Bearer gh-token" && r.Header.Get("User-Agent") != ""
	}
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gh.mu.Lock()
		defer gh.mu.Unlock()
		// The public profile hides the e-mail; /user/emails has it.
		_ = json.NewEncoder(w).Encode(map[string]any{"id": gh.userID, "login": "octo", "name": nil, "email": nil})
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gh.mu.Lock()
		defer gh.mu.Unlock()
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": "octo@users.noreply.github.com", "primary": false, "verified": true, "visibility": nil},
			{"email": "octo@example.com", "primary": true, "verified": gh.verified, "visibility": "private"},
		})
	})
	gh.server = httptest.NewServer(mux)
	t.Cleanup(gh.server.Close)
	return gh
}

func (gh *fakeGitHub) preset() Preset {
	base := gh.server.URL
	return Preset{ID: PresetGitHub, Protocol: ProtocolOAuth2, AuthorizeURL: base + "/login/oauth/authorize", TokenURL: base + "/login/oauth/access_token",
		ProfileURL: base + "/user", EmailsURL: base + "/user/emails", Scopes: []string{"read:user", "user:email"}}
}

// fakeFacebook reproduces Graph: a bad code is a 400 with an OAuthException,
// and the profile carries an e-mail only when the person has one.
type fakeFacebook struct {
	server *httptest.Server
	email  string
}

func newFakeFacebook(t *testing.T) *fakeFacebook {
	t.Helper()
	fb := &fakeFacebook{email: "face@example.com"}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("code") != "fb-code" || r.PostForm.Get("client_secret") != "fb-secret" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "Invalid verification code format.", "type": "OAuthException", "code": 100}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fb-token", "token_type": "bearer", "expires_in": 5183944})
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		mac := hmac.New(sha256.New, []byte("fb-secret"))
		_, _ = mac.Write([]byte("fb-token"))
		if r.Header.Get("Authorization") != "Bearer fb-token" || r.URL.Query().Get("fields") != "id,name,email" ||
			r.URL.Query().Get("appsecret_proof") != hex.EncodeToString(mac.Sum(nil)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		profile := map[string]string{"id": "10229", "name": "Face Book"}
		if fb.email != "" {
			profile["email"] = fb.email
		}
		_ = json.NewEncoder(w).Encode(profile)
	})
	fb.server = httptest.NewServer(mux)
	t.Cleanup(fb.server.Close)
	return fb
}

func (fb *fakeFacebook) preset() Preset {
	base := fb.server.URL
	return Preset{ID: PresetFacebook, Protocol: ProtocolOAuth2, AuthorizeURL: base + "/dialog/oauth", TokenURL: base + "/oauth/access_token",
		ProfileURL: base + "/me?fields=id,name,email", Scopes: []string{"email", "public_profile"}}
}

// fakeEntra reproduces the Microsoft identity platform v2.0: discovery by
// domain answers with the directory's GUID issuer, and id_tokens carry tid,
// oid and preferred_username but no email_verified.
type fakeEntra struct {
	server   *httptest.Server
	key      *rsa.PrivateKey
	guid     string
	mu       sync.Mutex
	claims   jwt.MapClaims
	verifier string
	nonce    string
}

func newFakeEntra(t *testing.T) *fakeEntra {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	e := &fakeEntra{key: key, guid: "72f988bf-86f1-41af-91ab-2d7cd011db47"}
	mux := http.NewServeMux()
	e.server = httptest.NewServer(mux)
	t.Cleanup(e.server.Close)
	issuer := func() string { return e.server.URL + "/" + e.guid + "/v2.0" }
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if tenant := r.PathValue("tenant"); tenant != e.guid && tenant != "contoso.com" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer(), "authorization_endpoint": e.server.URL + "/" + e.guid + "/oauth2/v2.0/authorize",
			"token_endpoint": e.server.URL + "/" + e.guid + "/oauth2/v2.0/token", "jwks_uri": e.server.URL + "/" + e.guid + "/discovery/v2.0/keys",
			"claims_supported": []string{"sub", "iss", "aud", "exp", "iat", "nonce", "preferred_username", "name", "tid", "email"},
		})
	})
	mux.HandleFunc("GET /{tenant}/discovery/v2.0/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "entra-1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(e.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(e.key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /{tenant}/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		e.mu.Lock()
		defer e.mu.Unlock()
		if r.PostForm.Get("code") != "ms-code" || r.PostForm.Get("client_secret") != "ms-secret" || base64.RawURLEncoding.EncodeToString(challenge[:]) != e.verifier {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		claims := jwt.MapClaims{
			"iss": issuer(), "aud": "ms-client", "sub": "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ", "oid": "00000000-0000-0000-66f3-3332eca7ea81",
			"tid": e.guid, "email": "ana@contoso.com", "preferred_username": "ana@contoso.com", "name": "Ana", "nonce": e.nonce, "ver": "2.0",
			"iat": time.Now().Unix(), "nbf": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		}
		for k, v := range e.claims {
			if v == nil {
				delete(claims, k)
			} else {
				claims[k] = v
			}
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "entra-1"
		signed, _ := token.SignedString(e.key)
		_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "id_token": signed, "access_token": "x", "expires_in": 3600})
	})
	return e
}

func (e *fakeEntra) preset() Preset {
	return Preset{ID: PresetMicrosoft, Protocol: ProtocolOIDC, Issuer: e.server.URL + "/{tenant}/v2.0", Scopes: []string{"openid", "email", "profile"}}
}

// ---- account side fakes ----

type fakeAccounts struct {
	mu           sync.Mutex
	users        map[string]*domain.User
	passwords    map[string]string
	verified     map[string]bool
	members      map[string]bool // userID|tenant
	mfa          map[string]bool
	issued       []string
	firstFactors [][]string
}

func (a *fakeAccounts) FromIDToken(_ context.Context, token string) (*domain.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.users[strings.TrimPrefix(token, "id:")]; u != nil && strings.HasPrefix(token, "id:") {
		copied := *u
		return &copied, nil
	}
	return nil, errors.New("invalid")
}
func (a *fakeAccounts) FindAccountByID(_ context.Context, id string) (*domain.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u := a.users[id]; u != nil {
		copied := *u
		return &copied, nil
	}
	return nil, nil
}
func (a *fakeAccounts) IssueMFASession(_ context.Context, id string, _ int, amr []string) (*domain.SignInResp, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.issued = append(a.issued, id+":"+strings.Join(amr, ","))
	return &domain.SignInResp{IdToken: "session:" + id, RefreshToken: "rt:" + id, ExpiresIn: 900, RefreshExpiresIn: 86400}, nil
}
func (a *fakeAccounts) EmailVerified(_ context.Context, u *domain.User) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verified[u.Id], nil
}
func (a *fakeAccounts) HasTenantAccess(_ context.Context, userID, tenantID string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.members[userID+"|"+tenantID], nil
}
func (a *fakeAccounts) ReauthenticatePassword(_ context.Context, u *domain.User, password, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.passwords[u.Id] == "" || a.passwords[u.Id] != password {
		return domain.ErrInvalidCreds
	}
	return nil
}
func (a *fakeAccounts) BeginSignInAfter(_ context.Context, u *domain.User, firstFactor []string) (*domain.MFAChallengeError, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.firstFactors = append(a.firstFactors, firstFactor)
	if a.mfa[u.Id] {
		return &domain.MFAChallengeError{Kind: domain.MFAChallengeRequired, Credential: "pending-" + u.Id, Methods: []string{"totp"}}, nil
	}
	return nil, nil
}

func (a *fakeAccounts) add(id, email, password string, tenants ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.users[id] = &domain.User{Id: id, Email: email, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}
	a.passwords[id] = password
	a.verified[id] = true
	for _, tenant := range tenants {
		a.members[id+"|"+tenant] = true
	}
}

func (f *fakePrincipals) FindFederated(_ context.Context, tenantID, subject string) (*domain.User, error) {
	return f.users[tenantID+"/"+subject], nil
}

type captureAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *captureAudit) Record(_ context.Context, e audit.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}

func (c *captureAudit) has(action, reason string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.events {
		if e.Action == action && (reason == "" || e.Reason == reason) {
			return true
		}
	}
	return false
}

type captureNotes struct {
	mu     sync.Mutex
	events []notify.Event
}

func (c *captureNotes) Publish(_ context.Context, e notify.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}

type tenantSet map[string]bool

func (t tenantSet) TenantActive(_ context.Context, tenantID string) (bool, error) {
	return t[tenantID], nil
}

type limitAfter struct {
	limit int
	count atomic.Int64
}

func (l *limitAfter) AllowAuthenticationAttempt(context.Context, string, string, int, time.Duration) (bool, error) {
	return int(l.count.Add(1)) <= l.limit, nil
}

// ---- fixture ----

type social struct {
	svc        *Service
	mini       *miniredis.Miniredis
	gh         *fakeGitHub
	fb         *fakeFacebook
	google     *fakeIdP
	entra      *fakeEntra
	principals *fakePrincipals
	accounts   *fakeAccounts
	audit      *captureAudit
	notes      *captureNotes
	tenants    tenantSet
}

const (
	appVerifier = "app-verifier-0123456789abcdefghijklmnopqrstuvwxyz-0123"
	attacker    = "browser-attacker"
)

func appChallenge() string {
	digest := sha256.Sum256([]byte(appVerifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func newSocial(t *testing.T) *social {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &social{mini: mini, gh: newFakeGitHub(t), fb: newFakeFacebook(t), google: newFakeIdP(t), entra: newFakeEntra(t),
		principals: &fakePrincipals{users: map[string]*domain.User{}}, audit: &captureAudit{}, notes: &captureNotes{},
		accounts: &fakeAccounts{users: map[string]*domain.User{}, passwords: map[string]string{}, verified: map[string]bool{}, members: map[string]bool{}, mfa: map[string]bool{}},
		tenants:  tenantSet{"acme": true, "globex": true},
	}
	presets := DefaultPresets()
	presets[PresetGitHub] = f.gh.preset()
	presets[PresetFacebook] = f.fb.preset()
	google := presets[PresetGoogle]
	google.Issuer = f.google.server.URL
	presets[PresetGoogle] = google
	presets[PresetMicrosoft] = f.entra.preset()
	svc, err := NewService(NewRedisStore(client), NewProviderClient(NewSafeHTTPClient(true), true), f.principals, f.principals, f.audit,
		Options{BaseURL: "https://id.example", EncryptionKey: []byte(strings.Repeat("k", 32)), AllowedReturnOrigins: []string{"https://app.example/"}, ClockSkew: time.Minute, Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.EnableAccounts(AccountDeps{Principals: f.accounts, Accounts: f.accounts, Sessions: f.accounts, Verification: f.accounts,
		Membership: f.accounts, Reauthentication: f.accounts, SecondFactor: f.accounts, Notifier: f.notes}); err != nil {
		t.Fatal(err)
	}
	svc.EnableGuards(GuardDeps{Tenants: f.tenants})
	f.svc = svc
	f.accounts.add("alice", "alice@example.com", "alice pass phrase", "acme")
	f.configure(t, "github", ConfigureCommand{Preset: PresetGitHub, ClientID: "gh-client", ClientSecret: "gh-secret"})
	return f
}

func (f *social) configure(t *testing.T, provider string, cmd ConfigureCommand) {
	t.Helper()
	cmd.TenantID, cmd.ProviderID, cmd.Actor = "acme", provider, "admin"
	if _, err := f.svc.Configure(context.Background(), cmd); err != nil {
		t.Fatalf("configure %s: %v", provider, err)
	}
}

func queryOf(t *testing.T, target string) url.Values {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// providerCode wires the fake behind an authorization request and returns
// the code it will accept.
func (f *social) providerCode(t *testing.T, target string) string {
	t.Helper()
	q := queryOf(t, target)
	switch {
	case strings.HasPrefix(target, f.google.server.URL):
		f.google.mu.Lock()
		f.google.verifier, f.google.nonce = q.Get("code_challenge"), q.Get("nonce")
		f.google.mu.Unlock()
		return "good-code"
	case strings.HasPrefix(target, f.entra.server.URL):
		f.entra.mu.Lock()
		f.entra.verifier, f.entra.nonce = q.Get("code_challenge"), q.Get("nonce")
		f.entra.mu.Unlock()
		return "ms-code"
	case strings.HasPrefix(target, f.fb.server.URL):
		return "fb-code"
	}
	return "gh-code"
}

// login runs a full browser login through provider.
func (f *social) login(t *testing.T, provider string, req LoginRequest) (*LoginResult, error) {
	t.Helper()
	req.TenantID, req.ProviderID = "acme", provider
	if req.Binding == "" {
		req.Binding = browser
	}
	target, err := f.svc.Begin(context.Background(), req)
	if err != nil {
		return nil, err
	}
	return f.svc.Complete(context.Background(), CallbackRequest{TenantID: "acme", ProviderID: provider, State: queryOf(t, target).Get("state"),
		Code: f.providerCode(t, target), Binding: req.Binding})
}

// link runs BeginLink and the provider leg for userID; the result carries
// the link code.
func (f *social) link(t *testing.T, userID, password, provider string) (*LoginResult, error) {
	t.Helper()
	target, err := f.svc.BeginLink(context.Background(), LinkRequest{IDToken: "id:" + userID, Password: password, TenantID: "acme", ProviderID: provider, ReturnTo: "https://app.example/settings"})
	if err != nil {
		return nil, err
	}
	// The provider leg of a link runs in whichever browser opens the URL.
	return f.svc.Complete(context.Background(), CallbackRequest{TenantID: "acme", ProviderID: provider, State: queryOf(t, target).Get("state"), Code: f.providerCode(t, target)})
}

func (f *social) mustLink(t *testing.T, userID, provider string) {
	t.Helper()
	result, err := f.link(t, userID, f.accounts.passwords[userID], provider)
	if err != nil {
		t.Fatalf("link %s: %v", userID, err)
	}
	if _, err := f.svc.ConfirmLink(context.Background(), "id:"+userID, result.LinkCode, "ip"); err != nil {
		t.Fatalf("confirm %s: %v", userID, err)
	}
}

func mustSeal(t *testing.T, svc *Service, tenant, secret string) []byte {
	t.Helper()
	sealed, err := svc.seal(svc.secrets, tenant, secret)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// ---- tests ----

func TestGitHubLinkedLoginThroughALoginCode(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	// signup defaults to existing for social presets: a stranger is refused.
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrDenied) || len(f.principals.users) != 0 {
		t.Fatalf("unlinked GitHub identity admitted: %v %v", err, f.principals.users)
	}
	result, err := f.link(t, "alice", "alice pass phrase", "github")
	if err != nil || result.LinkCode == "" || result.IDToken != "" {
		t.Fatalf("link leg: %+v %v", result, err)
	}
	if provider, err := f.svc.ConfirmLink(ctx, "id:alice", result.LinkCode, "ip"); err != nil || provider != "github" {
		t.Fatalf("confirm: %q %v", provider, err)
	}
	if len(f.notes.events) != 1 || f.notes.events[0].Type != notify.TypeFederationLinked || f.notes.events[0].Provider != "github" || f.notes.events[0].UserID != "alice" {
		t.Fatalf("link notification: %+v", f.notes.events)
	}
	result, err = f.login(t, "github", LoginRequest{Response: ResponseCode, AppChallenge: appChallenge(), ReturnTo: "https://app.example/cb"})
	if err != nil || result.LoginCode == "" || result.IDToken != "" || result.RefreshToken != "" {
		t.Fatalf("code login: %+v %v", result, err)
	}
	tokens, err := f.svc.RedeemLoginCode(ctx, result.LoginCode, appVerifier, "198.51.100.1")
	if err != nil || tokens.IDToken != "session:alice" || tokens.RefreshToken != "rt:alice" || tokens.RefreshExpiresIn != 86400 {
		t.Fatalf("redeem: %+v %v", tokens, err)
	}
	if f.accounts.issued[0] != "alice:fed,github" || !f.audit.has("federation.login", "") || !f.audit.has("federation.link", "") {
		t.Fatalf("session amr/audit: %v", f.accounts.issued)
	}
}

func TestLoginCodesRequirePKCEAnAllowedAppAndOneUse(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	f.mustLink(t, "alice", "github")
	for name, req := range map[string]LoginRequest{
		"no challenge":        {Response: ResponseCode, ReturnTo: "https://app.example/cb"},
		"malformed challenge": {Response: ResponseCode, ReturnTo: "https://app.example/cb", AppChallenge: "short"},
		"relative return":     {Response: ResponseCode, ReturnTo: "/cb", AppChallenge: appChallenge()},
		"no return":           {Response: ResponseCode, AppChallenge: appChallenge()},
		"foreign app":         {Response: ResponseCode, ReturnTo: "https://evil.example/cb", AppChallenge: appChallenge()},
		"tab bypass":          {Response: ResponseCode, ReturnTo: "/\t/evil.example/x", AppChallenge: appChallenge()},
		"unknown response":    {Response: "token", ReturnTo: "https://app.example/cb", AppChallenge: appChallenge()},
	} {
		if _, err := f.login(t, "github", req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	codeLogin := func() string {
		result, err := f.login(t, "github", LoginRequest{Response: ResponseCode, AppChallenge: appChallenge(), ReturnTo: "https://app.example/cb"})
		if err != nil {
			t.Fatal(err)
		}
		return result.LoginCode
	}
	code := codeLogin()
	for _, verifier := range []string{"", "wrong-verifier"} {
		if _, err := f.svc.RedeemLoginCode(ctx, code, verifier, "ip"); !errors.Is(err, ErrInvalidLoginCode) {
			t.Fatalf("verifier %q: %v", verifier, err)
		}
	}
	if _, err := f.svc.RedeemLoginCode(ctx, code, appVerifier, "ip"); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("a failed redeem must burn the code: %v", err)
	}
	code = codeLogin()
	f.mini.FastForward(61 * time.Second)
	if _, err := f.svc.RedeemLoginCode(ctx, code, appVerifier, "ip"); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("expired code redeemed: %v", err)
	}
	code = codeLogin()
	var wins atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.svc.RedeemLoginCode(ctx, code, appVerifier, "ip"); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent redeems: %d successes", wins.Load())
	}
}

func TestLinkPreconditions(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	begin := func(userID, password, tenant, provider string) error {
		_, err := f.svc.BeginLink(ctx, LinkRequest{IDToken: "id:" + userID, Password: password, TenantID: tenant, ProviderID: provider, ReturnTo: "https://app.example/settings"})
		return err
	}
	if err := begin("alice", "wrong password", "acme", "github"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a bearer token alone must not start a link: %v", err)
	}
	if err := begin("nobody", "x", "acme", "github"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown token: %v", err)
	}
	f.accounts.verified["alice"] = false
	if err := begin("alice", "alice pass phrase", "acme", "github"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("unverified e-mail: %v", err)
	}
	f.accounts.verified["alice"] = true
	if err := begin("alice", "alice pass phrase", "globex", "github"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("non-member linked through another tenant: %v", err)
	}
	// A tenant-controlled IdP must never reach a global account.
	f.configure(t, "corp", ConfigureCommand{Preset: PresetOIDC, Issuer: f.google.server.URL, ClientID: "tikti-client", ClientSecret: "idp-secret", Signup: SignupOpen})
	f.configure(t, "entra", ConfigureCommand{Preset: PresetMicrosoft, DirectoryTenant: f.entra.guid, ClientID: "ms-client", ClientSecret: "ms-secret"})
	for _, provider := range []string{"corp", "entra"} {
		if err := begin("alice", "alice pass phrase", "acme", provider); !errors.Is(err, ErrLinkNotAllowed) {
			t.Fatalf("link through tenant-controlled %s: %v", provider, err)
		}
	}
	// A Google Workspace identity is administered by its organization.
	f.configure(t, "google", ConfigureCommand{Preset: PresetGoogle, ClientID: "tikti-client", ClientSecret: "idp-secret"})
	f.google.claims = jwt.MapClaims{"hd": "acme.com"}
	if _, err := f.link(t, "alice", "alice pass phrase", "google"); !errors.Is(err, ErrLinkNotAllowed) || !f.audit.has("federation.denied", "managed_identity") {
		t.Fatalf("Workspace identity linked: %v", err)
	}
	f.google.claims = nil
	if result, err := f.link(t, "alice", "alice pass phrase", "google"); err != nil || result.LinkCode == "" {
		t.Fatalf("consumer Google identity: %+v %v", result, err)
	}
}

// Link CSRF, both directions: the link is written only when the account
// that started it confirms it with its own session.
func TestLinkNeedsConfirmationByTheAccountThatStartedIt(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	f.accounts.add("mallory", "mallory@example.com", "mallory pass phrase", "acme")

	// (a) Mallory starts a link and lures alice through the provider leg:
	// alice's identity would land in mallory's account.
	result, err := f.link(t, "mallory", "mallory pass phrase", "github")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ConfirmLink(ctx, "id:alice", result.LinkCode, "ip"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("alice's app confirmed mallory's link: %v", err)
	}
	if _, err := f.svc.ConfirmLink(ctx, "id:mallory", result.LinkCode, "ip"); !errors.Is(err, ErrInvalidLinkCode) {
		t.Fatalf("a link code is single use: %v", err)
	}
	if _, err := f.svc.ConfirmLink(ctx, "id:mallory", "guessed-code", "ip"); !errors.Is(err, ErrInvalidLinkCode) {
		t.Fatalf("guessed code: %v", err)
	}
	// (b) Mallory opens alice's link URL with mallory's own identity: she
	// holds the link code but cannot confirm without alice's session.
	result, err = f.link(t, "alice", "alice pass phrase", "github")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ConfirmLink(ctx, "id:mallory", result.LinkCode, "ip"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("mallory confirmed alice's link: %v", err)
	}
	if links, _ := f.svc.ListLinks(ctx, "id:alice", "ip"); len(links) != 0 {
		t.Fatalf("unconfirmed links were written: %+v", links)
	}
	if !f.audit.has("federation.denied", "link_confirm_mismatch") {
		t.Fatal("mismatch not audited")
	}
	// Pending links expire.
	result, _ = f.link(t, "alice", "alice pass phrase", "github")
	f.mini.FastForward(6 * time.Minute)
	if _, err := f.svc.ConfirmLink(ctx, "id:alice", result.LinkCode, "ip"); !errors.Is(err, ErrInvalidLinkCode) {
		t.Fatalf("expired link code: %v", err)
	}
}

func TestOneIdentityLinksToOneAccountPerTenant(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	f.accounts.add("bob", "bob@example.com", "bob pass phrase", "acme")
	f.mustLink(t, "alice", "github")
	// A second provider id of the same preset authenticates the same
	// subject: it cannot attach the identity to another account.
	f.configure(t, "github-eu", ConfigureCommand{Preset: PresetGitHub, ClientID: "gh-client", ClientSecret: "gh-secret"})
	result, err := f.link(t, "bob", "bob pass phrase", "github-eu")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ConfirmLink(ctx, "id:bob", result.LinkCode, "ip"); !errors.Is(err, ErrLinkConflict) {
		t.Fatalf("identity attached to a second account: %v", err)
	}
	// Through either provider id the identity signs alice in.
	if result, err := f.login(t, "github-eu", LoginRequest{}); err != nil || result.IDToken != "session:alice" {
		t.Fatalf("login through the second provider id: %+v %v", result, err)
	}
	if removed, err := f.svc.Unlink(ctx, "id:bob", "acme", "github", "ip"); err != nil || removed != 0 {
		t.Fatalf("bob removed alice's link: %d %v", removed, err)
	}
	if removed, err := f.svc.Unlink(ctx, "id:alice", "acme", "github", "ip"); err != nil || removed != 1 {
		t.Fatalf("unlink: %d %v", removed, err)
	}
	if _, err := f.svc.Unlink(ctx, "id:nobody", "acme", "github", "ip"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unlink with an invalid token: %v", err)
	}
}

func TestLinkedLoginKeepsTheTenantAndMFARules(t *testing.T) {
	f := newSocial(t)
	f.mustLink(t, "alice", "github")
	f.accounts.mfa["alice"] = true
	result, err := f.login(t, "github", LoginRequest{ReturnTo: "https://app.example/cb"})
	if err != nil || result.MFA == nil || result.IDToken != "" {
		t.Fatalf("MFA bypass: %+v %v", result, err)
	}
	if got := strings.Join(f.accounts.firstFactors[len(f.accounts.firstFactors)-1], ","); got != "fed,github" {
		t.Fatalf("the challenge must record the federated first factor: %q", got)
	}
	f.accounts.mfa["alice"] = false
	f.accounts.members["alice|acme"] = false
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrDenied) || !f.audit.has("federation.denied", "not_a_member") {
		t.Fatalf("a removed member still signs in through the tenant: %v", err)
	}
	f.accounts.members["alice|acme"] = true
	f.accounts.users["alice"].Status = domain.UserStatusSuspended
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("suspended account: %v", err)
	}
	f.tenants["acme"] = false
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("disabled tenant: %v", err)
	}
	f.tenants["acme"] = true
	// A deleted account frees its identity.
	delete(f.accounts.users, "alice")
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrDenied) || !f.audit.has("federation.denied", "linked_account_missing") {
		t.Fatalf("deleted account: %v", err)
	}
	if owner, _, _ := f.svc.store.GetLink(context.Background(), "acme", "oauth2|github|42"); owner != "" {
		t.Fatalf("orphan link kept: %q", owner)
	}
}

func TestLoginsAreBoundToTheBrowserThatStartedThem(t *testing.T) {
	f := newSocial(t)
	f.mustLink(t, "alice", "github")
	target, err := f.svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", Binding: attacker})
	if err != nil {
		t.Fatal(err)
	}
	state := queryOf(t, target).Get("state")
	if _, err := f.svc.Complete(context.Background(), CallbackRequest{TenantID: "acme", ProviderID: "github", State: state, Code: "gh-code", Binding: browser}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("callback planted in another browser: %v", err)
	}
	if !f.audit.has("federation.denied", "browser_mismatch") {
		t.Fatal("browser mismatch not audited")
	}
	// State of one tenant or provider never completes another.
	target, _ = f.svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", Binding: browser})
	state = queryOf(t, target).Get("state")
	f.configure(t, "facebook", ConfigureCommand{Preset: PresetFacebook, ClientID: "fb-client", ClientSecret: "fb-secret"})
	if _, err := f.svc.Complete(context.Background(), CallbackRequest{TenantID: "acme", ProviderID: "facebook", State: state, Code: "fb-code", Binding: browser}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("github state completed at facebook: %v", err)
	}
	target, _ = f.svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", Binding: browser})
	if _, err := f.svc.Complete(context.Background(), CallbackRequest{TenantID: "globex", ProviderID: "github", State: queryOf(t, target).Get("state"), Code: "gh-code", Binding: browser}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("acme state completed at globex: %v", err)
	}
}

func TestSignupPolicies(t *testing.T) {
	f := newSocial(t)
	cases := []struct {
		name string
		cmd  ConfigureCommand
	}{
		{"github open", ConfigureCommand{Preset: PresetGitHub, Signup: SignupOpen}},
		{"github domains", ConfigureCommand{Preset: PresetGitHub, Signup: SignupDomains, AllowedDomains: []string{"acme.com"}}},
		{"github implicit domains", ConfigureCommand{Preset: PresetGitHub, AllowedDomains: []string{"acme.com"}}},
		{"facebook domains", ConfigureCommand{Preset: PresetFacebook, Signup: SignupDomains, AllowedDomains: []string{"acme.com"}}},
		{"google open", ConfigureCommand{Preset: PresetGoogle, Signup: SignupOpen}},
		{"open ignoring domains", ConfigureCommand{Preset: PresetOIDC, Issuer: f.google.server.URL, Signup: SignupOpen, AllowedDomains: []string{"acme.com"}}},
		{"domains without list", ConfigureCommand{Preset: PresetGoogle, Signup: SignupDomains}},
		{"unknown policy", ConfigureCommand{Preset: PresetGoogle, Signup: "everyone"}},
		{"unknown preset", ConfigureCommand{Preset: "myspace"}},
		{"preset issuer override", ConfigureCommand{Preset: PresetGitHub, Issuer: "https://evil.example"}},
		{"microsoft common", ConfigureCommand{Preset: PresetMicrosoft, DirectoryTenant: "common"}},
		{"microsoft organizations", ConfigureCommand{Preset: PresetMicrosoft, DirectoryTenant: "organizations"}},
		{"bad provider id", ConfigureCommand{Preset: PresetGitHub, ProviderID: "GitHub!"}},
	}
	for i, tc := range cases {
		cmd := tc.cmd
		cmd.TenantID, cmd.Actor, cmd.ClientID, cmd.ClientSecret = "acme", "admin", "c", "s"
		if cmd.ProviderID == "" {
			cmd.ProviderID = "p" + string(rune('a'+i))
		}
		if _, err := f.svc.Configure(context.Background(), cmd); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s accepted: %v", tc.name, err)
		}
	}
	if view, _ := f.svc.GetProvider(context.Background(), "acme", "github"); view.Signup != SignupExisting {
		t.Fatalf("social presets default to existing: %+v", view)
	}
	// Google domains admits only a Workspace account of an allowed domain: a
	// consumer account with a verified corporate address is refused.
	f.configure(t, "google", ConfigureCommand{Preset: PresetGoogle, ClientID: "tikti-client", ClientSecret: "idp-secret", Signup: SignupDomains, AllowedDomains: []string{"acme.com"}})
	if _, err := f.login(t, "google", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("consumer Google account with an acme.com address admitted: %v", err)
	}
	f.google.claims = jwt.MapClaims{"hd": "other.com"}
	if _, err := f.login(t, "google", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("Workspace of another domain admitted: %v", err)
	}
	f.google.claims = jwt.MapClaims{"hd": "acme.com"}
	if result, err := f.login(t, "google", LoginRequest{}); err != nil || !strings.HasSuffix(result.IDToken, ":fed,google") {
		t.Fatalf("Workspace account refused: %+v %v", result, err)
	}
	f.google.claims = jwt.MapClaims{"hd": "acme.com", "email_verified": false, "sub": "other"}
	if _, err := f.login(t, "google", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("unverified Google e-mail admitted: %v", err)
	}
	// A record stored before the rule existed still never admits strangers.
	raw, _ := json.Marshal(IdPConfig{TenantID: "acme", ProviderID: "legacy", Preset: PresetGitHub, Issuer: PresetGitHub, ClientID: "gh-client",
		SealedSecret: mustSeal(t, f.svc, "acme", "gh-secret"), Signup: SignupOpen, Scopes: []string{"read:user"}})
	if err := f.mini.Set(providerKey("acme", "legacy"), string(raw)); err != nil {
		t.Fatal(err)
	}
	before := len(f.principals.users)
	if _, err := f.login(t, "legacy", LoginRequest{}); !errors.Is(err, ErrDenied) || len(f.principals.users) != before {
		t.Fatalf("stored open signup admitted a stranger: %v %v", err, f.principals.users)
	}
}

func TestMicrosoftPreset(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	// A domain resolves to the directory's GUID issuer; an upper-case GUID is
	// normalized.
	for provider, directory := range map[string]string{"entra-domain": "contoso.com", "entra-guid": strings.ToUpper(f.entra.guid)} {
		view, err := f.svc.Configure(ctx, ConfigureCommand{TenantID: "acme", ProviderID: provider, Actor: "admin", Preset: PresetMicrosoft,
			DirectoryTenant: directory, ClientID: "ms-client", ClientSecret: "ms-secret", Signup: SignupDomains, AllowedDomains: []string{"contoso.com"}})
		if err != nil || view.Issuer != f.entra.server.URL+"/"+f.entra.guid+"/v2.0" || view.DirectoryTenant != f.entra.guid {
			t.Fatalf("%s: %+v %v", provider, view, err)
		}
	}
	if _, err := f.svc.Configure(ctx, ConfigureCommand{TenantID: "acme", ProviderID: "entra-x", Actor: "admin", Preset: PresetMicrosoft,
		DirectoryTenant: "fabrikam.com", ClientID: "ms-client", ClientSecret: "ms-secret"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unknown directory domain accepted: %v", err)
	}
	// Entra emits no email_verified: the pinned directory vouches for it.
	result, err := f.login(t, "entra-domain", LoginRequest{})
	if err != nil || !strings.HasSuffix(result.IDToken, ":fed,microsoft") {
		t.Fatalf("Entra login without email_verified: %+v %v", result, err)
	}
	// sub is pairwise per app; the principal is keyed by the directory's oid.
	if _, ok := f.principals.users["acme/oidc|"+f.entra.server.URL+"/"+f.entra.guid+"/v2.0|00000000-0000-0000-66f3-3332eca7ea81"]; !ok {
		t.Fatalf("principal keyed by issuer and oid: %v", f.principals.users)
	}
	for name, claims := range map[string]jwt.MapClaims{
		"address outside the directory's domains": {"xms_edov": false, "oid": "o2"},
		"no e-mail claim":                         {"email": nil, "oid": "o3"},
		"token of another directory":              {"tid": "11111111-2222-3333-4444-555555555555", "oid": "o4"},
		"domain not allowed":                      {"email": "eve@fabrikam.com", "oid": "o5"},
	} {
		f.entra.claims = claims
		if _, err := f.login(t, "entra-domain", LoginRequest{}); !errors.Is(err, ErrDenied) {
			t.Fatalf("%s admitted: %v", name, err)
		}
	}
	f.entra.claims = jwt.MapClaims{"xms_edov": true, "oid": "o6"}
	if _, err := f.login(t, "entra-domain", LoginRequest{}); err != nil {
		t.Fatalf("xms_edov=true refused: %v", err)
	}
	if !f.audit.has("federation.denied", "directory_mismatch") {
		t.Fatal("directory mismatch not audited")
	}
}

func TestGoogleIssuerSpellings(t *testing.T) {
	f := newSocial(t)
	f.configure(t, "google", ConfigureCommand{Preset: PresetGoogle, ClientID: "tikti-client", ClientSecret: "idp-secret", Signup: SignupDomains, AllowedDomains: []string{"acme.com"}})
	f.google.claims = jwt.MapClaims{"hd": "acme.com", "iss": strings.TrimPrefix(f.google.server.URL, "http://")}
	if _, err := f.login(t, "google", LoginRequest{}); err != nil {
		t.Fatalf("Google's scheme-less issuer refused: %v", err)
	}
	f.google.claims = jwt.MapClaims{"hd": "acme.com", "iss": "https://evil.example"}
	if _, err := f.login(t, "google", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("foreign issuer accepted: %v", err)
	}
	// Only the Google preset accepts the alternative spelling.
	f.configure(t, "corp", ConfigureCommand{Preset: PresetOIDC, Issuer: f.google.server.URL, ClientID: "tikti-client", ClientSecret: "idp-secret", Signup: SignupOpen})
	f.google.claims = jwt.MapClaims{"iss": strings.TrimPrefix(f.google.server.URL, "http://")}
	if _, err := f.login(t, "corp", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("generic OIDC accepted a different issuer spelling: %v", err)
	}
}

func TestFacebookOnlySignsInLinkedAccounts(t *testing.T) {
	f := newSocial(t)
	f.configure(t, "facebook", ConfigureCommand{Preset: PresetFacebook, ClientID: "fb-client", ClientSecret: "fb-secret"})
	// Graph does not attest e-mails: an unlinked identity is never admitted.
	if _, err := f.login(t, "facebook", LoginRequest{}); !errors.Is(err, ErrDenied) || len(f.principals.users) != 0 {
		t.Fatalf("unlinked Facebook identity admitted: %v", err)
	}
	f.fb.email = "" // people without an e-mail can still link and sign in
	f.mustLink(t, "alice", "facebook")
	if result, err := f.login(t, "facebook", LoginRequest{}); err != nil || result.IDToken != "session:alice" {
		t.Fatalf("linked Facebook login: %+v %v", result, err)
	}
}

func TestProviderErrorShapesAreDenials(t *testing.T) {
	f := newSocial(t)
	f.configure(t, "facebook", ConfigureCommand{Preset: PresetFacebook, ClientID: "fb-client", ClientSecret: "fb-secret"})
	for _, provider := range []string{"github", "facebook"} {
		target, err := f.svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: provider, Binding: browser})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Complete(context.Background(), CallbackRequest{TenantID: "acme", ProviderID: provider, State: queryOf(t, target).Get("state"), Code: "expired-code", Binding: browser}); !errors.Is(err, ErrDenied) {
			t.Fatalf("%s error body accepted: %v", provider, err)
		}
	}
	if !f.audit.has("federation.denied", "code_exchange_failed") {
		t.Fatal("exchange failure not audited")
	}
	f.gh.verified = false
	f.mustLink(t, "alice", "github") // the link does not depend on the GitHub e-mail
	if result, err := f.login(t, "github", LoginRequest{}); err != nil || result.IDToken != "session:alice" {
		t.Fatalf("linked login with an unverified GitHub e-mail: %+v %v", result, err)
	}
}

func TestProviderChangesRevokeTheirLinks(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	f.mustLink(t, "alice", "github")
	// Re-saving the same IdP keeps links; switching to another IdP drops them.
	f.configure(t, "github", ConfigureCommand{Preset: PresetGitHub, ClientID: "gh-client-2", ClientSecret: "gh-secret"})
	if links, _ := f.svc.ListLinks(ctx, "id:alice", "ip"); len(links) != 1 {
		t.Fatalf("rotating the client must keep links: %+v", links)
	}
	f.configure(t, "github", ConfigureCommand{Preset: PresetFacebook, ClientID: "fb-client", ClientSecret: "fb-secret"})
	if links, _ := f.svc.ListLinks(ctx, "id:alice", "ip"); len(links) != 0 {
		t.Fatalf("links survived a provider switch: %+v", links)
	}
	f.configure(t, "github", ConfigureCommand{Preset: PresetGitHub, ClientID: "gh-client", ClientSecret: "gh-secret"})
	f.mustLink(t, "alice", "github")
	if err := f.svc.RemoveProvider(ctx, "acme", "github", "admin"); err != nil {
		t.Fatal(err)
	}
	if links, _ := f.svc.ListLinks(ctx, "id:alice", "ip"); len(links) != 0 {
		t.Fatalf("links survived provider removal: %+v", links)
	}
	f.configure(t, "github", ConfigureCommand{Preset: PresetGitHub, ClientID: "gh-client", ClientSecret: "gh-secret"})
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("a re-added provider resurrected an old link: %v", err)
	}
	// Account recovery drops every link.
	f.mustLink(t, "alice", "github")
	if removed, err := f.svc.RevokeAfterRecovery(ctx, "alice"); err != nil || removed != 1 {
		t.Fatalf("recovery revocation: %d %v", removed, err)
	}
	if _, err := f.login(t, "github", LoginRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("a link survived account recovery: %v", err)
	}
}

func TestPublicRoutesAreRateLimited(t *testing.T) {
	f := newSocial(t)
	f.svc.EnableGuards(GuardDeps{Limiter: &limitAfter{limit: 2}, Tenants: f.tenants})
	for i := 0; i < 2; i++ {
		if _, err := f.svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", Binding: browser, ClientIP: "2001:db8::1"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", Binding: browser, ClientIP: "2001:db8::2"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("flood not limited: %v", err)
	}
	if clientBucket("2001:db8::1") != clientBucket("2001:db8::ffff") || clientBucket("198.51.100.7") != "198.51.100.7" {
		t.Fatal("IPv6 clients share a /64 bucket; IPv4 keeps the address")
	}
}

func TestSecretsAndCodesNeverReachTheAudit(t *testing.T) {
	f := newSocial(t)
	f.mustLink(t, "alice", "github")
	result, err := f.login(t, "github", LoginRequest{Response: ResponseCode, AppChallenge: appChallenge(), ReturnTo: "https://app.example/cb"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(f.audit.events)
	for _, secret := range []string{"gh-secret", "gh-token", "gh-code", result.LoginCode, "session:alice", "rt:alice", "alice pass phrase"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("%q leaked into the audit trail", secret)
		}
	}
	views, _ := f.svc.ListProviders(context.Background(), "acme")
	raw, _ = json.Marshal(views)
	if strings.Contains(string(raw), "gh-secret") || strings.Contains(strings.ToLower(string(raw)), "sealed") {
		t.Fatalf("admin view leaks the secret: %s", raw)
	}
}

// boundLimiter honours the limit it is given, per bucket and subject, and
// remembers the subjects it saw.
type boundLimiter struct {
	mu       sync.Mutex
	counts   map[string]int
	subjects []string
}

func (l *boundLimiter) AllowAuthenticationAttempt(_ context.Context, bucket, subject string, limit int, _ time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[bucket+"#"+subject]++
	l.subjects = append(l.subjects, bucket+"#"+subject)
	return l.counts[bucket+"#"+subject] <= limit, nil
}

// Credentials (link codes, MFA continuations, login codes) reach only an
// allowed app origin, never a path of Tikti's own origin, where a redirect
// route would carry the fragment off-site.
func TestCredentialsReachOnlyAllowedAppOrigins(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	for _, returnTo := range []string{"/settings", "", "/oidc/atk/login"} {
		if _, err := f.svc.BeginLink(ctx, LinkRequest{IDToken: "id:alice", Password: "alice pass phrase", TenantID: "acme", ProviderID: "github", ReturnTo: returnTo}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("link code to %q: %v", returnTo, err)
		}
	}
	f.mustLink(t, "alice", "github")
	f.accounts.mfa["alice"] = true
	for _, returnTo := range []string{"", "/oidc/atk/login"} {
		if _, err := f.login(t, "github", LoginRequest{ReturnTo: returnTo}); !errors.Is(err, ErrMFANeedsApp) {
			t.Fatalf("MFA continuation to %q: %v", returnTo, err)
		}
	}
	if !f.audit.has("federation.denied", "mfa_needs_app") {
		t.Fatal("refused continuation not audited")
	}
	// In code mode the continuation travels inside the PKCE-bound login code.
	result, err := f.login(t, "github", LoginRequest{Response: ResponseCode, AppChallenge: appChallenge(), ReturnTo: "https://app.example/cb"})
	if err != nil || result.LoginCode == "" || result.MFA != nil {
		t.Fatalf("code-mode MFA: %+v %v", result, err)
	}
	if _, err := f.svc.RedeemLoginCode(ctx, result.LoginCode, "another-app-verifier", "ip"); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("MFA continuation redeemed without the app's verifier: %v", err)
	}
	result, _ = f.login(t, "github", LoginRequest{Response: ResponseCode, AppChallenge: appChallenge(), ReturnTo: "https://app.example/cb"})
	tokens, err := f.svc.RedeemLoginCode(ctx, result.LoginCode, appVerifier, "ip")
	if err != nil || tokens.IDToken != "" || tokens.MFA == nil || tokens.MFA.PendingCredential != "pending-alice" || tokens.MFA.Code != domain.MFAChallengeRequired {
		t.Fatalf("redeemed continuation: %+v %v", tokens, err)
	}
	if _, err := f.svc.Begin(ctx, LoginRequest{TenantID: "acme", ProviderID: "github", Binding: browser, ReturnTo: "/" + strings.Repeat("a", maxReturnTo)}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("oversized returnTo stored: %v", err)
	}
}

// The linking rules hold at every sign-in.
func TestLinkedSignInRechecksTheLinkingRules(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	f.configure(t, "google", ConfigureCommand{Preset: PresetGoogle, ClientID: "tikti-client", ClientSecret: "idp-secret"})
	f.mustLink(t, "alice", "google")
	// A non-linkable provider authenticating the same subject never signs in
	// the global account.
	f.configure(t, "corp", ConfigureCommand{Preset: PresetOIDC, Issuer: f.google.server.URL, ClientID: "tikti-client", ClientSecret: "idp-secret", Signup: SignupExisting})
	if _, err := f.login(t, "corp", LoginRequest{}); !errors.Is(err, ErrDenied) || !f.audit.has("federation.denied", "provider_not_linkable") {
		t.Fatalf("a tenant-controlled provider reached a linked account: %v", err)
	}
	if result, err := f.login(t, "google", LoginRequest{}); err != nil || result.IDToken != "session:alice" {
		t.Fatalf("the consumer link still works: %+v %v", result, err)
	}
	// The account became organization-managed: the link is dropped.
	f.google.claims = jwt.MapClaims{"hd": "acme.com"}
	if _, err := f.login(t, "google", LoginRequest{}); !errors.Is(err, ErrDenied) || !f.audit.has("federation.denied", "managed_identity") {
		t.Fatalf("managed identity kept signing in: %v", err)
	}
	if links, _ := f.svc.ListLinks(ctx, "id:alice", "ip"); len(links) != 0 {
		t.Fatalf("managed identity kept its link: %+v", links)
	}
}

func TestLinkStepUpIsThrottledPerAccount(t *testing.T) {
	f := newSocial(t)
	limiter := &boundLimiter{counts: map[string]int{}}
	f.svc.EnableGuards(GuardDeps{Limiter: limiter, Tenants: f.tenants})
	ctx := context.Background()
	for i := 0; i < linkAttemptsPerUser; i++ {
		_, _ = f.svc.BeginLink(ctx, LinkRequest{IDToken: "id:alice", Password: "guess", TenantID: "acme", ProviderID: "github", ReturnTo: "https://app.example/s", ClientIP: "198.51.100." + string(rune('1'+i%9))})
	}
	if _, err := f.svc.BeginLink(ctx, LinkRequest{IDToken: "id:alice", Password: "alice pass phrase", TenantID: "acme", ProviderID: "github", ReturnTo: "https://app.example/s", ClientIP: "203.0.113.77"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("unbounded password guesses through the link step-up: %v", err)
	}
	// Login buckets are per tenant and client.
	_, _ = f.svc.Begin(ctx, LoginRequest{TenantID: "acme", ProviderID: "github", Binding: browser, ClientIP: "198.51.100.9"})
	found := false
	for _, subject := range limiter.subjects {
		if subject == bucketLoginIP+"#acme|198.51.100.9" {
			found = true
		}
	}
	if !found {
		t.Fatalf("login bucket not scoped to the tenant: %v", limiter.subjects)
	}
}

func TestConfirmLinkRechecksProviderAndTenant(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	pending, err := f.link(t, "alice", "alice pass phrase", "github")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RemoveProvider(ctx, "acme", "github", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ConfirmLink(ctx, "id:alice", pending.LinkCode, "ip"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("a link to a removed provider was written: %v", err)
	}
	f.configure(t, "github", ConfigureCommand{Preset: PresetGitHub, ClientID: "gh-client", ClientSecret: "gh-secret"})
	pending, _ = f.link(t, "alice", "alice pass phrase", "github")
	f.tenants["acme"] = false
	if _, err := f.svc.ConfirmLink(ctx, "id:alice", pending.LinkCode, "ip"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("a link was written in a disabled tenant: %v", err)
	}
}

func TestConsumerPlatformsNeedTheirPreset(t *testing.T) {
	f := newSocial(t)
	ctx := context.Background()
	for name, cmd := range map[string]ConfigureCommand{
		"generic Google":       {Preset: PresetOIDC, Issuer: "https://accounts.google.com"},
		"generic Google bare":  {Preset: PresetOIDC, Issuer: "accounts.google.com"},
		"generic MSA":          {Preset: PresetOIDC, Issuer: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"},
		"microsoft MSA":        {Preset: PresetMicrosoft, DirectoryTenant: "9188040D-6C67-4C5B-B112-36A304B66DAD"},
		"social extra scope":   {Preset: PresetGitHub, Scopes: []string{"repo"}},
		"google extra scope":   {Preset: PresetGoogle, Scopes: []string{"https://www.googleapis.com/auth/drive"}},
		"IAM-08 Google issuer": {ProviderID: DefaultProvider, Issuer: "https://accounts.google.com"},
	} {
		if cmd.ProviderID == "" {
			cmd.ProviderID = "p-" + strings.ToLower(strings.ReplaceAll(strings.Fields(name)[0], "_", "-"))
		}
		cmd.TenantID, cmd.Actor, cmd.ClientID, cmd.ClientSecret = "acme", "admin", "c", "s"
		if _, err := f.svc.Configure(ctx, cmd); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	// A generic provider may still ask for extra scopes.
	if _, err := f.svc.Configure(ctx, ConfigureCommand{TenantID: "acme", ProviderID: "corp", Actor: "admin", Preset: PresetOIDC, Issuer: f.google.server.URL,
		ClientID: "tikti-client", ClientSecret: "idp-secret", Signup: SignupExisting, Scopes: []string{"groups"}}); err != nil {
		t.Fatalf("generic provider scope: %v", err)
	}
	// A GitHub record stored with domains before the rule never admits by
	// e-mail domain.
	raw, _ := json.Marshal(IdPConfig{TenantID: "acme", ProviderID: "legacy-gh", Preset: PresetGitHub, Issuer: PresetGitHub, ClientID: "gh-client",
		SealedSecret: mustSeal(t, f.svc, "acme", "gh-secret"), AllowedDomains: []string{"example.com"}, Scopes: []string{"read:user"}})
	if err := f.mini.Set(providerKey("acme", "legacy-gh"), string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.login(t, "legacy-gh", LoginRequest{}); !errors.Is(err, ErrDenied) || len(f.principals.users) != 0 {
		t.Fatalf("stored GitHub domains admitted a stranger: %v", err)
	}
}

func TestFacebookAppChangeRevokesLinks(t *testing.T) {
	f := newSocial(t)
	f.configure(t, "facebook", ConfigureCommand{Preset: PresetFacebook, ClientID: "fb-client", ClientSecret: "fb-secret"})
	f.mustLink(t, "alice", "facebook")
	// Facebook user ids are app-scoped: another app makes old links point at
	// strangers' ids.
	f.configure(t, "facebook", ConfigureCommand{Preset: PresetFacebook, ClientID: "fb-client-2", ClientSecret: "fb-secret"})
	if links, _ := f.svc.ListLinks(context.Background(), "id:alice", "ip"); len(links) != 0 {
		t.Fatalf("links survived a Facebook app change: %+v", links)
	}
}
