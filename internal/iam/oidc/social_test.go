package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// fakeGitHub serves the OAuth2 token endpoint and the profile APIs.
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
		if r.PostForm.Get("code") != "gh-code" || r.PostForm.Get("client_secret") != "gh-secret" || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-token", "token_type": "bearer"})
	})
	auth := func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer gh-token" }
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gh.mu.Lock()
		defer gh.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"id": gh.userID, "login": "octo", "name": "Octo Cat"})
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gh.mu.Lock()
		defer gh.mu.Unlock()
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": "noreply@users.github.com", "primary": false, "verified": true},
			{"email": "octo@example.com", "primary": true, "verified": gh.verified},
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

func (f *fakePrincipals) FindFederated(_ context.Context, tenantID, subject string) (*domain.User, error) {
	return f.users[tenantID+"/"+subject], nil
}

type fakeAccounts struct {
	users    map[string]*domain.User
	verified map[string]bool
	mfa      map[string]bool
	issued   []string
}

func (a *fakeAccounts) FromIDToken(_ context.Context, token string) (*domain.User, error) {
	if u := a.users[strings.TrimPrefix(token, "id:")]; u != nil && strings.HasPrefix(token, "id:") {
		return u, nil
	}
	return nil, errors.New("invalid")
}
func (a *fakeAccounts) FindAccountByID(_ context.Context, id string) (*domain.User, error) {
	return a.users[id], nil
}
func (a *fakeAccounts) IssueMFASession(_ context.Context, id string, _ int, amr []string) (*domain.SignInResp, error) {
	a.issued = append(a.issued, id+":"+strings.Join(amr, ","))
	return &domain.SignInResp{IdToken: "session:" + id, RefreshToken: "rt:" + id, ExpiresIn: 900}, nil
}
func (a *fakeAccounts) EmailVerified(_ context.Context, u *domain.User) (bool, error) {
	return a.verified[u.Id], nil
}
func (a *fakeAccounts) BeginSignIn(_ context.Context, u *domain.User) (*domain.MFAChallengeError, error) {
	if a.mfa[u.Id] {
		return &domain.MFAChallengeError{Kind: "MFA_REQUIRED", Credential: "pending-" + u.Id, Methods: []string{"totp"}}, nil
	}
	return nil, nil
}

func newSocial(t *testing.T) (*Service, *fakeGitHub, *fakePrincipals, *fakeAccounts) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	gh := newFakeGitHub(t)
	presets := DefaultPresets()
	presets[PresetGitHub] = gh.preset()
	principals := &fakePrincipals{users: map[string]*domain.User{}}
	svc, err := NewService(NewRedisStore(client), NewProviderClient(NewSafeHTTPClient(true), true), principals, principals, nil,
		Options{BaseURL: "https://id.example", EncryptionKey: []byte(strings.Repeat("k", 32)), AllowedReturnOrigins: []string{"https://app.example"}, ClockSkew: time.Minute, Presets: presets})
	if err != nil {
		t.Fatal(err)
	}
	accounts := &fakeAccounts{
		users:    map[string]*domain.User{"alice": {Id: "alice", Email: "alice@example.com", Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}},
		verified: map[string]bool{}, mfa: map[string]bool{},
	}
	if err := svc.EnableAccounts(AccountDeps{Principals: accounts, Accounts: accounts, Sessions: accounts, Verification: accounts, SecondFactor: accounts}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Configure(context.Background(), ConfigureCommand{TenantID: "acme", ProviderID: "github", Preset: PresetGitHub, Actor: "admin", ClientID: "gh-client", ClientSecret: "gh-secret", Signup: SignupOpen}); err != nil {
		t.Fatalf("configure github: %v", err)
	}
	return svc, gh, principals, accounts
}

func stateOf(t *testing.T, target string) url.Values {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func TestGitHubOpenSignupWithLoginCode(t *testing.T) {
	svc, _, principals, _ := newSocial(t)
	verifier := "app-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	target, err := svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", ReturnTo: "https://app.example/cb", Response: ResponseCode, AppChallenge: challenge})
	if err != nil {
		t.Fatal(err)
	}
	q := stateOf(t, target)
	if q.Get("redirect_uri") != "https://id.example/federation/acme/github/callback" || q.Get("nonce") != "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize request: %s", target)
	}
	result, err := svc.ProviderCallback(context.Background(), "acme", "github", q.Get("state"), "gh-code")
	if err != nil {
		t.Fatal(err)
	}
	if result.LoginCode == "" || result.IDToken != "" {
		t.Fatalf("response=code must not expose tokens in the redirect: %+v", result)
	}
	if _, ok := principals.users["acme/oauth2|github|42"]; !ok {
		t.Fatalf("principal not provisioned: %v", principals.users)
	}
	if _, err := svc.RedeemLoginCode(context.Background(), result.LoginCode, "wrong-verifier"); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("wrong verifier: %v", err)
	}
	// The failed attempt consumed the code.
	if _, err := svc.RedeemLoginCode(context.Background(), result.LoginCode, verifier); !errors.Is(err, ErrInvalidLoginCode) {
		t.Fatalf("login code must be single use: %v", err)
	}
	target, _ = svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github", Response: ResponseCode, AppChallenge: challenge})
	result, _ = svc.ProviderCallback(context.Background(), "acme", "github", stateOf(t, target).Get("state"), "gh-code")
	tokens, err := svc.RedeemLoginCode(context.Background(), result.LoginCode, verifier)
	if err != nil || !strings.HasPrefix(tokens.IDToken, "tikti-id-token:") || !strings.HasSuffix(tokens.IDToken, "fed,github") {
		t.Fatalf("redeem: %+v %v", tokens, err)
	}
}

func TestGitHubUnverifiedEmailAndSignupPolicies(t *testing.T) {
	svc, gh, _, _ := newSocial(t)
	login := func() error {
		target, err := svc.Begin(context.Background(), LoginRequest{TenantID: "acme", ProviderID: "github"})
		if err != nil {
			return err
		}
		_, err = svc.ProviderCallback(context.Background(), "acme", "github", stateOf(t, target).Get("state"), "gh-code")
		return err
	}
	gh.verified = false
	if err := login(); !errors.Is(err, ErrDenied) {
		t.Fatalf("unverified primary e-mail accepted: %v", err)
	}
	gh.verified = true
	if _, err := svc.Configure(context.Background(), ConfigureCommand{TenantID: "acme", ProviderID: "github", Preset: PresetGitHub, Actor: "admin", ClientID: "gh-client", ClientSecret: "gh-secret", Signup: SignupExisting}); err != nil {
		t.Fatal(err)
	}
	if err := login(); !errors.Is(err, ErrDenied) {
		t.Fatalf("signup=existing created a principal: %v", err)
	}
	if _, err := svc.Configure(context.Background(), ConfigureCommand{TenantID: "acme", ProviderID: "github", Preset: PresetGitHub, Actor: "admin", ClientID: "gh-client", ClientSecret: "gh-secret", Signup: SignupDomains, AllowedDomains: []string{"corp.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := login(); !errors.Is(err, ErrDenied) {
		t.Fatalf("domain policy ignored: %v", err)
	}
}

func TestConfigureValidation(t *testing.T) {
	svc, _, _, _ := newSocial(t)
	base := ConfigureCommand{TenantID: "acme", Actor: "admin", ClientID: "c", ClientSecret: "s"}
	for name, cmd := range map[string]ConfigureCommand{
		"unknown preset":             {Preset: "myspace", ProviderID: "x1"},
		"bad provider id":            {Preset: PresetGitHub, ProviderID: "GitHub!"},
		"microsoft common":           {Preset: PresetMicrosoft, ProviderID: "ms", DirectoryTenant: "common"},
		"domains without domains":    {Preset: PresetGitHub, ProviderID: "gh2", Signup: SignupDomains},
		"preset with foreign issuer": {Preset: PresetGitHub, ProviderID: "gh3", Issuer: "https://evil.example"},
	} {
		cmd.TenantID, cmd.Actor, cmd.ClientID, cmd.ClientSecret = base.TenantID, base.Actor, base.ClientID, base.ClientSecret
		if _, err := svc.Configure(context.Background(), cmd); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	views, err := svc.ListProviders(context.Background(), "acme")
	if err != nil || len(views) != 1 || views[0].ProviderID != "github" || views[0].Signup != SignupOpen {
		t.Fatalf("list: %+v %v", views, err)
	}
	if strings.Contains(views[0].ClientID+views[0].Issuer, "gh-secret") {
		t.Fatal("secret leaked")
	}
}

func TestLinkingFlow(t *testing.T) {
	svc, _, principals, accounts := newSocial(t)
	ctx := context.Background()
	if _, err := svc.BeginLink(ctx, "id:alice", "acme", "github", "https://app.example/settings"); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("unverified e-mail may not link: %v", err)
	}
	accounts.verified["alice"] = true
	target, err := svc.BeginLink(ctx, "id:alice", "acme", "github", "https://app.example/settings")
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.ProviderCallback(ctx, "acme", "github", stateOf(t, target).Get("state"), "gh-code")
	if err != nil || result.Linked != "github" || result.IDToken != "" {
		t.Fatalf("link: %+v %v", result, err)
	}
	if links, _ := svc.ListLinks(ctx, "id:alice"); len(links) != 1 || links[0].Subject != "oauth2|github|42" {
		t.Fatalf("links: %+v", links)
	}
	if len(principals.users) != 0 {
		t.Fatalf("linking must not create a federated principal: %v", principals.users)
	}

	// Signing in with the linked identity yields alice's full session.
	target, _ = svc.Begin(ctx, LoginRequest{TenantID: "acme", ProviderID: "github"})
	result, err = svc.ProviderCallback(ctx, "acme", "github", stateOf(t, target).Get("state"), "gh-code")
	if err != nil || result.IDToken != "session:alice" || result.RefreshToken != "rt:alice" || accounts.issued[0] != "alice:fed,github" {
		t.Fatalf("linked login: %+v %v %v", result, err, accounts.issued)
	}
	// MFA is never skipped.
	accounts.mfa["alice"] = true
	target, _ = svc.Begin(ctx, LoginRequest{TenantID: "acme", ProviderID: "github"})
	result, err = svc.ProviderCallback(ctx, "acme", "github", stateOf(t, target).Get("state"), "gh-code")
	if err != nil || result.MFA == nil || result.IDToken != "" || len(accounts.issued) != 1 {
		t.Fatalf("mfa bypass: %+v %v", result, err)
	}

	// Another account cannot claim the same identity.
	accounts.users["bob"] = &domain.User{Id: "bob", Email: "bob@example.com", Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}
	accounts.verified["bob"] = true
	target, _ = svc.BeginLink(ctx, "id:bob", "acme", "github", "")
	if _, err := svc.ProviderCallback(ctx, "acme", "github", stateOf(t, target).Get("state"), "gh-code"); !errors.Is(err, ErrLinkConflict) {
		t.Fatalf("identity stolen by another account: %v", err)
	}
	if removed, err := svc.Unlink(ctx, "id:bob", "acme", "github"); err != nil || removed != 0 {
		t.Fatalf("bob removed alice's link: %d %v", removed, err)
	}
	if removed, err := svc.Unlink(ctx, "id:alice", "acme", "github"); err != nil || removed != 1 {
		t.Fatalf("unlink: %d %v", removed, err)
	}
}

func TestLinkRefusedForExistingFederatedPrincipal(t *testing.T) {
	svc, _, _, accounts := newSocial(t)
	ctx := context.Background()
	target, _ := svc.Begin(ctx, LoginRequest{TenantID: "acme", ProviderID: "github"})
	if _, err := svc.ProviderCallback(ctx, "acme", "github", stateOf(t, target).Get("state"), "gh-code"); err != nil {
		t.Fatal(err)
	}
	accounts.verified["alice"] = true
	target, _ = svc.BeginLink(ctx, "id:alice", "acme", "github", "")
	if _, err := svc.ProviderCallback(ctx, "acme", "github", stateOf(t, target).Get("state"), "gh-code"); !errors.Is(err, ErrLinkConflict) {
		t.Fatalf("identity already provisioned as its own principal was linked: %v", err)
	}
}

func TestFacebookProfileAdapter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fb-token" || r.URL.Query().Get("fields") != "id,name,email" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "1234", "name": "Face", "email": "face@example.com"})
	}))
	t.Cleanup(server.Close)
	client := NewProviderClient(NewSafeHTTPClient(true), true)
	identity, err := client.FetchProfile(context.Background(), Preset{ID: PresetFacebook, ProfileURL: server.URL + "/me?fields=id,name,email"}, "fb-token")
	if err != nil || identity.Subject != "1234" || !identity.EmailVerified || identity.Email != "face@example.com" {
		t.Fatalf("facebook: %+v %v", identity, err)
	}
}
