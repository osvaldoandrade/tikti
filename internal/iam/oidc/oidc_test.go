package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// fakeIdP is a minimal OpenID Provider.
type fakeIdP struct {
	server   *httptest.Server
	key      *rsa.PrivateKey
	kid      string
	mu       sync.Mutex
	claims   jwt.MapClaims // overrides for the next id_token
	verifier string        // expected PKCE verifier challenge
	nonce    string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp := &fakeIdP{key: key, kid: "k1"}
	mux := http.NewServeMux()
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": idp.server.URL, "authorization_endpoint": idp.server.URL + "/authorize",
			"token_endpoint": idp.server.URL + "/token", "jwks_uri": idp.server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": idp.kid, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(idp.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(idp.key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("client_secret") != "idp-secret" || base64.RawURLEncoding.EncodeToString(challenge[:]) != idp.verifier || r.PostForm.Get("code") != "good-code" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idp.idToken(t)})
	})
	return idp
}

func (idp *fakeIdP) idToken(t *testing.T) string {
	claims := jwt.MapClaims{
		"iss": idp.server.URL, "aud": "tikti-client", "sub": "idp-user-1", "email": "alice@acme.com",
		"email_verified": true, "nonce": idp.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range idp.claims {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = idp.kid
	signed, err := token.SignedString(idp.key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

type fakePrincipals struct{ users map[string]*domain.User }

func (f *fakePrincipals) ProvisionFederated(_ context.Context, tenantID, subject, email, _ string) (*domain.User, error) {
	if u, ok := f.users[tenantID+"/"+subject]; ok {
		return u, nil
	}
	u := &domain.User{Id: "u-" + subject, Email: email, Status: domain.UserStatusActive, AuthSource: domain.AuthSourceSAML}
	f.users[tenantID+"/"+subject] = u
	return u, nil
}

func (f *fakePrincipals) IssueIDTokenWithAMR(u *domain.User, amr []string, _ string) (string, int, error) {
	if u.Status != domain.UserStatusActive {
		return "", 0, domain.ErrInvalidCreds
	}
	return "tikti-id-token:" + u.Id + ":" + strings.Join(amr, ","), 3600, nil
}

func newOIDC(t *testing.T) (*Service, *fakeIdP, *fakePrincipals) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	idp := newFakeIdP(t)
	principals := &fakePrincipals{users: map[string]*domain.User{}}
	svc, err := NewService(NewRedisStore(client), NewProviderClient(NewSafeHTTPClient(true), true), principals, principals, nil,
		Options{BaseURL: "https://id.example", EncryptionKey: []byte(strings.Repeat("k", 32)), AllowedReturnOrigins: []string{"https://console.example"}, ClockSkew: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Configure(context.Background(), ConfigureCommand{TenantID: "acme", Actor: "admin", Issuer: idp.server.URL, ClientID: "tikti-client", ClientSecret: "idp-secret", AllowedDomains: []string{"acme.com"}}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	return svc, idp, principals
}

// browser is the browser-binding hash of the test user agent.
const browser = "browser-binding-1"

// begin starts a login and wires the fake IdP to the generated PKCE/nonce.
func begin(t *testing.T, svc *Service, idp *fakeIdP, returnTo string) string {
	t.Helper()
	target, err := svc.BeginLogin(context.Background(), "acme", returnTo, browser)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "https://id.example/oidc/acme/callback" || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorization request: %s", target)
	}
	idp.verifier, idp.nonce = q.Get("code_challenge"), q.Get("nonce")
	return q.Get("state")
}

func TestLoginFlowProvisionsPrincipal(t *testing.T) {
	svc, idp, principals := newOIDC(t)
	state := begin(t, svc, idp, "/dashboard")
	result, err := svc.Callback(context.Background(), "acme", state, "good-code", browser)
	if err != nil || result.ReturnTo != "/dashboard" || !strings.HasSuffix(result.IDToken, ":fed,oidc") {
		t.Fatalf("callback: %+v %v", result, err)
	}
	if _, ok := principals.users["acme/oidc|"+idp.server.URL+"|idp-user-1"]; !ok {
		t.Fatalf("principal not provisioned with namespaced subject: %v", principals.users)
	}
	if _, err := svc.Callback(context.Background(), "acme", state, "good-code", browser); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("state replay: %v", err)
	}
	view, _ := svc.Get(context.Background(), "acme")
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "idp-secret") {
		t.Fatal("client secret exposed")
	}
}

func TestCallbackRejections(t *testing.T) {
	cases := map[string]jwt.MapClaims{
		"wrong audience":     {"aud": "someone-else"},
		"expired":            {"exp": time.Now().Add(-time.Hour).Unix()},
		"wrong issuer":       {"iss": "https://evil.example"},
		"nonce mismatch":     {"nonce": "forged"},
		"unverified email":   {"email_verified": false},
		"domain not allowed": {"email": "eve@evil.com"},
		"no subject":         {"sub": nil},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			svc, idp, _ := newOIDC(t)
			state := begin(t, svc, idp, "")
			idp.claims = override
			if _, err := svc.Callback(context.Background(), "acme", state, "good-code", browser); !errors.Is(err, ErrDenied) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	t.Run("bad signature", func(t *testing.T) {
		svc, idp, _ := newOIDC(t)
		state := begin(t, svc, idp, "")
		idp.key, _ = rsa.GenerateKey(rand.Reader, 2048) // signs with a key not in the cached JWKS
		idp.kid = "k1"
		if _, err := svc.Callback(context.Background(), "acme", state, "good-code", browser); !errors.Is(err, ErrDenied) {
			t.Fatalf("forged signature accepted: %v", err)
		}
	})
	t.Run("wrong code / pkce", func(t *testing.T) {
		svc, idp, _ := newOIDC(t)
		state := begin(t, svc, idp, "")
		if _, err := svc.Callback(context.Background(), "acme", state, "stolen-code", browser); !errors.Is(err, ErrDenied) {
			t.Fatalf("bad code accepted: %v", err)
		}
	})
	t.Run("foreign tenant state", func(t *testing.T) {
		svc, idp, _ := newOIDC(t)
		state := begin(t, svc, idp, "")
		if _, err := svc.Callback(context.Background(), "globex", state, "good-code", browser); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("state used for another tenant: %v", err)
		}
	})
	t.Run("suspended principal", func(t *testing.T) {
		svc, idp, principals := newOIDC(t)
		principals.users["acme/oidc|"+idp.server.URL+"|idp-user-1"] = &domain.User{Id: "u1", Status: domain.UserStatusSuspended}
		state := begin(t, svc, idp, "")
		if _, err := svc.Callback(context.Background(), "acme", state, "good-code", browser); !errors.Is(err, ErrDenied) {
			t.Fatalf("suspended principal signed in: %v", err)
		}
	})
}

func TestKeyRolloverRefreshesJWKSOnce(t *testing.T) {
	svc, idp, _ := newOIDC(t)
	state := begin(t, svc, idp, "")
	idp.mu.Lock()
	idp.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	idp.kid = "k2"
	idp.mu.Unlock()
	svc.provider.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := svc.Callback(context.Background(), "acme", state, "good-code", browser); err != nil {
		t.Fatalf("rotated IdP key not picked up: %v", err)
	}
}

func TestReturnToAndConfigValidation(t *testing.T) {
	svc, _, _ := newOIDC(t)
	// Browsers strip TAB, CR and LF from URLs, and Go's redirect does not
	// normalize a target it cannot parse: "/\t/evil.example" would become
	// "//evil.example" in the browser.
	for _, target := range []string{
		"//evil.example", "https://evil.example/x", "javascript:alert(1)", "/\\evil", "/\t/evil.example", "/\r/evil.example",
		"/\n/evil.example", "/ /evil.example", "/\x7f/evil", "/caf\u00e9", "https://console.example@evil.example/",
		"https://console.example.evil.example/", "http://console.example/", "https:console.example", "/path#frag",
		"https://console.example/x#frag", "///evil.example", "data:text/html,x",
	} {
		if _, err := svc.BeginLogin(context.Background(), "acme", target, browser); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("open redirect %q accepted: %v", target, err)
		}
	}
	for _, target := range []string{"https://console.example/home", "/dashboard?tab=1", "/%09/stays-on-this-origin"} {
		if _, err := svc.BeginLogin(context.Background(), "acme", target, browser); err != nil {
			t.Fatalf("safe target %q rejected: %v", target, err)
		}
	}
	if got, ok := svc.cleanReturnTo("/%09/x", false); !ok || got != "/%09/x" {
		t.Fatalf("encoded tab must stay encoded: %q", got)
	}
	if _, err := svc.BeginLogin(context.Background(), "acme", "", ""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("login without a browser binding: %v", err)
	}
	if _, err := svc.BeginLogin(context.Background(), "globex", "", browser); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("unconfigured tenant: %v", err)
	}
	if _, err := svc.Configure(context.Background(), ConfigureCommand{TenantID: "acme", Actor: "a", Issuer: "ftp://x", ClientID: "c", ClientSecret: "s"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("bad issuer accepted: %v", err)
	}
	// The IAM-08 provider keeps its contract.
	for name, cmd := range map[string]ConfigureCommand{
		"preset":    {Preset: PresetGitHub},
		"signup":    {Signup: SignupOpen},
		"directory": {DirectoryTenant: "contoso.com"},
	} {
		cmd.TenantID, cmd.Actor, cmd.ClientID, cmd.ClientSecret = "acme", "a", "c", "s"
		if _, err := svc.Configure(context.Background(), cmd); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("IAM-08 provider accepted %s: %v", name, err)
		}
	}
}

// A login completed in another browser is refused (login CSRF): an attacker
// cannot plant their own callback URL in a victim's browser.
func TestCallbackFromAnotherBrowserIsRefused(t *testing.T) {
	svc, idp, principals := newOIDC(t)
	for _, binding := range []string{"", "browser-binding-2"} {
		state := begin(t, svc, idp, "")
		if _, err := svc.Callback(context.Background(), "acme", state, "good-code", binding); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("callback with binding %q accepted: %v", binding, err)
		}
	}
	if len(principals.users) != 0 {
		t.Fatalf("a refused callback provisioned a principal: %v", principals.users)
	}
}

func TestSafeHTTPClientRefusesPrivateTargets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	client := NewSafeHTTPClient(false)
	if _, err := client.Get(server.URL); err == nil || !strings.Contains(err.Error(), ErrForbiddenAddress.Error()) {
		t.Fatalf("loopback reachable: %v", err)
	}
	for _, raw := range []string{"10.1.2.3", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "8.8.8.8"} {
		want := raw == "8.8.8.8"
		if got := publicAddress(mustAddr(raw)); got != want {
			t.Fatalf("%s public=%v", raw, got)
		}
	}
}

func mustAddr(raw string) netip.Addr { return netip.MustParseAddr(raw) }
