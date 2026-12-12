package services

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/mfa"
	"github.com/osvaldoandrade/tikti/internal/iam/refresh"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-121 ADR-0031 H1 (revision 11 condition 10, revision 12 conditions
// 15-16): codeAdminCLISessionBinding binds CLI bearers to their Console
// session. These tests pin both sides of the flag.

const cliBindingSID = "cli-binding-session"

type cliBindingFixture struct {
	ctx      context.Context
	client   *redis.Client
	users    repository.UserRepository
	service  *userService
	user     *domain.User
	registry *stubRegistry
}

func newCLIBindingFixture(t *testing.T, binding bool) cliBindingFixture {
	t.Helper()
	client, users, _, service, user := deletionServiceFixture(t)
	ctx := context.Background()
	home := domain.MasterTenantID
	user.CompanyId = &home
	if err := users.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	registry := &stubRegistry{active: map[string]bool{cliBindingSID: true}, versions: map[string]int64{}}
	service.sessions = registry
	service.codeAdminCLIEnabled = true
	service.codeAdminCLIRolloutPercent = 100
	service.codeAdminCLISessionBinding = binding
	return cliBindingFixture{ctx: ctx, client: client, users: users, service: service, user: user, registry: registry}
}

func (f cliBindingFixture) bearer(t *testing.T, mutate func(jwt.MapClaims)) string {
	t.Helper()
	return deletionBearer(t, f.service, f.user, func(c jwt.MapClaims) {
		c["aud"] = domain.CodeAdminAudienceClientID
		if mutate != nil {
			mutate(c)
		}
	})
}

// withSession is a Console exchange issued under the registry: sid and tver.
func withSession(c jwt.MapClaims) {
	c["sid"] = cliBindingSID
	c["tver"] = 0
}

func (f cliBindingFixture) approve(source string) (nativeauth.CLIApproval, error) {
	home := domain.MasterTenantID
	in := nativeauth.CLISession{AccessToken: source, IdentityAccessToken: source, TenantID: home, PrincipalTenantID: home,
		AuthorizedTenants: []string{home}, Profile: "baseline", ExpiresIn: 300, TokenType: "Bearer"}
	return f.service.ApproveCLISession(f.ctx, home, &in)
}

func (f cliBindingFixture) login(t *testing.T, source string) nativeauth.CLISession {
	t.Helper()
	approval, err := f.approve(source)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	out, err := f.service.RedeemCLISession(f.ctx, approval)
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	return out
}

func (f cliBindingFixture) validate(token string) (jwt.MapClaims, error) {
	return f.service.ValidateAccessToken(f.ctx, token, f.service.issuerBaseURL, domain.CodeAdminAudienceClientID)
}

func sortedKeys(c jwt.MapClaims) []string {
	keys := slices.Collect(maps.Keys(c))
	slices.Sort(keys)
	return keys
}

// The source-token matrix on both sides of the flag. Off, only the legacy
// shape is admitted, exactly as before; on, only a session-bound source is.
func TestCLISessionBindingSourceClaims(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(jwt.MapClaims)
		off    bool
		on     bool
	}{
		{"legacy: no sid, no tver", nil, true, false},
		{"sid and tver", withSession, false, true},
		{"sid without tver, tid set", func(c jwt.MapClaims) { c["sid"] = cliBindingSID }, false, false},
		{"tver without sid", func(c jwt.MapClaims) { c["tver"] = 0 }, false, false},
		{"non-integer tver", func(c jwt.MapClaims) { c["sid"], c["tver"] = cliBindingSID, 0.5 }, false, false},
		{"sid unknown to the registry", func(c jwt.MapClaims) { c["sid"], c["tver"] = "revoked-session", 0 }, false, false},
		{"empty sid", func(c jwt.MapClaims) { c["sid"], c["tver"] = "", 0 }, false, false},
		{"legacy with TOTP", func(c jwt.MapClaims) { c["amr"] = []string{"mfa", "otp", "pwd"} }, false, false},
		{"sid and tver with TOTP", func(c jwt.MapClaims) { withSession(c); c["amr"] = []string{"mfa", "otp", "pwd"} }, false, true},
		{"unknown claim", func(c jwt.MapClaims) { withSession(c); c["acr"] = "1" }, false, false},
	} {
		for _, binding := range []bool{false, true} {
			want := test.off
			if binding {
				want = test.on
			}
			f := newCLIBindingFixture(t, binding)
			_, err := f.approve(f.bearer(t, test.mutate))
			if want && err != nil {
				t.Fatalf("%s (binding %v): refused: %v", test.name, binding, err)
			}
			if !want && !errors.Is(err, nativeauth.ErrCLIAuthority) {
				t.Fatalf("%s (binding %v): error = %v, want ErrCLIAuthority", test.name, binding, err)
			}
		}
	}
}

// Without the registry there is nothing that could prove sid: binding refuses.
func TestCLISessionBindingRequiresTheRegistry(t *testing.T) {
	f := newCLIBindingFixture(t, true)
	source := f.bearer(t, withSession)
	f.service.sessions = nil
	if _, err := f.approve(source); !errors.Is(err, nativeauth.ErrCLIAuthority) {
		t.Fatalf("approved without a session registry: %v", err)
	}
}

// Off, the issued bearer has exactly the claims it had before the flag.
func TestCLISessionBindingOffKeepsTheIssuedBearer(t *testing.T) {
	f := newCLIBindingFixture(t, false)
	source := f.bearer(t, nil)
	sourceClaims, err := f.validate(source)
	if err != nil {
		t.Fatal(err)
	}
	out := f.login(t, source)
	claims, err := f.validate(out.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Concat(sortedKeys(sourceClaims), []string{"iat", "jti", "native_client_id", "native_policy", nativeauth.CLITargetTenantClaim})
	slices.Sort(want)
	want = slices.Compact(want)
	if got := sortedKeys(claims); !slices.Equal(got, want) {
		t.Fatalf("claims = %v, want %v", got, want)
	}
	// Revoking the Console session does not reach a bearer that has no sid:
	// this is the gap the flag closes.
	f.registry.active[cliBindingSID] = false
	if _, err := f.validate(out.AccessToken); err != nil {
		t.Fatalf("legacy bearer: %v", err)
	}
}

// The exact MFA lists Tikti writes, plus the legacy ones, and nothing broader.
func TestCLISessionBindingAcceptsExactlyTiktiMFALists(t *testing.T) {
	if got := mfa.AuthenticationMethodLists(); !reflect.DeepEqual(got, [][]string{{"hwk", "mfa", "pwd"}, {"mfa", "otp", "pwd"}, {"mfa", "pwd"}}) {
		t.Fatalf("Tikti's MFA lists changed: %v; review the CLI projection before accepting them", got)
	}
	for _, list := range mfa.AuthenticationMethodLists() {
		if canonical, ok := canonicalAuthenticationMethods(jwt.MapClaims{"amr": list}); !ok || !slices.Equal(canonical, list) {
			t.Fatalf("%v is not canonical", list)
		}
	}
	for _, test := range []struct {
		amr  []string
		saml bool
		want bool
	}{
		{nil, false, true},
		{[]string{"pwd"}, false, true},
		{[]string{"hwk", "mfa", "pwd"}, false, true},
		{[]string{"mfa", "otp", "pwd"}, false, true},
		{[]string{"mfa", "pwd"}, false, true},
		{[]string{"pwd", "otp", "mfa"}, false, true},
		{[]string{"mfa"}, false, false},
		{[]string{"mfa", "otp"}, false, false},
		{[]string{"hwk", "mfa", "otp", "pwd"}, false, false},
		{[]string{"fed", "oidc"}, false, false},
		{[]string{"mfa", "pwd", "saml"}, false, false},
		{[]string{"saml"}, false, false},
		{[]string{"saml"}, true, true},
		{[]string{"mfa", "otp", "pwd"}, true, false},
		{[]string{"pwd"}, true, false},
	} {
		f := newCLIBindingFixture(t, true)
		if test.saml {
			f.user.AuthSource = domain.AuthSourceSAML
			f.user.ExternalSubject = "issuer-user"
			f.service.platformAuthorityConfigured = true
			f.service.platformAdministrators = map[string]struct{}{currentPlatformAdministratorKey(*f.user.CompanyId, f.user.Email): {}}
			if err := f.users.UpdateUser(f.ctx, f.user); err != nil {
				t.Fatal(err)
			}
		}
		source := f.bearer(t, func(c jwt.MapClaims) {
			withSession(c)
			if test.amr != nil {
				c["amr"] = test.amr
			}
			if test.saml {
				c[platformAuthorityOriginClaim] = platformAuthorityOriginSAML
			}
		})
		// The method list is checked at approval; the SAML consistency check
		// runs on the projection, at redemption and at every validation, as
		// before the flag.
		approval, err := f.approve(source)
		var out nativeauth.CLISession
		if err == nil {
			out, err = f.service.RedeemCLISession(f.ctx, approval)
		}
		if err == nil {
			_, err = f.validate(out.AccessToken)
		}
		if test.want != (err == nil) {
			t.Fatalf("%v (SAML %v): error = %v, want accepted %v", test.amr, test.saml, err, test.want)
		}
	}
	// Off, every MFA list stays refused, as before.
	for _, list := range mfa.AuthenticationMethodLists() {
		f := newCLIBindingFixture(t, false)
		if _, err := f.approve(f.bearer(t, func(c jwt.MapClaims) { c["amr"] = list })); !errors.Is(err, nativeauth.ErrCLIAuthority) {
			t.Fatalf("binding off admitted %v: %v", list, err)
		}
	}
}

// A session revocation, a tver bump and a token-version bump reach the CLI
// bearer. validateSession and validateTenantSession run in
// ValidateAccessToken before the CLI branch; the branch alone would accept the
// revoked bearer, which proves where the refusal comes from.
func TestCLISessionBindingRevocationReachesTheCLIBearer(t *testing.T) {
	f := newCLIBindingFixture(t, true)
	source := f.bearer(t, withSession)
	out := f.login(t, source)
	claims, err := f.validate(out.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims["sid"] != cliBindingSID || claims["tver"] != float64(0) || claims["native_client_id"] != nativeauth.CLIClientID {
		t.Fatalf("session-bound bearer claims = %v", claims)
	}
	signed, err := f.service.verifyRS256(out.AccessToken, f.service.issuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil {
		t.Fatal(err)
	}

	f.registry.active[cliBindingSID] = false
	for name, token := range map[string]string{"CLI": out.AccessToken, "Console": source} {
		if _, err := f.validate(token); !errors.Is(err, domain.ErrInvalidToken) {
			t.Fatalf("%s bearer survived its session's revocation: %v", name, err)
		}
	}
	if err := f.service.validateCLIProjection(f.ctx, f.user, signed); err != nil {
		t.Fatalf("the CLI branch alone refused (%v): the refusal must come from validateSession", err)
	}
	f.registry.active[cliBindingSID] = true
	if _, err := f.validate(out.AccessToken); err != nil {
		t.Fatalf("restored session: %v", err)
	}

	if _, err := f.registry.RevokeTenant(f.ctx, f.user.Id, domain.MasterTenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.validate(out.AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("CLI bearer survived a tver bump: %v", err)
	}
	if _, err := f.approve(source); !errors.Is(err, nativeauth.ErrCLIAuthority) {
		t.Fatalf("a stale-tver source was approved: %v", err)
	}
	f.registry.versions[f.user.Id+"/"+domain.MasterTenantID] = 0

	f.registry.err = errors.New("registry down")
	if _, err := f.validate(out.AccessToken); !errors.Is(err, domain.ErrAuthenticationUnavailable) {
		t.Fatalf("registry outage: %v", err)
	}
	f.registry.err = nil

	f.user.TokenVersion++
	if err := f.users.UpdateUser(f.ctx, f.user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.validate(out.AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("CLI bearer survived a token-version bump: %v", err)
	}
}

// A bearer issued before the flag has no session to revoke: once the flag is
// on it is refused, and the CLI signs in again.
func TestCLISessionBindingRefusesBearersIssuedWithoutIt(t *testing.T) {
	f := newCLIBindingFixture(t, false)
	out := f.login(t, f.bearer(t, nil))
	f.service.codeAdminCLISessionBinding = true
	if _, err := f.validate(out.AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("an unbound bearer was accepted with the flag on: %v", err)
	}
}

// What stays refused with the flag on: a session-bound CLI bearer is never an
// ID token for session self-service, the CLI login issues no refresh token,
// and a projection for another tenant is a rewritten-tenant session.
func TestCLISessionBindingKeepsTheRefusals(t *testing.T) {
	f := newCLIBindingFixture(t, true)
	tokens, err := refresh.NewService(refresh.NewRedisStore(f.client), nil, audit.Discard, refresh.Policy{AbsoluteLifetime: time.Hour, IdleTimeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tokens.BindSessionIssuer(f.service)
	f.service.refresh = tokens
	out := f.login(t, f.bearer(t, withSession))

	// Session self-service (/v1/accounts/sessions/*) resolves its principal
	// with ValidateIDToken only.
	if _, err := f.service.ValidateIDToken(f.ctx, out.AccessToken, f.service.issuerBaseURL, f.service.defaultAudience); err == nil {
		t.Fatal("a CLI bearer was accepted as an ID token")
	}

	// No refresh family is started, the session carries no refresh field, and
	// a CLI bearer is not a refresh token.
	if keys, err := f.client.Keys(f.ctx, "iam:refresh:*").Result(); err != nil || len(keys) != 0 {
		t.Fatalf("refresh keys after a CLI login: %v, %v", keys, err)
	}
	sessionType := reflect.TypeOf(nativeauth.CLISession{})
	for i := range sessionType.NumField() {
		field := sessionType.Field(i)
		if strings.Contains(strings.ToLower(field.Name+field.Tag.Get("json")), "refresh") {
			t.Fatalf("the CLI session carries %s", field.Name)
		}
	}
	if _, err := tokens.Refresh(f.ctx, out.AccessToken); !errors.Is(err, refresh.ErrInvalidGrant) {
		t.Fatalf("a CLI bearer refreshed: %v", err)
	}
}

// A login for a target other than the home tenant keeps sid and tver, and
// its workload bearer is a rewritten-tenant session (tid differs from
// principal_tid). Grant writes refuse it (rewritten), and an admission lookup
// refuses a sessionTenantId other than the principal's home tenant
// (TestPlatformUpdateGrantLookupBindsTheSessionToTheRolesTenant).
func TestCLISessionBindingCrossTenantProjectionIsRewritten(t *testing.T) {
	_, users, directory, s, user := deletionServiceFixture(t)
	ctx := context.Background()
	home := domain.MasterTenantID
	target := "apps"
	user.CompanyId = &home
	if err := users.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	s.sessions = &stubRegistry{active: map[string]bool{"sid": true}, versions: map[string]int64{}}
	s.codeAdminCLIEnabled, s.codeAdminCLIRolloutPercent, s.codeAdminCLISessionBinding = true, 100, true
	for _, tenant := range []string{target, home} {
		if _, _, err := directory.PutAccessAssignment(ctx, tenant, domain.AccessPrincipalUser, user.Id, []string{"operator"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	id, _, err := s.issueIDToken(user, []string{"mfa", "otp", "pwd"})
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(tenant, scope string) string {
		t.Helper()
		r, err := s.TokenExchange(ctx, domain.TokenExchangeReq{IdToken: id, Audience: domain.CodeAdminAudienceClientID, TenantID: tenant, Scopes: []string{scope}, TTLSeconds: 300})
		if err != nil {
			t.Fatal(err)
		}
		return r.AccessToken
	}
	in := nativeauth.CLISession{AccessToken: exchange(target, "code-admin:services:read"), IdentityAccessToken: exchange(home, "code-admin:identity:read"),
		TokenType: "Bearer", ExpiresIn: 300, TenantID: target, PrincipalTenantID: home, AuthorizedTenants: []string{home, target}, Profile: "baseline"}
	approved, err := s.ApproveCLISession(ctx, target, &in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.RedeemCLISession(ctx, approved)
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.ValidateAccessToken(ctx, out.AccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil {
		t.Fatal(err)
	}
	if w["sid"] != "sid" || w["tver"] != float64(0) || w["tid"] != target || w["principal_tid"] != home {
		t.Fatalf("workload bearer = %v", w)
	}
	session := domain.PlatformUpdateGrantSession{PrincipalTenantID: claimStringValue(w, "principal_tid"), SessionTenantID: claimStringValue(w, "tid")}
	if session.PrincipalTenantID == session.SessionTenantID {
		t.Fatal("a cross-tenant CLI bearer reads as a direct session")
	}
	p, err := s.ValidateAccessToken(ctx, out.IdentityAccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil || p["sid"] != "sid" || p["tid"] != home || p[nativeauth.CLITargetTenantClaim] != target {
		t.Fatalf("identity bearer = %v, %v", p, err)
	}
}
