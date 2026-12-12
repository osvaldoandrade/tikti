package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-121 S3 security review (High): a CLI login approved for one tenant also
// issues an identity bearer for the principal's home tenant, with the home
// session's sid and tver and tid equal to principal_tid. Before the target
// binding that bearer passed a MASTER_ADMIN admission in the home tenant
// although only the target tenant's CLI enrollment had been checked.
// authentication.nativeTargetTenantId binds a native bearer to the tenant its
// login was approved for.

// pugNativeTarget is a CLI bearer's presented authentication with the given
// approved target (nil: not stated).
func pugNativeTarget(target *string) *domain.PlatformUpdateAuthentication {
	authentication := pugAuthentication()
	authentication.NativeClientID = ptrString(nativeauth.CLIClientID)
	authentication.NativeTargetTenantID = target
	return authentication
}

func TestPlatformUpdateNativeTargetBinding(t *testing.T) {
	s := &platformUpdateGrantService{nativeClientBinding: true}
	for _, test := range []struct {
		name           string
		authentication *domain.PlatformUpdateAuthentication
		sessionTenant  string
		want           error
	}{
		{"CLI, target is the session tenant", pugNativeTarget(ptrString(pugOperatorHome)), pugOperatorHome, nil},
		{"CLI, target not stated", pugNativeTarget(nil), pugOperatorHome, domain.ErrInvalidArgument},
		{"CLI, empty target", pugNativeTarget(ptrString("")), pugOperatorHome, domain.ErrInvalidArgument},
		{"CLI, target is another tenant (cross-tenant identity bearer)", pugNativeTarget(ptrString("apps")), pugOperatorHome, domain.ErrPlatformUpdateGrantDenied},
		{"CLI, no session tenant", pugNativeTarget(ptrString(pugOperatorHome)), "", domain.ErrPlatformUpdateGrantDenied},
		{"Console, target not stated", pugNative(ptrString("")), pugOperatorHome, nil},
		{"Console, empty target", func() *domain.PlatformUpdateAuthentication {
			a := pugNative(ptrString(""))
			a.NativeTargetTenantID = ptrString("")
			return a
		}(), pugOperatorHome, nil},
		{"Console naming a target", func() *domain.PlatformUpdateAuthentication {
			a := pugNative(ptrString(""))
			a.NativeTargetTenantID = ptrString(pugOperatorHome)
			return a
		}(), pugOperatorHome, domain.ErrInvalidArgument},
		{"target without a client", func() *domain.PlatformUpdateAuthentication {
			a := pugAuthentication()
			a.NativeTargetTenantID = ptrString(pugOperatorHome)
			return a
		}(), pugOperatorHome, domain.ErrInvalidArgument},
	} {
		if err := s.nativeClientAllowed(platformUpdateNativeActionLookup, test.authentication, test.sessionTenant); !errors.Is(err, test.want) || (test.want == nil) != (err == nil) {
			t.Fatalf("%s: %v, want %v", test.name, err, test.want)
		}
	}
	// Grant writes and revocations stay closed to the CLI whatever its target.
	for _, action := range []platformUpdateNativeAction{platformUpdateNativeActionGrant, platformUpdateNativeActionRevoke} {
		if err := s.nativeClientAllowed(action, pugNativeTarget(ptrString(pugOperatorHome)), pugOperatorHome); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
			t.Fatalf("%s accepted a CLI bearer: %v", action, err)
		}
	}
	// Off, the field is not part of the contract: stated, alone or with a
	// client, it is invalid; absent, nothing changes.
	off := &platformUpdateGrantService{}
	for name, authentication := range map[string]*domain.PlatformUpdateAuthentication{
		"target alone": func() *domain.PlatformUpdateAuthentication {
			a := pugAuthentication()
			a.NativeTargetTenantID = ptrString(pugOperatorHome)
			return a
		}(),
		"client and target": pugNativeTarget(ptrString(pugOperatorHome)),
		"empty target": func() *domain.PlatformUpdateAuthentication {
			a := pugAuthentication()
			a.NativeTargetTenantID = ptrString("")
			return a
		}(),
	} {
		if err := off.nativeClientAllowed(platformUpdateNativeActionLookup, authentication, pugOperatorHome); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("off, %s: %v", name, err)
		}
	}
	if err := off.nativeClientAllowed(platformUpdateNativeActionLookup, pugAuthentication(), pugOperatorHome); err != nil {
		t.Fatalf("off, no native field: %v", err)
	}
}

// The lookup answers granted only for a CLI bearer whose approved target is
// its session tenant, and never offers step-up to one that is not, even when
// its recent authentication is stale.
func TestPlatformUpdateGrantLookupRequiresTheNativeTarget(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name    string
		binding bool
		target  *string
		granted bool
	}{
		{"binding on, target is the home tenant", true, ptrString(pugOperatorHome), true},
		{"binding on, target not stated", true, nil, false},
		{"binding on, empty target", true, ptrString(""), false},
		{"binding on, target is another tenant", true, ptrString("apps"), false},
		{"binding off, target stated", false, ptrString(pugOperatorHome), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPUGFixture(t)
			f.service.nativeClientBinding = test.binding
			f.mustBootstrap(t, pugBootstrap())
			for _, purpose := range []domain.PlatformUpdateGrantLookupPurpose{domain.PlatformUpdateGrantLookupPurposeAdmission, domain.PlatformUpdateGrantLookupPurposeRecheck} {
				got := f.service.Lookup(ctx, pugAdmission(pugNativeTarget(test.target), purpose))
				if got.Granted != test.granted || got.StepUpRequired {
					t.Fatalf("%s lookup = %+v, want granted %v", purpose, got, test.granted)
				}
			}
			f.auth.authenticatedAt = pugNow.Add(-time.Hour)
			got := f.service.Lookup(ctx, pugAdmission(pugNativeTarget(test.target), domain.PlatformUpdateGrantLookupPurposeAdmission))
			if got.Granted || got.StepUpRequired != test.granted {
				t.Fatalf("stale lookup = %+v, want stepUpRequired %v", got, test.granted)
			}
		})
	}
	// Off, a lookup that carries neither native field answers as before.
	f := newPUGFixture(t)
	f.mustBootstrap(t, pugBootstrap())
	if got := f.service.Lookup(ctx, pugAdmission(pugAuthentication(), domain.PlatformUpdateGrantLookupPurposeAdmission)); !got.Granted || got.StepUpRequired {
		t.Fatalf("binding off, Console lookup = %+v", got)
	}
}

// apiPresentedAuthentication is what the API (S5) forwards from a verified
// bearer: sid, ver, tid, tver, native_client_id ("" for a Console bearer) and
// native_cli_target_tid (absent for a Console bearer).
func apiPresentedAuthentication(claims jwt.MapClaims) *domain.PlatformUpdateAuthentication {
	version := 0
	if raw, ok := claims["ver"].(float64); ok {
		version = int(raw)
	}
	authentication := &domain.PlatformUpdateAuthentication{SessionID: claimStringValue(claims, "sid"), TokenVersion: &version,
		SessionTenantID: claimStringValue(claims, "tid"), NativeClientID: ptrString(claimStringValue(claims, "native_client_id"))}
	if raw, ok := claims["tver"].(float64); ok {
		tver := int64(raw)
		authentication.TenantVersion = &tver
	}
	if target, ok := claims[nativeauth.CLITargetTenantClaim].(string); ok {
		authentication.NativeTargetTenantID = &target
	}
	return authentication
}

// The finding end to end: a real CLI login approved for an enrolled tenant,
// by a principal whose home (operator) tenant is not enrolled, yields an
// identity bearer that validates, and its forwarded authentication is refused
// for a MASTER_ADMIN admission. A login approved for the home tenant needs the
// home tenant's enrollment, and then is admitted.
func TestCLICrossTenantIdentityBearerIsRefusedForAdmission(t *testing.T) {
	ctx := context.Background()
	_, users, directory, s, user := deletionServiceFixture(t)
	home, target := pugOperatorHome, "apps"
	user.CompanyId = &home
	if err := users.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	s.sessions = &stubRegistry{active: map[string]bool{"sid": true}, versions: map[string]int64{}}
	s.codeAdminCLIEnabled, s.codeAdminCLIRolloutPercent, s.codeAdminCLISessionBinding = true, 100, true
	enroll := func(tenants ...string) {
		t.Helper()
		enrollment, err := nativeauth.NewCLITenantEnrollment(tenants)
		if err != nil {
			t.Fatal(err)
		}
		s.cliTenantEnrollment = enrollment
	}
	enroll(target)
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
	validate := func(token string) jwt.MapClaims {
		t.Helper()
		claims, err := s.ValidateAccessToken(ctx, token, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
		if err != nil {
			t.Fatalf("validate: %v", err)
		}
		return claims
	}

	// The grants side: the principal holds MASTER_ADMIN and authenticated
	// recently. The stub registry's sid is not in the registry's wire format;
	// the grants fixture's session stands in for it.
	pug := newPUGFixture(t)
	pug.service.nativeClientBinding = true
	pug.mustBootstrap(t, pugBootstrap())
	admit := func(claims jwt.MapClaims, mutate func(*domain.PlatformUpdateAuthentication)) domain.PlatformUpdateGrantLookupResponse {
		authentication := apiPresentedAuthentication(claims)
		authentication.SessionID = pugSID
		pug.auth.tokenVersion = *authentication.TokenVersion
		if mutate != nil {
			mutate(authentication)
		}
		return pug.service.Lookup(ctx, pugAdmission(authentication, domain.PlatformUpdateGrantLookupPurposeAdmission))
	}

	// Cross-tenant login: target enrolled, home not.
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
	identity := validate(out.IdentityAccessToken)
	if identity["tid"] != home || identity["principal_tid"] != home || identity[nativeauth.CLITargetTenantClaim] != target {
		t.Fatalf("identity bearer = %v", identity)
	}
	if got := admit(identity, nil); got.Granted || got.StepUpRequired {
		t.Fatalf("the cross-tenant identity bearer was admitted: %+v", got)
	}
	if got := admit(identity, func(a *domain.PlatformUpdateAuthentication) { a.NativeTargetTenantID = nil }); got.Granted || got.StepUpRequired {
		t.Fatalf("the identity bearer without its target was admitted: %+v", got)
	}
	// Control: the same authentication naming the home tenant as its target
	// is admitted, so the refusal above is the target binding alone.
	if got := admit(identity, func(a *domain.PlatformUpdateAuthentication) { a.NativeTargetTenantID = ptrString(home) }); !got.Granted {
		t.Fatalf("control lookup = %+v", got)
	}
	// The workload bearer stays a rewritten-tenant session, refused as well.
	if got := admit(validate(out.AccessToken), nil); got.Granted || got.StepUpRequired {
		t.Fatalf("the cross-tenant workload bearer was admitted: %+v", got)
	}

	// A login approved for the home tenant requires its own enrollment.
	source := exchange(home, "code-admin:identity:read")
	same := nativeauth.CLISession{AccessToken: source, IdentityAccessToken: source, TokenType: "Bearer", ExpiresIn: 300,
		TenantID: home, PrincipalTenantID: home, AuthorizedTenants: []string{home}, Profile: "baseline"}
	if _, err := s.ApproveCLISession(ctx, home, &same); !errors.Is(err, nativeauth.ErrCLIAuthority) {
		t.Fatalf("a login for the unenrolled home tenant was approved: %v", err)
	}
	enroll(target, home)
	approved, err = s.ApproveCLISession(ctx, home, &same)
	if err != nil {
		t.Fatal(err)
	}
	out, err = s.RedeemCLISession(ctx, approved)
	if err != nil {
		t.Fatal(err)
	}
	if out.AccessToken != out.IdentityAccessToken {
		t.Fatal("a same-tenant login issued two bearers")
	}
	direct := validate(out.AccessToken)
	if direct["tid"] != home || direct[nativeauth.CLITargetTenantClaim] != home {
		t.Fatalf("same-tenant bearer = %v", direct)
	}
	if got := admit(direct, nil); !got.Granted || got.StepUpRequired {
		t.Fatalf("the same-tenant CLI bearer was refused: %+v", got)
	}
}
