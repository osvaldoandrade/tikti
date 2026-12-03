package services

import (
	"context"
	"errors"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestCLIConsoleProjectionPreservesLocalAndFederatedAuthority(t *testing.T) {
	for _, amr := range []string{"pwd", "saml"} {
		t.Run(amr, func(t *testing.T) {
			_, users, _, s, user := deletionServiceFixture(t)
			ctx := context.Background()
			s.codeAdminCLIEnabled = true
			home := domain.MasterTenantID
			user.CompanyId = &home
			if amr == "saml" {
				user.AuthSource = domain.AuthSourceSAML
				user.ExternalSubject = "issuer-user"
				s.platformAuthorityConfigured = true
				s.platformAdministrators = map[string]struct{}{currentPlatformAdministratorKey(home, user.Email): {}}
			}
			if err := users.UpdateUser(ctx, user); err != nil {
				t.Fatal(err)
			}
			source := deletionBearer(t, s, user, func(c jwt.MapClaims) {
				c["aud"] = domain.CodeAdminAudienceClientID
				if amr == "saml" {
					c["amr"] = []string{amr}
				}
				if amr == "saml" {
					c[platformAuthorityOriginClaim] = platformAuthorityOriginSAML
				}
			})
			in := nativeauth.CLISession{AccessToken: source, IdentityAccessToken: source, TenantID: home, PrincipalTenantID: home, AuthorizedTenants: []string{home}, Profile: "baseline", ExpiresIn: 300, TokenType: "Bearer"}
			approval, err := s.ApproveCLISession(ctx, home, &in)
			if err != nil {
				t.Fatal(err)
			}
			s.codeAdminCLIRolloutPercent = 1
			if _, err := s.ApproveCLISession(ctx, home, &in); !errors.Is(err, nativeauth.ErrCLIAuthority) {
				t.Fatal("out-of-cohort consent admitted")
			}
			if _, err := s.RedeemCLISession(ctx, approval); !errors.Is(err, nativeauth.ErrCLIAuthority) {
				t.Fatal("out-of-cohort redemption admitted")
			}
			s.codeAdminCLIRolloutPercent = 100
			out, err := s.RedeemCLISession(ctx, approval)
			if err != nil {
				t.Fatal(err)
			}
			if out.AccessToken == source || out.ExpiresIn > 300 || out.AccessToken != out.IdentityAccessToken {
				t.Fatal("native session mismatch")
			}
			claims, err := s.ValidateAccessToken(ctx, out.AccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
			if err != nil || claims["native_client_id"] != nativeauth.CLIClientID || claims[domain.PlatformPrivilegeClaim] != domain.PlatformPrivilegeAdmin {
				t.Fatal("missing current native operator identity", err)
			}
			s.codeAdminCLIRolloutPercent = 1
			if _, err := s.ValidateAccessToken(ctx, out.AccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err == nil {
				t.Fatal("active bearer survived removal from cohort")
			}
			if _, err := s.ValidateAccessToken(ctx, source, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err != nil {
				t.Fatal("reduced cohort affected browser", err)
			}
			s.codeAdminCLIRolloutPercent = 100
			s.codeAdminCLIEnabled = false
			if _, err := s.ValidateAccessToken(ctx, out.AccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err == nil {
				t.Fatal("disabled CLI bearer passed a current authority check")
			}
			if _, err := s.ValidateAccessToken(ctx, source, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err != nil {
				t.Fatal("CLI gate invalidated browser token", err)
			}
			s.codeAdminCLIEnabled = true
			if _, err := s.ApproveCLISession(ctx, home, &out); !errors.Is(err, nativeauth.ErrCLIAuthority) {
				t.Fatal("native credential used for new consent")
			}
			if _, err := s.ApproveCLISession(ctx, "unassigned", &in); !errors.Is(err, nativeauth.ErrCLIAuthority) {
				t.Fatal("changed target accepted")
			}
			if amr == "saml" {
				s.platformAdministrators = nil
			} else {
				user.TokenVersion++
				if err := users.UpdateUser(ctx, user); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.ValidateAccessToken(ctx, out.AccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err == nil {
				t.Fatal("stale authority accepted")
			}
			if _, err := s.RedeemCLISession(ctx, approval); err == nil {
				t.Fatal("redemption after revocation accepted")
			}
			s.codeAdminCLIEnabled = false
			if _, err := s.RedeemCLISession(ctx, approval); err == nil {
				t.Fatal("disabled authority issued credentials")
			}
		})
	}
}

func TestCLIUsesDistinctConsoleExchangesForTenantAndPrincipal(t *testing.T) {
	_, users, directory, s, user := deletionServiceFixture(t)
	ctx := context.Background()
	home := domain.MasterTenantID
	target := "apps"
	user.CompanyId = &home
	if err := users.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	s.codeAdminCLIEnabled = true
	for _, tenant := range []string{target, home} {
		if _, _, err := directory.PutAccessAssignment(ctx, tenant, domain.AccessPrincipalUser, user.Id, []string{"operator"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	id, _, err := s.issueIDToken(user, nil)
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
	workloadScope := "code-admin:services:read"
	principalScope := "code-admin:identity:read"
	in := nativeauth.CLISession{AccessToken: exchange(target, workloadScope), IdentityAccessToken: exchange(home, principalScope), TokenType: "Bearer", ExpiresIn: 300, TenantID: target, PrincipalTenantID: home, AuthorizedTenants: []string{home, target}, Profile: "baseline"}
	s.cliTenantEnrollment, err = nativeauth.NewCLITenantEnrollment([]string{target})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := s.ApproveCLISession(ctx, target, &in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.RedeemCLISession(ctx, approved)
	if err != nil {
		t.Fatal(err)
	}
	if out.AccessToken == out.IdentityAccessToken {
		t.Fatal("collapsed authority across tenants")
	}
	w, err := s.ValidateAccessToken(ctx, out.AccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil || w["tid"] != target || w["scope"] != workloadScope || w[nativeauth.CLITargetTenantClaim] != target {
		t.Fatal("incorrect workload authority", err)
	}
	p, err := s.ValidateAccessToken(ctx, out.IdentityAccessToken, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil || p["tid"] != home || p["scope"] != principalScope || p[nativeauth.CLITargetTenantClaim] != target {
		t.Fatal("incorrect principal authority", err)
	}
	s.cliTenantEnrollment, err = nativeauth.NewCLITenantEnrollment([]string{home})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveCLISession(ctx, target, &in); !errors.Is(err, nativeauth.ErrCLIAuthority) {
		t.Fatal("approved using the enrolled principal instead of the requested target")
	}
	if _, err := s.RedeemCLISession(ctx, approved); !errors.Is(err, nativeauth.ErrCLIAuthority) {
		t.Fatal("redeemed after removing the requested target")
	}
	for _, bearer := range []string{out.AccessToken, out.IdentityAccessToken} {
		if _, err := s.ValidateAccessToken(ctx, bearer, s.issuerBaseURL, domain.CodeAdminAudienceClientID); !errors.Is(err, domain.ErrInvalidToken) {
			t.Fatal("CLI bearer survived removal of its reviewed target")
		}
	}
	for _, bearer := range []string{in.AccessToken, in.IdentityAccessToken} {
		if _, err := s.ValidateAccessToken(ctx, bearer, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err != nil {
			t.Fatal("CLI enrollment invalidated a Console bearer")
		}
	}
}

func TestCLIRolloutMembershipIsDeterministicAndMonotonic(t *testing.T) {
	for subject, want := range map[string]int{"operator": 9, "ordinary-user": 62, "federated-user": 85} {
		bucket := cliRolloutBucket(subject)
		if bucket != want {
			t.Fatalf("wrong stable bucket %d", bucket)
		}
		for percent := 1; percent <= 100; percent++ {
			s := &userService{codeAdminCLIEnabled: true, codeAdminCLIRolloutPercent: percent}
			if got := s.cliCohortEligible(subject); got != (bucket < percent) {
				t.Fatalf("percent %d bucket %d", percent, bucket)
			}
			if s.cliCohortEligible("") {
				t.Fatal("empty principal admitted")
			}
		}
	}
}

func TestNativeCLIReissuesOnlySourceRunScope(t *testing.T) {
	ctx := context.Background()
	_, users, _, svc, user := deletionServiceFixture(t)
	home := domain.MasterTenantID
	user.CompanyId = &home
	if err := users.UpdateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	svc.codeAdminCLIEnabled = true
	for _, scope := range []string{"code-admin:runs:create", "code-admin:services:read"} {
		source := deletionBearer(t, svc, user, func(c jwt.MapClaims) { c["aud"] = domain.CodeAdminAudienceClientID; c["scope"] = scope })
		in := nativeauth.CLISession{AccessToken: source, IdentityAccessToken: source, TenantID: home, PrincipalTenantID: home, AuthorizedTenants: []string{home}, Profile: "baseline", ExpiresIn: 300, TokenType: "Bearer"}
		approval, err := svc.ApproveCLISession(ctx, home, &in)
		if err != nil {
			t.Fatal(err)
		}
		out, err := svc.RedeemCLISession(ctx, approval)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{out.AccessToken, out.IdentityAccessToken} {
			claims, err := svc.ValidateAccessToken(ctx, token, svc.issuerBaseURL, domain.CodeAdminAudienceClientID)
			if err != nil || claims["scope"] != scope {
				t.Fatalf("native authority changed, valid=%t", err == nil)
			}
		}
	}
}
