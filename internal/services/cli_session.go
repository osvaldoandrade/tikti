package services

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/osvaldoandrade/tikti/internal/iam/mfa"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// WithCodeAdminCLI enables only the purpose-bound Code Foundry broker.
func WithCodeAdminCLI(enabled bool, percent int) UserServiceOption {
	return func(s *userService) { s.codeAdminCLIEnabled = enabled; s.codeAdminCLIRolloutPercent = percent }
}

func WithCLITenantEnrollment(targets nativeauth.CLITenantEnrollment) UserServiceOption {
	return func(s *userService) { s.cliTenantEnrollment = targets }
}

// WithCLISessionBinding binds every CLI bearer to the Console session it was
// derived from (codeAdminCLISessionBinding, CFP-121 ADR-0031 revisions 10-12,
// H1). Enabled, a source token must carry sid, and tver for its tid; the
// issued bearers keep both, so a session revocation or a tenant-version bump
// reaches them on their next validation; and Tikti's own MFA method lists are
// accepted. Disabled, the projection is exactly the one without it.
func WithCLISessionBinding(enabled bool) UserServiceOption {
	return func(s *userService) { s.codeAdminCLISessionBinding = enabled }
}

// The stable, domain-separated bucket keeps a principal in all later rollout stages.
func cliRolloutBucket(subject string) int {
	digest := sha256.Sum256([]byte("code-admin-cli-rollout-v1\x00" + subject))
	return int(binary.BigEndian.Uint64(digest[:8]) % 100)
}
func (s *userService) cliCohortEligible(subject string) bool {
	return s.codeAdminCLIEnabled && subject != "" && s.codeAdminCLIRolloutPercent >= 1 && s.codeAdminCLIRolloutPercent <= 100 && cliRolloutBucket(subject) < s.codeAdminCLIRolloutPercent
}

func (s *userService) cliSource(ctx context.Context, raw, tenant string) (jwt.MapClaims, error) {
	deny := nativeauth.ErrCLIAuthority
	if !s.codeAdminCLIEnabled || !validRoleTenantID(tenant) || len(raw) == 0 || len(raw) > 32<<10 {
		return nil, deny
	}
	c, err := s.ValidateAccessToken(ctx, raw, s.issuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil {
		return nil, deny
	}
	if subject := claimStringValue(c, "sub"); subject == "" || claimStringValue(c, "email") == "" || claimStringValue(c, "tid") != tenant {
		return nil, deny
	}
	// Accept the exact human Console exchange claim vocabulary. New principal
	// types require an explicit eligibility decision before this boundary.
	for k := range c {
		switch k {
		case "iss", "aud", "sub", "email", "role", "roles", "tid", "principal_tid", "ver", "exp", "iat", "jti", "scope", "amr", domain.PlatformPrivilegeClaim, platformAuthorityOriginClaim:
		case "sid", "tver":
			// Session claims belong to the projection only when it is bound
			// to its session; otherwise they stay refused as before.
			if !s.codeAdminCLISessionBinding {
				return nil, deny
			}
		default:
			return nil, deny
		}
	}
	if s.codeAdminCLISessionBinding && !s.cliSessionClaims(c) {
		return nil, deny
	}
	methods, valid := canonicalAuthenticationMethods(c)
	if !valid || !s.cliLoginMethods(methods) || claimStringValue(c, "scope") == "" {
		return nil, deny
	}
	if _, isWorkload := domain.ParseWorkloadSubject(claimStringValue(c, "sub")); isWorkload {
		return nil, deny
	}
	return c, nil
}

func (s *userService) ApproveCLISession(ctx context.Context, tenant string, session *nativeauth.CLISession) (nativeauth.CLIApproval, error) {
	var a nativeauth.CLIApproval
	deny := nativeauth.ErrCLIAuthority
	if session == nil || session.TenantID != tenant || !s.cliTenantEnrollment.Allows(tenant) || session.Profile != "baseline" ||
		session.TokenType != "Bearer" || session.ExpiresIn < 1 || len(session.AuthorizedTenants) > 100 ||
		!slices.Contains(session.AuthorizedTenants, tenant) {
		return a, deny
	}
	principal := session.PrincipalTenantID
	if principal == "" {
		principal = tenant
	}
	if !slices.Contains(session.AuthorizedTenants, principal) {
		return a, deny
	}
	w, err := s.cliSource(ctx, session.AccessToken, tenant)
	if err != nil {
		return a, err
	}
	if !s.cliCohortEligible(claimStringValue(w, "sub")) {
		return a, deny
	}
	p, err := s.cliSource(ctx, session.IdentityAccessToken, principal)
	if err != nil {
		return a, err
	}
	wMethods, _ := canonicalAuthenticationMethods(w)
	pMethods, _ := canonicalAuthenticationMethods(p)
	if claimStringValue(w, "sub") != claimStringValue(p, "sub") || claimStringValue(w, "email") != claimStringValue(p, "email") || !slices.Equal(wMethods, pMethods) {
		return a, deny
	}
	wVersion, wOK := tokenVersion(w)
	pVersion, pOK := tokenVersion(p)
	if !wOK || !pOK || wVersion != pVersion {
		return a, deny
	}
	if tenant == principal && session.IdentityAccessToken != session.AccessToken {
		return a, deny
	}
	for _, id := range session.AuthorizedTenants {
		if !validRoleTenantID(id) {
			return a, deny
		}
	}
	workloadDeadline, _ := w.GetExpirationTime()
	principalDeadline, _ := p.GetExpirationTime()
	if workloadDeadline == nil || principalDeadline == nil {
		return a, deny
	}
	deadline := min(workloadDeadline.Unix(), principalDeadline.Unix(), time.Now().Unix()+int64(min(session.ExpiresIn, 3600)))
	if deadline <= time.Now().Unix() {
		return a, deny
	}
	return nativeauth.CLIApproval{
		Workload: w, Identity: p, TenantID: tenant, PrincipalTenantID: principal,
		AuthorizedTenants: slices.Clone(session.AuthorizedTenants), ExpiresAt: deadline,
	}, nil
}

func (s *userService) issueCLIProjection(ctx context.Context, projection jwt.MapClaims, target string, deadline int64) (string, error) {
	sourceExpiry, err := projection.GetExpirationTime()
	if err != nil || sourceExpiry == nil || deadline > sourceExpiry.Unix() || deadline <= time.Now().Unix() {
		return "", nativeauth.ErrCLIAuthority
	}
	claims := maps.Clone(projection)
	claims["jti"] = uuid.NewString()
	claims["iat"] = time.Now().Unix()
	claims["exp"] = deadline
	claims["native_client_id"] = nativeauth.CLIClientID
	claims["native_policy"] = nativeauth.CLIPolicy
	claims[nativeauth.CLITargetTenantClaim] = target
	key, err := s.getRSAPrivateKey()
	if err != nil {
		return "", nativeauth.ErrUnavailable
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	if s.jwksKeyID != "" {
		token.Header["kid"] = s.jwksKeyID
	}
	signed, err := token.SignedString(key)
	if err != nil {
		return "", nativeauth.ErrUnavailable
	}
	if _, err = s.ValidateAccessToken(ctx, signed, s.issuerBaseURL, domain.CodeAdminAudienceClientID); err != nil {
		return "", nativeauth.ErrCLIAuthority
	}
	return signed, nil
}

func (s *userService) RedeemCLISession(ctx context.Context, a nativeauth.CLIApproval) (nativeauth.CLISession, error) {
	var result nativeauth.CLISession
	if !s.cliTenantEnrollment.Allows(a.TenantID) || claimStringValue(a.Workload, "tid") != a.TenantID ||
		claimStringValue(a.Identity, "tid") != a.PrincipalTenantID || !s.cliCohortEligible(claimStringValue(a.Workload, "sub")) {
		return result, nativeauth.ErrCLIAuthority
	}
	access, err := s.issueCLIProjection(ctx, a.Workload, a.TenantID, a.ExpiresAt)
	if err != nil {
		return result, err
	}
	identity := access
	if a.PrincipalTenantID != a.TenantID {
		identity, err = s.issueCLIProjection(ctx, a.Identity, a.TenantID, a.ExpiresAt)
		if err != nil {
			return result, err
		}
	}
	remaining := a.ExpiresAt - time.Now().Unix()
	if remaining < 1 {
		return result, nativeauth.ErrCLIAuthority
	}
	return nativeauth.CLISession{
		AccessToken: access, IdentityAccessToken: identity, TokenType: "Bearer", ExpiresIn: int(remaining),
		TenantID: a.TenantID, PrincipalTenantID: a.PrincipalTenantID, AuthorizedTenants: slices.Clone(a.AuthorizedTenants),
		Scopes: strings.Fields(claimStringValue(a.Workload, "scope")), Profile: "baseline",
	}, nil
}

// Password and OOB Console sessions historically omit AMR. Preserve the
// original claim and bind its use to a current local directory principal.
// With session binding, the exact lists Tikti's own MFA finalization writes
// (internal/iam/mfa) after a password or an e-mail sign-in code are also
// accepted, and nothing broader: no federated or partial MFA list.
func (s *userService) cliLoginMethods(methods []string) bool {
	if len(methods) == 0 || slices.Equal(methods, []string{"pwd"}) || slices.Equal(methods, []string{"saml"}) {
		return true
	}
	if !s.codeAdminCLISessionBinding {
		return false
	}
	written := append(mfa.AuthenticationMethodLists(), mfa.AuthenticationMethodListsAfter([]string{emailSignInFactor})...)
	for _, list := range written {
		if slices.Equal(methods, list) {
			return true
		}
	}
	return false
}

// cliSessionClaims reports whether a session-bound CLI token (source or
// projection) names its session: a sid, which only a configured registry can
// prove, and, when it has a tid, that tenant's tver. ValidateAccessToken
// proves both against the registry before the CLI branch runs, so a revoked
// session or a bumped tenant version refuses the CLI bearer as it refuses the
// Console bearer.
func (s *userService) cliSessionClaims(c jwt.MapClaims) bool {
	if s.sessions == nil || claimStringValue(c, "sid") == "" {
		return false
	}
	if claimStringValue(c, "tid") == "" {
		return true
	}
	return cliTenantVersionClaim(c["tver"])
}

// cliTenantVersionClaim accepts a tver as Tikti signs it: a non-negative
// integer number.
func cliTenantVersionClaim(raw any) bool {
	switch value := raw.(type) {
	case float64:
		return value >= 0 && value <= 1<<53 && value == math.Trunc(value)
	case json.Number:
		version, err := value.Int64()
		return err == nil && version >= 0
	default:
		return false
	}
}

func (s *userService) validateCLIProjection(ctx context.Context, u *domain.User, c jwt.MapClaims) error {
	if !s.cliCohortEligible(u.Id) || !s.cliTenantEnrollment.AllowsProjection(c) ||
		claimStringValue(c, "native_policy") != nativeauth.CLIPolicy || claimStringValue(c, "aud") != domain.CodeAdminAudienceClientID {
		return domain.ErrInvalidToken
	}
	methods, valid := canonicalAuthenticationMethods(c)
	if !valid || !s.cliLoginMethods(methods) || (u.AuthSource == domain.AuthSourceSAML) != slices.Equal(methods, []string{"saml"}) {
		return domain.ErrInvalidToken
	}
	// A bearer issued before binding was enabled has no session to revoke:
	// it is refused, and the CLI signs in again (its lifetime is at most one
	// hour).
	if s.codeAdminCLISessionBinding && !s.cliSessionClaims(c) {
		return domain.ErrInvalidToken
	}
	if _, tenantScoped := c["roles"]; tenantScoped {
		return s.validateCurrentAccessTokenAuthority(ctx, u, c)
	}
	// Legacy principal tokens carry a global role instead of a tenant-role
	// list. Recheck that role and its current permissions at each validation.
	privilege := ""
	if claimStringValue(c, platformAuthorityOriginClaim) == platformAuthorityOriginSAML {
		privilege = domain.PlatformPrivilegeAdmin
	}
	target := claimStringValue(c, "tid")
	if derefString(u.CompanyId) != target && !slices.Contains(s.listTenantIDs(ctx, u.Id), target) {
		return domain.ErrInvalidToken
	}
	if claimStringValue(c, "role") != string(effectiveUserRole(u, privilege)) || !s.scopesAllowed(ctx, claimStringValue(c, "tid"), u, strings.Fields(claimStringValue(c, "scope")), privilege) {
		return domain.ErrInvalidToken
	}
	return nil
}
