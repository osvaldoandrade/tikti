package services

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// WithCodeAdminCLI enables only the purpose-bound Code Foundry broker.
func WithCodeAdminCLI(enabled bool, percent int) UserServiceOption {
	return func(s *userService) { s.codeAdminCLIEnabled = enabled; s.codeAdminCLIRolloutPercent = percent }
}

// The stable, domain-separated bucket keeps a principal in all later rollout stages.
func cliRolloutBucket(subject string) uint64 {
	digest := sha256.Sum256([]byte("code-admin-cli-rollout-v1\x00" + subject))
	return binary.BigEndian.Uint64(digest[:8]) % 100
}
func (s *userService) cliCohortEligible(subject string) bool {
	return s.codeAdminCLIEnabled && subject != "" && s.codeAdminCLIRolloutPercent >= 1 && s.codeAdminCLIRolloutPercent <= 100 && int(cliRolloutBucket(subject)) < s.codeAdminCLIRolloutPercent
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
		default:
			return nil, deny
		}
	}
	methods, valid := canonicalAuthenticationMethods(c)
	if !valid || !cliLoginMethods(methods) || claimStringValue(c, "scope") == "" {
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
	if session == nil || session.TenantID != tenant || session.Profile != "baseline" ||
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

func (s *userService) issueCLIProjection(ctx context.Context, projection jwt.MapClaims, deadline int64) (string, error) {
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
	if !s.cliCohortEligible(claimStringValue(a.Workload, "sub")) {
		return result, nativeauth.ErrCLIAuthority
	}
	access, err := s.issueCLIProjection(ctx, a.Workload, a.ExpiresAt)
	if err != nil {
		return result, err
	}
	identity := access
	if a.PrincipalTenantID != a.TenantID {
		identity, err = s.issueCLIProjection(ctx, a.Identity, a.ExpiresAt)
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
func cliLoginMethods(methods []string) bool {
	return len(methods) == 0 || slices.Equal(methods, []string{"pwd"}) || slices.Equal(methods, []string{"saml"})
}

func (s *userService) validateCLIProjection(ctx context.Context, u *domain.User, c jwt.MapClaims) error {
	if !s.cliCohortEligible(u.Id) || claimStringValue(c, "native_policy") != nativeauth.CLIPolicy || claimStringValue(c, "aud") != domain.CodeAdminAudienceClientID {
		return domain.ErrInvalidToken
	}
	methods, valid := canonicalAuthenticationMethods(c)
	if !valid || !cliLoginMethods(methods) || (u.AuthSource == domain.AuthSourceSAML) != slices.Equal(methods, []string{"saml"}) {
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
