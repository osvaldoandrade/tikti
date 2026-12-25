package services

import (
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type tenantScopedTokenAuthorization struct {
	roles                      []string
	permissions                []string
	legacyCreatorAdministrator bool
}

type tenantDiscoveryAuthorization struct {
	tenantID                      string
	principalTenantID             string
	directoryPrincipal            bool
	directMasterPlatformAuthority bool
	authorizedTenants             []string
	roles                         []string
	scopes                        []string
}

type tenantDiscoverySnapshot struct {
	principalTenantID             string
	directMasterPlatformAuthority bool
	authorizedTenants             []string
	authorizations                map[string]tenantScopedTokenAuthorization
}

const (
	tenantFeatureAdministrationScope = "code-admin:features:write"
	tenantIdentityWriteScope         = "code-admin:identity:write"
	tenantSecretReadScope            = "code-admin:secrets:read"  // #nosec G101 -- public authorization scope, not a credential.
	tenantSecretWriteScope           = "code-admin:secrets:write" // #nosec G101 -- public authorization scope, not a credential.
	maximumMembershipsScanned        = 500
	maximumAuthorizedTenantTargets   = 100
	maximumMembershipRoles           = 500
	maximumDynamicMembershipRoles    = 100
	maximumDiscoveryRoleLookups      = 500
)

// legacyCreatorAdministratorScopes are the tenant-assignable scopes added to
// the platform after the first <tenant>-admin roles were stored. Every one is a
// scope the holder of code-admin:identity:write may already put in a role of
// that tenant and assign.
var legacyCreatorAdministratorScopes = []string{
	tenantSecretReadScope, tenantSecretWriteScope, communications.ScopeRead, communications.ScopeWrite,
}

func WithTenantScopedTokenClaimsV1(enabled bool, tenants []string, tenantRepo repository.TenantRepository) UserServiceOption {
	return func(service *userService) {
		service.tenantRepo = tenantRepo
		service.tenantScopedTokenClaimsV1 = enabled
		service.tenantScopedTokenAllowlist = make(map[string]struct{}, len(tenants))
		for _, tenantID := range tenants {
			service.tenantScopedTokenAllowlist[tenantID] = struct{}{}
		}
	}
}

func WithTenantTargetDiscoveryV2(enabled bool, principalTenants []string, tenantRepo repository.TenantRepository) UserServiceOption {
	return func(service *userService) {
		service.tenantRepo = tenantRepo
		service.tenantTargetDiscoveryV2 = enabled
		service.tenantTargetDiscoveryV2Principals = make(map[string]struct{}, len(principalTenants))
		for _, tenantID := range principalTenants {
			service.tenantTargetDiscoveryV2Principals[tenantID] = struct{}{}
		}
	}
}

func (s *userService) tenantScopedTokenTarget(requested string) (string, bool) {
	if s == nil || !s.tenantScopedTokenClaimsV1 || requested == "" {
		return "", false
	}
	canonical := strings.ToLower(strings.TrimSpace(requested))
	if _, protected := s.tenantScopedTokenAllowlist[canonical]; !protected {
		return "", false
	}
	if canonical != requested {
		return "", true
	}
	return requested, true
}

func (s *userService) resolveTenantScopedTokenAuthorization(ctx context.Context, user *domain.User, target string) (tenantScopedTokenAuthorization, error) {
	return s.resolveTenantScopedAuthorization(ctx, user, target, false)
}

// resolveTenantScopedAIAuthorization resolves the same membership, tenant
// state and role lookups as resolveTenantScopedTokenAuthorization, but a role
// that is not an exact tenant role definition (the MASTER bootstrap ADMIN role
// carries platform scopes: its lookup reports a stored role contract mismatch)
// or whose permissions are not canonical contributes nothing instead of
// refusing every AI token of its holder. Skipping only removes permissions; AI
// authority comes from the exact tenant AI roles. Any other lookup failure,
// membership or tenant state still fails closed.
func (s *userService) resolveTenantScopedAIAuthorization(ctx context.Context, user *domain.User, target string) (tenantScopedTokenAuthorization, error) {
	return s.resolveTenantScopedAuthorization(ctx, user, target, true)
}

func (s *userService) resolveTenantScopedAuthorization(ctx context.Context, user *domain.User, target string, skipNonCanonicalRoles bool) (tenantScopedTokenAuthorization, error) {
	if user == nil || user.Status != domain.UserStatusActive || !validRoleTenantID(target) || s.tenantRepo == nil || s.directoryAccess == nil && s.exactMembershipRepo == nil {
		return tenantScopedTokenAuthorization{}, domain.ErrInvalidTenant
	}
	tenantIDs, exceeded, err := s.accessTenantIDs(ctx, user.Id)
	if err != nil || exceeded || len(tenantIDs) == 0 || !containsString(tenantIDs, target) {
		return tenantScopedTokenAuthorization{}, domain.ErrInvalidTenant
	}
	var selectedRoles []string
	for _, tenantID := range tenantIDs {
		roles, roleErr := s.accessTenantRoles(ctx, user.Id, tenantID)
		if roleErr != nil {
			return tenantScopedTokenAuthorization{}, domain.ErrInvalidTenant
		}
		if tenantID == target {
			selectedRoles = roles
		}
	}
	tenant, err := s.tenantRepo.Get(ctx, target)
	if err != nil || tenant == nil || tenant.Id != target || tenant.Status != domain.TenantStatusActive {
		return tenantScopedTokenAuthorization{}, domain.ErrInvalidTenant
	}
	if s.roleSvc == nil {
		return tenantScopedTokenAuthorization{}, domain.ErrUnauthorizedScope
	}
	permissions := make(map[string]struct{})
	legacyCreatorAdministrator := false
	for _, roleName := range selectedRoles {
		role, roleErr := s.roleSvc.GetByName(ctx, target, roleName)
		if skipNonCanonicalRoles && repository.IsStoredRoleContractMismatch(roleErr) {
			// A stored role that is not an exact tenant role definition (the
			// bootstrap ADMIN with platform scopes) cannot grant AI authority.
			continue
		}
		if roleErr != nil || role == nil || role.Name != roleName {
			return tenantScopedTokenAuthorization{}, domain.ErrUnauthorizedScope
		}
		if !scopepolicy.ValidCanonicalPermissions(role.Permissions) {
			if skipNonCanonicalRoles {
				continue
			}
			return tenantScopedTokenAuthorization{}, domain.ErrUnauthorizedScope
		}
		for _, permission := range role.Permissions {
			permissions[permission] = struct{}{}
		}
		legacyCreatorAdministrator = legacyCreatorAdministrator ||
			roleName == target+"-admin" && slices.Contains(role.Permissions, tenantIdentityWriteScope)
	}
	resolved := make([]string, 0, len(permissions))
	for permission := range permissions {
		resolved = append(resolved, permission)
	}
	sort.Strings(resolved)
	return tenantScopedTokenAuthorization{
		roles: selectedRoles, permissions: resolved,
		legacyCreatorAdministrator: legacyCreatorAdministrator,
	}, nil
}

func canonicalMembershipRoles(values []string) ([]string, bool) {
	if len(values) < 1 || len(values) > maximumMembershipRoles {
		return nil, false
	}
	out := append([]string(nil), values...)
	sort.Strings(out)
	for index, value := range out {
		if !validRoleName(value) || index > 0 && out[index-1] == value {
			return nil, false
		}
	}
	return out, true
}

func (s *userService) resolveTenantDiscoveryAuthorization(
	ctx context.Context,
	user *domain.User,
	target string,
	home string,
	signedRole string,
	scopeCeiling []string,
	requestedScopes []string,
	dynamicTargets bool,
	metricMode string,
	platformPrivilege string,
	directoryPrincipal bool,
) (tenantDiscoveryAuthorization, error) {
	homeValid := validSignedHome(user, home, signedRole, platformPrivilege)
	if directoryPrincipal {
		homeValid = validDirectoryPrincipalHome(user, home, signedRole, platformPrivilege)
	}
	if target == "" || strings.TrimSpace(target) != target || !validRoleTenantID(target) ||
		!homeValid || s.clientSvc == nil {
		return tenantDiscoveryAuthorization{}, domain.ErrInvalidTenant
	}
	discovery, err := s.discoverTenantTargets(ctx, user, home, dynamicTargets, metricMode, directoryPrincipal, platformPrivilege)
	if err != nil || !slices.Contains(discovery.authorizedTenants, target) {
		return tenantDiscoveryAuthorization{}, domain.ErrInvalidTenant
	}
	ceiling, ok := scopepolicy.CanonicalAudienceScopes(scopeCeiling)
	if !ok {
		return tenantDiscoveryAuthorization{}, domain.ErrInvalidArgument
	}
	client, err := s.clientSvc.GetClient(ctx, target, domain.CodeAdminAudienceClientID)
	if err != nil {
		return tenantDiscoveryAuthorization{}, err
	}
	var clientDefaults []string
	if client != nil {
		clientDefaults = client.DefaultScopes
	}
	if target == home {
		canonical, valid := scopepolicy.CanonicalAudienceScopes(clientDefaults)
		if !validHomeAudienceClient(target, client) || !valid || len(canonical) != len(clientDefaults) {
			return tenantDiscoveryAuthorization{}, domain.ErrInvalidAudience
		}
		clientDefaults = canonical
	} else if !domain.IsManagedCodeAdminAudience(target, client) ||
		!scopepolicy.ValidCanonicalAudienceScopes(clientDefaults) {
		return tenantDiscoveryAuthorization{}, domain.ErrInvalidAudience
	}
	roles, authority, err := s.targetAuthority(
		ctx, user, target, home, signedRole, clientDefaults, dynamicTargets, discovery.authorizations, platformPrivilege,
		directoryPrincipal,
	)
	if err != nil {
		return tenantDiscoveryAuthorization{}, err
	}
	effective := intersectScopeSets(clientDefaults, authority, ceiling)
	if len(requestedScopes) > 0 {
		requested, valid := scopepolicy.CanonicalAudienceScopes(requestedScopes)
		if !valid {
			return tenantDiscoveryAuthorization{}, domain.ErrUnauthorizedScope
		}
		if !subset(requested, effective) {
			return tenantDiscoveryAuthorization{}, domain.ErrUnauthorizedScope
		}
		effective = requested
	}
	if len(effective) == 0 {
		return tenantDiscoveryAuthorization{}, domain.ErrUnauthorizedScope
	}
	return tenantDiscoveryAuthorization{
		tenantID: target, principalTenantID: discovery.principalTenantID, directoryPrincipal: directoryPrincipal,
		directMasterPlatformAuthority: discovery.directMasterPlatformAuthority && target == domain.MasterTenantID,
		authorizedTenants:             discovery.authorizedTenants, roles: roles, scopes: effective,
	}, nil
}

func validHomeAudienceClient(tenantID string, client *domain.Client) bool {
	if client == nil || client.Id != domain.CodeAdminAudienceClientID || client.TenantId != tenantID ||
		client.Status != domain.ClientStatusActive ||
		!slices.Equal(client.AllowedGrantTypes, []string{string(domain.GrantTypeTokenExchange)}) {
		return false
	}
	if client.ManagedBy == "" {
		return client.Type == domain.ClientTypePublic && client.SecretHash == ""
	}
	return domain.IsManagedCodeAdminAudience(tenantID, client)
}

func (s *userService) authorizedTenantTargets(
	ctx context.Context,
	user *domain.User,
	home string,
	dynamicTargets bool,
) ([]string, error) {
	metricMode := "v1"
	if dynamicTargets {
		metricMode = "v2"
	}
	discovery, err := s.discoverTenantTargets(ctx, user, home, dynamicTargets, metricMode, false, "")
	return discovery.authorizedTenants, err
}

func (s *userService) discoverTenantTargets(
	ctx context.Context,
	user *domain.User,
	home string,
	dynamicTargets bool,
	metricMode string,
	directoryPrincipal bool,
	platformPrivilege string,
) (tenantDiscoverySnapshot, error) {
	tenantLocalFederated := isTenantLocalFederatedPrincipal(user, home)
	platformFederated := trustedFederatedPlatformPrincipal(user, home, platformPrivilege)
	if user == nil || user.Status != domain.UserStatusActive || s.tenantRepo == nil ||
		!tenantLocalFederated && s.directoryAccess == nil && s.exactMembershipRepo == nil {
		return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
	}
	homeTenant, err := s.tenantRepo.Get(ctx, home)
	if err != nil || homeTenant == nil || homeTenant.Id != home || homeTenant.Status != domain.TenantStatusActive {
		return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
	}
	var tenantIDs []string
	if platformFederated {
		tenants, next, listErr := s.tenantRepo.List(ctx, 0, maximumAuthorizedTenantTargets+1)
		if listErr != nil || next != "" || len(tenants) > maximumAuthorizedTenantTargets {
			s.tenantDiscoveryMetrics.observeOmission(metricMode, "target_limit")
			return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
		}
		for _, tenant := range tenants {
			if tenant.Status == domain.TenantStatusActive {
				tenantIDs = append(tenantIDs, tenant.Id)
			}
		}
	} else if !tenantLocalFederated {
		var exceeded bool
		tenantIDs, exceeded, err = s.accessTenantIDs(ctx, user.Id)
		if err != nil || exceeded {
			if exceeded {
				s.tenantDiscoveryMetrics.observeOmission(metricMode, "membership_limit")
			}
			return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
		}
	}
	if directoryPrincipal && !slices.Contains(tenantIDs, home) {
		return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
	}
	allowed := map[string]struct{}{home: {}}
	authorizations := make(map[string]tenantScopedTokenAuthorization, len(tenantIDs))
	resolvedRoleLookups := 0
	for _, tenantID := range tenantIDs {
		if !dynamicTargets {
			if _, canary := s.tenantScopedTokenAllowlist[tenantID]; !canary {
				s.tenantDiscoveryMetrics.observeOmission(metricMode, "not_in_v1_cohort")
				continue
			}
		}
		var roles []string
		if !platformFederated {
			var readErr error
			roles, readErr = s.accessTenantRoles(ctx, user.Id, tenantID)
			if readErr != nil {
				return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
			}
		}
		if dynamicTargets && len(roles) > maximumDynamicMembershipRoles {
			s.tenantDiscoveryMetrics.observeOmission(metricMode, "role_budget_exceeded")
			return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
		}
		tenant, tenantErr := s.tenantRepo.Get(ctx, tenantID)
		if tenantErr != nil {
			return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
		}
		if tenant == nil || tenant.Id != tenantID || tenant.Status != domain.TenantStatusActive {
			s.tenantDiscoveryMetrics.observeOmission(metricMode, "tenant_inactive")
			continue
		}
		if dynamicTargets && !platformFederated && (tenantID != home || directoryPrincipal) {
			client, clientErr := s.clientSvc.GetClient(ctx, tenantID, domain.CodeAdminAudienceClientID)
			if clientErr != nil || !domain.IsManagedCodeAdminAudience(tenantID, client) ||
				!scopepolicy.ValidCanonicalAudienceScopes(client.DefaultScopes) {
				s.tenantDiscoveryMetrics.observeOmission(metricMode, "audience_unavailable")
				continue
			}
		}
		if dynamicTargets && !platformFederated && (tenantID != home || directoryPrincipal) {
			if len(roles) > maximumDiscoveryRoleLookups-resolvedRoleLookups {
				s.tenantDiscoveryMetrics.observeOmission(metricMode, "role_budget_exceeded")
				return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
			}
			resolvedRoleLookups += len(roles)
			authorization, resolvable := s.resolveMembershipRoleAuthorization(ctx, tenantID, roles)
			if !resolvable {
				s.tenantDiscoveryMetrics.observeOmission(metricMode, "role_unresolvable")
				continue
			}
			authorizations[tenantID] = authorization
		}
		allowed[tenantID] = struct{}{}
		if dynamicTargets && len(allowed) > maximumAuthorizedTenantTargets {
			s.tenantDiscoveryMetrics.observeOmission(metricMode, "target_limit")
			return tenantDiscoverySnapshot{}, domain.ErrInvalidTenant
		}
	}
	principalTenantID := home
	directMasterPlatformAuthority := false
	if dynamicTargets {
		if authorization, authorized := authorizations[domain.MasterTenantID]; authorized &&
			slices.Contains(authorization.roles, string(domain.RoleAdmin)) &&
			s.recoveredMasterPlatformAdministrator(ctx, user) {
			principalTenantID = domain.MasterTenantID
			directMasterPlatformAuthority = true
		}
	}
	result := make([]string, 0, len(allowed))
	for tenantID := range allowed {
		result = append(result, tenantID)
	}
	sort.Strings(result)
	return tenantDiscoverySnapshot{
		principalTenantID:             principalTenantID,
		directMasterPlatformAuthority: directMasterPlatformAuthority,
		authorizedTenants:             result,
		authorizations:                authorizations,
	}, nil
}

// recoveredMasterPlatformAdministrator recognizes only the installation
// recovery contract: an active password administrator whose legacy home is a
// workload tenant and who has an exact direct ADMIN assignment in MASTER
// (domain.MasterPlatformAdministratorRoles, which also keeps the MASTER AI
// admin role that AI gateway activation adds to that administrator).
// Group inheritance and similarly named tenant roles cannot confer platform
// authority.
func (s *userService) recoveredMasterPlatformAdministrator(ctx context.Context, user *domain.User) bool {
	if s == nil || s.directoryAccess == nil || user == nil || user.Status != domain.UserStatusActive ||
		user.AuthSource != domain.AuthSourcePassword || user.Role != domain.RoleAdmin || user.CompanyId == nil {
		return false
	}
	home := strings.TrimSpace(*user.CompanyId)
	if home == "" || home == domain.MasterTenantID {
		return false
	}
	assignment, err := s.directoryAccess.GetAccessAssignment(
		ctx, domain.MasterTenantID, domain.AccessPrincipalUser, user.Id,
	)
	return err == nil && assignment != nil && assignment.TenantID == domain.MasterTenantID &&
		assignment.PrincipalType == domain.AccessPrincipalUser && assignment.PrincipalID == user.Id &&
		domain.MasterPlatformAdministratorRoles(assignment.Roles)
}

func isTenantLocalFederatedPrincipal(user *domain.User, home string) bool {
	return user != nil && user.AuthSource == domain.AuthSourceSAML && user.CompanyId != nil &&
		strings.TrimSpace(*user.CompanyId) == home && strings.TrimSpace(user.ExternalSubject) != ""
}

func trustedFederatedPlatformPrincipal(user *domain.User, home, platformPrivilege string) bool {
	return isTenantLocalFederatedPrincipal(user, home) && home == domain.MasterTenantID &&
		user.Role == domain.RoleAdmin && platformPrivilege == domain.PlatformPrivilegeAdmin
}

func (s *userService) accessTenantIDs(ctx context.Context, userID string) ([]string, bool, error) {
	if s.directoryAccess != nil {
		return s.directoryAccess.ListEffectiveTenantIDs(ctx, userID, maximumMembershipsScanned)
	}
	return s.exactMembershipRepo.ListTenantIDsByUserExactBounded(ctx, userID, maximumMembershipsScanned)
}

func (s *userService) accessTenantRoles(ctx context.Context, userID, tenantID string) ([]string, error) {
	if s.directoryAccess != nil {
		roles, _, err := s.directoryAccess.GetEffectiveTenantRoles(ctx, userID, tenantID)
		if err != nil {
			return nil, err
		}
		canonical, valid := canonicalMembershipRoles(roles)
		if !valid {
			return nil, domain.ErrInvalidTenant
		}
		return canonical, nil
	}
	membership, err := s.exactMembershipRepo.GetExact(ctx, tenantID, userID)
	if err != nil || membership == nil || membership.TenantId != tenantID || membership.UserId != userID {
		return nil, domain.ErrInvalidTenant
	}
	roles, valid := canonicalMembershipRoles(membership.Roles)
	if !valid {
		return nil, domain.ErrInvalidTenant
	}
	return roles, nil
}

func (s *userService) resolveMembershipRoleAuthorization(
	ctx context.Context,
	tenantID string,
	roles []string,
) (tenantScopedTokenAuthorization, bool) {
	if s.roleSvc == nil {
		return tenantScopedTokenAuthorization{}, false
	}
	permissions := make(map[string]struct{})
	legacyCreatorAdministrator := false
	for _, roleName := range roles {
		role, err := s.roleSvc.GetByName(ctx, tenantID, roleName)
		if err != nil || role == nil || role.Name != roleName || !scopepolicy.ValidCanonicalPermissions(role.Permissions) {
			return tenantScopedTokenAuthorization{}, false
		}
		for _, permission := range role.Permissions {
			permissions[permission] = struct{}{}
		}
		legacyCreatorAdministrator = legacyCreatorAdministrator ||
			roleName == tenantID+"-admin" && slices.Contains(role.Permissions, tenantIdentityWriteScope)
	}
	resolved := make([]string, 0, len(permissions))
	for permission := range permissions {
		resolved = append(resolved, permission)
	}
	sort.Strings(resolved)
	return tenantScopedTokenAuthorization{
		roles: append([]string(nil), roles...), permissions: resolved,
		legacyCreatorAdministrator: legacyCreatorAdministrator,
	}, true
}

func (s *userService) targetAuthority(
	ctx context.Context,
	user *domain.User,
	target string,
	home string,
	signedRole string,
	candidates []string,
	dynamicTargets bool,
	authorizations map[string]tenantScopedTokenAuthorization,
	platformPrivilege string,
	directoryPrincipal bool,
) ([]string, []string, error) {
	if target == home && !directoryPrincipal {
		return nil, homeAuthority(user, signedRole, candidates, platformPrivilege), nil
	}
	if trustedFederatedPlatformPrincipal(user, home, platformPrivilege) {
		return nil, homeAuthority(user, signedRole, candidates, platformPrivilege), nil
	}
	var authorization tenantScopedTokenAuthorization
	if dynamicTargets {
		var authorized bool
		authorization, authorized = authorizations[target]
		if !authorized {
			return nil, nil, domain.ErrInvalidTenant
		}
	} else {
		strict, protected := s.tenantScopedTokenTarget(target)
		if !protected || strict == "" {
			return nil, nil, domain.ErrInvalidTenant
		}
		var err error
		authorization, err = s.resolveTenantScopedTokenAuthorization(ctx, user, strict)
		if err != nil {
			return nil, nil, err
		}
	}
	authority := make([]string, 0, len(authorization.permissions)+len(candidates))
	for _, permission := range authorization.permissions {
		if scopepolicy.TenantRoleAssignable(permission) {
			authority = append(authority, permission)
		}
	}
	if authorization.legacyCreatorAdministrator {
		// Creator roles and memberships are immutable. Older automatically
		// generated <tenant>-admin roles therefore cannot absorb the later
		// Tenant Secret and Communications scopes. Grant only those server-known
		// scopes, and only while they remain inside the managed client and
		// request ceilings.
		for _, candidate := range candidates {
			if slices.Contains(legacyCreatorAdministratorScopes, candidate) {
				authority = append(authority, candidate)
			}
		}
	}
	if !directoryPrincipal {
		authority = append(authority, homeGlobalAuthority(user, signedRole, candidates, platformPrivilege)...)
	}
	return authorization.roles, normalizePermissions(authority), nil
}

func (s *userService) resolveDiscoveryHome(
	ctx context.Context,
	user *domain.User,
	signedHome string,
	signedRole string,
	platformPrivilege string,
) (string, bool, error) {
	if user == nil || user.Status != domain.UserStatusActive {
		return "", false, domain.ErrInvalidTenant
	}
	if user.CompanyId != nil {
		if !validSignedHome(user, signedHome, signedRole, platformPrivilege) {
			return "", false, domain.ErrInvalidTenant
		}
		return signedHome, false, nil
	}
	// A global directory user has no legacy company membership and its signed
	// ID token intentionally omits tid. Derive a stable principal from the
	// server-authoritative effective assignments instead of accepting a caller-
	// supplied home or silently manufacturing a default membership.
	if signedHome != "" || signedRole != string(effectiveUserRole(user, platformPrivilege)) {
		return "", false, domain.ErrInvalidTenant
	}
	tenantIDs, exceeded, err := s.accessTenantIDs(ctx, user.Id)
	if err != nil || exceeded || len(tenantIDs) == 0 {
		return "", false, domain.ErrInvalidTenant
	}
	home := tenantIDs[0]
	if !validDirectoryPrincipalHome(user, home, signedRole, platformPrivilege) {
		return "", false, domain.ErrInvalidTenant
	}
	return home, true, nil
}

func validSignedHome(user *domain.User, home, signedRole string, platformPrivilege ...string) bool {
	return user != nil && user.Status == domain.UserStatusActive && validRoleTenantID(home) &&
		user.CompanyId != nil && *user.CompanyId == home && signedRole == string(effectiveUserRole(user, platformPrivilege...))
}

func validDirectoryPrincipalHome(user *domain.User, home, signedRole string, platformPrivilege ...string) bool {
	return user != nil && user.Status == domain.UserStatusActive && user.CompanyId == nil &&
		validRoleTenantID(home) && signedRole == string(effectiveUserRole(user, platformPrivilege...))
}

// withheldFromCompanyAdministrator reports the scopes of the platform
// administrator alone. The built-in COMPANY_ADMIN holds every other scope of its
// audience client, so a platform scope that joins the client has to be named
// here. The Communications one approves senders, raises limits and clears the
// platform's kill switch (CFP-122).
func withheldFromCompanyAdministrator(scope string) bool {
	return scope == domain.PlatformTenantAdminScope || scope == communications.ScopePlatform
}

func homeAuthority(user *domain.User, signedRole string, candidates []string, platformPrivilege ...string) []string {
	role := effectiveUserRole(user, platformPrivilege...)
	if user == nil || signedRole != string(role) {
		return nil
	}
	switch role {
	case domain.RoleAdmin:
		return append([]string(nil), candidates...)
	case domain.RoleCompanyAdmin:
		result := make([]string, 0, len(candidates))
		for _, scope := range candidates {
			if !withheldFromCompanyAdministrator(scope) {
				result = append(result, scope)
			}
		}
		return result
	default:
		return nil
	}
}

func homeGlobalAuthority(user *domain.User, signedRole string, candidates []string, platformPrivilege ...string) []string {
	fromHome := homeAuthority(user, signedRole, candidates, platformPrivilege...)
	result := make([]string, 0, len(fromHome))
	for _, scope := range fromHome {
		// Feature writes are requested only by Code Admin's fixed, short-lived
		// tenant-admin profile. Preserve the exact target-membership boundary,
		// while allowing the signed built-in ADMIN and COMPANY_ADMIN identities
		// to perform that elevation without delegating it to a custom tenant role.
		if scopepolicy.RequiresHomeAuthority(scope) || scope == tenantFeatureAdministrationScope {
			result = append(result, scope)
		}
	}
	return result
}

func intersectScopeSets(first []string, others ...[]string) []string {
	result := append([]string(nil), first...)
	for _, values := range others {
		allowed := make(map[string]struct{}, len(values))
		for _, value := range values {
			allowed[value] = struct{}{}
		}
		filtered := result[:0]
		for _, value := range result {
			if _, exists := allowed[value]; exists {
				filtered = append(filtered, value)
			}
		}
		result = filtered
	}
	return append([]string(nil), result...)
}
