package main

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/internal/workloadaccount"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type settings struct {
	tenantID         string
	tenantName       string
	email            string
	password         string
	passwordHash     string
	existingUserOnly bool
	audiencesOnly    bool
	audience         string
	scopes           []string
	workloadSubject  string
	// workloadClusterRef and workloadServiceAccountUID scope the bootstrap
	// WorkloadBinding. trustedClusterRefs is the installation's trusted
	// provider clusterRef list; with more than one entry the record MUST be
	// scoped (ADR-0022 C3, E9).
	workloadClusterRef        string
	workloadServiceAccountUID string
	trustedClusterRefs        []string
}

type stores struct {
	users       repository.UserRepository
	tenants     repository.TenantRepository
	memberships repository.MembershipRepository
	roles       repository.RoleRepository
	clients     repository.ClientRepository
	workloads   repository.WorkloadBindingRepository
	directory   repository.IdentityDirectoryRepository
}

type accountBrokerSettings struct {
	tenantID string
	audience string
	role     string
	scopes   []string
}

func bootstrap(ctx context.Context, data stores, cfg settings) error {
	if err := validateSettings(cfg); err != nil {
		return err
	}
	user, err := data.users.FindByEmail(ctx, cfg.email)
	if err != nil {
		return fmt.Errorf("get bootstrap user: %w", err)
	}
	if cfg.existingUserOnly {
		if user == nil || user.Status != domain.UserStatusActive || user.Role != domain.RoleAdmin ||
			user.AuthSource != domain.AuthSourcePassword || strings.TrimSpace(user.Password) == "" {
			return fmt.Errorf("existing bootstrap administrator is unavailable")
		}
		if err := utils.ValidatePasswordHash(user.Password); err != nil {
			return fmt.Errorf("existing bootstrap administrator credential is invalid")
		}
	}
	canonicalScopes, ok := scopepolicy.CanonicalAudienceScopes(cfg.scopes)
	if !ok {
		return fmt.Errorf("bootstrap scopes are invalid")
	}
	cfg.scopes = canonicalScopes
	if cfg.existingUserOnly {
		return bootstrapExistingUserMasterAccess(ctx, data, cfg, user)
	}
	tenant, err := data.tenants.Get(ctx, cfg.tenantID)
	if err != nil {
		return fmt.Errorf("get tenant: %w", err)
	}
	if tenant == nil {
		tenant = &domain.Tenant{
			Id: cfg.tenantID, Slug: cfg.tenantID, Name: cfg.tenantName,
			Status: domain.TenantStatusActive, CreatedAt: time.Now().UTC(),
		}
	} else {
		tenant.Name = cfg.tenantName
		tenant.Slug = cfg.tenantID
		tenant.Status = domain.TenantStatusActive
	}
	if err := data.tenants.Create(ctx, tenant); err != nil {
		return fmt.Errorf("upsert tenant: %w", err)
	}

	passwordHash := strings.TrimSpace(cfg.passwordHash)
	if passwordHash == "" {
		hash, hashErr := bcrypt.GenerateFromPassword([]byte(cfg.password), bcrypt.DefaultCost)
		if hashErr != nil {
			return fmt.Errorf("hash bootstrap password: %w", hashErr)
		}
		passwordHash = string(hash)
	}
	if user == nil {
		user = &domain.User{Id: uuid.NewString(), Email: cfg.email, CreatedAt: time.Now().UTC()}
	}
	user.Email = cfg.email
	user.Password = passwordHash
	user.Role = domain.RoleAdmin
	user.Status = domain.UserStatusActive
	user.CompanyId = &cfg.tenantID
	user.AuthSource = domain.AuthSourcePassword
	if existing, verifyErr := data.users.FindByEmail(ctx, cfg.email); verifyErr != nil {
		return fmt.Errorf("verify bootstrap user: %w", verifyErr)
	} else if existing == nil {
		if err := data.users.CreateUser(ctx, user); err != nil {
			return fmt.Errorf("create bootstrap user: %w", err)
		}
	} else if err := data.users.UpdateUser(ctx, user); err != nil {
		return fmt.Errorf("update bootstrap user: %w", err)
	}

	roleScopes := exactRolePermissions(cfg.scopes)
	if len(roleScopes) == 0 {
		return fmt.Errorf("bootstrap ADMIN role has no tenant-assignable scopes")
	}
	if err := data.roles.Create(ctx, cfg.tenantID, &domain.Role{
		Name: "ADMIN", Scope: domain.RoleScopeTenant, TenantId: cfg.tenantID,
		Permissions: roleScopes,
	}); err != nil {
		return fmt.Errorf("upsert bootstrap role: %w", err)
	}
	if data.directory != nil {
		if _, _, err := data.directory.PutAccessAssignment(ctx, cfg.tenantID, domain.AccessPrincipalUser, user.Id, []string{"ADMIN"}, ""); err != nil {
			return fmt.Errorf("upsert bootstrap access assignment: %w", err)
		}
	} else if err := data.memberships.Create(ctx, &domain.Membership{
		Id: uuid.NewString(), TenantId: cfg.tenantID, UserId: user.Id,
		Roles: []string{"ADMIN"}, CreatedAt: time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("upsert bootstrap membership: %w", err)
	}
	if err := data.clients.UpsertBootstrap(ctx, cfg.tenantID, &domain.Client{
		Id: cfg.audience, TenantId: cfg.tenantID, Type: domain.ClientTypePublic,
		AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)},
		DefaultScopes:     append([]string(nil), cfg.scopes...), Status: "ACTIVE",
	}); err != nil {
		return fmt.Errorf("upsert bootstrap client: %w", err)
	}
	if cfg.workloadSubject != "" {
		subject, valid := domain.ParseWorkloadSubject(cfg.workloadSubject)
		if !valid || data.workloads == nil {
			return fmt.Errorf("bootstrap workload subject is invalid")
		}
		if err := data.workloads.Upsert(ctx, &domain.WorkloadBinding{
			Subject: subject.Subject, Namespace: subject.Namespace, ServiceAccount: subject.ServiceAccount,
			ClusterRef: cfg.workloadClusterRef, ServiceAccountUID: cfg.workloadServiceAccountUID,
			Grants: []domain.WorkloadGrant{{
				TenantID: cfg.tenantID, Audience: domain.WorkloadTargetAudience,
				Scopes: []string{domain.WorkloadAdminScope},
			}},
			UpdatedAt: time.Now().UTC(),
		}); err != nil {
			return fmt.Errorf("upsert bootstrap workload binding: %w", err)
		}
	}
	return nil
}

// exactRolePermissions keeps the audience scopes a tenant role may hold under
// the exact role contract: custom scopes and reserved scopes the manifest
// marks tenant-assignable. Reserved global or mixed scopes (for example
// code-admin:clusters:read, code-admin:identity:read) stay in the audience
// ceiling and reach tokens through home authority or the client ceiling.
// Writing them into ADMIN made the identity directory reject every
// assignment that keeps ADMIN ("stored role contract mismatch").
func exactRolePermissions(scopes []string) []string {
	result := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if !strings.HasPrefix(scope, "code-admin:") || scopepolicy.TenantRoleAssignable(scope) {
			result = append(result, scope)
		}
	}
	return result
}

// bootstrapExistingUserMasterAccess repairs an installation that has an
// existing workload administrator but no MASTER tenant. It deliberately leaves
// the user's credential, home tenant and identity fields untouched. Every
// object is create-once or installation-managed, and conflicting state fails
// closed before the access assignment is granted.
func bootstrapExistingUserMasterAccess(ctx context.Context, data stores, cfg settings, user *domain.User) error {
	roleScopes := make([]string, 0, len(cfg.scopes))
	for _, scope := range cfg.scopes {
		if scopepolicy.TenantRoleAssignable(scope) {
			roleScopes = append(roleScopes, scope)
		}
	}
	if len(roleScopes) == 0 {
		return fmt.Errorf("existing-user MASTER role has no tenant-assignable scopes")
	}

	desiredTenant := &domain.Tenant{
		Id: cfg.tenantID, Slug: cfg.tenantID, Name: cfg.tenantName,
		Status: domain.TenantStatusActive, CreatedAt: time.Now().UTC(),
	}
	storedTenant, _, err := data.tenants.CreateIfAbsent(ctx, desiredTenant)
	if err != nil || storedTenant == nil || storedTenant.Id != desiredTenant.Id ||
		storedTenant.Slug != desiredTenant.Slug || storedTenant.Name != desiredTenant.Name ||
		storedTenant.Status != desiredTenant.Status {
		return fmt.Errorf("ensure existing-user MASTER tenant: %w", conflictOr(err, domain.ErrTenantConflict))
	}

	desiredRole := &domain.Role{
		Name: "ADMIN", Scope: domain.RoleScopeTenant, TenantId: cfg.tenantID,
		Permissions: roleScopes,
	}
	storedRole, _, err := data.roles.CreateIfAbsent(ctx, cfg.tenantID, desiredRole)
	if err != nil || storedRole == nil || storedRole.Name != desiredRole.Name ||
		storedRole.Scope != desiredRole.Scope || storedRole.TenantId != desiredRole.TenantId ||
		storedRole.ResourceId != "" || !slices.Equal(storedRole.Permissions, desiredRole.Permissions) {
		return fmt.Errorf("ensure existing-user MASTER role: %w", conflictOr(err, domain.ErrRoleConflict))
	}

	desiredClient := &domain.Client{
		Id: cfg.audience, TenantId: cfg.tenantID, Type: domain.ClientTypeService,
		AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)},
		DefaultScopes:     append([]string(nil), cfg.scopes...), Status: domain.ClientStatusActive,
		ManagedBy: domain.CodeAdminAudienceClientManager,
	}
	storedClient, _, err := data.clients.EnsureManagedAudience(ctx, cfg.tenantID, desiredClient)
	if err != nil || !domain.IsManagedCodeAdminAudience(cfg.tenantID, storedClient) ||
		!slices.Equal(storedClient.DefaultScopes, desiredClient.DefaultScopes) {
		return fmt.Errorf("ensure existing-user MASTER audience: %w", conflictOr(err, domain.ErrManagedClientConflict))
	}
	if err := reconcileExistingUserHomeAudience(ctx, data, cfg, user); err != nil {
		return err
	}

	if data.directory == nil {
		return fmt.Errorf("existing-user MASTER recovery requires the identity directory")
	}
	if _, _, err := data.directory.PutAccessAssignment(
		ctx, cfg.tenantID, domain.AccessPrincipalUser, user.Id, []string{"ADMIN"}, "",
	); err != nil {
		return fmt.Errorf("ensure existing-user MASTER access assignment: %w", err)
	}
	return nil
}

func reconcileExistingUserHomeAudience(ctx context.Context, data stores, cfg settings, user *domain.User) error {
	if user == nil || user.CompanyId == nil {
		return nil
	}
	homeTenantID := strings.TrimSpace(*user.CompanyId)
	if homeTenantID == "" || homeTenantID == cfg.tenantID {
		return nil
	}
	homeTenant, err := data.tenants.Get(ctx, homeTenantID)
	if err != nil || homeTenant == nil || homeTenant.Id != homeTenantID ||
		homeTenant.Slug != homeTenantID || homeTenant.Status != domain.TenantStatusActive {
		return fmt.Errorf("ensure existing-user home tenant: %w", conflictOr(err, domain.ErrTenantConflict))
	}

	desiredLegacy := &domain.Client{
		Id: cfg.audience, TenantId: homeTenantID, Type: domain.ClientTypePublic,
		AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)},
		DefaultScopes:     append([]string(nil), cfg.scopes...), Status: domain.ClientStatusActive,
	}
	current, err := data.clients.Get(ctx, homeTenantID, cfg.audience)
	if err != nil {
		return fmt.Errorf("read existing-user home audience: %w", err)
	}
	if domain.IsManagedCodeAdminAudience(homeTenantID, current) {
		desiredManaged := *desiredLegacy
		desiredManaged.Type = domain.ClientTypeService
		desiredManaged.ManagedBy = domain.CodeAdminAudienceClientManager
		stored, _, ensureErr := data.clients.EnsureManagedAudience(ctx, homeTenantID, &desiredManaged)
		if ensureErr != nil || !domain.IsManagedCodeAdminAudience(homeTenantID, stored) ||
			!slices.Equal(stored.DefaultScopes, desiredManaged.DefaultScopes) {
			return fmt.Errorf("ensure existing-user managed home audience: %w", conflictOr(ensureErr, domain.ErrManagedClientConflict))
		}
		return nil
	}
	if current != nil && !adoptableLegacyHomeAudience(current, desiredLegacy) {
		return fmt.Errorf("ensure existing-user legacy home audience: %w", domain.ErrManagedClientConflict)
	}
	if err := data.clients.UpsertBootstrap(ctx, homeTenantID, desiredLegacy); err != nil {
		return fmt.Errorf("ensure existing-user legacy home audience: %w", err)
	}
	stored, err := data.clients.Get(ctx, homeTenantID, cfg.audience)
	if err != nil || !sameLegacyHomeAudience(stored, desiredLegacy) {
		return fmt.Errorf("verify existing-user legacy home audience: %w", conflictOr(err, domain.ErrManagedClientConflict))
	}
	return nil
}

func adoptableLegacyHomeAudience(current, desired *domain.Client) bool {
	if !sameLegacyHomeAudienceOwner(current, desired) {
		return false
	}
	canonical, ok := scopepolicy.CanonicalAudienceScopes(current.DefaultScopes)
	if !ok {
		return false
	}
	for _, scope := range canonical {
		if !slices.Contains(desired.DefaultScopes, scope) {
			return false
		}
	}
	return true
}

func sameLegacyHomeAudience(current, desired *domain.Client) bool {
	return sameLegacyHomeAudienceOwner(current, desired) &&
		slices.Equal(current.DefaultScopes, desired.DefaultScopes)
}

// sameLegacyHomeAudienceOwner shares domain.IsBootstrapLegacyAudience with the
// runtime AI activation raise, so both accept exactly the same legacy shape.
func sameLegacyHomeAudienceOwner(current, desired *domain.Client) bool {
	return desired != nil && domain.IsBootstrapLegacyAudience(desired.TenantId, desired.Id, current)
}

func conflictOr(err error, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

// reconcileManagedCodeAdminAudiences propagates the installation's current
// Code Admin audience ceiling to every active tenant audience owned by Tikti.
// Legacy PUBLIC home audiences normally remain untouched. audiencesOnly also
// updates the exact bootstrap MASTER audience, but never creates or adopts one.
func reconcileManagedCodeAdminAudiences(ctx context.Context, data stores, cfg settings) error {
	if data.tenants == nil || data.clients == nil || cfg.audience != domain.CodeAdminAudienceClientID {
		return fmt.Errorf("managed Code Admin audience reconciliation is invalid")
	}
	desiredScopes, ok := scopepolicy.CanonicalAudienceScopes(cfg.scopes)
	if !ok {
		return fmt.Errorf("managed Code Admin audience scopes are invalid")
	}

	var offset uint64
	for {
		tenants, next, err := data.tenants.List(ctx, offset, 200)
		if err != nil {
			return fmt.Errorf("list managed Code Admin audience tenants: %w", err)
		}
		for index := range tenants {
			tenant := &tenants[index]
			if tenant.Status != domain.TenantStatusActive || tenant.Id == domain.MasterTenantID && !cfg.audiencesOnly {
				continue
			}
			desired := &domain.Client{
				Id: cfg.audience, TenantId: tenant.Id, Type: domain.ClientTypeService,
				AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)},
				DefaultScopes:     append([]string(nil), desiredScopes...), Status: domain.ClientStatusActive,
				ManagedBy: domain.CodeAdminAudienceClientManager,
			}
			current, readErr := data.clients.Get(ctx, tenant.Id, cfg.audience)
			if readErr != nil {
				return fmt.Errorf("read tenant %q Code Admin audience: %w", tenant.Id, readErr)
			}
			legacyPublic := *desired
			legacyPublic.Type = domain.ClientTypePublic
			legacyPublic.ManagedBy = ""
			if cfg.audiencesOnly {
				bootstrapHome := tenant.Id == domain.MasterTenantID && sameLegacyHomeAudienceOwner(current, &legacyPublic)
				if !domain.IsManagedCodeAdminAudience(tenant.Id, current) && !bootstrapHome {
					continue
				}
				reconciler, ok := data.clients.(repository.ExistingAudienceScopeReconciler)
				if !ok {
					return fmt.Errorf("audience-only reconciliation requires conditional client updates")
				}
				if _, err := reconciler.ReconcileCodeAdminAudienceScopes(ctx, tenant.Id, current, desiredScopes); err != nil {
					return fmt.Errorf("reconcile tenant %q audience ceiling: %w", tenant.Id, err)
				}
				continue
			}
			if sameLegacyHomeAudienceOwner(current, &legacyPublic) {
				continue
			}
			stored, _, ensureErr := data.clients.EnsureManagedAudience(ctx, tenant.Id, desired)
			if ensureErr != nil || !domain.IsManagedCodeAdminAudience(tenant.Id, stored) ||
				!slices.Equal(stored.DefaultScopes, desiredScopes) {
				return fmt.Errorf(
					"ensure tenant %q Code Admin audience: %w",
					tenant.Id, conflictOr(ensureErr, domain.ErrManagedClientConflict),
				)
			}
		}
		if next == "" {
			return nil
		}
		nextOffset, parseErr := strconv.ParseUint(next, 10, 64)
		if parseErr != nil || nextOffset <= offset {
			return fmt.Errorf("managed Code Admin audience tenant cursor is invalid")
		}
		offset = nextOffset
	}
}

func bootstrapAccountBrokers(ctx context.Context, data stores, brokers []accountBrokerSettings) error {
	desired := make([]config.WorkloadAccountBFFClientConfig, 0, len(brokers))
	for _, broker := range brokers {
		desired = append(desired, config.WorkloadAccountBFFClientConfig{
			TenantID: broker.tenantID, Namespace: "workload-" + broker.tenantID,
			ServiceAccount: broker.audience, Audience: broker.audience,
			Role: broker.role, Scopes: append([]string(nil), broker.scopes...), TTLSeconds: 900,
		})
	}
	return workloadaccount.Reconcile(ctx, data.tenants, data.roles, data.clients, desired)
}

func validateSettings(cfg settings) error {
	if strings.TrimSpace(cfg.tenantID) == "" || strings.TrimSpace(cfg.tenantName) == "" {
		return fmt.Errorf("tenant id and name are required")
	}
	if strings.TrimSpace(cfg.email) == "" {
		return fmt.Errorf("bootstrap email is required")
	}
	if cfg.existingUserOnly {
		if cfg.tenantID != domain.MasterTenantID || cfg.tenantName != domain.MasterTenantName {
			return fmt.Errorf("existing-user-only bootstrap is restricted to the MASTER tenant")
		}
		if cfg.audience != domain.CodeAdminAudienceClientID {
			return fmt.Errorf("existing-user-only bootstrap requires the Code Admin audience")
		}
		if cfg.password != "" || cfg.passwordHash != "" {
			return fmt.Errorf("existing-user-only bootstrap cannot accept credential input")
		}
		if cfg.workloadSubject != "" || cfg.workloadClusterRef != "" || cfg.workloadServiceAccountUID != "" {
			return fmt.Errorf("existing-user-only bootstrap cannot bind a workload subject")
		}
	} else if cfg.password != "" && cfg.passwordHash != "" {
		return fmt.Errorf("bootstrap password and password hash are mutually exclusive")
	} else if cfg.passwordHash != "" {
		if err := utils.ValidatePasswordHash(cfg.passwordHash); err != nil {
			return fmt.Errorf("bootstrap password hash is invalid: %w", err)
		}
	} else if len(cfg.password) < 12 {
		return fmt.Errorf("a bootstrap password of at least 12 characters is required")
	}
	if strings.TrimSpace(cfg.audience) == "" || len(cfg.scopes) == 0 {
		return fmt.Errorf("bootstrap audience and scopes are required")
	}
	if _, ok := scopepolicy.CanonicalAudienceScopes(cfg.scopes); !ok {
		return fmt.Errorf("bootstrap scopes are invalid")
	}
	if cfg.workloadSubject != "" {
		if _, valid := domain.ParseWorkloadSubject(cfg.workloadSubject); !valid {
			return fmt.Errorf("bootstrap workload subject is invalid")
		}
	}
	return validateWorkloadScope(cfg)
}

// validateWorkloadScope enforces ADR-0022 C3: whenever more than one workload
// provider is trusted, the bootstrap WorkloadBinding is scoped to exactly one
// trusted clusterRef, so the same namespace/ServiceAccount name on another
// cluster can never use it.
func validateWorkloadScope(cfg settings) error {
	seen := make(map[string]struct{}, len(cfg.trustedClusterRefs))
	for _, clusterRef := range cfg.trustedClusterRefs {
		if !domain.ValidWorkloadClusterRef(clusterRef) {
			return fmt.Errorf("bootstrap trusted clusterRef is invalid")
		}
		if _, duplicate := seen[clusterRef]; duplicate {
			return fmt.Errorf("bootstrap trusted clusterRef is duplicated")
		}
		seen[clusterRef] = struct{}{}
	}
	if cfg.workloadSubject == "" {
		if cfg.workloadClusterRef != "" || cfg.workloadServiceAccountUID != "" {
			return fmt.Errorf("bootstrap workload scope requires a workload subject")
		}
		return nil
	}
	if cfg.workloadClusterRef == "" {
		if len(cfg.trustedClusterRefs) > 1 {
			return fmt.Errorf("bootstrap workload binding requires a clusterRef when more than one provider is trusted")
		}
	} else if _, trusted := seen[cfg.workloadClusterRef]; !trusted {
		return fmt.Errorf("bootstrap workload clusterRef is not a trusted provider")
	}
	if cfg.workloadServiceAccountUID != "" && !domain.ValidWorkloadObjectUID(cfg.workloadServiceAccountUID) {
		return fmt.Errorf("bootstrap workload ServiceAccount UID is invalid")
	}
	return nil
}
