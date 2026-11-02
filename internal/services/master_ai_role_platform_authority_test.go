package services

import (
	"context"
	"crypto/rsa"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestMasterAIGatewayAdminRoleNameMatchesTheDomainPlatformAuthorityRole(t *testing.T) {
	if AIGatewayAdminRole(domain.MasterTenantID) != domain.MasterAIGatewayAdminRole {
		t.Fatalf("AI activation assigns %q in MASTER, platform authority keeps %q",
			AIGatewayAdminRole(domain.MasterTenantID), domain.MasterAIGatewayAdminRole)
	}
}

// Incident (Conveste, 2026-11-02): the recovered MASTER platform administrator
// enabled the AI gateway in local-tenant. Activation added local-tenant-ai-admin
// to the administrator's direct MASTER assignment, which then no longer equalled
// [ADMIN], so the Console session lost its MASTER principal and Tikti silently
// withheld code-admin:logs:platform:read. Enabling the AI gateway in MASTER must
// keep platform authority; any other extra role still withholds it.
func TestMasterAIGatewayActivationKeepsRecoveredPlatformAdministratorAuthority(t *testing.T) {
	ctx := context.Background()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	users := repository.NewRedisRepo(client)
	tenants := repository.NewTenantRepo(client)
	roles := repository.NewRoleRepo(client)
	clients := repository.NewClientRepo(client)
	directoryRepo := repository.NewIdentityDirectoryRepository(client)
	home := "conveste"
	user := &domain.User{
		Id: "existing-admin", Email: "admin@example.com", Password: "stored-password-hash",
		Role: domain.RoleAdmin, Status: domain.UserStatusActive, CompanyId: &home,
		AuthSource: domain.AuthSourcePassword, TokenVersion: 3,
	}
	if err := users.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	for _, tenantID := range []string{home, domain.MasterTenantID} {
		if _, _, err := tenants.CreateIfAbsent(ctx, &domain.Tenant{
			Id: tenantID, Slug: tenantID, Name: tenantID, Status: domain.TenantStatusActive,
			CreatedAt: time.Now().Add(-time.Hour).UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	roleScopes, valid := scopepolicy.CanonicalPermissions([]string{
		"code-admin:services:read", "code-admin:workloads:read",
	})
	if !valid {
		t.Fatal("MASTER role fixture is invalid")
	}
	for _, name := range []string{"ADMIN", "operator"} {
		if err := roles.Create(ctx, domain.MasterTenantID, &domain.Role{
			Name: name, Scope: domain.RoleScopeTenant, TenantId: domain.MasterTenantID,
			Permissions: roleScopes,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := directoryRepo.PutAccessAssignment(
		ctx, domain.MasterTenantID, domain.AccessPrincipalUser, user.Id, []string{"ADMIN"}, "",
	); err != nil {
		t.Fatal(err)
	}
	audienceScopes, valid := scopepolicy.CanonicalAudienceScopes([]string{
		"code-admin:clusters:read", "code-admin:identity:read", logsPlatformReadTestScope,
		"code-admin:services:read", domain.PlatformTenantAdminScope, "code-admin:workloads:read",
	})
	if !valid {
		t.Fatal("MASTER audience fixture is invalid")
	}
	if _, _, err := clients.EnsureManagedAudience(ctx, domain.MasterTenantID, &domain.Client{
		Id: domain.CodeAdminAudienceClientID, TenantId: domain.MasterTenantID,
		Type: domain.ClientTypeService, Status: domain.ClientStatusActive,
		AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)},
		DefaultScopes:     audienceScopes, ManagedBy: domain.CodeAdminAudienceClientManager,
	}); err != nil {
		t.Fatal(err)
	}
	homeAudienceScopes, valid := scopepolicy.CanonicalAudienceScopes([]string{
		"code-admin:clusters:read", "code-admin:services:read", "code-admin:workloads:read",
	})
	if !valid {
		t.Fatal("workload audience fixture is invalid")
	}
	if _, _, err := clients.EnsureManagedAudience(ctx, home, &domain.Client{
		Id: domain.CodeAdminAudienceClientID, TenantId: home,
		Type: domain.ClientTypeService, Status: domain.ClientStatusActive,
		AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)},
		DefaultScopes:     homeAudienceScopes, ManagedBy: domain.CodeAdminAudienceClientManager,
	}); err != nil {
		t.Fatal(err)
	}

	// The platform administrator enables the AI gateway in MASTER.
	directory := NewIdentityDirectoryService(directoryRepo, users, tenants.(repository.ExactTenantRepository), roles.(repository.ExactRoleBatchRepository), false)
	ai := NewAIGatewayIdentityService(tenants, NewRoleService(roles), clients.(AIGatewayClientStore), aiAssignmentStore(t, directory))
	if _, _, err := ai.Ensure(ctx, domain.MasterTenantID, user.Id); err != nil {
		t.Fatalf("MASTER AI activation: %v", err)
	}
	assignment, err := directoryRepo.GetAccessAssignment(ctx, domain.MasterTenantID, domain.AccessPrincipalUser, user.Id)
	if err != nil || assignment == nil ||
		!slices.Equal(assignment.Roles, []string{"ADMIN", domain.MasterAIGatewayAdminRole}) {
		t.Fatalf("activation did not reproduce the incident assignment: %#v err=%v", assignment, err)
	}

	service := NewUserService(
		users, nil, NewRoleService(roles), NewClientService(clients),
		"jwt-secret", "https://issuer", "tikti", makePEMKey(t), "kid",
		WithIdentityDirectoryAccess(directoryRepo),
		WithTenantTargetDiscoveryV2(true, []string{domain.MasterTenantID}, tenants),
	).(*userService)
	key, err := service.getRSAPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ceiling, valid := scopepolicy.CanonicalAudienceScopes(append(
		append([]string(nil), audienceScopes...), AIGatewayConsoleCeilingScopes()...,
	))
	if !valid {
		t.Fatal("Console ceiling fixture is invalid")
	}
	idToken := signTenantHomeTokenForTenant(t, "jwt-secret", user, domain.RoleAdmin, home)
	// The Console's dynamic MASTER session: discovery, server-owned ceiling and
	// no explicit scopes, exactly as code-admin-api requests it.
	consoleSession := func() *domain.TokenExchangeResp {
		t.Helper()
		out, exchangeErr := service.TokenExchange(ctx, domain.TokenExchangeReq{
			IdToken: idToken, Audience: domain.CodeAdminAudienceClientID,
			TenantID: domain.MasterTenantID, DiscoverTenantTargetsV2: true,
			ScopeCeilingV1: ceiling, TTLSeconds: 300,
		})
		if exchangeErr != nil {
			t.Fatalf("MASTER Console exchange: %v", exchangeErr)
		}
		return out
	}

	session := consoleSession()
	if session.PrincipalTenantID != domain.MasterTenantID {
		t.Fatalf("MASTER AI role removed the MASTER principal: %q", session.PrincipalTenantID)
	}
	for _, scope := range []string{logsPlatformReadTestScope, domain.PlatformTenantAdminScope, "code-admin:ai:read", "code-admin:ai:write"} {
		if !slices.Contains(session.Scopes, scope) {
			t.Fatalf("MASTER Console session lacks %s: %v", scope, session.Scopes)
		}
	}
	claims, err := utils.ValidateRS256(
		session.AccessToken, &key.(*rsa.PrivateKey).PublicKey,
		"https://issuer", domain.CodeAdminAudienceClientID,
	)
	if err != nil || claims["principal_tid"] != domain.MasterTenantID ||
		claims["role"] != string(domain.RoleAdmin) ||
		claims[domain.PlatformPrivilegeClaim] != domain.PlatformPrivilegeAdmin ||
		!slices.Equal(claims["roles"].([]interface{}), []interface{}{"ADMIN", domain.MasterAIGatewayAdminRole}) {
		t.Fatalf("unexpected MASTER claims=%v err=%v", claims, err)
	}
	if _, err = service.ValidateAccessToken(
		ctx, session.AccessToken, "https://issuer", domain.CodeAdminAudienceClientID,
	); err != nil {
		t.Fatalf("current MASTER platform token rejected: %v", err)
	}

	// Any other extra role still withholds platform authority and revokes the
	// bearer already issued.
	if _, _, err = directoryRepo.PutAccessAssignment(
		ctx, domain.MasterTenantID, domain.AccessPrincipalUser, user.Id,
		[]string{"ADMIN", domain.MasterAIGatewayAdminRole, "operator"}, repository.IdentityETag(assignment.Version),
	); err != nil {
		t.Fatal(err)
	}
	if _, err = service.ValidateAccessToken(
		ctx, session.AccessToken, "https://issuer", domain.CodeAdminAudienceClientID,
	); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("extra MASTER role kept the platform bearer valid: %v", err)
	}
	widened := consoleSession()
	if widened.PrincipalTenantID != home || slices.Contains(widened.Scopes, logsPlatformReadTestScope) {
		t.Fatalf("extra MASTER role kept platform authority: principal=%q scopes=%v",
			widened.PrincipalTenantID, widened.Scopes)
	}
}
