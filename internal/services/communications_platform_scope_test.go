package services

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// The Console signs in by discovery: no requested scope and the whole ceiling.
// The Communications platform scope is in every tenant's client and in that
// ceiling, and only the platform administrator may receive it (CFP-122).
func TestCommunicationsPlatformScopeDiscoveryV2(t *testing.T) {
	const tenantWrite = "code-admin:communications:write"
	for _, tc := range []struct {
		name, home, privilege, target string
		role                          domain.UserRole
		requested                     []string
		wantPlatform                  bool
		wantErr                       error
	}{
		{name: "platform administrator at home", home: domain.MasterTenantID, role: domain.RoleAdmin,
			privilege: domain.PlatformPrivilegeAdmin, target: domain.MasterTenantID, wantPlatform: true},
		{name: "platform administrator in another tenant", home: domain.MasterTenantID, role: domain.RoleAdmin,
			privilege: domain.PlatformPrivilegeAdmin, target: "bereia", wantPlatform: true},
		{name: "MASTER administrator without provenance", home: domain.MasterTenantID, role: domain.RoleAdmin, target: domain.MasterTenantID},
		{name: "tenant administrator", home: "bereia", role: domain.RoleCompanyAdmin, target: "bereia"},
		{name: "tenant administrator asks for it", home: "bereia", role: domain.RoleCompanyAdmin, target: "bereia",
			requested: []string{communications.ScopePlatform}, wantErr: domain.ErrUnauthorizedScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			server := miniredis.RunT(t)
			redisClient := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { _ = redisClient.Close() })
			users, tenants := repository.NewRedisRepo(redisClient), repository.NewTenantRepo(redisClient)
			for _, tenantID := range []string{domain.MasterTenantID, "bereia"} {
				if err := tenants.Create(ctx, &domain.Tenant{Id: tenantID, Slug: tenantID, Name: tenantID, Status: domain.TenantStatusActive}); err != nil {
					t.Fatal(err)
				}
			}
			user, _, err := users.UpsertFromSAML(ctx, tc.home, "administrator", "administrator@example.test", "Administrator",
				[]string{string(tc.role)}, domain.MergeStrategyExternalSubject)
			if err != nil {
				t.Fatal(err)
			}
			user.Role = tc.role
			if err = users.UpdateUser(ctx, &user); err != nil {
				t.Fatal(err)
			}
			ceiling, valid := scopepolicy.CanonicalAudienceScopes(append(
				append([]string(nil), productionBootstrapHomeScopes...), communications.ScopePlatform, tenantWrite,
			))
			if !valid || !slices.Contains(ceiling, communications.ScopePlatform) {
				t.Fatal("invalid scope fixture")
			}
			clients := &mockClientService{getClientFn: func(_ context.Context, tenant, audience string) (*domain.Client, error) {
				return &domain.Client{Id: audience, TenantId: tenant, Type: domain.ClientTypeService, Status: domain.ClientStatusActive,
					AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)}, ManagedBy: domain.CodeAdminAudienceClientManager,
					DefaultScopes: append([]string(nil), ceiling...)}, nil
			}}
			service := NewUserService(users, nil, nil, clients, "session-secret", "https://issuer", "tikti", makePEMKey(t), "kid",
				WithTenantTargetDiscoveryV2(true, []string{domain.MasterTenantID}, tenants),
				WithIdentityDirectoryAccess(repository.NewIdentityDirectoryRepository(redisClient)),
				WithCurrentPlatformAdministrators([]config.SAMLPlatformAdministrator{{TenantID: domain.MasterTenantID, Email: user.Email}}),
			).(*userService)
			idToken, _, err := service.IssueIDTokenWithAMR(&user, []string{"saml"}, tc.privilege)
			if err != nil {
				t.Fatal(err)
			}
			response, err := service.TokenExchange(ctx, domain.TokenExchangeReq{IdToken: idToken, Audience: domain.CodeAdminAudienceClientID,
				TenantID: tc.target, DiscoverTenantTargetsV2: true, ScopeCeilingV1: append([]string(nil), ceiling...), Scopes: tc.requested, TTLSeconds: 300})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || response != nil {
					t.Fatalf("response present=%t err=%v", response != nil, err)
				}
				return
			}
			if err != nil || response == nil {
				t.Fatalf("discovery login failed: %v", err)
			}
			claims, err := service.ValidateAccessToken(ctx, response.AccessToken, "https://issuer", domain.CodeAdminAudienceClientID)
			if err != nil {
				t.Fatalf("token refused: %v", err)
			}
			issued := strings.Fields(claimStringValue(claims, "scope"))
			if slices.Contains(issued, communications.ScopePlatform) != tc.wantPlatform || slices.Contains(response.Scopes, communications.ScopePlatform) != tc.wantPlatform {
				t.Fatalf("platform scope issued = %t, want %t", !tc.wantPlatform, tc.wantPlatform)
			}
			if !tc.wantPlatform && !slices.Contains(issued, tenantWrite) {
				t.Fatalf("the tenant Communications scope was lost: %v", issued)
			}
		})
	}
}
