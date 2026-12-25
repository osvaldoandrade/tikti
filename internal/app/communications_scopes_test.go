package app

import (
	"bytes"
	"context"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const emailScopesPassword = "correct horse battery"

var (
	communicationsTenantScopes = []string{communications.ScopeRead, communications.ScopeWrite}
	// olderConsoleScopes is a stored Console client from before the
	// Communications scopes, with global scopes a tenant role never holds.
	olderConsoleScopes = canonicalScopes(
		"code-admin:services:read", "code-admin:services:write", "code-admin:workloads:write", "code-admin:queues:read",
		"code-admin:bindings:write", "code-admin:clusters:read", "code-admin:clusters:admin", "code-admin:tenants:admin",
		"code-admin:quotas:write", "code-admin:identity:read", "code-admin:identity:write", "code-admin:secrets:read", "code-admin:secrets:write",
		"code-admin:ai:read", "code-admin:ai:write", "code-admin:logs:platform:read", "console:iam:read",
	)
	currentConsoleScopes = canonicalScopes(append(slices.Clone(olderConsoleScopes),
		communications.ScopeRead, communications.ScopeWrite, communications.ScopePlatform, "code-admin:ai:platform")...)
	// olderAdministrator is what the API stored for <tenant>-admin before the
	// Communications scopes existed.
	olderAdministrator = canonicalScopes("code-admin:services:read", "code-admin:services:write", "code-admin:workloads:write",
		"code-admin:queues:read", "code-admin:bindings:write", "code-admin:identity:write")
)

func canonicalScopes(scopes ...string) []string {
	canonical, ok := scopepolicy.CanonicalAudienceScopes(scopes)
	if !ok {
		panic("invalid scope fixture")
	}
	return canonical
}

type emailScopesFixture struct {
	server *miniredis.Miniredis
	store  *redis.Client
}

func newEmailScopesFixture(t *testing.T) *emailScopesFixture {
	t.Helper()
	ctx := t.Context()
	server := miniredis.RunT(t)
	store := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = store.Close() })
	tenants, clients, roles := repository.NewTenantRepo(store), repository.NewClientRepo(store), repository.NewRoleRepo(store)
	for _, id := range []string{domain.MasterTenantID, "bereia", "wecare"} {
		if err := tenants.Create(ctx, &domain.Tenant{Id: id, Slug: id, Name: id, Status: domain.TenantStatusActive, CreatedAt: time.Now().Add(-time.Hour).UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := clients.UpsertBootstrap(ctx, domain.MasterTenantID, masterLegacyClient()); err != nil {
		t.Fatal(err)
	}
	for tenant, scopes := range map[string][]string{"bereia": currentConsoleScopes, "wecare": olderConsoleScopes} {
		if _, _, err := clients.EnsureManagedAudience(ctx, tenant, &domain.Client{
			Id: domain.CodeAdminAudienceClientID, TenantId: tenant, Type: domain.ClientTypeService, Status: domain.ClientStatusActive,
			AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)}, DefaultScopes: scopes, ManagedBy: domain.CodeAdminAudienceClientManager,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []domain.Role{
		{TenantId: "bereia", Name: "bereia-admin", Permissions: olderAdministrator},
		{TenantId: "wecare", Name: "wecare-admin", Permissions: olderAdministrator},
		{TenantId: "bereia", Name: "bereia-reader", Permissions: []string{"code-admin:services:read"}},
		{TenantId: "bereia", Name: "operations", Permissions: olderAdministrator},
		{TenantId: "bereia", Name: "wecare-admin", Permissions: olderAdministrator},
	} {
		role.Scope = domain.RoleScopeTenant
		if _, _, err := roles.CreateIfAbsent(ctx, role.TenantId, &role); err != nil {
			t.Fatal(err)
		}
	}
	return &emailScopesFixture{server: server, store: store}
}

func masterLegacyClient() *domain.Client {
	return &domain.Client{
		Id: domain.CodeAdminAudienceClientID, TenantId: domain.MasterTenantID, Type: domain.ClientTypePublic, Status: domain.ClientStatusActive,
		AllowedGrantTypes: []string{string(domain.GrantTypeTokenExchange)}, DefaultScopes: slices.Clone(olderConsoleScopes),
	}
}

// start runs the whole application, as production does. communicationsOn is
// the installation's workloadIdentity.communications.workload.enabled.
func (f *emailScopesFixture) start(t *testing.T, communicationsOn bool) *Application {
	t.Helper()
	cfg := codeqBindingAppConfig(t, f.server.Addr(), "https://jwks.example.test/jwks", "", false)
	cfg.JwtSecret, cfg.DefaultAudience = strings.Repeat("j", 32), domain.CodeAdminAudienceClientID
	cfg.TenantTargetDiscoveryV2 = true
	cfg.WorkloadIdentity.Communications.Workload = config.CommunicationsWorkloadConfig{
		Enabled: communicationsOn, AuthorityURL: "https://api.example.test" + communications.BindingAuthorityPath,
		AccessTokenTTLSeconds: 300, DependencyTimeoutSeconds: 1, MaximumConcurrent: 8, PerIdentityPerMinute: 6,
	}
	application, err := NewApplication(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Redis.Close() })
	return application
}

// person stores someone who signs in with a password: with a home tenant and a
// built-in role, or (home "") a directory person with one role in one tenant.
func (f *emailScopesFixture) person(t *testing.T, name, home string, builtIn domain.UserRole, tenant, role string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(emailScopesPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{Id: name, Email: name + "@example.test", Password: string(hash), Role: builtIn, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}
	if home != "" {
		user.CompanyId = &home
	}
	if err := repository.NewRedisRepo(f.store).CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if role != "" {
		if _, _, err := repository.NewIdentityDirectoryRepository(f.store).PutAccessAssignment(t.Context(), tenant, domain.AccessPrincipalUser, name, []string{role}, ""); err != nil {
			t.Fatal(err)
		}
	}
	return user.Email
}

// consoleScopes signs in and exchanges exactly as the API does for a Console
// session: discovery, no requested scope, the installation's ceiling. It
// returns the scopes only of a token Tikti itself still accepts.
func consoleScopes(t *testing.T, application *Application, email, tenant string, ceiling []string) ([]string, error) {
	t.Helper()
	signIn, err := application.UserService.SignIn(t.Context(), domain.SignInReq{Email: email, Password: emailScopesPassword})
	if err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	out, err := application.UserService.TokenExchange(t.Context(), domain.TokenExchangeReq{
		IdToken: signIn.IdToken, Audience: domain.CodeAdminAudienceClientID, TenantID: tenant,
		DiscoverTenantTargetsV2: true, ScopeCeilingV1: ceiling, TTLSeconds: 300,
	})
	if err != nil {
		return nil, err
	}
	claims, err := application.UserService.ValidateAccessToken(t.Context(), out.AccessToken, application.Config.IssuerBaseURL, domain.CodeAdminAudienceClientID)
	if err != nil {
		t.Fatalf("issued token is refused: %v", err)
	}
	if signed, _ := claims["scope"].(string); !slices.Equal(strings.Fields(signed), out.Scopes) {
		t.Fatalf("signed scopes %q differ from the answer %v", signed, out.Scopes)
	}
	return out.Scopes, nil
}

func without(scopes, removed []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool { return slices.Contains(removed, scope) })
}

func (f *emailScopesFixture) storedClients(t *testing.T) (map[string]string, map[string]string) {
	t.Helper()
	clients, markers := map[string]string{}, map[string]string{}
	for _, tenant := range []string{domain.MasterTenantID, "bereia", "wecare"} {
		clients[tenant] = f.store.HGet(t.Context(), "clients:"+tenant, domain.CodeAdminAudienceClientID).Val()
		markers[tenant] = f.store.HGet(t.Context(), "managedClients:"+tenant, domain.CodeAdminAudienceClientID).Val()
	}
	return clients, markers
}

// FU-177, gap 1: MASTER's stored Console client is the bootstrap's PUBLIC one,
// which no route can change. Startup adds the two Communications scopes to it
// and nothing else, so exactly the administrators at home in MASTER gain them.
func TestStartupAddsOnlyTheCommunicationsScopesToTheMasterConsoleClient(t *testing.T) {
	f := newEmailScopesFixture(t)
	platform := f.person(t, "platform", domain.MasterTenantID, domain.RoleAdmin, "", "")
	company := f.person(t, "company", domain.MasterTenantID, domain.RoleCompanyAdmin, "bereia", "bereia-reader")
	employee := f.person(t, "employee", domain.MasterTenantID, domain.RoleCompanyEmployee, "bereia", "bereia-reader")

	off := f.start(t, false)
	before, markers := f.storedClients(t)
	platformBefore, err := consoleScopes(t, off, platform, domain.MasterTenantID, currentConsoleScopes)
	if err != nil {
		t.Fatal(err)
	}
	companyBefore, err := consoleScopes(t, off, company, domain.MasterTenantID, currentConsoleScopes)
	if err != nil {
		t.Fatal(err)
	}
	companyElsewhere, err := consoleScopes(t, off, company, "bereia", currentConsoleScopes)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(platformBefore, communications.ScopeRead) || before[domain.MasterTenantID] == "" {
		t.Fatalf("fixture: scopes=%v", platformBefore)
	}

	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	on := f.start(t, true)
	after, markersAfter := f.storedClients(t)
	want := masterLegacyClient()
	want.DefaultScopes = canonicalScopes(append(slices.Clone(olderConsoleScopes), communicationsTenantScopes...)...)
	stored, err := repository.NewClientRepo(f.store).Get(t.Context(), domain.MasterTenantID, domain.CodeAdminAudienceClientID)
	if err != nil || !domain.IsBootstrapLegacyCodeAdminAudience(domain.MasterTenantID, stored) || !slices.Equal(stored.DefaultScopes, want.DefaultScopes) {
		t.Fatalf("stored client = %+v err=%v", stored, err)
	}
	if after["bereia"] != before["bereia"] || after["wecare"] != before["wecare"] || markersAfter[domain.MasterTenantID] != "" ||
		markersAfter["bereia"] != markers["bereia"] || markersAfter["wecare"] != markers["wecare"] {
		t.Fatal("startup changed another tenant's client or marked the MASTER one")
	}
	if line := logs.String(); !strings.Contains(line, "event=communications_master_console_client") || !strings.Contains(line, "result=raised") {
		t.Fatalf("no audit line: %s", line)
	}

	for name, tc := range map[string]struct {
		email, tenant string
		before        []string
		gains         []string
	}{
		"platform administrator at home":      {platform, domain.MasterTenantID, platformBefore, communicationsTenantScopes},
		"company administrator at home":       {company, domain.MasterTenantID, companyBefore, communicationsTenantScopes},
		"company administrator in a workload": {company, "bereia", companyElsewhere, nil},
	} {
		got, err := consoleScopes(t, on, tc.email, tc.tenant, currentConsoleScopes)
		if err != nil || !slices.Equal(got, canonicalScopes(append(slices.Clone(tc.before), tc.gains...)...)) {
			t.Fatalf("%s: before=%v after=%v err=%v", name, tc.before, got, err)
		}
	}
	for _, application := range []*Application{off, on} {
		if got, err := consoleScopes(t, application, employee, domain.MasterTenantID, currentConsoleScopes); err == nil {
			t.Fatalf("an employee of MASTER received %v", got)
		}
	}

	// A second start, or the second replica, writes nothing.
	f.start(t, true)
	if again, _ := f.storedClients(t); again[domain.MasterTenantID] != after[domain.MasterTenantID] {
		t.Fatal("a second start rewrote the client")
	}
}

// Only the installation's own client is raised, only while Communications is
// on, and a refusal or an unreachable store never stops Tikti.
func TestStartupLeavesAnyOtherMasterClientAlone(t *testing.T) {
	change := func(edit func(*domain.Client)) *domain.Client {
		client := masterLegacyClient()
		edit(client)
		return client
	}
	for name, client := range map[string]*domain.Client{
		"missing":         nil,
		"with a secret":   change(func(c *domain.Client) { c.SecretHash = "hash" }),
		"unowned":         change(func(c *domain.Client) { c.Type = domain.ClientTypeService }),
		"inactive":        change(func(c *domain.Client) { c.Status = domain.ClientStatusInactive }),
		"another grant":   change(func(c *domain.Client) { c.AllowedGrantTypes = append(c.AllowedGrantTypes, "password") }),
		"unsorted scopes": change(func(c *domain.Client) { slices.Reverse(c.DefaultScopes) }),
	} {
		t.Run(name, func(t *testing.T) {
			f := newEmailScopesFixture(t)
			clients := repository.NewClientRepo(f.store)
			if client == nil {
				f.store.HDel(t.Context(), "clients:"+domain.MasterTenantID, domain.CodeAdminAudienceClientID)
			} else if err := clients.UpsertBootstrap(t.Context(), domain.MasterTenantID, client); err != nil {
				t.Fatal(err)
			}
			before, _ := f.storedClients(t)
			f.start(t, true)
			if after, _ := f.storedClients(t); after[domain.MasterTenantID] != before[domain.MasterTenantID] {
				t.Fatalf("client rewritten: %s", after[domain.MasterTenantID])
			}
		})
	}
	t.Run("store unreachable", func(t *testing.T) {
		f := newEmailScopesFixture(t)
		clients := repository.NewClientRepo(f.store)
		f.server.Close()
		cfg := &config.Config{}
		cfg.WorkloadIdentity.Communications.Workload.Enabled = true
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		ensureMasterCommunicationsScopes(ctx, cfg, clients)
	})
}

// FU-177, gap 2: creator roles are immutable, so an <tenant>-admin stored
// before the Communications scopes receives those two at exchange, as it
// already does the two Secrets ones, inside the client and request ceilings.
func TestOlderTenantAdministratorReceivesOnlyTheCommunicationsScopes(t *testing.T) {
	f := newEmailScopesFixture(t)
	administrator := f.person(t, "administrator", "", domain.RoleCompanyEmployee, "bereia", "bereia-admin")
	olderClient := f.person(t, "older-client", "", domain.RoleCompanyEmployee, "wecare", "wecare-admin")
	reader := f.person(t, "reader", "", domain.RoleCompanyEmployee, "bereia", "bereia-reader")
	operations := f.person(t, "operations", "", domain.RoleCompanyEmployee, "bereia", "operations")
	misnamed := f.person(t, "misnamed", "", domain.RoleCompanyEmployee, "bereia", "wecare-admin")
	application := f.start(t, true)
	withSecrets := canonicalScopes(append(slices.Clone(olderAdministrator), "code-admin:secrets:read", "code-admin:secrets:write")...)

	for name, tc := range map[string]struct {
		email, tenant string
		ceiling, want []string
	}{
		"administrator role from before": {administrator, "bereia", currentConsoleScopes, canonicalScopes(append(slices.Clone(withSecrets), communicationsTenantScopes...)...)},
		"the request does not offer it":  {administrator, "bereia", without(currentConsoleScopes, communicationsTenantScopes), withSecrets},
		"the client does not list it":    {olderClient, "wecare", currentConsoleScopes, withSecrets},
		"reader":                         {reader, "bereia", currentConsoleScopes, []string{"code-admin:services:read"}},
		"custom role with identity":      {operations, "bereia", currentConsoleScopes, olderAdministrator},
		"another tenant's role name":     {misnamed, "bereia", currentConsoleScopes, olderAdministrator},
	} {
		if got, err := consoleScopes(t, application, tc.email, tc.tenant, tc.ceiling); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: scopes=%v want=%v err=%v", name, got, tc.want, err)
		}
	}
	if got, err := consoleScopes(t, application, administrator, "wecare", currentConsoleScopes); err == nil {
		t.Fatalf("an administrator of bereia received %v in wecare", got)
	}
	role, err := repository.NewRoleRepo(f.store).Get(t.Context(), "bereia", "bereia-admin")
	if err != nil || !slices.Equal(role.Permissions, olderAdministrator) {
		t.Fatalf("the stored role changed: %+v err=%v", role, err)
	}
}
