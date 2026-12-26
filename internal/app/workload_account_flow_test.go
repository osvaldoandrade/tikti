package app

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type projectedServiceAccount struct{ namespace, name string }

func (p projectedServiceAccount) VerifyProjectedToken(context.Context, string) (domain.WorkloadSubject, error) {
	return domain.WorkloadSubject{
		Subject:   "system:serviceaccount:" + p.namespace + ":" + p.name,
		Namespace: p.namespace, ServiceAccount: p.name,
	}, nil
}

// A person who registers through a workload must be able to sign in. The
// account goes through the real store and the real token exchange, because a
// store that writes what it cannot read back passes every test with fakes
// (FU-191).
func TestWorkloadAccountRegistersAndSignsIn(t *testing.T) {
	server := miniredis.RunT(t)
	seed := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = seed.Close() })
	ctx := context.Background()
	for _, id := range []string{"bereia", "storifly"} {
		if err := repository.NewTenantRepo(seed).Create(ctx, &domain.Tenant{Id: id, Slug: id, Name: id, Status: domain.TenantStatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	client := func(tenant, workload, role string, ttl int, scopes ...string) config.WorkloadAccountBFFClientConfig {
		return config.WorkloadAccountBFFClientConfig{
			TenantID: tenant, Namespace: "workload-" + tenant, ServiceAccount: workload, Audience: workload,
			Role: role, Scopes: scopes, TTLSeconds: ttl,
		}
	}
	clients := []config.WorkloadAccountBFFClientConfig{
		client("bereia", "bereia-api", "bereia-user", 900, "bereia-api:read", "bereia-api:write"),
		client("storifly", "storifly-publishing-api", "storifly-publishing-user", 900, "storifly-publishing-api:use"),
		client("storifly", "storifly-api", "storifly-api-user", 3600, "storifly-api:use"),
	}
	cfg := workloadRuntimeConfig("admin-key", applicationTestPrivateKey(t, 2048))
	cfg.RedisAddr, cfg.JwtSecret = server.Addr(), "0123456789abcdef0123456789abcdef"
	cfg.IssuerBaseURL, cfg.DefaultAudience = "https://code-foundry.example.com", "code-admin-api"
	cfg.WorkloadIdentity.JWKSURL = "https://kubernetes.example.com/openid/v1/jwks"
	cfg.WorkloadIdentity.Audience = "tikti-workload-exchange"
	cfg.WorkloadIdentity.HTTPTimeoutSeconds, cfg.WorkloadIdentity.JWKSCacheTTLSeconds = 2, 60
	cfg.TenantScopedTokenClaimsV1, cfg.TenantScopedTokenClaimsV1Tenants = true, []string{"bereia", "storifly"}
	cfg.WorkloadAccountBFF = config.WorkloadAccountBFFConfig{Enabled: true, Clients: clients}
	application, err := NewApplication(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Redis.Close() })

	for _, workload := range clients {
		accounts := services.NewWorkloadAccountBFFService(
			projectedServiceAccount{namespace: workload.Namespace, name: workload.ServiceAccount},
			repository.NewRedisRepo(seed), repository.NewMembershipRepo(seed), nil, application.UserService,
			repository.NewWorkloadAccountDeletionRepo(seed), clients, repository.NewIdentityDirectoryRepository(seed),
		)
		credentials := domain.WorkloadAccountCredentials{Email: "person@" + workload.Audience + ".example.com", Password: "correct horse battery"}
		registered, created, err := accounts.Register(ctx, "projected", credentials)
		if err != nil || !created || registered.TenantID != workload.TenantID || registered.Role != workload.Role {
			t.Fatalf("%s: register = %+v, %v, %v", workload.Audience, registered, created, err)
		}
		for attempt := range 2 {
			session, err := accounts.Session(ctx, "projected", credentials)
			if err != nil || session.LocalId != registered.LocalId || session.AccessToken == "" ||
				session.ExpiresIn < 1 || session.ExpiresIn > workload.TTLSeconds {
				t.Fatalf("%s: sign-in %d = %+v, %v", workload.Audience, attempt+1, session, err)
			}
		}
		if _, err := accounts.Session(ctx, "projected", domain.WorkloadAccountCredentials{Email: credentials.Email, Password: "another password"}); err == nil {
			t.Fatalf("%s: a wrong password signed in", workload.Audience)
		}
	}
}
