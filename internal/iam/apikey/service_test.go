package apikey

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
)

const testTenant = "acme"

type fakeAudiences map[string]*Audience

func (f fakeAudiences) Audience(_ context.Context, tenantID, id string) (*Audience, error) {
	if tenantID != testTenant {
		return nil, ErrNotFound
	}
	a, ok := f[id]
	if !ok {
		return nil, ErrNotFound
	}
	return a, nil
}

type recordingSigner struct{ last Claims }

func (s *recordingSigner) Sign(_ context.Context, c Claims) (string, error) {
	s.last = c
	return "signed." + c.KeyID, nil
}

type fakeLimiter struct {
	mu    sync.Mutex
	count map[string]int
	limit int
}

func (f *fakeLimiter) AllowAuthenticationAttempt(_ context.Context, bucket, subject string, limit int, _ time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.count == nil {
		f.count = map[string]int{}
	}
	f.count[bucket+subject]++
	if f.limit > 0 {
		limit = f.limit
	}
	return f.count[bucket+subject] <= limit, nil
}

type memorySink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memorySink) Record(_ context.Context, e audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	return nil
}

type fixture struct {
	svc       *Service
	repo      *RedisRepository
	audiences fakeAudiences
	signer    *recordingSigner
	limiter   *fakeLimiter
	sink      *memorySink
	now       time.Time
	mini      *miniredis.Miniredis
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &fixture{
		repo: NewRedisRepository(client),
		audiences: fakeAudiences{
			"orders-api": {ID: "orders-api", Active: true, AllowedGrantTypes: []string{GrantTypeClientCredentials}, ScopeCeiling: []string{"orders:read", "orders:write"}},
			"no-optin":   {ID: "no-optin", Active: true, ScopeCeiling: []string{"x:read"}},
			"managed":    {ID: "managed", Active: true, Managed: true, AllowedGrantTypes: []string{GrantTypeClientCredentials}, ScopeCeiling: []string{"x:read"}},
			"inactive":   {ID: "inactive", Active: false, AllowedGrantTypes: []string{GrantTypeClientCredentials}, ScopeCeiling: []string{"x:read"}},
		},
		signer:  &recordingSigner{},
		limiter: &fakeLimiter{},
		sink:    &memorySink{},
		now:     time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC),
		mini:    mini,
	}
	svc, err := NewService(f.repo, f.audiences, f.signer, f.limiter, f.sink, Policy{
		AccessTokenTTL: 10 * time.Minute, MaxLifetime: 365 * 24 * time.Hour, MaxKeysPerTenant: 3,
		RateRequests: 5, RateWindow: time.Minute,
		ReservedAudience: func(a string) bool { return a == "tikti" },
		ReservedScope:    func(s string) bool { return strings.HasPrefix(s, "code-admin:") },
	}, WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func (f *fixture) create(t *testing.T, mutate ...func(*CreateCommand)) *IssuedSecret {
	t.Helper()
	cmd := CreateCommand{TenantID: testTenant, Actor: "admin-1", Name: "Partner A", Audience: "orders-api", Scopes: []string{"orders:read", "orders:write"}, TTL: 30 * 24 * time.Hour}
	for _, m := range mutate {
		m(&cmd)
	}
	issued, err := f.svc.Create(context.Background(), cmd)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return issued
}

func TestCreateReturnsCredentialOnceAndStoresOnlyHash(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t)
	id, secret, ok := ParseCredential(issued.Credential)
	if !ok || id != issued.ID {
		t.Fatalf("credential does not round-trip: %q", issued.Credential)
	}
	for _, key := range f.mini.Keys() {
		if value, err := f.mini.Get(key); err == nil && strings.Contains(value, secret) {
			t.Fatalf("plaintext secret persisted under %s", key)
		}
	}
	view, err := f.svc.Get(context.Background(), testTenant, issued.ID)
	if err != nil || view.Status != StatusActive || len(view.SecretVersions) != 1 {
		t.Fatalf("unexpected view %+v err=%v", view, err)
	}
}

func TestCreateValidation(t *testing.T) {
	cases := map[string]struct {
		mutate func(*CreateCommand)
		want   error
	}{
		"reserved audience":      {func(c *CreateCommand) { c.Audience = "tikti" }, ErrInvalidAudience},
		"unknown audience":       {func(c *CreateCommand) { c.Audience = "ghost" }, ErrInvalidAudience},
		"audience without optin": {func(c *CreateCommand) { c.Audience = "no-optin"; c.Scopes = []string{"x:read"} }, ErrInvalidAudience},
		"managed audience":       {func(c *CreateCommand) { c.Audience = "managed"; c.Scopes = []string{"x:read"} }, ErrInvalidAudience},
		"inactive audience":      {func(c *CreateCommand) { c.Audience = "inactive"; c.Scopes = []string{"x:read"} }, ErrInvalidAudience},
		"scope above ceiling":    {func(c *CreateCommand) { c.Scopes = []string{"orders:delete"} }, ErrInvalidScope},
		"reserved scope":         {func(c *CreateCommand) { c.Scopes = []string{"code-admin:identity:write"} }, ErrInvalidScope},
		"no scopes":              {func(c *CreateCommand) { c.Scopes = nil }, ErrInvalidScope},
		"malformed scope":        {func(c *CreateCommand) { c.Scopes = []string{"orders read"} }, ErrInvalidScope},
		"ttl above max":          {func(c *CreateCommand) { c.TTL = 400 * 24 * time.Hour }, ErrInvalidArgument},
		"zero ttl":               {func(c *CreateCommand) { c.TTL = 0 }, ErrInvalidArgument},
		"empty name":             {func(c *CreateCommand) { c.Name = " " }, ErrInvalidArgument},
		"control chars in name":  {func(c *CreateCommand) { c.Name = "a\nb" }, ErrInvalidArgument},
		"bad cidr":               {func(c *CreateCommand) { c.AllowedCIDRs = []string{"10.0.0.0/33"} }, ErrInvalidArgument},
		"missing actor":          {func(c *CreateCommand) { c.Actor = "" }, ErrInvalidArgument},
		"other tenant audience":  {func(c *CreateCommand) { c.TenantID = "globex" }, ErrInvalidAudience},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			cmd := CreateCommand{TenantID: testTenant, Actor: "admin-1", Name: "Partner", Audience: "orders-api", Scopes: []string{"orders:read"}, TTL: 24 * time.Hour}
			tc.mutate(&cmd)
			if _, err := f.svc.Create(context.Background(), cmd); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestCreateEnforcesTenantQuota(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 3; i++ {
		f.create(t)
	}
	_, err := f.svc.Create(context.Background(), CreateCommand{TenantID: testTenant, Actor: "a", Name: "n", Audience: "orders-api", Scopes: []string{"orders:read"}, TTL: time.Hour})
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("want quota error, got %v", err)
	}
}

func TestIssueTokenHappyPathAndDownScoping(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t)
	token, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{KeyID: issued.ID, Credential: issued.Credential, Scopes: []string{"orders:read"}, SourceIP: "203.0.113.5"})
	if err != nil {
		t.Fatal(err)
	}
	if token.ExpiresIn != 600 || strings.Join(token.Scopes, " ") != "orders:read" {
		t.Fatalf("unexpected token %+v", token)
	}
	if f.signer.last.Audience != "orders-api" || f.signer.last.TenantID != testTenant || f.signer.last.KeyID != issued.ID {
		t.Fatalf("unexpected claims %+v", f.signer.last)
	}
	full, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential})
	if err != nil || len(full.Scopes) != 2 {
		t.Fatalf("default grant should carry all key scopes: %+v %v", full, err)
	}
	view, _ := f.svc.Get(context.Background(), testTenant, issued.ID)
	if view.LastUsedAt == nil || !view.LastUsedAt.Equal(f.now) {
		t.Fatalf("lastUsedAt not tracked: %+v", view.LastUsedAt)
	}
}

func TestIssueTokenFailuresAreIndistinguishable(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t)
	other := f.create(t, func(c *CreateCommand) { c.AllowedCIDRs = []string{"10.0.0.0/8"} })
	id, _, _ := ParseCredential(issued.Credential)
	cases := map[string]IssueTokenCommand{
		"malformed":       {Credential: "nope"},
		"wrong secret":    {Credential: FormatCredential(id, strings.Repeat("A", secretChars))},
		"unknown id":      {Credential: FormatCredential("ak_aaaaaaaaaaaaaaaaaaaa", strings.Repeat("A", secretChars))},
		"client mismatch": {KeyID: "ak_bbbbbbbbbbbbbbbbbbbb", Credential: issued.Credential},
		"cidr mismatch":   {Credential: other.Credential, SourceIP: "203.0.113.9"},
	}
	for name, cmd := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := f.svc.IssueToken(context.Background(), cmd); !errors.Is(err, ErrInvalidCredential) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: other.Credential, SourceIP: "10.1.2.3"}); err != nil {
		t.Fatalf("allowed CIDR rejected: %v", err)
	}
}

func TestIssueTokenRejectsExpiredAndRevokedKeys(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t, func(c *CreateCommand) { c.TTL = time.Hour })
	f.now = f.now.Add(2 * time.Hour)
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("expired key accepted: %v", err)
	}
	f.now = f.now.Add(-2 * time.Hour)
	if _, err := f.svc.Revoke(context.Background(), testTenant, issued.ID, "admin-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("revoked key accepted: %v", err)
	}
	if _, err := f.svc.Rotate(context.Background(), testTenant, issued.ID, "admin-2", 0); !errors.Is(err, ErrRevoked) {
		t.Fatalf("rotating a revoked key must fail: %v", err)
	}
}

func TestIssueTokenTTLNeverOutlivesKey(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t, func(c *CreateCommand) { c.TTL = time.Hour })
	f.now = f.now.Add(55 * time.Minute)
	token, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential})
	if err != nil || token.ExpiresIn != 300 {
		t.Fatalf("ttl should be clamped to key expiry: %+v %v", token, err)
	}
}

func TestIssueTokenScopeRules(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t, func(c *CreateCommand) { c.Scopes = []string{"orders:read"} })
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential, Scopes: []string{"orders:write"}}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("scope escalation accepted: %v", err)
	}
	// Narrowing the audience ceiling narrows the next token.
	f.audiences["orders-api"].ScopeCeiling = []string{"orders:write"}
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("ceiling narrowing ignored: %v", err)
	}
	// Disabling the audience opt-in stops issuance.
	f.audiences["orders-api"].ScopeCeiling = []string{"orders:read"}
	f.audiences["orders-api"].AllowedGrantTypes = nil
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("opt-out audience still issuing: %v", err)
	}
}

func TestIssueTokenRateLimited(t *testing.T) {
	f := newFixture(t)
	f.limiter.limit = 2
	issued := f.create(t)
	for i := 0; i < 2; i++ {
		if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("want rate limit, got %v", err)
	}
}

func TestRotateKeepsPreviousSecretDuringOverlapOnly(t *testing.T) {
	f := newFixture(t)
	first := f.create(t)
	second, err := f.svc.Rotate(context.Background(), testTenant, first.ID, "admin-1", time.Hour)
	if err != nil || second.SecretVersion != 2 {
		t.Fatalf("rotate: %+v %v", second, err)
	}
	for _, credential := range []string{first.Credential, second.Credential} {
		if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: credential}); err != nil {
			t.Fatalf("credential rejected during overlap: %v", err)
		}
	}
	f.now = f.now.Add(61 * time.Minute)
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: first.Credential}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("previous secret outlived overlap: %v", err)
	}
	third, err := f.svc.Rotate(context.Background(), testTenant, first.ID, "admin-1", time.Hour)
	if err != nil || third.SecretVersion != 3 || len(third.SecretVersions) != 2 {
		t.Fatalf("third rotation: %+v %v", third, err)
	}
	if _, err := f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: second.Credential}); err != nil {
		t.Fatalf("second secret should overlap with third: %v", err)
	}
	if _, err := f.svc.Rotate(context.Background(), testTenant, first.ID, "admin-1", 8*24*time.Hour); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("overlap above max accepted: %v", err)
	}
}

func TestStaleWriterCannotResurrectRevokedKey(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t)
	stale, err := f.repo.Get(context.Background(), testTenant, issued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Revoke(context.Background(), testTenant, issued.ID, "admin-1"); err != nil {
		t.Fatal(err)
	}
	stale.Name = "resurrected"
	if err := f.repo.Update(context.Background(), stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update must conflict, got %v", err)
	}
	view, _ := f.svc.Get(context.Background(), testTenant, issued.ID)
	if view.Status != StatusRevoked {
		t.Fatal("revocation was overwritten")
	}
}

func TestTenantIsolation(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t)
	if _, err := f.svc.Get(context.Background(), "globex", issued.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant read: %v", err)
	}
	if _, err := f.svc.Revoke(context.Background(), "globex", issued.ID, "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant revoke: %v", err)
	}
	list, err := f.svc.List(context.Background(), "globex")
	if err != nil || len(list) != 0 {
		t.Fatalf("cross-tenant list: %v %v", list, err)
	}
}

func TestAuditTrailHasNoSecrets(t *testing.T) {
	f := newFixture(t)
	issued := f.create(t)
	_, _ = f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: issued.Credential})
	_, _ = f.svc.IssueToken(context.Background(), IssueTokenCommand{Credential: "garbage"})
	_, _ = f.svc.Revoke(context.Background(), testTenant, issued.ID, "admin-9")
	actions := []string{}
	for _, e := range f.sink.events {
		actions = append(actions, e.Action+"/"+e.Outcome)
		if strings.Contains(e.Target+e.Actor+e.Reason, issued.Credential) {
			t.Fatal("credential leaked into audit")
		}
	}
	want := "apikey.create/success apikey.token/success apikey.token/denied apikey.revoke/success"
	if strings.Join(actions, " ") != want {
		t.Fatalf("audit trail %q", strings.Join(actions, " "))
	}
}

func TestParseCredentialRejectsMalformedInput(t *testing.T) {
	for _, raw := range []string{"", "tk_", "tk_ak_x.y", "ak_aaaaaaaaaaaaaaaaaaaa." + strings.Repeat("A", 43), "tk_ak_aaaaaaaaaaaaaaaaaaaa." + strings.Repeat("A", 42), "tk_ak_AAAAAAAAAAAAAAAAAAAA." + strings.Repeat("A", 43), "tk_ak_aaaaaaaaaaaaaaaaaaaa." + strings.Repeat("!", 43)} {
		if _, _, ok := ParseCredential(raw); ok {
			t.Fatalf("accepted %q", raw)
		}
	}
}
