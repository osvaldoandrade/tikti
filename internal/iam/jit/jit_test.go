package jit

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
)

type fakeAssignments struct {
	mu    sync.Mutex
	roles map[string][]string // tenant/user → roles
}

func (f *fakeAssignments) AddRole(_ context.Context, tenantID, userID, role string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := tenantID + "/" + userID
	if role == "ghost" {
		return false, ErrInvalid
	}
	if slices.Contains(f.roles[key], role) {
		return false, nil
	}
	f.roles[key] = append(f.roles[key], role)
	return true, nil
}

func (f *fakeAssignments) RemoveRole(_ context.Context, tenantID, userID, role string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := tenantID + "/" + userID
	f.roles[key] = slices.DeleteFunc(f.roles[key], func(r string) bool { return r == role })
	return nil
}

func (f *fakeAssignments) has(user, role string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.roles["acme/"+user], role)
}

type fakeSessions struct{ revoked []string }

func (f *fakeSessions) RevokeTenant(_ context.Context, userID, tenantID string) (int64, error) {
	f.revoked = append(f.revoked, tenantID+"/"+userID)
	return int64(len(f.revoked)), nil
}

type fixture struct {
	svc         *Service
	assignments *fakeAssignments
	sessions    *fakeSessions
	client      *redis.Client
	now         time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &fixture{assignments: &fakeAssignments{roles: map[string][]string{}}, sessions: &fakeSessions{}, client: client, now: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)}
	svc, err := NewService(NewRedisStore(client), f.assignments, f.sessions, nil, Policy{MaxDuration: 8 * time.Hour, BreakGlassDuration: time.Hour}, WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func (f *fixture) request(t *testing.T, user, role string, minutes int) *Grant {
	t.Helper()
	grant, err := f.svc.Request(context.Background(), RequestCommand{TenantID: "acme", UserID: user, Actor: user, Role: role, Justification: "incident INC-1234 database failover", DurationMinutes: minutes})
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func TestRequestApproveExpire(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	grant := f.request(t, "alice", "db-admin", 60)
	if f.assignments.has("alice", "db-admin") {
		t.Fatal("pending request granted the role")
	}
	if _, err := f.svc.Approve(ctx, "acme", grant.ID, "alice"); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := f.svc.Approve(ctx, "globex", grant.ID, "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant approval: %v", err)
	}
	approved, err := f.svc.Approve(ctx, "acme", grant.ID, "bob")
	if err != nil || approved.Status != StatusActive || !approved.ExpiresAt.Equal(f.now.Add(time.Hour)) || !f.assignments.has("alice", "db-admin") {
		t.Fatalf("approve: %+v %v", approved, err)
	}
	if n, _ := f.svc.ExpireDue(ctx); n != 0 {
		t.Fatal("expired too early")
	}
	f.now = f.now.Add(61 * time.Minute)
	if n, err := f.svc.ExpireDue(ctx); err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	if f.assignments.has("alice", "db-admin") {
		t.Fatal("role survived expiry")
	}
	if len(f.sessions.revoked) != 1 || f.sessions.revoked[0] != "acme/alice" {
		t.Fatalf("tenant sessions not revoked: %v", f.sessions.revoked)
	}
	if n, _ := f.svc.ExpireDue(ctx); n != 0 {
		t.Fatal("grant expired twice")
	}
}

func TestStandingRoleIsNeverRemoved(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.assignments.roles["acme/alice"] = []string{"db-admin"}
	grant := f.request(t, "alice", "db-admin", 30)
	_, _ = f.svc.Approve(ctx, "acme", grant.ID, "bob")
	if _, err := f.svc.Revoke(ctx, "acme", grant.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	if !f.assignments.has("alice", "db-admin") {
		t.Fatal("standing role removed by JIT")
	}
}

func TestOverlappingGrantsKeepRoleUntilLastEnds(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first := f.request(t, "alice", "db-admin", 30)
	second := f.request(t, "alice", "db-admin", 120)
	_, _ = f.svc.Approve(ctx, "acme", first.ID, "bob")
	_, _ = f.svc.Approve(ctx, "acme", second.ID, "carol")
	f.now = f.now.Add(31 * time.Minute)
	_, _ = f.svc.ExpireDue(ctx)
	if !f.assignments.has("alice", "db-admin") {
		t.Fatal("role removed while another grant is active")
	}
	f.now = f.now.Add(2 * time.Hour)
	_, _ = f.svc.ExpireDue(ctx)
	if f.assignments.has("alice", "db-admin") {
		t.Fatal("role kept after the last grant expired")
	}
}

func TestValidationDenyAndBreakGlass(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	bad := []RequestCommand{
		{TenantID: "acme", UserID: "a", Actor: "a", Role: "r", Justification: "short", DurationMinutes: 10},
		{TenantID: "acme", UserID: "a", Actor: "a", Role: "r", Justification: "a long enough reason", DurationMinutes: 600},
		{TenantID: "acme", UserID: "a", Actor: "a", Role: "", Justification: "a long enough reason", DurationMinutes: 10},
	}
	for _, cmd := range bad {
		if _, err := f.svc.Request(ctx, cmd); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted %+v", cmd)
		}
	}
	grant := f.request(t, "alice", "db-admin", 30)
	if _, err := f.svc.Deny(ctx, "acme", grant.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Approve(ctx, "acme", grant.ID, "carol"); !errors.Is(err, ErrState) {
		t.Fatalf("denied request approved: %v", err)
	}
	if _, err := f.svc.BreakGlass(ctx, RequestCommand{TenantID: "acme", UserID: "alice", Actor: "alice", Role: "db-admin", Justification: "production outage, on-call", DurationMinutes: 120}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("break-glass beyond its limit: %v", err)
	}
	glass, err := f.svc.BreakGlass(ctx, RequestCommand{TenantID: "acme", UserID: "alice", Actor: "alice", Role: "db-admin", Justification: "production outage, on-call", DurationMinutes: 30})
	if err != nil || !glass.BreakGlass || glass.Status != StatusActive || !f.assignments.has("alice", "db-admin") {
		t.Fatalf("break-glass: %+v %v", glass, err)
	}
	if _, err := f.svc.Request(ctx, RequestCommand{TenantID: "acme", UserID: "alice", Actor: "alice", Role: "ghost", Justification: "a long enough reason", DurationMinutes: 10}); err != nil {
		t.Fatal(err) // validation of the role happens at activation
	}
	pending, _ := f.svc.List(ctx, "acme", StatusPending)
	if _, err := f.svc.Approve(ctx, "acme", pending[0].ID, "bob"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown role activated: %v", err)
	}
}

func TestSweeperClaimIsExclusive(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	grant := f.request(t, "alice", "db-admin", 15)
	_, _ = f.svc.Approve(ctx, "acme", grant.ID, "bob")
	other, _ := NewService(NewRedisStore(f.client), f.assignments, f.sessions, nil, Policy{MaxDuration: time.Hour, BreakGlassDuration: time.Hour}, WithClock(func() time.Time { return f.now }))
	f.now = f.now.Add(time.Hour)
	var wg sync.WaitGroup
	results := make([]int, 2)
	for i, svc := range []*Service{f.svc, other} {
		wg.Add(1)
		go func(i int, svc *Service) {
			defer wg.Done()
			results[i], _ = svc.ExpireDue(ctx)
		}(i, svc)
	}
	wg.Wait()
	if results[0]+results[1] != 1 || len(f.sessions.revoked) != 1 {
		t.Fatalf("grant expired by both replicas: %v %v", results, f.sessions.revoked)
	}
}
