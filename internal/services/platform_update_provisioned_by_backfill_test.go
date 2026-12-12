package services

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// backfillRoles answers broker roles from a fixed map.
type backfillRoles struct {
	roles map[string][]string // "user/tenant" -> roles
	err   error
	calls int
}

func (r *backfillRoles) GetEffectiveTenantRoles(_ context.Context, userID, tenantID string) ([]string, []domain.AccessProvenance, error) {
	r.calls++
	if r.err != nil {
		return nil, nil, r.err
	}
	return r.roles[userID+"/"+tenantID], nil, nil
}

func newBackfillStore(t *testing.T, users ...*domain.User) (repository.PlatformUpdateProvisionedByStore, *redis.Client) {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	directory := repository.NewIdentityDirectoryRepository(client)
	for _, user := range users {
		if _, err := directory.CreateDirectoryUser(context.Background(), user); err != nil {
			t.Fatal(err)
		}
	}
	return repository.NewPlatformUpdateProvisionedByStore(client), client
}

func backfillUser(id, marker string) *domain.User {
	tenant := "codecompany"
	return &domain.User{Id: id, Email: id + "@example.com", Password: "hash", Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive,
		CompanyId: &tenant, AuthSource: domain.AuthSourcePassword, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ProvisionedBy: marker}
}

var backfillBrokers = []config.WorkloadAccountBFFClientConfig{{TenantID: "bereia", Role: "workload-registrar"}}

func TestPlatformUpdateProvisionedByBackfillIsIdempotentAndVerified(t *testing.T) {
	ctx := context.Background()
	store, _ := newBackfillStore(t,
		backfillUser("u-human", ""),
		backfillUser("u-legacy-workload", ""),
		backfillUser("u-new-workload", domain.UserProvisionedByWorkloadAccountBFF),
		backfillUser("u-other-tenant-role", ""),
	)
	roles := &backfillRoles{roles: map[string][]string{
		"u-legacy-workload/bereia":   {"workload-registrar"},
		"u-other-tenant-role/bereia": {"viewer"},
	}}
	classifier := NewPlatformUpdateWorkloadAccountReader(backfillBrokers, roles)

	result, err := BackfillPlatformUpdateProvisionedBy(ctx, store, classifier)
	if err != nil || result.Scanned != 4 || result.AlreadyMarked != 1 || !slices.Equal(result.Marked, []string{"u-legacy-workload"}) {
		t.Fatalf("first run = %+v, %v", result, err)
	}
	if user, _ := store.FindByID(ctx, "u-legacy-workload"); user.ProvisionedBy != domain.UserProvisionedByWorkloadAccountBFFBackfill {
		t.Fatalf("legacy workload marker = %q", user.ProvisionedBy)
	}
	for _, id := range []string{"u-human", "u-other-tenant-role"} {
		if user, _ := store.FindByID(ctx, id); user.ProvisionedBy != "" {
			t.Fatalf("%s was marked %q", id, user.ProvisionedBy)
		}
	}
	if user, _ := store.FindByID(ctx, "u-new-workload"); user.ProvisionedBy != domain.UserProvisionedByWorkloadAccountBFF {
		t.Fatalf("an existing marker changed to %q", user.ProvisionedBy)
	}
	// The marker now holds even if the broker role is later removed.
	roles.roles = nil
	if workload, err := classifier.WorkloadAccount(ctx, mustFind(t, store, "u-legacy-workload")); err != nil || !workload {
		t.Fatalf("legacy workload after role removal = %t, %v", workload, err)
	}

	again, err := BackfillPlatformUpdateProvisionedBy(ctx, store, classifier)
	if err != nil || again.Scanned != 4 || again.AlreadyMarked != 2 || len(again.Marked) != 0 {
		t.Fatalf("second run = %+v, %v", again, err)
	}
}

func mustFind(t *testing.T, store repository.PlatformUpdateProvisionedByStore, id string) *domain.User {
	t.Helper()
	user, err := store.FindByID(context.Background(), id)
	if err != nil || user == nil {
		t.Fatalf("FindByID(%s) = %+v, %v", id, user, err)
	}
	return user
}

// silentStore claims to mark and writes nothing, so the verification pass
// must catch it.
type silentStore struct {
	repository.PlatformUpdateProvisionedByStore
}

func (silentStore) MarkProvisionedBy(context.Context, string, string) (bool, error) { return true, nil }

func TestPlatformUpdateProvisionedByBackfillFailsClosed(t *testing.T) {
	ctx := context.Background()
	store, _ := newBackfillStore(t, backfillUser("u-legacy-workload", ""), backfillUser("u-human", ""))
	workload := &backfillRoles{roles: map[string][]string{"u-legacy-workload/bereia": {"workload-registrar"}}}

	// A role read failure stops the run before anything is decided.
	broken := &backfillRoles{err: errors.New("directory unavailable")}
	if _, err := BackfillPlatformUpdateProvisionedBy(ctx, store, NewPlatformUpdateWorkloadAccountReader(backfillBrokers, broken)); err == nil {
		t.Fatal("a role read failure was ignored")
	}
	// Brokers without a role reader cannot classify: unavailable, not human.
	if _, err := BackfillPlatformUpdateProvisionedBy(ctx, store, NewPlatformUpdateWorkloadAccountReader(backfillBrokers, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("no role reader error = %v", err)
	}
	// A write that did not happen is caught by the verification pass.
	if _, err := BackfillPlatformUpdateProvisionedBy(ctx, silentStore{store}, NewPlatformUpdateWorkloadAccountReader(backfillBrokers, workload)); !errors.Is(err, ErrPlatformUpdateProvisionedByIncomplete) {
		t.Fatalf("unverified write error = %v", err)
	}
	if user := mustFind(t, store, "u-legacy-workload"); user.ProvisionedBy != "" {
		t.Fatalf("a failed run wrote %q", user.ProvisionedBy)
	}
	if _, err := BackfillPlatformUpdateProvisionedBy(ctx, nil, nil); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("nil collaborators error = %v", err)
	}
	// With no broker configured there is nothing to classify by role: the run
	// scans, marks nothing and verifies.
	result, err := BackfillPlatformUpdateProvisionedBy(ctx, store, NewPlatformUpdateWorkloadAccountReader(nil, nil))
	if err != nil || result.Scanned != 2 || len(result.Marked) != 0 {
		t.Fatalf("no-broker run = %+v, %v", result, err)
	}
}
