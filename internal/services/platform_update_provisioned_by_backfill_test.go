package services

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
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
	// The verified run stores the record the enabled service requires.
	record, err := store.ReadProvisionedByRecord(ctx)
	if err != nil || record == nil || !record.Attests() || result.Record == nil || *record != *result.Record ||
		record.SchemaVersion != domain.PlatformUpdateProvisionedBySchemaVersion || record.Generation != 1 ||
		record.Marked != 1 || record.Verified != 2 || record.Scanned != 4 || time.Since(record.VerifiedAt) > time.Minute {
		t.Fatalf("stored record = %+v, %v (result %+v)", record, err, result.Record)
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
	if err != nil || again.Scanned != 4 || again.AlreadyMarked != 2 || len(again.Marked) != 0 ||
		again.Record == nil || again.Record.Generation != 2 || again.Record.Marked != 0 || again.Record.Verified != 2 {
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
	// No failed run leaves a record behind.
	if record, err := store.ReadProvisionedByRecord(ctx); err != nil || record != nil {
		t.Fatalf("a failed run stored %+v, %v", record, err)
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

// invalidatingStore invalidates the record while the run marks, as a grant
// replica would on finding an unmarked workload account mid-run.
type invalidatingStore struct {
	repository.PlatformUpdateProvisionedByStore
}

func (s invalidatingStore) MarkProvisionedBy(ctx context.Context, userID, marker string) (bool, error) {
	if _, err := s.InvalidateProvisionedByRecord(ctx, "u-found-mid-run", time.Now()); err != nil {
		return false, err
	}
	return s.PlatformUpdateProvisionedByStore.MarkProvisionedBy(ctx, userID, marker)
}

// A run never overwrites an invalidation written after it started; the next
// run re-verifies and records again.
func TestPlatformUpdateProvisionedByBackfillKeepsAConcurrentInvalidation(t *testing.T) {
	ctx := context.Background()
	store, _ := newBackfillStore(t, backfillUser("u-legacy-workload", ""))
	classifier := NewPlatformUpdateWorkloadAccountReader(backfillBrokers,
		&backfillRoles{roles: map[string][]string{"u-legacy-workload/bereia": {"workload-registrar"}}})
	if _, err := store.WriteProvisionedByRecord(ctx, 0, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := BackfillPlatformUpdateProvisionedBy(ctx, invalidatingStore{store}, classifier); !errors.Is(err, domain.ErrVersionConflict) {
		t.Fatalf("concurrent invalidation error = %v", err)
	}
	if record, _ := store.ReadProvisionedByRecord(ctx); record == nil || record.Attests() || record.InvalidatedFor != "u-found-mid-run" {
		t.Fatalf("record after the conflicting run = %+v", record)
	}
	result, err := BackfillPlatformUpdateProvisionedBy(ctx, store, classifier)
	if err != nil || result.Record == nil || !result.Record.Attests() || result.Record.Generation != 3 {
		t.Fatalf("re-run = %+v, %v", result, err)
	}
}

// The grant service's workload-account check requires a verified backfill,
// and an unmarked workload account found after it invalidates the record so
// every later check fails closed until the backfill is re-run.
func TestPlatformUpdateAttestedWorkloadAccountReader(t *testing.T) {
	ctx := context.Background()
	store, _ := newBackfillStore(t,
		backfillUser("u-human", ""),
		backfillUser("u-marked", domain.UserProvisionedByWorkloadAccountBFF),
		backfillUser("u-late-workload", ""),
	)
	roles := &backfillRoles{roles: map[string][]string{}}
	classifier := NewPlatformUpdateWorkloadAccountReader(backfillBrokers, roles)
	reader := NewPlatformUpdateAttestedWorkloadAccountReader(classifier, store).(*platformUpdateAttestedWorkloadAccounts)
	var logged []string
	reader.logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }

	// No record: every check fails closed, a human included.
	if _, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-human")); !errors.Is(err, domain.ErrPlatformUpdateProvisionedByUnverified) {
		t.Fatalf("no record error = %v", err)
	}
	if _, err := BackfillPlatformUpdateProvisionedBy(ctx, store, classifier); err != nil {
		t.Fatal(err)
	}
	if workload, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-human")); err != nil || workload {
		t.Fatalf("human = %t, %v", workload, err)
	}
	if workload, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-marked")); err != nil || !workload {
		t.Fatalf("marked workload = %t, %v", workload, err)
	}

	// A workload account appears unmarked after the verification.
	roles.roles["u-late-workload/bereia"] = []string{"workload-registrar"}
	if _, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-late-workload")); !errors.Is(err, domain.ErrPlatformUpdateProvisionedByUnverified) {
		t.Fatalf("unmarked workload error = %v", err)
	}
	record, _ := store.ReadProvisionedByRecord(ctx)
	if record == nil || record.Attests() || record.InvalidatedFor != "u-late-workload" {
		t.Fatalf("record after the unmarked account = %+v", record)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "user=u-late-workload") || !strings.Contains(logged[0], "-backfill-platform-update-provisioned-by") ||
		strings.Contains(logged[0], "@example.com") {
		t.Fatalf("log lines = %q", logged)
	}
	// Every later check fails closed, a human included.
	if _, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-human")); !errors.Is(err, domain.ErrPlatformUpdateProvisionedByUnverified) {
		t.Fatalf("human after invalidation error = %v", err)
	}

	// Re-running the backfill marks the account and records again.
	if result, err := BackfillPlatformUpdateProvisionedBy(ctx, store, classifier); err != nil || !slices.Equal(result.Marked, []string{"u-late-workload"}) {
		t.Fatalf("re-run = %+v, %v", result, err)
	}
	if workload, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-late-workload")); err != nil || !workload {
		t.Fatalf("late workload after re-run = %t, %v", workload, err)
	}
	if workload, err := reader.WorkloadAccount(ctx, mustFind(t, store, "u-human")); err != nil || workload {
		t.Fatalf("human after re-run = %t, %v", workload, err)
	}

	// A record that cannot be read is unavailable; missing collaborators fail closed.
	if _, err := NewPlatformUpdateAttestedWorkloadAccountReader(classifier, nil).WorkloadAccount(ctx, mustFind(t, store, "u-human")); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("no records error = %v", err)
	}
	if _, err := NewPlatformUpdateAttestedWorkloadAccountReader(nil, store).WorkloadAccount(ctx, mustFind(t, store, "u-human")); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("no classifier error = %v", err)
	}
}

// Wired with the attested reader, as the application wires it, the grant
// service grants nothing without a verified backfill, and an unmarked
// workload account found later fails every grant and lookup closed.
func TestPlatformUpdateGrantsFailClosedOnTheBackfillRecord(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	records := repository.NewPlatformUpdateProvisionedByStore(f.client)
	WithPlatformUpdateWorkloadAccounts(NewPlatformUpdateAttestedWorkloadAccountReader(f.auth, records))(f.service)

	if _, err := f.service.Bootstrap(ctx, pugInstallationCaller(), pugBootstrap()); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("bootstrap without the record error = %v", err)
	}
	if _, err := records.WriteProvisionedByRecord(ctx, 0, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: pugNow}); err != nil {
		t.Fatal(err)
	}
	f.mustBootstrap(t, pugBootstrap())
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted {
		t.Fatalf("lookup with a verified record = %+v", got)
	}

	// A grantee check meets an unmarked account the classifier calls a
	// workload account.
	f.auth.workloadAccounts = map[string]bool{"late-workload": true}
	if _, _, err := f.service.Grant(ctx, pugDelegated("late-workload")); err == nil {
		t.Fatal("a grant to an unmarked workload account succeeded")
	}
	if record, _ := records.ReadProvisionedByRecord(ctx); record == nil || record.Attests() || record.InvalidatedFor != "late-workload" {
		t.Fatalf("record = %+v", record)
	}
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
		t.Fatalf("lookup after invalidation = %+v", got)
	}
	if _, _, err := f.service.Grant(ctx, pugDelegated("someone")); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("grant after invalidation error = %v", err)
	}
}
