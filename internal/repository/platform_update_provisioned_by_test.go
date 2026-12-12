package repository

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestPlatformUpdateProvisionedByStoreMarksOnlyTheMarker(t *testing.T) {
	ctx := context.Background()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	tenant := "bereia"
	directory := NewIdentityDirectoryRepository(client)
	user := &domain.User{Id: "u-workload", Email: "worker@example.com", Password: "hash", Role: domain.RoleCompanyEmployee,
		Status: domain.UserStatusActive, CompanyId: &tenant, AuthSource: domain.AuthSourcePassword, CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	if _, err := directory.CreateDirectoryUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	// A field this binary does not know survives the rewrite.
	raw, _ := client.HGet(ctx, usersHashV2, "u-workload").Result()
	var fields map[string]json.RawMessage
	_ = json.Unmarshal([]byte(raw), &fields)
	fields["futureField"] = json.RawMessage(`{"kept":true}`)
	extended, _ := json.Marshal(fields)
	client.HSet(ctx, usersHashV2, "u-workload", extended)
	stale, err := NewRedisRepo(client).(UserIDRepository).FindByID(ctx, "u-workload")
	if err != nil || stale == nil {
		t.Fatalf("FindByID() = %+v, %v", stale, err)
	}

	store := NewPlatformUpdateProvisionedByStore(client)
	ids, next, err := store.ScanUserIDs(ctx, 0, 10)
	if err != nil || next != 0 || !slices.Equal(ids, []string{"u-workload"}) {
		t.Fatalf("ScanUserIDs() = %v, %d, %v", ids, next, err)
	}
	wrote, err := store.MarkProvisionedBy(ctx, "u-workload", domain.UserProvisionedByWorkloadAccountBFFBackfill)
	if err != nil || !wrote {
		t.Fatalf("MarkProvisionedBy() = %t, %v", wrote, err)
	}
	after, _ := client.HGet(ctx, usersHashV2, "u-workload").Result()
	var marked map[string]json.RawMessage
	_ = json.Unmarshal([]byte(after), &marked)
	for name, value := range fields {
		if name == "revision" {
			continue
		}
		if string(marked[name]) != string(value) {
			t.Fatalf("field %s changed: %s -> %s", name, value, marked[name])
		}
	}
	if string(marked["provisionedBy"]) != `"workload-account-bff-backfill"` || string(marked["revision"]) != "1" {
		t.Fatalf("marker or revision = %s %s", marked["provisionedBy"], marked["revision"])
	}
	// Idempotent: a marked user is left as it is.
	if wrote, err := store.MarkProvisionedBy(ctx, "u-workload", "other"); err != nil || wrote {
		t.Fatalf("second MarkProvisionedBy() = %t, %v", wrote, err)
	}
	if again, _ := client.HGet(ctx, usersHashV2, "u-workload").Result(); again != after {
		t.Fatal("a marked user was rewritten")
	}
	// A writer holding the copy read before the marker cannot erase it.
	stale.Role = domain.RoleCompanyAdmin
	if _, err := directory.UpdateDirectoryUser(ctx, stale); !errors.Is(err, domain.ErrVersionConflict) {
		t.Fatalf("stale update error = %v", err)
	}
	if got, _ := store.FindByID(ctx, "u-workload"); got == nil || got.ProvisionedBy != domain.UserProvisionedByWorkloadAccountBFFBackfill {
		t.Fatalf("FindByID() after = %+v", got)
	}

	if _, err := store.MarkProvisionedBy(ctx, "u-missing", "x"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing user error = %v", err)
	}
	for _, bad := range []string{"", "a/b"} {
		if _, err := store.MarkProvisionedBy(ctx, bad, "x"); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("MarkProvisionedBy(%q) error = %v", bad, err)
		}
	}
	if _, err := store.MarkProvisionedBy(ctx, "u-workload", ""); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("empty marker error = %v", err)
	}
	if got, err := store.FindByID(ctx, "u-missing"); err != nil || got != nil {
		t.Fatalf("FindByID(missing) = %+v, %v", got, err)
	}
	client.HSet(ctx, usersHashV2, "u-broken", `{"localId":"someone-else"}`)
	if _, err := store.FindByID(ctx, "u-broken"); !errors.Is(err, domain.ErrDirectoryInvariant) {
		t.Fatalf("mismatched record error = %v", err)
	}
	if _, err := store.MarkProvisionedBy(ctx, "u-broken", "x"); !errors.Is(err, domain.ErrDirectoryInvariant) {
		t.Fatalf("mismatched record mark error = %v", err)
	}
}

// The backfill record is written only over the generation the run started
// from, decodes strictly, and keeps the first invalidation.
func TestPlatformUpdateProvisionedByRecord(t *testing.T) {
	ctx := context.Background()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := NewPlatformUpdateProvisionedByStore(client)
	verifiedAt := time.Date(2026, 12, 12, 1, 2, 3, 0, time.UTC)

	if record, err := store.ReadProvisionedByRecord(ctx); err != nil || record != nil {
		t.Fatalf("absent record = %+v, %v", record, err)
	}
	// Nothing to invalidate while absent: the grants already fail closed.
	if wrote, err := store.InvalidateProvisionedByRecord(ctx, "u-x", verifiedAt); err != nil || wrote {
		t.Fatalf("invalidate absent = %t, %v", wrote, err)
	}
	if _, err := store.WriteProvisionedByRecord(ctx, 1, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: verifiedAt}); !errors.Is(err, domain.ErrVersionConflict) {
		t.Fatalf("write over a wrong generation error = %v", err)
	}
	if _, err := store.WriteProvisionedByRecord(ctx, 0, domain.PlatformUpdateProvisionedByRecord{}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("write without verifiedAt error = %v", err)
	}
	stored, err := store.WriteProvisionedByRecord(ctx, 0, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: verifiedAt, Marked: 1, Verified: 2, Scanned: 3})
	if err != nil || stored.Generation != 1 || stored.SchemaVersion != domain.PlatformUpdateProvisionedBySchemaVersion || !stored.Attests() {
		t.Fatalf("first write = %+v, %v", stored, err)
	}
	if record, err := store.ReadProvisionedByRecord(ctx); err != nil || record == nil || *record != stored {
		t.Fatalf("read = %+v, %v", record, err)
	}
	if _, err := store.WriteProvisionedByRecord(ctx, 0, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: verifiedAt}); !errors.Is(err, domain.ErrVersionConflict) {
		t.Fatalf("write over a changed record error = %v", err)
	}

	if wrote, err := store.InvalidateProvisionedByRecord(ctx, "u-unmarked", verifiedAt.Add(time.Hour)); err != nil || !wrote {
		t.Fatalf("invalidate = %t, %v", wrote, err)
	}
	if wrote, err := store.InvalidateProvisionedByRecord(ctx, "u-second", verifiedAt.Add(2*time.Hour)); err != nil || wrote {
		t.Fatalf("second invalidate = %t, %v", wrote, err)
	}
	invalidated, err := store.ReadProvisionedByRecord(ctx)
	if err != nil || invalidated == nil || invalidated.Attests() || !invalidated.WellFormed() || invalidated.Generation != 2 ||
		invalidated.InvalidatedFor != "u-unmarked" || !invalidated.InvalidatedAt.Equal(verifiedAt.Add(time.Hour)) {
		t.Fatalf("invalidated record = %+v, %v", invalidated, err)
	}
	// A run that started before the invalidation cannot overwrite it; one
	// that started after it can.
	if _, err := store.WriteProvisionedByRecord(ctx, 1, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: verifiedAt}); !errors.Is(err, domain.ErrVersionConflict) {
		t.Fatalf("stale run write error = %v", err)
	}
	if again, err := store.WriteProvisionedByRecord(ctx, 2, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: verifiedAt}); err != nil || again.Generation != 3 || !again.Attests() {
		t.Fatalf("re-verified write = %+v, %v", again, err)
	}
	for _, bad := range []string{"", "a/b"} {
		if _, err := store.InvalidateProvisionedByRecord(ctx, bad, verifiedAt); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("invalidate %q error = %v", bad, err)
		}
	}

	// Anything this binary did not write is malformed, never a verified backfill.
	for name, raw := range map[string]string{
		"not json":        "{",
		"unknown field":   `{"schemaVersion":1,"generation":1,"verifiedAt":"2026-12-12T00:00:00Z","marked":0,"verified":0,"scanned":0,"trusted":true}`,
		"future schema":   `{"schemaVersion":2,"generation":1,"verifiedAt":"2026-12-12T00:00:00Z","marked":0,"verified":0,"scanned":0}`,
		"no generation":   `{"schemaVersion":1,"generation":0,"verifiedAt":"2026-12-12T00:00:00Z","marked":0,"verified":0,"scanned":0}`,
		"no verifiedAt":   `{"schemaVersion":1,"generation":1,"marked":0,"verified":0,"scanned":0}`,
		"half invalidate": `{"schemaVersion":1,"generation":2,"verifiedAt":"2026-12-12T00:00:00Z","marked":0,"verified":0,"scanned":0,"invalidatedFor":"u-x"}`,
		"trailing value":  `{"schemaVersion":1,"generation":1,"verifiedAt":"2026-12-12T00:00:00Z","marked":0,"verified":0,"scanned":0} {}`,
	} {
		client.Set(ctx, PlatformUpdateProvisionedByRecordKey, raw, 0)
		if record, err := store.ReadProvisionedByRecord(ctx); !errors.Is(err, domain.ErrDirectoryInvariant) || record != nil {
			t.Fatalf("%s: read = %+v, %v", name, record, err)
		}
		if _, err := store.InvalidateProvisionedByRecord(ctx, "u-x", verifiedAt); !errors.Is(err, domain.ErrDirectoryInvariant) {
			t.Fatalf("%s: invalidate error = %v", name, err)
		}
		if _, err := store.WriteProvisionedByRecord(ctx, 1, domain.PlatformUpdateProvisionedByRecord{VerifiedAt: verifiedAt}); !errors.Is(err, domain.ErrDirectoryInvariant) {
			t.Fatalf("%s: write error = %v", name, err)
		}
	}
}
