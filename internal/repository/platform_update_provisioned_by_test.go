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
