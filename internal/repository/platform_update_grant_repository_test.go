package repository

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

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const repoTestClusterUID = "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"

func newPlatformUpdateGrantTestRepo(t *testing.T) (PlatformUpdateGrantRepository, *redis.Client, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return NewPlatformUpdateGrantRepo(client), client, server
}

func repoTestGrant(principal string, role domain.PlatformUpdateRole, scope string, basis domain.PlatformUpdateGrantBasis, grantor string) *domain.PlatformUpdateGrant {
	return &domain.PlatformUpdateGrant{ID: "pug_" + principal, Principal: principal, Role: role, Scope: scope, Basis: basis, Grantor: grantor,
		GrantedAt: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
}

func TestPlatformUpdateGrantRepositoryAtomicCreate(t *testing.T) {
	ctx := context.Background()
	repo, client, _ := newPlatformUpdateGrantTestRepo(t)
	vacant := domain.PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}

	first := repoTestGrant("user-a", domain.PlatformUpdateRoleMasterAdmin, "code", domain.PlatformUpdateGrantBasisBootstrap, domain.PlatformUpdateBootstrapGrantor)
	holders, err := repo.Create(ctx, first, vacant, nil)
	if err != nil || !slices.Equal(holders, []string{"user-a"}) {
		t.Fatalf("bootstrap Create() = %v, %v", holders, err)
	}
	second := repoTestGrant("user-b", domain.PlatformUpdateRoleMasterAdmin, "code", domain.PlatformUpdateGrantBasisBootstrap, domain.PlatformUpdateBootstrapGrantor)
	if _, err := repo.Create(ctx, second, vacant, nil); !errors.Is(err, ErrPlatformUpdateGrantScopeOccupied) {
		t.Fatalf("second bootstrap error = %v", err)
	}
	if _, err := repo.Create(ctx, first, vacant, nil); !errors.Is(err, domain.ErrPlatformUpdateGrantExists) {
		t.Fatalf("duplicate error = %v", err)
	}

	stored, err := repo.Get(ctx, first.Key())
	if err != nil || stored == nil || stored.Grant.ID != first.ID || stored.Raw == "" {
		t.Fatalf("Get() = %+v, %v", stored, err)
	}
	requirement := domain.PlatformUpdateGrantRequirement{GrantorGrant: &domain.PlatformUpdateGrantKey{Principal: "user-a", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: "code"}}
	delegated := repoTestGrant("user-b", domain.PlatformUpdateRoleMasterAdmin, "code", domain.PlatformUpdateGrantBasisDelegated, "user-a")
	holders, err = repo.Create(ctx, delegated, requirement, stored)
	if err != nil || !slices.Equal(sorted(holders), []string{"user-a", "user-b"}) {
		t.Fatalf("delegated Create() = %v, %v", holders, err)
	}

	// The grantor's record changed after validation: the write is refused.
	changed := *stored
	changed.Raw = stored.Raw + " "
	third := repoTestGrant("user-c", domain.PlatformUpdateRoleMasterAdmin, "code", domain.PlatformUpdateGrantBasisDelegated, "user-a")
	if _, err := repo.Create(ctx, third, requirement, &changed); !errors.Is(err, ErrPlatformUpdateGrantorChanged) {
		t.Fatalf("changed grantor error = %v", err)
	}
	if err := client.HDel(ctx, platformUpdateGrantsKey, platformUpdateGrantField(first.Key())).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Create(ctx, third, requirement, stored); !errors.Is(err, ErrPlatformUpdateGrantorChanged) {
		t.Fatalf("removed grantor error = %v", err)
	}
	if missing, err := repo.Get(ctx, third.Key()); err != nil || missing != nil {
		t.Fatalf("refused grant was written: %+v, %v", missing, err)
	}
}

func TestPlatformUpdateGrantRepositoryBoundsAScope(t *testing.T) {
	ctx := context.Background()
	repo, client, _ := newPlatformUpdateGrantTestRepo(t)
	scopeKey := platformUpdateGrantScopeKey(domain.PlatformUpdateRoleWorkloadAdmin, repoTestClusterUID)
	for i := 0; i < domain.MaxPlatformUpdateGrantsPerScope; i++ {
		if err := client.SAdd(ctx, scopeKey, fmt.Sprintf("user-%d", i)).Err(); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.HSet(ctx, platformUpdateGrantsKey, "WORKLOAD_ADMIN/"+repoTestClusterUID+"/user-0", "{}").Err(); err != nil {
		t.Fatal(err)
	}
	grant := repoTestGrant("user-new", domain.PlatformUpdateRoleWorkloadAdmin, repoTestClusterUID, domain.PlatformUpdateGrantBasisDelegated, "user-0")
	key := domain.PlatformUpdateGrantKey{Principal: "user-0", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: repoTestClusterUID}
	_, err := repo.Create(ctx, grant, domain.PlatformUpdateGrantRequirement{GrantorGrant: &key},
		&StoredPlatformUpdateGrant{Grant: &domain.PlatformUpdateGrant{Principal: "user-0", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: repoTestClusterUID}, Raw: "{}"})
	if !errors.Is(err, ErrPlatformUpdateGrantScopeFull) {
		t.Fatalf("full scope error = %v", err)
	}
}

func TestPlatformUpdateGrantRepositoryRejectsInvalidInputAndRecords(t *testing.T) {
	ctx := context.Background()
	repo, client, server := newPlatformUpdateGrantTestRepo(t)
	valid := repoTestGrant("user-a", domain.PlatformUpdateRoleMasterAdmin, "code", domain.PlatformUpdateGrantBasisBootstrap, domain.PlatformUpdateBootstrapGrantor)
	key := domain.PlatformUpdateGrantKey{Principal: "user-a", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: "code"}
	for name, call := range map[string]func() error{
		"nil grant": func() error {
			_, err := repo.Create(ctx, nil, domain.PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil)
			return err
		},
		"no requirement": func() error {
			_, err := repo.Create(ctx, valid, domain.PlatformUpdateGrantRequirement{}, nil)
			return err
		},
		"requirement without its record": func() error {
			_, err := repo.Create(ctx, valid, domain.PlatformUpdateGrantRequirement{GrantorGrant: &key}, nil)
			return err
		},
		"record for another key": func() error {
			other := &StoredPlatformUpdateGrant{Grant: repoTestGrant("user-b", domain.PlatformUpdateRoleMasterAdmin, "code", domain.PlatformUpdateGrantBasisBootstrap, domain.PlatformUpdateBootstrapGrantor), Raw: "{}"}
			_, err := repo.Create(ctx, valid, domain.PlatformUpdateGrantRequirement{GrantorGrant: &key}, other)
			return err
		},
		"separator in scope": func() error {
			_, err := repo.Get(ctx, domain.PlatformUpdateGrantKey{Principal: "user-a", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: "co/de"})
			return err
		},
		"unknown role": func() error {
			_, err := repo.Get(ctx, domain.PlatformUpdateGrantKey{Principal: "user-a", Role: "platform-admin", Scope: "code"})
			return err
		},
	} {
		if err := call(); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("%s: error = %v", name, err)
		}
	}

	field := platformUpdateGrantField(key)
	for name, raw := range map[string]string{
		"undecodable":   "{",
		"unknown field": `{"id":"x","principal":"user-a","role":"MASTER_ADMIN","scope":"code","platformAdmin":true}`,
		"trailing data": `{"id":"x","principal":"user-a","role":"MASTER_ADMIN","scope":"code"} {}`,
		"key mismatch":  `{"id":"x","principal":"user-b","role":"MASTER_ADMIN","scope":"code"}`,
	} {
		if err := client.HSet(ctx, platformUpdateGrantsKey, field, raw).Err(); err != nil {
			t.Fatal(err)
		}
		if stored, err := repo.Get(ctx, key); !errors.Is(err, domain.ErrPlatformUpdateGrantInvariant) || stored != nil {
			t.Fatalf("%s: Get() = %+v, %v", name, stored, err)
		}
	}

	server.Close()
	if _, err := repo.Get(ctx, key); err == nil {
		t.Fatal("storage failure was hidden")
	}
}

// The owner snapshot carries the Cluster CRD's spec.owner tag, "type". A
// record that names the owner's type under any other tag never decodes, so it
// is never authority.
func TestPlatformUpdateGrantRepositoryOwnerTypeTag(t *testing.T) {
	ctx := context.Background()
	repo, client, _ := newPlatformUpdateGrantTestRepo(t)
	key := domain.PlatformUpdateGrantKey{Principal: "user-a", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: repoTestClusterUID}
	field := platformUpdateGrantField(key)
	record := func(tag string) string {
		return `{"id":"pug_user-a","principal":"user-a","role":"WORKLOAD_ADMIN","scope":"` + repoTestClusterUID +
			`","basis":"attach","grantor":"user-a","grantedAt":"2026-12-11T12:00:00Z","cluster":{"clusterUid":"` + repoTestClusterUID +
			`","` + tag + `":"tenant","installationId":"code","tenantId":"acme","tenantUid":"5c0d7e2a-0000-4000-8000-0000000000a1","attachedBy":"user-a"}}`
	}

	if err := client.HSet(ctx, platformUpdateGrantsKey, field, record("type")).Err(); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.Get(ctx, key)
	if err != nil || stored == nil || stored.Grant.Cluster == nil || stored.Grant.Cluster.Type != domain.PlatformUpdateClusterOwnerTenant {
		t.Fatalf("Get(type) = %+v, %v", stored, err)
	}

	if err := client.HSet(ctx, platformUpdateGrantsKey, field, record("kind")).Err(); err != nil {
		t.Fatal(err)
	}
	if stored, err := repo.Get(ctx, key); !errors.Is(err, domain.ErrPlatformUpdateGrantInvariant) || stored != nil {
		t.Fatalf("Get(kind) = %+v, %v", stored, err)
	}

	// A written grant serializes the owner's type under "type".
	grant := repoTestGrant("user-b", domain.PlatformUpdateRoleWorkloadAdmin, repoTestClusterUID, domain.PlatformUpdateGrantBasisAttach, "user-b")
	grant.Cluster = &domain.PlatformUpdateClusterOwner{ClusterUID: repoTestClusterUID, Type: domain.PlatformUpdateClusterOwnerTenant,
		InstallationID: "code", TenantID: "acme", TenantUID: "5c0d7e2a-0000-4000-8000-0000000000a1", AttachedBy: "user-b"}
	if err := client.HDel(ctx, platformUpdateGrantsKey, field).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Create(ctx, grant, domain.PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	raw, err := client.HGet(ctx, platformUpdateGrantsKey, platformUpdateGrantField(grant.Key())).Result()
	if err != nil || !strings.Contains(raw, `"type":"tenant"`) || strings.Contains(raw, `"kind"`) {
		t.Fatalf("stored owner = %s, %v", raw, err)
	}
}

func sorted(values []string) []string {
	out := append([]string(nil), values...)
	slices.Sort(out)
	return out
}
