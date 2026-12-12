package app

import (
	"context"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// The explicit admin task marks the workload accounts that predate the
// marker, as the BFF's broker role finds them in the live directory, then
// verifies, prints only counts and IDs, and is idempotent.
func TestRunPlatformUpdateProvisionedByBackfill(t *testing.T) {
	ctx := context.Background()
	server := miniredis.RunT(t)
	seed := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = seed.Close() })
	directory := repository.NewIdentityDirectoryRepository(seed)
	broker := "bereia"
	for _, id := range []string{"u-legacy-workload", "u-human"} {
		if _, err := directory.CreateDirectoryUser(ctx, &domain.User{Id: id, Email: id + "@example.com", Password: "hash-" + id,
			Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, CompanyId: &broker, AuthSource: domain.AuthSourcePassword,
			CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := directory.PutAccessAssignment(ctx, broker, domain.AccessPrincipalUser, "u-legacy-workload", []string{"workload-registrar"}, ""); err != nil {
		t.Fatalf("PutAccessAssignment() error = %v", err)
	}
	cfg := &config.Config{RedisAddr: server.Addr()}
	cfg.WorkloadAccountBFF.Clients = []config.WorkloadAccountBFFClientConfig{{TenantID: broker, Role: "workload-registrar"}}

	var out strings.Builder
	if err := RunPlatformUpdateProvisionedByBackfill(ctx, cfg, &out); err != nil {
		t.Fatalf("first run error = %v, output %s", err, out.String())
	}
	if !strings.Contains(out.String(), "scanned=2 alreadyMarked=0 marked=1") || !strings.Contains(out.String(), "marked user u-legacy-workload\n") ||
		strings.Contains(out.String(), "u-human") || strings.Contains(out.String(), "@example.com") || strings.Contains(out.String(), "hash-") ||
		!strings.Contains(out.String(), "verified") || !strings.Contains(out.String(), "recorded schemaVersion=1 generation=1 ") ||
		!strings.Contains(out.String(), " marked=1 verified=1 scanned=2\n") {
		t.Fatalf("first run output:\n%s", out.String())
	}
	marked, _ := repository.NewPlatformUpdateProvisionedByStore(seed).FindByID(ctx, "u-legacy-workload")
	if marked == nil || marked.ProvisionedBy != domain.UserProvisionedByWorkloadAccountBFFBackfill || marked.Password != "hash-u-legacy-workload" {
		t.Fatalf("marked user = %+v", marked)
	}

	out.Reset()
	if err := RunPlatformUpdateProvisionedByBackfill(ctx, cfg, &out); err != nil || !strings.Contains(out.String(), "scanned=2 alreadyMarked=1 marked=0") ||
		!strings.Contains(out.String(), "recorded schemaVersion=1 generation=2 ") {
		t.Fatalf("second run = %v, output %s", err, out.String())
	}

	// A broker tenant the directory cannot read stops the run with an error.
	cfg.WorkloadAccountBFF.Clients = append(cfg.WorkloadAccountBFF.Clients, config.WorkloadAccountBFFClientConfig{TenantID: domain.RetiredDefaultTenantID, Role: "x"})
	out.Reset()
	if err := RunPlatformUpdateProvisionedByBackfill(ctx, cfg, &out); err == nil {
		t.Fatalf("unreadable broker tenant accepted, output %s", out.String())
	}
	if err := RunPlatformUpdateProvisionedByBackfill(ctx, nil, &out); err == nil {
		t.Fatal("nil configuration accepted")
	}
}
