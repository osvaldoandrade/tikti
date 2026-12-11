package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/jit"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Platform update grants against the IAM program: the hash-chained audit
// trail (docs/iam/03), the session registry and MFA (docs/iam/02, 04) and
// JIT elevation (docs/iam/09).

func pugBootstrap() domain.PlatformUpdateGrantRequest {
	return domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor}
}

func pugDelegated(principal string) domain.PlatformUpdateGrantRequest {
	return domain.PlatformUpdateGrantRequest{Principal: principal, Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)}
}

func TestPlatformUpdateGrantWritesAreAuditedWriteAhead(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	bootstrap := f.mustBootstrap(t, pugBootstrap())
	if got := f.audit.actions(); !slices.Equal(got, []string{"platform_update_grant.intent:success", "platform_update_grant.create:success"}) {
		t.Fatalf("bootstrap trail = %v", got)
	}
	intent := f.audit.events[0]
	if intent.Actor != domain.PlatformUpdateBootstrapGrantor || intent.Target != "operator" || intent.TenantID != "" ||
		intent.Details["grant"] != bootstrap.ID || intent.Details["role"] != "MASTER_ADMIN" || intent.Details["scope"] != pugInstallation ||
		intent.Details["basis"] != "bootstrap" || !intent.Time.Equal(pugNow) {
		t.Fatalf("intent event = %+v", intent)
	}

	// A failed append refuses the write: nothing is stored.
	f.audit.fail = true
	if _, _, err := f.service.Grant(ctx, pugDelegated("operator-2")); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("grant with a failing trail error = %v", err)
	}
	if got := f.lookup("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
		t.Fatal("a grant was written without its audit record")
	}
	f.audit.fail = false

	// Refusals are recorded with validated values only.
	f.audit.events = nil
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "x\ny", Role: "ROOT", Scope: "../../etc",
		Basis: "platform-admin", Grantor: "operator\r", Session: pugSession(pugOperatorHome)}); err == nil {
		t.Fatal("malformed grant accepted")
	}
	if len(f.audit.events) != 1 {
		t.Fatalf("refusal trail = %+v", f.audit.events)
	}
	refusal := f.audit.events[0]
	if refusal.Action != PlatformUpdateGrantAuditCreate || refusal.Outcome != audit.OutcomeError || refusal.Target != "invalid" || refusal.Actor != "invalid" ||
		refusal.Details["role"] != "invalid" || refusal.Details["scope"] != "invalid" || refusal.Details["basis"] != "invalid" || refusal.Details["grant"] != "" {
		t.Fatalf("refusal event = %+v", refusal)
	}

	// A tenant's cluster grant is copied to that tenant's stream; no session
	// identifier or token value reaches the trail.
	f.audit.events = nil
	f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	for _, event := range f.audit.events {
		if event.TenantID != pugTenant {
			t.Fatalf("tenant cluster event = %+v", event)
		}
		raw, _ := json.Marshal(event)
		if strings.Contains(string(raw), pugSID) {
			t.Fatalf("session ID in the trail: %s", raw)
		}
	}

	// Without a sink, every write is refused.
	unaudited := newPlatformUpdateGrantService(f.service.policy, f.service.repo, f.service.now, f.service.newID)
	if _, err := unaudited.Bootstrap(ctx, pugInstallationCaller(), pugBootstrap()); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("unaudited grant error = %v", err)
	}
}

func TestPlatformUpdateGrantWritesReachTheHashChainedTrail(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	chain := audit.NewRedisChainSink(f.client, 1000)
	mirror := &pugAudit{}
	WithPlatformUpdateGrantAudit(chain, mirror, nil)(f.service)
	f.mustBootstrap(t, pugBootstrap())
	f.mustGrant(t, pugDelegated("operator-2"))
	page, err := chain.QueryAll(ctx, "", 10)
	if err != nil || len(page.Events) != 4 {
		t.Fatalf("chain page = %+v, %v", page, err)
	}
	if page.Events[3].Action != PlatformUpdateGrantAuditIntent || page.Events[0].Action != PlatformUpdateGrantAuditCreate || page.Events[0].Actor != "operator" {
		t.Fatalf("chain order = %+v", page.Events)
	}
	if result, err := chain.Verify(ctx); err != nil || !result.Valid || result.Checked != 4 {
		t.Fatalf("Verify() = %+v, %v", result, err)
	}
	// The mirror (the JSON log line) receives the same events after the chain.
	if len(mirror.events) != 4 || mirror.events[0].Action != PlatformUpdateGrantAuditIntent {
		t.Fatalf("mirror events = %+v", mirror.events)
	}
	// A failing mirror never refuses a write; the chain decides.
	mirror.fail = true
	f.mustGrant(t, pugDelegated("operator-4"))
	mirror.fail = false

	// A corrupt chain head makes the append fail, so the grant is refused.
	if err := f.client.Set(ctx, "iam:audit:v1:head", "corrupt", 0).Err(); err != nil {
		t.Fatal(err)
	}
	mirror.events = nil
	if _, _, err := f.service.Grant(ctx, pugDelegated("operator-3")); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("grant over a corrupt chain error = %v", err)
	}
	for _, event := range mirror.events {
		if event.Action == PlatformUpdateGrantAuditIntent {
			t.Fatalf("an intent the chain refused reached the mirror: %+v", event)
		}
	}
	if got := f.lookup("operator-3", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
		t.Fatal("a grant was written although its chained record failed")
	}
}

func TestPlatformUpdateGrantWritesRequireRecentAuthentication(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name    string
		mutate  func(*pugFixture, *domain.PlatformUpdateGrantRequest)
		want    error
		outcome string
	}{
		{"stale session", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) {
			f.auth.authenticatedAt = pugNow.Add(-16 * time.Minute)
		}, domain.ErrPlatformUpdateStepUpRequired, "step_up_required"},
		{"password only", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.auth.amr = []string{"pwd"} }, domain.ErrPlatformUpdateStepUpRequired, "step_up_required"},
		{"revoked session", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.auth.missingSession = true }, domain.ErrPlatformUpdateStepUpRequired, "step_up_required"},
		{"tokens revoked since", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.auth.tokenVersion = 3 }, domain.ErrPlatformUpdateStepUpRequired, "step_up_required"},
		{"bearer without sid", func(_ *pugFixture, r *domain.PlatformUpdateGrantRequest) { r.Session.Authentication = nil }, domain.ErrPlatformUpdateStepUpRequired, "step_up_required"},
		{"suspended user", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.auth.status = domain.UserStatusSuspended }, domain.ErrPlatformUpdateGrantDenied, "denied"},
		{"registry unavailable", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.auth.sessionErr = errors.New("down") }, domain.ErrPlatformUpdateGrantUnavailable, "unavailable"},
		{"user store unavailable", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.auth.userErr = errors.New("down") }, domain.ErrPlatformUpdateGrantUnavailable, "unavailable"},
		{"no proof configured", func(f *pugFixture, _ *domain.PlatformUpdateGrantRequest) { f.service.sessions = nil }, domain.ErrPlatformUpdateGrantUnavailable, "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPUGFixture(t)
			f.mustBootstrap(t, pugBootstrap())
			f.audit.events = nil
			req := pugDelegated("operator-2")
			test.mutate(&f, &req)
			if _, _, err := f.service.Grant(ctx, req); !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
			if got := f.lookup("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
				t.Fatal("grant written without recent authentication")
			}
			if len(f.audit.events) != 1 || f.audit.events[0].Action != PlatformUpdateGrantAuditCreate || f.audit.events[0].Reason != test.outcome {
				t.Fatalf("trail = %+v", f.audit.events)
			}
		})
	}
}

func (f pugFixture) lookupAuthenticated(principal string, role domain.PlatformUpdateRole, scope string) domain.PlatformUpdateGrantLookupResponse {
	return f.service.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{
		Version: domain.PlatformUpdateGrantLookupVersion, Principal: principal, Role: role, Scope: scope, Cluster: pugCurrentOwner(role, scope), Authentication: pugAuthentication(),
	})
}

func TestPlatformUpdateGrantLookupProvesRecentAuthentication(t *testing.T) {
	f := newPUGFixture(t)
	f.mustBootstrap(t, pugBootstrap())

	got := f.lookupAuthenticated("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation)
	if !got.Granted || got.StepUpRequired || got.AuthenticatedAt == nil || !got.AuthenticatedAt.Equal(pugNow.Add(-5*time.Minute)) {
		t.Fatalf("fresh lookup = %+v", got)
	}
	// Stage re-checks carry no authentication and do not depend on it.
	f.auth.authenticatedAt = pugNow.Add(-2 * time.Hour)
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted || got.AuthenticatedAt != nil {
		t.Fatalf("stage re-check = %+v", got)
	}
	// A stale session: not granted, and the caller is told to step up.
	got = f.lookupAuthenticated("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation)
	if got.Granted || !got.StepUpRequired || got.GrantID != "" || got.Grantor != "" || got.AuthenticatedAt != nil {
		t.Fatalf("stale lookup = %+v", got)
	}
	// Step-up is never offered without a valid grant.
	if got := f.lookupAuthenticated("stranger", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted || got.StepUpRequired {
		t.Fatalf("stale lookup without a grant = %+v", got)
	}
	f.auth.authenticatedAt = pugNow.Add(-time.Minute)
	for name, mutate := range map[string]func(){
		"suspended user":       func() { f.auth.status = domain.UserStatusSuspended },
		"registry unavailable": func() { f.auth.sessionErr = errors.New("down") },
		"no proof configured":  func() { f.service.users = nil },
	} {
		saved := *f.auth
		users := f.service.users
		mutate()
		if got := f.lookupAuthenticated("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted || got.StepUpRequired {
			t.Fatalf("%s: lookup = %+v", name, got)
		}
		*f.auth = saved
		f.service.users = users
	}
}

// jitDirectory is the user's direct tenant assignment as JIT mutates it.
type jitDirectory struct{ roles map[string][]string }

func (d *jitDirectory) AddRole(_ context.Context, tenantID, userID, role string) (bool, error) {
	key := tenantID + "/" + userID
	if slices.Contains(d.roles[key], role) {
		return false, nil
	}
	d.roles[key] = append(d.roles[key], role)
	return true, nil
}

func (d *jitDirectory) RemoveRole(_ context.Context, tenantID, userID, role string) error {
	key := tenantID + "/" + userID
	d.roles[key] = slices.DeleteFunc(d.roles[key], func(r string) bool { return r == role })
	return nil
}

func TestPlatformUpdateGrantsIgnoreJITElevatedPlatformAuthority(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	f.mustBootstrap(t, pugBootstrap())

	// A MASTER-tenant administrator elevates just in time, by break-glass, to
	// tenant roles named like the platform update roles and to ADMIN.
	directory := &jitDirectory{roles: map[string][]string{}}
	elevation, err := jit.NewService(jit.NewRedisStore(f.client), directory, nil, f.audit, jit.Policy{MaxDuration: time.Hour, BreakGlassDuration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"MASTER_ADMIN", "WORKLOAD_ADMIN", "LICENSE_ADMIN", "ADMIN"} {
		if _, err := elevation.BreakGlass(ctx, jit.RequestCommand{TenantID: domain.MasterTenantID, UserID: "elevated", Actor: "elevated",
			Role: role, Justification: "incident response for platform update", DurationMinutes: 30}); err != nil {
			t.Fatalf("BreakGlass(%s) error = %v", role, err)
		}
	}
	if len(directory.roles[domain.MasterTenantID+"/elevated"]) != 4 {
		t.Fatalf("JIT elevation = %+v", directory.roles)
	}

	// The elevation satisfies no lookup: only grant records are authority.
	for _, role := range []domain.PlatformUpdateRole{domain.PlatformUpdateRoleMasterAdmin, domain.PlatformUpdateRoleLicenseAdmin} {
		if got := f.lookup("elevated", role, pugInstallation); got.Granted || got.StepUpRequired {
			t.Fatalf("JIT elevation satisfied %s: %+v", role, got)
		}
		if got := f.lookupAuthenticated("elevated", role, pugInstallation); got.Granted || got.StepUpRequired {
			t.Fatalf("JIT elevation satisfied %s with a fresh session: %+v", role, got)
		}
	}
	if got := f.lookup("elevated", domain.PlatformUpdateRoleWorkloadAdmin, pugOwnCluster); got.Granted {
		t.Fatalf("JIT elevation satisfied WORKLOAD_ADMIN: %+v", got)
	}

	// The elevated token reaches Tikti as the platform-admin markers, and a
	// session that carries either marker never grants, even for a holder.
	for name, session := range map[string]*domain.PlatformUpdateGrantSession{
		"claim and scope": {PrincipalTenantID: domain.MasterTenantID, SessionTenantID: domain.MasterTenantID, PlatformPrivilege: domain.PlatformPrivilegeAdmin,
			Scopes: []string{domain.PlatformTenantAdminScope, "code-admin:identity:write"}, Authentication: pugAuthentication()},
		"scope only": {PrincipalTenantID: domain.MasterTenantID, SessionTenantID: domain.MasterTenantID,
			Scopes: []string{"code-admin:identity:read", domain.PlatformTenantAdminScope}, Authentication: pugAuthentication()},
		"claim only, any value": {PrincipalTenantID: domain.MasterTenantID, SessionTenantID: domain.MasterTenantID, PlatformPrivilege: "elevated",
			Authentication: pugAuthentication()},
	} {
		for _, grantor := range []string{"elevated", "operator"} {
			req := pugDelegated("elevated-target")
			req.Grantor, req.Session = grantor, session
			if _, _, err := f.service.Grant(ctx, req); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
				t.Fatalf("%s by %s: error = %v", name, grantor, err)
			}
		}
	}
	if got := f.lookup("elevated-target", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
		t.Fatal("a platform-authority session granted MASTER_ADMIN")
	}

	// The JIT keys and the grant records are disjoint.
	fields, err := f.client.HKeys(ctx, "platformUpdateGrants:v1").Result()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fields, []string{"MASTER_ADMIN/code/operator"}) {
		t.Fatalf("grant records = %v", fields)
	}
	stored, err := repository.NewPlatformUpdateGrantRepo(f.client).Get(ctx, domain.PlatformUpdateGrantKey{Principal: "elevated", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation})
	if err != nil || stored != nil {
		t.Fatalf("JIT elevation produced a grant record: %+v, %v", stored, err)
	}
}

// ADR-0031 §1 "The grantee": an existing, active human principal with no
// platform-admin authority, in the cluster's tenant for a tenant's cluster;
// and the grantor's session is bound to its home tenant and current tver.
func TestPlatformUpdateGrantChecksTheGranteeAndTheGrantor(t *testing.T) {
	ctx := context.Background()
	user := func(id string, mutate func(*domain.User)) *domain.User {
		tenant := pugOperatorHome
		u := &domain.User{Id: id, Status: domain.UserStatusActive, TokenVersion: 2, Role: domain.RoleCompanyEmployee, AuthSource: domain.AuthSourcePassword, CompanyId: &tenant}
		mutate(u)
		return u
	}
	master := func(principal string) domain.PlatformUpdateGrantRequest { return pugDelegated(principal) }
	tenantCluster := func(principal string) domain.PlatformUpdateGrantRequest {
		return domain.PlatformUpdateGrantRequest{Principal: principal, Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
			Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()}
	}
	otherTenant := "acme"
	for _, test := range []struct {
		name    string
		req     func(string) domain.PlatformUpdateGrantRequest
		grantee string
		mutate  func(*pugFixture)
		want    error
	}{
		{"missing grantee", master, "ghost", func(f *pugFixture) { f.auth.missingUsers = map[string]bool{"ghost": true} }, domain.ErrPlatformUpdateGrantDenied},
		{"suspended grantee", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"target": user("target", func(u *domain.User) { u.Status = domain.UserStatusSuspended })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"inactive grantee", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"target": user("target", func(u *domain.User) { u.Status = domain.UserStatusInactive })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"Kubernetes workload subject", master, "system:serviceaccount:code-foundry:api", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"system:serviceaccount:code-foundry:api": user("system:serviceaccount:code-foundry:api", func(*domain.User) {})}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"API key subject", master, "apikey:k1", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"apikey:k1": user("apikey:k1", func(*domain.User) {})}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"record of another subject", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"target": user("someone-else", func(*domain.User) {})}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"unknown auth source", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"target": user("target", func(u *domain.User) { u.AuthSource = "oidc" })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"persisted platform-admin role", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"target": user("target", func(u *domain.User) { u.Role = domain.RoleAdmin })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"no role", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"target": user("target", func(u *domain.User) { u.Role = "" })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"workload account", master, "target", func(f *pugFixture) { f.auth.workloadAccounts = map[string]bool{"target": true} }, domain.ErrPlatformUpdateGrantDenied},
		{"workload account check down", master, "target", func(f *pugFixture) { f.auth.workloadAccountErr = errors.New("down") }, domain.ErrPlatformUpdateGrantUnavailable},
		{"no workload account check", master, "target", func(f *pugFixture) { f.service.workloadAccounts = nil }, domain.ErrPlatformUpdateGrantUnavailable},
		{"grantee outside the cluster's tenant", tenantCluster, "target", func(*pugFixture) {}, domain.ErrPlatformUpdateGrantDenied},
		{"grantee without a tenant", tenantCluster, "tenant-ops", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"tenant-ops": user("tenant-ops", func(u *domain.User) { u.CompanyId = nil })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"platform-admin grantee in the cluster's tenant", tenantCluster, "tenant-ops", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"tenant-ops": user("tenant-ops", func(u *domain.User) { u.Role = domain.RoleAdmin; u.CompanyId = ptrString(pugTenant) })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"grantor outside its session's principal tenant", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"operator": user("operator", func(u *domain.User) { u.CompanyId = &otherTenant })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"grantor without a tenant", master, "target", func(f *pugFixture) {
			f.auth.users = map[string]*domain.User{"operator": user("operator", func(u *domain.User) { u.CompanyId = nil })}
		}, domain.ErrPlatformUpdateGrantDenied},
		{"grantor deleted", master, "target", func(f *pugFixture) { f.auth.missingUsers = map[string]bool{"operator": true} }, domain.ErrPlatformUpdateGrantDenied},
		{"tenant sessions revoked since the token", master, "target", func(f *pugFixture) {
			f.auth.tenantVersions = map[string]int64{"operator/" + pugOperatorHome: 1}
		}, domain.ErrPlatformUpdateStepUpRequired},
		{"tenant version unavailable", master, "target", func(f *pugFixture) { f.auth.tenantVersionErr = errors.New("down") }, domain.ErrPlatformUpdateGrantUnavailable},
		{"registry without tenant versions", master, "target", func(f *pugFixture) {
			f.service.sessions = struct{ SessionAuthenticationReader }{f.auth}
		}, domain.ErrPlatformUpdateGrantUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPUGFixture(t)
			f.mustBootstrap(t, pugBootstrap())
			f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
				Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
			f.audit.events = nil
			test.mutate(&f)
			req := test.req(test.grantee)
			if _, _, err := f.service.Grant(ctx, req); !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
			if stored, err := f.service.repo.Get(ctx, domain.PlatformUpdateGrantKey{Principal: req.Principal, Role: req.Role, Scope: req.Scope}); err != nil || stored != nil {
				t.Fatalf("refused grant was written: %+v, %v", stored, err)
			}
			if len(f.audit.events) != 1 || f.audit.events[0].Action != PlatformUpdateGrantAuditCreate || f.audit.events[0].Outcome == audit.OutcomeSuccess {
				t.Fatalf("trail = %+v", f.audit.events)
			}
		})
	}

	// The same rules admit an eligible grantee, and a current tver.
	f := newPUGFixture(t)
	f.mustBootstrap(t, pugBootstrap())
	f.auth.tenantVersions = map[string]int64{"operator/" + pugOperatorHome: 3}
	req := pugDelegated("target")
	version := int64(3)
	req.Session.TenantVersion = &version
	f.mustGrant(t, req)

	// Bootstrap grantees follow the same rules.
	f = newPUGFixture(t)
	f.auth.users = map[string]*domain.User{"operator": user("operator", func(u *domain.User) { u.Role = domain.RoleAdmin })}
	if _, err := f.service.Bootstrap(ctx, pugInstallationCaller(), pugBootstrap()); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("platform-admin bootstrap grantee error = %v", err)
	}
}

func ptrString(value string) *string { return &value }

type pugTenantRoles struct {
	roles map[string][]string
	err   error
}

func (r pugTenantRoles) GetEffectiveTenantRoles(_ context.Context, userID, tenantID string) ([]string, []domain.AccessProvenance, error) {
	return r.roles[tenantID+"/"+userID], nil, r.err
}

func TestPlatformUpdateWorkloadAccountReader(t *testing.T) {
	ctx := context.Background()
	brokers := []config.WorkloadAccountBFFClientConfig{{TenantID: "bereia", Role: "BEREIA_ACCOUNT"}}
	account := &domain.User{Id: "u-1"}
	if got, err := NewPlatformUpdateWorkloadAccountReader(nil, nil).WorkloadAccount(ctx, account); got || err != nil {
		t.Fatalf("no brokers = %v, %v", got, err)
	}
	if _, err := NewPlatformUpdateWorkloadAccountReader(brokers, nil).WorkloadAccount(ctx, account); err == nil {
		t.Fatal("brokers without a role reader must fail closed")
	}
	roles := pugTenantRoles{roles: map[string][]string{"bereia/u-1": {"VIEWER", "BEREIA_ACCOUNT"}, "bereia/u-2": {"VIEWER"}}}
	if got, err := NewPlatformUpdateWorkloadAccountReader(brokers, roles).WorkloadAccount(ctx, account); !got || err != nil {
		t.Fatalf("broker role holder = %v, %v", got, err)
	}
	if got, err := NewPlatformUpdateWorkloadAccountReader(brokers, roles).WorkloadAccount(ctx, &domain.User{Id: "u-2"}); got || err != nil {
		t.Fatalf("human = %v, %v", got, err)
	}
	if _, err := NewPlatformUpdateWorkloadAccountReader(brokers, pugTenantRoles{err: errors.New("down")}).WorkloadAccount(ctx, account); err == nil {
		t.Fatal("role reader failure must fail closed")
	}
}

// ADR-0031 §1 "Bootstrap": only the installation's workload identity may call
// the bootstrap grant, never a user session.
func TestPlatformUpdateBootstrapOnlyByTheInstallationWorkload(t *testing.T) {
	ctx := context.Background()
	f := newPUGFixture(t)
	written := func() bool {
		stored, err := f.service.repo.Get(ctx, domain.PlatformUpdateGrantKey{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation})
		return err != nil || stored != nil
	}

	// The user-session entry point refuses the bootstrap basis, with or
	// without a session, and records the refusal.
	withSession := pugBootstrap()
	withSession.Session = pugSession(pugOperatorHome)
	for name, req := range map[string]domain.PlatformUpdateGrantRequest{"no session": pugBootstrap(), "a session": withSession} {
		f.audit.events = nil
		if _, _, err := f.service.Grant(ctx, req); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
			t.Fatalf("Grant(bootstrap, %s) error = %v", name, err)
		}
		if written() || len(f.audit.events) != 1 || f.audit.events[0].Reason != "denied" {
			t.Fatalf("Grant(bootstrap, %s): written %v, trail %+v", name, written(), f.audit.events)
		}
	}

	caller := func(mutate func(*domain.PlatformUpdateGrantCaller)) domain.PlatformUpdateGrantCaller {
		c := pugInstallationCaller()
		workload := *c.Workload
		c.Workload = &workload
		mutate(&c)
		return c
	}
	for name, c := range map[string]domain.PlatformUpdateGrantCaller{
		"user session":            caller(func(c *domain.PlatformUpdateGrantCaller) { c.Kind = domain.PlatformUpdateGrantCallerUserSession }),
		"no kind":                 caller(func(c *domain.PlatformUpdateGrantCaller) { c.Kind = "" }),
		"unknown kind":            caller(func(c *domain.PlatformUpdateGrantCaller) { c.Kind = "installation" }),
		"no workload":             caller(func(c *domain.PlatformUpdateGrantCaller) { c.Workload = nil }),
		"another namespace":       caller(func(c *domain.PlatformUpdateGrantCaller) { c.Workload.Namespace = "workload-bereia" }),
		"another service account": caller(func(c *domain.PlatformUpdateGrantCaller) { c.Workload.ServiceAccount = "api" }),
		"another cluster":         caller(func(c *domain.PlatformUpdateGrantCaller) { c.Workload.ClusterRef = "bereia-k3s" }),
		"subject disagrees": caller(func(c *domain.PlatformUpdateGrantCaller) {
			c.Workload.Subject = "system:serviceaccount:workload-bereia:api"
		}),
		"legacy unbound token":       caller(func(c *domain.PlatformUpdateGrantCaller) { c.Workload.ServiceAccountUID = "" }),
		"tenant workload, same name": caller(func(c *domain.PlatformUpdateGrantCaller) { c.Workload.ClusterRef = "tenant-cluster" }),
	} {
		f.audit.events = nil
		if _, err := f.service.Bootstrap(ctx, c, pugBootstrap()); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
			t.Fatalf("Bootstrap(%s) error = %v", name, err)
		}
		if written() || len(f.audit.events) != 1 || f.audit.events[0].Reason != "denied" {
			t.Fatalf("Bootstrap(%s): written %v, trail %+v", name, written(), f.audit.events)
		}
	}

	// The installation workload still cannot bootstrap anything but an
	// installation role on a vacant scope, without a session.
	delegated := pugBootstrap()
	delegated.Basis = domain.PlatformUpdateGrantBasisDelegated
	sessioned := pugBootstrap()
	sessioned.Session = pugSession(pugOperatorHome)
	workload := domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugOwnCluster,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor, Cluster: pugOwnOwner()}
	userGrantor := pugBootstrap()
	userGrantor.Grantor = "operator"
	for name, req := range map[string]domain.PlatformUpdateGrantRequest{
		"delegated basis": delegated, "with a session": sessioned, "WORKLOAD_ADMIN": workload, "a user grantor": userGrantor,
	} {
		if _, err := f.service.Bootstrap(ctx, pugInstallationCaller(), req); err == nil {
			t.Fatalf("Bootstrap(%s) accepted", name)
		}
	}

	// Without a configured identity, nobody bootstraps.
	unset := newPlatformUpdateGrantService(domain.PlatformUpdateGrantPolicy{InstallationID: pugInstallation}, f.service.repo, f.service.now, f.service.newID,
		WithPlatformUpdateGrantAudit(f.audit), WithPlatformUpdateFreshAuthentication(f.service.fresh, f.auth, f.auth), WithPlatformUpdateWorkloadAccounts(f.auth))
	if _, err := unset.Bootstrap(ctx, pugInstallationCaller(), pugBootstrap()); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("Bootstrap without a configured identity error = %v", err)
	}
	if written() {
		t.Fatal("a refused bootstrap was written")
	}

	// The installation workload bootstraps MASTER_ADMIN and LICENSE_ADMIN once.
	f.mustBootstrap(t, pugBootstrap())
	license := pugBootstrap()
	license.Role = domain.PlatformUpdateRoleLicenseAdmin
	f.mustBootstrap(t, license)
	second := pugBootstrap()
	second.Principal = "operator-2"
	if _, err := f.service.Bootstrap(ctx, pugInstallationCaller(), second); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("second bootstrap error = %v", err)
	}
}

// Grant writes are recorded only in the hash-chained trail: a sink that
// cannot verify a chain (audit.Discard, the log line, a Tee) is not one.
func TestPlatformUpdateGrantAuditRequiresTheHashChainedTrail(t *testing.T) {
	f := newPUGFixture(t)
	for name, sink := range map[string]audit.Sink{
		"Discard": audit.Discard, "LogSink": audit.LogSink{}, "Tee": audit.Tee(audit.NewRedisChainSink(f.client, 10)),
		"SinkFunc": audit.SinkFunc(func(context.Context, audit.Event) error { return nil }),
	} {
		if _, ok := sink.(PlatformUpdateGrantAuditTrail); ok {
			t.Fatalf("%s is accepted as the hash-chained trail", name)
		}
	}
	var _ PlatformUpdateGrantAuditTrail = (*audit.RedisChainSink)(nil)

	ctx := context.Background()
	var typedNil *audit.RedisChainSink
	for name, option := range map[string]PlatformUpdateGrantOption{
		"no trail":       WithPlatformUpdateGrantAudit(nil),
		"typed nil":      WithPlatformUpdateGrantAudit(typedNil),
		"mirrors only":   WithPlatformUpdateGrantAudit(nil, audit.LogSink{}, f.audit),
		"option omitted": nil,
	} {
		service := newPlatformUpdateGrantService(f.service.policy, f.service.repo, f.service.now, f.service.newID, option,
			WithPlatformUpdateFreshAuthentication(f.service.fresh, f.auth, f.auth), WithPlatformUpdateWorkloadAccounts(f.auth))
		if _, err := service.Bootstrap(ctx, pugInstallationCaller(), pugBootstrap()); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
			t.Fatalf("%s: Bootstrap error = %v", name, err)
		}
		if _, _, err := service.Grant(ctx, pugDelegated("operator-2")); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
			t.Fatalf("%s: Grant error = %v", name, err)
		}
	}
	if stored, err := f.service.repo.Get(ctx, domain.PlatformUpdateGrantKey{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}); err != nil || stored != nil {
		t.Fatalf("an unaudited grant was written: %+v, %v", stored, err)
	}
}

// Concurrent writes on one scope: the store's atomic script, not the
// service's pre-checks, decides. Exactly one bootstrap and one attach win a
// vacant scope; concurrent delegations each land once.
func TestPlatformUpdateGrantConcurrentCreatesOnOneScope(t *testing.T) {
	const writers = 16
	ctx := context.Background()
	f := newPUGFixture(t)
	run := func(write func(i int) error) (wins int, errs []error) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < writers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				err := write(i)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					wins++
				} else {
					errs = append(errs, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		return wins, errs
	}

	// Bootstrap of MASTER_ADMIN by many installation-workload calls.
	wins, errs := run(func(i int) error {
		req := pugBootstrap()
		req.Principal = fmt.Sprintf("operator-%d", i)
		_, err := f.service.Bootstrap(ctx, pugInstallationCaller(), req)
		return err
	})
	if wins != 1 {
		t.Fatalf("concurrent bootstraps won %d times: %v", wins, errs)
	}
	for _, err := range errs {
		if !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
			t.Fatalf("losing bootstrap error = %v", err)
		}
	}
	holders, err := f.client.SMembers(ctx, "platformUpdateGrants:v1:scope:MASTER_ADMIN/"+pugInstallation).Result()
	if err != nil || len(holders) != 1 {
		t.Fatalf("MASTER_ADMIN holders = %v, %v", holders, err)
	}

	// The first WORKLOAD_ADMIN of a tenant's cluster, attached concurrently
	// by different principals of the tenant.
	for i := 0; i < writers; i++ {
		pugTenantMembers[fmt.Sprintf("attacher-%d", i)] = true
	}
	t.Cleanup(func() {
		for i := 0; i < writers; i++ {
			delete(pugTenantMembers, fmt.Sprintf("attacher-%d", i))
		}
	})
	wins, errs = run(func(i int) error {
		owner := pugTenantOwner()
		owner.AttachedBy = fmt.Sprintf("attacher-%d", i)
		_, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: owner.AttachedBy, Role: domain.PlatformUpdateRoleWorkloadAdmin,
			Scope: pugTenantCluster, Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: owner.AttachedBy, Session: pugSession(pugTenant), Cluster: owner})
		return err
	})
	if wins != 1 {
		t.Fatalf("concurrent attaches won %d times: %v", wins, errs)
	}
	attached, err := f.client.SMembers(ctx, "platformUpdateGrants:v1:scope:WORKLOAD_ADMIN/"+pugTenantCluster).Result()
	if err != nil || len(attached) != 1 {
		t.Fatalf("WORKLOAD_ADMIN holders = %v, %v", attached, err)
	}

	// Concurrent delegations by the bootstrapped MASTER_ADMIN to distinct
	// principals, and the same principal twice: each grant exists once.
	grantor := holders[0]
	wins, errs = run(func(i int) error {
		req := pugDelegated(fmt.Sprintf("delegate-%d", i/2))
		req.Grantor = grantor
		_, _, err := f.service.Grant(ctx, req)
		return err
	})
	if wins != writers/2 {
		t.Fatalf("concurrent delegations won %d times, want %d: %v", wins, writers/2, errs)
	}
	for _, err := range errs {
		if !errors.Is(err, domain.ErrPlatformUpdateGrantExists) {
			t.Fatalf("duplicate delegation error = %v", err)
		}
	}
	holders, err = f.client.SMembers(ctx, "platformUpdateGrants:v1:scope:MASTER_ADMIN/"+pugInstallation).Result()
	if err != nil || len(holders) != 1+writers/2 {
		t.Fatalf("MASTER_ADMIN holders after delegation = %v, %v", holders, err)
	}
}
