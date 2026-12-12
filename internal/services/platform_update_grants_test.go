package services

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	pugInstallation  = "code"
	pugTenantCluster = "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"
	pugOwnCluster    = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	pugTenant        = "bereia"
	pugTenantUID     = "b7e1a2c3-0000-4000-8000-000000000001"
	pugOperatorHome  = "codecompany"
)

type pugFixture struct {
	service *platformUpdateGrantService
	client  *redis.Client
	server  *miniredis.Miniredis
	audit   *pugAudit
	auth    *pugAuth
}

const pugSID = "AAAAAAAAAAAAAAAAAAAAAA"

var pugNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

// pugAudit records trail events; fail makes every append fail. It stands in
// for the hash-chained trail, so it also answers Verify.
type pugAudit struct {
	mu     sync.Mutex
	events []audit.Event
	fail   bool
}

func (a *pugAudit) Record(_ context.Context, event audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("audit chain unavailable")
	}
	a.events = append(a.events, event)
	return nil
}

func (a *pugAudit) Verify(context.Context) (audit.VerifyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return audit.VerifyResult{Valid: true, Checked: len(a.events)}, nil
}

func (a *pugAudit) actions() []string {
	out := make([]string, 0, len(a.events))
	for _, event := range a.events {
		out = append(out, event.Action+":"+event.Outcome)
	}
	return out
}

// pugAuth serves the session registry and the user record. By default every
// user has a live session pugSID, authenticated five minutes ago with TOTP.
type pugAuth struct {
	authenticatedAt time.Time
	amr             []string
	tokenVersion    int
	status          domain.UserStatus
	sessionErr      error
	userErr         error
	missingSession  bool
	// missingUsers have no user record.
	missingUsers map[string]bool
	// users overrides the default record of a principal.
	users map[string]*domain.User
	// tenantVersions is the current tver per "user/tenant" (default 0).
	tenantVersions   map[string]int64
	tenantVersionErr error
	// workloadAccounts were registered by a workload.
	workloadAccounts   map[string]bool
	workloadAccountErr error
}

// pugTenantMembers belong to pugTenant; every other principal to pugOperatorHome.
var pugTenantMembers = map[string]bool{"attacher": true, "other-attacher": true, "tenant-ops": true, "late": true, "platform-user": true}

func (a *pugAuth) TenantVersion(_ context.Context, userID, tenantID string) (int64, error) {
	if a.tenantVersionErr != nil {
		return 0, a.tenantVersionErr
	}
	return a.tenantVersions[userID+"/"+tenantID], nil
}

func (a *pugAuth) WorkloadAccount(_ context.Context, user *domain.User) (bool, error) {
	if a.workloadAccountErr != nil {
		return false, a.workloadAccountErr
	}
	return a.workloadAccounts[user.Id], nil
}

func (a *pugAuth) SessionAuthentication(_ context.Context, userID, sessionID string) (*SessionAuthentication, error) {
	if a.sessionErr != nil {
		return nil, a.sessionErr
	}
	if a.missingSession || sessionID != pugSID {
		return nil, nil
	}
	return &SessionAuthentication{UserID: userID, SessionID: sessionID, AuthenticatedAt: a.authenticatedAt, ExpiresAt: pugNow.Add(time.Hour), AMR: a.amr}, nil
}

func (a *pugAuth) FindByID(_ context.Context, id string) (*domain.User, error) {
	if a.userErr != nil {
		return nil, a.userErr
	}
	if a.missingUsers[id] {
		return nil, domain.ErrNotFound
	}
	if user, ok := a.users[id]; ok {
		copied := *user
		return &copied, nil
	}
	tenant := pugOperatorHome
	if pugTenantMembers[id] {
		tenant = pugTenant
	}
	return &domain.User{Id: id, Status: a.status, TokenVersion: a.tokenVersion, Role: domain.RoleCompanyEmployee,
		AuthSource: domain.AuthSourcePassword, CompanyId: &tenant}, nil
}

func newPUGFixture(t *testing.T) pugFixture {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	var next atomic.Int64
	sink := &pugAudit{}
	auth := &pugAuth{authenticatedAt: pugNow.Add(-5 * time.Minute), amr: []string{"mfa", "otp", "pwd"}, tokenVersion: 2, status: domain.UserStatusActive}
	service := newPlatformUpdateGrantService(
		domain.PlatformUpdateGrantPolicy{InstallationID: pugInstallation, LicenseInstallationID: pugInstallation, OperatorTenantID: pugOperatorHome,
			BootstrapWorkload: pugBootstrapWorkload},
		repository.NewPlatformUpdateGrantRepo(client),
		func() time.Time { return pugNow },
		func() string { return fmt.Sprintf("pug_%d", next.Add(1)) },
		WithPlatformUpdateGrantAudit(sink),
		WithPlatformUpdateFreshAuthentication(domain.PlatformUpdateFreshAuthenticationPolicy{MaxAge: 15 * time.Minute, RequireMFA: true}, auth, auth),
		WithPlatformUpdateWorkloadAccounts(auth),
	)
	return pugFixture{service: service, client: client, server: server, audit: sink, auth: auth}
}

// pugAuthentication is a lookup's authentication: sid, ver and the session's
// tid (the operator tenant) with no tver (read as 0, the fixture's default).
func pugAuthentication() *domain.PlatformUpdateAuthentication {
	version := 2
	return &domain.PlatformUpdateAuthentication{SessionID: pugSID, TokenVersion: &version, SessionTenantID: pugOperatorHome}
}

func pugSession(tenant string) *domain.PlatformUpdateGrantSession {
	authentication := pugAuthentication()
	authentication.SessionTenantID = tenant
	return &domain.PlatformUpdateGrantSession{PrincipalTenantID: tenant, SessionTenantID: tenant, Authentication: authentication}
}

func pugTenantOwner() *domain.PlatformUpdateClusterOwner {
	return &domain.PlatformUpdateClusterOwner{ClusterUID: pugTenantCluster, Type: domain.PlatformUpdateClusterOwnerTenant,
		InstallationID: pugInstallation, TenantID: pugTenant, TenantUID: pugTenantUID, AttachedBy: "attacher"}
}

func pugOwnOwner() *domain.PlatformUpdateClusterOwner {
	return &domain.PlatformUpdateClusterOwner{ClusterUID: pugOwnCluster, Type: domain.PlatformUpdateClusterOwnerInstallation, InstallationID: pugInstallation}
}

// pugBootstrapWorkload is the installation's workload identity.
var pugBootstrapWorkload = domain.PlatformUpdateBootstrapWorkload{ClusterRef: "code-master", Namespace: "code-foundry", ServiceAccount: "platform-bootstrap",
	ServiceAccountUID: "9d2f0c1e-0000-4000-8000-00000000000a"}

// pugInstallationCaller is that identity as the projected-token verifier
// reports it.
func pugInstallationCaller() domain.PlatformUpdateGrantCaller {
	return domain.PlatformUpdateGrantCaller{Kind: domain.PlatformUpdateGrantCallerInstallationWorkload, Workload: &domain.WorkloadSubject{
		Subject: pugBootstrapWorkload.Subject(), Namespace: pugBootstrapWorkload.Namespace, ServiceAccount: pugBootstrapWorkload.ServiceAccount,
		ClusterRef: pugBootstrapWorkload.ClusterRef, Issuer: "https://code-master.example", ServiceAccountUID: pugBootstrapWorkload.ServiceAccountUID,
		PodUID: "5c0d7e2a-0000-4000-8000-0000000000b1", ExpiresAt: pugNow.Add(10 * time.Minute),
	}}
}

func (f pugFixture) mustBootstrap(t *testing.T, req domain.PlatformUpdateGrantRequest) *domain.PlatformUpdateGrant {
	t.Helper()
	grant, err := f.service.Bootstrap(context.Background(), pugInstallationCaller(), req)
	if err != nil || grant == nil {
		t.Fatalf("Bootstrap(%+v) = %+v, %v", req, grant, err)
	}
	return grant
}

func (f pugFixture) mustGrant(t *testing.T, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification) {
	t.Helper()
	grant, notification, err := f.service.Grant(context.Background(), req)
	if err != nil || grant == nil {
		t.Fatalf("Grant(%+v) = %+v, %v", req, grant, err)
	}
	return grant, notification
}

func (f pugFixture) lookup(principal string, role domain.PlatformUpdateRole, scope string) domain.PlatformUpdateGrantLookupResponse {
	return f.service.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{
		Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: principal, Role: role, Scope: scope, Cluster: pugCurrentOwner(role, scope),
	})
}

// pugCurrentOwner is the cluster owner the API would read for a WORKLOAD_ADMIN
// lookup of the fixture's clusters, and nil for the other roles.
func pugCurrentOwner(role domain.PlatformUpdateRole, scope string) *domain.PlatformUpdateClusterOwner {
	if role != domain.PlatformUpdateRoleWorkloadAdmin {
		return nil
	}
	if scope == pugOwnCluster {
		return pugOwnOwner()
	}
	owner := pugTenantOwner()
	owner.ClusterUID = scope
	return owner
}

func TestPlatformUpdateGrantsEntitlementFlow(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()

	// Bootstrap: the installation's first MASTER_ADMIN and LICENSE_ADMIN.
	f.mustBootstrap(t, domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor})
	if _, err := f.service.Bootstrap(ctx, pugInstallationCaller(), domain.PlatformUpdateGrantRequest{Principal: "intruder", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("second bootstrap error = %v", err)
	}

	// Delegated MASTER_ADMIN by a holder; refused for a non-holder.
	f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)})
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "operator-3", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "stranger", Session: pugSession(pugOperatorHome)}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("non-holder error = %v", err)
	}

	// No implication: MASTER_ADMIN grants neither LICENSE_ADMIN nor a tenant's WORKLOAD_ADMIN.
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleLicenseAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("MASTER_ADMIN granted LICENSE_ADMIN: %v", err)
	}
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugTenant), Cluster: pugTenantOwner()}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("MASTER_ADMIN granted on a tenant's cluster: %v", err)
	}
	if got := f.lookup("operator", domain.PlatformUpdateRoleWorkloadAdmin, pugOwnCluster); got.Granted {
		t.Fatal("MASTER_ADMIN implied WORKLOAD_ADMIN on the installation's cluster")
	}
	if got := f.lookup("operator", domain.PlatformUpdateRoleLicenseAdmin, pugInstallation); got.Granted {
		t.Fatal("MASTER_ADMIN implied LICENSE_ADMIN")
	}

	// The installation's own cluster: granted by a MASTER_ADMIN.
	own, notification := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugOwnCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome), Cluster: pugOwnOwner()})
	if notification == nil || !slices.Equal(notification.Recipients, []string{"operator"}) || notification.GrantID != own.ID {
		t.Fatalf("own-cluster notification = %+v", notification)
	}

	// A tenant's cluster: first the attaching principal, once; then delegation.
	f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	replay := pugTenantOwner()
	replay.AttachedBy = "other-attacher"
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "other-attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "other-attacher", Session: pugSession(pugTenant), Cluster: replay}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("second attach grant error = %v", err)
	}
	delegated, notification := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "tenant-ops", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	if notification == nil || notification.Type != domain.PlatformUpdateGrantNotificationType ||
		!slices.Equal(notification.Recipients, []string{"attacher", "tenant-ops"}) || notification.Grantor != "attacher" {
		t.Fatalf("tenant-cluster notification = %+v", notification)
	}

	// A recreated tenant (new UID) invalidates the grantor's authority.
	recreated := pugTenantOwner()
	recreated.TenantUID = "b7e1a2c3-0000-4000-8000-000000000002"
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "late", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: recreated}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("tenant UID mismatch error = %v", err)
	}

	// A platform-admin session can neither grant nor reach a tenant's cluster.
	platform := &domain.PlatformUpdateGrantSession{PrincipalTenantID: domain.MasterTenantID, SessionTenantID: pugTenant, TenantRewritten: true,
		PlatformPrivilege: domain.PlatformPrivilegeAdmin, Authentication: pugAuthentication()}
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "platform-user", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "attacher", Session: platform, Cluster: pugTenantOwner()}); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("platform-admin grant error = %v", err)
	}
	if got := f.lookup("platform-user", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster); got.Granted {
		t.Fatal("platform-admin holds WORKLOAD_ADMIN on a tenant's cluster")
	}

	// Duplicates are preserved, never overwritten.
	if _, _, err := f.service.Grant(ctx, domain.PlatformUpdateGrantRequest{Principal: "tenant-ops", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()}); !errors.Is(err, domain.ErrPlatformUpdateGrantExists) {
		t.Fatalf("duplicate error = %v", err)
	}

	got := f.lookup("tenant-ops", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster)
	if !got.Granted || got.GrantID != delegated.ID || got.Grantor != "attacher" || got.Version != domain.PlatformUpdateGrantLookupVersion {
		t.Fatalf("lookup = %+v", got)
	}
}

func TestPlatformUpdateGrantLookupFailsClosed(t *testing.T) {
	f := newPUGFixture(t)
	f.mustBootstrap(t, domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor})
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted {
		t.Fatalf("baseline lookup = %+v", got)
	}
	for _, test := range []struct {
		name string
		req  domain.PlatformUpdateGrantLookupRequest
	}{
		{"missing version", domain.PlatformUpdateGrantLookupRequest{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}},
		{"future version", domain.PlatformUpdateGrantLookupRequest{Version: "platform-update-grants.tikti/v2", Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}},
		{"unknown role", domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: "operator", Role: "platform-admin", Scope: pugInstallation}},
		{"another installation", domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: "conveste"}},
		{"another principal", domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}},
		{"invalid principal", domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: "", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := f.service.Lookup(context.Background(), test.req); got.Granted || got.GrantID != "" || got.Grantor != "" ||
				got.Version != domain.PlatformUpdateGrantLookupVersion {
				t.Fatalf("Lookup() = %+v", got)
			}
		})
	}

	// A record that no longer validates under policy is not authority.
	moved := newPlatformUpdateGrantService(domain.PlatformUpdateGrantPolicy{InstallationID: "conveste"}, f.service.repo, f.service.now, f.service.newID)
	if got := moved.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck,
		Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}); got.Granted {
		t.Fatalf("policy-moved lookup = %+v", got)
	}

	// A corrupted record is not authority.
	if err := f.client.HSet(context.Background(), "platformUpdateGrants:v1", "MASTER_ADMIN/code/operator",
		`{"id":"x","principal":"operator","role":"MASTER_ADMIN","scope":"code","basis":"platform-admin","grantor":"x","grantedAt":"2026-12-11T12:00:00Z"}`).Err(); err != nil {
		t.Fatal(err)
	}
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
		t.Fatalf("corrupted lookup = %+v", got)
	}

	// A cancelled caller and an unavailable store are refusals.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := f.service.Lookup(cancelled, domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck,
		Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation}); got.Granted {
		t.Fatalf("cancelled lookup = %+v", got)
	}
	f.server.Close()
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted {
		t.Fatalf("unavailable lookup = %+v", got)
	}
	if _, _, err := f.service.Grant(context.Background(), domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)}); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("unavailable grant error = %v", err)
	}

	var missing *platformUpdateGrantService
	if got := missing.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{}); got.Granted {
		t.Fatal("nil service granted")
	}
	//nolint:staticcheck // A nil context must be a refusal, not a panic.
	if got := f.service.Lookup(nil, domain.PlatformUpdateGrantLookupRequest{}); got.Granted {
		t.Fatal("nil context granted")
	}
}

type panickingPlatformUpdateGrantRepo struct {
	repository.PlatformUpdateGrantRepository
}

func (panickingPlatformUpdateGrantRepo) Get(context.Context, domain.PlatformUpdateGrantKey) (*repository.StoredPlatformUpdateGrant, error) {
	panic("store bug")
}

func TestPlatformUpdateGrantLookupRecoversToNotGranted(t *testing.T) {
	service := newPlatformUpdateGrantService(domain.PlatformUpdateGrantPolicy{InstallationID: pugInstallation}, panickingPlatformUpdateGrantRepo{}, time.Now, func() string { return "pug_x" })
	got := service.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck,
		Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation})
	if got.Granted || got.Version != domain.PlatformUpdateGrantLookupVersion {
		t.Fatalf("Lookup() after panic = %+v", got)
	}
}

// ADR-0031 §1 "Live owner and principal": every lookup re-reads the principal,
// and a WORKLOAD_ADMIN lookup carries the cluster's current owner, which must
// equal the owner recorded on the grant.
func TestPlatformUpdateGrantLookupChecksLiveOwnerAndPrincipal(t *testing.T) {
	f := newPUGFixture(t)
	f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	f.mustBootstrap(t, pugBootstrap())
	lookup := func(principal string, role domain.PlatformUpdateRole, scope string, cluster *domain.PlatformUpdateClusterOwner, authentication bool) domain.PlatformUpdateGrantLookupResponse {
		req := domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: principal, Role: role, Scope: scope, Cluster: cluster}
		if authentication {
			req.Authentication = pugAuthentication()
		}
		return f.service.Lookup(context.Background(), req)
	}
	if got := lookup("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, pugTenantOwner(), false); !got.Granted {
		t.Fatalf("current owner lookup = %+v", got)
	}
	if got := lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, nil, false); !got.Granted {
		t.Fatalf("MASTER_ADMIN lookup = %+v", got)
	}

	recreated := pugTenantOwner()
	recreated.TenantUID = "b7e1a2c3-0000-4000-8000-000000000002"
	moved := pugTenantOwner()
	moved.TenantID, moved.TenantUID = "other-tenant", "b7e1a2c3-0000-4000-8000-000000000003"
	reattached := pugTenantOwner()
	reattached.AttachedBy = "other-attacher"
	installation := &domain.PlatformUpdateClusterOwner{ClusterUID: pugTenantCluster, Type: domain.PlatformUpdateClusterOwnerInstallation, InstallationID: pugInstallation}
	otherCluster := pugTenantOwner()
	otherCluster.ClusterUID = pugOwnCluster
	for name, owner := range map[string]*domain.PlatformUpdateClusterOwner{
		"no owner": nil, "recreated tenant": recreated, "another tenant": moved, "re-attached": reattached,
		"installation owner": installation, "another cluster's owner": otherCluster, "empty owner": {},
	} {
		for _, authentication := range []bool{false, true} {
			if got := lookup("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, owner, authentication); got.Granted || got.StepUpRequired || got.GrantID != "" {
				t.Fatalf("%s (authentication %v): lookup = %+v", name, authentication, got)
			}
		}
	}
	// An owner on a role that has none is ambiguous: refused.
	if got := lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, pugOwnOwner(), false); got.Granted {
		t.Fatalf("MASTER_ADMIN lookup with an owner = %+v", got)
	}

	for name, mutate := range map[string]func(){
		"suspended":       func() { f.auth.status = domain.UserStatusSuspended },
		"inactive":        func() { f.auth.status = domain.UserStatusInactive },
		"deleted":         func() { f.auth.missingUsers = map[string]bool{"attacher": true, "operator": true} },
		"user store down": func() { f.auth.userErr = errors.New("down") },
		"no user reader":  func() { f.service.users = nil },
	} {
		saved, users := *f.auth, f.service.users
		mutate()
		for _, authentication := range []bool{false, true} {
			if got := lookup("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, pugTenantOwner(), authentication); got.Granted || got.StepUpRequired {
				t.Fatalf("%s (authentication %v): WORKLOAD_ADMIN lookup = %+v", name, authentication, got)
			}
			if got := lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, nil, authentication); got.Granted || got.StepUpRequired {
				t.Fatalf("%s (authentication %v): MASTER_ADMIN lookup = %+v", name, authentication, got)
			}
		}
		*f.auth, f.service.users = saved, users
	}
}

// ADR-0031 §1 "The grantee", held, not only granted: every lookup re-applies
// the grant-time grantee rules to the principal's current record. A holder
// that later gains platform-admin authority, moves to another tenant, loses
// its role or becomes a workload account answers not granted, with or without
// authentication.
func TestPlatformUpdateGrantLookupRechecksTheGrantee(t *testing.T) {
	f := newPUGFixture(t)
	f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	f.mustBootstrap(t, pugBootstrap())
	lookup := func(principal string, role domain.PlatformUpdateRole, scope string, authentication bool) domain.PlatformUpdateGrantLookupResponse {
		req := domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck, Principal: principal, Role: role, Scope: scope,
			Cluster: pugCurrentOwner(role, scope)}
		if authentication {
			// The bearer is in the tenant the role belongs to.
			req.Authentication = pugAuthentication()
			if scope == pugTenantCluster {
				req.Authentication.SessionTenantID = pugTenant
			}
		}
		return f.service.Lookup(context.Background(), req)
	}
	holders := []struct {
		principal string
		role      domain.PlatformUpdateRole
		scope     string
		tenant    string
	}{
		{"attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, pugTenant},
		{"operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, pugOperatorHome},
	}
	record := func(id, tenant string, role domain.UserRole) *domain.User {
		return &domain.User{Id: id, Status: domain.UserStatusActive, TokenVersion: 2, Role: role, AuthSource: domain.AuthSourcePassword, CompanyId: ptrString(tenant)}
	}
	for _, holder := range holders {
		for _, authentication := range []bool{false, true} {
			if got := lookup(holder.principal, holder.role, holder.scope, authentication); !got.Granted {
				t.Fatalf("%s baseline (authentication %v): lookup = %+v", holder.principal, authentication, got)
			}
		}
	}

	for name, change := range map[string]func(id, tenant string){
		"promoted to platform-admin": func(id, tenant string) {
			f.auth.users = map[string]*domain.User{id: record(id, tenant, domain.RoleAdmin)}
		},
		"role emptied": func(id, tenant string) { f.auth.users = map[string]*domain.User{id: record(id, tenant, "")} },
		"unknown role": func(id, tenant string) { f.auth.users = map[string]*domain.User{id: record(id, tenant, "OWNER")} },
		"machine auth source": func(id, tenant string) {
			user := record(id, tenant, domain.RoleCompanyEmployee)
			user.AuthSource = "service-account"
			f.auth.users = map[string]*domain.User{id: user}
		},
		"workload account":            func(id, _ string) { f.auth.workloadAccounts = map[string]bool{id: true} },
		"workload account check down": func(string, string) { f.auth.workloadAccountErr = errors.New("down") },
		"no workload account check":   func(string, string) { f.service.workloadAccounts = nil },
	} {
		for _, holder := range holders {
			saved, accounts := *f.auth, f.service.workloadAccounts
			change(holder.principal, holder.tenant)
			for _, authentication := range []bool{false, true} {
				if got := lookup(holder.principal, holder.role, holder.scope, authentication); got.Granted || got.StepUpRequired || got.GrantID != "" || got.Grantor != "" {
					t.Fatalf("%s, %s (authentication %v): lookup = %+v", name, holder.principal, authentication, got)
				}
			}
			*f.auth, f.service.workloadAccounts = saved, accounts
		}
	}

	// A WORKLOAD_ADMIN of a tenant's cluster that moves to another tenant, or
	// loses its tenant, no longer holds; a MASTER_ADMIN that leaves the
	// operator tenant no longer holds either (ADR-0031 §1 "Installation-scope
	// roles").
	for name, tenant := range map[string]*string{"another tenant": ptrString("other-tenant"), "no tenant": nil, "retired default tenant": ptrString(domain.RetiredDefaultTenantID)} {
		for _, authentication := range []bool{false, true} {
			user := record("attacher", pugTenant, domain.RoleCompanyAdmin)
			user.CompanyId = tenant
			f.auth.users = map[string]*domain.User{"attacher": user}
			if got := lookup("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, authentication); got.Granted || got.StepUpRequired || got.GrantID != "" {
				t.Fatalf("%s (authentication %v): WORKLOAD_ADMIN lookup = %+v", name, authentication, got)
			}
			moved := record("operator", pugOperatorHome, domain.RoleCompanyAdmin)
			moved.CompanyId = tenant
			f.auth.users = map[string]*domain.User{"operator": moved}
			if got := lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, authentication); got.Granted || got.StepUpRequired || got.GrantID != "" {
				t.Fatalf("%s (authentication %v): MASTER_ADMIN lookup = %+v", name, authentication, got)
			}
		}
	}
	f.auth.users = nil
}

// A lookup with authentication answers for the session the API presents. That
// session must be in the tenant the role belongs to, the principal's home
// tenant: a bearer in any other tenant is not granted, and no step-up is
// offered, for the operator's MASTER_ADMIN and a tenant cluster's
// WORKLOAD_ADMIN alike.
func TestPlatformUpdateGrantLookupBindsTheSessionToTheRolesTenant(t *testing.T) {
	f := newPUGFixture(t)
	f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	f.mustBootstrap(t, pugBootstrap())
	lookup := func(principal string, role domain.PlatformUpdateRole, scope, sessionTenant string) domain.PlatformUpdateGrantLookupResponse {
		authentication := pugAuthentication()
		authentication.SessionTenantID = sessionTenant
		return f.service.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck,
			Principal: principal, Role: role, Scope: scope, Cluster: pugCurrentOwner(role, scope), Authentication: authentication})
	}
	for _, holder := range []struct {
		principal, home, other string
		role                   domain.PlatformUpdateRole
		scope                  string
	}{
		{"operator", pugOperatorHome, pugTenant, domain.PlatformUpdateRoleMasterAdmin, pugInstallation},
		{"operator", pugOperatorHome, "other-tenant", domain.PlatformUpdateRoleMasterAdmin, pugInstallation},
		{"attacher", pugTenant, pugOperatorHome, domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster},
		{"attacher", pugTenant, "other-tenant", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster},
	} {
		if got := lookup(holder.principal, holder.role, holder.scope, holder.home); !got.Granted || got.AuthenticatedAt == nil {
			t.Fatalf("%s in %s: lookup = %+v", holder.principal, holder.home, got)
		}
		if got := lookup(holder.principal, holder.role, holder.scope, holder.other); got.Granted || got.StepUpRequired ||
			got.GrantID != "" || got.Grantor != "" || got.AuthenticatedAt != nil {
			t.Fatalf("%s in %s: lookup = %+v", holder.principal, holder.other, got)
		}
		// Without authentication the stage re-check does not depend on a session.
		if got := f.lookup(holder.principal, holder.role, holder.scope); !got.Granted || got.AuthenticatedAt != nil {
			t.Fatalf("%s re-check after a foreign session = %+v", holder.principal, got)
		}
	}
}

// ADR-0031 revision 8, Phase 2a: the lookup carries a purpose with no
// default. An admission without authentication is refused even for a valid
// grant; a recheck may omit authentication.
func TestPlatformUpdateGrantLookupPurpose(t *testing.T) {
	f := newPUGFixture(t)
	f.mustBootstrap(t, domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor})
	lookup := func(purpose domain.PlatformUpdateGrantLookupPurpose, authentication *domain.PlatformUpdateAuthentication) domain.PlatformUpdateGrantLookupResponse {
		return f.service.Lookup(context.Background(), domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion,
			Purpose: purpose, Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation, Authentication: authentication})
	}
	if got := lookup(domain.PlatformUpdateGrantLookupPurposeAdmission, pugAuthentication()); !got.Granted || got.AuthenticatedAt == nil {
		t.Fatalf("admission with authentication = %+v", got)
	}
	if got := lookup(domain.PlatformUpdateGrantLookupPurposeRecheck, nil); !got.Granted || got.AuthenticatedAt != nil {
		t.Fatalf("recheck without authentication = %+v", got)
	}
	if got := lookup(domain.PlatformUpdateGrantLookupPurposeRecheck, pugAuthentication()); !got.Granted || got.AuthenticatedAt == nil {
		t.Fatalf("recheck with authentication = %+v", got)
	}
	for _, purpose := range []domain.PlatformUpdateGrantLookupPurpose{"", "Admission", "apply", "recheck "} {
		if got := lookup(purpose, pugAuthentication()); got.Granted || got.GrantID != "" || got.StepUpRequired {
			t.Fatalf("purpose %q = %+v", purpose, got)
		}
	}
	got := lookup(domain.PlatformUpdateGrantLookupPurposeAdmission, nil)
	if got.Granted || got.GrantID != "" || got.Grantor != "" || got.StepUpRequired {
		t.Fatalf("admission without authentication = %+v", got)
	}
	// A failed proof on an admission is still step-up, never granted.
	f.auth.authenticatedAt = pugNow.Add(-time.Hour)
	if got := lookup(domain.PlatformUpdateGrantLookupPurposeAdmission, pugAuthentication()); got.Granted || !got.StepUpRequired {
		t.Fatalf("stale admission = %+v", got)
	}
}
