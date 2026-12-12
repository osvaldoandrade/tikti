package services

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func pugRevocation(grantID, revoker, tenant string, cluster *domain.PlatformUpdateClusterOwner) domain.PlatformUpdateGrantRevocationRequest {
	return domain.PlatformUpdateGrantRevocationRequest{GrantID: grantID, Revoker: revoker, Session: pugSession(tenant), Cluster: cluster}
}

func (f pugFixture) bootstrapMasterAndLicense(t *testing.T) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrant) {
	t.Helper()
	master := f.mustBootstrap(t, domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor})
	license := f.mustBootstrap(t, domain.PlatformUpdateGrantRequest{Principal: "license-op", Role: domain.PlatformUpdateRoleLicenseAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor})
	return master, license
}

// ADR-0031 §1 and revision 8, Phase 2a: an installation role holder revokes
// within its scope, by grant ID, audited write-ahead; a revoked grant never
// answers granted, and the last holder is kept.
func TestPlatformUpdateGrantRevocationByInstallationRoleHolder(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	master, license := f.bootstrapMasterAndLicense(t)
	second, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)})

	// Refusals, each leaving the grant in force.
	platform := pugSession(pugOperatorHome)
	platform.PlatformPrivilege = domain.PlatformPrivilegeAdmin
	rewritten := pugSession(pugOperatorHome)
	rewritten.TenantRewritten = true
	for name, test := range map[string]struct {
		req  domain.PlatformUpdateGrantRevocationRequest
		want error
	}{
		"non-holder":           {pugRevocation(second.ID, "stranger", pugOperatorHome, nil), domain.ErrPlatformUpdateGrantDenied},
		"MASTER_ADMIN license": {pugRevocation(license.ID, "operator", pugOperatorHome, nil), domain.ErrPlatformUpdateGrantDenied},
		"platform-admin":       {domain.PlatformUpdateGrantRevocationRequest{GrantID: second.ID, Revoker: "operator", Session: platform}, domain.ErrPlatformUpdateGrantDenied},
		"rewritten tenant":     {domain.PlatformUpdateGrantRevocationRequest{GrantID: second.ID, Revoker: "operator", Session: rewritten}, domain.ErrPlatformUpdateGrantDenied},
		"no session":           {domain.PlatformUpdateGrantRevocationRequest{GrantID: second.ID, Revoker: "operator"}, domain.ErrPlatformUpdateGrantDenied},
		"cluster on MASTER":    {pugRevocation(second.ID, "operator", pugOperatorHome, pugOwnOwner()), domain.ErrInvalidArgument},
		"unknown ID":           {pugRevocation("pug_unknown", "operator", pugOperatorHome, nil), domain.ErrPlatformUpdateGrantNotFound},
		"malformed ID":         {pugRevocation("pug/1", "operator", pugOperatorHome, nil), domain.ErrInvalidArgument},
		"bootstrap grantor":    {pugRevocation(second.ID, domain.PlatformUpdateBootstrapGrantor, pugOperatorHome, nil), domain.ErrInvalidArgument},
	} {
		if _, err := f.service.Revoke(ctx, test.req); !errors.Is(err, test.want) {
			t.Fatalf("%s: error = %v, want %v", name, err, test.want)
		}
	}
	if got := f.lookup("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted {
		t.Fatalf("a refused revocation removed the grant: %+v", got)
	}

	// The revoker must authenticate recently, as for a grant write.
	f.auth.authenticatedAt = pugNow.Add(-time.Hour)
	if _, err := f.service.Revoke(ctx, pugRevocation(second.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateStepUpRequired) {
		t.Fatalf("stale session error = %v", err)
	}
	f.auth.authenticatedAt = pugNow.Add(-5 * time.Minute)

	// The trail is fail closed: no intent, no revocation.
	f.audit.fail = true
	if _, err := f.service.Revoke(ctx, pugRevocation(second.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("trail down error = %v", err)
	}
	f.audit.fail = false
	if got := f.lookup("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted {
		t.Fatal("revoked without an audit intent")
	}

	f.audit.events = nil
	revoked, err := f.service.Revoke(ctx, pugRevocation(second.ID, "operator", pugOperatorHome, nil))
	if err != nil || revoked == nil || revoked.ID != second.ID {
		t.Fatalf("Revoke() = %+v, %v", revoked, err)
	}
	if got := f.audit.actions(); !slices.Equal(got, []string{PlatformUpdateGrantAuditRevokeIntent + ":success", PlatformUpdateGrantAuditRevoke + ":success"}) {
		t.Fatalf("trail = %v", got)
	}
	if event := f.audit.events[0]; event.Actor != "operator" || event.Target != "operator-2" || event.Details["grant"] != second.ID ||
		event.Details["role"] != string(domain.PlatformUpdateRoleMasterAdmin) || event.TenantID != "" {
		t.Fatalf("intent event = %+v", event)
	}
	for _, purpose := range []domain.PlatformUpdateGrantLookupPurpose{domain.PlatformUpdateGrantLookupPurposeRecheck, domain.PlatformUpdateGrantLookupPurposeAdmission} {
		got := f.service.Lookup(ctx, domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: purpose,
			Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation, Authentication: pugAuthentication()})
		if got.Granted || got.GrantID != "" || got.StepUpRequired {
			t.Fatalf("revoked grant answered (%s) %+v", purpose, got)
		}
	}
	if _, err := f.service.Revoke(ctx, pugRevocation(second.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantNotFound) {
		t.Fatalf("second revocation error = %v", err)
	}

	// The last MASTER_ADMIN and the last LICENSE_ADMIN are kept: their
	// vacancy would reopen bootstrap.
	if _, err := f.service.Revoke(ctx, pugRevocation(master.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantLastHolder) {
		t.Fatalf("last MASTER_ADMIN error = %v", err)
	}
	if _, err := f.service.Revoke(ctx, pugRevocation(license.ID, "license-op", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantLastHolder) {
		t.Fatalf("last LICENSE_ADMIN error = %v", err)
	}
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted {
		t.Fatal("the last holder was removed")
	}

	// The installation's own cluster: a MASTER_ADMIN revokes, even the last
	// holder (no first grant reopens there); a WORKLOAD_ADMIN of it does not.
	own, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator-3", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugOwnCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome), Cluster: pugOwnOwner()})
	if _, err := f.service.Revoke(ctx, pugRevocation(own.ID, "operator-3", pugOperatorHome, pugOwnOwner())); !errors.Is(err, domain.ErrPlatformUpdateGrantDenied) {
		t.Fatalf("own-cluster WORKLOAD_ADMIN revoked: %v", err)
	}
	if _, err := f.service.Revoke(ctx, pugRevocation(own.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("own-cluster revocation without owner error = %v", err)
	}
	if _, err := f.service.Revoke(ctx, pugRevocation(own.ID, "operator", pugOperatorHome, pugOwnOwner())); err != nil {
		t.Fatalf("own-cluster revocation error = %v", err)
	}
	if got := f.lookup("operator-3", domain.PlatformUpdateRoleWorkloadAdmin, pugOwnCluster); got.Granted {
		t.Fatal("revoked own-cluster grant answered granted")
	}
}

// A tenant's cluster is administered from that tenant only: its
// WORKLOAD_ADMINs revoke one another, neither MASTER_ADMIN nor a stale owner
// reaches it, and the event is copied to the tenant's stream.
func TestPlatformUpdateGrantRevocationOnATenantCluster(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	f.bootstrapMasterAndLicense(t)
	attached, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	ops, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "tenant-ops", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})

	recreated := pugTenantOwner()
	recreated.TenantUID = "b7e1a2c3-0000-4000-8000-000000000002"
	for name, test := range map[string]struct {
		req  domain.PlatformUpdateGrantRevocationRequest
		want error
	}{
		"MASTER_ADMIN":       {pugRevocation(ops.ID, "operator", pugTenant, pugTenantOwner()), domain.ErrPlatformUpdateGrantDenied},
		"operator session":   {pugRevocation(ops.ID, "attacher", pugOperatorHome, pugTenantOwner()), domain.ErrPlatformUpdateGrantDenied},
		"recreated tenant":   {pugRevocation(ops.ID, "attacher", pugTenant, recreated), domain.ErrPlatformUpdateGrantDenied},
		"no owner":           {pugRevocation(ops.ID, "attacher", pugTenant, nil), domain.ErrInvalidArgument},
		"non-holder member":  {pugRevocation(ops.ID, "late", pugTenant, pugTenantOwner()), domain.ErrPlatformUpdateGrantDenied},
		"workload account":   {pugRevocation(ops.ID, "attacher", pugTenant, pugTenantOwner()), domain.ErrPlatformUpdateGrantDenied},
		"retire path, other": {pugRevocation(ops.ID, domain.PlatformUpdateRetireRevoker, pugTenant, pugTenantOwner()), domain.ErrInvalidArgument},
	} {
		f.auth.workloadAccounts = map[string]bool{"attacher": name == "workload account"}
		if _, err := f.service.Revoke(ctx, test.req); !errors.Is(err, test.want) {
			t.Fatalf("%s: error = %v, want %v", name, err, test.want)
		}
	}
	f.auth.workloadAccounts = nil

	f.audit.events = nil
	if _, err := f.service.Revoke(ctx, pugRevocation(attached.ID, "tenant-ops", pugTenant, pugTenantOwner())); err != nil {
		t.Fatalf("peer revocation error = %v", err)
	}
	if event := f.audit.events[0]; event.Action != PlatformUpdateGrantAuditRevokeIntent || event.TenantID != pugTenant || event.Details["scope"] != pugTenantCluster {
		t.Fatalf("tenant intent event = %+v", event)
	}
	if got := f.lookup("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster); got.Granted {
		t.Fatal("revoked attach grant answered granted")
	}
	// The remaining holder is the last: kept, so attach does not reopen.
	if _, err := f.service.Revoke(ctx, pugRevocation(ops.ID, "tenant-ops", pugTenant, pugTenantOwner())); !errors.Is(err, domain.ErrPlatformUpdateGrantLastHolder) {
		t.Fatalf("last tenant holder error = %v", err)
	}
}

// The API's retire path, a machine principal, revokes what a retired cluster
// holds, and nothing else.
func TestPlatformUpdateGrantRevocationByTheRetirePath(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	master, _ := f.bootstrapMasterAndLicense(t)
	attached, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	own, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugOwnCluster,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome), Cluster: pugOwnOwner()})

	for name, test := range map[string]struct {
		id, cluster string
		want        error
	}{
		"MASTER_ADMIN":   {master.ID, pugTenantCluster, domain.ErrPlatformUpdateGrantDenied},
		"other cluster":  {own.ID, pugTenantCluster, domain.ErrPlatformUpdateGrantDenied},
		"malformed UID":  {attached.ID, "CLUSTER", domain.ErrInvalidArgument},
		"unknown ID":     {"pug_unknown", pugTenantCluster, domain.ErrPlatformUpdateGrantNotFound},
		"malformed ID":   {"", pugTenantCluster, domain.ErrInvalidArgument},
		"uppercase UUID": {attached.ID, "6F1C2D3E-4A5B-4C6D-8E7F-0123456789AB", domain.ErrInvalidArgument},
	} {
		if _, err := f.service.RevokeRetired(ctx, test.id, test.cluster); !errors.Is(err, test.want) {
			t.Fatalf("%s: error = %v, want %v", name, err, test.want)
		}
	}
	f.audit.fail = true
	if _, err := f.service.RevokeRetired(ctx, attached.ID, pugTenantCluster); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("trail down error = %v", err)
	}
	f.audit.fail = false

	f.audit.events = nil
	// The last holder goes too: the cluster is retired.
	if _, err := f.service.RevokeRetired(ctx, attached.ID, pugTenantCluster); err != nil {
		t.Fatalf("RevokeRetired() = %v", err)
	}
	if got := f.audit.actions(); !slices.Equal(got, []string{PlatformUpdateGrantAuditRevokeIntent + ":success", PlatformUpdateGrantAuditRevoke + ":success"}) ||
		f.audit.events[0].Actor != domain.PlatformUpdateRetireRevoker || f.audit.events[0].TenantID != pugTenant {
		t.Fatalf("retire trail = %v %+v", got, f.audit.events)
	}
	if got := f.lookup("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster); got.Granted {
		t.Fatal("retired cluster's grant answered granted")
	}
	if _, err := f.service.RevokeRetired(ctx, own.ID, pugOwnCluster); err != nil {
		t.Fatalf("installation cluster retire error = %v", err)
	}
	if got := f.lookup("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted {
		t.Fatal("the retire path touched MASTER_ADMIN")
	}
}

// A service without a trail or a store refuses every revocation.
func TestPlatformUpdateGrantRevocationRequiresTheTrail(t *testing.T) {
	f := newPUGFixture(t)
	master, _ := f.bootstrapMasterAndLicense(t)
	bare := newPlatformUpdateGrantService(f.service.policy, f.service.repo, f.service.now, f.service.newID)
	if _, err := bare.Revoke(context.Background(), pugRevocation(master.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("no-trail revoke error = %v", err)
	}
	if _, err := bare.RevokeRetired(context.Background(), master.ID, pugTenantCluster); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("no-trail retire error = %v", err)
	}
	var missing *platformUpdateGrantService
	if _, err := missing.Revoke(context.Background(), domain.PlatformUpdateGrantRevocationRequest{}); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("nil service error = %v", err)
	}
	f.server.Close()
	if _, err := f.service.Revoke(context.Background(), pugRevocation(master.ID, "operator", pugOperatorHome, nil)); !errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable) {
		t.Fatalf("store down error = %v", err)
	}
	if got := f.audit.events[len(f.audit.events)-1]; got.Action != PlatformUpdateGrantAuditRevoke || got.Outcome != audit.OutcomeError {
		t.Fatalf("store down event = %+v", got)
	}
}
