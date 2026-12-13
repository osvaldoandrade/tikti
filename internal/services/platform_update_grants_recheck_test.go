package services

import (
	"context"
	"testing"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// recheckOf is the sequencer's stage re-check bound to the admitted grant.
func recheckOf(principal string, role domain.PlatformUpdateRole, scope, grantID string, cluster *domain.PlatformUpdateClusterOwner) domain.PlatformUpdateGrantLookupRequest {
	return domain.PlatformUpdateGrantLookupRequest{Version: domain.PlatformUpdateGrantLookupVersion, Purpose: domain.PlatformUpdateGrantLookupPurposeRecheck,
		Principal: principal, Role: role, Scope: scope, Cluster: cluster, GrantID: grantID}
}

func assertRecheckRefused(t *testing.T, name string, got domain.PlatformUpdateGrantLookupResponse, want domain.PlatformUpdateGrantLookupReason) {
	t.Helper()
	if got.Granted || got.GrantID != "" || got.Grantor != "" || got.AuthenticatedAt != nil || got.Reason != want ||
		got.Version != domain.PlatformUpdateGrantLookupVersion {
		t.Fatalf("%s: lookup = %+v, want refusal %s", name, got, want)
	}
}

// CFP-121 Phase 3 follow-up: a re-check that names the grant its admission
// recorded is granted only by that exact grant, still active and still
// matching the role, scope, principal and tenant asked.
func TestPlatformUpdateGrantRecheckBindsTheAdmittedGrant(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	master, _ := f.bootstrapMasterAndLicense(t)
	second, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)})

	// The same grant: granted, with its ID and no reason.
	got := f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, master.ID, nil))
	if !got.Granted || got.GrantID != master.ID || got.Grantor != domain.PlatformUpdateBootstrapGrantor || got.Reason != "" {
		t.Fatalf("same grant: lookup = %+v", got)
	}

	// Another active grant of the same role on the same scope does not
	// satisfy the admitted one, in either direction.
	assertRecheckRefused(t, "operator with operator-2's grant",
		f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, second.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonNotActive)
	assertRecheckRefused(t, "operator-2 with operator's grant",
		f.service.Lookup(ctx, recheckOf("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, master.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonNotActive)
	// Nor does a grant of another role on the same scope.
	license, err := f.service.repo.Get(ctx, domain.PlatformUpdateGrantKey{Principal: "license-op", Role: domain.PlatformUpdateRoleLicenseAdmin, Scope: pugInstallation})
	if err != nil || license == nil {
		t.Fatalf("license grant = %+v, %v", license, err)
	}
	assertRecheckRefused(t, "MASTER_ADMIN with a LICENSE_ADMIN grant",
		f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, license.Grant.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonNotActive)

	// A revoked admitted grant is not active, and a re-grant under a new ID
	// does not revive it.
	if _, err := f.service.Revoke(ctx, pugRevocation(second.ID, "operator", pugOperatorHome, nil)); err != nil {
		t.Fatalf("Revoke() = %v", err)
	}
	assertRecheckRefused(t, "revoked admitted grant",
		f.service.Lookup(ctx, recheckOf("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, second.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonNotActive)
	regranted, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "operator-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: pugInstallation,
		Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "operator", Session: pugSession(pugOperatorHome)})
	if regranted.ID == second.ID {
		t.Fatalf("re-grant reused the ID %s", second.ID)
	}
	assertRecheckRefused(t, "re-granted under a new ID",
		f.service.Lookup(ctx, recheckOf("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, second.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonNotActive)
	if got := f.service.Lookup(ctx, recheckOf("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, regranted.ID, nil)); !got.Granted || got.GrantID != regranted.ID {
		t.Fatalf("new grant by its own ID: lookup = %+v", got)
	}

	// Without grantId the lookup is unchanged: the grant in force answers,
	// and a refusal carries no reason.
	if got := f.lookup("operator-2", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); !got.Granted || got.GrantID != regranted.ID || got.Reason != "" {
		t.Fatalf("unbound lookup = %+v", got)
	}
	if got := f.lookup("stranger", domain.PlatformUpdateRoleMasterAdmin, pugInstallation); got.Granted || got.Reason != "" {
		t.Fatalf("unbound refusal = %+v", got)
	}

	// A grant ID is a re-check's only, in the store's grammar.
	admission := recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, master.ID, nil)
	admission.Purpose, admission.Authentication = domain.PlatformUpdateGrantLookupPurposeAdmission, pugAuthentication()
	assertRecheckRefused(t, "grantId on an admission", f.service.Lookup(ctx, admission), domain.PlatformUpdateGrantLookupReasonInvalid)
	assertRecheckRefused(t, "malformed grantId",
		f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, "pug/1", nil)),
		domain.PlatformUpdateGrantLookupReasonInvalid)
	assertRecheckRefused(t, "scope outside the policy",
		f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, "conveste", master.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonDenied)

	// A principal no longer eligible is refused with the denial reason.
	f.auth.status = domain.UserStatusSuspended
	assertRecheckRefused(t, "suspended principal",
		f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, master.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonDenied)
	f.auth.status = domain.UserStatusActive

	// An unavailable store is a refusal the caller may retry.
	f.server.Close()
	assertRecheckRefused(t, "store unavailable",
		f.service.Lookup(ctx, recheckOf("operator", domain.PlatformUpdateRoleMasterAdmin, pugInstallation, master.ID, nil)),
		domain.PlatformUpdateGrantLookupReasonUnavailable)
}

// The wrong tenant: the admitted WORKLOAD_ADMIN grant is active, but the
// cluster's current owner names another (or a recreated) tenant, or the
// presented session is not the role's tenant.
func TestPlatformUpdateGrantRecheckRefusesTheWrongTenant(t *testing.T) {
	f := newPUGFixture(t)
	ctx := context.Background()
	attached, _ := f.mustGrant(t, domain.PlatformUpdateGrantRequest{Principal: "attacher", Role: domain.PlatformUpdateRoleWorkloadAdmin, Scope: pugTenantCluster,
		Basis: domain.PlatformUpdateGrantBasisAttach, Grantor: "attacher", Session: pugSession(pugTenant), Cluster: pugTenantOwner()})
	if got := f.service.Lookup(ctx, recheckOf("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, attached.ID, pugTenantOwner())); !got.Granted || got.GrantID != attached.ID {
		t.Fatalf("same grant, same tenant: lookup = %+v", got)
	}

	another := pugTenantOwner()
	another.TenantID, another.TenantUID = "other-tenant", "b7e1a2c3-0000-4000-8000-000000000003"
	recreated := pugTenantOwner()
	recreated.TenantUID = "b7e1a2c3-0000-4000-8000-000000000002"
	installation := &domain.PlatformUpdateClusterOwner{ClusterUID: pugTenantCluster, Type: domain.PlatformUpdateClusterOwnerInstallation, InstallationID: pugInstallation}
	for name, owner := range map[string]*domain.PlatformUpdateClusterOwner{"another tenant": another, "recreated tenant": recreated, "installation owner": installation} {
		assertRecheckRefused(t, name,
			f.service.Lookup(ctx, recheckOf("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, attached.ID, owner)),
			domain.PlatformUpdateGrantLookupReasonMismatch)
	}

	// A re-check with authentication from another tenant's session.
	elsewhere := recheckOf("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, attached.ID, pugTenantOwner())
	elsewhere.Authentication = pugAuthentication() // the operator tenant, not the cluster's
	assertRecheckRefused(t, "session in another tenant", f.service.Lookup(ctx, elsewhere), domain.PlatformUpdateGrantLookupReasonMismatch)
	home := recheckOf("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, attached.ID, pugTenantOwner())
	home.Authentication = pugAuthentication()
	home.Authentication.SessionTenantID = pugTenant
	if got := f.service.Lookup(ctx, home); !got.Granted || got.GrantID != attached.ID || got.AuthenticatedAt == nil {
		t.Fatalf("authenticated re-check in the role's tenant = %+v", got)
	}

	// The holder moved to another tenant: the grant no longer holds.
	other := "other-tenant"
	f.auth.users = map[string]*domain.User{"attacher": {Id: "attacher", Status: domain.UserStatusActive, TokenVersion: 2, Role: domain.RoleCompanyEmployee,
		AuthSource: domain.AuthSourcePassword, CompanyId: &other}}
	assertRecheckRefused(t, "holder moved tenant",
		f.service.Lookup(ctx, recheckOf("attacher", domain.PlatformUpdateRoleWorkloadAdmin, pugTenantCluster, attached.ID, pugTenantOwner())),
		domain.PlatformUpdateGrantLookupReasonDenied)
}
