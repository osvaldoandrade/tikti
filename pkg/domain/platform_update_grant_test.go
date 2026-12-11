package domain

import (
	"errors"
	"slices"
	"testing"
	"time"
)

const (
	testCodeInstallation   = "code"
	testTenantClusterUID   = "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"
	testInstallClusterUID  = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	testTenantID           = "bereia"
	testTenantUID          = "b7e1a2c3-0000-4000-8000-000000000001"
	testAttacher           = "user-attacher"
	testDelegatedGrantor   = "user-grantor"
	testGrantee            = "user-grantee"
	testOtherTenant        = "wecare"
	testPlatformPrivilege  = PlatformPrivilegeAdmin
	testCustomerInstallID  = "customer-one"
	testUnknownCluster     = "11111111-2222-4333-8444-555555555555"
	testPlatformTenantHome = "codecompany"
)

func testGrantPolicy() PlatformUpdateGrantPolicy {
	return PlatformUpdateGrantPolicy{InstallationID: testCodeInstallation, LicenseInstallationID: testCodeInstallation}
}

func tenantCluster() *PlatformUpdateClusterOwner {
	return &PlatformUpdateClusterOwner{
		ClusterUID: testTenantClusterUID, Kind: PlatformUpdateClusterOwnerTenant, InstallationID: testCodeInstallation,
		TenantID: testTenantID, TenantUID: testTenantUID, AttachedBy: testAttacher,
	}
}

func installationCluster() *PlatformUpdateClusterOwner {
	return &PlatformUpdateClusterOwner{
		ClusterUID: testInstallClusterUID, Kind: PlatformUpdateClusterOwnerInstallation, InstallationID: testCodeInstallation,
	}
}

func session(tenant string) *PlatformUpdateGrantSession {
	return &PlatformUpdateGrantSession{PrincipalTenantID: tenant, SessionTenantID: tenant}
}

func TestPlatformUpdateGrantAuthorizationTable(t *testing.T) {
	policy := testGrantPolicy()
	masterRequirement := &PlatformUpdateGrantKey{Principal: testDelegatedGrantor, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation}
	for _, test := range []struct {
		name    string
		policy  *PlatformUpdateGrantPolicy
		request PlatformUpdateGrantRequest
		want    PlatformUpdateGrantRequirement
		err     error
	}{
		// MASTER_ADMIN.
		{"MASTER_ADMIN bootstrap", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor},
			PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil},
		{"MASTER_ADMIN bootstrap with a bearer session", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"MASTER_ADMIN bootstrap with a user grantor", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: testDelegatedGrantor},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"MASTER_ADMIN delegated requires the grantor's MASTER_ADMIN", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{GrantorGrant: masterRequirement}, nil},
		{"MASTER_ADMIN on another installation", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCustomerInstallID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"MASTER_ADMIN through attach", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisAttach, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"MASTER_ADMIN with a cluster", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome), Cluster: installationCluster()},
			PlatformUpdateGrantRequirement{}, ErrInvalidArgument},

		// Never through platform-admin, never through a rewritten tenant.
		{"MASTER_ADMIN from a platform-admin session", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: MasterTenantID, SessionTenantID: MasterTenantID, PlatformPrivilege: testPlatformPrivilege}},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"unknown platform privilege value", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: MasterTenantID, SessionTenantID: MasterTenantID, PlatformPrivilege: "other"}},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"rewritten tenant flag", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: testPlatformTenantHome, SessionTenantID: testPlatformTenantHome, TenantRewritten: true}},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"session tenant differs from the principal tenant", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: testPlatformTenantHome, SessionTenantID: MasterTenantID}},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"missing principal tenant", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{SessionTenantID: MasterTenantID}},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"missing session", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"user grantor named like the bootstrap grantor", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: PlatformUpdateBootstrapGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"unknown basis", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: "implied", Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},

		// LICENSE_ADMIN: Code's installation only, by configuration.
		{"LICENSE_ADMIN bootstrap on the license installation", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor},
			PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil},
		{"LICENSE_ADMIN delegated requires the grantor's LICENSE_ADMIN", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{GrantorGrant: &PlatformUpdateGrantKey{Principal: testDelegatedGrantor, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation}}, nil},
		{"LICENSE_ADMIN on a customer installation", &PlatformUpdateGrantPolicy{InstallationID: testCustomerInstallID, LicenseInstallationID: testCodeInstallation}, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCustomerInstallID, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"LICENSE_ADMIN naming Code from a customer installation", &PlatformUpdateGrantPolicy{InstallationID: testCustomerInstallID, LicenseInstallationID: testCodeInstallation}, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"LICENSE_ADMIN without a configured license installation", &PlatformUpdateGrantPolicy{InstallationID: testCodeInstallation}, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"MASTER_ADMIN does not imply LICENSE_ADMIN", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{GrantorGrant: &PlatformUpdateGrantKey{Principal: testDelegatedGrantor, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation}}, nil},

		// WORKLOAD_ADMIN on a tenant's cluster.
		{"tenant cluster first grant to the attaching principal", nil, PlatformUpdateGrantRequest{Principal: testAttacher, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisAttach, Grantor: testAttacher, Session: session(testTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil},
		{"tenant cluster attach grant to someone else", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisAttach, Grantor: testAttacher, Session: session(testTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster attach grant by a non-attacher", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisAttach, Grantor: testGrantee, Session: session(testTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster delegated requires the grantor's WORKLOAD_ADMIN", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{GrantorGrant: &PlatformUpdateGrantKey{Principal: testDelegatedGrantor, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID}}, nil},
		{"tenant cluster from another tenant's session", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testOtherTenant), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster from MASTER's session (MASTER_ADMIN does not reach it)", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(MasterTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster from a platform-admin session rewritten to the tenant", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: MasterTenantID, SessionTenantID: testTenantID, TenantRewritten: true, PlatformPrivilege: testPlatformPrivilege}, Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster from a platform-admin session in the tenant", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: testTenantID, SessionTenantID: testTenantID, PlatformPrivilege: testPlatformPrivilege}, Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster attach from a platform-admin session", nil, PlatformUpdateGrantRequest{Principal: testAttacher, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisAttach, Grantor: testAttacher, Session: &PlatformUpdateGrantSession{PrincipalTenantID: testTenantID, SessionTenantID: testTenantID, PlatformPrivilege: testPlatformPrivilege}, Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster bootstrap", nil, PlatformUpdateGrantRequest{Principal: testAttacher, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor, Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"tenant cluster on another installation", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testTenantID), Cluster: func() *PlatformUpdateClusterOwner {
			c := tenantCluster()
			c.InstallationID = testCustomerInstallID
			return c
		}()}, PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},

		// WORKLOAD_ADMIN on the installation's own clusters.
		{"installation cluster requires the grantor's MASTER_ADMIN", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testInstallClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome), Cluster: installationCluster()},
			PlatformUpdateGrantRequirement{GrantorGrant: masterRequirement}, nil},
		{"installation cluster through attach", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testInstallClusterUID, Basis: PlatformUpdateGrantBasisAttach, Grantor: testGrantee, Session: session(testPlatformTenantHome), Cluster: installationCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"installation cluster from a platform-admin session", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testInstallClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: &PlatformUpdateGrantSession{PrincipalTenantID: MasterTenantID, SessionTenantID: MasterTenantID, PlatformPrivilege: testPlatformPrivilege}, Cluster: installationCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},

		// Malformed input.
		{"WORKLOAD_ADMIN without a cluster", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testTenantID)},
			PlatformUpdateGrantRequirement{}, ErrInvalidArgument},
		{"cluster UID differs from the scope", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testUnknownCluster, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrInvalidArgument},
		{"cluster UID not canonical", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: "6F1C2D3E-4A5B-4C6D-8E7F-0123456789AB", Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testTenantID), Cluster: tenantCluster()},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
		{"unknown role", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: "PLATFORM_ADMIN", Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrInvalidArgument},
		{"lowercase role", nil, PlatformUpdateGrantRequest{Principal: testGrantee, Role: "master_admin", Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrInvalidArgument},
		{"invalid principal", nil, PlatformUpdateGrantRequest{Principal: "..", Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisDelegated, Grantor: testDelegatedGrantor, Session: session(testPlatformTenantHome)},
			PlatformUpdateGrantRequirement{}, ErrInvalidArgument},
		{"invalid policy", &PlatformUpdateGrantPolicy{}, PlatformUpdateGrantRequest{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: "", Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor},
			PlatformUpdateGrantRequirement{}, ErrPlatformUpdateGrantDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := policy
			if test.policy != nil {
				p = *test.policy
			}
			got, err := AuthorizePlatformUpdateGrant(p, test.request)
			if !errors.Is(err, test.err) || (err == nil) != (test.err == nil) {
				t.Fatalf("AuthorizePlatformUpdateGrant() error = %v, want %v", err, test.err)
			}
			if got.ScopeMustBeVacant != test.want.ScopeMustBeVacant || (got.GrantorGrant == nil) != (test.want.GrantorGrant == nil) ||
				(got.GrantorGrant != nil && *got.GrantorGrant != *test.want.GrantorGrant) {
				t.Fatalf("AuthorizePlatformUpdateGrant() = %+v (grantor %+v), want %+v (grantor %+v)", got, got.GrantorGrant, test.want, test.want.GrantorGrant)
			}
			if err == nil && got.GrantorGrant == nil && !got.ScopeMustBeVacant {
				t.Fatal("an authorized grant must require stored evidence")
			}
		})
	}
}

func TestPlatformUpdateGrantRecordValidation(t *testing.T) {
	policy := testGrantPolicy()
	grantedAt := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	valid := func() PlatformUpdateGrant {
		return PlatformUpdateGrant{ID: "pug-1", Principal: testAttacher, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID,
			Basis: PlatformUpdateGrantBasisAttach, Grantor: testAttacher, GrantedAt: grantedAt, Cluster: tenantCluster()}
	}
	for _, test := range []struct {
		name   string
		policy PlatformUpdateGrantPolicy
		key    *PlatformUpdateGrantKey
		mutate func(*PlatformUpdateGrant)
		ok     bool
	}{
		{"attach record", policy, nil, func(*PlatformUpdateGrant) {}, true},
		{"bootstrap MASTER_ADMIN", policy, &PlatformUpdateGrantKey{Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation}, func(g *PlatformUpdateGrant) {
			*g = PlatformUpdateGrant{ID: "pug-2", Principal: testGrantee, Role: PlatformUpdateRoleMasterAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor, GrantedAt: grantedAt}
		}, true},
		{"key mismatch", policy, &PlatformUpdateGrantKey{Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID}, func(*PlatformUpdateGrant) {}, false},
		{"missing ID", policy, nil, func(g *PlatformUpdateGrant) { g.ID = "" }, false},
		{"missing time", policy, nil, func(g *PlatformUpdateGrant) { g.GrantedAt = time.Time{} }, false},
		{"unknown basis", policy, nil, func(g *PlatformUpdateGrant) { g.Basis = "platform-admin" }, false},
		{"attach by someone else", policy, nil, func(g *PlatformUpdateGrant) { g.Grantor = testDelegatedGrantor }, false},
		{"attach on an installation cluster", policy, &PlatformUpdateGrantKey{Principal: testAttacher, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testInstallClusterUID}, func(g *PlatformUpdateGrant) {
			g.Scope, g.Cluster = testInstallClusterUID, installationCluster()
		}, false},
		{"missing cluster snapshot", policy, nil, func(g *PlatformUpdateGrant) { g.Cluster = nil }, false},
		{"installation changed", PlatformUpdateGrantPolicy{InstallationID: testCustomerInstallID}, nil, func(*PlatformUpdateGrant) {}, false},
		{"LICENSE_ADMIN after the license installation moved", PlatformUpdateGrantPolicy{InstallationID: testCodeInstallation}, &PlatformUpdateGrantKey{Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation}, func(g *PlatformUpdateGrant) {
			*g = PlatformUpdateGrant{ID: "pug-3", Principal: testGrantee, Role: PlatformUpdateRoleLicenseAdmin, Scope: testCodeInstallation, Basis: PlatformUpdateGrantBasisBootstrap, Grantor: PlatformUpdateBootstrapGrantor, GrantedAt: grantedAt}
		}, false},
		{"bootstrap WORKLOAD_ADMIN", policy, nil, func(g *PlatformUpdateGrant) {
			g.Basis, g.Grantor = PlatformUpdateGrantBasisBootstrap, PlatformUpdateBootstrapGrantor
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			grant := valid()
			test.mutate(&grant)
			key := grant.Key()
			if test.key != nil {
				key = *test.key
			}
			err := ValidatePlatformUpdateGrantRecord(test.policy, key, &grant)
			if (err == nil) != test.ok {
				t.Fatalf("ValidatePlatformUpdateGrantRecord() error = %v, want ok %t", err, test.ok)
			}
		})
	}
	if err := ValidatePlatformUpdateGrantRecord(policy, PlatformUpdateGrantKey{}, nil); err == nil {
		t.Fatal("nil record was accepted")
	}
}

func TestPlatformUpdateGrantNotification(t *testing.T) {
	grant := PlatformUpdateGrant{ID: "pug-1", Principal: testGrantee, Role: PlatformUpdateRoleWorkloadAdmin, Scope: testTenantClusterUID,
		Basis: PlatformUpdateGrantBasisDelegated, Grantor: testAttacher, GrantedAt: time.Date(2026, 12, 11, 9, 0, 0, 0, time.FixedZone("BRT", -3*3600)), Cluster: tenantCluster()}
	event, err := NewPlatformUpdateGrantNotification(grant, []string{testAttacher, testAttacher})
	if err != nil {
		t.Fatalf("NewPlatformUpdateGrantNotification() error = %v", err)
	}
	if event.Type != PlatformUpdateGrantNotificationType || event.ClusterUID != testTenantClusterUID || event.GrantID != "pug-1" ||
		event.GrantedAt.Location() != time.UTC || !slices.Equal(event.Recipients, []string{testAttacher, testGrantee}) {
		t.Fatalf("notification = %+v", event)
	}
	for _, test := range []struct {
		name   string
		mutate func(*PlatformUpdateGrant)
		admins []string
	}{
		{"MASTER_ADMIN grant", func(g *PlatformUpdateGrant) { g.Role, g.Scope = PlatformUpdateRoleMasterAdmin, testCodeInstallation }, nil},
		{"missing ID", func(g *PlatformUpdateGrant) { g.ID = "" }, nil},
		{"invalid recipient", func(*PlatformUpdateGrant) {}, []string{"bad recipient"}},
		{"too many recipients", func(*PlatformUpdateGrant) {}, func() []string {
			admins := make([]string, MaxPlatformUpdateGrantsPerScope)
			for i := range admins {
				admins[i] = "user-" + time.Duration(i).String()
			}
			return admins
		}()},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := grant
			test.mutate(&g)
			if _, err := NewPlatformUpdateGrantNotification(g, test.admins); err == nil {
				t.Fatal("invalid notification was built")
			}
		})
	}
}

func TestPlatformUpdateBootstrapWorkloadIdentity(t *testing.T) {
	valid := PlatformUpdateBootstrapWorkload{ClusterRef: "code-master", Namespace: "code-foundry", ServiceAccount: "platform-bootstrap"}
	if !valid.Valid() || valid.Subject() != "system:serviceaccount:code-foundry:platform-bootstrap" {
		t.Fatalf("valid identity: %v %q", valid.Valid(), valid.Subject())
	}
	for name, identity := range map[string]PlatformUpdateBootstrapWorkload{
		"unset":                  {},
		"no cluster":             {Namespace: "code-foundry", ServiceAccount: "platform-bootstrap"},
		"colon in namespace":     {ClusterRef: "code-master", Namespace: "code-foundry:x", ServiceAccount: "platform-bootstrap"},
		"colon in account":       {ClusterRef: "code-master", Namespace: "code-foundry", ServiceAccount: "a:b"},
		"uppercase namespace":    {ClusterRef: "code-master", Namespace: "Code", ServiceAccount: "platform-bootstrap"},
		"invalid cluster ref":    {ClusterRef: "Code Master", Namespace: "code-foundry", ServiceAccount: "platform-bootstrap"},
		"padded service account": {ClusterRef: "code-master", Namespace: "code-foundry", ServiceAccount: " platform-bootstrap"},
	} {
		if identity.Valid() {
			t.Fatalf("%s: accepted %+v", name, identity)
		}
		policy := PlatformUpdateGrantPolicy{InstallationID: "code", BootstrapWorkload: identity}
		caller := PlatformUpdateGrantCaller{Kind: PlatformUpdateGrantCallerInstallationWorkload, Workload: &WorkloadSubject{
			Subject: identity.Subject(), Namespace: identity.Namespace, ServiceAccount: identity.ServiceAccount, ClusterRef: identity.ClusterRef, ServiceAccountUID: "uid"}}
		if err := AuthorizePlatformUpdateBootstrapCaller(policy, caller); err == nil {
			t.Fatalf("%s: bootstrap caller admitted", name)
		}
	}
}
