package domain

import (
	"errors"
	"regexp"
)

// Platform update grant revocation (CFP-121, ADR-0031 revision 8, Phase 2a
// "Tikti"). A grant is revoked by its ID. Its revokers are named: a role
// holder within its scope, through the dedicated endpoint, and the API's
// retire path, a machine principal, for what a retired cluster holds.

// PlatformUpdateRetireRevoker is the actor recorded for revocations made by
// the API's retire path. The leading "@" is outside the principal grammar, so
// no user can be it.
const PlatformUpdateRetireRevoker = "@cluster-retire"

var (
	// ErrPlatformUpdateGrantNotFound means no grant has the ID: never
	// written, or already revoked.
	ErrPlatformUpdateGrantNotFound = errors.New("platform update grant not found")
	// ErrPlatformUpdateGrantLastHolder refuses a holder's revocation that would
	// leave a scope with no holder of a role whose vacancy reopens its first
	// grant (bootstrap, or attach on a tenant's cluster).
	ErrPlatformUpdateGrantLastHolder = errors.New("platform update grant is the last holder of its scope")
)

// platformUpdateGrantIDPattern accepts the store's IDs (pug_<uuid>). "/" is
// outside it, so an ID can never name another field of the store.
var platformUpdateGrantIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// ValidPlatformUpdateGrantID accepts a grant ID in the store's grammar.
func ValidPlatformUpdateGrantID(value string) bool {
	return platformUpdateGrantIDPattern.MatchString(value)
}

// ValidPlatformUpdateClusterUID accepts a canonical lowercase Cluster UID.
func ValidPlatformUpdateClusterUID(value string) bool {
	return platformUpdateClusterUIDPattern.MatchString(value)
}

// PlatformUpdateGrantRevocationRequest asks a role holder's revocation of one
// grant. Like a grant request, it carries the revoker's verified session.
type PlatformUpdateGrantRevocationRequest struct {
	GrantID string
	Revoker string
	Session *PlatformUpdateGrantSession
	// Cluster is the cluster's current owner, as the API reads it, for a
	// WORKLOAD_ADMIN grant only. It must equal the owner the grant recorded.
	Cluster *PlatformUpdateClusterOwner
}

// PlatformUpdateGrantRevocationRequirement is what the store must prove
// atomically when it removes the grant.
type PlatformUpdateGrantRevocationRequirement struct {
	// RevokerGrant is the revoker's entitling grant; its record must be
	// byte-identical to the one the service validated.
	RevokerGrant PlatformUpdateGrantKey
	// KeepOne refuses the revocation of the scope's last holder.
	KeepOne bool
}

// AuthorizePlatformUpdateRevocation applies ADR-0031 §1 to a holder's
// revocation of target. Who may grant a grant may revoke it, from a direct
// session in the scope's tenant, never with platform-admin authority:
//   - MASTER_ADMIN and LICENSE_ADMIN: a holder of the same role on the same
//     scope;
//   - WORKLOAD_ADMIN on the installation's own cluster: a MASTER_ADMIN of the
//     installation;
//   - WORKLOAD_ADMIN on a tenant's cluster: a WORKLOAD_ADMIN of that cluster,
//     whose own grant recorded the same owner, from a session in that tenant.
//
// A holder never removes the last holder of a scope whose vacancy reopens a
// first grant (MASTER_ADMIN and LICENSE_ADMIN by bootstrap, a tenant's
// WORKLOAD_ADMIN by attach). Any refusal is ErrInvalidArgument (malformed) or
// ErrPlatformUpdateGrantDenied.
func AuthorizePlatformUpdateRevocation(policy PlatformUpdateGrantPolicy, req PlatformUpdateGrantRevocationRequest, target PlatformUpdateGrant) (PlatformUpdateGrantRevocationRequirement, error) {
	none := PlatformUpdateGrantRevocationRequirement{}
	if !policy.Valid() {
		return none, ErrPlatformUpdateGrantDenied
	}
	if !ValidPlatformUpdateGrantID(req.GrantID) || !ValidPlatformUpdatePrincipal(req.Revoker) {
		return none, ErrInvalidArgument
	}
	if target.ID != req.GrantID || ValidatePlatformUpdateGrantRecord(policy, target.Key(), &target) != nil {
		return none, ErrPlatformUpdateGrantDenied
	}
	if (target.Role == PlatformUpdateRoleWorkloadAdmin) != (req.Cluster != nil) {
		return none, ErrInvalidArgument
	}
	if req.Session == nil || req.Session.rewritten() || req.Session.ambiguousTenant() || req.Session.platformAuthority() {
		return none, ErrPlatformUpdateGrantDenied
	}
	switch target.Role {
	case PlatformUpdateRoleMasterAdmin, PlatformUpdateRoleLicenseAdmin:
		return PlatformUpdateGrantRevocationRequirement{
			RevokerGrant: PlatformUpdateGrantKey{Principal: req.Revoker, Role: target.Role, Scope: target.Scope}, KeepOne: true,
		}, nil
	case PlatformUpdateRoleWorkloadAdmin:
		// The live owner must be the recorded one: a recreated tenant or a
		// re-attached cluster leaves the grant to the retire path.
		if !req.Cluster.valid() || target.Cluster == nil || *req.Cluster != *target.Cluster {
			return none, ErrPlatformUpdateGrantDenied
		}
		switch target.Cluster.Type {
		case PlatformUpdateClusterOwnerInstallation:
			return PlatformUpdateGrantRevocationRequirement{RevokerGrant: PlatformUpdateGrantKey{
				Principal: req.Revoker, Role: PlatformUpdateRoleMasterAdmin, Scope: policy.InstallationID,
			}}, nil
		case PlatformUpdateClusterOwnerTenant:
			if req.Session.SessionTenantID != target.Cluster.TenantID {
				return none, ErrPlatformUpdateGrantDenied
			}
			return PlatformUpdateGrantRevocationRequirement{RevokerGrant: PlatformUpdateGrantKey{
				Principal: req.Revoker, Role: PlatformUpdateRoleWorkloadAdmin, Scope: target.Scope,
			}, KeepOne: true}, nil
		}
	}
	return none, ErrPlatformUpdateGrantDenied
}

// AuthorizePlatformUpdateRetireRevocation admits the API's retire path for
// target: only a WORKLOAD_ADMIN grant on the retired cluster clusterUID. It
// never reaches MASTER_ADMIN or LICENSE_ADMIN, or another cluster's grant.
func AuthorizePlatformUpdateRetireRevocation(policy PlatformUpdateGrantPolicy, grantID, clusterUID string, target PlatformUpdateGrant) error {
	if !policy.Valid() {
		return ErrPlatformUpdateGrantDenied
	}
	if !ValidPlatformUpdateGrantID(grantID) || !ValidPlatformUpdateClusterUID(clusterUID) {
		return ErrInvalidArgument
	}
	if target.ID != grantID || ValidatePlatformUpdateGrantRecord(policy, target.Key(), &target) != nil ||
		target.Role != PlatformUpdateRoleWorkloadAdmin || target.Scope != clusterUID ||
		target.Cluster == nil || target.Cluster.ClusterUID != clusterUID {
		return ErrPlatformUpdateGrantDenied
	}
	return nil
}
