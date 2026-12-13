package domain

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Platform update grants (CFP-121, ADR-0031 §1). A grant authorizes one
// principal to update platform components within one scope. Grants are
// explicit records: no tenant role, membership, group or the platform-admin
// privilege implies one, and the lookup reads only these records.

// PlatformUpdateRole is one of the three closed ADR-0031 §1 roles.
type PlatformUpdateRole string

const (
	// PlatformUpdateRoleMasterAdmin updates one installation's MASTER.
	PlatformUpdateRoleMasterAdmin PlatformUpdateRole = "MASTER_ADMIN"
	// PlatformUpdateRoleWorkloadAdmin updates one named workload cluster.
	PlatformUpdateRoleWorkloadAdmin PlatformUpdateRole = "WORKLOAD_ADMIN"
	// PlatformUpdateRoleLicenseAdmin administers licenses, on the configured
	// license installation (Code's) only.
	PlatformUpdateRoleLicenseAdmin PlatformUpdateRole = "LICENSE_ADMIN"
)

// PlatformUpdateGrantBasis records which ADR-0031 §1 path created a grant.
type PlatformUpdateGrantBasis string

const (
	// PlatformUpdateGrantBasisBootstrap is the installation's first
	// MASTER_ADMIN or LICENSE_ADMIN, written by the installation bootstrap.
	PlatformUpdateGrantBasisBootstrap PlatformUpdateGrantBasis = "bootstrap"
	// PlatformUpdateGrantBasisAttach is the first WORKLOAD_ADMIN of a tenant's
	// cluster: the principal who attached it, recorded once.
	PlatformUpdateGrantBasisAttach PlatformUpdateGrantBasis = "attach"
	// PlatformUpdateGrantBasisDelegated is a grant by a principal that holds
	// the entitling grant at the time of writing.
	PlatformUpdateGrantBasisDelegated PlatformUpdateGrantBasis = "delegated"
)

// PlatformUpdateClusterOwnerType mirrors the typed Cluster spec.owner of
// ADR-0031 §2.
type PlatformUpdateClusterOwnerType string

const (
	PlatformUpdateClusterOwnerInstallation PlatformUpdateClusterOwnerType = "installation"
	PlatformUpdateClusterOwnerTenant       PlatformUpdateClusterOwnerType = "tenant"
)

const (
	// PlatformUpdateBootstrapGrantor is the grantor of bootstrap grants. The
	// leading "@" is outside the principal grammar, so no user can be it.
	PlatformUpdateBootstrapGrantor = "@installation-bootstrap"
	// PlatformUpdateGrantLookupVersion is the versioned lookup contract.
	PlatformUpdateGrantLookupVersion = "platform-update-grants.tikti/v1"
	// PlatformUpdateGrantNotificationType is the grant notification event type.
	PlatformUpdateGrantNotificationType = "tikti.platform-update-grant.created.v1"
	// MaxPlatformUpdateGrantsPerScope bounds the holders of one role on one
	// scope, and so the recipients of one notification.
	MaxPlatformUpdateGrantsPerScope = 64
)

var (
	// ErrPlatformUpdateGrantDenied refuses a grant the grantor is not entitled
	// to make, or one made with platform-admin or rewritten-tenant authority.
	ErrPlatformUpdateGrantDenied = errors.New("platform update grant denied")
	// ErrPlatformUpdateGrantExists preserves an existing grant for the same
	// principal, role and scope.
	ErrPlatformUpdateGrantExists = errors.New("platform update grant already exists")
	// ErrPlatformUpdateGrantInvariant marks a stored grant that disagrees with
	// its key or the current policy; it is never authority.
	ErrPlatformUpdateGrantInvariant = errors.New("platform update grant invariant violated")
	// ErrPlatformUpdateGrantUnavailable hides storage failures; the grant was
	// not written.
	ErrPlatformUpdateGrantUnavailable = errors.New("platform update grants unavailable")
)

var (
	platformUpdatePrincipalPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	// platformUpdateInstallationPattern is the bootstrap bundle's installationId
	// grammar (code-admin-infra updateplan Identifier), so every ID Tikti
	// accepts is one the bundle and the Cluster's spec.owner can carry.
	platformUpdateInstallationPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// platformUpdateClusterUIDPattern is a canonical lowercase UUID, the
	// Cluster CRD's KubernetesUID grammar; a tenant owner's tenantUid uses it too.
	platformUpdateClusterUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	platformUpdateTenantPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	// platformUpdateOwnerTenantPattern is the Cluster CRD's spec.owner.tenantId
	// grammar, a strict subset of platformUpdateTenantPattern.
	platformUpdateOwnerTenantPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
)

// PlatformUpdateGrantPolicy is installation configuration, never request
// input. LicenseInstallationID names Code's installation; LICENSE_ADMIN is
// valid only when this Tikti serves that installation.
type PlatformUpdateGrantPolicy struct {
	InstallationID        string
	LicenseInstallationID string
	// OperatorTenantID is the installation's operator tenant. Installation-scope
	// roles (MASTER_ADMIN, LICENSE_ADMIN, and WORKLOAD_ADMIN on the
	// installation's own clusters) are held only by its users. Unset, no
	// installation-scope role is held by anyone.
	OperatorTenantID string
	// BootstrapWorkload is the installation's workload identity, the only
	// caller of bootstrap grants. Unset, no bootstrap grant is possible.
	BootstrapWorkload PlatformUpdateBootstrapWorkload
}

// PlatformUpdateBootstrapWorkload names a Kubernetes ServiceAccount on one
// trusted workload-identity provider (its operator-configured clusterRef),
// pinned to the ServiceAccount object's UID so that a deleted and recreated
// ServiceAccount of the same name does not inherit the bootstrap.
type PlatformUpdateBootstrapWorkload struct {
	ClusterRef        string
	Namespace         string
	ServiceAccount    string
	ServiceAccountUID string
}

// Subject is the ServiceAccount's canonical token subject.
func (w PlatformUpdateBootstrapWorkload) Subject() string {
	return workloadSubjectPrefix + w.Namespace + ":" + w.ServiceAccount
}

// Valid reports whether the identity is fully and canonically named.
func (w PlatformUpdateBootstrapWorkload) Valid() bool {
	parsed, ok := ParseWorkloadSubject(w.Subject())
	return ok && parsed.Namespace == w.Namespace && parsed.ServiceAccount == w.ServiceAccount && ValidWorkloadClusterRef(w.ClusterRef) &&
		ValidWorkloadObjectUID(w.ServiceAccountUID)
}

// PlatformUpdateGrantCallerKind is who calls the grant service. Grant writes
// are made either by a user in a session or, for bootstrap only, by the
// installation's workload identity; never one for the other.
type PlatformUpdateGrantCallerKind string

const (
	// PlatformUpdateGrantCallerUserSession is a user's verified bearer session.
	PlatformUpdateGrantCallerUserSession PlatformUpdateGrantCallerKind = "user-session"
	// PlatformUpdateGrantCallerInstallationWorkload is the installation's own
	// workload, authenticated by a verified projected ServiceAccount token.
	PlatformUpdateGrantCallerInstallationWorkload PlatformUpdateGrantCallerKind = "installation-workload"
)

// PlatformUpdateGrantCaller is the authenticated caller as the delivery layer
// verified it. It holds no token material.
type PlatformUpdateGrantCaller struct {
	Kind PlatformUpdateGrantCallerKind
	// Workload is the verified identity, for an installation workload only.
	Workload *WorkloadSubject
}

// AuthorizePlatformUpdateBootstrapCaller admits only the installation's
// configured workload identity, pinned by ServiceAccount UID, with a bound
// (non-legacy) token: a ServiceAccount UID, a well-formed Pod UID and a
// verified expiry still after now. A user session, any other workload, an
// expired token or an unset policy is refused.
func AuthorizePlatformUpdateBootstrapCaller(policy PlatformUpdateGrantPolicy, caller PlatformUpdateGrantCaller, now time.Time) error {
	expected := policy.BootstrapWorkload
	if !policy.Valid() || !expected.Valid() || caller.Kind != PlatformUpdateGrantCallerInstallationWorkload || caller.Workload == nil {
		return ErrPlatformUpdateGrantDenied
	}
	workload := *caller.Workload
	if workload.Subject != expected.Subject() || workload.Namespace != expected.Namespace ||
		workload.ServiceAccount != expected.ServiceAccount || workload.ClusterRef != expected.ClusterRef ||
		workload.ServiceAccountUID != expected.ServiceAccountUID ||
		!ValidWorkloadObjectUID(workload.PodUID) || now.IsZero() || !workload.ExpiresAt.After(now) {
		return ErrPlatformUpdateGrantDenied
	}
	return nil
}

// Valid reports whether the policy can authorize anything at all.
func (p PlatformUpdateGrantPolicy) Valid() bool {
	return ValidPlatformUpdateInstallationID(p.InstallationID) &&
		(p.LicenseInstallationID == "" || ValidPlatformUpdateInstallationID(p.LicenseInstallationID))
}

// ValidPlatformUpdateOperatorTenantID accepts a tenant ID that can be a user's
// home tenant: the tenant grammar, never the retired default tenant.
func ValidPlatformUpdateOperatorTenantID(value string) bool {
	return platformUpdateTenantPattern.MatchString(value) && value != RetiredDefaultTenantID
}

// PlatformUpdateInstallationScope reports whether role on cluster is an
// installation-scope role: MASTER_ADMIN, LICENSE_ADMIN, or WORKLOAD_ADMIN on
// one of the installation's own clusters.
func PlatformUpdateInstallationScope(role PlatformUpdateRole, cluster *PlatformUpdateClusterOwner) bool {
	switch role {
	case PlatformUpdateRoleMasterAdmin, PlatformUpdateRoleLicenseAdmin:
		return true
	case PlatformUpdateRoleWorkloadAdmin:
		return cluster != nil && cluster.Type == PlatformUpdateClusterOwnerInstallation
	}
	return false
}

// LicenseAuthority reports whether LICENSE_ADMIN exists on this installation.
func (p PlatformUpdateGrantPolicy) LicenseAuthority() bool {
	return p.Valid() && p.LicenseInstallationID != "" && p.LicenseInstallationID == p.InstallationID
}

// PlatformUpdateClusterOwner is the API's typed view of a Cluster's
// spec.owner (ADR-0031 §2), passed with every WORKLOAD_ADMIN grant.
type PlatformUpdateClusterOwner struct {
	ClusterUID     string                         `json:"clusterUid"`
	Type           PlatformUpdateClusterOwnerType `json:"type"`
	InstallationID string                         `json:"installationId"`
	// TenantID, TenantUID and AttachedBy are set only for a tenant's cluster.
	// AttachedBy is the immutable principal recorded by the attach path.
	TenantID   string `json:"tenantId,omitempty"`
	TenantUID  string `json:"tenantUid,omitempty"`
	AttachedBy string `json:"attachedBy,omitempty"`
}

func (o PlatformUpdateClusterOwner) valid() bool {
	if !platformUpdateClusterUIDPattern.MatchString(o.ClusterUID) || !ValidPlatformUpdateInstallationID(o.InstallationID) {
		return false
	}
	switch o.Type {
	case PlatformUpdateClusterOwnerInstallation:
		return o.TenantID == "" && o.TenantUID == "" && o.AttachedBy == ""
	case PlatformUpdateClusterOwnerTenant:
		// The Cluster CRD's spec.owner grammars: tenantId and a lowercase
		// RFC 4122 tenantUid. attachedBy is Tikti's principal grammar, which
		// the CRD copies.
		return platformUpdateOwnerTenantPattern.MatchString(o.TenantID) && platformUpdateClusterUIDPattern.MatchString(o.TenantUID) &&
			ValidPlatformUpdatePrincipal(o.AttachedBy)
	default:
		return false
	}
}

// PlatformUpdateGrantSession is the grantor's verified session, as the API
// read it from the bearer it accepted. Tikti does not rewrite tenants; the API
// does for platform-admin, so the API passes that fact explicitly.
type PlatformUpdateGrantSession struct {
	// PrincipalTenantID is the token's principal_tid.
	PrincipalTenantID string `json:"principalTenantId"`
	// SessionTenantID is the token's tid as the API received it.
	SessionTenantID string `json:"sessionTenantId"`
	// TenantRewritten is true when the API substituted the session's tenant
	// (its platform-admin tenant-target path).
	TenantRewritten bool `json:"tenantRewritten"`
	// PlatformPrivilege is the token's tikti_platform_privilege, or empty.
	PlatformPrivilege string `json:"platformPrivilege,omitempty"`
	// Scopes is the token's scope claim, split on spaces. Tikti, not the
	// caller, decides which scopes carry platform authority.
	Scopes []string `json:"scopes,omitempty"`
	// Authentication is the token's sid and ver, for the recent
	// authentication proof every non-bootstrap grant requires.
	Authentication *PlatformUpdateAuthentication `json:"authentication,omitempty"`
	// TenantVersion is the token's tver claim for SessionTenantID. As
	// everywhere in Tikti (docs/iam/04), a missing tver reads as 0; it must
	// equal the grantor's current tenant version for that tenant.
	TenantVersion *int64 `json:"tenantVersion,omitempty"`
}

// PlatformUpdateGranteeEligible applies ADR-0031 §1 "The grantee" to the
// current user record of a principal that holds or is given role (on cluster,
// for WORKLOAD_ADMIN): an existing, active human principal with no persisted
// platform-admin authority; for an installation-scope role, a user of the
// configured operator tenant; for a tenant's cluster, a user of that tenant.
// A delegating grantor passes the same rule for the role it delegates from.
// Whether the account is one a workload registered is decided by the caller,
// which can read tenant roles. Unknown values fail closed.
func PlatformUpdateGranteeEligible(policy PlatformUpdateGrantPolicy, user *User, principal string, role PlatformUpdateRole, cluster *PlatformUpdateClusterOwner) bool {
	if user == nil || !ValidPlatformUpdatePrincipal(principal) || user.Id != principal || user.Status != UserStatusActive {
		return false
	}
	if !ValidPlatformUpdateRole(role) || (role == PlatformUpdateRoleWorkloadAdmin) != (cluster != nil) {
		return false
	}
	// Machine subjects are colon-namespaced (system:serviceaccount:…,
	// apikey:…); user records carry generated IDs.
	if strings.Contains(principal, ":") {
		return false
	}
	switch user.AuthSource {
	case "", AuthSourcePassword, AuthSourceSAML:
	default:
		return false
	}
	// RoleAdmin is the persisted role platform-admin authority is issued
	// from; an empty or unknown role is ambiguous.
	if user.Role != RoleCompanyAdmin && user.Role != RoleCompanyEmployee {
		return false
	}
	tenant := PlatformUpdateUserTenant(user)
	if PlatformUpdateInstallationScope(role, cluster) {
		// On a shared MASTER (Code) this keeps a customer's user from holding
		// MASTER authority or the installation's own clusters.
		return ValidPlatformUpdateOperatorTenantID(policy.OperatorTenantID) && tenant == policy.OperatorTenantID
	}
	if cluster.Type == PlatformUpdateClusterOwnerTenant {
		return tenant != "" && tenant == cluster.TenantID
	}
	return false
}

// PlatformUpdateUserTenant is the user's home tenant (CompanyId), or empty.
func PlatformUpdateUserTenant(user *User) string {
	if user == nil || user.CompanyId == nil {
		return ""
	}
	tenant := strings.TrimSpace(*user.CompanyId)
	if tenant == RetiredDefaultTenantID {
		return ""
	}
	return tenant
}

// platformAuthority reports whether the session carries either platform-admin
// marker. Tikti issues platform-admin authority as the
// tikti_platform_privilege claim together with the code-admin:tenants:admin
// scope, and the IAM program (JIT elevation on the MASTER tenant, the
// ADMIN-role bootstrap fix) added no other marker. The check does not require
// both: either marker alone counts, so the claim with any value (even without
// the scope) and the scope without the claim are each refused.
func (s PlatformUpdateGrantSession) platformAuthority() bool {
	if s.PlatformPrivilege != "" {
		return true
	}
	return slices.Contains(s.Scopes, PlatformTenantAdminScope)
}

// rewritten fails closed: an explicit rewrite, a missing tenant on either
// side, or a session tenant that differs from the principal's tenant all
// count as a rewritten-tenant session.
func (s PlatformUpdateGrantSession) rewritten() bool {
	return s.TenantRewritten || s.PrincipalTenantID == "" || s.SessionTenantID == "" ||
		s.PrincipalTenantID != s.SessionTenantID
}

// ambiguousTenant reports a session whose authentication names a tid or tver
// other than the session's own: which one the API verified is unknown.
func (s PlatformUpdateGrantSession) ambiguousTenant() bool {
	auth := s.Authentication
	if auth == nil {
		return false
	}
	var tver int64
	if s.TenantVersion != nil {
		tver = *s.TenantVersion
	}
	return auth.SessionTenantID != "" && auth.SessionTenantID != s.SessionTenantID ||
		auth.TenantVersion != nil && *auth.TenantVersion != tver
}

// PlatformUpdateGrantKey identifies at most one grant.
type PlatformUpdateGrantKey struct {
	Principal string
	Role      PlatformUpdateRole
	Scope     string
}

// PlatformUpdateGrantRequest asks for one grant. Bootstrap requests carry no
// session; every other request carries the grantor's verified session.
type PlatformUpdateGrantRequest struct {
	Principal string
	Role      PlatformUpdateRole
	Scope     string
	Basis     PlatformUpdateGrantBasis
	Grantor   string
	Session   *PlatformUpdateGrantSession
	// Cluster is required for WORKLOAD_ADMIN and forbidden otherwise.
	Cluster *PlatformUpdateClusterOwner
}

// PlatformUpdateGrantRequirement is what the store must prove atomically at
// write time: the grantor's entitling grant still exists, and/or no grant of
// the role exists yet on the scope.
type PlatformUpdateGrantRequirement struct {
	GrantorGrant      *PlatformUpdateGrantKey
	ScopeMustBeVacant bool
}

// PlatformUpdateGrant is the persisted record.
type PlatformUpdateGrant struct {
	ID        string                   `json:"id"`
	Principal string                   `json:"principal"`
	Role      PlatformUpdateRole       `json:"role"`
	Scope     string                   `json:"scope"`
	Basis     PlatformUpdateGrantBasis `json:"basis"`
	Grantor   string                   `json:"grantor"`
	GrantedAt time.Time                `json:"grantedAt"`
	// Cluster is the owner snapshot at grant time, for WORKLOAD_ADMIN only.
	Cluster *PlatformUpdateClusterOwner `json:"cluster,omitempty"`
}

// Key returns the identity of the grant.
func (g PlatformUpdateGrant) Key() PlatformUpdateGrantKey {
	return PlatformUpdateGrantKey{Principal: g.Principal, Role: g.Role, Scope: g.Scope}
}

// ValidPlatformUpdatePrincipal accepts an immutable Tikti user subject.
func ValidPlatformUpdatePrincipal(value string) bool {
	return value != "." && value != ".." && platformUpdatePrincipalPattern.MatchString(value)
}

// ValidPlatformUpdateInstallationID accepts a lowercase installation ID in the
// bootstrap bundle's grammar: at most 63 characters of [a-z0-9-], starting and
// ending alphanumeric.
func ValidPlatformUpdateInstallationID(value string) bool {
	return platformUpdateInstallationPattern.MatchString(value)
}

// ValidPlatformUpdateRole accepts only the three closed roles.
func ValidPlatformUpdateRole(role PlatformUpdateRole) bool {
	switch role {
	case PlatformUpdateRoleMasterAdmin, PlatformUpdateRoleWorkloadAdmin, PlatformUpdateRoleLicenseAdmin:
		return true
	}
	return false
}

// ValidPlatformUpdateScope checks the scope shape and its binding to the
// installation policy: MASTER_ADMIN on this installation, LICENSE_ADMIN on
// the configured license installation when it is this one, WORKLOAD_ADMIN on
// a canonical Kubernetes UID.
func ValidPlatformUpdateScope(policy PlatformUpdateGrantPolicy, role PlatformUpdateRole, scope string) bool {
	if !policy.Valid() {
		return false
	}
	switch role {
	case PlatformUpdateRoleMasterAdmin:
		return scope == policy.InstallationID
	case PlatformUpdateRoleLicenseAdmin:
		return policy.LicenseAuthority() && scope == policy.LicenseInstallationID
	case PlatformUpdateRoleWorkloadAdmin:
		return platformUpdateClusterUIDPattern.MatchString(scope)
	}
	return false
}

// AuthorizePlatformUpdateGrant applies the ADR-0031 §1 table. It returns
// what the store must still prove atomically; any refusal is
// ErrInvalidArgument (malformed) or ErrPlatformUpdateGrantDenied.
func AuthorizePlatformUpdateGrant(policy PlatformUpdateGrantPolicy, req PlatformUpdateGrantRequest) (PlatformUpdateGrantRequirement, error) {
	none := PlatformUpdateGrantRequirement{}
	if !policy.Valid() {
		return none, ErrPlatformUpdateGrantDenied
	}
	if !ValidPlatformUpdatePrincipal(req.Principal) || !ValidPlatformUpdateRole(req.Role) {
		return none, ErrInvalidArgument
	}
	if !ValidPlatformUpdateScope(policy, req.Role, req.Scope) {
		return none, ErrPlatformUpdateGrantDenied
	}
	if (req.Role == PlatformUpdateRoleWorkloadAdmin) != (req.Cluster != nil) {
		return none, ErrInvalidArgument
	}

	if req.Basis == PlatformUpdateGrantBasisBootstrap {
		// Bootstrap is the installation's own job: no bearer session, the
		// reserved grantor, installation roles only, and only once per scope.
		if req.Session != nil || req.Grantor != PlatformUpdateBootstrapGrantor || req.Role == PlatformUpdateRoleWorkloadAdmin {
			return none, ErrPlatformUpdateGrantDenied
		}
		return PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil
	}

	// Every non-bootstrap grant is made by a user in a direct session.
	if !ValidPlatformUpdatePrincipal(req.Grantor) || req.Session == nil {
		return none, ErrPlatformUpdateGrantDenied
	}
	if req.Session.rewritten() || req.Session.ambiguousTenant() {
		return none, ErrPlatformUpdateGrantDenied
	}
	// Authority derived from platform-admin never grants. A session that
	// carries any platform authority marker is ambiguous about which
	// authority it exercises, so it is refused for every role. This covers a
	// MASTER-tenant ADMIN elevated just in time: the elevation reaches the
	// token only through these markers.
	if req.Session.platformAuthority() {
		return none, ErrPlatformUpdateGrantDenied
	}

	switch req.Role {
	case PlatformUpdateRoleMasterAdmin, PlatformUpdateRoleLicenseAdmin:
		if req.Basis != PlatformUpdateGrantBasisDelegated {
			return none, ErrPlatformUpdateGrantDenied
		}
		// Only a holder of the same role on the same scope grants it.
		return PlatformUpdateGrantRequirement{GrantorGrant: &PlatformUpdateGrantKey{
			Principal: req.Grantor, Role: req.Role, Scope: req.Scope,
		}}, nil
	case PlatformUpdateRoleWorkloadAdmin:
		return authorizeWorkloadAdminGrant(policy, req)
	}
	return none, ErrInvalidArgument
}

func authorizeWorkloadAdminGrant(policy PlatformUpdateGrantPolicy, req PlatformUpdateGrantRequest) (PlatformUpdateGrantRequirement, error) {
	none := PlatformUpdateGrantRequirement{}
	cluster := *req.Cluster
	if !cluster.valid() || cluster.ClusterUID != req.Scope {
		return none, ErrInvalidArgument
	}
	if cluster.InstallationID != policy.InstallationID {
		return none, ErrPlatformUpdateGrantDenied
	}
	switch cluster.Type {
	case PlatformUpdateClusterOwnerInstallation:
		// The installation's own clusters: a MASTER_ADMIN grants.
		if req.Basis != PlatformUpdateGrantBasisDelegated {
			return none, ErrPlatformUpdateGrantDenied
		}
		return PlatformUpdateGrantRequirement{GrantorGrant: &PlatformUpdateGrantKey{
			Principal: req.Grantor, Role: PlatformUpdateRoleMasterAdmin, Scope: policy.InstallationID,
		}}, nil
	case PlatformUpdateClusterOwnerTenant:
		// A tenant's cluster is administered from that tenant only. Neither
		// MASTER_ADMIN nor platform-admin reaches it.
		if req.Session.SessionTenantID != cluster.TenantID {
			return none, ErrPlatformUpdateGrantDenied
		}
		switch req.Basis {
		case PlatformUpdateGrantBasisAttach:
			// The first WORKLOAD_ADMIN is the attaching principal itself,
			// recorded once.
			if req.Grantor != cluster.AttachedBy || req.Principal != cluster.AttachedBy {
				return none, ErrPlatformUpdateGrantDenied
			}
			return PlatformUpdateGrantRequirement{ScopeMustBeVacant: true}, nil
		case PlatformUpdateGrantBasisDelegated:
			return PlatformUpdateGrantRequirement{GrantorGrant: &PlatformUpdateGrantKey{
				Principal: req.Grantor, Role: PlatformUpdateRoleWorkloadAdmin, Scope: req.Scope,
			}}, nil
		}
	}
	return none, ErrPlatformUpdateGrantDenied
}

// ValidatePlatformUpdateGrantRecord re-checks a stored grant against its key
// and the current policy. The lookup treats any failure as "not granted".
func ValidatePlatformUpdateGrantRecord(policy PlatformUpdateGrantPolicy, key PlatformUpdateGrantKey, grant *PlatformUpdateGrant) error {
	if grant == nil || grant.Key() != key || strings.TrimSpace(grant.ID) == "" || len(grant.ID) > 128 ||
		grant.GrantedAt.IsZero() || !ValidPlatformUpdatePrincipal(grant.Principal) ||
		!ValidPlatformUpdateRole(grant.Role) || !ValidPlatformUpdateScope(policy, grant.Role, grant.Scope) {
		return ErrPlatformUpdateGrantInvariant
	}
	switch grant.Basis {
	case PlatformUpdateGrantBasisBootstrap:
		if grant.Role == PlatformUpdateRoleWorkloadAdmin || grant.Grantor != PlatformUpdateBootstrapGrantor || grant.Cluster != nil {
			return ErrPlatformUpdateGrantInvariant
		}
	case PlatformUpdateGrantBasisAttach, PlatformUpdateGrantBasisDelegated:
		if !ValidPlatformUpdatePrincipal(grant.Grantor) {
			return ErrPlatformUpdateGrantInvariant
		}
	default:
		return ErrPlatformUpdateGrantInvariant
	}
	if grant.Role != PlatformUpdateRoleWorkloadAdmin {
		if grant.Cluster != nil || grant.Basis == PlatformUpdateGrantBasisAttach {
			return ErrPlatformUpdateGrantInvariant
		}
		return nil
	}
	cluster := grant.Cluster
	if cluster == nil || !cluster.valid() || cluster.ClusterUID != grant.Scope || cluster.InstallationID != policy.InstallationID {
		return ErrPlatformUpdateGrantInvariant
	}
	if grant.Basis == PlatformUpdateGrantBasisAttach &&
		(cluster.Type != PlatformUpdateClusterOwnerTenant || grant.Principal != cluster.AttachedBy || grant.Grantor != cluster.AttachedBy) {
		return ErrPlatformUpdateGrantInvariant
	}
	return nil
}

// PlatformUpdateGrantLookupPurpose says why the API asks (ADR-0031 revision 8,
// Phase 2a "Tikti"). It has no default: a missing or unknown purpose answers
// not granted.
type PlatformUpdateGrantLookupPurpose string

const (
	// PlatformUpdateGrantLookupPurposeAdmission is the API accepting an apply,
	// a rollback or a license change. It requires authentication: an
	// admission lookup without it is never granted.
	PlatformUpdateGrantLookupPurposeAdmission PlatformUpdateGrantLookupPurpose = "admission"
	// PlatformUpdateGrantLookupPurposeRecheck is the re-check of an accepted
	// operation before each stage. Authentication is optional; when present
	// it is proven as for admission.
	PlatformUpdateGrantLookupPurposeRecheck PlatformUpdateGrantLookupPurpose = "recheck"
)

// Valid accepts only the two closed purposes.
func (p PlatformUpdateGrantLookupPurpose) Valid() bool {
	return p == PlatformUpdateGrantLookupPurposeAdmission || p == PlatformUpdateGrantLookupPurposeRecheck
}

// PlatformUpdateGrantLookupRequest is the v1 lookup input.
type PlatformUpdateGrantLookupRequest struct {
	Version string `json:"version"`
	// Purpose is required: admission (with authentication) or recheck.
	Purpose   PlatformUpdateGrantLookupPurpose `json:"purpose"`
	Principal string                           `json:"principal"`
	Role      PlatformUpdateRole               `json:"role"`
	Scope     string                           `json:"scope"`
	// Cluster is the cluster's current owner as the API reads it from the
	// Cluster's spec.owner. It is required for WORKLOAD_ADMIN, where it must
	// equal the owner snapshot recorded on the grant, and forbidden otherwise.
	Cluster *PlatformUpdateClusterOwner `json:"cluster,omitempty"`
	// Authentication, when present, makes granted also require recent
	// authentication of Principal in that session. The API sends it when it
	// accepts an apply or a rollback and on every license change; stage
	// re-checks of an accepted operation omit it.
	Authentication *PlatformUpdateAuthentication `json:"authentication,omitempty"`
	// GrantID, recheck only, binds the answer to the grant the operation's
	// admission recorded: granted only if that exact grant is still the
	// active grant of (Principal, Role, Scope) and still matches the request.
	// A request that carries it gets a Reason with every refusal.
	GrantID string `json:"grantId,omitempty"`
}

// PlatformUpdateGrantLookupReason is the stable reason of a refused lookup
// that named a grant (GrantID). The vocabulary is closed.
type PlatformUpdateGrantLookupReason string

const (
	// PlatformUpdateGrantLookupReasonNotActive: the named grant is not the
	// active grant of the principal, role and scope asked. It was revoked,
	// replaced by another grant, or names another grant.
	PlatformUpdateGrantLookupReasonNotActive PlatformUpdateGrantLookupReason = "PlatformUpdateGrantNotActive"
	// PlatformUpdateGrantLookupReasonMismatch: the named grant is active but
	// no longer matches the request: the cluster's current owner (tenant,
	// tenant UID, attaching principal or owner type) differs from the owner
	// the grant recorded, or the presented session is not in the role's
	// tenant.
	PlatformUpdateGrantLookupReasonMismatch PlatformUpdateGrantLookupReason = "PlatformUpdateGrantMismatch"
	// PlatformUpdateGrantLookupReasonStepUp: the named grant holds and the one
	// unmet condition is recent authentication (stepUpRequired is also set).
	PlatformUpdateGrantLookupReasonStepUp PlatformUpdateGrantLookupReason = "PlatformUpdateStepUpRequired"
	// PlatformUpdateGrantLookupReasonDenied: any other refusal of a well-formed
	// request: the principal is no longer an eligible grantee, the stored
	// record is not authority, or the authentication was refused.
	PlatformUpdateGrantLookupReasonDenied PlatformUpdateGrantLookupReason = "PlatformUpdateGrantDenied"
	// PlatformUpdateGrantLookupReasonInvalid: a malformed request, including a
	// grant ID outside the store's grammar or a grant ID on an admission.
	PlatformUpdateGrantLookupReasonInvalid PlatformUpdateGrantLookupReason = "PlatformUpdateGrantInvalid"
	// PlatformUpdateGrantLookupReasonUnavailable: the store, the user reader or
	// the deadline failed; the caller may retry.
	PlatformUpdateGrantLookupReasonUnavailable PlatformUpdateGrantLookupReason = "PlatformUpdateGrantsUnavailable"
)

// PlatformUpdateGrantLookupReasons is the closed vocabulary, in documentation
// order.
func PlatformUpdateGrantLookupReasons() []PlatformUpdateGrantLookupReason {
	return []PlatformUpdateGrantLookupReason{
		PlatformUpdateGrantLookupReasonNotActive, PlatformUpdateGrantLookupReasonMismatch, PlatformUpdateGrantLookupReasonStepUp,
		PlatformUpdateGrantLookupReasonDenied, PlatformUpdateGrantLookupReasonInvalid, PlatformUpdateGrantLookupReasonUnavailable,
	}
}

// PlatformUpdateGrantLookupResponse is the v1 lookup output. GrantID,
// Grantor and AuthenticatedAt are set only when Granted is true.
type PlatformUpdateGrantLookupResponse struct {
	Version string `json:"version"`
	Granted bool   `json:"granted"`
	GrantID string `json:"grantId,omitempty"`
	Grantor string `json:"grantor,omitempty"`
	// AuthenticatedAt is the session's authentication instant, when the
	// request carried authentication and it was proven recent.
	AuthenticatedAt *time.Time `json:"authenticatedAt,omitempty"`
	// StepUpRequired is true, with Granted false, only when the grant is
	// valid and the one unmet condition is recent authentication: the
	// principal must sign in again (with MFA when required) and retry.
	StepUpRequired bool `json:"stepUpRequired,omitempty"`
	// Reason is set, with Granted false, only when the request named a grant
	// (GrantID). A request without GrantID never receives it.
	Reason PlatformUpdateGrantLookupReason `json:"reason,omitempty"`
}

// NotGrantedPlatformUpdateLookup is the only failure answer.
func NotGrantedPlatformUpdateLookup() PlatformUpdateGrantLookupResponse {
	return PlatformUpdateGrantLookupResponse{Version: PlatformUpdateGrantLookupVersion, Granted: false}
}

// PlatformUpdateGrantNotification tells a cluster's current WORKLOAD_ADMINs
// that a WORKLOAD_ADMIN grant was made on it. Phase 1 defines the type only;
// delivery is Phase 2.
type PlatformUpdateGrantNotification struct {
	Type       string                   `json:"type"`
	GrantID    string                   `json:"grantId"`
	ClusterUID string                   `json:"clusterUid"`
	Role       PlatformUpdateRole       `json:"role"`
	Principal  string                   `json:"principal"`
	Grantor    string                   `json:"grantor"`
	Basis      PlatformUpdateGrantBasis `json:"basis"`
	GrantedAt  time.Time                `json:"grantedAt"`
	// Recipients are the cluster's WORKLOAD_ADMINs when the grant was
	// written, including the new grantee, sorted and de-duplicated.
	Recipients []string `json:"recipients"`
}

// NewPlatformUpdateGrantNotification builds the event for a WORKLOAD_ADMIN
// grant. It refuses other roles and an unbounded or invalid recipient set.
func NewPlatformUpdateGrantNotification(grant PlatformUpdateGrant, currentAdmins []string) (PlatformUpdateGrantNotification, error) {
	if grant.Role != PlatformUpdateRoleWorkloadAdmin || grant.ID == "" || grant.GrantedAt.IsZero() ||
		!platformUpdateClusterUIDPattern.MatchString(grant.Scope) {
		return PlatformUpdateGrantNotification{}, ErrInvalidArgument
	}
	seen := make(map[string]struct{}, len(currentAdmins)+1)
	recipients := make([]string, 0, len(currentAdmins)+1)
	for _, principal := range append(append([]string(nil), currentAdmins...), grant.Principal) {
		if !ValidPlatformUpdatePrincipal(principal) {
			return PlatformUpdateGrantNotification{}, ErrInvalidArgument
		}
		if _, duplicate := seen[principal]; duplicate {
			continue
		}
		seen[principal] = struct{}{}
		recipients = append(recipients, principal)
	}
	if len(recipients) > MaxPlatformUpdateGrantsPerScope {
		return PlatformUpdateGrantNotification{}, ErrInvalidArgument
	}
	slices.Sort(recipients)
	return PlatformUpdateGrantNotification{
		Type: PlatformUpdateGrantNotificationType, GrantID: grant.ID, ClusterUID: grant.Scope,
		Role: grant.Role, Principal: grant.Principal, Grantor: grant.Grantor, Basis: grant.Basis,
		GrantedAt: grant.GrantedAt.UTC(), Recipients: recipients,
	}, nil
}
