package domain

import "errors"

var (
	// ErrEmailExists indicates another account already owns the supplied email address.
	ErrEmailExists = errors.New("email already registered")
	// ErrInvalidCreds indicates the credentials were incorrect or missing.
	ErrInvalidCreds = errors.New("invalid credentials")
	// ErrPasswordChangeRequired is returned without issuing a normal session.
	ErrPasswordChangeRequired = errors.New("password change required")
	// ErrReauthenticationRequired refuses a sensitive self-service change
	// (e-mail, password, deletion) presented without the current password.
	ErrReauthenticationRequired = errors.New("reauthentication required")
	// ErrReauthenticationFailed reports a wrong current password for such a
	// change; it is distinct from an invalid idToken.
	ErrReauthenticationFailed = errors.New("reauthentication failed")
	// ErrOOBCodeWithheld refuses to hand an out-of-band code to a tenant
	// administrator: Tikti delivers e-mail sign-in codes itself
	// (iam.emailSignIn.deliver), and only a provenance-bound platform
	// operator keeps the code-bearing compatibility contract.
	ErrOOBCodeWithheld = errors.New("out-of-band codes are not returned to tenant administrators")
	// ErrRateLimited rejects repeated authentication attempts without revealing
	// whether the supplied principal exists.
	ErrRateLimited = errors.New("too many attempts")
	// ErrAuthenticationUnavailable hides infrastructure and topology details at
	// public authentication boundaries while preserving a retryable failure.
	ErrAuthenticationUnavailable = errors.New("authentication unavailable")
	// ErrVersionConflict protects mutable directory records from lost updates.
	ErrVersionConflict = errors.New("version conflict")
	// ErrGroupMutationsDisabled keeps the initially dark Groups rollout read-only.
	ErrGroupMutationsDisabled = errors.New("group mutations are disabled")
	// ErrGroupExists indicates another global group owns the normalized name.
	ErrGroupExists = errors.New("group already exists")
	// ErrDirectoryInvariant signals corrupt or ambiguous indexed identity data.
	ErrDirectoryInvariant = errors.New("identity directory invariant violated")
	// ErrDirectoryDeletionDenied rejects unauthorized or self account deletion.
	ErrDirectoryDeletionDenied = errors.New("account deletion is not permitted")
	// ErrDirectoryBackfillInProgress keeps all but the distributed migration
	// owner from serving Identity while legacy data is being projected.
	ErrDirectoryBackfillInProgress = errors.New("identity directory backfill in progress")
	// ErrInvalidToken indicates the supplied token is malformed or invalid.
	ErrInvalidToken = errors.New("invalid token")
	// ErrInvalidAudience indicates the supplied audience is missing or not allowed.
	ErrInvalidAudience = errors.New("invalid audience")
	// ErrInvalidTenant indicates the supplied tenant is missing or not allowed.
	ErrInvalidTenant = errors.New("invalid tenant")
	// ErrUnauthorizedScope indicates the requested scopes are not permitted.
	ErrUnauthorizedScope = errors.New("unauthorized scopes")
	// ErrInvalidArgument indicates request payload validation failed.
	ErrInvalidArgument = errors.New("invalid argument")
	// ErrTenantConflict indicates a deterministic tenant ID already has different metadata.
	ErrTenantConflict = errors.New("tenant definition conflicts with existing tenant")
	// ErrTenantInvariant indicates persisted data does not contain exactly the authoritative MASTER.
	ErrTenantInvariant = errors.New("tenant inventory violates the MASTER invariant")
	// ErrRoleConflict preserves an existing role whose immutable definition differs.
	ErrRoleConflict = errors.New("role already exists with different permissions")
	// ErrRoleNotFound indicates that an exact tenant role does not exist.
	ErrRoleNotFound = errors.New("role not found")
	// ErrMembershipNotFound indicates that an exact tenant assignment does not exist.
	ErrMembershipNotFound = errors.New("membership not found")
	// ErrMembershipConflict preserves an immutable membership definition or legacy shadow.
	ErrMembershipConflict = errors.New("membership already exists with a different definition")
	// ErrMembershipDependencyNotFound means an exact tenant, user, or role is absent.
	ErrMembershipDependencyNotFound = errors.New("membership dependency not found")
	// ErrMembershipDependencyInactive means the exact tenant or user cannot receive assignments.
	ErrMembershipDependencyInactive = errors.New("membership dependency is not active")
	// ErrMembershipPageStale requires the caller to restart exact pagination.
	ErrMembershipPageStale = errors.New("membership page changed; restart pagination")
	// ErrManagedClientConflict preserves an existing reserved client definition.
	ErrManagedClientConflict = errors.New("managed client already exists with a different definition")
	// ErrAIGatewayAdministrator rejects AI activation when the caller is not a
	// directory user of the tenant that can receive the tenant AI admin role.
	ErrAIGatewayAdministrator = errors.New("AI gateway activation requires the administrator's own user in the tenant")
	// ErrClientConflict preserves an existing application and its credential.
	ErrClientConflict = errors.New("client already exists")
	// ErrNotFound is returned when a user cannot be located in storage.
	ErrNotFound = errors.New("user not found")
	// ErrInvalidOob signals that the out-of-band code is unknown or expired.
	ErrInvalidOob = errors.New("invalid or expired code")
	// ErrWorkloadTokenInvalid indicates a projected workload token failed
	// cryptographic or Kubernetes identity validation.
	ErrWorkloadTokenInvalid = errors.New("invalid workload token")
	// ErrWorkloadBindingDenied indicates that the verified workload subject is
	// not authorized for the requested tenant, audience, and scopes.
	ErrWorkloadBindingDenied = errors.New("workload binding denied")
	// ErrWorkloadIdentityUnavailable indicates a transient verifier, storage, or
	// signing failure. It must not include token material.
	ErrWorkloadIdentityUnavailable = errors.New("workload identity unavailable")
)
