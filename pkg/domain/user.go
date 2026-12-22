package domain

import "time"

// UserStatus enumerates the possible lifecycle states of a stored user.
type UserStatus string

const (
	// UserStatusActive marks accounts that can authenticate and receive tokens.
	UserStatusActive UserStatus = "ACTIVE"
	// UserStatusInactive covers accounts created but not yet activated.
	UserStatusInactive UserStatus = "INACTIVE"
	// UserStatusSuspended blocks sign-in because of policy or security actions.
	UserStatusSuspended UserStatus = "SUSPENDED"
)

// UserRole captures authorization tiers enforced at the application layer.
type UserRole string

const (
	// RoleAdmin maps to the super-admin role with permission to manage accounts.
	RoleAdmin UserRole = "ADMIN"
	// RoleCompanyAdmin can manage accounts within its company boundary.
	RoleCompanyAdmin UserRole = "COMPANY_ADMIN"
	// RoleCompanyEmployee is a standard user role for daily operations.
	RoleCompanyEmployee UserRole = "COMPANY_EMPLOYEE"
)

const (
	// PlatformTenantAdminScope is the global tenant-administration capability.
	PlatformTenantAdminScope = "code-admin:tenants:admin"
	// PlatformPrivilegeClaim records that Tikti issued a global privilege from
	// the persisted platform-admin role rather than from a tenant-scoped role.
	PlatformPrivilegeClaim = "tikti_platform_privilege"
	// PlatformPrivilegeAdmin is the only provenance accepted for global tenant
	// membership administration.
	PlatformPrivilegeAdmin = "platform-admin"
)

// AuthSource distinguishes how a user was provisioned.
type AuthSource string

const (
	// AuthSourcePassword is the default for users created via the password sign-up flow.
	AuthSourcePassword AuthSource = "password"
	// AuthSourceSAML marks users provisioned through a SAML identity provider.
	AuthSourceSAML AuthSource = "saml"
)

// MergeStrategy is retained in the repository contract for stored-provider
// compatibility. SAML authority is always resolved by (tenant, external
// subject); asserted email never links an existing principal.
type MergeStrategy string

const (
	// MergeStrategyEmail is a legacy configuration value. It no longer enables
	// an email-based account merge.
	MergeStrategyEmail MergeStrategy = "email"
	// MergeStrategyExternalSubject only merges when the SAML external subject
	// already exists; no email-based merge is attempted.
	MergeStrategyExternalSubject MergeStrategy = "externalSubject"
	// MergeStrategyNone disables merge entirely; a new user is always created
	// when no prior SAML subject match is found.
	MergeStrategyNone MergeStrategy = "none"
)

// User represents the canonical user document stored in Redis and exposed to clients.
type User struct {
	Id           string     `json:"localId"`
	Email        string     `json:"email"`
	Password     string     `json:"password"`
	Role         UserRole   `json:"role"`
	Status       UserStatus `json:"status"`
	CompanyId    *string    `json:"companyId,omitempty"`
	TokenVersion int        `json:"tokenVersion,omitempty"`
	// Revision is an internal optimistic-concurrency token. It is persisted but
	// projected as the positive DirectoryUser.Version (Revision + 1).
	Revision        int64      `json:"revision,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	AuthSource      AuthSource `json:"authSource"`
	ExternalSubject string     `json:"externalSubject"`
	// PasswordChangeRequired prevents administrator-supplied temporary
	// credentials from creating a normal session before rotation.
	PasswordChangeRequired bool `json:"passwordChangeRequired,omitempty"`
	// ProvisionedBy marks a user that a Tikti component created on behalf of
	// a workload, never a human (UserProvisionedByWorkloadAccountBFF). It is
	// set only by server code at creation; no request binds it. Empty for
	// every other user, including workload accounts created before it existed.
	ProvisionedBy string `json:"provisionedBy,omitempty"`
}

// UserProvisionedByWorkloadAccountBFF marks a user the workload account BFF
// registered for a workload.
const UserProvisionedByWorkloadAccountBFF = "workload-account-bff"

// UserProvisionedByWorkloadAccountBFFBackfill marks a workload account that
// the BFF created before the marker existed, as the CFP-121 backfill found it
// (a holder of a configured broker's registration role in the broker's
// tenant). Any marker value makes the account a workload account.
const UserProvisionedByWorkloadAccountBFFBackfill = "workload-account-bff-backfill"

// SignInReq represents the password-based sign-in payload.
type SignInReq struct {
	Email             string `json:"email"`
	Password          string `json:"password"`
	ReturnSecureToken bool   `json:"returnSecureToken"`
	// RefreshBinding and WithoutRefreshToken are set only by in-process
	// callers such as the workload account broker; JSON can never set them.
	// A binding starts a refresh family that only that caller can rotate
	// (docs/iam/05); WithoutRefreshToken starts none.
	RefreshBinding      string `json:"-"`
	WithoutRefreshToken bool   `json:"-"`
}

// SignInWithOobCodeReq authenticates a user using an out-of-band code sent via email.
type SignInWithOobCodeReq struct {
	Email             string `json:"email"`
	OobCode           string `json:"oobCode"`
	ReturnSecureToken bool   `json:"returnSecureToken"`
}

// SignInResp mirrors Firebase's response with token, identifiers and expiration.
type SignInResp struct {
	IdToken   string `json:"idToken"`
	Email     string `json:"email"`
	LocalId   string `json:"localId"`
	ExpiresIn int    `json:"expiresIn"`
	// Refresh tokens (docs/iam/05-refresh-tokens.md); omitted when disabled.
	RefreshToken     string `json:"refreshToken,omitempty"`
	RefreshExpiresIn int    `json:"refreshExpiresIn,omitempty"`
}

// LookupReq is a Firebase-compatible request body to resolve an idToken.
type LookupReq struct {
	IdToken string `json:"idToken"`
}

// UserInfo provides lightweight identity details returned by lookup requests.
type UserInfo struct {
	LocalId string `json:"localId"`
	Email   string `json:"email"`
	Role    string `json:"role,omitempty"`
	Status  string `json:"status,omitempty"`
	Tenant  string `json:"tenantId,omitempty"`
}

// LookupResp is the JSON document returned to clients calling /lookup.
type LookupResp struct {
	Users []UserInfo `json:"users"`
}

// TokenExchangeReq holds request fields to exchange an idToken for a scoped access token.
type TokenExchangeReq struct {
	IdToken                 string   `json:"idToken"`
	Audience                string   `json:"audience"`
	Scopes                  []string `json:"scopes,omitempty"`
	EventTypes              []string `json:"eventTypes,omitempty"`
	TTLSeconds              int      `json:"ttlSeconds,omitempty"`
	TenantID                string   `json:"tenantId,omitempty"`
	DiscoverTenantTargetsV1 bool     `json:"discoverTenantTargetsV1,omitempty"`
	DiscoverTenantTargetsV2 bool     `json:"discoverTenantTargetsV2,omitempty"`
	ScopeCeilingV1          []string `json:"scopeCeilingV1,omitempty"`
}

// TokenExchangeResp returns the issued access token and metadata.
type TokenExchangeResp struct {
	AccessToken       string   `json:"accessToken"`
	TokenType         string   `json:"tokenType"`
	ExpiresIn         int      `json:"expiresIn"`
	PrincipalTenantID string   `json:"principalTenantId,omitempty"`
	AuthorizedTenants []string `json:"authorizedTenants,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
}

// UpdateReq contains optional fields that can be changed for the authenticated user.
// Changing the e-mail or the password also requires CurrentPassword.
type UpdateReq struct {
	IdToken         string `json:"idToken"`
	Email           string `json:"email,omitempty"`
	Password        string `json:"password,omitempty"`
	CurrentPassword string `json:"currentPassword,omitempty"`
}

// UpdateResp echoes the fresh identifiers after a successful update.
type UpdateResp struct {
	LocalId string `json:"localId"`
	Email   string `json:"email"`
}

// DeleteReq is the payload required to delete the authenticated user: the
// idToken and the account's current password.
type DeleteReq struct {
	IdToken         string `json:"idToken"`
	CurrentPassword string `json:"currentPassword,omitempty"`
}

type StatusResp struct {
	LocalId string `json:"localId"`
	Email   string `json:"email"`
	Status  string `json:"status"`
}

type RevokeResp struct {
	LocalId      string `json:"localId"`
	Email        string `json:"email"`
	TokenVersion int    `json:"tokenVersion"`
	RevokedAt    string `json:"revokedAt"`
	// Tenant-scoped revocation (docs/iam/04-sessions.md).
	Scope         string `json:"scope,omitempty"`
	TenantId      string `json:"tenantId,omitempty"`
	TenantVersion int64  `json:"tenantVersion,omitempty"`
}

// SendOobReq requests an out-of-band code for password resets or email sign-in flows.
type SendOobReq struct {
	RequestType string `json:"requestType"`
	Email       string `json:"email"`
}

// SendOobResp is the temporary code-bearing compatibility response consumed by
// a trusted external delivery orchestrator. It is not proof that delivery ran.
type SendOobResp struct {
	Kind    string `json:"kind"`
	Email   string `json:"email"`
	OobCode string `json:"oobCode"`
}

// SendOobTenantResp returns an out-of-band code only for workflows that
// orchestrate delivery externally. When Tikti delivers e-mail sign-in codes
// itself (iam.emailSignIn.deliver), OobCode is empty and omitted.
type SendOobTenantResp struct {
	Kind        string `json:"kind"`
	Email       string `json:"email"`
	RequestType string `json:"requestType"`
	ExpiresIn   int    `json:"expiresIn"`
	OobCode     string `json:"oobCode,omitempty"`
}

// ResetPwdReq carries the OOB code and new password for password reset flows.
type ResetPwdReq struct {
	OobCode     string `json:"oobCode"`
	NewPassword string `json:"newPassword"`
}
