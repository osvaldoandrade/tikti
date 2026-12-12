package domain

import (
	"errors"
	"regexp"
	"slices"
	"time"
)

// Recent authentication for platform updates (CFP-121, ADR-0031 §1 "Fresh
// sessions"). Apply, rollback, license changes and grant writes require a
// session whose interactive authentication is recent and, by default, used a
// second factor. Tikti proves it from server-side state only: the session
// registry (docs/iam/04) records when the session was authenticated and with
// which methods (amr, docs/iam/02); the user record holds the current token
// version. Token claims such as iat are not evidence: a refresh re-signs the
// idToken with a new iat under the same session (docs/iam/05).

const (
	// PlatformUpdateMFAMethod is the RFC 8176 amr value Tikti's own MFA
	// finalization writes (TOTP, recovery code or WebAuthn).
	PlatformUpdateMFAMethod = "mfa"
	// DefaultPlatformUpdateFreshAuthenticationMaxAge is the default window.
	DefaultPlatformUpdateFreshAuthenticationMaxAge = 15 * time.Minute
	// MinPlatformUpdateFreshAuthenticationMaxAge and
	// MaxPlatformUpdateFreshAuthenticationMaxAge bound the configured window.
	MinPlatformUpdateFreshAuthenticationMaxAge = time.Minute
	MaxPlatformUpdateFreshAuthenticationMaxAge = time.Hour
	// platformUpdateAuthenticationClockSkew tolerates replica clock drift on
	// the recorded authentication instant.
	platformUpdateAuthenticationClockSkew = 30 * time.Second
)

// ErrPlatformUpdateStepUpRequired means the principal must authenticate again
// (with MFA when required) and retry with the new session. It is returned
// only after every other check passed, so it never stands in for a refusal.
var ErrPlatformUpdateStepUpRequired = errors.New("platform update requires recent authentication")

// platformUpdateSessionIDPattern is the session registry's sid: 128 bits,
// unpadded base64url.
var platformUpdateSessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// PlatformUpdateFreshAuthenticationPolicy is installation configuration,
// never request input.
type PlatformUpdateFreshAuthenticationPolicy struct {
	MaxAge     time.Duration
	RequireMFA bool
}

// Valid reports whether the policy can prove anything at all.
func (p PlatformUpdateFreshAuthenticationPolicy) Valid() bool {
	return p.MaxAge >= MinPlatformUpdateFreshAuthenticationMaxAge && p.MaxAge <= MaxPlatformUpdateFreshAuthenticationMaxAge
}

// PlatformUpdateAuthentication is what the API presents from the bearer it
// verified: the sid and ver claims, both required, and the tid and tver
// claims. A lookup requires SessionTenantID; inside a grant request the
// session carries tid and tver, and these fields, when set, must agree.
type PlatformUpdateAuthentication struct {
	SessionID string `json:"sessionId"`
	// TokenVersion is the bearer's ver claim. A pointer, so that an omitted
	// value is refused rather than read as version 0.
	TokenVersion *int `json:"tokenVersion"`
	// SessionTenantID is the bearer's tid claim as the API received it.
	SessionTenantID string `json:"sessionTenantId,omitempty"`
	// TenantVersion is the bearer's tver claim for SessionTenantID. As
	// everywhere in Tikti (docs/iam/04), a missing tver reads as 0; it must
	// equal the principal's current tenant version for that tenant.
	TenantVersion *int64 `json:"tenantVersion,omitempty"`
	// NativeClientID is the bearer's native_client_id claim as the API
	// verified it: empty for a Console (browser) bearer, the native client's
	// ID for a native bearer such as the Code Foundry CLI's. Tikti's own
	// allow table decides which native clients each recent-authentication
	// action accepts (docs/18, "Native CLI bearers"). It is read, and
	// required, only while codeAdminCLISessionBinding is on; with it off a
	// request that carries it is refused as an unknown field, as before.
	NativeClientID *string `json:"nativeClientId,omitempty"`
	// NativeTargetTenantID is the bearer's native_cli_target_tid claim as the
	// API verified it: the tenant the CLI login was approved for. It is
	// required whenever NativeClientID names a native client, absent (or
	// empty) for a Console bearer, and must equal SessionTenantID: a CLI
	// login for one tenant also issues an identity bearer whose tid is the
	// principal's home tenant, and that bearer is not a login for the home
	// tenant (docs/18, "Native CLI bearers"). Like NativeClientID it is read
	// only while codeAdminCLISessionBinding is on; off, it is refused as an
	// unknown field.
	NativeTargetTenantID *string `json:"nativeTargetTenantId,omitempty"`
}

// PresentedTenantVersion is the tver to compare: a missing value is 0.
func (a *PlatformUpdateAuthentication) PresentedTenantVersion() int64 {
	if a == nil || a.TenantVersion == nil {
		return 0
	}
	return *a.TenantVersion
}

// ValidLookupTenant reports whether a lookup's authentication names the
// session tenant its tver belongs to.
func (a *PlatformUpdateAuthentication) ValidLookupTenant() bool {
	return a != nil && platformUpdateTenantPattern.MatchString(a.SessionTenantID) &&
		(a.TenantVersion == nil || *a.TenantVersion >= 0)
}

// Valid reports whether the presented authentication is well formed.
func (a *PlatformUpdateAuthentication) Valid() bool {
	return a != nil && platformUpdateSessionIDPattern.MatchString(a.SessionID) && a.TokenVersion != nil && *a.TokenVersion >= 0
}

// PlatformUpdateSessionEvidence is the server-side state read for one
// presented session: the registry's record and the user's current state.
type PlatformUpdateSessionEvidence struct {
	UserID          string
	SessionID       string
	AuthenticatedAt time.Time
	ExpiresAt       time.Time
	AMR             []string
	// UserActive and TokenVersion come from the user record at read time.
	UserActive   bool
	TokenVersion int
}

// VerifyPlatformUpdateFreshAuthentication proves that principal authenticated
// recently in the presented session. Malformed input is ErrInvalidArgument, an
// inactive user is ErrPlatformUpdateGrantDenied, and every condition that a
// new interactive sign-in cures is ErrPlatformUpdateStepUpRequired. A nil
// evidence means the session does not exist (revoked, expired or never
// registered).
func VerifyPlatformUpdateFreshAuthentication(policy PlatformUpdateFreshAuthenticationPolicy, now time.Time, principal string,
	presented *PlatformUpdateAuthentication, evidence *PlatformUpdateSessionEvidence) error {
	if !policy.Valid() {
		return ErrPlatformUpdateGrantDenied
	}
	if !ValidPlatformUpdatePrincipal(principal) {
		return ErrInvalidArgument
	}
	if presented == nil || presented.SessionID == "" {
		// A bearer without sid predates the session registry: sign in again.
		return ErrPlatformUpdateStepUpRequired
	}
	if !presented.Valid() {
		return ErrInvalidArgument
	}
	if evidence == nil || evidence.UserID != principal || evidence.SessionID != presented.SessionID {
		return ErrPlatformUpdateStepUpRequired
	}
	if !evidence.UserActive {
		return ErrPlatformUpdateGrantDenied
	}
	now = now.UTC()
	authenticatedAt := evidence.AuthenticatedAt.UTC()
	switch {
	case evidence.TokenVersion != *presented.TokenVersion:
		// The bearer predates a global revocation, an MFA reset or a
		// suspension; the session record alone does not show it.
		return ErrPlatformUpdateStepUpRequired
	case !now.Before(evidence.ExpiresAt.UTC()):
		return ErrPlatformUpdateStepUpRequired
	case authenticatedAt.IsZero() || authenticatedAt.After(now.Add(platformUpdateAuthenticationClockSkew)):
		return ErrPlatformUpdateStepUpRequired
	case now.Sub(authenticatedAt) > policy.MaxAge:
		return ErrPlatformUpdateStepUpRequired
	case policy.RequireMFA && !slices.Contains(evidence.AMR, PlatformUpdateMFAMethod):
		return ErrPlatformUpdateStepUpRequired
	}
	return nil
}
