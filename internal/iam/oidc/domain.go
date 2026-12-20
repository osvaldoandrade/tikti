// Package oidc implements per-tenant inbound federation: OpenID Connect IdPs
// and social login presets (specs: docs/iam/08-oidc.md, 11-social-login.md).
package oidc

import (
	"errors"
	"regexp"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Errors returned by the use cases.
var (
	ErrNotConfigured      = errors.New("oidc federation is not configured for this tenant")
	ErrInvalidState       = errors.New("invalid or expired oidc login state")
	ErrInvalidConfig      = errors.New("invalid oidc identity provider configuration")
	ErrInvalidRequest     = errors.New("invalid federation request")
	ErrDenied             = errors.New("oidc identity is not allowed for this tenant")
	ErrUnavailable        = errors.New("oidc identity provider unavailable")
	ErrRateLimited        = errors.New("too many requests")
	ErrLinkNotAllowed     = errors.New("account linking is not allowed for this account or provider")
	ErrLinkConflict       = errors.New("this identity is already linked to another account")
	ErrInvalidLoginCode   = errors.New("invalid or expired login code")
	ErrInvalidLinkCode    = errors.New("invalid or expired link code")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUnauthenticated    = errors.New("invalid token")
	// ErrMFANeedsApp: a second factor can only continue at an allowed app
	// origin, never at a path of Tikti's own origin.
	ErrMFANeedsApp = errors.New("multi-factor authentication requires a returnTo on an allowed app origin")
)

// DefaultProvider is the IAM-08 single-IdP configuration of a tenant.
const DefaultProvider = "default"

// Signup policies.
const (
	SignupOpen     = "open"
	SignupDomains  = "domains"
	SignupExisting = "existing"
)

// Session delivery modes.
const (
	ResponseCookie = "cookie"
	ResponseCode   = "code"
)

var providerIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// ValidProviderID reports whether id is an acceptable provider identifier.
func ValidProviderID(id string) bool { return providerIDPattern.MatchString(id) }

// IdPConfig is a tenant identity provider configuration.
type IdPConfig struct {
	TenantID        string    `json:"tenantId"`
	ProviderID      string    `json:"providerId,omitempty"`
	Preset          string    `json:"preset,omitempty"`
	DirectoryTenant string    `json:"directoryTenant,omitempty"`
	Issuer          string    `json:"issuer"`
	ClientID        string    `json:"clientId"`
	SealedSecret    []byte    `json:"sealedSecret"`
	AllowedDomains  []string  `json:"allowedDomains,omitempty"`
	Signup          string    `json:"signup,omitempty"`
	Scopes          []string  `json:"scopes"`
	UpdatedAt       time.Time `json:"updatedAt"`
	UpdatedBy       string    `json:"updatedBy"`
}

// Provider returns the provider id ("default" for IAM-08 records).
func (c *IdPConfig) Provider() string {
	if c.ProviderID == "" {
		return DefaultProvider
	}
	return c.ProviderID
}

// PresetID returns the preset ("oidc" for IAM-08 records).
func (c *IdPConfig) PresetID() string {
	if c.Preset == "" {
		return PresetOIDC
	}
	return c.Preset
}

// SignupPolicy returns the effective policy. IAM-08 records keep their
// behaviour (domains when set, otherwise open); social presets default to
// existing (docs/iam/11-social-login.md §2.3).
func (c *IdPConfig) SignupPolicy() string {
	switch {
	case c.Signup == SignupOpen && len(c.AllowedDomains) > 0:
		// Stored before open+domains was refused: the stricter reading.
		return SignupDomains
	case c.Signup != "":
		return c.Signup
	case len(c.AllowedDomains) > 0:
		return SignupDomains
	case socialPreset(c.PresetID()):
		return SignupExisting
	default:
		return SignupOpen
	}
}

// IdPView is the secret-free admin projection.
type IdPView struct {
	TenantID        string    `json:"tenantId"`
	ProviderID      string    `json:"providerId"`
	Preset          string    `json:"preset"`
	DirectoryTenant string    `json:"directoryTenant,omitempty"`
	Issuer          string    `json:"issuer"`
	ClientID        string    `json:"clientId"`
	AllowedDomains  []string  `json:"allowedDomains,omitempty"`
	Signup          string    `json:"signup"`
	Scopes          []string  `json:"scopes"`
	RedirectURI     string    `json:"redirectUri"`
	UpdatedAt       time.Time `json:"updatedAt"`
	UpdatedBy       string    `json:"updatedBy"`
}

// LoginState is the single-use continuation between login and callback.
// Binding is the hash of the browser-binding cookie set at login; a callback
// from another browser is refused. Link flows are bound by their
// confirmation step instead.
type LoginState struct {
	TenantID     string `json:"tenantId"`
	ProviderID   string `json:"providerId,omitempty"`
	Nonce        string `json:"nonce"`
	Verifier     string `json:"verifier"`
	ReturnTo     string `json:"returnTo"`
	Response     string `json:"response,omitempty"`
	AppChallenge string `json:"appChallenge,omitempty"`
	LinkUserID   string `json:"linkUserId,omitempty"`
	Binding      string `json:"binding,omitempty"`
}

// Identity is a verified external identity, whatever the protocol.
// EmailVerified means the provider vouches for Email; HostedDomain is the
// Google Workspace domain (hd) of a managed account.
type Identity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	HostedDomain  string
}

// LinkedIdentity is one identity attached to an account.
type LinkedIdentity struct {
	TenantID string `json:"tenantId"`
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
}

// PendingLink is a completed provider round trip that waits for the account
// holder to confirm it (docs/iam/11-social-login.md §2.4).
type PendingLink struct {
	TenantID string `json:"tenantId"`
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
	UserID   string `json:"userId"`
}

// LoginResult is a completed callback. Exactly one outcome is set: a session
// (IDToken, optionally delivered through LoginCode), a pending second factor
// (MFA) or a link waiting for confirmation (LinkCode).
type LoginResult struct {
	IDToken          string
	ExpiresIn        int
	RefreshToken     string
	RefreshExpiresIn int
	ReturnTo         string
	Response         string
	LoginCode        string
	LinkCode         string
	Provider         string
	MFA              *domain.MFAChallengeError
}

// SessionTokens is what a login code redeems for: a session, or the second
// factor that must complete first (MFA).
type SessionTokens struct {
	IDToken          string           `json:"idToken,omitempty"`
	ExpiresIn        int              `json:"expiresIn,omitempty"`
	RefreshToken     string           `json:"refreshToken,omitempty"`
	RefreshExpiresIn int              `json:"refreshExpiresIn,omitempty"`
	MFA              *MFAContinuation `json:"mfa,omitempty"`
}

// MFAContinuation is a pending second factor delivered through a login code,
// so it is bound to the app's PKCE verifier like a session would be.
type MFAContinuation struct {
	Code              string   `json:"code"`
	PendingCredential string   `json:"mfaPendingCredential,omitempty"`
	EnrollmentTicket  string   `json:"mfaEnrollmentTicket,omitempty"`
	Methods           []string `json:"methods"`
}

// NewMFAContinuation names the credential by its kind.
func NewMFAContinuation(challenge *domain.MFAChallengeError) *MFAContinuation {
	out := &MFAContinuation{Code: challenge.Kind, Methods: challenge.Methods}
	if challenge.Kind == domain.MFAChallengeEnrollmentRequired {
		out.EnrollmentTicket = challenge.Credential
	} else {
		out.PendingCredential = challenge.Credential
	}
	return out
}
