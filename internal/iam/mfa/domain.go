// Package mfa implements TOTP multi-factor authentication with recovery
// codes (spec: docs/iam/02-mfa.md).
package mfa

import (
	"errors"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Second-factor methods.
const (
	MethodTOTP         = "totp"
	MethodRecoveryCode = "recovery_code"
	MethodWebAuthn     = "webauthn"
)

// Challenge purposes.
const (
	PurposeSignIn = "signin"
	PurposeEnroll = "enroll"
)

// RFC 8176 authentication method references. They assume a password first
// factor; withFirstFactor replaces "pwd" when the challenge records another.
var (
	amrTOTP     = []string{"mfa", "otp", "pwd"}
	amrRecovery = []string{"mfa", "pwd"}
	amrWebAuthn = []string{"hwk", "mfa", "pwd"}
)

// withFirstFactor returns the session amr for a second factor completed
// after firstFactor (for example ["fed","github"] after a social login). An
// empty firstFactor keeps the password amr unchanged.
func withFirstFactor(second, firstFactor []string) []string {
	if len(firstFactor) == 0 {
		return slices.Clone(second)
	}
	out := make([]string, 0, len(second)+len(firstFactor))
	for _, method := range second {
		if method != "pwd" {
			out = append(out, method)
		}
	}
	for _, method := range firstFactor {
		if !slices.Contains(out, method) {
			out = append(out, method)
		}
	}
	slices.Sort(out)
	return out
}

// AuthenticationMethodLists returns copies of the exact amr lists a
// completed second factor writes on a session, sorted as Tikti's token
// validation canonicalizes them. A consumer that must accept "a Tikti MFA
// session" compares against these and nothing broader.
func AuthenticationMethodLists() [][]string {
	return [][]string{slices.Clone(amrWebAuthn), slices.Clone(amrTOTP), slices.Clone(amrRecovery)}
}

// AuthenticationMethodListsAfter returns the exact amr lists a completed
// second factor writes after firstFactor (for example ["email"] after an
// e-mail sign-in code), sorted like AuthenticationMethodLists.
func AuthenticationMethodListsAfter(firstFactor []string) [][]string {
	lists := AuthenticationMethodLists()
	for index, list := range lists {
		lists[index] = withFirstFactor(list, firstFactor)
	}
	return lists
}

// Errors returned by the use cases.
var (
	ErrNotEnrolled      = errors.New("mfa is not enrolled")
	ErrAlreadyEnrolled  = errors.New("mfa is already enrolled")
	ErrInvalidCode      = errors.New("invalid verification code")
	ErrInvalidChallenge = errors.New("invalid or expired mfa challenge")
	ErrPolicy           = errors.New("operation forbidden by mfa policy")
	ErrRateLimited      = errors.New("too many mfa attempts")
	ErrUnavailable      = errors.New("mfa authority unavailable")
	ErrConflict         = errors.New("mfa enrollment changed concurrently")
)

// Enrollment is the per-user aggregate.
type Enrollment struct {
	UserID        string   `json:"userId"`
	TOTPSealed    []byte   `json:"totpSealed,omitempty"`
	Activated     bool     `json:"activated"`
	LastStep      int64    `json:"lastStep"`
	RecoveryCodes [][]byte `json:"recoveryCodes,omitempty"`
	// WebAuthn (IAM-02b): random user handle and registered authenticators.
	WebAuthnHandle []byte               `json:"webauthnHandle,omitempty"`
	WebAuthn       []WebAuthnCredential `json:"webauthn,omitempty"`
	UpdatedAt      time.Time            `json:"updatedAt"`
	Revision       int                  `json:"revision"`
}

// WebAuthnCredential is a registered authenticator.
type WebAuthnCredential struct {
	Name       string              `json:"name"`
	CreatedAt  time.Time           `json:"createdAt"`
	LastUsedAt time.Time           `json:"lastUsedAt,omitempty"`
	Credential webauthn.Credential `json:"credential"`
}

// Enrolled reports whether any second factor is active.
func (e *Enrollment) Enrolled() bool { return e != nil && (e.Activated || len(e.WebAuthn) > 0) }

// Challenge is a short-lived, single-use continuation between steps.
type Challenge struct {
	ID           string    `json:"-"`
	Purpose      string    `json:"purpose"`
	UserID       string    `json:"userId"`
	TokenVersion int       `json:"tokenVersion"`
	Attempts     int       `json:"attempts"`
	ExpiresAt    time.Time `json:"expiresAt"`
	// FirstFactor is the amr of the first factor when it was not the
	// password (federated sign-in); empty means "pwd".
	FirstFactor []string `json:"firstFactor,omitempty"`
}

// Status is the self-service projection.
type Status struct {
	Enrolled               bool                `json:"enrolled"`
	Methods                []string            `json:"methods"`
	RecoveryCodesRemaining int                 `json:"recoveryCodesRemaining"`
	Required               bool                `json:"required"`
	Authenticators         []AuthenticatorView `json:"authenticators,omitempty"`
}

// AuthenticatorView is the secret-free projection of a WebAuthn credential.
type AuthenticatorView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
}

// EnrollmentStart is returned when a TOTP enrolment begins.
type EnrollmentStart struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioningUri"`
}

// Ceremony is a pending WebAuthn registration or assertion.
type Ceremony struct {
	Purpose string               `json:"purpose"`
	UserID  string               `json:"userId"`
	Session webauthn.SessionData `json:"session"`
}

// Ceremony purposes.
const (
	ceremonyRegister = "webauthn-register"
	ceremonyAssert   = "webauthn-assert"
)
