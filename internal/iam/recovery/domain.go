// Package recovery implements password reset and e-mail verification
// (spec: docs/iam/10-account-recovery.md).
package recovery

import (
	"errors"
	"time"
)

// Code purposes; the values match the services/repository OOB types.
const (
	PurposePasswordReset = "PASSWORD_RESET"
	PurposeVerifyEmail   = "VERIFY_EMAIL"
)

var (
	// ErrInvalidCode covers unknown, expired, used and revoked codes alike.
	ErrInvalidCode = errors.New("invalid or expired code")
	// ErrRateLimited is returned when a request bucket is exhausted.
	ErrRateLimited = errors.New("too many requests")
	// ErrNotFound is used only on authenticated administrator routes.
	ErrNotFound = errors.New("account not found")
	// ErrUnavailable hides storage and delivery failures.
	ErrUnavailable = errors.New("account recovery unavailable")
	// ErrUnauthenticated rejects a missing or invalid idToken.
	ErrUnauthenticated = errors.New("invalid token")
)

// Verification records that the account controlled Email at VerifiedAt.
type Verification struct {
	Email      string    `json:"email"`
	VerifiedAt time.Time `json:"verifiedAt"`
}

// VerificationStatus is the self-service projection.
type VerificationStatus struct {
	Email      string     `json:"email"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
}

// Policy configures links and rate limits.
type Policy struct {
	ResetURL       string
	VerifyEmailURL string
	// RequestsPerEmail and RequestsPerIP bound request routes per Window.
	RequestsPerEmail int
	RequestsPerIP    int
	// ConfirmsPerIP bounds confirm routes per Window.
	ConfirmsPerIP int
	Window        time.Duration
}
