// Package mfa implements TOTP multi-factor authentication with recovery
// codes (spec: docs/iam/02-mfa.md).
package mfa

import (
	"errors"
	"time"
)

// Second-factor methods.
const (
	MethodTOTP         = "totp"
	MethodRecoveryCode = "recovery_code"
)

// Challenge purposes.
const (
	PurposeSignIn = "signin"
	PurposeEnroll = "enroll"
)

// RFC 8176 authentication method references.
var (
	amrTOTP     = []string{"mfa", "otp", "pwd"}
	amrRecovery = []string{"mfa", "pwd"}
)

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
	UserID        string    `json:"userId"`
	TOTPSealed    []byte    `json:"totpSealed,omitempty"`
	Activated     bool      `json:"activated"`
	LastStep      int64     `json:"lastStep"`
	RecoveryCodes [][]byte  `json:"recoveryCodes,omitempty"`
	UpdatedAt     time.Time `json:"updatedAt"`
	Revision      int       `json:"revision"`
}

// Challenge is a short-lived, single-use continuation between steps.
type Challenge struct {
	ID           string    `json:"-"`
	Purpose      string    `json:"purpose"`
	UserID       string    `json:"userId"`
	TokenVersion int       `json:"tokenVersion"`
	Attempts     int       `json:"attempts"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// Status is the self-service projection.
type Status struct {
	Enrolled               bool     `json:"enrolled"`
	Methods                []string `json:"methods"`
	RecoveryCodesRemaining int      `json:"recoveryCodesRemaining"`
	Required               bool     `json:"required"`
}

// EnrollmentStart is returned when a TOTP enrolment begins.
type EnrollmentStart struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioningUri"`
}
