// Package recovery implements password reset and e-mail verification
// (spec: docs/iam/10-account-recovery.md).
package recovery

import (
	"errors"
	"time"
)

// Code purposes; the values match the services/repository OOB types.
// PurposePasswordReset is ACCOUNT_RECOVERY, not PASSWORD_RESET: the tenant
// OOB orchestrator route returns PASSWORD_RESET codes to its caller.
const (
	PurposePasswordReset = "ACCOUNT_RECOVERY"
	PurposeVerifyEmail   = "VERIFY_EMAIL"
)

var (
	// ErrInvalidCode covers unknown, expired, used and revoked codes alike.
	ErrInvalidCode = errors.New("invalid or expired code")
	// ErrRateLimited is returned when a request bucket is exhausted.
	ErrRateLimited = errors.New("too many requests")
	// ErrNotFound is used only on authenticated administrator routes.
	ErrNotFound = errors.New("account not found")
	// ErrNotEligible rejects an authenticated caller without a password
	// credential (federated principals verify e-mail at their IdP).
	ErrNotEligible = errors.New("account has no password credential")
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

// Policy configures links, rate limits and background delivery.
type Policy struct {
	ResetURL       string
	VerifyEmailURL string
	// RequestsPerEmail bounds each request flow (reset, verification) per
	// address; the flows have separate buckets. RequestsPerIP bounds request
	// routes per client (IPv6 grouped by /64).
	RequestsPerEmail int
	RequestsPerIP    int
	// ConfirmsPerIP bounds each confirm route per client and Window;
	// ConfirmsPerAccount bounds reset confirms per account (default 10).
	ConfirmsPerIP      int
	ConfirmsPerAccount int
	// AdminRequestsPerTarget and AdminRequestsPerActor bound administrator
	// initiated resets per Window.
	AdminRequestsPerTarget int
	AdminRequestsPerActor  int
	Window                 time.Duration
	// Workers and Queue size the background delivery of public reset
	// requests (defaults 4 and 256).
	Workers int
	Queue   int
}

// Metric flows and outcomes (closed, low-cardinality label values). No
// outcome may depend on whether an address has an account: /metrics may be
// reachable, and a split by eligibility would be an enumeration oracle.
const (
	FlowResetRequest  = "reset_request"
	FlowResetConfirm  = "reset_confirm"
	FlowVerifyConfirm = "verify_confirm"

	OutcomeInvalidCode = "invalid_code"
	OutcomeDropped     = "dropped"
)
