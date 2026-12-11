// Package credential implements progressive lockout, spray detection and the
// password policy (spec: docs/iam/06-credential-hardening.md).
package credential

import (
	"fmt"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Policy rejection reasons (stable API values).
const (
	ReasonLength      = "length"
	ReasonBlocklisted = "blocklisted"
	ReasonContext     = "contains_identity"
	ReasonLowEntropy  = "low_entropy"
	ReasonReused      = "reused"
	ReasonBreached    = "breached"
	ReasonUnavailable = "breach_check_unavailable"
)

// PolicyError is a password policy rejection. It wraps
// domain.ErrInvalidArgument so existing controllers answer 400.
type PolicyError struct{ Reason string }

func (e *PolicyError) Error() string {
	return fmt.Sprintf("%s: password rejected by policy (%s)", domain.ErrInvalidArgument, e.Reason)
}

// PolicyReason exposes the stable rejection reason to delivery adapters,
// which render it as the `reason` field of the 400 body.
func (e *PolicyError) PolicyReason() string { return e.Reason }

// Unwrap lets errors.Is(err, domain.ErrInvalidArgument) succeed.
func (e *PolicyError) Unwrap() error { return domain.ErrInvalidArgument }

func reject(reason string) error { return &PolicyError{Reason: reason} }
