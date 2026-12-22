// Package notify publishes identity notification events (specs:
// docs/iam/10-account-recovery.md, 11-social-login.md, docs/06_codeq_integration.md). Tikti never sends e-mail itself; a
// notification worker consumes the events.
package notify

import (
	"context"
	"errors"
	"time"
)

// Event types (stable API values).
const (
	TypePasswordResetRequested     = "identity.password_reset.requested"
	TypePasswordChanged            = "identity.password_changed"
	TypeEmailVerificationRequested = "identity.email_verification.requested"
	// TypeFederationLinked warns that an external identity can now sign in
	// to the account ("was this you?").
	TypeFederationLinked = "identity.federation_linked"
	// TypeEmailSignInRequested carries an e-mail sign-in link to the
	// account's own address (iam.emailSignIn.deliver).
	TypeEmailSignInRequested = "identity.email_signin.requested"
	// TypeEmailChanged warns the previous address that the account's e-mail
	// was changed ("was this you?").
	TypeEmailChanged = "identity.email_changed"
)

// Event is one notification. ActionURL is the only field that may carry a
// one-time code, and only inside its fragment.
type Event struct {
	EventID    string    `json:"eventId"`
	Type       string    `json:"type"`
	OccurredAt time.Time `json:"occurredAt"`
	TenantID   string    `json:"tenantId,omitempty"`
	UserID     string    `json:"userId"`
	Email      string    `json:"email"`
	ActionURL  string    `json:"actionUrl,omitempty"`
	ExpiresAt  time.Time `json:"expiresAt,omitzero"`
	// Provider names the identity provider of federation events.
	Provider string `json:"provider,omitempty"`
}

// Publisher delivers events. Implementations must be safe for concurrent use
// and must never log the event body (it may carry a code).
type Publisher interface {
	Publish(ctx context.Context, event Event) error
}

// ErrUnavailable reports a delivery failure without details that could leak
// the payload.
var ErrUnavailable = errors.New("notification delivery unavailable")
