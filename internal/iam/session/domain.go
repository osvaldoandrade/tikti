// Package session is the server-side session registry and tenant-scoped
// revocation authority (spec: docs/iam/04-sessions.md).
package session

import (
	"errors"
	"time"
)

// Errors returned by the use cases.
var (
	ErrNotFound    = errors.New("session not found")
	ErrUnavailable = errors.New("session registry unavailable")
	ErrInvalid     = errors.New("invalid session request")
)

// Session is a live server-side session.
type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"userId"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	AMR       []string  `json:"amr,omitempty"`
	Current   bool      `json:"current,omitempty"`
	// AuthenticatedAt is the interactive authentication the session rests
	// on: the sign-in time, or, for a session a refresh started, the refresh
	// family's original sign-in. A record written before the field existed
	// (for example by an older replica) leaves it zero: it is never evidence
	// of recent authentication (Service.SessionAuthentication), and only
	// AuthenticationInstant, for display, reads it as CreatedAt.
	AuthenticatedAt time.Time `json:"authenticatedAt,omitzero"`
}

// AuthenticationInstant is AuthenticatedAt, or CreatedAt for an older record.
// It is for display only: CreatedAt of a refresh-started session is not a
// sign-in, so it never proves recent authentication.
func (s Session) AuthenticationInstant() time.Time {
	if s.AuthenticatedAt.IsZero() {
		return s.CreatedAt
	}
	return s.AuthenticatedAt
}
