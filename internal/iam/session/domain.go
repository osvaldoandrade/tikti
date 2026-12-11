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
}
