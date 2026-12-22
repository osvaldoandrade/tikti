// Package refresh implements rotating refresh tokens with reuse detection
// (spec: docs/iam/05-refresh-tokens.md).
package refresh

import (
	"errors"
	"time"
)

// Errors returned by the use cases.
var (
	ErrInvalidGrant      = errors.New("invalid refresh token")
	ErrConcurrentRefresh = errors.New("refresh token was rotated concurrently")
	ErrUnavailable       = errors.New("refresh authority unavailable")
	ErrConflict          = errors.New("refresh family changed concurrently")
)

// Family is one chain of rotated refresh tokens for a single session.
//
// Binding is empty for families started by interactive sign-ins, which the
// public refresh endpoint rotates. A non-empty Binding names the one
// in-process caller (for example a workload account broker client) that may
// rotate or revoke the family; the public endpoint refuses it.
type Family struct {
	ID             string    `json:"id"`
	UserID         string    `json:"userId"`
	Binding        string    `json:"binding,omitempty"`
	SessionID      string    `json:"sessionId,omitempty"`
	AMR            []string  `json:"amr,omitempty"`
	TokenVersion   int       `json:"tokenVersion"`
	CreatedAt      time.Time `json:"createdAt"`
	AbsoluteExpiry time.Time `json:"absoluteExpiry"`
	IdleExpiry     time.Time `json:"idleExpiry"`
	Generation     int       `json:"generation"`
	CurrentHash    []byte    `json:"currentHash"`
	PreviousHash   []byte    `json:"previousHash,omitempty"`
	RotatedAt      time.Time `json:"rotatedAt,omitempty"`
	Revision       int       `json:"revision"`
	// SuccessorKey fingerprints the key that derived the current secret of a
	// bound family (empty for a random secret). A family whose key is no
	// longer known ends: retiring a leaked jwtSecret cuts its chains.
	SuccessorKey string `json:"successorKey,omitempty"`
}

// Live reports whether the family can still be used at now.
func (f *Family) Live(now time.Time) bool {
	return now.Before(f.AbsoluteExpiry) && now.Before(f.IdleExpiry)
}
