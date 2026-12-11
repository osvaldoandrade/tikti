// Package jit implements just-in-time privileged access grants
// (spec: docs/iam/09-access-reviews-jit.md).
package jit

import (
	"errors"
	"time"
)

// Grant statuses.
const (
	StatusPending = "PENDING"
	StatusActive  = "ACTIVE"
	StatusDenied  = "DENIED"
	StatusExpired = "EXPIRED"
	StatusRevoked = "REVOKED"
)

// Errors returned by the use cases.
var (
	ErrNotFound     = errors.New("access request not found")
	ErrInvalid      = errors.New("invalid access request")
	ErrSelfApproval = errors.New("requesters cannot approve their own access request")
	ErrState        = errors.New("access request is not in a state that allows this action")
	ErrUnavailable  = errors.New("access request authority unavailable")
)

const minJustificationLen = 10

// Grant is a time-bound role elevation.
type Grant struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenantId"`
	UserID          string    `json:"userId"`
	Role            string    `json:"role"`
	Justification   string    `json:"justification"`
	DurationMinutes int       `json:"durationMinutes"`
	Status          string    `json:"status"`
	BreakGlass      bool      `json:"breakGlass"`
	RequestedBy     string    `json:"requestedBy"`
	DecidedBy       string    `json:"decidedBy,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	DecidedAt       time.Time `json:"decidedAt,omitempty"`
	ActivatedAt     time.Time `json:"activatedAt,omitempty"`
	ExpiresAt       time.Time `json:"expiresAt,omitempty"`
	EndedAt         time.Time `json:"endedAt,omitempty"`
}
