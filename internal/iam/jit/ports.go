package jit

import (
	"context"
	"time"
)

// Assignments mutates a user's direct tenant access assignment.
type Assignments interface {
	// AddRole adds role; added is false when the role was already present.
	AddRole(ctx context.Context, tenantID, userID, role string) (added bool, err error)
	// RemoveRole removes role (no-op if absent).
	RemoveRole(ctx context.Context, tenantID, userID, role string) error
}

// SessionRevoker ends a user's tenant-scoped tokens (IAM-04). Optional.
type SessionRevoker interface {
	RevokeTenant(ctx context.Context, userID, tenantID string) (int64, error)
}

// Store persists grants and the expiry schedule.
type Store interface {
	Put(ctx context.Context, grant *Grant) error
	Get(ctx context.Context, tenantID, id string) (*Grant, error)
	List(ctx context.Context, tenantID string) ([]*Grant, error)
	Schedule(ctx context.Context, grant *Grant) error
	// ClaimDue atomically removes and returns grants due at now (one replica wins each).
	ClaimDue(ctx context.Context, now time.Time, limit int) ([]*Grant, error)
	Unschedule(ctx context.Context, grant *Grant) error
	// Owned markers record that JIT (not an administrator) added a role.
	SetOwned(ctx context.Context, tenantID, userID, role string) error
	ClearOwned(ctx context.Context, tenantID, userID, role string) (bool, error)
}
