package session

import (
	"context"
	"time"
)

// Store persists sessions and tenant versions.
type Store interface {
	Create(ctx context.Context, session Session, maxPerUser int) error
	Exists(ctx context.Context, userID, sessionID string) (bool, error)
	Extend(ctx context.Context, userID, sessionID string, expiresAt time.Time) error
	List(ctx context.Context, userID string, now time.Time) ([]Session, error)
	Delete(ctx context.Context, userID string, sessionIDs ...string) (int, error)
	TenantVersion(ctx context.Context, userID, tenantID string) (int64, error)
	IncrementTenantVersion(ctx context.Context, userID, tenantID string) (int64, error)
	LastSignIn(ctx context.Context, userID string) (time.Time, bool)
}
