package apikey

import (
	"context"
	"time"
)

// Repository persists API keys. Implementations must keep keys tenant-scoped:
// Get with a mismatching tenant returns ErrNotFound.
type Repository interface {
	Create(ctx context.Context, key *APIKey, maxPerTenant int) error
	Get(ctx context.Context, tenantID, id string) (*APIKey, error)
	// Lookup resolves the owning tenant of id; used by the token endpoint.
	Lookup(ctx context.Context, id string) (*APIKey, error)
	List(ctx context.Context, tenantID string) ([]*APIKey, error)
	Update(ctx context.Context, key *APIKey) error
	TouchLastUsed(ctx context.Context, key *APIKey, at time.Time) error
}

// Audience is the resource-server view the use cases need.
type Audience struct {
	ID                string
	Active            bool
	Managed           bool
	AllowedGrantTypes []string
	ScopeCeiling      []string
}

// AudienceCatalog resolves tenant audiences (registered clients).
type AudienceCatalog interface {
	Audience(ctx context.Context, tenantID, audience string) (*Audience, error)
}

// Claims are the server-selected inputs of a partner access token.
type Claims struct {
	KeyID    string
	TenantID string
	Audience string
	Scopes   []string
	TTL      time.Duration
}

// TokenSigner mints signed access tokens.
type TokenSigner interface {
	Sign(ctx context.Context, claims Claims) (string, error)
}

// RateLimiter is satisfied by repository.AuthenticationAttemptLimiter.
type RateLimiter interface {
	AllowAuthenticationAttempt(ctx context.Context, bucket, subject string, limit int, window time.Duration) (bool, error)
}

// Clock abstracts time for deterministic tests.
type Clock func() time.Time
