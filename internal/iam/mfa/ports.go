package mfa

import (
	"context"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Store persists enrollments with optimistic concurrency on Revision.
// Get returns (nil, nil) when the user has no enrollment.
type Store interface {
	Get(ctx context.Context, userID string) (*Enrollment, error)
	Save(ctx context.Context, enrollment *Enrollment) error
	Delete(ctx context.Context, userID string) error
}

// ChallengeStore keeps single-use continuations.
type ChallengeStore interface {
	Create(ctx context.Context, challenge *Challenge, ttl time.Duration) error
	Get(ctx context.Context, id string) (*Challenge, error)
	// RecordFailure increments the attempt counter and returns the new value.
	RecordFailure(ctx context.Context, id string) (int, error)
	// Consume deletes the challenge; it reports false if it was already gone.
	Consume(ctx context.Context, id string) (bool, error)
}

// CeremonyStore keeps WebAuthn ceremony state server-side, single use.
type CeremonyStore interface {
	Put(ctx context.Context, id string, ceremony Ceremony, ttl time.Duration) error
	Take(ctx context.Context, id string) (*Ceremony, error)
}

// SessionIssuer issues an idToken once every factor has been verified.
type SessionIssuer interface {
	IssueMFASession(ctx context.Context, userID string, tokenVersion int, amr []string) (*domain.SignInResp, error)
}

// UserDirectory reads users and ends their sessions.
type UserDirectory interface {
	FindByID(ctx context.Context, userID string) (*domain.User, error)
	RevokeIDTokenSubject(ctx context.Context, userID string) error
}

// RateLimiter is satisfied by repository.AuthenticationAttemptLimiter.
type RateLimiter interface {
	AllowAuthenticationAttempt(ctx context.Context, bucket, subject string, limit int, window time.Duration) (bool, error)
}
