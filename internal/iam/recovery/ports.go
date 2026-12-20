package recovery

import (
	"context"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Accounts is satisfied by services.AccountCodes.
type Accounts interface {
	FindRecoverableAccount(ctx context.Context, email string) (*domain.User, error)
	FindAccountByID(ctx context.Context, userID string) (*domain.User, error)
	IssueAccountCode(ctx context.Context, user *domain.User, purpose string) (string, time.Time, error)
	PeekAccountCode(ctx context.Context, code, purpose string) (*domain.User, error)
	RejectAccountCode(ctx context.Context, code, purpose string) error
	ConsumeAccountCode(ctx context.Context, code, purpose string) (*domain.User, error)
	CheckRecoveredPassword(ctx context.Context, user *domain.User, newPassword string) error
	SetRecoveredPassword(ctx context.Context, user *domain.User, newPassword string) (*domain.User, error)
}

// Principals resolves a self-service idToken to its current account.
type Principals interface {
	FromIDToken(ctx context.Context, idToken string) (*domain.User, error)
}

// TenantMembership answers whether userID has effective access to tenantID.
type TenantMembership interface {
	HasTenantAccess(ctx context.Context, userID, tenantID string) (bool, error)
}

// SessionTerminator ends every registered session of a user (IAM-04).
type SessionTerminator interface {
	EndAllSessions(ctx context.Context, userID, actor string) error
}

// LockoutReset clears lockout counters for an account (IAM-06).
type LockoutReset interface {
	Success(ctx context.Context, email string)
}

// CredentialRevoker removes the sign-in methods a recovered account must not
// keep (IAM-11 linked identities). Optional.
type CredentialRevoker interface {
	RevokeAfterRecovery(ctx context.Context, userID string) (int, error)
}

// VerificationStore persists e-mail verifications outside the user record.
type VerificationStore interface {
	Put(ctx context.Context, userID string, verification Verification) error
	Get(ctx context.Context, userID string) (*Verification, error)
	// Delete voids a verification (the account's e-mail changed).
	Delete(ctx context.Context, userID string) error
}

// RateLimiter is satisfied by repository.AuthenticationAttemptLimiter.
type RateLimiter interface {
	AllowAuthenticationAttempt(ctx context.Context, bucket, subject string, limit int, window time.Duration) (bool, error)
}

// Metrics counts outcomes kept out of the audit trail on purpose, so that
// anonymous traffic cannot flood or rotate it. Optional.
type Metrics interface {
	Count(flow, outcome string)
}
