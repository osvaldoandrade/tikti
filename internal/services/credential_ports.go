package services

import (
	"context"
)

// CredentialGuard adds progressive lockout and spray detection to password
// sign-in (docs/iam/06-credential-hardening.md). Check returns
// domain.ErrRateLimited while the account or source address is blocked.
type CredentialGuard interface {
	Check(ctx context.Context, email, clientIP string) error
	Failure(ctx context.Context, email, clientIP string)
	Success(ctx context.Context, email string)
}

// PasswordSubject is the account a candidate password is evaluated for.
type PasswordSubject struct {
	UserID      string
	Email       string
	CurrentHash string
}

// PasswordPolicy validates new passwords and remembers replaced verifiers.
// Validate errors wrap domain.ErrInvalidArgument.
type PasswordPolicy interface {
	Validate(ctx context.Context, subject PasswordSubject, candidate string) error
	Replaced(ctx context.Context, userID, previousHash string)
}

// WithCredentialGuard enables lockout on password sign-in.
func WithCredentialGuard(guard CredentialGuard) UserServiceOption {
	return func(s *userService) { s.credentialGuard = guard }
}

// WithPasswordPolicy enforces the password policy on self-service changes.
func WithPasswordPolicy(policy PasswordPolicy) UserServiceOption {
	return func(s *userService) { s.passwordPolicy = policy }
}

// WithDirectoryPasswordPolicy enforces the policy on directory paths.
func WithDirectoryPasswordPolicy(policy PasswordPolicy) IdentityDirectoryServiceOption {
	return func(s *identityDirectoryService) { s.passwordPolicy = policy }
}

func validatePassword(ctx context.Context, policy PasswordPolicy, subject PasswordSubject, candidate string) error {
	if policy == nil {
		return nil
	}
	return policy.Validate(ctx, subject, candidate)
}
