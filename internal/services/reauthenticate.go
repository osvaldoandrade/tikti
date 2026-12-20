package services

import (
	"context"
	"errors"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// PasswordReauthenticator proves that a signed-in caller still knows the
// account password before a sensitive change, such as linking an external
// identity (docs/iam/11-social-login.md). A bearer idToken alone is not
// enough for those changes. *userService implements it.
type PasswordReauthenticator interface {
	ReauthenticatePassword(ctx context.Context, user *domain.User, password string) error
}

// ReauthenticatePassword implements PasswordReauthenticator with the sign-in
// lockout (IAM-06) and the same cost profile on every path.
func (s *userService) ReauthenticatePassword(ctx context.Context, user *domain.User, password string) error {
	if user == nil || user.Status != domain.UserStatusActive || !passwordCredentialEligible(user) || user.Password == "" {
		_ = s.verifyPassword(temporaryPasswordDummyHash, password)
		return domain.ErrInvalidCreds
	}
	email := normalizeIdentityEmail(user.Email)
	clientIP := authenticationClientIP(ctx)
	if s.credentialGuard != nil {
		if guardErr := s.credentialGuard.Check(ctx, email, clientIP); guardErr != nil {
			_ = s.verifyPassword(temporaryPasswordDummyHash, password)
			if errors.Is(guardErr, domain.ErrRateLimited) {
				return domain.ErrRateLimited
			}
			return domain.ErrAuthenticationUnavailable
		}
	}
	if !s.verifyPassword(user.Password, password) {
		if s.credentialGuard != nil {
			s.credentialGuard.Failure(ctx, email, clientIP)
		}
		return domain.ErrInvalidCreds
	}
	if s.credentialGuard != nil {
		s.credentialGuard.Success(ctx, email)
	}
	return nil
}

// reauthenticateAccountChange requires the current password for a
// self-service change of the account's credentials, address or existence,
// under the password sign-in throttle and lockout. It keeps one
// cost-matched password operation on every refusal.
func (s *userService) reauthenticateAccountChange(ctx context.Context, user *domain.User, currentPassword string) error {
	if currentPassword == "" {
		return domain.ErrReauthenticationRequired
	}
	if s.authenticationAttempts != nil {
		limit := s.authenticationRateLimits.Login
		window := time.Duration(limit.WindowSeconds) * time.Second
		allowed, limitErr := s.allowAuthenticationAttempt(ctx, authenticationBucketPasswordIP, authenticationClientIP(ctx), limit.Requests, window)
		if allowed && limitErr == nil {
			allowed, limitErr = s.allowAuthenticationAttempt(ctx, authenticationBucketPasswordEmail, normalizeIdentityEmail(user.Email), limit.Requests, window)
		}
		if limitErr != nil || !allowed {
			_ = s.verifyPassword(temporaryPasswordDummyHash, currentPassword)
			if limitErr != nil {
				return domain.ErrAuthenticationUnavailable
			}
			return domain.ErrRateLimited
		}
	}
	err := s.ReauthenticatePassword(ctx, user, currentPassword)
	if errors.Is(err, domain.ErrInvalidCreds) {
		return domain.ErrReauthenticationFailed
	}
	return err
}
