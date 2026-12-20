package services

import (
	"context"
	"errors"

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
