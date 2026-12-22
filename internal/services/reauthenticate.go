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
// self-service change of the account's credentials, address or existence.
//
// It is throttled per client IP and per account (short and hourly windows),
// and locked out like sign-in (same doubling policy) on a key of its own
// per account, which only session holders can reach. It does not consult
// the e-mail-keyed sign-in buckets and lockout, which anyone who knows the
// address can fill: the owner holding a valid session must stay able to
// rotate a leaked password. Wrong passwords also count toward the sign-in
// lockout. Every refusal keeps one cost-matched password operation.
func (s *userService) reauthenticateAccountChange(ctx context.Context, user *domain.User, currentPassword string) error {
	if currentPassword == "" {
		return domain.ErrReauthenticationRequired
	}
	if s.authenticationAttempts != nil {
		limit := s.authenticationRateLimits.Login
		window := time.Duration(limit.WindowSeconds) * time.Second
		for _, check := range []struct {
			bucket, subject string
			limit           int
			window          time.Duration
		}{
			{authenticationBucketPasswordIP, authenticationClientIP(ctx), limit.Requests, window},
			{authenticationBucketStepUpUser, user.Id, limit.Requests, window},
			{authenticationBucketStepUpUserHour, user.Id, stepUpRequestsPerHour, time.Hour},
		} {
			allowed, limitErr := s.allowAuthenticationAttempt(ctx, check.bucket, check.subject, check.limit, check.window)
			if limitErr != nil || !allowed {
				_ = s.verifyPassword(temporaryPasswordDummyHash, currentPassword)
				if limitErr != nil {
					return domain.ErrAuthenticationUnavailable
				}
				return domain.ErrRateLimited
			}
		}
	}
	stepUp := stepUpLockoutSubject(user.Id)
	if s.credentialGuard != nil {
		if guardErr := s.credentialGuard.Check(ctx, stepUp, ""); guardErr != nil {
			_ = s.verifyPassword(temporaryPasswordDummyHash, currentPassword)
			if errors.Is(guardErr, domain.ErrRateLimited) {
				return domain.ErrRateLimited
			}
			return domain.ErrAuthenticationUnavailable
		}
	}
	if user.Status != domain.UserStatusActive || !passwordCredentialEligible(user) || user.Password == "" {
		_ = s.verifyPassword(temporaryPasswordDummyHash, currentPassword)
		return domain.ErrReauthenticationFailed
	}
	email := normalizeIdentityEmail(user.Email)
	if !s.verifyPassword(user.Password, currentPassword) {
		if s.credentialGuard != nil {
			s.credentialGuard.Failure(ctx, stepUp, "")
			s.credentialGuard.Failure(ctx, email, authenticationClientIP(ctx))
		}
		return domain.ErrReauthenticationFailed
	}
	if s.credentialGuard != nil {
		s.credentialGuard.Success(ctx, stepUp)
		s.credentialGuard.Success(ctx, email)
	}
	return nil
}

// stepUpLockoutSubject keys the step-up lockout per account. It has no "@",
// so it never matches the e-mail key of a sign-in lockout.
func stepUpLockoutSubject(userID string) string { return "step-up:" + userID }

// stepUpRequestsPerHour bounds step-up attempts per account over an hour;
// the lockout above tightens it after repeated failures.
const stepUpRequestsPerHour = 20
