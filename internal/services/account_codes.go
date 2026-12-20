package services

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Account code purposes (docs/iam/10-account-recovery.md). AccountCodeRecovery
// is deliberately not PASSWORD_RESET: the tenant OOB orchestrator route returns
// PASSWORD_RESET codes to its caller, and those must never reset a password.
const (
	AccountCodeRecovery    = repository.OOBRequestAccountRecovery
	AccountCodeVerifyEmail = repository.OOBRequestVerifyEmail
)

// accountCodeTTL mirrors the repository's fixed OOB lifetime.
const accountCodeTTL = 15 * time.Minute

// AccountCodes is the narrow port account recovery uses (ISP: it does not
// widen UserService). *userService implements it.
type AccountCodes interface {
	// FindRecoverableAccount returns the active password account for email,
	// or (nil, nil) when there is none, so callers can stay enumeration-safe.
	FindRecoverableAccount(ctx context.Context, email string) (*domain.User, error)
	// FindAccountByID returns the account or (nil, nil).
	FindAccountByID(ctx context.Context, userID string) (*domain.User, error)
	// IssueAccountCode stores a single-use code bound to the account's
	// current tokenVersion.
	IssueAccountCode(ctx context.Context, user *domain.User, purpose string) (string, time.Time, error)
	// PeekAccountCode resolves a live code to its account without spending
	// it, so the rest of a request can be validated first.
	PeekAccountCode(ctx context.Context, code, purpose string) (*domain.User, error)
	// ConsumeAccountCode redeems a code; any later revocation voids it.
	ConsumeAccountCode(ctx context.Context, code, purpose string) (*domain.User, error)
	// CheckRecoveredPassword applies the password rules without storing.
	CheckRecoveredPassword(ctx context.Context, user *domain.User, newPassword string) error
	// SetRecoveredPassword applies the password rules, stores the new
	// verifier and bumps tokenVersion (killing every token and code).
	SetRecoveredPassword(ctx context.Context, user *domain.User, newPassword string) (*domain.User, error)
}

func validAccountCodePurpose(purpose string) bool {
	return purpose == AccountCodeRecovery || purpose == AccountCodeVerifyEmail
}

// FindRecoverableAccount implements AccountCodes.
func (s *userService) FindRecoverableAccount(ctx context.Context, email string) (*domain.User, error) {
	email = normalizeIdentityEmail(email)
	if email == "" {
		return nil, nil
	}
	u, err := s.repo.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		return nil, domain.ErrAuthenticationUnavailable
	}
	if u == nil || u.Status != domain.UserStatusActive || !passwordCredentialEligible(u) {
		return nil, nil
	}
	return u, nil
}

// FindAccountByID implements AccountCodes.
func (s *userService) FindAccountByID(ctx context.Context, userID string) (*domain.User, error) {
	byID, ok := s.repo.(repository.UserIDRepository)
	if !ok || strings.TrimSpace(userID) == "" {
		return nil, nil
	}
	u, err := byID.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		return nil, domain.ErrAuthenticationUnavailable
	}
	return u, nil
}

// IssueAccountCode implements AccountCodes. Account codes exist only on
// subject-bound repositories, which tie them to the account generation.
func (s *userService) IssueAccountCode(ctx context.Context, user *domain.User, purpose string) (string, time.Time, error) {
	if user == nil || !validAccountCodePurpose(purpose) {
		return "", time.Time{}, domain.ErrInvalidArgument
	}
	if _, bound := s.repo.(repository.SubjectBoundOOBRepository); !bound {
		return "", time.Time{}, domain.ErrAuthenticationUnavailable
	}
	code := uuid.NewString()
	if err := s.saveAccountOOB(ctx, code, user, purpose); err != nil {
		return "", time.Time{}, err
	}
	return code, time.Now().Add(accountCodeTTL), nil
}

// PeekAccountCode implements AccountCodes.
func (s *userService) PeekAccountCode(ctx context.Context, code, purpose string) (*domain.User, error) {
	code = strings.TrimSpace(code)
	if code == "" || !validAccountCodePurpose(purpose) {
		return nil, domain.ErrInvalidOob
	}
	u, err := s.peekAccountOOB(ctx, code, purpose)
	if errors.Is(err, domain.ErrAuthenticationUnavailable) {
		return nil, err
	}
	if err != nil || u == nil {
		return nil, domain.ErrInvalidOob
	}
	return u, nil
}

// ConsumeAccountCode implements AccountCodes.
func (s *userService) ConsumeAccountCode(ctx context.Context, code, purpose string) (*domain.User, error) {
	code = strings.TrimSpace(code)
	if code == "" || !validAccountCodePurpose(purpose) {
		return nil, domain.ErrInvalidOob
	}
	u, err := s.consumeAccountOOB(ctx, code, purpose)
	if err != nil || u == nil {
		return nil, domain.ErrInvalidOob
	}
	return u, nil
}

// CheckRecoveredPassword implements AccountCodes.
func (s *userService) CheckRecoveredPassword(ctx context.Context, u *domain.User, newPassword string) error {
	if u == nil || !passwordCredentialEligible(u) {
		return domain.ErrNotFound
	}
	if err := checkNewPasswordShape(newPassword); err != nil {
		return err
	}
	return validatePassword(ctx, s.passwordPolicy, PasswordSubject{UserID: u.Id, Email: u.Email, CurrentHash: u.Password}, newPassword)
}

// SetRecoveredPassword implements AccountCodes.
func (s *userService) SetRecoveredPassword(ctx context.Context, u *domain.User, newPassword string) (*domain.User, error) {
	if err := s.CheckRecoveredPassword(ctx, u, newPassword); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, domain.ErrInvalidArgument
	}
	previousHash := u.Password
	updated := *u
	updated.Password = string(hash)
	updated.PasswordChangeRequired = false
	updated.TokenVersion++
	if err := s.repo.UpdateUser(ctx, &updated); err != nil {
		return nil, err
	}
	if s.passwordPolicy != nil && previousHash != "" {
		s.passwordPolicy.Replaced(ctx, u.Id, previousHash)
	}
	return &updated, nil
}
