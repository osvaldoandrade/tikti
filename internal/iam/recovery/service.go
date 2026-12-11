package recovery

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Rate-limit buckets (namespaced away from the authentication buckets).
const (
	bucketRequestEmail = "iam:recovery:request-email"
	bucketRequestIP    = "iam:recovery:request-ip"
	bucketConfirmIP    = "iam:recovery:confirm-ip"
)

// Dependencies groups the collaborators; Sessions and Lockout are optional.
type Dependencies struct {
	Accounts      Accounts
	Principals    Principals
	Membership    TenantMembership
	Publisher     notify.Publisher
	Verifications VerificationStore
	Limiter       RateLimiter
	Sessions      SessionTerminator
	Lockout       LockoutReset
	Audit         audit.Sink
}

// Service implements the account recovery use cases.
type Service struct {
	deps   Dependencies
	policy Policy
	now    func() time.Time
}

// NewService validates dependencies and policy.
func NewService(deps Dependencies, policy Policy) (*Service, error) {
	if deps.Accounts == nil || deps.Principals == nil || deps.Membership == nil || deps.Publisher == nil || deps.Verifications == nil || deps.Limiter == nil {
		return nil, errors.New("recovery: accounts, principals, membership, publisher, verification store and limiter are required")
	}
	for _, link := range []string{policy.ResetURL, policy.VerifyEmailURL} {
		if !ValidActionURL(link) {
			return nil, errors.New("recovery: action URLs must be https (http only for localhost) without a fragment")
		}
	}
	if policy.RequestsPerEmail < 1 || policy.RequestsPerIP < 1 || policy.ConfirmsPerIP < 1 || policy.Window <= 0 {
		return nil, errors.New("recovery: rate limits must be positive")
	}
	if deps.Audit == nil {
		deps.Audit = audit.Discard
	}
	return &Service{deps: deps, policy: policy, now: time.Now}, nil
}

// ValidActionURL accepts https URLs without fragment or credentials; plain
// http only for localhost development.
func ValidActionURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return false
	}
	host := u.Hostname()
	return u.Scheme == "https" || u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1")
}

func (s *Service) allow(ctx context.Context, bucket, subject string, limit int) error {
	ok, err := s.deps.Limiter.AllowAuthenticationAttempt(ctx, bucket, subject, limit, s.policy.Window)
	if err != nil {
		return ErrUnavailable
	}
	if !ok {
		return ErrRateLimited
	}
	return nil
}

// RequestPasswordReset publishes a reset link when email belongs to an
// eligible account. The result never depends on whether it does.
func (s *Service) RequestPasswordReset(ctx context.Context, email, clientIP string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > 320 || !strings.Contains(email, "@") {
		return domain.ErrInvalidArgument
	}
	if err := s.allow(ctx, bucketRequestIP, clientIP, s.policy.RequestsPerIP); err != nil {
		return err
	}
	if err := s.allow(ctx, bucketRequestEmail, email, s.policy.RequestsPerEmail); err != nil {
		return err
	}
	user, err := s.deps.Accounts.FindRecoverableAccount(ctx, email)
	if err != nil || user == nil {
		// Same answer for unknown, suspended, federated and failed lookups.
		s.record(ctx, "recovery.reset_request", audit.OutcomeDenied, "", "", "", clientIP, "not_eligible")
		return nil
	}
	s.sendCode(ctx, user, PurposePasswordReset, notify.TypePasswordResetRequested, s.policy.ResetURL, user.Id, clientIP)
	return nil
}

// AdminRequestPasswordReset sends a reset link to a member of tenantID.
func (s *Service) AdminRequestPasswordReset(ctx context.Context, tenantID, userID, actor string) error {
	user, err := s.deps.Accounts.FindAccountByID(ctx, userID)
	if err != nil {
		return ErrUnavailable
	}
	if user == nil || user.Status != domain.UserStatusActive || !(user.AuthSource == "" || user.AuthSource == domain.AuthSourcePassword) {
		return ErrNotFound
	}
	member, err := s.deps.Membership.HasTenantAccess(ctx, user.Id, tenantID)
	if err != nil {
		return ErrUnavailable
	}
	if !member {
		return ErrNotFound
	}
	if !s.sendCode(ctx, user, PurposePasswordReset, notify.TypePasswordResetRequested, s.policy.ResetURL, actor, "") {
		return ErrUnavailable
	}
	return nil
}

// ConfirmPasswordReset redeems a reset code and sets the new password.
func (s *Service) ConfirmPasswordReset(ctx context.Context, code, newPassword, clientIP string) error {
	if strings.TrimSpace(code) == "" || newPassword == "" {
		return domain.ErrInvalidArgument
	}
	if err := s.allow(ctx, bucketConfirmIP, clientIP, s.policy.ConfirmsPerIP); err != nil {
		return err
	}
	user, err := s.deps.Accounts.ConsumeAccountCode(ctx, code, PurposePasswordReset)
	if err != nil {
		s.record(ctx, "recovery.reset_confirm", audit.OutcomeDenied, "", "", "", clientIP, "invalid_code")
		return ErrInvalidCode
	}
	updated, err := s.deps.Accounts.SetRecoveredPassword(ctx, user, newPassword)
	if err != nil {
		// The code is spent; a policy rejection needs a new request.
		s.record(ctx, "recovery.reset_confirm", audit.OutcomeDenied, user.Id, user.Id, homeTenant(user), clientIP, "password_rejected")
		return err
	}
	if s.deps.Sessions != nil {
		_ = s.deps.Sessions.EndAllSessions(ctx, updated.Id, updated.Id)
	}
	if s.deps.Lockout != nil {
		s.deps.Lockout.Success(ctx, updated.Email)
	}
	s.publish(ctx, notify.Event{Type: notify.TypePasswordChanged, TenantID: homeTenant(updated), UserID: updated.Id, Email: updated.Email})
	s.record(ctx, "recovery.reset_confirm", audit.OutcomeSuccess, updated.Id, updated.Id, homeTenant(updated), clientIP, "")
	return nil
}

// RequestEmailVerification publishes a verification link for the caller's
// current e-mail. It is a no-op when that address is already verified.
func (s *Service) RequestEmailVerification(ctx context.Context, idToken, clientIP string) error {
	user, err := s.principal(ctx, idToken)
	if err != nil {
		return err
	}
	if err := s.allow(ctx, bucketRequestEmail, user.Email, s.policy.RequestsPerEmail); err != nil {
		return err
	}
	if current, err := s.deps.Verifications.Get(ctx, user.Id); err == nil && current != nil && current.Email == user.Email {
		return nil
	}
	if !s.sendCode(ctx, user, PurposeVerifyEmail, notify.TypeEmailVerificationRequested, s.policy.VerifyEmailURL, user.Id, clientIP) {
		return ErrUnavailable
	}
	return nil
}

// ConfirmEmailVerification redeems a verification code.
func (s *Service) ConfirmEmailVerification(ctx context.Context, code, clientIP string) error {
	if strings.TrimSpace(code) == "" {
		return domain.ErrInvalidArgument
	}
	if err := s.allow(ctx, bucketConfirmIP, clientIP, s.policy.ConfirmsPerIP); err != nil {
		return err
	}
	user, err := s.deps.Accounts.ConsumeAccountCode(ctx, code, PurposeVerifyEmail)
	if err != nil {
		return ErrInvalidCode
	}
	if err := s.deps.Verifications.Put(ctx, user.Id, Verification{Email: user.Email, VerifiedAt: s.now().UTC()}); err != nil {
		return ErrUnavailable
	}
	s.record(ctx, "recovery.email_verified", audit.OutcomeSuccess, user.Id, user.Id, homeTenant(user), clientIP, "")
	return nil
}

// EmailVerificationStatus reports whether the caller's current e-mail is
// verified. A verification of a previous address does not count.
func (s *Service) EmailVerificationStatus(ctx context.Context, idToken string) (*VerificationStatus, error) {
	user, err := s.principal(ctx, idToken)
	if err != nil {
		return nil, err
	}
	return s.Status(ctx, user)
}

// Status is the verification state of user's current e-mail; other features
// (federated account linking) use it as their proof of e-mail control.
func (s *Service) Status(ctx context.Context, user *domain.User) (*VerificationStatus, error) {
	current, err := s.deps.Verifications.Get(ctx, user.Id)
	if err != nil {
		return nil, ErrUnavailable
	}
	status := &VerificationStatus{Email: user.Email}
	if current != nil && current.Email == user.Email {
		at := current.VerifiedAt
		status.Verified, status.VerifiedAt = true, &at
	}
	return status, nil
}

func (s *Service) principal(ctx context.Context, idToken string) (*domain.User, error) {
	if strings.TrimSpace(idToken) == "" {
		return nil, ErrUnauthenticated
	}
	user, err := s.deps.Principals.FromIDToken(ctx, idToken)
	if err != nil || user == nil {
		return nil, ErrUnauthenticated
	}
	return user, nil
}

// sendCode issues a code and publishes its link. It reports success; the
// public request routes ignore the result to stay enumeration-safe.
func (s *Service) sendCode(ctx context.Context, user *domain.User, purpose, eventType, link, actor, clientIP string) bool {
	code, expiresAt, err := s.deps.Accounts.IssueAccountCode(ctx, user, purpose)
	if err != nil {
		s.record(ctx, eventType, audit.OutcomeError, actor, user.Id, homeTenant(user), clientIP, "code_unavailable")
		return false
	}
	event := notify.Event{
		Type: eventType, TenantID: homeTenant(user), UserID: user.Id, Email: user.Email,
		ActionURL: link + "#code=" + url.QueryEscape(code), ExpiresAt: expiresAt.UTC(),
	}
	if !s.publish(ctx, event) {
		return false
	}
	s.record(ctx, eventType, audit.OutcomeSuccess, actor, user.Id, homeTenant(user), clientIP, "")
	return true
}

func (s *Service) publish(ctx context.Context, event notify.Event) bool {
	event.EventID = uuid.NewString()
	event.OccurredAt = s.now().UTC()
	if err := s.deps.Publisher.Publish(ctx, event); err != nil {
		// Never log or audit the event body: it may carry a code.
		s.record(ctx, "notification.publish", audit.OutcomeError, "", event.UserID, event.TenantID, "", event.Type)
		return false
	}
	return true
}

func (s *Service) record(ctx context.Context, action, outcome, actor, target, tenantID, clientIP, reason string) {
	event := audit.Event{Time: s.now().UTC(), Action: action, Outcome: outcome, Actor: actor, Target: target, TenantID: tenantID, SourceIP: clientIP}
	if outcome != audit.OutcomeSuccess {
		event.Reason = reason
	}
	_ = s.deps.Audit.Record(ctx, event)
}

func homeTenant(user *domain.User) string {
	if user == nil || user.CompanyId == nil {
		return ""
	}
	return strings.TrimSpace(*user.CompanyId)
}
