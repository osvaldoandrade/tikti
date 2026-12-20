package recovery

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Rate-limit buckets (namespaced away from the authentication buckets). Each
// request flow has its own per-address bucket, so exhausting one (a stranger
// asking for resets) cannot block the other (the owner verifying an e-mail).
const (
	bucketResetEmail     = "iam:recovery:reset-email"
	bucketVerifyEmail    = "iam:recovery:verify-email"
	bucketRequestIP      = "iam:recovery:request-ip"
	bucketResetConfirmIP = "iam:recovery:reset-confirm-ip"
	bucketVerifyConfirm  = "iam:recovery:verify-confirm-ip"
	bucketConfirmAccount = "iam:recovery:confirm-account"
	bucketAdminTarget    = "iam:recovery:admin-target"
	bucketAdminActor     = "iam:recovery:admin-actor"
)

// afterWriteTimeout bounds the steps that follow a committed password
// change; they no longer follow the client's request context.
const afterWriteTimeout = 15 * time.Second

// Dependencies groups the collaborators; Sessions, Lockout, Revoker,
// Metrics and Background are optional.
type Dependencies struct {
	Accounts      Accounts
	Principals    Principals
	Membership    TenantMembership
	Publisher     notify.Publisher
	Verifications VerificationStore
	Limiter       RateLimiter
	Sessions      SessionTerminator
	Lockout       LockoutReset
	Revoker       CredentialRevoker
	Metrics       Metrics
	Audit         audit.Sink
	// Background is the lifetime of the delivery workers.
	Background context.Context
}

// Service implements the account recovery use cases.
type Service struct {
	deps     Dependencies
	policy   Policy
	now      func() time.Time
	delivery *dispatcher
}

type noMetrics struct{}

func (noMetrics) Count(string, string) {}

// NewService validates dependencies and policy and starts the delivery
// workers.
func NewService(deps Dependencies, policy Policy) (*Service, error) {
	if deps.Accounts == nil || deps.Principals == nil || deps.Membership == nil || deps.Publisher == nil || deps.Verifications == nil || deps.Limiter == nil {
		return nil, errors.New("recovery: accounts, principals, membership, publisher, verification store and limiter are required")
	}
	for _, link := range []string{policy.ResetURL, policy.VerifyEmailURL} {
		if !ValidActionURL(link) {
			return nil, errors.New("recovery: action URLs must be https (http only for localhost) without a fragment")
		}
	}
	if policy.AdminRequestsPerTarget == 0 {
		policy.AdminRequestsPerTarget = 3
	}
	if policy.AdminRequestsPerActor == 0 {
		policy.AdminRequestsPerActor = 60
	}
	if policy.Workers == 0 {
		policy.Workers = 4
	}
	if policy.Queue == 0 {
		policy.Queue = 256
	}
	if policy.ConfirmsPerAccount == 0 {
		policy.ConfirmsPerAccount = 10
	}
	if policy.RequestsPerEmail < 1 || policy.RequestsPerIP < 1 || policy.ConfirmsPerIP < 1 || policy.ConfirmsPerAccount < 1 || policy.AdminRequestsPerTarget < 1 ||
		policy.AdminRequestsPerActor < 1 || policy.Window <= 0 || policy.Workers < 1 || policy.Queue < 1 {
		return nil, errors.New("recovery: rate limits and delivery workers must be positive")
	}
	if deps.Audit == nil {
		deps.Audit = audit.Discard
	}
	if deps.Metrics == nil {
		deps.Metrics = noMetrics{}
	}
	if deps.Background == nil {
		deps.Background = context.Background()
	}
	return &Service{deps: deps, policy: policy, now: time.Now, delivery: newDispatcher(deps.Background, policy.Workers, policy.Queue)}, nil
}

// Drain waits until every accepted background delivery has run.
func (s *Service) Drain() { s.delivery.wait() }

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

// clientBucket groups IPv6 clients by /64, the usual allocation to one host,
// so a single machine cannot mint unlimited per-IP buckets.
func clientBucket(raw string) string {
	raw = strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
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

// RequestPasswordReset answers the same way, in the same time, whether or
// not email belongs to an eligible account: after the rate limits, the
// lookup and delivery run in the background.
func (s *Service) RequestPasswordReset(ctx context.Context, email, clientIP string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > 320 || !strings.Contains(email, "@") {
		return domain.ErrInvalidArgument
	}
	if err := s.allow(ctx, bucketRequestIP, clientBucket(clientIP), s.policy.RequestsPerIP); err != nil {
		return err
	}
	if err := s.allow(ctx, bucketResetEmail, email, s.policy.RequestsPerEmail); err != nil {
		return err
	}
	if !s.delivery.submit(func(ctx context.Context) { s.deliverReset(ctx, email, clientIP) }) {
		s.deps.Metrics.Count(FlowResetRequest, OutcomeDropped)
	}
	return nil
}

// deliverReset runs off the request path. Unknown, suspended and federated
// addresses leave no audit record (anonymous traffic must not rotate the
// audit trail) and no metric: a metric split by eligibility would reveal
// which addresses have accounts. Delivery failures are audited.
func (s *Service) deliverReset(ctx context.Context, email, clientIP string) {
	user, err := s.deps.Accounts.FindRecoverableAccount(ctx, email)
	if err != nil || user == nil {
		return
	}
	s.sendCode(ctx, user, PurposePasswordReset, notify.TypePasswordResetRequested, s.policy.ResetURL, "", homeTenant(user), clientIP)
}

// AdminRequestPasswordReset sends a reset link to a member of tenantID. The
// administrator never sees the code; the audit records the acting tenant.
func (s *Service) AdminRequestPasswordReset(ctx context.Context, tenantID, userID, actor string) error {
	if err := s.allow(ctx, bucketAdminActor, actor, s.policy.AdminRequestsPerActor); err != nil {
		return err
	}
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
	// Per acting tenant, so one tenant cannot exhaust another's budget for a
	// shared account.
	if err := s.allow(ctx, bucketAdminTarget, tenantID+"|"+user.Id, s.policy.AdminRequestsPerTarget); err != nil {
		return err
	}
	if !s.sendCode(ctx, user, PurposePasswordReset, notify.TypePasswordResetRequested, s.policy.ResetURL, actor, tenantID, "") {
		return ErrUnavailable
	}
	return nil
}

// ConfirmPasswordReset redeems a reset code and sets the new password. The
// password is checked before the code is spent, so a rejected password does
// not burn the link; after AccountCodeMaxRejections refusals the code dies,
// so a code holder cannot use the policy answers as a password oracle.
func (s *Service) ConfirmPasswordReset(ctx context.Context, code, newPassword, clientIP string) error {
	if strings.TrimSpace(code) == "" || newPassword == "" {
		return domain.ErrInvalidArgument
	}
	if err := s.allow(ctx, bucketResetConfirmIP, clientBucket(clientIP), s.policy.ConfirmsPerIP); err != nil {
		return err
	}
	holder, err := s.deps.Accounts.PeekAccountCode(ctx, code, PurposePasswordReset)
	if errors.Is(err, domain.ErrAuthenticationUnavailable) {
		return ErrUnavailable
	}
	if err != nil || holder == nil {
		s.deps.Metrics.Count(FlowResetConfirm, OutcomeInvalidCode)
		return ErrInvalidCode
	}
	if err := s.allow(ctx, bucketConfirmAccount, holder.Id, s.policy.ConfirmsPerAccount); err != nil {
		return err
	}
	if err := s.deps.Accounts.CheckRecoveredPassword(ctx, holder, newPassword); err != nil {
		_ = s.deps.Accounts.RejectAccountCode(ctx, code, PurposePasswordReset)
		s.record(ctx, "recovery.reset_confirm", audit.OutcomeDenied, holder.Id, holder.Id, homeTenant(holder), clientIP, "password_rejected")
		return err
	}
	user, err := s.deps.Accounts.ConsumeAccountCode(ctx, code, PurposePasswordReset)
	if err != nil || user == nil || user.Id != holder.Id {
		s.deps.Metrics.Count(FlowResetConfirm, OutcomeInvalidCode)
		return ErrInvalidCode
	}
	// The code is spent: finish even if the client goes away, so the
	// notification, the audit and the revocations are never skipped.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterWriteTimeout)
	defer cancel()
	if s.deps.Revoker != nil {
		// Before the new password exists, so nothing linked by whoever had
		// the account can sign in with it.
		if _, err := s.deps.Revoker.RevokeAfterRecovery(ctx, user.Id); err != nil {
			s.record(ctx, "recovery.revoke_credentials", audit.OutcomeError, user.Id, user.Id, homeTenant(user), clientIP, "unavailable")
		}
	}
	updated, err := s.deps.Accounts.SetRecoveredPassword(ctx, user, newPassword)
	if err != nil {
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
// Federated principals are refused: their IdP owns their e-mail.
func (s *Service) RequestEmailVerification(ctx context.Context, idToken, clientIP string) error {
	user, err := s.principal(ctx, idToken)
	if err != nil {
		return err
	}
	if !(user.AuthSource == "" || user.AuthSource == domain.AuthSourcePassword) {
		return ErrNotEligible
	}
	if err := s.allow(ctx, bucketRequestIP, clientBucket(clientIP), s.policy.RequestsPerIP); err != nil {
		return err
	}
	if err := s.allow(ctx, bucketVerifyEmail, user.Email, s.policy.RequestsPerEmail); err != nil {
		return err
	}
	if current, err := s.deps.Verifications.Get(ctx, user.Id); err == nil && current != nil && current.Email == user.Email {
		return nil
	}
	if !s.sendCode(ctx, user, PurposeVerifyEmail, notify.TypeEmailVerificationRequested, s.policy.VerifyEmailURL, user.Id, homeTenant(user), clientIP) {
		return ErrUnavailable
	}
	return nil
}

// ConfirmEmailVerification redeems a verification code.
func (s *Service) ConfirmEmailVerification(ctx context.Context, code, clientIP string) error {
	if strings.TrimSpace(code) == "" {
		return domain.ErrInvalidArgument
	}
	if err := s.allow(ctx, bucketVerifyConfirm, clientBucket(clientIP), s.policy.ConfirmsPerIP); err != nil {
		return err
	}
	user, err := s.deps.Accounts.ConsumeAccountCode(ctx, code, PurposeVerifyEmail)
	if err != nil {
		s.deps.Metrics.Count(FlowVerifyConfirm, OutcomeInvalidCode)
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

// sendCode issues a code and publishes its link on behalf of tenantID. It
// reports success; the public request route ignores it to stay
// enumeration-safe.
func (s *Service) sendCode(ctx context.Context, user *domain.User, purpose, eventType, link, actor, tenantID, clientIP string) bool {
	code, expiresAt, err := s.deps.Accounts.IssueAccountCode(ctx, user, purpose)
	if err != nil {
		s.record(ctx, eventType, audit.OutcomeError, actor, user.Id, tenantID, clientIP, "code_unavailable")
		return false
	}
	event := notify.Event{
		Type: eventType, TenantID: tenantID, UserID: user.Id, Email: user.Email,
		ActionURL: link + "#code=" + url.QueryEscape(code), ExpiresAt: expiresAt.UTC(),
	}
	if !s.publish(ctx, event) {
		return false
	}
	s.record(ctx, eventType, audit.OutcomeSuccess, actor, user.Id, tenantID, clientIP, "")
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
