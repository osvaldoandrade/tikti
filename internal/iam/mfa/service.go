package mfa

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	maxChallengeAttempts = 5
	recoveryCodeCount    = 10
	recoveryCodeLength   = 10
	rateBucket           = "mfa:verify"
	rateRequests         = 10
	rateWindow           = 5 * time.Minute
)

// Policy configures the service.
type Policy struct {
	Issuer            string
	RequiredForAdmins bool
	ChallengeTTL      time.Duration
}

// Service implements the MFA use cases.
type Service struct {
	store      Store
	challenges ChallengeStore
	sealer     *Sealer
	sessions   SessionIssuer
	users      UserDirectory
	limiter    RateLimiter
	audit      audit.Sink
	policy     Policy
	now        func() time.Time
	random     io.Reader
	webauthn   *webauthnFactor
}

// Option customizes a Service.
type Option func(*Service)

// WithClock overrides the time source.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// NewService wires the use cases.
func NewService(store Store, challenges ChallengeStore, sealer *Sealer, sessions SessionIssuer, users UserDirectory, limiter RateLimiter, sink audit.Sink, policy Policy, options ...Option) (*Service, error) {
	if store == nil || challenges == nil || sealer == nil || sessions == nil || users == nil {
		return nil, errors.New("mfa: store, challenges, sealer, sessions and users are required")
	}
	if policy.ChallengeTTL <= 0 {
		policy.ChallengeTTL = 5 * time.Minute
	}
	if policy.Issuer == "" {
		policy.Issuer = "Tikti"
	}
	if sink == nil {
		sink = audit.Discard
	}
	s := &Service{store: store, challenges: challenges, sealer: sealer, sessions: sessions, users: users, limiter: limiter, audit: sink, policy: policy, now: time.Now, random: rand.Reader}
	for _, option := range options {
		option(s)
	}
	return s, nil
}

func (s *Service) requiredFor(user *domain.User) bool {
	return s.policy.RequiredForAdmins && user != nil && user.Role == domain.RoleAdmin
}

// BeginSignIn implements services.MFAGate for a password first factor.
func (s *Service) BeginSignIn(ctx context.Context, user *domain.User) (*domain.MFAChallengeError, error) {
	return s.BeginSignInAfter(ctx, user, nil)
}

// BeginSignInAfter is BeginSignIn after another first factor: the session
// that completes the challenge carries firstFactor in its amr instead of
// "pwd" (federated sign-in of a linked account, docs/iam/11-social-login.md).
func (s *Service) BeginSignInAfter(ctx context.Context, user *domain.User, firstFactor []string) (*domain.MFAChallengeError, error) {
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil {
		return nil, err
	}
	switch {
	case enrollment.Enrolled():
		id, err := s.newChallenge(ctx, PurposeSignIn, user, firstFactor)
		if err != nil {
			return nil, err
		}
		methods := s.methods(enrollment)
		return &domain.MFAChallengeError{Kind: domain.MFAChallengeRequired, Credential: id, Methods: methods}, nil
	case s.requiredFor(user):
		id, err := s.newChallenge(ctx, PurposeEnroll, user, firstFactor)
		if err != nil {
			return nil, err
		}
		return &domain.MFAChallengeError{Kind: domain.MFAChallengeEnrollmentRequired, Credential: id, Methods: []string{MethodTOTP}}, nil
	}
	return nil, nil
}

func (s *Service) newChallenge(ctx context.Context, purpose string, user *domain.User, firstFactor []string) (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return "", ErrUnavailable
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	challenge := &Challenge{ID: id, Purpose: purpose, UserID: user.Id, TokenVersion: user.TokenVersion, ExpiresAt: s.now().Add(s.policy.ChallengeTTL),
		FirstFactor: slices.Clone(firstFactor)}
	if err := s.challenges.Create(ctx, challenge, s.policy.ChallengeTTL); err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

func (s *Service) loadChallenge(ctx context.Context, id, purpose string) (*Challenge, error) {
	if strings.TrimSpace(id) == "" {
		return nil, ErrInvalidChallenge
	}
	challenge, err := s.challenges.Get(ctx, id)
	if err != nil || challenge == nil || challenge.Purpose != purpose || !s.now().Before(challenge.ExpiresAt) || challenge.Attempts >= maxChallengeAttempts {
		return nil, ErrInvalidChallenge
	}
	return challenge, nil
}

func (s *Service) throttle(ctx context.Context, userID string) error {
	if s.limiter == nil {
		return nil
	}
	allowed, err := s.limiter.AllowAuthenticationAttempt(ctx, rateBucket, userID, rateRequests, rateWindow)
	if err != nil {
		return ErrUnavailable
	}
	if !allowed {
		return ErrRateLimited
	}
	return nil
}

// Finalize verifies the second factor of a sign-in challenge.
func (s *Service) Finalize(ctx context.Context, challengeID, method, code string) (*domain.SignInResp, error) {
	challenge, err := s.loadChallenge(ctx, challengeID, PurposeSignIn)
	if err != nil {
		return nil, err
	}
	if err := s.throttle(ctx, challenge.UserID); err != nil {
		return nil, err
	}
	var amr []string
	if method == MethodWebAuthn {
		amr, err = s.verifyWebAuthn(ctx, challengeID, challenge.UserID, code)
	} else {
		amr, err = s.verifyFactor(ctx, challenge.UserID, method, code)
	}
	if err != nil {
		if errors.Is(err, ErrInvalidCode) {
			if attempts, recordErr := s.challenges.RecordFailure(ctx, challengeID); recordErr == nil && attempts >= maxChallengeAttempts {
				_, _ = s.challenges.Consume(ctx, challengeID)
			}
			s.record(ctx, "mfa.verify", audit.OutcomeDenied, challenge.UserID, "invalid_code")
		}
		return nil, err
	}
	consumed, err := s.challenges.Consume(ctx, challengeID)
	if err != nil || !consumed {
		return nil, ErrInvalidChallenge
	}
	session, err := s.sessions.IssueMFASession(ctx, challenge.UserID, challenge.TokenVersion, withFirstFactor(amr, challenge.FirstFactor))
	if err != nil {
		return nil, err
	}
	s.record(ctx, "mfa.verify", audit.OutcomeSuccess, challenge.UserID, method)
	return session, nil
}

// verifyFactor checks a TOTP or recovery code against an active enrollment
// and persists replay state atomically.
func (s *Service) verifyFactor(ctx context.Context, userID, method, code string) ([]string, error) {
	enrollment, err := s.store.Get(ctx, userID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !enrollment.Enrolled() {
		return nil, ErrNotEnrolled
	}
	switch method {
	case MethodTOTP, "":
		if !enrollment.Activated {
			return nil, ErrInvalidCode
		}
		if err := s.acceptTOTP(ctx, enrollment, code); err != nil {
			return nil, err
		}
		return slices.Clone(amrTOTP), nil
	case MethodRecoveryCode:
		hash := s.sealer.HashRecoveryCode(userID, normalizeRecoveryCode(code))
		index := slices.IndexFunc(enrollment.RecoveryCodes, func(stored []byte) bool { return constantTimeEqual(stored, hash) })
		if index < 0 {
			return nil, ErrInvalidCode
		}
		enrollment.RecoveryCodes = slices.Delete(enrollment.RecoveryCodes, index, index+1)
		enrollment.UpdatedAt = s.now().UTC()
		if err := s.store.Save(ctx, enrollment); err != nil {
			return nil, ErrInvalidCode // lost a race with another use of the same code
		}
		return slices.Clone(amrRecovery), nil
	}
	return nil, ErrInvalidCode
}

func (s *Service) acceptTOTP(ctx context.Context, enrollment *Enrollment, code string) error {
	secret, err := s.sealer.Open(enrollment.UserID, enrollment.TOTPSealed)
	if err != nil {
		return ErrUnavailable
	}
	matched := matchTOTP(secret, code, s.now())
	if matched < 0 || matched <= enrollment.LastStep {
		return ErrInvalidCode
	}
	enrollment.LastStep = matched
	enrollment.UpdatedAt = s.now().UTC()
	if err := s.store.Save(ctx, enrollment); err != nil {
		// A concurrent request consumed this or a later step first.
		return ErrInvalidCode
	}
	return nil
}

// Status returns the self-service view.
func (s *Service) Status(ctx context.Context, user *domain.User) (*Status, error) {
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil {
		return nil, ErrUnavailable
	}
	status := &Status{Methods: []string{}, Required: s.requiredFor(user)}
	if enrollment.Enrolled() {
		status.Enrolled = true
		status.Methods = s.methods(enrollment)
		status.RecoveryCodesRemaining = len(enrollment.RecoveryCodes)
		status.Authenticators = authenticatorViews(enrollment)
	}
	return status, nil
}

// StartEnrollment creates (or replaces) a pending TOTP secret.
func (s *Service) StartEnrollment(ctx context.Context, user *domain.User) (*EnrollmentStart, error) {
	existing, err := s.store.Get(ctx, user.Id)
	if err != nil {
		return nil, ErrUnavailable
	}
	if existing != nil && existing.Activated {
		return nil, ErrAlreadyEnrolled
	}
	secret := make([]byte, totpSecretSize)
	if _, err := io.ReadFull(s.random, secret); err != nil {
		return nil, ErrUnavailable
	}
	sealed, err := s.sealer.Seal(user.Id, secret)
	if err != nil {
		return nil, ErrUnavailable
	}
	enrollment := &Enrollment{UserID: user.Id}
	if existing != nil {
		enrollment = existing // keep WebAuthn credentials and recovery codes
	}
	enrollment.TOTPSealed, enrollment.Activated, enrollment.UpdatedAt = sealed, false, s.now().UTC()
	if err := s.store.Save(ctx, enrollment); err != nil {
		return nil, err
	}
	return &EnrollmentStart{Secret: base32NoPad.EncodeToString(secret), ProvisioningURI: provisioningURI(s.policy.Issuer, user.Email, secret)}, nil
}

// Activate confirms a pending TOTP secret and returns fresh recovery codes.
func (s *Service) Activate(ctx context.Context, user *domain.User, code string) ([]string, error) {
	if err := s.throttle(ctx, user.Id); err != nil {
		return nil, err
	}
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil {
		return nil, ErrUnavailable
	}
	if enrollment == nil {
		return nil, ErrNotEnrolled
	}
	if enrollment.Activated {
		return nil, ErrAlreadyEnrolled
	}
	secret, err := s.sealer.Open(user.Id, enrollment.TOTPSealed)
	if err != nil {
		return nil, ErrUnavailable
	}
	matched := matchTOTP(secret, code, s.now())
	if matched < 0 {
		return nil, ErrInvalidCode
	}
	var codes []string
	if len(enrollment.RecoveryCodes) == 0 {
		var hashes [][]byte
		if codes, hashes, err = s.newRecoveryCodes(user.Id); err != nil {
			return nil, err
		}
		enrollment.RecoveryCodes = hashes
	}
	enrollment.Activated = true
	enrollment.LastStep = matched
	enrollment.UpdatedAt = s.now().UTC()
	if err := s.store.Save(ctx, enrollment); err != nil {
		return nil, err
	}
	s.record(ctx, "mfa.enroll", audit.OutcomeSuccess, user.Id, MethodTOTP)
	return codes, nil
}

// EnrollmentTicketUser resolves the user behind a forced-enrolment ticket.
func (s *Service) EnrollmentTicketUser(ctx context.Context, ticket string) (*domain.User, *Challenge, error) {
	challenge, err := s.loadChallenge(ctx, ticket, PurposeEnroll)
	if err != nil {
		return nil, nil, err
	}
	user, err := s.users.FindByID(ctx, challenge.UserID)
	if err != nil || user == nil || user.TokenVersion != challenge.TokenVersion || user.Status != domain.UserStatusActive {
		return nil, nil, ErrInvalidChallenge
	}
	return user, challenge, nil
}

// ActivateWithTicket completes forced enrolment and signs the user in.
func (s *Service) ActivateWithTicket(ctx context.Context, ticket, code string) ([]string, *domain.SignInResp, error) {
	user, challenge, err := s.EnrollmentTicketUser(ctx, ticket)
	if err != nil {
		return nil, nil, err
	}
	codes, err := s.Activate(ctx, user, code)
	if err != nil {
		if errors.Is(err, ErrInvalidCode) {
			if attempts, recordErr := s.challenges.RecordFailure(ctx, ticket); recordErr == nil && attempts >= maxChallengeAttempts {
				_, _ = s.challenges.Consume(ctx, ticket)
			}
		}
		return nil, nil, err
	}
	if consumed, consumeErr := s.challenges.Consume(ctx, ticket); consumeErr != nil || !consumed {
		return nil, nil, ErrInvalidChallenge
	}
	session, err := s.sessions.IssueMFASession(ctx, user.Id, challenge.TokenVersion, withFirstFactor(amrTOTP, challenge.FirstFactor))
	if err != nil {
		return nil, nil, err
	}
	return codes, session, nil
}

// RegenerateRecoveryCodes replaces every recovery code after a TOTP check.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, user *domain.User, totpCode string) ([]string, error) {
	if err := s.throttle(ctx, user.Id); err != nil {
		return nil, err
	}
	if _, err := s.verifyFactor(ctx, user.Id, MethodTOTP, totpCode); err != nil {
		return nil, err
	}
	enrollment, err := s.store.Get(ctx, user.Id)
	if err != nil || enrollment == nil {
		return nil, ErrUnavailable
	}
	codes, hashes, err := s.newRecoveryCodes(user.Id)
	if err != nil {
		return nil, err
	}
	enrollment.RecoveryCodes = hashes
	enrollment.UpdatedAt = s.now().UTC()
	if err := s.store.Save(ctx, enrollment); err != nil {
		return nil, err
	}
	s.record(ctx, "mfa.recovery_codes.regenerate", audit.OutcomeSuccess, user.Id, "")
	return codes, nil
}

// Disable removes MFA after verifying a current factor.
func (s *Service) Disable(ctx context.Context, user *domain.User, method, code string) error {
	if s.requiredFor(user) {
		return ErrPolicy
	}
	if err := s.throttle(ctx, user.Id); err != nil {
		return err
	}
	if _, err := s.verifyFactor(ctx, user.Id, method, code); err != nil {
		return err
	}
	if err := s.store.Delete(ctx, user.Id); err != nil {
		return ErrUnavailable
	}
	s.record(ctx, "mfa.disable", audit.OutcomeSuccess, user.Id, method)
	return nil
}

// Reset removes a user's MFA and ends every session (lost device).
func (s *Service) Reset(ctx context.Context, userID, actor string) error {
	user, err := s.users.FindByID(ctx, userID)
	if err != nil || user == nil {
		return domain.ErrNotFound
	}
	if err := s.store.Delete(ctx, userID); err != nil {
		return ErrUnavailable
	}
	if err := s.users.RevokeIDTokenSubject(ctx, userID); err != nil {
		return ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: "mfa.reset", Outcome: audit.OutcomeSuccess, TenantID: s.homeTenant(ctx, userID), Actor: actor, Target: userID})
	return nil
}

func (s *Service) newRecoveryCodes(userID string) ([]string, [][]byte, error) {
	codes := make([]string, 0, recoveryCodeCount)
	hashes := make([][]byte, 0, recoveryCodeCount)
	for range recoveryCodeCount {
		raw := make([]byte, 7)
		if _, err := io.ReadFull(s.random, raw); err != nil {
			return nil, nil, ErrUnavailable
		}
		code := strings.ToLower(base32NoPad.EncodeToString(raw))[:recoveryCodeLength]
		codes = append(codes, code[:5]+"-"+code[5:])
		hashes = append(hashes, s.sealer.HashRecoveryCode(userID, code))
	}
	return codes, hashes, nil
}

func normalizeRecoveryCode(code string) string {
	return strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

func (s *Service) record(ctx context.Context, action, outcome, userID, detail string) {
	event := audit.Event{Time: s.now().UTC(), Action: action, Outcome: outcome, TenantID: s.homeTenant(ctx, userID), Actor: userID, Target: userID}
	if outcome == audit.OutcomeDenied {
		event.Reason = detail
	} else if detail != "" {
		event.Details = map[string]string{"method": detail}
	}
	_ = s.audit.Record(ctx, event)
}

// homeTenant returns the user's home tenant so MFA events appear in that
// tenant's audit read (best effort: an unknown user yields a global event).
func (s *Service) homeTenant(ctx context.Context, userID string) string {
	user, err := s.users.FindByID(ctx, userID)
	if err != nil || user == nil || user.CompanyId == nil {
		return ""
	}
	return strings.TrimSpace(*user.CompanyId)
}

func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// challengeKey hashes challenge ids so Redis never stores bearer values.
func challengeKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Service) methods(enrollment *Enrollment) []string {
	methods := []string{}
	if enrollment.Activated {
		methods = append(methods, MethodTOTP)
	}
	if len(enrollment.WebAuthn) > 0 && s.webauthn != nil {
		methods = append(methods, MethodWebAuthn)
	}
	if len(enrollment.RecoveryCodes) > 0 {
		methods = append(methods, MethodRecoveryCode)
	}
	return methods
}
