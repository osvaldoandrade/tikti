package refresh

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// concurrentGrace tolerates a client that refreshes twice in parallel.
const concurrentGrace = 10 * time.Second

// Policy holds family lifetimes.
type Policy struct {
	AbsoluteLifetime time.Duration
	IdleTimeout      time.Duration
}

// Service implements the refresh use cases and services.RefreshTokenIssuer.
type Service struct {
	store    Store
	sessions SessionIssuer
	revoker  SessionRevoker
	audit    audit.Sink
	policy   Policy
	now      func() time.Time
	random   io.Reader
}

// Option customizes a Service.
type Option func(*Service)

// WithClock overrides the time source.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// NewService wires the use cases. sessions may be bound later with
// BindSessionIssuer to break the construction cycle with UserService.
func NewService(store Store, revoker SessionRevoker, sink audit.Sink, policy Policy, options ...Option) (*Service, error) {
	if store == nil || policy.AbsoluteLifetime <= 0 || policy.IdleTimeout <= 0 || policy.IdleTimeout > policy.AbsoluteLifetime {
		return nil, errors.New("refresh: store and consistent lifetimes are required")
	}
	if sink == nil {
		sink = audit.Discard
	}
	s := &Service{store: store, revoker: revoker, audit: sink, policy: policy, now: time.Now, random: rand.Reader}
	for _, option := range options {
		option(s)
	}
	return s, nil
}

// BindSessionIssuer sets the idToken issuer (UserService).
func (s *Service) BindSessionIssuer(issuer SessionIssuer) { s.sessions = issuer }

// IssueFamily implements services.RefreshTokenIssuer.
func (s *Service) IssueFamily(ctx context.Context, userID string, tokenVersion int, amr []string, sessionID string) (string, int, error) {
	familyID, err := randomString(s.random, familyBytes)
	if err != nil {
		return "", 0, ErrUnavailable
	}
	secret, err := randomString(s.random, secretBytes)
	if err != nil {
		return "", 0, ErrUnavailable
	}
	now := s.now().UTC()
	family := &Family{
		ID: familyID, UserID: userID, SessionID: sessionID, AMR: slices.Clone(amr), TokenVersion: tokenVersion,
		CreatedAt: now, AbsoluteExpiry: now.Add(s.policy.AbsoluteLifetime), IdleExpiry: now.Add(s.policy.IdleTimeout),
		Generation: 1, CurrentHash: hashSecret(secret),
	}
	if err := s.store.Create(ctx, family); err != nil {
		return "", 0, ErrUnavailable
	}
	return formatToken(familyID, secret), int(s.policy.IdleTimeout / time.Second), nil
}

// Refresh rotates a refresh token and issues a new idToken.
func (s *Service) Refresh(ctx context.Context, token string) (*domain.SignInResp, error) {
	if s.sessions == nil {
		return nil, ErrUnavailable
	}
	familyID, secret, ok := parseToken(token)
	if !ok {
		return nil, ErrInvalidGrant
	}
	family, err := s.store.Get(ctx, familyID)
	if errors.Is(err, ErrInvalidGrant) {
		return nil, ErrInvalidGrant
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	now := s.now().UTC()
	if !family.Live(now) {
		_ = s.store.Delete(ctx, family)
		return nil, ErrInvalidGrant
	}
	presented := hashSecret(secret)
	if !equal(presented, family.CurrentHash) {
		if equal(presented, family.PreviousHash) && now.Sub(family.RotatedAt) <= concurrentGrace {
			return nil, ErrConcurrentRefresh
		}
		s.compromised(ctx, family)
		return nil, ErrInvalidGrant
	}
	// Re-validate first: a transient failure must not consume the token.
	session, err := s.sessions.IssueRefreshedSession(ctx, family.UserID, family.TokenVersion, family.AMR, family.SessionID, family.CreatedAt)
	if err != nil {
		if errors.Is(err, domain.ErrAuthenticationUnavailable) {
			return nil, ErrUnavailable
		}
		// The user, its token version or the session is no longer valid.
		_ = s.store.Delete(ctx, family)
		return nil, ErrInvalidGrant
	}
	nextSecret, err := randomString(s.random, secretBytes)
	if err != nil {
		return nil, ErrUnavailable
	}
	family.PreviousHash, family.CurrentHash = family.CurrentHash, hashSecret(nextSecret)
	family.Generation++
	family.RotatedAt = now
	family.IdleExpiry = minTime(now.Add(s.policy.IdleTimeout), family.AbsoluteExpiry)
	if err := s.store.Save(ctx, family); err != nil {
		// A concurrent refresh won; the idToken issued above is discarded.
		if errors.Is(err, ErrConflict) {
			return nil, ErrConcurrentRefresh
		}
		return nil, ErrUnavailable
	}
	session.RefreshToken = formatToken(family.ID, nextSecret)
	session.RefreshExpiresIn = int(family.IdleExpiry.Sub(now) / time.Second)
	_ = s.audit.Record(ctx, audit.Event{Time: now, Action: "refresh.rotate", Outcome: audit.OutcomeSuccess, Actor: family.UserID, Target: family.ID})
	return session, nil
}

// Revoke ends the family of token (logout). Unknown tokens are ignored.
func (s *Service) Revoke(ctx context.Context, token string) error {
	familyID, secret, ok := parseToken(token)
	if !ok {
		return nil
	}
	family, err := s.store.Get(ctx, familyID)
	if err != nil {
		if errors.Is(err, ErrInvalidGrant) {
			return nil
		}
		return ErrUnavailable
	}
	presented := hashSecret(secret)
	if !equal(presented, family.CurrentHash) && !equal(presented, family.PreviousHash) {
		return nil
	}
	if err := s.store.Delete(ctx, family); err != nil {
		return ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: "refresh.revoke", Outcome: audit.OutcomeSuccess, Actor: family.UserID, Target: family.ID})
	return nil
}

// RevokeUser ends every family of userID.
func (s *Service) RevokeUser(ctx context.Context, userID string) (int, error) {
	return s.store.DeleteUser(ctx, userID)
}

func (s *Service) compromised(ctx context.Context, family *Family) {
	_ = s.store.Delete(ctx, family)
	if s.revoker != nil && family.SessionID != "" {
		_ = s.revoker.Revoke(ctx, family.UserID, family.SessionID, "refresh-reuse-detection")
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: "refresh.reuse_detected", Outcome: audit.OutcomeDenied, Target: family.UserID, Reason: "rotated_token_replayed", Details: map[string]string{"family": family.ID}})
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
