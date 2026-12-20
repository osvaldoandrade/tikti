package refresh

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// concurrentGrace tolerates a client that refreshes twice in parallel.
const concurrentGrace = 10 * time.Second

// boundReplayGrace is how long a bound family with derived successors
// accepts its previous token again and answers with the same successor, so a
// BFF or browser that lost the response of a rotation recovers instead of
// tripping reuse detection.
const boundReplayGrace = 60 * time.Second

// successorLabel separates successor derivation from every other use of the key.
const successorLabel = "tikti/refresh/successor/v1"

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
	// successorKey, when set, derives the successor of a bound family from
	// the secret it replaces (HMAC), which makes replays answerable.
	successorKey []byte
}

// Option customizes a Service.
type Option func(*Service)

// WithClock overrides the time source.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// WithSuccessorKey derives the successors of bound families with key, so a
// replay of the previous token within boundReplayGrace returns the same
// successor. Only the server can compute it; an empty key keeps random
// successors.
func WithSuccessorKey(key []byte) Option {
	return func(s *Service) { s.successorKey = append([]byte(nil), key...) }
}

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
	return s.issue(ctx, "", userID, tokenVersion, amr, sessionID)
}

// IssueBoundFamily starts a family that only the caller named by binding can
// rotate (RefreshBound) or revoke (RevokeBound). The public refresh endpoint
// refuses it. It implements services.BoundRefreshTokenIssuer.
func (s *Service) IssueBoundFamily(ctx context.Context, binding, userID string, tokenVersion int, amr []string, sessionID string) (string, int, error) {
	if binding == "" {
		return "", 0, ErrUnavailable
	}
	return s.issue(ctx, binding, userID, tokenVersion, amr, sessionID)
}

func (s *Service) issue(ctx context.Context, binding, userID string, tokenVersion int, amr []string, sessionID string) (string, int, error) {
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
		ID: familyID, UserID: userID, Binding: binding, SessionID: sessionID, AMR: slices.Clone(amr), TokenVersion: tokenVersion,
		CreatedAt: now, AbsoluteExpiry: now.Add(s.policy.AbsoluteLifetime), IdleExpiry: now.Add(s.policy.IdleTimeout),
		Generation: 1, CurrentHash: hashSecret(secret),
	}
	if err := s.store.Create(ctx, family); err != nil {
		return "", 0, ErrUnavailable
	}
	return formatToken(familyID, secret), int(s.policy.IdleTimeout / time.Second), nil
}

// Refresh rotates a refresh token and issues a new idToken. It serves only
// families started by interactive sign-ins; a bound family is refused.
func (s *Service) Refresh(ctx context.Context, token string) (*domain.SignInResp, error) {
	return s.rotate(ctx, "", token, nil)
}

// Mint finishes a bound rotation with the freshly issued idToken, for example
// by exchanging it for an access token. It runs before the rotation is
// stored: an error leaves the presented token current and is returned as is.
type Mint func(ctx context.Context, session *domain.SignInResp) error

// RefreshBound rotates a family issued by IssueBoundFamily with the same
// binding. A token bound elsewhere is an invalid grant and is not revoked:
// the caller presenting it is trusted, the binding is only misapplied.
func (s *Service) RefreshBound(ctx context.Context, binding, token string, mint Mint) (*domain.SignInResp, error) {
	if binding == "" {
		return nil, ErrInvalidGrant
	}
	return s.rotate(ctx, binding, token, mint)
}

func (s *Service) rotate(ctx context.Context, binding, token string, mint Mint) (*domain.SignInResp, error) {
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
	if family.Binding != binding {
		return nil, ErrInvalidGrant
	}
	now := s.now().UTC()
	if !family.Live(now) {
		_ = s.store.Delete(ctx, family)
		return nil, ErrInvalidGrant
	}
	presented := hashSecret(secret)
	replay := false
	if !equal(presented, family.CurrentHash) {
		switch {
		case s.replayable(family, secret, presented, now):
			replay = true
		case equal(presented, family.PreviousHash) && now.Sub(family.RotatedAt) <= concurrentGrace:
			return nil, ErrConcurrentRefresh
		default:
			s.compromised(ctx, family)
			return nil, ErrInvalidGrant
		}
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
	if mint != nil {
		// Like re-validation, minting precedes the rotation so that a failure
		// never consumes the token the client still holds.
		if err := mint(ctx, session); err != nil {
			return nil, err
		}
	}
	if replay {
		// The rotation that consumed this token already happened and its
		// response was lost: hand back the same successor with fresh
		// credentials. The family does not change.
		session.RefreshToken = formatToken(family.ID, s.successor(family.ID, family.Generation-1, secret))
		session.RefreshExpiresIn = int(family.IdleExpiry.Sub(now) / time.Second)
		_ = s.audit.Record(ctx, audit.Event{Time: now, Action: "refresh.replay", Outcome: audit.OutcomeSuccess, Actor: family.UserID, Target: family.ID})
		return session, nil
	}
	nextSecret, err := s.nextSecret(family, secret)
	if err != nil {
		return nil, ErrUnavailable
	}
	family.PreviousHash, family.CurrentHash = family.CurrentHash, hashSecret(nextSecret)
	family.Generation++
	family.RotatedAt = now
	family.IdleExpiry = minTime(now.Add(s.policy.IdleTimeout), family.AbsoluteExpiry)
	if err := s.store.Save(ctx, family); err != nil {
		if errors.Is(err, ErrConflict) {
			// A parallel refresh of the same token won. A derived successor is
			// the one it stored, so this caller can receive it as well.
			if winner, ok := s.sameSuccessor(ctx, family.ID, presented, nextSecret); ok {
				session.RefreshToken = formatToken(family.ID, nextSecret)
				session.RefreshExpiresIn = int(winner.IdleExpiry.Sub(now) / time.Second)
				return session, nil
			}
			return nil, ErrConcurrentRefresh
		}
		return nil, ErrUnavailable
	}
	session.RefreshToken = formatToken(family.ID, nextSecret)
	session.RefreshExpiresIn = int(family.IdleExpiry.Sub(now) / time.Second)
	_ = s.audit.Record(ctx, audit.Event{Time: now, Action: "refresh.rotate", Outcome: audit.OutcomeSuccess, Actor: family.UserID, Target: family.ID})
	return session, nil
}

// derives reports whether the family's successors come from successorKey.
func (s *Service) derives(family *Family) bool {
	return family.Binding != "" && len(s.successorKey) > 0
}

// successor derives the secret that replaces secret at generation. It is
// keyed, so holding an old token never reveals a later one.
func (s *Service) successor(familyID string, generation int, secret string) string {
	mac := hmac.New(sha256.New, s.successorKey)
	_, _ = mac.Write([]byte(successorLabel + "\x00" + familyID + "\x00" + strconv.Itoa(generation) + "\x00" + secret))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Service) nextSecret(family *Family, secret string) (string, error) {
	if s.derives(family) {
		return s.successor(family.ID, family.Generation, secret), nil
	}
	return randomString(s.random, secretBytes)
}

// replayable accepts the previous token of a derived family once more,
// within boundReplayGrace, when the stored successor is the one it derives.
func (s *Service) replayable(family *Family, secret string, presented []byte, now time.Time) bool {
	return s.derives(family) && family.Generation > 1 && equal(presented, family.PreviousHash) &&
		now.Sub(family.RotatedAt) <= boundReplayGrace &&
		equal(hashSecret(s.successor(family.ID, family.Generation-1, secret)), family.CurrentHash)
}

// sameSuccessor reports whether the stored family rotated presented into
// nextSecret, as a parallel refresh of a derived family does.
func (s *Service) sameSuccessor(ctx context.Context, familyID string, presented []byte, nextSecret string) (*Family, bool) {
	winner, err := s.store.Get(ctx, familyID)
	if err != nil || !equal(winner.PreviousHash, presented) || !equal(winner.CurrentHash, hashSecret(nextSecret)) {
		return nil, false
	}
	return winner, true
}

// Revoke ends the family of token (logout). Unknown tokens are ignored.
func (s *Service) Revoke(ctx context.Context, token string) error {
	return s.revoke(ctx, token, func(*Family) bool { return true })
}

// RevokeBound ends a family only when it carries binding; any other token is
// ignored, as an unknown token is (RFC 7009).
func (s *Service) RevokeBound(ctx context.Context, binding, token string) error {
	if binding == "" {
		return nil
	}
	return s.revoke(ctx, token, func(family *Family) bool { return family.Binding == binding })
}

func (s *Service) revoke(ctx context.Context, token string, owned func(*Family) bool) error {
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
	if !owned(family) || !equal(presented, family.CurrentHash) && !equal(presented, family.PreviousHash) {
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
