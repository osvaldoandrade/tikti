package refresh

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	// successorKeys, when set, yields the keys that derive the successor of a bound family from
	// the secret it replaces (HMAC), which makes replays answerable.
	successorKeys func() [][]byte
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
	return WithSuccessorKeys(key)
}

// WithSuccessorKeys derives new successors with keys[0] and still recognizes
// successors derived with the others (previous keys during a jwtSecret
// rotation), so a lost-response retry that lands on another key is not
// mistaken for reuse. Empty keys are ignored.
func WithSuccessorKeys(keys ...[]byte) Option {
	fixed := make([][]byte, 0, len(keys))
	for _, key := range keys {
		fixed = append(fixed, append([]byte(nil), key...))
	}
	return WithSuccessorKeySource(func() [][]byte { return fixed })
}

// WithSuccessorKeySource reads the successor keys on every operation, active
// first, so a jwtSecret the key rotation retires at its notAfter stops being
// known at once, without a restart. Empty keys are ignored.
func WithSuccessorKeySource(source func() [][]byte) Option {
	return func(s *Service) { s.successorKeys = source }
}

// keys snapshots the successor keys for one operation.
func (s *Service) keys() [][]byte {
	if s.successorKeys == nil {
		return nil
	}
	var out [][]byte
	for _, key := range s.successorKeys() {
		if len(key) > 0 {
			out = append(out, key)
		}
	}
	return out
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
	return formatToken(familyID, secret, binding != ""), int(s.policy.IdleTimeout / time.Second), nil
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
	familyID, secret, bound, ok := parseToken(token)
	if !ok || bound != (binding != "") {
		return nil, ErrInvalidGrant
	}
	keys := s.keys()
	family, err := s.store.Get(ctx, familyID, bound)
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
	if !family.Live(now) || !knownSuccessorKey(family, keys) {
		// A retired successor key ends the chains it derived.
		_ = s.store.Delete(ctx, family)
		return nil, ErrInvalidGrant
	}
	presented := hashSecret(secret)
	replay, replayed := false, ""
	if !equal(presented, family.CurrentHash) {
		if next, ok := s.replayable(family, secret, presented, now, keys); ok {
			replay, replayed = true, next
		}
		switch {
		case replay:
			// Accepted: answered below with the stored successor.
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
		// credentials. The family does not change, but it must still be the
		// one this replay was checked against: a revocation (logout, reuse,
		// role loss) or a later rotation during the exchange wins.
		current, err := s.store.Get(ctx, family.ID, true)
		if err != nil {
			if errors.Is(err, ErrInvalidGrant) {
				return nil, ErrInvalidGrant
			}
			return nil, ErrUnavailable
		}
		if current.Revision != family.Revision || !equal(current.CurrentHash, family.CurrentHash) {
			// The family lives on: another refresh rotated it meanwhile.
			// 409 lets the client retry with the cookie it now holds.
			return nil, ErrConcurrentRefresh
		}
		session.RefreshToken = formatToken(family.ID, replayed, true)
		session.RefreshExpiresIn = int(family.IdleExpiry.Sub(now) / time.Second)
		_ = s.audit.Record(ctx, audit.Event{Time: now, Action: "refresh.replay", Outcome: audit.OutcomeSuccess, Actor: family.UserID, Target: family.ID})
		return session, nil
	}
	nextSecret, err := s.nextSecret(family, secret, keys)
	if err != nil {
		return nil, ErrUnavailable
	}
	family.PreviousHash, family.CurrentHash = family.CurrentHash, hashSecret(nextSecret)
	if derives(family, keys) {
		family.SuccessorKey = keyFingerprint(keys[0])
	}
	family.Generation++
	family.RotatedAt = now
	family.IdleExpiry = minTime(now.Add(s.policy.IdleTimeout), family.AbsoluteExpiry)
	if err := s.store.Save(ctx, family); err != nil {
		if errors.Is(err, ErrConflict) {
			// A parallel refresh of the same token won. A derived successor is
			// the one it stored, so this caller can receive it as well.
			if winner, stored, ok := s.sameSuccessor(ctx, family.ID, family.Generation-1, presented, secret, keys); ok {
				session.RefreshToken = formatToken(family.ID, stored, true)
				session.RefreshExpiresIn = int(winner.IdleExpiry.Sub(now) / time.Second)
				return session, nil
			}
			return nil, ErrConcurrentRefresh
		}
		return nil, ErrUnavailable
	}
	session.RefreshToken = formatToken(family.ID, nextSecret, family.Binding != "")
	session.RefreshExpiresIn = int(family.IdleExpiry.Sub(now) / time.Second)
	_ = s.audit.Record(ctx, audit.Event{Time: now, Action: "refresh.rotate", Outcome: audit.OutcomeSuccess, Actor: family.UserID, Target: family.ID})
	return session, nil
}

// derives reports whether the family's successors come from keys.
func derives(family *Family, keys [][]byte) bool {
	return family.Binding != "" && len(keys) > 0
}

// successor derives with key the secret that replaces secret at generation.
// It is keyed, so holding an old token never reveals a later one.
func successor(key []byte, familyID string, generation int, secret string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(successorLabel + "\x00" + familyID + "\x00" + strconv.Itoa(generation) + "\x00" + secret))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Service) nextSecret(family *Family, secret string, keys [][]byte) (string, error) {
	if derives(family, keys) {
		return successor(keys[0], family.ID, family.Generation, secret), nil
	}
	return randomString(s.random, secretBytes)
}

// keyFingerprint names a successor key without revealing it.
func keyFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// knownSuccessorKey reports whether the key that derived the family's current
// secret is still known; a random secret (generation one, interactive
// families) needs none.
func knownSuccessorKey(family *Family, keys [][]byte) bool {
	if family.SuccessorKey == "" {
		return true
	}
	for _, key := range keys {
		if keyFingerprint(key) == family.SuccessorKey {
			return true
		}
	}
	return false
}

// storedSuccessor returns the successor of secret at generation that any
// known key derives and whose hash is stored, if one does.
func storedSuccessor(familyID string, generation int, secret string, stored []byte, keys [][]byte) (string, bool) {
	for _, key := range keys {
		if candidate := successor(key, familyID, generation, secret); equal(hashSecret(candidate), stored) {
			return candidate, true
		}
	}
	return "", false
}

// replayable accepts the previous token of a derived family once more,
// within boundReplayGrace, when the stored successor is one it derives, and
// returns that successor.
func (s *Service) replayable(family *Family, secret string, presented []byte, now time.Time, keys [][]byte) (string, bool) {
	if !derives(family, keys) || family.Generation <= 1 || !equal(presented, family.PreviousHash) ||
		now.Sub(family.RotatedAt) > boundReplayGrace {
		return "", false
	}
	return storedSuccessor(family.ID, family.Generation-1, secret, family.CurrentHash, keys)
}

// sameSuccessor reports whether the stored family rotated presented, at
// generation, into a successor of secret that a known key derives, as a
// parallel refresh of a derived family does, and returns it.
func (s *Service) sameSuccessor(ctx context.Context, familyID string, generation int, presented []byte, secret string, keys [][]byte) (*Family, string, bool) {
	winner, err := s.store.Get(ctx, familyID, true)
	if err != nil || winner.Generation != generation+1 || !equal(winner.PreviousHash, presented) {
		return nil, "", false
	}
	stored, ok := storedSuccessor(familyID, generation, secret, winner.CurrentHash, keys)
	if !ok {
		return nil, "", false
	}
	return winner, stored, true
}

// Revoke ends the family of token (logout). Unknown tokens and tokens of
// bound families are ignored: only the bound caller ends those
// (RevokeBound).
func (s *Service) Revoke(ctx context.Context, token string) error {
	return s.revoke(ctx, token, func(family *Family, bound bool) bool { return !bound && family.Binding == "" })
}

// RevokeBound ends a family only when it carries binding; any other token is
// ignored, as an unknown token is (RFC 7009).
func (s *Service) RevokeBound(ctx context.Context, binding, token string) error {
	if binding == "" {
		return nil
	}
	return s.revoke(ctx, token, func(family *Family, bound bool) bool { return bound && family.Binding == binding })
}

func (s *Service) revoke(ctx context.Context, token string, owned func(*Family, bool) bool) error {
	familyID, secret, bound, ok := parseToken(token)
	if !ok {
		return nil
	}
	family, err := s.store.Get(ctx, familyID, bound)
	if err != nil {
		if errors.Is(err, ErrInvalidGrant) {
			return nil
		}
		return ErrUnavailable
	}
	presented := hashSecret(secret)
	if !owned(family, bound) || !equal(presented, family.CurrentHash) && !equal(presented, family.PreviousHash) {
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
