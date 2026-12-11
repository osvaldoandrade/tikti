package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/services"
)

// Service implements services.SessionRegistry and the management use cases.
type Service struct {
	store      Store
	audit      audit.Sink
	maxPerUser int
	now        func() time.Time
	random     io.Reader
}

// NewService builds the registry.
func NewService(store Store, sink audit.Sink, maxPerUser int) (*Service, error) {
	if store == nil || maxPerUser < 1 {
		return nil, errors.New("session: store and a positive per-user cap are required")
	}
	if sink == nil {
		sink = audit.Discard
	}
	return &Service{store: store, audit: sink, maxPerUser: maxPerUser, now: time.Now, random: rand.Reader}, nil
}

var _ services.SessionRegistry = (*Service)(nil)

// Start implements services.SessionRegistry.
func (s *Service) Start(ctx context.Context, start services.SessionStart) (string, error) {
	if strings.TrimSpace(start.UserID) == "" || !start.ExpiresAt.After(s.now()) {
		return "", ErrInvalid
	}
	raw := make([]byte, 16)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return "", ErrUnavailable
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now().UTC()
	// A zero AuthenticatedAt is a sign-in: now. A later one (replica clock
	// drift) is clamped to now, so it can never look more recent than now.
	authenticatedAt := start.AuthenticatedAt.UTC()
	if start.AuthenticatedAt.IsZero() || authenticatedAt.After(now) {
		authenticatedAt = now
	}
	session := Session{ID: id, UserID: start.UserID, CreatedAt: now, ExpiresAt: start.ExpiresAt.UTC(), AMR: slices.Clone(start.AMR), AuthenticatedAt: authenticatedAt}
	if err := s.store.Create(ctx, session, s.maxPerUser); err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

// Active implements services.SessionRegistry.
func (s *Service) Active(ctx context.Context, userID, sessionID string) (bool, error) {
	if !validID(sessionID) {
		return false, nil
	}
	return s.store.Exists(ctx, userID, sessionID)
}

// Extend implements services.SessionRegistry. Only an active session owned
// by userID can be extended.
func (s *Service) Extend(ctx context.Context, userID, sessionID string, expiresAt time.Time) error {
	if !validID(sessionID) || !expiresAt.After(s.now()) {
		return ErrInvalid
	}
	if err := s.store.Extend(ctx, userID, sessionID, expiresAt.UTC()); err != nil {
		return err
	}
	return nil
}

// TenantVersion implements services.SessionRegistry.
func (s *Service) TenantVersion(ctx context.Context, userID, tenantID string) (int64, error) {
	return s.store.TenantVersion(ctx, userID, tenantID)
}

// RevokeTenant implements services.SessionRegistry: every access token of
// userID for tenantID becomes invalid.
func (s *Service) RevokeTenant(ctx context.Context, userID, tenantID string) (int64, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(tenantID) == "" {
		return 0, ErrInvalid
	}
	version, err := s.store.IncrementTenantVersion(ctx, userID, tenantID)
	if err != nil {
		return 0, ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: "session.revoke_tenant", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Target: userID})
	return version, nil
}

// List returns live sessions newest first, marking current.
func (s *Service) List(ctx context.Context, userID, current string) ([]Session, error) {
	sessions, err := s.store.List(ctx, userID, s.now())
	if err != nil {
		return nil, ErrUnavailable
	}
	slices.SortFunc(sessions, func(a, b Session) int { return b.CreatedAt.Compare(a.CreatedAt) })
	for i := range sessions {
		sessions[i].Current = sessions[i].ID == current
	}
	return sessions, nil
}

// Revoke ends one session of userID.
func (s *Service) Revoke(ctx context.Context, userID, sessionID, actor string) error {
	if !validID(sessionID) {
		return ErrNotFound
	}
	deleted, err := s.store.Delete(ctx, userID, sessionID)
	if err != nil {
		return ErrUnavailable
	}
	if deleted == 0 {
		return ErrNotFound
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: "session.revoke", Outcome: audit.OutcomeSuccess, Actor: actor, Target: userID, Details: map[string]string{"sessionId": sessionID}})
	return nil
}

// RevokeOthers ends every session of userID except keep.
func (s *Service) RevokeOthers(ctx context.Context, userID, keep, actor string) (int, error) {
	sessions, err := s.store.List(ctx, userID, s.now())
	if err != nil {
		return 0, ErrUnavailable
	}
	ids := make([]string, 0, len(sessions))
	for _, session := range sessions {
		if session.ID != keep {
			ids = append(ids, session.ID)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	deleted, err := s.store.Delete(ctx, userID, ids...)
	if err != nil {
		return 0, ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Time: s.now().UTC(), Action: "session.revoke_others", Outcome: audit.OutcomeSuccess, Actor: actor, Target: userID})
	return deleted, nil
}

func validID(id string) bool {
	if len(id) != 22 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil
}

var _ services.SessionAuthenticationReader = (*Service)(nil)

// SessionAuthentication implements services.SessionAuthenticationReader: the
// authentication evidence of one live session of userID, or (nil, nil) when
// there is none. AuthenticatedAt is the interactive authentication instant,
// never CreatedAt: a refresh of a family without a session starts a new
// session (new CreatedAt) that carries the family's original sign-in, and
// Extend never moves either, so it proves recency where a token's iat cannot.
// A record without AuthenticatedAt (written before the field existed, for
// example by an older replica) returns a zero AuthenticatedAt, which the
// recent-authentication proof reads as "sign in again", never as CreatedAt.
func (s *Service) SessionAuthentication(ctx context.Context, userID, sessionID string) (*services.SessionAuthentication, error) {
	if strings.TrimSpace(userID) == "" || !validID(sessionID) {
		return nil, nil
	}
	sessions, err := s.store.List(ctx, userID, s.now())
	if err != nil {
		return nil, ErrUnavailable
	}
	for _, session := range sessions {
		if session.ID == sessionID && session.UserID == userID {
			return &services.SessionAuthentication{
				UserID: session.UserID, SessionID: session.ID, AuthenticatedAt: authenticatedAt(session),
				ExpiresAt: session.ExpiresAt.UTC(), AMR: slices.Clone(session.AMR),
			}, nil
		}
	}
	return nil, nil
}

// LastSignIn reports when the user last started an interactive session.
func (s *Service) LastSignIn(ctx context.Context, userID string) (time.Time, bool) {
	return s.store.LastSignIn(ctx, userID)
}

// authenticatedAt is the stored interactive authentication instant, or zero
// when the record does not carry one. It never falls back to CreatedAt.
func authenticatedAt(session Session) time.Time {
	if session.AuthenticatedAt.IsZero() {
		return time.Time{}
	}
	return session.AuthenticatedAt.UTC()
}
