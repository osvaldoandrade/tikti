package jit

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
)

// Policy bounds grants.
type Policy struct {
	MaxDuration        time.Duration
	BreakGlassDuration time.Duration
}

// Service implements the JIT use cases.
type Service struct {
	store       Store
	assignments Assignments
	sessions    SessionRevoker
	audit       audit.Sink
	policy      Policy
	now         func() time.Time
}

// Option customizes a Service.
type Option func(*Service)

// WithClock overrides the time source.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// NewService wires the use cases.
func NewService(store Store, assignments Assignments, sessions SessionRevoker, sink audit.Sink, policy Policy, options ...Option) (*Service, error) {
	if store == nil || assignments == nil || policy.MaxDuration <= 0 || policy.BreakGlassDuration <= 0 {
		return nil, errors.New("jit: store, assignments and positive durations are required")
	}
	if sink == nil {
		sink = audit.Discard
	}
	s := &Service{store: store, assignments: assignments, sessions: sessions, audit: sink, policy: policy, now: time.Now}
	for _, option := range options {
		option(s)
	}
	return s, nil
}

// RequestCommand is the input of Request and BreakGlass.
type RequestCommand struct {
	TenantID        string
	UserID          string
	Actor           string
	Role            string
	Justification   string
	DurationMinutes int
}

func (s *Service) validate(cmd RequestCommand, limit time.Duration) error {
	duration := time.Duration(cmd.DurationMinutes) * time.Minute
	if cmd.TenantID == "" || cmd.UserID == "" || cmd.Actor == "" || strings.TrimSpace(cmd.Role) == "" ||
		len(strings.TrimSpace(cmd.Justification)) < minJustificationLen || len(cmd.Justification) > 1000 ||
		duration <= 0 || duration > limit {
		return ErrInvalid
	}
	return nil
}

// Request creates a PENDING grant.
func (s *Service) Request(ctx context.Context, cmd RequestCommand) (*Grant, error) {
	if err := s.validate(cmd, s.policy.MaxDuration); err != nil {
		return nil, err
	}
	grant := s.newGrant(cmd)
	if err := s.store.Put(ctx, grant); err != nil {
		return nil, ErrUnavailable
	}
	s.record(ctx, "jit.request", grant, cmd.Actor, "")
	return grant, nil
}

// BreakGlass creates and activates a short grant without approval.
func (s *Service) BreakGlass(ctx context.Context, cmd RequestCommand) (*Grant, error) {
	if err := s.validate(cmd, s.policy.BreakGlassDuration); err != nil {
		return nil, err
	}
	grant := s.newGrant(cmd)
	grant.BreakGlass = true
	if err := s.activate(ctx, grant, cmd.Actor); err != nil {
		return nil, err
	}
	return grant, nil
}

func (s *Service) newGrant(cmd RequestCommand) *Grant {
	return &Grant{
		ID: uuid.NewString(), TenantID: cmd.TenantID, UserID: cmd.UserID, Role: strings.TrimSpace(cmd.Role),
		Justification: strings.TrimSpace(cmd.Justification), DurationMinutes: cmd.DurationMinutes,
		Status: StatusPending, RequestedBy: cmd.Actor, CreatedAt: s.now().UTC(),
	}
}

// Approve activates a PENDING grant. The approver must differ from the
// requester and from the elevated user.
func (s *Service) Approve(ctx context.Context, tenantID, id, approver string) (*Grant, error) {
	grant, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if grant.Status != StatusPending {
		return nil, ErrState
	}
	if approver == "" || approver == grant.RequestedBy || approver == grant.UserID {
		return nil, ErrSelfApproval
	}
	if err := s.activate(ctx, grant, approver); err != nil {
		return nil, err
	}
	return grant, nil
}

func (s *Service) activate(ctx context.Context, grant *Grant, actor string) error {
	added, err := s.assignments.AddRole(ctx, grant.TenantID, grant.UserID, grant.Role)
	if err != nil {
		return err
	}
	if added {
		if err := s.store.SetOwned(ctx, grant.TenantID, grant.UserID, grant.Role); err != nil {
			return ErrUnavailable
		}
	}
	now := s.now().UTC()
	grant.Status, grant.DecidedBy, grant.DecidedAt, grant.ActivatedAt = StatusActive, actor, now, now
	grant.ExpiresAt = now.Add(time.Duration(grant.DurationMinutes) * time.Minute)
	if err := s.store.Put(ctx, grant); err != nil {
		return ErrUnavailable
	}
	if err := s.store.Schedule(ctx, grant); err != nil {
		return ErrUnavailable
	}
	action := "jit.activate"
	if grant.BreakGlass {
		action = "jit.break_glass"
	}
	s.record(ctx, action, grant, actor, "")
	return nil
}

// Deny rejects a PENDING grant.
func (s *Service) Deny(ctx context.Context, tenantID, id, actor string) (*Grant, error) {
	grant, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if grant.Status != StatusPending {
		return nil, ErrState
	}
	now := s.now().UTC()
	grant.Status, grant.DecidedBy, grant.DecidedAt, grant.EndedAt = StatusDenied, actor, now, now
	if err := s.store.Put(ctx, grant); err != nil {
		return nil, ErrUnavailable
	}
	s.record(ctx, "jit.deny", grant, actor, "")
	return grant, nil
}

// Revoke ends an ACTIVE grant early.
func (s *Service) Revoke(ctx context.Context, tenantID, id, actor string) (*Grant, error) {
	grant, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if grant.Status != StatusActive {
		return nil, ErrState
	}
	if err := s.store.Unschedule(ctx, grant); err != nil {
		return nil, ErrUnavailable
	}
	if err := s.end(ctx, grant, StatusRevoked, actor); err != nil {
		return nil, err
	}
	return grant, nil
}

// List returns a tenant's grants, optionally filtered by status.
func (s *Service) List(ctx context.Context, tenantID, status string) ([]*Grant, error) {
	grants, err := s.store.List(ctx, tenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := grants[:0]
	for _, grant := range grants {
		if status == "" || grant.Status == status {
			out = append(out, grant)
		}
	}
	return out, nil
}

// ExpireDue ends every grant whose expiry has passed. It returns how many
// grants this replica expired.
func (s *Service) ExpireDue(ctx context.Context) (int, error) {
	due, err := s.store.ClaimDue(ctx, s.now(), 100)
	if err != nil {
		return 0, ErrUnavailable
	}
	expired := 0
	for _, claimed := range due {
		grant, err := s.store.Get(ctx, claimed.TenantID, claimed.ID)
		if err != nil || grant.Status != StatusActive {
			continue
		}
		if err := s.end(ctx, grant, StatusExpired, "system:jit-sweeper"); err != nil {
			log.Printf("jit: expiring grant %s failed, rescheduling: %v", grant.ID, err)
			_ = s.store.Schedule(ctx, grant)
			continue
		}
		expired++
	}
	return expired, nil
}

// end removes the role when no other active grant needs it and JIT owns it,
// then revokes the user's tenant sessions.
func (s *Service) end(ctx context.Context, grant *Grant, status, actor string) error {
	stillNeeded, err := s.otherActiveGrant(ctx, grant)
	if err != nil {
		return err
	}
	if !stillNeeded {
		owned, err := s.store.ClearOwned(ctx, grant.TenantID, grant.UserID, grant.Role)
		if err != nil {
			return ErrUnavailable
		}
		if owned {
			if err := s.assignments.RemoveRole(ctx, grant.TenantID, grant.UserID, grant.Role); err != nil {
				_ = s.store.SetOwned(ctx, grant.TenantID, grant.UserID, grant.Role)
				return err
			}
		}
	}
	grant.Status, grant.EndedAt = status, s.now().UTC()
	if err := s.store.Put(ctx, grant); err != nil {
		return ErrUnavailable
	}
	if s.sessions != nil {
		if _, err := s.sessions.RevokeTenant(ctx, grant.UserID, grant.TenantID); err != nil {
			log.Printf("jit: tenant session revocation failed for grant %s: %v", grant.ID, err)
		}
	}
	s.record(ctx, "jit."+strings.ToLower(status), grant, actor, "")
	return nil
}

func (s *Service) otherActiveGrant(ctx context.Context, grant *Grant) (bool, error) {
	grants, err := s.store.List(ctx, grant.TenantID)
	if err != nil {
		return false, ErrUnavailable
	}
	now := s.now()
	for _, other := range grants {
		if other.ID != grant.ID && other.Status == StatusActive && other.UserID == grant.UserID && other.Role == grant.Role && now.Before(other.ExpiresAt) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) record(ctx context.Context, action string, grant *Grant, actor, reason string) {
	_ = s.audit.Record(ctx, audit.Event{
		Time: s.now().UTC(), Action: action, Outcome: audit.OutcomeSuccess, TenantID: grant.TenantID, Actor: actor,
		Target: grant.UserID, Reason: reason,
		Details: map[string]string{"grant": grant.ID, "role": grant.Role, "justification": grant.Justification},
	})
}
