// Package review implements periodic access reviews (recertification)
// over tenant access assignments (spec: docs/iam/09-access-reviews-jit.md).
package review

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
)

// Statuses, decisions and outcomes.
const (
	StatusOpen      = "OPEN"
	StatusCompleted = "COMPLETED"

	DecisionPending = "PENDING"
	DecisionKeep    = "KEEP"
	DecisionRevoke  = "REVOKE"

	OutcomeKept    = "KEPT"
	OutcomeRevoked = "REVOKED"
	OutcomeStale   = "STALE"
)

// Errors returned by the use cases.
var (
	ErrNotFound    = errors.New("access review not found")
	ErrInvalid     = errors.New("invalid access review request")
	ErrState       = errors.New("access review is not open")
	ErrUnavailable = errors.New("access review authority unavailable")
	// ErrStale is returned by AssignmentCatalog.Remove when the assignment
	// changed since the snapshot.
	ErrStale = errors.New("assignment changed since the review snapshot")
)

// Assignment is a snapshot of one access assignment.
type Assignment struct {
	PrincipalType string
	PrincipalID   string
	Roles         []string
	Version       int64
}

// AssignmentCatalog reads and removes tenant access assignments.
type AssignmentCatalog interface {
	List(ctx context.Context, tenantID string) ([]Assignment, error)
	// Remove deletes the assignment only if it is still at version.
	Remove(ctx context.Context, tenantID string, assignment Assignment) error
}

// LastSignIn reports a user's last sign-in time (optional, IAM-04).
type LastSignIn interface {
	LastSignIn(ctx context.Context, userID string) (time.Time, bool)
}

// SessionRevoker ends a user's tenant-scoped tokens (optional, IAM-04).
type SessionRevoker interface {
	RevokeTenant(ctx context.Context, userID, tenantID string) (int64, error)
}

// Store persists reviews.
type Store interface {
	Put(ctx context.Context, review *Review) error
	Get(ctx context.Context, tenantID, id string) (*Review, error)
	List(ctx context.Context, tenantID string) ([]*Review, error)
}

// Item is one assignment under review.
type Item struct {
	ID            string     `json:"id"`
	PrincipalType string     `json:"principalType"`
	PrincipalID   string     `json:"principalId"`
	Roles         []string   `json:"roles"`
	Version       int64      `json:"version"`
	LastSignInAt  *time.Time `json:"lastSignInAt,omitempty"`
	Decision      string     `json:"decision"`
	DecidedBy     string     `json:"decidedBy,omitempty"`
	DecidedAt     *time.Time `json:"decidedAt,omitempty"`
	Comment       string     `json:"comment,omitempty"`
	Outcome       string     `json:"outcome,omitempty"`
}

// Review is a recertification campaign for one tenant.
type Review struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenantId"`
	Name        string     `json:"name"`
	Status      string     `json:"status"`
	CreatedBy   string     `json:"createdBy"`
	CreatedAt   time.Time  `json:"createdAt"`
	DueAt       time.Time  `json:"dueAt"`
	CompletedBy string     `json:"completedBy,omitempty"`
	CompletedAt *time.Time `json:"completedAt,omitempty"`
	Items       []Item     `json:"items"`
}

// Service implements the review use cases.
type Service struct {
	store           Store
	catalog         AssignmentCatalog
	lastSignIn      LastSignIn
	sessions        SessionRevoker
	audit           audit.Sink
	revokeUndecided bool
	now             func() time.Time
}

// NewService wires the use cases; lastSignIn and sessions may be nil.
func NewService(store Store, catalog AssignmentCatalog, lastSignIn LastSignIn, sessions SessionRevoker, sink audit.Sink, revokeUndecided bool) (*Service, error) {
	if store == nil || catalog == nil {
		return nil, errors.New("review: store and assignment catalog are required")
	}
	if sink == nil {
		sink = audit.Discard
	}
	return &Service{store: store, catalog: catalog, lastSignIn: lastSignIn, sessions: sessions, audit: sink, revokeUndecided: revokeUndecided, now: time.Now}, nil
}

// Open snapshots every assignment of the tenant.
func (s *Service) Open(ctx context.Context, tenantID, actor, name string, dueInDays int) (*Review, error) {
	name = strings.TrimSpace(name)
	if tenantID == "" || actor == "" || name == "" || len(name) > 128 || dueInDays < 1 || dueInDays > 365 {
		return nil, ErrInvalid
	}
	assignments, err := s.catalog.List(ctx, tenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	now := s.now().UTC()
	review := &Review{ID: uuid.NewString(), TenantID: tenantID, Name: name, Status: StatusOpen, CreatedBy: actor, CreatedAt: now, DueAt: now.AddDate(0, 0, dueInDays)}
	for _, assignment := range assignments {
		item := Item{ID: uuid.NewString(), PrincipalType: assignment.PrincipalType, PrincipalID: assignment.PrincipalID, Roles: assignment.Roles, Version: assignment.Version, Decision: DecisionPending}
		if s.lastSignIn != nil && assignment.PrincipalType == "USER" {
			if at, ok := s.lastSignIn.LastSignIn(ctx, assignment.PrincipalID); ok {
				item.LastSignInAt = &at
			}
		}
		review.Items = append(review.Items, item)
	}
	if err := s.store.Put(ctx, review); err != nil {
		return nil, ErrUnavailable
	}
	s.record(ctx, review, actor, "review.open", "")
	return review, nil
}

// Get returns a review.
func (s *Service) Get(ctx context.Context, tenantID, id string) (*Review, error) {
	return s.store.Get(ctx, tenantID, id)
}

// List returns the tenant's reviews (items omitted).
func (s *Service) List(ctx context.Context, tenantID string) ([]*Review, error) {
	reviews, err := s.store.List(ctx, tenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	for _, review := range reviews {
		review.Items = nil
	}
	return reviews, nil
}

// Decide records a reviewer decision.
func (s *Service) Decide(ctx context.Context, tenantID, id, itemID, actor, decision, comment string) (*Item, error) {
	if decision != DecisionKeep && decision != DecisionRevoke || actor == "" || len(comment) > 1000 {
		return nil, ErrInvalid
	}
	review, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if review.Status != StatusOpen {
		return nil, ErrState
	}
	for i := range review.Items {
		if review.Items[i].ID != itemID {
			continue
		}
		now := s.now().UTC()
		item := &review.Items[i]
		item.Decision, item.DecidedBy, item.DecidedAt, item.Comment = decision, actor, &now, strings.TrimSpace(comment)
		if err := s.store.Put(ctx, review); err != nil {
			return nil, ErrUnavailable
		}
		s.record(ctx, review, actor, "review.decide", item.PrincipalType+":"+item.PrincipalID+":"+decision)
		return item, nil
	}
	return nil, ErrNotFound
}

// Complete applies the decisions and closes the review.
func (s *Service) Complete(ctx context.Context, tenantID, id, actor string) (*Review, error) {
	review, err := s.store.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if review.Status != StatusOpen {
		return nil, ErrState
	}
	for i := range review.Items {
		item := &review.Items[i]
		revoke := item.Decision == DecisionRevoke || item.Decision == DecisionPending && s.revokeUndecided
		if !revoke {
			item.Outcome = OutcomeKept
			continue
		}
		err := s.catalog.Remove(ctx, tenantID, Assignment{PrincipalType: item.PrincipalType, PrincipalID: item.PrincipalID, Roles: item.Roles, Version: item.Version})
		switch {
		case errors.Is(err, ErrStale):
			item.Outcome = OutcomeStale
		case err != nil:
			return nil, ErrUnavailable
		default:
			item.Outcome = OutcomeRevoked
			if s.sessions != nil && item.PrincipalType == "USER" {
				_, _ = s.sessions.RevokeTenant(ctx, item.PrincipalID, tenantID)
			}
		}
	}
	now := s.now().UTC()
	review.Status, review.CompletedBy, review.CompletedAt = StatusCompleted, actor, &now
	if err := s.store.Put(ctx, review); err != nil {
		return nil, ErrUnavailable
	}
	s.record(ctx, review, actor, "review.complete", "")
	return review, nil
}

func (s *Service) record(ctx context.Context, review *Review, actor, action, detail string) {
	event := audit.Event{Time: s.now().UTC(), Action: action, Outcome: audit.OutcomeSuccess, TenantID: review.TenantID, Actor: actor, Target: review.ID}
	if detail != "" {
		event.Details = map[string]string{"item": detail}
	}
	_ = s.audit.Record(ctx, event)
}
