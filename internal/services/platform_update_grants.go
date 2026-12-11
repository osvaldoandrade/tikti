package services

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// platformUpdateGrantLookupTimeout bounds one live lookup so that a slow
// store becomes a refusal, never a hang in the API's admission path.
const platformUpdateGrantLookupTimeout = 2 * time.Second

// PlatformUpdateGrantService owns the CFP-121 platform update grants. Phase 1
// does not wire it into the application or any route.
type PlatformUpdateGrantService interface {
	// Grant writes one explicit grant. For WORKLOAD_ADMIN it also returns the
	// notification for the cluster's current WORKLOAD_ADMINs (type only;
	// delivery is Phase 2).
	Grant(ctx context.Context, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error)
	// Lookup answers the v1 lookup contract. Every error is "not granted".
	Lookup(ctx context.Context, req domain.PlatformUpdateGrantLookupRequest) domain.PlatformUpdateGrantLookupResponse
}

type platformUpdateGrantService struct {
	policy domain.PlatformUpdateGrantPolicy
	repo   repository.PlatformUpdateGrantRepository
	now    func() time.Time
	newID  func() string
}

// NewPlatformUpdateGrantService binds the service to installation policy.
func NewPlatformUpdateGrantService(policy domain.PlatformUpdateGrantPolicy, repo repository.PlatformUpdateGrantRepository) PlatformUpdateGrantService {
	return newPlatformUpdateGrantService(policy, repo, time.Now, func() string { return "pug_" + uuid.NewString() })
}

func newPlatformUpdateGrantService(policy domain.PlatformUpdateGrantPolicy, repo repository.PlatformUpdateGrantRepository, now func() time.Time, newID func() string) *platformUpdateGrantService {
	return &platformUpdateGrantService{policy: policy, repo: repo, now: now, newID: newID}
}

func (s *platformUpdateGrantService) Grant(ctx context.Context, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error) {
	if s == nil || s.repo == nil {
		return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	requirement, err := domain.AuthorizePlatformUpdateGrant(s.policy, req)
	if err != nil {
		return nil, nil, err
	}
	var grantor *repository.StoredPlatformUpdateGrant
	if requirement.GrantorGrant != nil {
		grantor, err = s.repo.Get(ctx, *requirement.GrantorGrant)
		if err != nil && !errors.Is(err, domain.ErrPlatformUpdateGrantInvariant) {
			return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
		}
		// Only a present, currently valid grant entitles. Nothing else does:
		// no role, membership or platform privilege is consulted.
		if err != nil || grantor == nil ||
			domain.ValidatePlatformUpdateGrantRecord(s.policy, *requirement.GrantorGrant, grantor.Grant) != nil ||
			!sameClusterOwner(req.Cluster, grantor.Grant.Cluster, requirement.GrantorGrant.Role) {
			return nil, nil, domain.ErrPlatformUpdateGrantDenied
		}
	}
	grant := &domain.PlatformUpdateGrant{
		ID: s.newID(), Principal: req.Principal, Role: req.Role, Scope: req.Scope, Basis: req.Basis,
		Grantor: req.Grantor, GrantedAt: s.now().UTC(),
	}
	if req.Cluster != nil {
		cluster := *req.Cluster
		grant.Cluster = &cluster
	}
	if err := domain.ValidatePlatformUpdateGrantRecord(s.policy, grant.Key(), grant); err != nil {
		return nil, nil, err
	}
	holders, err := s.repo.Create(ctx, grant, requirement, grantor)
	switch {
	case err == nil:
	case errors.Is(err, domain.ErrPlatformUpdateGrantExists):
		return nil, nil, domain.ErrPlatformUpdateGrantExists
	case errors.Is(err, repository.ErrPlatformUpdateGrantScopeOccupied),
		errors.Is(err, repository.ErrPlatformUpdateGrantorChanged),
		errors.Is(err, repository.ErrPlatformUpdateGrantScopeFull):
		return nil, nil, domain.ErrPlatformUpdateGrantDenied
	default:
		return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	if grant.Role != domain.PlatformUpdateRoleWorkloadAdmin {
		return grant, nil, nil
	}
	notification, err := domain.NewPlatformUpdateGrantNotification(*grant, holders)
	if err != nil {
		// The grant is written; an unbuildable notification is reported so
		// Phase 2 delivery never silently skips the cluster's administrators.
		return grant, nil, domain.ErrPlatformUpdateGrantInvariant
	}
	return grant, &notification, nil
}

// sameClusterOwner binds a delegated WORKLOAD_ADMIN grant to the cluster
// owner the grantor's own grant recorded: a recreated tenant (new UID) or a
// changed owner kind invalidates the grantor's authority.
func sameClusterOwner(requested, recorded *domain.PlatformUpdateClusterOwner, grantorRole domain.PlatformUpdateRole) bool {
	if grantorRole != domain.PlatformUpdateRoleWorkloadAdmin {
		return recorded == nil
	}
	return requested != nil && recorded != nil && *requested == *recorded
}

func (s *platformUpdateGrantService) Lookup(ctx context.Context, req domain.PlatformUpdateGrantLookupRequest) (response domain.PlatformUpdateGrantLookupResponse) {
	response = domain.NotGrantedPlatformUpdateLookup()
	defer func() {
		if recover() != nil {
			response = domain.NotGrantedPlatformUpdateLookup()
		}
	}()
	if s == nil || s.repo == nil || ctx == nil || req.Version != domain.PlatformUpdateGrantLookupVersion ||
		!domain.ValidPlatformUpdatePrincipal(req.Principal) || !domain.ValidPlatformUpdateRole(req.Role) ||
		!domain.ValidPlatformUpdateScope(s.policy, req.Role, req.Scope) {
		return response
	}
	ctx, cancel := context.WithTimeout(ctx, platformUpdateGrantLookupTimeout)
	defer cancel()
	key := domain.PlatformUpdateGrantKey{Principal: req.Principal, Role: req.Role, Scope: req.Scope}
	stored, err := s.repo.Get(ctx, key)
	if err != nil || stored == nil || ctx.Err() != nil ||
		domain.ValidatePlatformUpdateGrantRecord(s.policy, key, stored.Grant) != nil {
		return response
	}
	return domain.PlatformUpdateGrantLookupResponse{
		Version: domain.PlatformUpdateGrantLookupVersion, Granted: true,
		GrantID: stored.Grant.ID, Grantor: stored.Grant.Grantor,
	}
}
