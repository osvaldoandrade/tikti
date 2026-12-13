package services

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// platformUpdateGrantLookupTimeout bounds one live lookup so that a slow
// store becomes a refusal, never a hang in the API's admission path.
const platformUpdateGrantLookupTimeout = 2 * time.Second

// Audit actions of grant writes (docs/18_platform_update_grants.md).
const (
	// PlatformUpdateGrantAuditIntent is appended to the hash-chained trail
	// before a grant is written. If it cannot be appended, the grant is not
	// written.
	PlatformUpdateGrantAuditIntent = "platform_update_grant.intent"
	// PlatformUpdateGrantAuditCreate records the outcome of a grant write,
	// including refusals.
	PlatformUpdateGrantAuditCreate = "platform_update_grant.create"
	// PlatformUpdateGrantAuditRevokeIntent is appended before a grant is
	// removed. If it cannot be appended, the grant is not revoked.
	PlatformUpdateGrantAuditRevokeIntent = "platform_update_grant.revoke.intent"
	// PlatformUpdateGrantAuditRevoke records the outcome of a revocation,
	// including refusals.
	PlatformUpdateGrantAuditRevoke = "platform_update_grant.revoke"
)

// PlatformUpdateGrantService owns the CFP-121 platform update grants. The
// application wires it, and mounts its routes, only while
// platformUpdateGrants.enabled is true (internal/app).
type PlatformUpdateGrantService interface {
	// Grant writes one explicit grant made by a user in a session. For
	// WORKLOAD_ADMIN it also returns the notification for the cluster's
	// current WORKLOAD_ADMINs (type only; delivery is Phase 2). It refuses
	// the bootstrap basis: a user session never bootstraps.
	Grant(ctx context.Context, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error)
	// Bootstrap writes the installation's first MASTER_ADMIN or LICENSE_ADMIN.
	// Only the installation's workload identity (policy.BootstrapWorkload)
	// may call it, never a user session, and only while the scope is vacant.
	Bootstrap(ctx context.Context, caller domain.PlatformUpdateGrantCaller, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, error)
	// Lookup answers the v1 lookup contract. Every error is "not granted".
	Lookup(ctx context.Context, req domain.PlatformUpdateGrantLookupRequest) domain.PlatformUpdateGrantLookupResponse
	// Revoke removes one grant by its ID on the request of a role holder in a
	// session (domain.AuthorizePlatformUpdateRevocation). It returns the
	// revoked record.
	Revoke(ctx context.Context, req domain.PlatformUpdateGrantRevocationRequest) (*domain.PlatformUpdateGrant, error)
	// RevokeRetired removes one WORKLOAD_ADMIN grant of the retired cluster
	// clusterUID, on the call of the API's retire path, a machine principal.
	RevokeRetired(ctx context.Context, grantID, clusterUID string) (*domain.PlatformUpdateGrant, error)
}

// SessionAuthentication is the authentication evidence of one live session
// in the session registry (docs/iam/04): when it was interactively
// authenticated and with which methods. A refresh never changes either.
type SessionAuthentication struct {
	UserID          string
	SessionID       string
	AuthenticatedAt time.Time
	ExpiresAt       time.Time
	AMR             []string
}

// SessionAuthenticationReader reads one live session. It returns (nil, nil)
// when userID has no live session sessionID.
type SessionAuthenticationReader interface {
	SessionAuthentication(ctx context.Context, userID, sessionID string) (*SessionAuthentication, error)
}

// PlatformUpdatePrincipalReader reads the principal's current status and
// token version.
type PlatformUpdatePrincipalReader interface {
	FindByID(ctx context.Context, id string) (*domain.User, error)
}

// PlatformUpdateTenantVersionReader reads the tenant session version (tver)
// of docs/iam/04. The session registry implements it.
type PlatformUpdateTenantVersionReader interface {
	TenantVersion(ctx context.Context, userID, tenantID string) (int64, error)
}

// PlatformUpdateWorkloadAccountReader tells an account that a workload
// registered (the workload account BFF) from a human principal.
type PlatformUpdateWorkloadAccountReader interface {
	WorkloadAccount(ctx context.Context, user *domain.User) (bool, error)
}

// PlatformUpdateTenantRoleReader reads a user's effective roles in a tenant.
// The identity directory repository implements it.
type PlatformUpdateTenantRoleReader interface {
	GetEffectiveTenantRoles(ctx context.Context, userID, tenantID string) ([]string, []domain.AccessProvenance, error)
}

// NewPlatformUpdateWorkloadAccountReader classifies a user as a workload
// account first by the provisioning marker the workload account BFF stores on
// the users it creates, then, for accounts created before the marker existed,
// by the configured workload account brokers: a user that holds a broker's
// registration role in the broker's tenant is that workload's account. With
// brokers and no role reader, an unmarked user fails closed.
func NewPlatformUpdateWorkloadAccountReader(brokers []config.WorkloadAccountBFFClientConfig, roles PlatformUpdateTenantRoleReader) PlatformUpdateWorkloadAccountReader {
	return &platformUpdateWorkloadAccounts{brokers: slices.Clone(brokers), roles: roles}
}

type platformUpdateWorkloadAccounts struct {
	brokers []config.WorkloadAccountBFFClientConfig
	roles   PlatformUpdateTenantRoleReader
}

func (w *platformUpdateWorkloadAccounts) WorkloadAccount(ctx context.Context, user *domain.User) (bool, error) {
	if user == nil {
		return false, domain.ErrInvalidArgument
	}
	// Any provisioning marker fails closed: only server code that creates
	// accounts for workloads sets one.
	if user.ProvisionedBy != "" {
		return true, nil
	}
	if len(w.brokers) == 0 {
		return false, nil
	}
	if w.roles == nil {
		return false, domain.ErrPlatformUpdateGrantUnavailable
	}
	for _, broker := range w.brokers {
		roles, _, err := w.roles.GetEffectiveTenantRoles(ctx, user.Id, broker.TenantID)
		if err != nil {
			return false, err
		}
		if slices.Contains(roles, broker.Role) {
			return true, nil
		}
	}
	return false, nil
}

// PlatformUpdateGrantOption configures the service.
type PlatformUpdateGrantOption func(*platformUpdateGrantService)

// WithPlatformUpdateWorkloadAccounts sets the workload-account check of the
// grantee. Without it, every grant is refused.
func WithPlatformUpdateWorkloadAccounts(reader PlatformUpdateWorkloadAccountReader) PlatformUpdateGrantOption {
	return func(s *platformUpdateGrantService) { s.workloadAccounts = reader }
}

// PlatformUpdateGrantAuditTrail is the IAM hash-chained, verifiable trail
// (docs/iam/03), *audit.RedisChainSink in production. audit.Discard,
// audit.LogSink and audit.Tee are plain sinks: they cannot verify a chain, so
// they are not a trail and cannot be passed here.
type PlatformUpdateGrantAuditTrail interface {
	audit.Sink
	Verify(ctx context.Context) (audit.VerifyResult, error)
}

// WithPlatformUpdateGrantAudit sets the hash-chained trail every grant write
// is recorded in first, and optional mirrors (the JSON log line) that are
// written after it, best effort. Without a trail every grant write is
// refused.
func WithPlatformUpdateGrantAudit(trail PlatformUpdateGrantAuditTrail, mirrors ...audit.Sink) PlatformUpdateGrantOption {
	return func(s *platformUpdateGrantService) {
		s.audit = trail
		s.mirrors = nil
		for _, mirror := range mirrors {
			if mirror != nil {
				s.mirrors = append(s.mirrors, mirror)
			}
		}
	}
}

// WithPlatformUpdateFreshAuthentication sets the recent-authentication proof
// and the user reader. Without it, every grant is refused and every lookup
// answers not granted: each one reads the principal's current user record.
func WithPlatformUpdateFreshAuthentication(policy domain.PlatformUpdateFreshAuthenticationPolicy, sessions SessionAuthenticationReader, users PlatformUpdatePrincipalReader) PlatformUpdateGrantOption {
	return func(s *platformUpdateGrantService) { s.fresh, s.sessions, s.users = policy, sessions, users }
}

// WithPlatformUpdateNativeClientBinding follows codeAdminCLISessionBinding.
// On, every presented authentication must name the bearer's native client
// (empty for a Console bearer), and Tikti's allow table decides which native
// clients each action accepts. Off, a named native client is refused as an
// unknown field, as before.
func WithPlatformUpdateNativeClientBinding(enabled bool) PlatformUpdateGrantOption {
	return func(s *platformUpdateGrantService) { s.nativeClientBinding = enabled }
}

// platformUpdateNativeAction is one of Tikti's own recent-authentication
// actions.
type platformUpdateNativeAction string

const (
	platformUpdateNativeActionGrant  platformUpdateNativeAction = "grant"
	platformUpdateNativeActionRevoke platformUpdateNativeAction = "revoke"
	platformUpdateNativeActionLookup platformUpdateNativeAction = "lookup"
)

// platformUpdateNativeClientAllowTable is Tikti's per-action allow table for
// native bearers (ADR-0031 revision 11 condition 10, revision 12 condition
// 15). Deny by default: an action absent from the table, or a client absent
// from its entry, is refused. Only the admission (and an authenticated
// re-check) of an apply, a rollback or a license change accepts the CLI
// bearer: `cf update` is the CLI's. Grant writes and revocations stay
// Console-only. The API keeps its own deny-by-default table for the routes a
// native bearer may call at all; this one binds Tikti's own proof.
var platformUpdateNativeClientAllowTable = map[platformUpdateNativeAction][]string{
	platformUpdateNativeActionLookup: {nativeauth.CLIClientID},
}

// nativeClientAllowed applies the allow table to one presented
// authentication, and binds a native bearer to the tenant its login was
// approved for. sessionTenant is the bearer's tid as the API received it.
// Without authentication there is nothing to bind; the recent-authentication
// proof answers as before.
//
// The target binding closes the cross-tenant identity bearer (CFP-121 S3
// security review): a CLI login approved for tenant T, by a principal whose
// home tenant is H, also issues an identity bearer with tid H, principal_tid
// H, the home session's sid and tver, and native_cli_target_tid T. Its tid
// and principal_tid agree, so it does not read as a rewritten session, and
// only T's enrollment was ever checked. Requiring the target to equal the
// session tenant means an admission in H needs a CLI login approved for H,
// which needs H's own CLI enrollment.
func (s *platformUpdateGrantService) nativeClientAllowed(action platformUpdateNativeAction, presented *domain.PlatformUpdateAuthentication, sessionTenant string) error {
	if presented == nil {
		return nil
	}
	if !s.nativeClientBinding {
		if presented.NativeClientID != nil || presented.NativeTargetTenantID != nil {
			return domain.ErrInvalidArgument
		}
		return nil
	}
	if presented.NativeClientID == nil {
		// The API did not say which client the bearer belongs to: ambiguous.
		return domain.ErrInvalidArgument
	}
	client := *presented.NativeClientID
	target := ""
	if presented.NativeTargetTenantID != nil {
		target = *presented.NativeTargetTenantID
	}
	if client == "" {
		// A Console bearer has no native target; one that names a target is
		// contradictory.
		if target != "" {
			return domain.ErrInvalidArgument
		}
		return nil
	}
	if target == "" {
		// A native bearer whose approved target the API did not state:
		// ambiguous.
		return domain.ErrInvalidArgument
	}
	if !slices.Contains(platformUpdateNativeClientAllowTable[action], client) {
		return domain.ErrPlatformUpdateGrantDenied
	}
	if sessionTenant == "" || target != sessionTenant {
		// A bearer for a tenant other than the one its login was approved
		// for (the cross-tenant identity bearer) proves nothing here; no
		// step-up changes that.
		return domain.ErrPlatformUpdateGrantDenied
	}
	return nil
}

type platformUpdateGrantService struct {
	policy   domain.PlatformUpdateGrantPolicy
	repo     repository.PlatformUpdateGrantRepository
	audit    PlatformUpdateGrantAuditTrail
	mirrors  []audit.Sink
	fresh    domain.PlatformUpdateFreshAuthenticationPolicy
	sessions SessionAuthenticationReader
	users    PlatformUpdatePrincipalReader
	// workloadAccounts refuses grantees that a workload registered.
	workloadAccounts PlatformUpdateWorkloadAccountReader
	now              func() time.Time
	newID            func() string
	// nativeClientBinding is codeAdminCLISessionBinding.
	nativeClientBinding bool
}

// NewPlatformUpdateGrantService binds the service to installation policy.
func NewPlatformUpdateGrantService(policy domain.PlatformUpdateGrantPolicy, repo repository.PlatformUpdateGrantRepository, options ...PlatformUpdateGrantOption) PlatformUpdateGrantService {
	return newPlatformUpdateGrantService(policy, repo, time.Now, func() string { return "pug_" + uuid.NewString() }, options...)
}

func newPlatformUpdateGrantService(policy domain.PlatformUpdateGrantPolicy, repo repository.PlatformUpdateGrantRepository, now func() time.Time, newID func() string, options ...PlatformUpdateGrantOption) *platformUpdateGrantService {
	service := &platformUpdateGrantService{policy: policy, repo: repo, now: now, newID: newID}
	for _, option := range options {
		if option != nil {
			option(service)
		}
	}
	return service
}

func (s *platformUpdateGrantService) Grant(ctx context.Context, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error) {
	if s == nil || s.repo == nil || !s.trailReady() {
		return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	if req.Basis == domain.PlatformUpdateGrantBasisBootstrap {
		// Bootstrap is the installation workload's call (Bootstrap); a user
		// session never reaches it.
		s.recordRefusal(ctx, req, false, domain.ErrPlatformUpdateGrantDenied)
		return nil, nil, domain.ErrPlatformUpdateGrantDenied
	}
	return s.write(ctx, req)
}

func (s *platformUpdateGrantService) Bootstrap(ctx context.Context, caller domain.PlatformUpdateGrantCaller, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, error) {
	if s == nil || s.repo == nil || !s.trailReady() {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	if req.Basis != domain.PlatformUpdateGrantBasisBootstrap {
		s.recordRefusal(ctx, req, false, domain.ErrPlatformUpdateGrantDenied)
		return nil, domain.ErrPlatformUpdateGrantDenied
	}
	if err := domain.AuthorizePlatformUpdateBootstrapCaller(s.policy, caller, s.now()); err != nil {
		s.recordRefusal(ctx, req, false, err)
		return nil, err
	}
	// AuthorizePlatformUpdateGrant still requires no session, the reserved
	// grantor, an installation role and, at write time, an empty scope.
	grant, _, err := s.write(ctx, req)
	return grant, err
}

// write authorizes and writes one grant. Its callers decide who may ask:
// Grant for user sessions, Bootstrap for the installation workload.
func (s *platformUpdateGrantService) write(ctx context.Context, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error) {
	requirement, err := domain.AuthorizePlatformUpdateGrant(s.policy, req)
	if err != nil {
		s.recordRefusal(ctx, req, false, err)
		return nil, nil, err
	}
	// Refusals come before the recent-authentication proof, so step-up is
	// never offered for a grant that would be refused anyway.
	if req.Basis != domain.PlatformUpdateGrantBasisBootstrap {
		// AuthorizePlatformUpdateGrant guarantees a session here. No native
		// bearer writes a grant (platformUpdateNativeClientAllowTable).
		if err := s.nativeClientAllowed(platformUpdateNativeActionGrant, req.Session.Authentication, req.Session.SessionTenantID); err != nil {
			s.recordRefusal(ctx, req, true, err)
			return nil, nil, err
		}
		if err := s.checkGrantor(ctx, req, requirement); err != nil {
			s.recordRefusal(ctx, req, true, err)
			return nil, nil, err
		}
	}
	if err := s.checkGrantee(ctx, req); err != nil {
		s.recordRefusal(ctx, req, true, err)
		return nil, nil, err
	}
	if req.Basis != domain.PlatformUpdateGrantBasisBootstrap {
		if _, err := s.freshAuthentication(ctx, req.Grantor, req.Session.Authentication); err != nil {
			s.recordRefusal(ctx, req, true, err)
			return nil, nil, err
		}
		if err := s.checkTenantVersion(ctx, req); err != nil {
			s.recordRefusal(ctx, req, true, err)
			return nil, nil, err
		}
	}
	var grantor *repository.StoredPlatformUpdateGrant
	if requirement.GrantorGrant != nil {
		grantor, err = s.repo.Get(ctx, *requirement.GrantorGrant)
		if err != nil && !errors.Is(err, domain.ErrPlatformUpdateGrantInvariant) {
			s.recordRefusal(ctx, req, true, domain.ErrPlatformUpdateGrantUnavailable)
			return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
		}
		// Only a present, currently valid grant entitles. Nothing else does:
		// no role, membership, JIT elevation or platform privilege is
		// consulted.
		if err != nil || grantor == nil ||
			domain.ValidatePlatformUpdateGrantRecord(s.policy, *requirement.GrantorGrant, grantor.Grant) != nil ||
			!sameClusterOwner(req.Cluster, grantor.Grant.Cluster, requirement.GrantorGrant.Role) {
			s.recordRefusal(ctx, req, true, domain.ErrPlatformUpdateGrantDenied)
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
		s.recordRefusal(ctx, req, true, err)
		return nil, nil, err
	}
	// Write-ahead audit, fail closed: no grant exists without a chained
	// record that precedes it. A failed append (chain contention, Redis
	// unavailable) refuses the write.
	if err := s.record(ctx, s.auditEvent(PlatformUpdateGrantAuditIntent, audit.OutcomeSuccess, req, true, grant.ID, "")); err != nil {
		return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	holders, err := s.repo.Create(ctx, grant, requirement, grantor)
	switch {
	case err == nil:
	case errors.Is(err, domain.ErrPlatformUpdateGrantExists):
		s.recordOutcome(ctx, req, grant.ID, domain.ErrPlatformUpdateGrantExists)
		return nil, nil, domain.ErrPlatformUpdateGrantExists
	case errors.Is(err, repository.ErrPlatformUpdateGrantScopeOccupied),
		errors.Is(err, repository.ErrPlatformUpdateGrantorChanged),
		errors.Is(err, repository.ErrPlatformUpdateGrantScopeFull):
		s.recordOutcome(ctx, req, grant.ID, domain.ErrPlatformUpdateGrantDenied)
		return nil, nil, domain.ErrPlatformUpdateGrantDenied
	default:
		s.recordOutcome(ctx, req, grant.ID, domain.ErrPlatformUpdateGrantUnavailable)
		return nil, nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	s.recordOutcome(ctx, req, grant.ID, nil)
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

// loadPrincipal reads a principal's current user record: a missing record is
// a refusal, a store failure is unavailable.
func (s *platformUpdateGrantService) loadPrincipal(ctx context.Context, principal string) (*domain.User, error) {
	if s.users == nil {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	user, err := s.users.FindByID(ctx, principal)
	switch {
	case errors.Is(err, domain.ErrNotFound), err == nil && (user == nil || user.Id != principal):
		return nil, domain.ErrPlatformUpdateGrantDenied
	case err != nil:
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	return user, nil
}

// checkGrantor binds the grantor's session to its home tenant (the token's
// principal_tid must be the grantor's current CompanyId) and applies the
// grantee rules to the grantor at the moment it delegates (ADR-0031 §1
// "Delegating grantors"), for the role it delegates from: an ADMIN, a
// workload account, an inactive user or a user of the wrong tenant does not
// delegate even while it still holds the entitling grant. For the attach
// basis the grantor is the grantee, held to the requested role.
func (s *platformUpdateGrantService) checkGrantor(ctx context.Context, req domain.PlatformUpdateGrantRequest, requirement domain.PlatformUpdateGrantRequirement) error {
	role := req.Role
	if requirement.GrantorGrant != nil {
		role = requirement.GrantorGrant.Role
	}
	return s.checkSessionHolder(ctx, req.Grantor, req.Session, role, req.Cluster)
}

// checkSessionHolder binds a session principal (a grantor or a revoker) to
// its home tenant, the token's principal_tid, and applies the grantee rules to
// it for the role it acts from; cluster counts only for WORKLOAD_ADMIN.
func (s *platformUpdateGrantService) checkSessionHolder(ctx context.Context, principal string, session *domain.PlatformUpdateGrantSession, role domain.PlatformUpdateRole, cluster *domain.PlatformUpdateClusterOwner) error {
	if session == nil {
		return domain.ErrPlatformUpdateGrantDenied
	}
	user, err := s.loadPrincipal(ctx, principal)
	if err != nil {
		return err
	}
	if tenant := domain.PlatformUpdateUserTenant(user); tenant == "" || tenant != session.PrincipalTenantID {
		return domain.ErrPlatformUpdateGrantDenied
	}
	if role != domain.PlatformUpdateRoleWorkloadAdmin {
		cluster = nil
	}
	return s.granteeEligible(ctx, user, principal, role, cluster)
}

// checkGrantee applies ADR-0031 §1 "The grantee" to the current user record,
// and refuses an account a workload registered.
func (s *platformUpdateGrantService) checkGrantee(ctx context.Context, req domain.PlatformUpdateGrantRequest) error {
	user, err := s.loadPrincipal(ctx, req.Principal)
	if err != nil {
		return err
	}
	return s.granteeEligible(ctx, user, req.Principal, req.Role, req.Cluster)
}

// granteeEligible is the one grantee rule set, applied at grant time (and
// bootstrap) to the requested role and cluster owner, to a delegating grantor
// for the role it delegates from, and at every lookup to the owner the grant
// recorded, so a holder who later gains platform-admin authority, leaves the
// operator tenant, changes tenant, loses its role or becomes a workload
// account no longer holds.
func (s *platformUpdateGrantService) granteeEligible(ctx context.Context, user *domain.User, principal string, role domain.PlatformUpdateRole, cluster *domain.PlatformUpdateClusterOwner) error {
	if !domain.PlatformUpdateGranteeEligible(s.policy, user, principal, role, cluster) {
		return domain.ErrPlatformUpdateGrantDenied
	}
	if s.workloadAccounts == nil {
		return domain.ErrPlatformUpdateGrantUnavailable
	}
	workload, err := s.workloadAccounts.WorkloadAccount(ctx, user)
	switch {
	case err != nil:
		return domain.ErrPlatformUpdateGrantUnavailable
	case workload:
		return domain.ErrPlatformUpdateGrantDenied
	}
	return nil
}

// checkTenantVersion compares the session's tver with the grantor's current
// tenant version for the session tenant, as the token validation does
// (docs/iam/04): a tenant-scoped revocation since the token was issued
// requires a new sign-in.
func (s *platformUpdateGrantService) checkTenantVersion(ctx context.Context, req domain.PlatformUpdateGrantRequest) error {
	var presented int64
	if req.Session.TenantVersion != nil {
		presented = *req.Session.TenantVersion
	}
	return s.tenantVersionCurrent(ctx, req.Grantor, req.Session.SessionTenantID, presented)
}

// tenantVersionCurrent is the one tver rule of grant writes and lookups: the
// presented version must equal principal's current version for tenant.
func (s *platformUpdateGrantService) tenantVersionCurrent(ctx context.Context, principal, tenant string, presented int64) error {
	reader, ok := s.sessions.(PlatformUpdateTenantVersionReader)
	if !ok {
		return domain.ErrPlatformUpdateGrantUnavailable
	}
	current, err := reader.TenantVersion(ctx, principal, tenant)
	if err != nil {
		return domain.ErrPlatformUpdateGrantUnavailable
	}
	if presented != current {
		return domain.ErrPlatformUpdateStepUpRequired
	}
	return nil
}

// freshAuthentication proves recent authentication of principal from the
// session registry and the user record. Missing collaborators fail closed.
func (s *platformUpdateGrantService) freshAuthentication(ctx context.Context, principal string, presented *domain.PlatformUpdateAuthentication) (*domain.PlatformUpdateSessionEvidence, error) {
	if s.sessions == nil || s.users == nil || !s.fresh.Valid() {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	if !presented.Valid() {
		// Classifies a missing sid (step-up) and a malformed one (invalid).
		return nil, domain.VerifyPlatformUpdateFreshAuthentication(s.fresh, s.now(), principal, presented, nil)
	}
	session, err := s.sessions.SessionAuthentication(ctx, principal, presented.SessionID)
	if err != nil {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	var evidence *domain.PlatformUpdateSessionEvidence
	if session != nil {
		user, err := s.users.FindByID(ctx, principal)
		switch {
		case errors.Is(err, domain.ErrNotFound), err == nil && user == nil:
			return nil, domain.ErrPlatformUpdateGrantDenied
		case err != nil:
			return nil, domain.ErrPlatformUpdateGrantUnavailable
		}
		evidence = &domain.PlatformUpdateSessionEvidence{
			UserID: session.UserID, SessionID: session.SessionID, AuthenticatedAt: session.AuthenticatedAt,
			ExpiresAt: session.ExpiresAt, AMR: slices.Clone(session.AMR),
			UserActive: user.Id == principal && user.Status == domain.UserStatusActive, TokenVersion: user.TokenVersion,
		}
	}
	if err := domain.VerifyPlatformUpdateFreshAuthentication(s.fresh, s.now(), principal, presented, evidence); err != nil {
		return nil, err
	}
	return evidence, nil
}

// auditEvent builds one trail entry. Request values are written only when
// they validated, so a refused request cannot inject arbitrary text; the
// session ID and every token value stay out of the trail. A grant on a
// tenant's cluster is also copied to that tenant's stream.
func (s *platformUpdateGrantService) auditEvent(action, outcome string, req domain.PlatformUpdateGrantRequest, authorized bool, grantID, reason string) audit.Event {
	clean := func(valid bool, value string) string {
		if valid {
			return value
		}
		return "invalid"
	}
	validRole := domain.ValidPlatformUpdateRole(req.Role)
	details := map[string]string{
		"role":  clean(validRole, string(req.Role)),
		"scope": clean(validRole && domain.ValidPlatformUpdateScope(s.policy, req.Role, req.Scope), req.Scope),
		"basis": clean(req.Basis == domain.PlatformUpdateGrantBasisBootstrap || req.Basis == domain.PlatformUpdateGrantBasisAttach ||
			req.Basis == domain.PlatformUpdateGrantBasisDelegated, string(req.Basis)),
	}
	if grantID != "" {
		details["grant"] = grantID
	}
	event := audit.Event{
		Time: s.now().UTC(), Action: action, Outcome: outcome,
		Actor:  clean(req.Grantor == domain.PlatformUpdateBootstrapGrantor || domain.ValidPlatformUpdatePrincipal(req.Grantor), req.Grantor),
		Target: clean(domain.ValidPlatformUpdatePrincipal(req.Principal), req.Principal),
		Reason: reason, Details: details,
	}
	if authorized && req.Cluster != nil && req.Cluster.Type == domain.PlatformUpdateClusterOwnerTenant {
		event.TenantID = req.Cluster.TenantID
	}
	return event
}

// trailReady refuses a missing trail, including a typed nil chain.
func (s *platformUpdateGrantService) trailReady() bool {
	if s.audit == nil {
		return false
	}
	if chain, ok := s.audit.(*audit.RedisChainSink); ok && chain == nil {
		return false
	}
	return true
}

// record appends to the trail and, only once that succeeded, to the mirrors.
// The trail's error is the result; a mirror never refuses a write.
func (s *platformUpdateGrantService) record(ctx context.Context, event audit.Event) error {
	if err := s.audit.Record(ctx, event); err != nil {
		return err
	}
	for _, mirror := range s.mirrors {
		_ = mirror.Record(ctx, event)
	}
	return nil
}

// recordRefusal appends a refusal that happened before the write-ahead
// record. It is best effort: a refusal writes nothing to protect.
func (s *platformUpdateGrantService) recordRefusal(ctx context.Context, req domain.PlatformUpdateGrantRequest, authorized bool, cause error) {
	outcome, reason := platformUpdateGrantAuditOutcome(cause)
	_ = s.record(ctx, s.auditEvent(PlatformUpdateGrantAuditCreate, outcome, req, authorized, "", reason))
}

// recordOutcome appends the outcome of a write that the intent record
// already precedes. It is best effort: the intent is the fail-closed record.
func (s *platformUpdateGrantService) recordOutcome(ctx context.Context, req domain.PlatformUpdateGrantRequest, grantID string, cause error) {
	outcome, reason := platformUpdateGrantAuditOutcome(cause)
	_ = s.record(ctx, s.auditEvent(PlatformUpdateGrantAuditCreate, outcome, req, true, grantID, reason))
}

func platformUpdateGrantAuditOutcome(cause error) (string, string) {
	switch {
	case cause == nil:
		return audit.OutcomeSuccess, ""
	case errors.Is(cause, domain.ErrPlatformUpdateStepUpRequired):
		return audit.OutcomeDenied, "step_up_required"
	case errors.Is(cause, domain.ErrPlatformUpdateGrantDenied):
		return audit.OutcomeDenied, "denied"
	case errors.Is(cause, domain.ErrPlatformUpdateGrantExists):
		return audit.OutcomeDenied, "exists"
	case errors.Is(cause, domain.ErrPlatformUpdateGrantNotFound):
		return audit.OutcomeDenied, "not_found"
	case errors.Is(cause, domain.ErrPlatformUpdateGrantLastHolder):
		return audit.OutcomeDenied, "last_holder"
	case errors.Is(cause, domain.ErrInvalidArgument):
		return audit.OutcomeError, "invalid_argument"
	case errors.Is(cause, domain.ErrPlatformUpdateGrantInvariant):
		return audit.OutcomeError, "invariant"
	default:
		return audit.OutcomeError, "unavailable"
	}
}

// sameClusterOwner binds a delegated WORKLOAD_ADMIN grant to the cluster
// owner the grantor's own grant recorded: a recreated tenant (new UID) or a
// changed owner type invalidates the grantor's authority.
func sameClusterOwner(requested, recorded *domain.PlatformUpdateClusterOwner, grantorRole domain.PlatformUpdateRole) bool {
	if grantorRole != domain.PlatformUpdateRoleWorkloadAdmin {
		return recorded == nil
	}
	return requested != nil && recorded != nil && *requested == *recorded
}

// Revoke removes one grant by its ID for a role holder (ADR-0031 §1 and
// revision 8, Phase 2a). The checks are those of a delegated grant write, for
// the revoker: an entitling grant, unchanged at write time; the grantee rules
// at the moment it revokes; a direct session in the scope's tenant without
// platform authority; recent authentication and a current tver. The trail
// records the intent before the store write, fail closed.
func (s *platformUpdateGrantService) Revoke(ctx context.Context, req domain.PlatformUpdateGrantRevocationRequest) (*domain.PlatformUpdateGrant, error) {
	if s == nil || s.repo == nil || !s.trailReady() {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	actor := req.Revoker
	if !domain.ValidPlatformUpdatePrincipal(actor) {
		actor = ""
	}
	stored, err := s.revocationTarget(ctx, req.GrantID)
	if err != nil {
		s.recordRevocation(ctx, actor, req.GrantID, nil, false, err)
		return nil, err
	}
	target := stored.Grant
	requirement, err := domain.AuthorizePlatformUpdateRevocation(s.policy, req, *target)
	if err != nil {
		s.recordRevocation(ctx, actor, req.GrantID, target, false, err)
		return nil, err
	}
	// Refusals come before the recent-authentication proof, as for grants.
	// No native bearer revokes a grant (platformUpdateNativeClientAllowTable).
	if req.Session != nil {
		if err := s.nativeClientAllowed(platformUpdateNativeActionRevoke, req.Session.Authentication, req.Session.SessionTenantID); err != nil {
			s.recordRevocation(ctx, actor, req.GrantID, target, true, err)
			return nil, err
		}
	}
	if err := s.checkSessionHolder(ctx, req.Revoker, req.Session, requirement.RevokerGrant.Role, target.Cluster); err != nil {
		s.recordRevocation(ctx, actor, req.GrantID, target, true, err)
		return nil, err
	}
	if _, err := s.freshAuthentication(ctx, req.Revoker, req.Session.Authentication); err != nil {
		s.recordRevocation(ctx, actor, req.GrantID, target, true, err)
		return nil, err
	}
	var presented int64
	if req.Session.TenantVersion != nil {
		presented = *req.Session.TenantVersion
	}
	if err := s.tenantVersionCurrent(ctx, req.Revoker, req.Session.SessionTenantID, presented); err != nil {
		s.recordRevocation(ctx, actor, req.GrantID, target, true, err)
		return nil, err
	}
	revoker, err := s.repo.Get(ctx, requirement.RevokerGrant)
	if err != nil && !errors.Is(err, domain.ErrPlatformUpdateGrantInvariant) {
		s.recordRevocation(ctx, actor, req.GrantID, target, true, domain.ErrPlatformUpdateGrantUnavailable)
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	// Only a present, currently valid grant entitles; for a tenant's cluster
	// it must have recorded the target's owner.
	if err != nil || revoker == nil ||
		domain.ValidatePlatformUpdateGrantRecord(s.policy, requirement.RevokerGrant, revoker.Grant) != nil ||
		!sameClusterOwner(target.Cluster, revoker.Grant.Cluster, requirement.RevokerGrant.Role) {
		s.recordRevocation(ctx, actor, req.GrantID, target, true, domain.ErrPlatformUpdateGrantDenied)
		return nil, domain.ErrPlatformUpdateGrantDenied
	}
	return s.revoke(ctx, actor, stored, revoker, requirement.KeepOne)
}

// RevokeRetired removes a WORKLOAD_ADMIN grant of a cluster the API retired.
// The API's retire path is a machine principal: it is authenticated by the
// delivery layer and carries no session. It never reaches another cluster's
// grant, MASTER_ADMIN or LICENSE_ADMIN.
func (s *platformUpdateGrantService) RevokeRetired(ctx context.Context, grantID, clusterUID string) (*domain.PlatformUpdateGrant, error) {
	if s == nil || s.repo == nil || !s.trailReady() {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	actor := domain.PlatformUpdateRetireRevoker
	if !domain.ValidPlatformUpdateClusterUID(clusterUID) {
		s.recordRevocation(ctx, actor, grantID, nil, false, domain.ErrInvalidArgument)
		return nil, domain.ErrInvalidArgument
	}
	stored, err := s.revocationTarget(ctx, grantID)
	if err != nil {
		s.recordRevocation(ctx, actor, grantID, nil, false, err)
		return nil, err
	}
	if err := domain.AuthorizePlatformUpdateRetireRevocation(s.policy, grantID, clusterUID, *stored.Grant); err != nil {
		s.recordRevocation(ctx, actor, grantID, stored.Grant, false, err)
		return nil, err
	}
	return s.revoke(ctx, actor, stored, nil, false)
}

// revocationTarget reads the grant an ID names. An unknown ID is not found;
// a broken index or record is refused, and a store failure is unavailable.
func (s *platformUpdateGrantService) revocationTarget(ctx context.Context, grantID string) (*repository.StoredPlatformUpdateGrant, error) {
	if !domain.ValidPlatformUpdateGrantID(grantID) {
		return nil, domain.ErrInvalidArgument
	}
	stored, err := s.repo.GetByID(ctx, grantID)
	switch {
	case errors.Is(err, domain.ErrPlatformUpdateGrantInvariant):
		return nil, domain.ErrPlatformUpdateGrantDenied
	case err != nil:
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	case stored == nil || stored.Grant == nil:
		return nil, domain.ErrPlatformUpdateGrantNotFound
	}
	return stored, nil
}

// revoke appends the intent, fail closed, then removes the grant atomically
// and records the outcome.
func (s *platformUpdateGrantService) revoke(ctx context.Context, actor string, target, revoker *repository.StoredPlatformUpdateGrant, keepOne bool) (*domain.PlatformUpdateGrant, error) {
	grant := target.Grant
	if err := s.record(ctx, s.revocationEvent(PlatformUpdateGrantAuditRevokeIntent, audit.OutcomeSuccess, actor, grant.ID, grant, true, "")); err != nil {
		return nil, domain.ErrPlatformUpdateGrantUnavailable
	}
	err := s.repo.Revoke(ctx, target, revoker, keepOne)
	switch {
	case err == nil:
	case errors.Is(err, domain.ErrPlatformUpdateGrantNotFound), errors.Is(err, domain.ErrPlatformUpdateGrantLastHolder):
	case errors.Is(err, repository.ErrPlatformUpdateGrantChanged), errors.Is(err, repository.ErrPlatformUpdateRevokerChanged):
		err = domain.ErrPlatformUpdateGrantDenied
	default:
		err = domain.ErrPlatformUpdateGrantUnavailable
	}
	s.recordRevocation(ctx, actor, grant.ID, grant, true, err)
	if err != nil {
		return nil, err
	}
	return grant, nil
}

// revocationEvent builds one trail entry of a revocation. Values are written
// only when they validated; the session ID and token values never are. A
// grant on a tenant's cluster is also copied to that tenant's stream once the
// revocation is authorized.
func (s *platformUpdateGrantService) revocationEvent(action, outcome, actor, grantID string, target *domain.PlatformUpdateGrant, authorized bool, reason string) audit.Event {
	if actor == "" {
		actor = "invalid"
	}
	details := map[string]string{"grant": "invalid"}
	if domain.ValidPlatformUpdateGrantID(grantID) {
		details["grant"] = grantID
	}
	event := audit.Event{Time: s.now().UTC(), Action: action, Outcome: outcome, Actor: actor, Target: "unknown", Reason: reason, Details: details}
	if target != nil {
		event.Target = target.Principal
		details["role"], details["scope"], details["basis"] = string(target.Role), target.Scope, string(target.Basis)
		if authorized && target.Cluster != nil && target.Cluster.Type == domain.PlatformUpdateClusterOwnerTenant {
			event.TenantID = target.Cluster.TenantID
		}
	}
	return event
}

// recordRevocation appends a revocation's outcome, best effort: the intent is
// the fail-closed record.
func (s *platformUpdateGrantService) recordRevocation(ctx context.Context, actor, grantID string, target *domain.PlatformUpdateGrant, authorized bool, cause error) {
	outcome, reason := platformUpdateGrantAuditOutcome(cause)
	_ = s.record(ctx, s.revocationEvent(PlatformUpdateGrantAuditRevoke, outcome, actor, grantID, target, authorized, reason))
}

// Lookup answers the v1 lookup. A request that names a grant (GrantID, recheck
// only) is granted only if that exact grant is the active grant of the
// principal, role and scope asked and passes every other check; each refusal
// of such a request carries a stable reason. Without GrantID the answer is
// exactly as before, and never carries a reason.
func (s *platformUpdateGrantService) Lookup(ctx context.Context, req domain.PlatformUpdateGrantLookupRequest) (response domain.PlatformUpdateGrantLookupResponse) {
	named := req.GrantID != ""
	defer func() {
		if recover() != nil {
			response = domain.NotGrantedPlatformUpdateLookup()
			if named {
				response.Reason = domain.PlatformUpdateGrantLookupReasonUnavailable
			}
		}
	}()
	response, reason := s.lookup(ctx, req)
	if named && !response.Granted {
		response.Reason = reason
	}
	return response
}

// lookup returns the answer and, for a refusal, its reason. Lookup passes the
// reason on only to a request that named a grant.
func (s *platformUpdateGrantService) lookup(ctx context.Context, req domain.PlatformUpdateGrantLookupRequest) (domain.PlatformUpdateGrantLookupResponse, domain.PlatformUpdateGrantLookupReason) {
	response := domain.NotGrantedPlatformUpdateLookup()
	if s == nil || s.repo == nil || s.users == nil || ctx == nil {
		return response, domain.PlatformUpdateGrantLookupReasonUnavailable
	}
	// The purpose has no default, and an admission is never answered without
	// the recent-authentication proof (ADR-0031 revision 8, Phase 2a). A grant
	// ID binds a re-check to its admitted grant: an admission has none yet.
	if req.Version != domain.PlatformUpdateGrantLookupVersion ||
		!req.Purpose.Valid() || (req.Purpose == domain.PlatformUpdateGrantLookupPurposeAdmission && req.Authentication == nil) ||
		!domain.ValidPlatformUpdatePrincipal(req.Principal) || !domain.ValidPlatformUpdateRole(req.Role) ||
		(req.Role == domain.PlatformUpdateRoleWorkloadAdmin) != (req.Cluster != nil) ||
		(req.GrantID != "" && (req.Purpose != domain.PlatformUpdateGrantLookupPurposeRecheck || !domain.ValidPlatformUpdateGrantID(req.GrantID))) {
		return response, domain.PlatformUpdateGrantLookupReasonInvalid
	}
	if !domain.ValidPlatformUpdateScope(s.policy, req.Role, req.Scope) {
		// Well formed, but not a scope this installation holds.
		return response, domain.PlatformUpdateGrantLookupReasonDenied
	}
	// The bearer's native client must be listed for the lookup, and a native
	// bearer's approved target must be its session tenant; a refusal here
	// never offers step-up.
	if req.Authentication != nil {
		if err := s.nativeClientAllowed(platformUpdateNativeActionLookup, req.Authentication, req.Authentication.SessionTenantID); err != nil {
			return response, platformUpdateGrantLookupReason(err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, platformUpdateGrantLookupTimeout)
	defer cancel()
	key := domain.PlatformUpdateGrantKey{Principal: req.Principal, Role: req.Role, Scope: req.Scope}
	stored, err := s.repo.Get(ctx, key)
	switch {
	case ctx.Err() != nil:
		return response, domain.PlatformUpdateGrantLookupReasonUnavailable
	case errors.Is(err, domain.ErrPlatformUpdateGrantInvariant):
		return response, domain.PlatformUpdateGrantLookupReasonDenied
	case err != nil:
		return response, domain.PlatformUpdateGrantLookupReasonUnavailable
	case stored == nil || stored.Grant == nil:
		// Never granted, or revoked: the admitted grant is not active.
		return response, domain.PlatformUpdateGrantLookupReasonNotActive
	}
	if domain.ValidatePlatformUpdateGrantRecord(s.policy, key, stored.Grant) != nil {
		return response, domain.PlatformUpdateGrantLookupReasonDenied
	}
	// A named grant must be the very grant in force for this key: a grant
	// revoked and re-granted, or any other grant's ID, is not the authority
	// the operation was admitted under.
	if req.GrantID != "" && stored.Grant.ID != req.GrantID {
		return response, domain.PlatformUpdateGrantLookupReasonNotActive
	}
	// The cluster's current owner must be the one the grant recorded: a
	// recreated tenant (new UID), a re-attached cluster or a changed owner
	// type leaves the grant without effect.
	if req.Role == domain.PlatformUpdateRoleWorkloadAdmin && (stored.Grant.Cluster == nil || *req.Cluster != *stored.Grant.Cluster) {
		return response, domain.PlatformUpdateGrantLookupReasonMismatch
	}
	// The principal must still be an eligible grantee under the grant-time
	// rules (ADR-0031 §1 "The grantee"), whether or not the request carries
	// authentication: an existing, active human, not a workload account, with
	// no persisted platform-admin authority; for an installation-scope role, a
	// user of the operator tenant; on a tenant's cluster, a member of the
	// tenant the grant recorded.
	user, err := s.loadPrincipal(ctx, req.Principal)
	if err == nil {
		err = s.granteeEligible(ctx, user, req.Principal, req.Role, stored.Grant.Cluster)
	}
	switch {
	case ctx.Err() != nil:
		return response, domain.PlatformUpdateGrantLookupReasonUnavailable
	case err != nil:
		return response, platformUpdateGrantLookupReason(err)
	}
	granted := domain.PlatformUpdateGrantLookupResponse{
		Version: domain.PlatformUpdateGrantLookupVersion, Granted: true,
		GrantID: stored.Grant.ID, Grantor: stored.Grant.Grantor,
	}
	if req.Authentication == nil {
		return granted, ""
	}
	// The grant is valid; it is granted for this request only if the
	// principal also authenticated recently in the presented session and the
	// bearer's tver is current for its tenant, as for a grant write.
	if !req.Authentication.ValidLookupTenant() {
		return response, domain.PlatformUpdateGrantLookupReasonInvalid
	}
	// The presented session must be in the tenant the role belongs to: the
	// principal's home tenant, which the grantee rules above bound to the
	// operator tenant or to the cluster's tenant. A session in any other
	// tenant is not this role's session; no step-up can change that.
	if req.Authentication.SessionTenantID != domain.PlatformUpdateUserTenant(user) {
		return response, domain.PlatformUpdateGrantLookupReasonMismatch
	}
	evidence, err := s.freshAuthentication(ctx, req.Principal, req.Authentication)
	if err == nil {
		err = s.tenantVersionCurrent(ctx, req.Principal, req.Authentication.SessionTenantID, req.Authentication.PresentedTenantVersion())
	}
	switch {
	case ctx.Err() != nil:
		return response, domain.PlatformUpdateGrantLookupReasonUnavailable
	case err == nil:
		authenticatedAt := evidence.AuthenticatedAt.UTC()
		granted.AuthenticatedAt = &authenticatedAt
		return granted, ""
	case errors.Is(err, domain.ErrPlatformUpdateStepUpRequired):
		response.StepUpRequired = true
		return response, domain.PlatformUpdateGrantLookupReasonStepUp
	default:
		return response, platformUpdateGrantLookupReason(err)
	}
}

// platformUpdateGrantLookupReason maps a service error to the closed lookup
// reasons; anything unrecognized is a denial.
func platformUpdateGrantLookupReason(err error) domain.PlatformUpdateGrantLookupReason {
	switch {
	case errors.Is(err, domain.ErrPlatformUpdateStepUpRequired):
		return domain.PlatformUpdateGrantLookupReasonStepUp
	case errors.Is(err, domain.ErrInvalidArgument):
		return domain.PlatformUpdateGrantLookupReasonInvalid
	case errors.Is(err, domain.ErrPlatformUpdateGrantUnavailable):
		return domain.PlatformUpdateGrantLookupReasonUnavailable
	default:
		return domain.PlatformUpdateGrantLookupReasonDenied
	}
}
