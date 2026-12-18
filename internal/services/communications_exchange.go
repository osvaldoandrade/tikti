package services

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/codeqbinding"
	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Stable CFP-122 refusal codes. Authority A denials are "Authority" + the
// closed contract-2A reason (for example AuthorityNoBinding), as for the
// ADR-0022 C3 grant. Subject, tenant and expiry refusals reuse the C3 codes.
const (
	CommunicationsCodeIssued               = "Issued"
	CommunicationsCodeFeatureDisabled      = "CommunicationsFeatureDisabled"
	CommunicationsCodeInvalidRequest       = "CommunicationsInvalidRequest"
	CommunicationsCodeIdentityMismatch     = "CommunicationsIdentityMismatch"
	CommunicationsCodeRateLimited          = "CommunicationsRateLimited"
	CommunicationsCodeAuthorityBusy        = "CommunicationsAuthorityBusy"
	CommunicationsCodeAuthorityUnavailable = "CommunicationsAuthorityUnavailable"
	CommunicationsCodeGrantDenied          = "CommunicationsGrantDenied"

	communicationsMinimumTTL = 30 * time.Second
	// communicationsMaximumTTL is the contract-1 hard bound of every
	// Communications token, whatever the configuration says.
	communicationsMaximumTTL = 300 * time.Second
	communicationsRateWindow = time.Minute

	communicationsBranchWorkload = "workload"
	communicationsBranchService  = "service"
)

// CommunicationsWorkloadExchangeConfig is the trusted configuration of the
// workload branch (communicationsAccess: true).
type CommunicationsWorkloadExchangeConfig struct {
	Enabled              bool
	AccessTokenTTL       time.Duration
	MaximumConcurrent    int
	PerIdentityPerMinute int
}

// CommunicationsServiceIdentity pins the Communications service's projected
// identity. Namespace and ServiceAccount are fixed by the contract.
type CommunicationsServiceIdentity struct {
	Issuer            string
	ClusterRef        string
	ServiceAccountUID string
}

// CommunicationsServiceExchangeConfig is the trusted configuration of the
// machine branch (communicationsGrant: Publish|Subscribe).
type CommunicationsServiceExchangeConfig struct {
	Enabled              bool
	Identity             CommunicationsServiceIdentity
	AccessTokenTTL       time.Duration
	MaximumConcurrent    int
	PerIdentityPerMinute int
}

type communicationsBranch struct {
	enabled  bool
	ttl      time.Duration
	tenants  CodeQTopicTenantReader
	limiter  *codeqbinding.IdentityRateLimiter
	inflight chan struct{}
}

func newCommunicationsBranch(enabled bool, ttl time.Duration, concurrent, perMinute int, tenants CodeQTopicTenantReader) communicationsBranch {
	branch := communicationsBranch{enabled: enabled, ttl: ttl, tenants: tenants}
	if concurrent > 0 && concurrent <= 32 {
		branch.inflight = make(chan struct{}, concurrent)
	}
	// Each branch owns its limiter: it is never shared with the CodeQ binding,
	// managed Logs or AI limiters, nor between the two Communications branches.
	if perMinute > 0 && perMinute <= 60 {
		branch.limiter = codeqbinding.NewIdentityRateLimiter(perMinute, communicationsRateWindow)
	}
	return branch
}

func (b *communicationsBranch) ready() bool {
	return b.tenants != nil && b.limiter != nil && b.inflight != nil &&
		b.ttl >= communicationsMinimumTTL && b.ttl <= communicationsMaximumTTL
}

type communicationsWorkloadExchange struct {
	communicationsBranch
	authority communications.BindingAuthority
}

type communicationsServiceExchange struct {
	communicationsBranch
	identity  CommunicationsServiceIdentity
	authority communications.GrantAuthority
}

// WithCommunicationsWorkload installs the CFP-122 workload branch. Disabled
// (or absent) answers every communicationsAccess request with 403
// CommunicationsFeatureDisabled.
func WithCommunicationsWorkload(cfg CommunicationsWorkloadExchangeConfig, authority communications.BindingAuthority, tenants CodeQTopicTenantReader) WorkloadIdentityServiceOption {
	return func(s *workloadIdentityService) {
		s.communicationsWorkload = &communicationsWorkloadExchange{
			communicationsBranch: newCommunicationsBranch(cfg.Enabled, cfg.AccessTokenTTL, cfg.MaximumConcurrent, cfg.PerIdentityPerMinute, tenants),
			authority:            authority,
		}
	}
}

// WithCommunicationsService installs the CFP-122 machine branch. Disabled (or
// absent) answers every communicationsGrant request with 403
// CommunicationsFeatureDisabled.
func WithCommunicationsService(cfg CommunicationsServiceExchangeConfig, authority communications.GrantAuthority, tenants CodeQTopicTenantReader) WorkloadIdentityServiceOption {
	return func(s *workloadIdentityService) {
		s.communicationsService = &communicationsServiceExchange{
			communicationsBranch: newCommunicationsBranch(cfg.Enabled, cfg.AccessTokenTTL, cfg.MaximumConcurrent, cfg.PerIdentityPerMinute, tenants),
			identity:             cfg.Identity,
			authority:            authority,
		}
	}
}

// communicationsRequested reports whether a request touches Communications in
// any way: a grant field, its settings selector or kind, the reserved audience
// or a reserved scope. Every such request is decided by the Communications
// branches only, so the audience can never be issued elsewhere.
func communicationsRequested(req domain.WorkloadTokenExchangeReq) bool {
	if req.CommunicationsAccess || req.CommunicationsGrant != "" || req.SettingsUID != "" || req.SettingsGeneration != 0 ||
		req.LogsGrantKind == communications.GrantKind || communications.ReservedAudience(req.Audience) {
		return true
	}
	return slices.ContainsFunc(req.Scopes, func(scope string) bool {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(scope)), "code-admin:communications:")
	})
}

// communicationsDecision is the redacted per-exchange audit record. It never
// holds a subject token, access token, assertion or any hash of them.
type communicationsDecision struct {
	branch            string
	correlationID     string
	code              string
	tenantID          string
	clusterRef        string
	namespace         string
	serviceAccount    string
	serviceAccountUID string
	podUID            string
	grant             string
	bindingUID        string
	bindingGeneration int64
	settingsUID       string
	authorityResult   string
	authorityStatus   int
	authorityReason   string
	jti               string
	exp               int64
}

func (d *communicationsDecision) refuse(status int, code string, retryAfter int) *domain.WorkloadExchangeError {
	d.code = code
	return &domain.WorkloadExchangeError{Status: status, Code: code, CorrelationID: d.correlationID, RetryAfterSeconds: retryAfter}
}

func (s *workloadIdentityService) exchangeCommunications(ctx context.Context, req domain.WorkloadTokenExchangeReq) (*domain.WorkloadTokenExchangeResp, error) {
	decision := &communicationsDecision{correlationID: uuid.NewString(), tenantID: req.TenantID}
	response, refusal := s.communicationsProcedure(ctx, req, decision)
	s.recordCommunicationsDecision(decision, refusal)
	if refusal != nil {
		return nil, refusal
	}
	return response, nil
}

func (s *workloadIdentityService) communicationsProcedure(ctx context.Context, req domain.WorkloadTokenExchangeReq, decision *communicationsDecision) (*domain.WorkloadTokenExchangeResp, *domain.WorkloadExchangeError) {
	// Exactly one grant field: never combined with Logs, CodeQ topic or AI
	// grants, and never both Communications branches (or neither).
	otherGrant := req.CodeQTopicID != "" || req.LogsGrant != "" || req.LogsConfigUID != "" || req.LogsConfigGeneration != 0 ||
		req.AIGrant != "" || req.UserToken != ""
	if otherGrant || req.CommunicationsAccess == (req.CommunicationsGrant != "") {
		return nil, decision.refuse(http.StatusBadRequest, CommunicationsCodeInvalidRequest, 0)
	}
	if req.CommunicationsAccess {
		decision.branch = communicationsBranchWorkload
		return s.communicationsWorkloadProcedure(ctx, req, decision)
	}
	decision.branch = communicationsBranchService
	return s.communicationsServiceProcedure(ctx, req, decision)
}

// verifiedCommunicationsSubject verifies the projected token and requires a
// canonical, Pod-bound subject from a trusted clusterRef.
func (s *workloadIdentityService) verifiedCommunicationsSubject(ctx context.Context, req domain.WorkloadTokenExchangeReq, decision *communicationsDecision) (domain.WorkloadSubject, *domain.WorkloadExchangeError) {
	if strings.TrimSpace(req.SubjectToken) == "" {
		return domain.WorkloadSubject{}, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeSubjectTokenInvalid, 0)
	}
	subject, err := s.VerifyProjectedToken(ctx, req.SubjectToken)
	if err != nil {
		if errors.Is(err, domain.ErrWorkloadTokenInvalid) {
			return domain.WorkloadSubject{}, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeSubjectTokenInvalid, 0)
		}
		return domain.WorkloadSubject{}, decision.refuse(http.StatusServiceUnavailable, CodeQBindingCodeIdentityUnavailable, 0)
	}
	canonical, canonicalOK := domain.ParseWorkloadSubject(subject.Subject)
	if !canonicalOK || canonical.Subject != subject.Subject || canonical.Namespace != subject.Namespace ||
		canonical.ServiceAccount != subject.ServiceAccount || subject.ExpiresAt.IsZero() {
		return domain.WorkloadSubject{}, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeSubjectTokenInvalid, 0)
	}
	decision.namespace, decision.serviceAccount = subject.Namespace, subject.ServiceAccount
	decision.serviceAccountUID, decision.podUID = subject.ServiceAccountUID, subject.PodUID
	if subject.ServiceAccountUID == "" || subject.PodUID == "" {
		return domain.WorkloadSubject{}, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeUnboundSubjectToken, 0)
	}
	if !codeqbinding.ValidCanonicalUUID(subject.ServiceAccountUID) || !codeqbinding.ValidCanonicalUUID(subject.PodUID) {
		return domain.WorkloadSubject{}, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeSubjectTokenInvalid, 0)
	}
	if subject.ClusterRef == "" || !domain.ValidWorkloadClusterRef(subject.ClusterRef) {
		return domain.WorkloadSubject{}, decision.refuse(http.StatusForbidden, CodeQBindingCodeIssuerAmbiguous, 0)
	}
	decision.clusterRef = subject.ClusterRef
	return subject, nil
}

// admitCommunications applies the tenant, per-identity limit and concurrency
// steps of one branch. The returned release must be called after the
// authority call.
func (s *workloadIdentityService) admitCommunications(ctx context.Context, branch *communicationsBranch, tenantID string, subject domain.WorkloadSubject, decision *communicationsDecision) (func(), *domain.WorkloadExchangeError) {
	now := s.now().UTC()
	tenant, err := branch.tenants.GetRetained(ctx, tenantID, now)
	if err != nil {
		return nil, decision.refuse(http.StatusServiceUnavailable, CodeQBindingCodeIdentityUnavailable, 0)
	}
	if !activeTenant(tenant, tenantID, now) {
		return nil, decision.refuse(http.StatusForbidden, CodeQBindingCodeTenantInactive, 0)
	}
	key := codeqbinding.IdentityKey(subject.ClusterRef, subject.Namespace, subject.ServiceAccount, subject.PodUID)
	if allowed, retryAfter := branch.limiter.Allow(key); !allowed {
		return nil, decision.refuse(http.StatusTooManyRequests, CommunicationsCodeRateLimited, retryAfter)
	}
	select {
	case branch.inflight <- struct{}{}:
		return func() { <-branch.inflight }, nil
	default:
		return nil, decision.refuse(http.StatusServiceUnavailable, CommunicationsCodeAuthorityBusy, 1)
	}
}

// communicationsTTL is min(configured, 300 s, remaining subject lifetime) and
// at least 30 s.
func communicationsTTL(configured time.Duration, subject domain.WorkloadSubject, issuedAt time.Time) (time.Duration, bool) {
	ttl := min(configured, communicationsMaximumTTL)
	if remaining := subject.ExpiresAt.Sub(issuedAt).Truncate(time.Second); remaining < ttl {
		ttl = remaining
	}
	return ttl, ttl >= communicationsMinimumTTL
}

// authorityFailure maps a failed authority call to the 503 refusal. Only an
// authority that said it is busy (429/503) earns Retry-After.
func authorityFailure(err error, decision *communicationsDecision) *domain.WorkloadExchangeError {
	class, status := communications.ClassifyFailure(err)
	decision.authorityResult, decision.authorityStatus = codeqBindingAuthorityFailureResult(class), status
	retryAfter := 0
	if class == codeqbinding.FailureThrottled {
		retryAfter = 1
	}
	return decision.refuse(http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable, retryAfter)
}

func (s *workloadIdentityService) communicationsWorkloadProcedure(ctx context.Context, req domain.WorkloadTokenExchangeReq, decision *communicationsDecision) (*domain.WorkloadTokenExchangeResp, *domain.WorkloadExchangeError) {
	exchange := s.communicationsWorkload
	if exchange == nil || !exchange.enabled {
		return nil, decision.refuse(http.StatusForbidden, CommunicationsCodeFeatureDisabled, 0)
	}
	// The request names only the tenant and the exact audience. Scopes,
	// policy and binding come from the authority; settings fields belong to
	// the machine branch.
	if req.SubjectTokenType != domain.WorkloadSubjectTokenType || req.Audience != communications.Audience ||
		len(req.Scopes) != 0 || req.LogsGrantKind != "" || req.SettingsUID != "" || req.SettingsGeneration != 0 ||
		!tenantIDPattern.MatchString(req.TenantID) {
		return nil, decision.refuse(http.StatusBadRequest, CommunicationsCodeInvalidRequest, 0)
	}
	if exchange.authority == nil || !exchange.ready() {
		return nil, decision.refuse(http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable, 0)
	}
	subject, refusal := s.verifiedCommunicationsSubject(ctx, req, decision)
	if refusal != nil {
		return nil, refusal
	}
	release, refusal := s.admitCommunications(ctx, &exchange.communicationsBranch, req.TenantID, subject, decision)
	if refusal != nil {
		return nil, refusal
	}
	request := communications.BindingRequest{
		SchemaVersion: communications.BindingSchemaVersion, RequestID: decision.correlationID, TenantID: req.TenantID,
		ClusterRef: subject.ClusterRef, Namespace: subject.Namespace, ServiceAccountName: subject.ServiceAccount,
		ServiceAccountUID: subject.ServiceAccountUID, PodUID: subject.PodUID,
	}
	result, refusal := func() (communications.BindingDecision, *domain.WorkloadExchangeError) {
		defer release()
		assertion, err := s.signCodeQBindingAssertion()
		if err != nil {
			return communications.BindingDecision{}, decision.refuse(http.StatusServiceUnavailable, CodeQBindingCodeIdentityUnavailable, 0)
		}
		result, err := exchange.authority.AuthorizeBinding(ctx, request, assertion)
		if err != nil {
			return communications.BindingDecision{}, authorityFailure(err, decision)
		}
		if !communications.ValidBindingDecision(request, result) {
			// Defence in depth for authorities other than BindingClient.
			decision.authorityResult = codeqBindingAuthorityInvalid
			return communications.BindingDecision{}, decision.refuse(http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable, 0)
		}
		return result, nil
	}()
	if refusal != nil {
		return nil, refusal
	}
	decision.authorityStatus, decision.authorityReason = http.StatusOK, result.Reason
	if !result.IsAllowed() {
		decision.authorityResult = codeqBindingAuthorityDenied
		return nil, decision.refuse(http.StatusForbidden, "Authority"+result.Reason, 0)
	}
	decision.authorityResult = codeqBindingAuthorityAllowed
	binding := *result.Binding
	decision.grant, decision.bindingUID, decision.bindingGeneration, decision.settingsUID = binding.Policy, binding.UID, binding.Generation, binding.SettingsUID
	// Scopes are derived from the policy here; ValidBindingDecision already
	// required the authority's list to be exactly this set.
	scopes, _ := communications.PolicyScopes(binding.Policy)
	issuedAt := s.now().UTC().Truncate(time.Second)
	ttl, valid := communicationsTTL(exchange.ttl, subject, issuedAt)
	if !valid {
		return nil, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeSubjectTokenExpiring, 0)
	}
	signed, jti, exp, err := s.signCommunicationsToken(subject, req.TenantID, scopes, binding, issuedAt, ttl)
	if err != nil {
		return nil, decision.refuse(http.StatusServiceUnavailable, CodeQBindingCodeIdentityUnavailable, 0)
	}
	decision.code, decision.jti, decision.exp = CommunicationsCodeIssued, jti, exp
	return &domain.WorkloadTokenExchangeResp{
		AccessToken: signed, TokenType: "Bearer", ExpiresIn: int(ttl / time.Second), Audience: communications.Audience,
		Scopes: slices.Clone(scopes), TenantID: req.TenantID,
	}, nil
}

// signCommunicationsToken mints exactly the contract-1 claim set.
func (s *workloadIdentityService) signCommunicationsToken(subject domain.WorkloadSubject, tenantID string, scopes []string, binding communications.Binding, issuedAt time.Time, ttl time.Duration) (string, string, int64, error) {
	if s.issuer == "" || s.keyID == "" {
		return "", "", 0, domain.ErrWorkloadIdentityUnavailable
	}
	key, err := s.signingKey()
	if err != nil {
		return "", "", 0, err
	}
	jti := uuid.NewString()
	exp := issuedAt.Add(ttl).Unix()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":         s.issuer,
		"aud":         communications.Audience,
		"sub":         CodeQBindingSubject(subject.ClusterRef, subject.Namespace, subject.ServiceAccount, subject.PodUID),
		"tid":         tenantID,
		"scope":       strings.Join(scopes, " "),
		"cluster_ref": subject.ClusterRef,
		"cfg":         communications.GrantMarker,
		communications.BindingClaim: map[string]any{
			"uid": binding.UID, "generation": binding.Generation, "policy": binding.Policy,
			"serviceUID": binding.ServiceUID, "saUID": binding.ServiceAccountUID, "settingsUID": binding.SettingsUID,
		},
		"iat": issuedAt.Unix(),
		"exp": exp,
		"jti": jti,
	})
	token.Header["kid"] = s.keyID
	signed, err := token.SignedString(key)
	return signed, jti, exp, err
}

// communicationsServiceGrant derives the audience and exact scopes of a
// machine grant. Duplicates and whitespace variants are refused.
func communicationsServiceGrant(grant string) (string, []string, bool) {
	switch grant {
	case communications.GrantPublish:
		return domain.WorkloadProducerAudience, codeqPublishScopes, true
	case communications.GrantSubscribe:
		return domain.WorkloadWorkerAudience, codeqSubscribeScopes, true
	default:
		return "", nil, false
	}
}

func (e *communicationsServiceExchange) pinned(subject domain.WorkloadSubject) bool {
	pin := e.identity
	return pin.Issuer != "" && pin.ClusterRef != "" && pin.ServiceAccountUID != "" &&
		subject.Issuer == pin.Issuer && subject.ClusterRef == pin.ClusterRef &&
		subject.Namespace == communications.ServiceNamespace && subject.ServiceAccount == communications.ServiceAccountName &&
		subject.ServiceAccountUID == pin.ServiceAccountUID
}

func (s *workloadIdentityService) communicationsServiceProcedure(ctx context.Context, req domain.WorkloadTokenExchangeReq, decision *communicationsDecision) (*domain.WorkloadTokenExchangeResp, *domain.WorkloadExchangeError) {
	decision.grant, decision.settingsUID = req.CommunicationsGrant, req.SettingsUID
	exchange := s.communicationsService
	if exchange == nil || !exchange.enabled {
		return nil, decision.refuse(http.StatusForbidden, CommunicationsCodeFeatureDisabled, 0)
	}
	audience, scopes, known := communicationsServiceGrant(req.CommunicationsGrant)
	requested := slices.Clone(req.Scopes)
	slices.Sort(requested)
	if !known || req.SubjectTokenType != domain.WorkloadSubjectTokenType || req.LogsGrantKind != communications.GrantKind ||
		req.Audience != audience || !slices.Equal(requested, scopes) || !tenantIDPattern.MatchString(req.TenantID) ||
		!communications.ValidOpaqueID(req.SettingsUID) || req.SettingsGeneration < 1 || req.SettingsGeneration > 1<<53 {
		return nil, decision.refuse(http.StatusBadRequest, CommunicationsCodeInvalidRequest, 0)
	}
	if exchange.authority == nil || !exchange.ready() {
		return nil, decision.refuse(http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable, 0)
	}
	subject, refusal := s.verifiedCommunicationsSubject(ctx, req, decision)
	if refusal != nil {
		return nil, refusal
	}
	if !exchange.pinned(subject) {
		return nil, decision.refuse(http.StatusForbidden, CommunicationsCodeIdentityMismatch, 0)
	}
	release, refusal := s.admitCommunications(ctx, &exchange.communicationsBranch, req.TenantID, subject, decision)
	if refusal != nil {
		return nil, refusal
	}
	request := communications.GrantRequest{
		SchemaVersion: communications.GrantSchemaVersion, RequestID: decision.correlationID,
		Operation: communications.GrantOperation, GrantKind: communications.GrantKind, Grant: req.CommunicationsGrant,
		Identity: communications.Identity{
			ClusterRef: subject.ClusterRef, Namespace: subject.Namespace, ServiceAccountName: subject.ServiceAccount,
			ServiceAccountUID: subject.ServiceAccountUID, PodUID: subject.PodUID,
		},
		TenantID: req.TenantID, SettingsUID: req.SettingsUID, SettingsGeneration: req.SettingsGeneration,
	}
	result, refusal := func() (communications.GrantDecision, *domain.WorkloadExchangeError) {
		defer release()
		assertion, err := s.signCodeQBindingAssertion()
		if err != nil {
			return communications.GrantDecision{}, decision.refuse(http.StatusServiceUnavailable, CodeQBindingCodeIdentityUnavailable, 0)
		}
		result, err := exchange.authority.AuthorizeGrant(ctx, request, assertion)
		if err != nil {
			return communications.GrantDecision{}, authorityFailure(err, decision)
		}
		if !communications.ValidGrantDecision(request, result) {
			decision.authorityResult = codeqBindingAuthorityInvalid
			return communications.GrantDecision{}, decision.refuse(http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable, 0)
		}
		return result, nil
	}()
	if refusal != nil {
		return nil, refusal
	}
	decision.authorityStatus, decision.authorityReason = http.StatusOK, result.Reason
	if !result.IsAllowed() {
		decision.authorityResult = codeqBindingAuthorityDenied
		return nil, decision.refuse(http.StatusForbidden, CommunicationsCodeGrantDenied, 0)
	}
	decision.authorityResult = codeqBindingAuthorityAllowed
	decision.bindingUID, decision.bindingGeneration = req.SettingsUID, req.SettingsGeneration
	issuedAt := s.now().UTC().Truncate(time.Second)
	ttl, valid := communicationsTTL(exchange.ttl, subject, issuedAt)
	if !valid {
		return nil, decision.refuse(http.StatusUnauthorized, CodeQBindingCodeSubjectTokenExpiring, 0)
	}
	// The CodeQ binding claim is bound to the settings UID and generation; its
	// topicId is the tenant's own cf-communications topic, as CodeQ requires
	// topicId == tid + "." + eventType.
	binding := codeqbinding.Binding{
		BindingUID: req.SettingsUID, Generation: req.SettingsGeneration, TopicID: req.TenantID + "." + communications.TopicName,
		TopicName: communications.TopicName, Policy: req.CommunicationsGrant,
	}
	signed, jti, exp, err := s.signCodeQBindingToken(subject, req.TenantID, audience, scopes, communications.TopicName, binding, issuedAt, ttl)
	if err != nil {
		return nil, decision.refuse(http.StatusServiceUnavailable, CodeQBindingCodeIdentityUnavailable, 0)
	}
	decision.code, decision.jti, decision.exp = CommunicationsCodeIssued, jti, exp
	return &domain.WorkloadTokenExchangeResp{
		AccessToken: signed, TokenType: "Bearer", ExpiresIn: int(ttl / time.Second), Audience: audience,
		Scopes: slices.Clone(scopes), TenantID: req.TenantID, EventTypes: []string{communications.TopicName},
	}, nil
}

func (s *workloadIdentityService) recordCommunicationsDecision(decision *communicationsDecision, refusal *domain.WorkloadExchangeError) {
	auditf := s.communicationsAuditf
	if auditf == nil {
		auditf = log.Printf
	}
	decisionLabel := "allow"
	if refusal != nil {
		decisionLabel = "deny"
	}
	line := "audit event=communications_exchange branch=%.16q decision=%s code=%.64q correlationId=%.64q tenantId=%.64q clusterRef=%.64q namespace=%.64q serviceAccount=%.253q serviceAccountUid=%.64q podUid=%.64q grant=%.16q bindingUid=%.128q bindingGeneration=%d settingsUid=%.128q authorityResult=%.16q authorityStatus=%d authorityReason=%.64q"
	args := []any{
		decision.branch, decisionLabel, decision.code, decision.correlationID, decision.tenantID, decision.clusterRef,
		decision.namespace, decision.serviceAccount, decision.serviceAccountUID, decision.podUID, decision.grant,
		decision.bindingUID, decision.bindingGeneration, decision.settingsUID, decision.authorityResult,
		decision.authorityStatus, decision.authorityReason,
	}
	if refusal == nil {
		line += " jti=%.64q exp=%d"
		args = append(args, decision.jti, decision.exp)
	}
	auditf(line, args...)
}
