package apikey

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
)

const (
	rateLimitBucket   = "apikey:token"
	maxScopes         = 32
	maxCIDRs          = 16
	maxNameLength     = 64
	maxDescription    = 256
	defaultOverlap    = 24 * time.Hour
	maxOverlap        = 7 * 24 * time.Hour
	auditCreate       = "apikey.create"
	auditRotate       = "apikey.rotate"
	auditRevoke       = "apikey.revoke"
	auditTokenIssue   = "apikey.token"
	reasonCredential  = "invalid_credential" // #nosec G101 -- audit denial-reason label, not a credential.
	reasonSource      = "source_not_allowed"
	reasonRateLimited = "rate_limited"
	reasonScope       = "invalid_scope"
	reasonAudience    = "audience_ineligible"
)

var scopePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/*-]{0,127}$`)

// Policy carries server-side limits and reserved namespaces.
type Policy struct {
	AccessTokenTTL   time.Duration
	MaxLifetime      time.Duration
	MaxKeysPerTenant int
	RateRequests     int
	RateWindow       time.Duration
	// ReservedAudience reports audiences that must never accept partner tokens.
	ReservedAudience func(string) bool
	// ReservedScope reports scopes that must never be granted to partners.
	ReservedScope func(string) bool
}

// Service implements the API key use cases.
type Service struct {
	repo      Repository
	audiences AudienceCatalog
	signer    TokenSigner
	limiter   RateLimiter
	audit     audit.Sink
	policy    Policy
	now       Clock
	random    io.Reader
}

// Option customizes a Service (tests inject clock and randomness).
type Option func(*Service)

// WithClock overrides the time source.
func WithClock(clock Clock) Option { return func(s *Service) { s.now = clock } }

// WithRandom overrides the randomness source.
func WithRandom(r io.Reader) Option { return func(s *Service) { s.random = r } }

// NewService wires the use cases. Every port is mandatory except the limiter
// and audit sink, which degrade to "allow" and "discard".
func NewService(repo Repository, audiences AudienceCatalog, signer TokenSigner, limiter RateLimiter, sink audit.Sink, policy Policy, options ...Option) (*Service, error) {
	if repo == nil || audiences == nil || signer == nil {
		return nil, errors.New("apikey: repository, audience catalog and signer are required")
	}
	if policy.AccessTokenTTL <= 0 || policy.MaxLifetime <= 0 || policy.MaxKeysPerTenant <= 0 {
		return nil, errors.New("apikey: policy limits must be positive")
	}
	if policy.ReservedAudience == nil {
		policy.ReservedAudience = func(string) bool { return false }
	}
	if policy.ReservedScope == nil {
		policy.ReservedScope = func(string) bool { return false }
	}
	if sink == nil {
		sink = audit.Discard
	}
	s := &Service{repo: repo, audiences: audiences, signer: signer, limiter: limiter, audit: sink, policy: policy, now: time.Now, random: defaultRandom}
	for _, option := range options {
		option(s)
	}
	return s, nil
}

// CreateCommand is the input of Create.
type CreateCommand struct {
	TenantID     string
	Actor        string
	Name         string
	Description  string
	Audience     string
	Scopes       []string
	AllowedCIDRs []string
	TTL          time.Duration
}

// Create issues a new key and returns its credential exactly once.
func (s *Service) Create(ctx context.Context, cmd CreateCommand) (*IssuedSecret, error) {
	name := strings.TrimSpace(cmd.Name)
	description := strings.TrimSpace(cmd.Description)
	if strings.TrimSpace(cmd.TenantID) == "" || strings.TrimSpace(cmd.Actor) == "" ||
		!printable(name, 1, maxNameLength) || !printable(description, 0, maxDescription) {
		return nil, ErrInvalidArgument
	}
	if cmd.TTL <= 0 || cmd.TTL > s.policy.MaxLifetime {
		return nil, ErrInvalidArgument
	}
	cidrs, ok := canonicalCIDRs(cmd.AllowedCIDRs)
	if !ok {
		return nil, ErrInvalidArgument
	}
	scopes, ok := s.canonicalScopes(cmd.Scopes)
	if !ok || len(scopes) == 0 {
		return nil, ErrInvalidScope
	}
	audience, err := s.eligibleAudience(ctx, cmd.TenantID, cmd.Audience)
	if err != nil {
		return nil, err
	}
	if !subset(scopes, audience.ScopeCeiling) {
		return nil, ErrInvalidScope
	}
	id, err := newID(s.random)
	if err != nil {
		return nil, ErrUnavailable
	}
	secret, err := newSecret(s.random)
	if err != nil {
		return nil, ErrUnavailable
	}
	now := s.now().UTC()
	key := &APIKey{
		ID: id, TenantID: cmd.TenantID, Name: name, Description: description,
		Audience: audience.ID, Scopes: scopes, AllowedCIDRs: cidrs, Status: StatusActive,
		Secrets:   []SecretVersion{{Version: 1, Hash: HashSecret(secret)}},
		CreatedAt: now, CreatedBy: cmd.Actor, ExpiresAt: now.Add(cmd.TTL),
	}
	if err := s.repo.Create(ctx, key, s.policy.MaxKeysPerTenant); err != nil {
		return nil, err
	}
	s.record(ctx, audit.Event{Action: auditCreate, Outcome: audit.OutcomeSuccess, TenantID: key.TenantID, Actor: cmd.Actor, Target: key.ID,
		Details: map[string]string{"audience": key.Audience, "scopes": strings.Join(key.Scopes, " ")}})
	return &IssuedSecret{View: ViewOf(key), Credential: FormatCredential(id, secret), SecretVersion: 1}, nil
}

// Get returns a secret-free view.
func (s *Service) Get(ctx context.Context, tenantID, id string) (*View, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	key, err := s.repo.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	view := ViewOf(key)
	return &view, nil
}

// List returns every key of a tenant ordered by creation time.
func (s *Service) List(ctx context.Context, tenantID string) ([]View, error) {
	keys, err := s.repo.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(keys, func(a, b *APIKey) int { return a.CreatedAt.Compare(b.CreatedAt) })
	out := make([]View, 0, len(keys))
	for _, key := range keys {
		out = append(out, ViewOf(key))
	}
	return out, nil
}

// Rotate installs a new secret; the previous one stays valid for overlap.
func (s *Service) Rotate(ctx context.Context, tenantID, id, actor string, overlap time.Duration) (*IssuedSecret, error) {
	if overlap == 0 {
		overlap = defaultOverlap
	}
	if overlap < 0 || overlap > maxOverlap || strings.TrimSpace(actor) == "" {
		return nil, ErrInvalidArgument
	}
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	key, err := s.repo.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	if !key.Usable(now) {
		return nil, ErrRevoked
	}
	secret, err := newSecret(s.random)
	if err != nil {
		return nil, ErrUnavailable
	}
	version := key.rotate(HashSecret(secret), now.Add(overlap), now)
	if err := s.repo.Update(ctx, key); err != nil {
		return nil, err
	}
	s.record(ctx, audit.Event{Action: auditRotate, Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor, Target: id,
		Details: map[string]string{"overlap": overlap.String()}})
	return &IssuedSecret{View: ViewOf(key), Credential: FormatCredential(id, secret), SecretVersion: version}, nil
}

// Revoke disables a key immediately. Revoking twice is idempotent.
func (s *Service) Revoke(ctx context.Context, tenantID, id, actor string) (*View, error) {
	if strings.TrimSpace(actor) == "" {
		return nil, ErrInvalidArgument
	}
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	key, err := s.repo.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if key.Status != StatusRevoked {
		key.Status = StatusRevoked
		key.RevokedAt = s.now().UTC()
		key.RevokedBy = actor
		if err := s.repo.Update(ctx, key); err != nil {
			return nil, err
		}
		s.record(ctx, audit.Event{Action: auditRevoke, Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor, Target: id})
	}
	view := ViewOf(key)
	return &view, nil
}

// IssueTokenCommand is the input of the client_credentials grant.
type IssueTokenCommand struct {
	KeyID      string
	Credential string
	Scopes     []string
	SourceIP   string
}

// IssueToken authenticates a partner credential and mints an access token.
// Every authentication failure is reported as ErrInvalidCredential.
func (s *Service) IssueToken(ctx context.Context, cmd IssueTokenCommand) (*Token, error) {
	id, secret, ok := ParseCredential(cmd.Credential)
	if !ok || (cmd.KeyID != "" && cmd.KeyID != id) {
		s.deny(ctx, "", id, cmd.SourceIP, reasonCredential)
		return nil, ErrInvalidCredential
	}
	key, err := s.repo.Lookup(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.deny(ctx, "", id, cmd.SourceIP, reasonCredential)
		return nil, ErrInvalidCredential
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	now := s.now().UTC()
	if !key.Usable(now) || !key.MatchSecret(HashSecret(secret), now) {
		s.deny(ctx, key.TenantID, id, cmd.SourceIP, reasonCredential)
		return nil, ErrInvalidCredential
	}
	if !key.AllowsSource(cmd.SourceIP) {
		s.deny(ctx, key.TenantID, id, cmd.SourceIP, reasonSource)
		return nil, ErrInvalidCredential
	}
	if s.limiter != nil && s.policy.RateRequests > 0 {
		allowed, limitErr := s.limiter.AllowAuthenticationAttempt(ctx, rateLimitBucket, id, s.policy.RateRequests, s.policy.RateWindow)
		if limitErr != nil {
			return nil, ErrUnavailable
		}
		if !allowed {
			s.deny(ctx, key.TenantID, id, cmd.SourceIP, reasonRateLimited)
			return nil, ErrRateLimited
		}
	}
	audience, err := s.eligibleAudience(ctx, key.TenantID, key.Audience)
	if err != nil {
		s.deny(ctx, key.TenantID, id, cmd.SourceIP, reasonAudience)
		return nil, ErrInvalidScope
	}
	// Re-evaluate against the *current* ceiling so a narrowed resource server
	// registration immediately narrows partner tokens.
	granted := intersect(key.Scopes, audience.ScopeCeiling)
	if len(cmd.Scopes) > 0 {
		requested, valid := s.canonicalScopes(cmd.Scopes)
		if !valid || !subset(requested, granted) {
			s.deny(ctx, key.TenantID, id, cmd.SourceIP, reasonScope)
			return nil, ErrInvalidScope
		}
		granted = requested
	}
	if len(granted) == 0 {
		s.deny(ctx, key.TenantID, id, cmd.SourceIP, reasonScope)
		return nil, ErrInvalidScope
	}
	ttl := s.policy.AccessTokenTTL
	if remaining := key.ExpiresAt.Sub(now); remaining < ttl {
		ttl = remaining.Truncate(time.Second)
	}
	signed, err := s.signer.Sign(ctx, Claims{KeyID: id, TenantID: key.TenantID, Audience: key.Audience, Scopes: granted, TTL: ttl})
	if err != nil {
		return nil, ErrUnavailable
	}
	// lastUsedAt is advisory; a write failure must not fail the grant.
	_ = s.repo.TouchLastUsed(ctx, key, now)
	s.record(ctx, audit.Event{Action: auditTokenIssue, Outcome: audit.OutcomeSuccess, TenantID: key.TenantID, Actor: "apikey:" + id, Target: key.Audience, SourceIP: cmd.SourceIP,
		Details: map[string]string{"scopes": strings.Join(granted, " ")}})
	return &Token{AccessToken: signed, ExpiresIn: int(ttl / time.Second), Scopes: granted}, nil
}

func (s *Service) eligibleAudience(ctx context.Context, tenantID, raw string) (*Audience, error) {
	id := strings.TrimSpace(raw)
	if id == "" || s.policy.ReservedAudience(id) {
		return nil, ErrInvalidAudience
	}
	audience, err := s.audiences.Audience(ctx, tenantID, id)
	if errors.Is(err, ErrNotFound) || audience == nil {
		return nil, ErrInvalidAudience
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if !audience.Active || audience.Managed || !slices.Contains(audience.AllowedGrantTypes, GrantTypeClientCredentials) {
		return nil, ErrInvalidAudience
	}
	return audience, nil
}

func (s *Service) canonicalScopes(values []string) ([]string, bool) {
	if len(values) > maxScopes {
		return nil, false
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if !scopePattern.MatchString(value) || s.policy.ReservedScope(value) {
			return nil, false
		}
		out = append(out, value)
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

func (s *Service) deny(ctx context.Context, tenantID, id, sourceIP, reason string) {
	target := ""
	if ValidID(id) {
		target = id
	}
	s.record(ctx, audit.Event{Action: auditTokenIssue, Outcome: audit.OutcomeDenied, TenantID: tenantID, Target: target, SourceIP: sourceIP, Reason: reason})
}

func (s *Service) record(ctx context.Context, event audit.Event) {
	if event.Time.IsZero() {
		event.Time = s.now().UTC()
	}
	// Audit delivery is best-effort here; IAM-03 makes administrative audit
	// durable and fail-closed where required.
	_ = s.audit.Record(ctx, event)
}

func canonicalCIDRs(values []string) ([]string, bool) {
	if len(values) > maxCIDRs {
		return nil, false
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			return nil, false
		}
		out = append(out, prefix.Masked().String())
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

func printable(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func subset(values, ceiling []string) bool {
	for _, value := range values {
		if !slices.Contains(ceiling, value) {
			return false
		}
	}
	return true
}

func intersect(values, ceiling []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if slices.Contains(ceiling, value) {
			out = append(out, value)
		}
	}
	return out
}

// Active reports whether a partner key is still usable (introspection).
func (s *Service) Active(ctx context.Context, keyID string) (bool, error) {
	if !ValidID(keyID) {
		return false, nil
	}
	key, err := s.repo.Lookup(ctx, keyID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	return key.Usable(s.now().UTC()), nil
}
