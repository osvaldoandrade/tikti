package oidc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	stateTTL     = 10 * time.Minute
	loginCodeTTL = 60 * time.Second
	linkCodeTTL  = 5 * time.Minute
	loginCodeAAD = "tikti/oidc/login-code"
)

// Rate-limit buckets of the public routes (per client IP, IPv6 per /64;
// login and callback per tenant too, so one tenant's traffic behind a shared
// egress cannot lock out another's).
const (
	bucketLoginIP      = "iam:federation:login-ip"
	bucketCallbackIP   = "iam:federation:callback-ip"
	bucketRedeemIP     = "iam:federation:redeem-ip"
	bucketIdentitiesIP = "iam:federation:identities-ip"
	bucketLinkUser     = "iam:federation:link-user"
	// linkAttemptsPerUser bounds link starts (each a password check) per
	// account and window, whatever the client.
	linkAttemptsPerUser = 10
	// maxReturnTo bounds the redirect target stored in each login state.
	maxReturnTo = 2048
)

// PrincipalProvisioner creates/updates the tenant-local federated principal.
type PrincipalProvisioner interface {
	ProvisionFederated(ctx context.Context, tenantID, externalSubject, email, name string) (*domain.User, error)
}

// FederatedLookup finds an existing federated principal without creating
// one. A provisioner that implements it enables signup=existing.
type FederatedLookup interface {
	FindFederated(ctx context.Context, tenantID, externalSubject string) (*domain.User, error)
}

// SessionIssuer issues an idToken for a federated principal.
type SessionIssuer interface {
	IssueIDTokenWithAMR(user *domain.User, amr []string, platformPrivilege string) (string, int, error)
}

// AccountDeps enables account linking (IAM-11 §2.4). SecondFactor and
// Notifier are optional.
type AccountDeps struct {
	Principals interface {
		FromIDToken(ctx context.Context, idToken string) (*domain.User, error)
	}
	Accounts interface {
		FindAccountByID(ctx context.Context, userID string) (*domain.User, error)
	}
	Sessions interface {
		IssueMFASession(ctx context.Context, userID string, tokenVersion int, amr []string) (*domain.SignInResp, error)
	}
	Verification interface {
		EmailVerified(ctx context.Context, user *domain.User) (bool, error)
	}
	Membership interface {
		HasTenantAccess(ctx context.Context, userID, tenantID string) (bool, error)
	}
	Reauthentication interface {
		ReauthenticatePassword(ctx context.Context, user *domain.User, password, clientIP string) error
	}
	SecondFactor interface {
		BeginSignInAfter(ctx context.Context, user *domain.User, firstFactor []string) (*domain.MFAChallengeError, error)
	}
	Notifier notify.Publisher
}

// GuardDeps protects the public routes. Every field is optional.
type GuardDeps struct {
	Limiter interface {
		AllowAuthenticationAttempt(ctx context.Context, bucket, subject string, limit int, window time.Duration) (bool, error)
	}
	Tenants interface {
		TenantActive(ctx context.Context, tenantID string) (bool, error)
	}
	// PerIP bounds each public route per client and Window (300 per 5 min).
	PerIP  int
	Window time.Duration
}

// Options configures the service.
type Options struct {
	BaseURL              string
	EncryptionKey        []byte
	AllowedReturnOrigins []string
	ClockSkew            time.Duration
	// Presets overrides the provider catalogue (tests only).
	Presets map[string]Preset
}

// Service implements inbound federation.
type Service struct {
	store     Store
	provider  *ProviderClient
	principal PrincipalProvisioner
	sessions  SessionIssuer
	accounts  *AccountDeps
	guards    GuardDeps
	audit     audit.Sink
	secrets   cipher.AEAD
	codes     cipher.AEAD
	options   Options
	presets   map[string]Preset
	random    io.Reader
}

func newAEAD(key []byte, label string) (cipher.AEAD, error) {
	digest := sha256.Sum256(append([]byte(label+"\x00"), key...))
	block, err := aes.NewCipher(digest[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewService wires the use cases.
func NewService(store Store, provider *ProviderClient, principal PrincipalProvisioner, sessions SessionIssuer, sink audit.Sink, options Options) (*Service, error) {
	if store == nil || provider == nil || principal == nil || sessions == nil || options.BaseURL == "" || len(options.EncryptionKey) < 32 {
		return nil, errors.New("oidc: store, provider, provisioner, sessions, base URL and a 32-byte key are required")
	}
	secrets, err := newAEAD(options.EncryptionKey, "tikti/oidc/client-secret/v1")
	if err != nil {
		return nil, err
	}
	codes, err := newAEAD(options.EncryptionKey, "tikti/oidc/login-code/v1")
	if err != nil {
		return nil, err
	}
	if sink == nil {
		sink = audit.Discard
	}
	presets := options.Presets
	if presets == nil {
		presets = DefaultPresets()
	}
	options.BaseURL = strings.TrimRight(options.BaseURL, "/")
	origins := make([]string, 0, len(options.AllowedReturnOrigins))
	for _, origin := range options.AllowedReturnOrigins {
		origins = append(origins, strings.TrimRight(strings.TrimSpace(origin), "/"))
	}
	options.AllowedReturnOrigins = origins
	return &Service{store: store, provider: provider, principal: principal, sessions: sessions, audit: sink,
		secrets: secrets, codes: codes, options: options, presets: presets, random: rand.Reader}, nil
}

// EnableAccounts turns on account linking and linked-account sign-in.
func (s *Service) EnableAccounts(deps AccountDeps) error {
	if deps.Principals == nil || deps.Accounts == nil || deps.Sessions == nil || deps.Verification == nil || deps.Membership == nil || deps.Reauthentication == nil {
		return errors.New("oidc: account linking requires principals, accounts, sessions, e-mail verification, membership and reauthentication")
	}
	s.accounts = &deps
	return nil
}

// EnableGuards turns on rate limits and the tenant status check.
func (s *Service) EnableGuards(deps GuardDeps) {
	if deps.PerIP <= 0 {
		deps.PerIP = 300
	}
	if deps.Window <= 0 {
		deps.Window = 5 * time.Minute
	}
	s.guards = deps
}

// RedirectURI is the IAM-08 callback of the default provider.
func (s *Service) RedirectURI(tenantID string) string {
	return s.ProviderRedirectURI(tenantID, DefaultProvider)
}

// ProviderRedirectURI is the callback registered at the provider.
func (s *Service) ProviderRedirectURI(tenantID, providerID string) string {
	if providerID == DefaultProvider {
		return s.options.BaseURL + "/oidc/" + url.PathEscape(tenantID) + "/callback"
	}
	return s.options.BaseURL + "/federation/" + url.PathEscape(tenantID) + "/" + url.PathEscape(providerID) + "/callback"
}

// ConfigureCommand is the admin input.
type ConfigureCommand struct {
	TenantID        string
	ProviderID      string
	Preset          string
	DirectoryTenant string
	Actor           string
	Issuer          string
	ClientID        string
	ClientSecret    string
	AllowedDomains  []string
	Signup          string
	Scopes          []string
}

// Configure validates and stores a provider (default: the IAM-08 IdP).
func (s *Service) Configure(ctx context.Context, cmd ConfigureCommand) (*IdPView, error) {
	if cmd.ProviderID == "" {
		cmd.ProviderID = DefaultProvider
	}
	if cmd.ProviderID == DefaultProvider && (cmd.Preset != "" && cmd.Preset != PresetOIDC || cmd.Signup != "" || cmd.DirectoryTenant != "") {
		// The IAM-08 provider keeps its contract: a generic OIDC IdP whose
		// signup follows allowedDomains.
		return nil, ErrInvalidConfig
	}
	if cmd.Preset == "" {
		cmd.Preset = PresetOIDC
	}
	preset, known := s.presets[cmd.Preset]
	if cmd.TenantID == "" || cmd.Actor == "" || !ValidProviderID(cmd.ProviderID) || !known || cmd.ClientID == "" || len(cmd.ClientID) > 256 ||
		cmd.ClientSecret == "" || len(cmd.ClientSecret) > 1024 {
		return nil, ErrInvalidConfig
	}
	issuer, directory := "", ""
	switch {
	case cmd.Preset == PresetOIDC:
		// A consumer platform needs its preset's rules, never the generic ones.
		if !s.provider.ValidIssuer(cmd.Issuer) || consumerIssuer(cmd.Issuer) != "" {
			return nil, ErrInvalidConfig
		}
		issuer = cmd.Issuer
	case cmd.Preset == PresetMicrosoft:
		if !validDirectoryTenant(cmd.DirectoryTenant) {
			return nil, ErrInvalidConfig
		}
		var err error
		if issuer, directory, err = s.microsoftIssuer(ctx, preset, cmd.DirectoryTenant); err != nil || directory == msaConsumersDirectory {
			return nil, ErrInvalidConfig
		}
	case preset.Protocol == ProtocolOIDC:
		issuer = preset.Issuer
	default:
		issuer = cmd.Preset // OAuth2 presets have no issuer; the preset id namespaces subjects.
	}
	if cmd.Preset != PresetOIDC && cmd.Issuer != "" && cmd.Issuer != issuer {
		return nil, ErrInvalidConfig
	}
	scopes := slices.Clone(preset.Scopes)
	for _, scope := range cmd.Scopes {
		if scope = strings.TrimSpace(scope); scope != "" && !slices.Contains(scopes, scope) && !strings.ContainsAny(scope, " \t\n") {
			if socialPreset(cmd.Preset) {
				// "Sign in with …" never asks for more than identity.
				return nil, ErrInvalidConfig
			}
			scopes = append(scopes, scope)
		}
	}
	domains := make([]string, 0, len(cmd.AllowedDomains))
	for _, d := range cmd.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || strings.ContainsAny(d, "@/ ") {
			return nil, ErrInvalidConfig
		}
		domains = append(domains, d)
	}
	if !s.validSignup(cmd.Preset, cmd.Signup, domains) {
		return nil, ErrInvalidConfig
	}
	if preset.Protocol == ProtocolOIDC {
		if _, err := s.provider.Metadata(ctx, issuer); err != nil {
			return nil, ErrInvalidConfig
		}
	}
	sealed, err := s.seal(s.secrets, cmd.TenantID, cmd.ClientSecret)
	if err != nil {
		return nil, ErrUnavailable
	}
	providerID, presetID := cmd.ProviderID, cmd.Preset
	if providerID == DefaultProvider {
		providerID = "" // keep IAM-08 records byte-compatible
	}
	if presetID == PresetOIDC {
		presetID = ""
	}
	config := &IdPConfig{
		TenantID: cmd.TenantID, ProviderID: providerID, Preset: presetID, DirectoryTenant: directory,
		Issuer: issuer, ClientID: cmd.ClientID, SealedSecret: sealed, AllowedDomains: domains, Signup: cmd.Signup,
		Scopes: scopes, UpdatedAt: time.Now().UTC(), UpdatedBy: cmd.Actor,
	}
	previous, err := s.store.GetProvider(ctx, cmd.TenantID, cmd.ProviderID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := s.store.PutProvider(ctx, config); err != nil {
		return nil, ErrUnavailable
	}
	if previous != nil && (previous.PresetID() != config.PresetID() || previous.Issuer != config.Issuer ||
		config.PresetID() == PresetFacebook && previous.ClientID != config.ClientID) {
		// Another identity provider (or, for Facebook, another app, whose
		// user ids are app-scoped): its links must not keep signing in.
		s.revokeProviderLinks(ctx, cmd.TenantID, cmd.ProviderID, cmd.Actor)
	}
	if cmd.ProviderID == DefaultProvider {
		_ = s.audit.Record(ctx, audit.Event{Action: "oidc.idp.configure", Outcome: audit.OutcomeSuccess, TenantID: cmd.TenantID, Actor: cmd.Actor, Target: issuer})
	} else {
		_ = s.audit.Record(ctx, audit.Event{Action: "oidc.idp.configure", Outcome: audit.OutcomeSuccess, TenantID: cmd.TenantID, Actor: cmd.Actor, Target: cmd.ProviderID, Details: map[string]string{"preset": cmd.Preset}})
	}
	view := s.view(config)
	return &view, nil
}

// validSignup applies docs/iam/11-social-login.md §2.3: social presets never
// sign up the open internet, e-mail domains are a gate only where the
// provider proves domain ownership, and domains are never silently ignored.
func (s *Service) validSignup(presetID, signup string, domains []string) bool {
	effective := (&IdPConfig{Preset: presetID, Signup: signup, AllowedDomains: domains}).SignupPolicy()
	switch {
	case signup == SignupOpen && len(domains) > 0:
		// Ambiguous: domains would be ignored (records stored that way read
		// as domains; new ones are refused).
		return false
	case signup != "" && signup != SignupOpen && signup != SignupDomains && signup != SignupExisting:
		return false
	}
	switch effective {
	case SignupOpen:
		return !socialPreset(presetID) && len(domains) == 0
	case SignupDomains:
		return len(domains) > 0 && presetID != PresetGitHub && presetID != PresetFacebook
	case SignupExisting:
		_, ok := s.principal.(FederatedLookup)
		return ok
	}
	return false
}

// microsoftIssuer returns the GUID issuer of an Entra directory and its
// GUID. A domain is resolved through its discovery document, which names the
// directory's GUID issuer.
func (s *Service) microsoftIssuer(ctx context.Context, preset Preset, directory string) (string, string, error) {
	prefix, suffix, ok := strings.Cut(preset.Issuer, "{tenant}")
	if !ok {
		return "", "", ErrInvalidConfig
	}
	if guid := directoryGUID(directory); guid != "" {
		return prefix + guid + suffix, guid, nil
	}
	discovered, err := s.provider.DiscoverIssuer(ctx, prefix+strings.ToLower(directory)+suffix)
	if err != nil {
		return "", "", ErrInvalidConfig
	}
	middle, hasPrefix := strings.CutPrefix(discovered, prefix)
	middle, hasSuffix := strings.CutSuffix(middle, suffix)
	guid := directoryGUID(middle)
	if !hasPrefix || !hasSuffix || guid == "" {
		return "", "", ErrInvalidConfig
	}
	return prefix + guid + suffix, guid, nil
}

// Get returns the default provider without its secret.
func (s *Service) Get(ctx context.Context, tenantID string) (*IdPView, error) {
	return s.GetProvider(ctx, tenantID, DefaultProvider)
}

// GetProvider returns one provider without its secret.
func (s *Service) GetProvider(ctx context.Context, tenantID, providerID string) (*IdPView, error) {
	if !ValidProviderID(providerID) {
		return nil, ErrNotConfigured
	}
	config, err := s.store.GetProvider(ctx, tenantID, providerID)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, ErrNotConfigured
	}
	view := s.view(config)
	return &view, nil
}

// ListProviders returns every provider of a tenant without secrets.
func (s *Service) ListProviders(ctx context.Context, tenantID string) ([]IdPView, error) {
	configs, err := s.store.ListProviders(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	views := make([]IdPView, 0, len(configs))
	for _, config := range configs {
		views = append(views, s.view(config))
	}
	return views, nil
}

// Remove deletes the default provider.
func (s *Service) Remove(ctx context.Context, tenantID, actor string) error {
	return s.RemoveProvider(ctx, tenantID, DefaultProvider, actor)
}

// RemoveProvider deletes one provider and every link made through it.
func (s *Service) RemoveProvider(ctx context.Context, tenantID, providerID, actor string) error {
	if !ValidProviderID(providerID) {
		return ErrNotConfigured
	}
	if err := s.store.DeleteProvider(ctx, tenantID, providerID); err != nil {
		return ErrUnavailable
	}
	s.revokeProviderLinks(ctx, tenantID, providerID, actor)
	event := audit.Event{Action: "oidc.idp.remove", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor}
	if providerID != DefaultProvider {
		event.Target = providerID
	}
	_ = s.audit.Record(ctx, event)
	return nil
}

func (s *Service) revokeProviderLinks(ctx context.Context, tenantID, providerID, actor string) {
	removed, err := s.store.DeleteProviderLinks(ctx, tenantID, providerID)
	switch {
	case err != nil:
		_ = s.audit.Record(ctx, audit.Event{Action: "federation.links_revoked", Outcome: audit.OutcomeError, TenantID: tenantID, Actor: actor, Target: providerID, Reason: "unavailable"})
	case removed > 0:
		_ = s.audit.Record(ctx, audit.Event{Action: "federation.links_revoked", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor, Target: providerID})
	}
}

func (s *Service) view(config *IdPConfig) IdPView {
	return IdPView{
		TenantID: config.TenantID, ProviderID: config.Provider(), Preset: config.PresetID(), DirectoryTenant: config.DirectoryTenant,
		Issuer: config.Issuer, ClientID: config.ClientID, AllowedDomains: config.AllowedDomains, Signup: config.SignupPolicy(),
		Scopes: config.Scopes, RedirectURI: s.ProviderRedirectURI(config.TenantID, config.Provider()), UpdatedAt: config.UpdatedAt, UpdatedBy: config.UpdatedBy,
	}
}

// LoginRequest starts a login (or a link when LinkUserID is set). Binding is
// the hash of the browser-binding cookie, required for logins.
type LoginRequest struct {
	TenantID     string
	ProviderID   string
	ReturnTo     string
	Response     string
	AppChallenge string
	LinkUserID   string
	Binding      string
	ClientIP     string
}

// BeginLogin returns the default provider's authorization URL (IAM-08).
func (s *Service) BeginLogin(ctx context.Context, tenantID, returnTo, binding string) (string, error) {
	return s.Begin(ctx, LoginRequest{TenantID: tenantID, ProviderID: DefaultProvider, ReturnTo: returnTo, Binding: binding})
}

// Begin returns the provider authorization URL.
func (s *Service) Begin(ctx context.Context, req LoginRequest) (string, error) {
	if req.ProviderID == "" {
		req.ProviderID = DefaultProvider
	}
	if req.Response == "" {
		req.Response = ResponseCookie
	}
	if !ValidProviderID(req.ProviderID) || (req.Response != ResponseCookie && req.Response != ResponseCode) {
		return "", ErrInvalidRequest
	}
	returnTo, ok := s.cleanReturnTo(req.ReturnTo, req.Response == ResponseCode)
	if !ok {
		return "", ErrInvalidRequest
	}
	// Login codes always travel to an app that proves possession (PKCE), and
	// logins always come back to the browser that started them.
	if req.Response == ResponseCode && !validChallenge(req.AppChallenge) || req.AppChallenge != "" && !validChallenge(req.AppChallenge) ||
		req.LinkUserID == "" && req.Binding == "" || req.LinkUserID != "" && !absoluteURL(returnTo) {
		// A link code is delivered only to an allowed app origin.
		return "", ErrInvalidRequest
	}
	if err := s.allow(ctx, bucketLoginIP, req.TenantID, req.ClientIP); err != nil {
		return "", err
	}
	if err := s.tenantActive(ctx, req.TenantID); err != nil {
		return "", err
	}
	config, err := s.store.GetProvider(ctx, req.TenantID, req.ProviderID)
	if err != nil {
		return "", err
	}
	if config == nil {
		return "", ErrNotConfigured
	}
	preset, ok := s.presets[config.PresetID()]
	if !ok {
		return "", ErrUnavailable
	}
	authorize := preset.AuthorizeURL
	if preset.Protocol == ProtocolOIDC {
		metadata, err := s.provider.Metadata(ctx, config.Issuer)
		if err != nil {
			return "", ErrUnavailable
		}
		authorize = metadata.AuthorizationEndpoint
	}
	state, nonce, verifier := s.token(), s.token(), s.token()
	if state == "" || nonce == "" || verifier == "" {
		return "", ErrUnavailable
	}
	login := LoginState{TenantID: req.TenantID, ProviderID: req.ProviderID, Nonce: nonce, Verifier: verifier, ReturnTo: returnTo,
		Response: req.Response, AppChallenge: req.AppChallenge, LinkUserID: req.LinkUserID, Binding: req.Binding}
	if err := s.store.PutState(ctx, state, login, stateTTL); err != nil {
		return "", ErrUnavailable
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {config.ClientID}, "redirect_uri": {s.ProviderRedirectURI(req.TenantID, req.ProviderID)},
		"scope": {strings.Join(config.Scopes, " ")}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	if preset.Protocol == ProtocolOIDC {
		query.Set("nonce", nonce)
	}
	separator := "?"
	if strings.Contains(authorize, "?") {
		separator = "&"
	}
	return authorize + separator + query.Encode(), nil
}

// CallbackRequest is a provider callback. Binding is the hash of the
// browser-binding cookie the callback arrived with.
type CallbackRequest struct {
	TenantID   string
	ProviderID string
	State      string
	Code       string
	Binding    string
	ClientIP   string
}

// Callback completes a default-provider login (IAM-08).
func (s *Service) Callback(ctx context.Context, tenantID, state, code, binding string) (*LoginResult, error) {
	return s.Complete(ctx, CallbackRequest{TenantID: tenantID, ProviderID: DefaultProvider, State: state, Code: code, Binding: binding})
}

// Complete finishes a login or the provider leg of a link.
func (s *Service) Complete(ctx context.Context, req CallbackRequest) (*LoginResult, error) {
	if req.ProviderID == "" {
		req.ProviderID = DefaultProvider
	}
	if req.State == "" || req.Code == "" {
		return nil, ErrInvalidState
	}
	if err := s.allow(ctx, bucketCallbackIP, req.TenantID, req.ClientIP); err != nil {
		return nil, err
	}
	login, err := s.store.ConsumeState(ctx, req.State)
	if err != nil {
		return nil, err
	}
	if login.ProviderID == "" {
		login.ProviderID = DefaultProvider
	}
	if login.TenantID != req.TenantID || login.ProviderID != req.ProviderID {
		return nil, ErrInvalidState
	}
	if login.LinkUserID == "" && (login.Binding == "" || subtle.ConstantTimeCompare([]byte(login.Binding), []byte(req.Binding)) != 1) {
		// A login completed in another browser (login CSRF).
		s.deny(ctx, req.TenantID, req.ProviderID, "browser_mismatch")
		return nil, ErrInvalidState
	}
	if err := s.tenantActive(ctx, req.TenantID); err != nil {
		return nil, err
	}
	config, err := s.store.GetProvider(ctx, req.TenantID, req.ProviderID)
	if err != nil || config == nil {
		return nil, ErrNotConfigured
	}
	identity, err := s.identify(ctx, config, login, req.Code)
	if err != nil {
		return nil, err
	}
	subject := subjectFor(config, identity.Subject)
	result := &LoginResult{ReturnTo: login.ReturnTo, Response: login.Response, Provider: config.Provider()}
	if login.LinkUserID != "" {
		return s.prepareLink(ctx, config, login, identity, subject, result)
	}
	if owner, linkProvider, err := s.store.GetLink(ctx, req.TenantID, subject); err != nil {
		return nil, ErrUnavailable
	} else if owner != "" {
		// The linking rules hold at every sign-in, not only when the link
		// was made: a provider that is not linkable never signs in a global
		// account, and an identity that became organization-managed (hd)
		// loses its link.
		if !linkablePreset(config.PresetID()) {
			s.deny(ctx, req.TenantID, req.ProviderID, "provider_not_linkable")
			return nil, ErrDenied
		}
		if identity.HostedDomain != "" {
			_, _ = s.store.DeleteLink(ctx, LinkedIdentity{TenantID: req.TenantID, Provider: linkProvider, Subject: subject}, owner)
			s.deny(ctx, req.TenantID, req.ProviderID, "managed_identity")
			return nil, ErrDenied
		}
		return s.linkedSession(ctx, config, login, owner, linkProvider, subject, result)
	}
	// A tenant-local principal needs an e-mail its provider vouches for.
	email := strings.ToLower(strings.TrimSpace(identity.Email))
	if email == "" || !identity.EmailVerified {
		s.deny(ctx, req.TenantID, req.ProviderID, "email_not_verified")
		return nil, ErrDenied
	}
	switch config.SignupPolicy() {
	case SignupDomains:
		if !s.domainAllowed(config, identity, email) {
			s.deny(ctx, req.TenantID, req.ProviderID, "email_not_allowed")
			return nil, ErrDenied
		}
	case SignupExisting:
		lookup, ok := s.principal.(FederatedLookup)
		if !ok {
			return nil, ErrUnavailable
		}
		existing, err := lookup.FindFederated(ctx, req.TenantID, subject)
		if err != nil {
			return nil, ErrUnavailable
		}
		if existing == nil {
			s.deny(ctx, req.TenantID, req.ProviderID, "signup_refused")
			return nil, ErrDenied
		}
	case SignupOpen:
		if socialPreset(config.PresetID()) || consumerIssuer(config.Issuer) != "" {
			// Stored before the rule existed: never admit the open internet.
			s.deny(ctx, req.TenantID, req.ProviderID, "signup_refused")
			return nil, ErrDenied
		}
	}
	user, err := s.principal.ProvisionFederated(ctx, req.TenantID, subject, email, identity.Name)
	if err != nil {
		return nil, ErrUnavailable
	}
	idToken, expiresIn, err := s.sessions.IssueIDTokenWithAMR(user, amrFor(config), "")
	if err != nil {
		s.deny(ctx, req.TenantID, req.ProviderID, "session_refused")
		return nil, ErrDenied
	}
	if config.Provider() == DefaultProvider {
		_ = s.audit.Record(ctx, audit.Event{Action: "oidc.login", Outcome: audit.OutcomeSuccess, TenantID: req.TenantID, Actor: user.Id, Target: config.Issuer})
	} else {
		_ = s.audit.Record(ctx, audit.Event{Action: "federation.login", Outcome: audit.OutcomeSuccess, TenantID: req.TenantID, Actor: user.Id, Target: config.Provider()})
	}
	result.IDToken, result.ExpiresIn = idToken, expiresIn
	return s.deliver(ctx, login, result)
}

// domainAllowed gates signup=domains. For Google only a Workspace account
// whose hosted domain is allowed qualifies: a consumer Google account can
// carry a verified corporate address long after its owner left. Consumer
// platforms without such a claim (GitHub, Facebook, Microsoft personal
// accounts) never pass a domain gate, even in records stored before the rule.
func (s *Service) domainAllowed(config *IdPConfig, identity *Identity, email string) bool {
	consumer := consumerIssuer(config.Issuer)
	switch {
	case config.PresetID() == PresetGoogle || consumer == PresetGoogle:
		return identity.HostedDomain != "" && slices.Contains(config.AllowedDomains, identity.HostedDomain)
	case config.PresetID() == PresetGitHub || config.PresetID() == PresetFacebook || consumer != "":
		return false
	}
	return allowedDomain(email, config.AllowedDomains)
}

func (s *Service) identify(ctx context.Context, config *IdPConfig, login *LoginState, code string) (*Identity, error) {
	preset, ok := s.presets[config.PresetID()]
	if !ok {
		return nil, ErrUnavailable
	}
	secret, err := s.open(s.secrets, config.TenantID, config.SealedSecret)
	if err != nil {
		return nil, ErrUnavailable
	}
	redirect := s.ProviderRedirectURI(config.TenantID, config.Provider())
	if preset.Protocol == ProtocolOAuth2 {
		accessToken, err := s.provider.ExchangeAccessToken(ctx, preset.TokenURL, config.ClientID, secret, code, redirect, login.Verifier)
		if err != nil {
			s.deny(ctx, config.TenantID, config.Provider(), "code_exchange_failed")
			return nil, ErrDenied
		}
		identity, err := s.provider.FetchProfile(ctx, preset, accessToken, secret)
		if err != nil {
			s.deny(ctx, config.TenantID, config.Provider(), "profile_unavailable")
			return nil, ErrDenied
		}
		return identity, nil
	}
	metadata, err := s.provider.Metadata(ctx, config.Issuer)
	if err != nil {
		return nil, ErrUnavailable
	}
	rawIDToken, err := s.provider.ExchangeCode(ctx, metadata.TokenEndpoint, config.ClientID, secret, code, redirect, login.Verifier)
	if err != nil {
		s.deny(ctx, config.TenantID, config.Provider(), "code_exchange_failed")
		return nil, ErrDenied
	}
	check := IDTokenCheck{Issuer: config.Issuer, ClientID: config.ClientID, Nonce: login.Nonce, Raw: rawIDToken, Skew: s.options.ClockSkew}
	if config.PresetID() == PresetGoogle {
		// Google documents both spellings of its issuer.
		check.AlsoIssuers = []string{strings.TrimPrefix(strings.TrimPrefix(config.Issuer, "https://"), "http://")}
	}
	claims, err := s.provider.VerifyIDTokenFor(ctx, check)
	if err != nil {
		s.deny(ctx, config.TenantID, config.Provider(), "id_token_invalid")
		return nil, ErrDenied
	}
	identity := &Identity{Subject: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified, Name: claims.Name}
	if config.PresetID() == PresetGoogle || consumerIssuer(config.Issuer) == PresetGoogle {
		identity.HostedDomain = strings.ToLower(strings.TrimSpace(claims.HostedDomain))
	}
	switch config.PresetID() {
	case PresetMicrosoft:
		// sub is pairwise per application; oid is the person in the
		// directory, stable when the tenant rotates its app registration.
		if claims.ObjectID != "" {
			identity.Subject = claims.ObjectID
		}
		if !strings.EqualFold(claims.TenantID, config.DirectoryTenant) {
			s.deny(ctx, config.TenantID, config.Provider(), "directory_mismatch")
			return nil, ErrDenied
		}
		// Entra emits no email_verified. The provider is pinned to one
		// directory whose administrators vouch for its addresses; xms_edov
		// (when requested) false marks an address in a domain the directory
		// does not own. preferred_username and upn are never used.
		owner := claims.EmailDomainOwnerVerified
		identity.EmailVerified = claims.Email != "" && (owner == nil || *owner)
	}
	return identity, nil
}

// prepareLink parks a completed provider round trip until the account holder
// confirms it with their own session (§2.4): a link started or finished by
// someone else is never written.
func (s *Service) prepareLink(ctx context.Context, config *IdPConfig, login *LoginState, identity *Identity, subject string, result *LoginResult) (*LoginResult, error) {
	if s.accounts == nil {
		return nil, ErrLinkNotAllowed
	}
	if !linkablePreset(config.PresetID()) || identity.HostedDomain != "" {
		s.deny(ctx, config.TenantID, config.Provider(), "managed_identity")
		return nil, ErrLinkNotAllowed
	}
	code := s.token()
	if code == "" {
		return nil, ErrUnavailable
	}
	pending := PendingLink{TenantID: config.TenantID, Provider: config.Provider(), Subject: subject, UserID: login.LinkUserID}
	if err := s.store.PutPendingLink(ctx, code, pending, linkCodeTTL); err != nil {
		return nil, ErrUnavailable
	}
	result.LinkCode = code
	return result, nil
}

// linkedSession signs in the password account an identity is linked to,
// never skipping its second factor.
func (s *Service) linkedSession(ctx context.Context, config *IdPConfig, login *LoginState, userID, linkProvider, subject string, result *LoginResult) (*LoginResult, error) {
	if s.accounts == nil {
		return nil, ErrUnavailable
	}
	tenantID := config.TenantID
	user, err := s.accounts.Accounts.FindAccountByID(ctx, userID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if user == nil {
		// The account is gone: free the identity for a new link.
		_, _ = s.store.DeleteLink(ctx, LinkedIdentity{TenantID: tenantID, Provider: linkProvider, Subject: subject}, userID)
		s.deny(ctx, tenantID, config.Provider(), "linked_account_missing")
		return nil, ErrDenied
	}
	if user.Status != domain.UserStatusActive {
		s.deny(ctx, tenantID, config.Provider(), "linked_account_inactive")
		return nil, ErrDenied
	}
	member, err := s.accounts.Membership.HasTenantAccess(ctx, user.Id, tenantID)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !member {
		s.deny(ctx, tenantID, config.Provider(), "not_a_member")
		return nil, ErrDenied
	}
	amr := amrFor(config)
	if s.accounts.SecondFactor != nil {
		challenge, err := s.accounts.SecondFactor.BeginSignInAfter(ctx, user, amr)
		if err != nil {
			return nil, ErrUnavailable
		}
		if challenge != nil {
			// The continuation is a credential: it travels inside a PKCE-bound
			// login code, or in the fragment of an allowed app origin, never
			// to a path of Tikti's own origin.
			if login.Response != ResponseCode && !absoluteURL(login.ReturnTo) {
				s.deny(ctx, tenantID, config.Provider(), "mfa_needs_app")
				return nil, ErrMFANeedsApp
			}
			result.MFA = challenge
			return s.deliver(ctx, login, result)
		}
	}
	// A link revoked meanwhile (unlink, provider removal, account recovery)
	// must not yield a session.
	if current, _, err := s.store.GetLink(ctx, tenantID, subject); err != nil {
		return nil, ErrUnavailable
	} else if current != user.Id {
		s.deny(ctx, tenantID, config.Provider(), "link_revoked")
		return nil, ErrDenied
	}
	session, err := s.accounts.Sessions.IssueMFASession(ctx, user.Id, user.TokenVersion, amr)
	if err != nil {
		s.deny(ctx, tenantID, config.Provider(), "session_refused")
		return nil, ErrDenied
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "federation.login", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: user.Id, Target: config.Provider()})
	result.IDToken, result.ExpiresIn = session.IdToken, session.ExpiresIn
	result.RefreshToken, result.RefreshExpiresIn = session.RefreshToken, session.RefreshExpiresIn
	return s.deliver(ctx, login, result)
}

// deliver converts a session into a login code when the app asked for one.
func (s *Service) deliver(ctx context.Context, login *LoginState, result *LoginResult) (*LoginResult, error) {
	if login.Response != ResponseCode {
		return result, nil
	}
	code := s.token()
	content := loginCodePayload{Challenge: login.AppChallenge}
	if result.MFA != nil {
		content.MFA = NewMFAContinuation(result.MFA)
	} else {
		content.Tokens = SessionTokens{IDToken: result.IDToken, ExpiresIn: result.ExpiresIn, RefreshToken: result.RefreshToken, RefreshExpiresIn: result.RefreshExpiresIn}
	}
	payload, err := json.Marshal(content)
	if err != nil || code == "" {
		return nil, ErrUnavailable
	}
	sealed, err := s.seal(s.codes, loginCodeAAD, string(payload))
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := s.store.PutLoginCode(ctx, code, sealed, loginCodeTTL); err != nil {
		return nil, ErrUnavailable
	}
	result.LoginCode = code
	result.IDToken, result.RefreshToken, result.MFA = "", "", nil
	return result, nil
}

type loginCodePayload struct {
	Tokens    SessionTokens    `json:"tokens"`
	MFA       *MFAContinuation `json:"mfa,omitempty"`
	Challenge string           `json:"challenge"`
}

// RedeemLoginCode exchanges a single-use login code for the session tokens.
// Every code is bound to the PKCE challenge of the app that started the
// login; the verifier is always required.
func (s *Service) RedeemLoginCode(ctx context.Context, code, verifier, clientIP string) (*SessionTokens, error) {
	if err := s.allow(ctx, bucketRedeemIP, "", clientIP); err != nil {
		return nil, err
	}
	if strings.TrimSpace(code) == "" || verifier == "" {
		return nil, ErrInvalidLoginCode
	}
	sealed, err := s.store.ConsumeLoginCode(ctx, code)
	if err != nil {
		return nil, ErrUnavailable
	}
	if sealed == nil {
		return nil, ErrInvalidLoginCode
	}
	plain, err := s.open(s.codes, loginCodeAAD, sealed)
	if err != nil {
		return nil, ErrInvalidLoginCode
	}
	var payload loginCodePayload
	if err := json.Unmarshal([]byte(plain), &payload); err != nil || payload.Challenge == "" {
		return nil, ErrInvalidLoginCode
	}
	digest := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(digest[:])), []byte(payload.Challenge)) != 1 {
		return nil, ErrInvalidLoginCode
	}
	if payload.MFA != nil {
		return &SessionTokens{MFA: payload.MFA}, nil
	}
	return &payload.Tokens, nil
}

// LinkRequest starts linking an identity of (tenant, provider) to the
// caller's account.
type LinkRequest struct {
	IDToken    string
	Password   string
	TenantID   string
	ProviderID string
	ReturnTo   string
	ClientIP   string
}

// BeginLink checks the caller (an active password account with a verified
// e-mail, a member of the tenant, who re-enters the password) and returns the
// provider authorization URL.
func (s *Service) BeginLink(ctx context.Context, req LinkRequest) (string, error) {
	if s.accounts == nil {
		return "", ErrLinkNotAllowed
	}
	user, err := s.accounts.Principals.FromIDToken(ctx, req.IDToken)
	if err != nil || user == nil {
		return "", ErrUnauthenticated
	}
	if !linkable(user) {
		return "", ErrLinkNotAllowed
	}
	// The step-up must not become an online password oracle for a stolen
	// idToken, whether or not IAM-06 lockout is enabled.
	if err := s.allow(ctx, bucketIdentitiesIP, "", req.ClientIP); err != nil {
		return "", err
	}
	if err := s.allowSubject(ctx, bucketLinkUser, user.Id, linkAttemptsPerUser); err != nil {
		return "", err
	}
	if err := s.accounts.Reauthentication.ReauthenticatePassword(ctx, user, req.Password, req.ClientIP); err != nil {
		switch {
		case errors.Is(err, domain.ErrRateLimited):
			return "", ErrRateLimited
		case errors.Is(err, domain.ErrInvalidCreds):
			return "", ErrInvalidCredentials
		}
		return "", ErrUnavailable
	}
	verified, err := s.accounts.Verification.EmailVerified(ctx, user)
	if err != nil {
		return "", ErrUnavailable
	}
	member, err := s.accounts.Membership.HasTenantAccess(ctx, user.Id, req.TenantID)
	if err != nil {
		return "", ErrUnavailable
	}
	if !verified || !member {
		return "", ErrLinkNotAllowed
	}
	if !ValidProviderID(req.ProviderID) {
		return "", ErrNotConfigured
	}
	config, err := s.store.GetProvider(ctx, req.TenantID, req.ProviderID)
	if err != nil {
		return "", ErrUnavailable
	}
	if config == nil {
		return "", ErrNotConfigured
	}
	if !linkablePreset(config.PresetID()) {
		return "", ErrLinkNotAllowed
	}
	return s.Begin(ctx, LoginRequest{TenantID: req.TenantID, ProviderID: req.ProviderID, ReturnTo: req.ReturnTo, LinkUserID: user.Id, ClientIP: req.ClientIP})
}

// ConfirmLink writes a pending link when the caller is the account that
// started it, and returns the provider id.
func (s *Service) ConfirmLink(ctx context.Context, idToken, linkCode, clientIP string) (string, error) {
	if s.accounts == nil {
		return "", ErrLinkNotAllowed
	}
	if err := s.allow(ctx, bucketIdentitiesIP, "", clientIP); err != nil {
		return "", err
	}
	user, err := s.accounts.Principals.FromIDToken(ctx, idToken)
	if err != nil || user == nil {
		return "", ErrUnauthenticated
	}
	if strings.TrimSpace(linkCode) == "" {
		return "", ErrInvalidLinkCode
	}
	pending, err := s.store.ConsumePendingLink(ctx, linkCode)
	if err != nil {
		return "", ErrUnavailable
	}
	if pending == nil {
		return "", ErrInvalidLinkCode
	}
	if pending.UserID != user.Id {
		s.deny(ctx, pending.TenantID, pending.Provider, "link_confirm_mismatch")
		return "", ErrLinkNotAllowed
	}
	if !linkable(user) {
		return "", ErrLinkNotAllowed
	}
	if member, err := s.accounts.Membership.HasTenantAccess(ctx, user.Id, pending.TenantID); err != nil {
		return "", ErrUnavailable
	} else if !member {
		return "", ErrLinkNotAllowed
	}
	// The provider may have been removed, or switched to one that cannot be
	// linked, and the tenant disabled, while the link was pending.
	if err := s.tenantActive(ctx, pending.TenantID); err != nil {
		return "", ErrLinkNotAllowed
	}
	if config, err := s.store.GetProvider(ctx, pending.TenantID, pending.Provider); err != nil {
		return "", ErrUnavailable
	} else if config == nil || !linkablePreset(config.PresetID()) {
		return "", ErrLinkNotAllowed
	}
	if lookup, ok := s.principal.(FederatedLookup); ok {
		// An identity provisioned as its own tenant principal stays with it.
		if existing, err := lookup.FindFederated(ctx, pending.TenantID, pending.Subject); err != nil {
			return "", ErrUnavailable
		} else if existing != nil {
			s.deny(ctx, pending.TenantID, pending.Provider, "link_conflict")
			return "", ErrLinkConflict
		}
	}
	owner, created, err := s.store.PutLink(ctx, LinkedIdentity{TenantID: pending.TenantID, Provider: pending.Provider, Subject: pending.Subject}, user.Id)
	if err != nil {
		return "", ErrUnavailable
	}
	if !created && owner != user.Id {
		s.deny(ctx, pending.TenantID, pending.Provider, "link_conflict")
		return "", ErrLinkConflict
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "federation.link", Outcome: audit.OutcomeSuccess, TenantID: pending.TenantID, Actor: user.Id, Target: pending.Provider})
	if s.accounts.Notifier != nil {
		event := notify.Event{EventID: uuid.NewString(), Type: notify.TypeFederationLinked, OccurredAt: time.Now().UTC(),
			TenantID: pending.TenantID, UserID: user.Id, Email: user.Email, Provider: pending.Provider}
		if err := s.accounts.Notifier.Publish(ctx, event); err != nil {
			_ = s.audit.Record(ctx, audit.Event{Action: "notification.publish", Outcome: audit.OutcomeError, TenantID: pending.TenantID, Target: user.Id, Reason: notify.TypeFederationLinked})
		}
	}
	return pending.Provider, nil
}

// ListLinks returns the caller's linked identities.
func (s *Service) ListLinks(ctx context.Context, idToken, clientIP string) ([]LinkedIdentity, error) {
	if s.accounts == nil {
		return nil, ErrLinkNotAllowed
	}
	if err := s.allow(ctx, bucketIdentitiesIP, "", clientIP); err != nil {
		return nil, err
	}
	user, err := s.accounts.Principals.FromIDToken(ctx, idToken)
	if err != nil || user == nil {
		return nil, ErrUnauthenticated
	}
	return s.store.ListLinks(ctx, user.Id)
}

// Unlink removes the caller's identities of (tenant, provider). The password
// stays, so the account always keeps a sign-in method. Sessions already
// issued through the link are not ended; "sign out everywhere" does that.
func (s *Service) Unlink(ctx context.Context, idToken, tenantID, providerID, clientIP string) (int, error) {
	if s.accounts == nil {
		return 0, ErrLinkNotAllowed
	}
	if err := s.allow(ctx, bucketIdentitiesIP, "", clientIP); err != nil {
		return 0, err
	}
	user, err := s.accounts.Principals.FromIDToken(ctx, idToken)
	if err != nil || user == nil {
		return 0, ErrUnauthenticated
	}
	links, err := s.store.ListLinks(ctx, user.Id)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, link := range links {
		if link.TenantID == tenantID && link.Provider == providerID {
			if ok, err := s.store.DeleteLink(ctx, link, user.Id); err != nil {
				return removed, ErrUnavailable
			} else if ok {
				removed++
			}
		}
	}
	if removed > 0 {
		_ = s.audit.Record(ctx, audit.Event{Action: "federation.unlink", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: user.Id, Target: providerID})
	}
	return removed, nil
}

// RevokeAfterRecovery removes every linked identity of a recovered account
// (IAM-10): whoever took the account over may have linked their own.
func (s *Service) RevokeAfterRecovery(ctx context.Context, userID string) (int, error) {
	removed, err := s.store.DeleteUserLinks(ctx, userID)
	if err != nil {
		return removed, ErrUnavailable
	}
	if removed > 0 {
		_ = s.audit.Record(ctx, audit.Event{Action: "federation.unlink", Outcome: audit.OutcomeSuccess, Actor: userID, Target: userID, Reason: "account_recovered"})
	}
	return removed, nil
}

func linkable(user *domain.User) bool {
	return user != nil && user.Status == domain.UserStatusActive && (user.AuthSource == "" || user.AuthSource == domain.AuthSourcePassword) && !user.PasswordChangeRequired
}

// subjectFor namespaces the external subject: IAM-08 OIDC principals keep
// their "oidc|issuer|sub" key; OAuth2 presets use "oauth2|preset|sub".
func subjectFor(config *IdPConfig, subject string) string {
	if config.PresetID() == PresetFacebook || config.PresetID() == PresetGitHub {
		return "oauth2|" + config.PresetID() + "|" + subject
	}
	return "oidc|" + config.Issuer + "|" + subject
}

func amrFor(config *IdPConfig) []string {
	if config.PresetID() == PresetOIDC {
		return []string{"fed", "oidc"}
	}
	return []string{"fed", config.PresetID()}
}

func validChallenge(value string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == sha256.Size
}

func allowedDomain(email string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	_, domainPart, _ := strings.Cut(email, "@")
	return slices.Contains(domains, domainPart)
}

// cleanReturnTo returns the canonical redirect target, or false. Relative
// targets are same-origin paths; absolute targets (required for login codes)
// must be on an allowed origin. Bytes outside printable ASCII, backslashes and
// fragments are refused: browsers strip tabs and newlines, so "/\t/evil"
// would otherwise leave the origin, and Go's redirect does not normalize a
// target it cannot parse.
func (s *Service) cleanReturnTo(raw string, absolute bool) (string, bool) {
	if raw == "" {
		return "", !absolute
	}
	if len(raw) > maxReturnTo {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= 0x20 || c >= 0x7f || c == '\\' || c == '#' {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", false
	}
	if u.Scheme == "" && u.Host == "" {
		if absolute || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(u.Path, "//") {
			return "", false
		}
		return u.String(), true
	}
	if u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return "", false
	}
	if !slices.Contains(s.options.AllowedReturnOrigins, u.Scheme+"://"+u.Host) {
		return "", false
	}
	return u.String(), true
}

func loopbackHost(host string) bool { return host == "localhost" || host == "127.0.0.1" }

// absoluteURL reports a clean returnTo on an app origin (not a path of
// Tikti's own origin).
func absoluteURL(returnTo string) bool {
	return strings.HasPrefix(returnTo, "https://") || strings.HasPrefix(returnTo, "http://")
}

// allow applies a per-client bucket, scoped to a tenant when one is given.
func (s *Service) allow(ctx context.Context, bucket, tenantID, clientIP string) error {
	subject := clientBucket(clientIP)
	if subject == "" {
		subject = "unknown"
	}
	if tenantID != "" {
		subject = tenantID + "|" + subject
	}
	return s.allowSubject(ctx, bucket, subject, s.guards.PerIP)
}

func (s *Service) allowSubject(ctx context.Context, bucket, subject string, limit int) error {
	if s.guards.Limiter == nil {
		return nil
	}
	ok, err := s.guards.Limiter.AllowAuthenticationAttempt(ctx, bucket, subject, limit, s.guards.Window)
	if err != nil {
		return ErrUnavailable
	}
	if !ok {
		return ErrRateLimited
	}
	return nil
}

// clientBucket groups IPv6 clients by /64, the usual allocation to one host.
func clientBucket(raw string) string {
	raw = strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

func (s *Service) tenantActive(ctx context.Context, tenantID string) error {
	if s.guards.Tenants == nil {
		return nil
	}
	active, err := s.guards.Tenants.TenantActive(ctx, tenantID)
	if err != nil {
		return ErrUnavailable
	}
	if !active {
		return ErrNotConfigured
	}
	return nil
}

func (s *Service) token() string {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (s *Service) seal(aead cipher.AEAD, aad, secret string) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, []byte(secret), []byte(aad)), nil
}

func (s *Service) open(aead cipher.AEAD, aad string, sealed []byte) (string, error) {
	size := aead.NonceSize()
	if len(sealed) <= size {
		return "", errors.New("oidc: malformed sealed value")
	}
	plain, err := aead.Open(nil, sealed[:size], sealed[size:], []byte(aad))
	return string(plain), err
}

// deny audits a refused federation step. The IAM-08 provider keeps its
// original action and reasons.
func (s *Service) deny(ctx context.Context, tenantID, providerID, reason string) {
	if providerID == DefaultProvider {
		if reason == "email_not_verified" {
			reason = "email_not_allowed"
		}
		_ = s.audit.Record(ctx, audit.Event{Action: "oidc.login", Outcome: audit.OutcomeDenied, TenantID: tenantID, Reason: reason})
		return
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "federation.denied", Outcome: audit.OutcomeDenied, TenantID: tenantID, Target: providerID, Reason: reason})
}
