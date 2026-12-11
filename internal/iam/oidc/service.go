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
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	stateTTL     = 10 * time.Minute
	loginCodeTTL = 60 * time.Second
	// loginCodeAAD cannot equal a tenant id (tenant ids never hold NUL).
	loginCodeAAD = "\x00tikti/login-code"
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

// AccountDeps enables account linking (IAM-11 §2.4). Sessions issues the
// full session (idToken, refresh, sid) of a linked password account;
// SecondFactor is optional.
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
	SecondFactor interface {
		BeginSignIn(ctx context.Context, user *domain.User) (*domain.MFAChallengeError, error)
	}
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
	audit     audit.Sink
	aead      cipher.AEAD
	options   Options
	presets   map[string]Preset
	random    io.Reader
}

// NewService wires the use cases.
func NewService(store Store, provider *ProviderClient, principal PrincipalProvisioner, sessions SessionIssuer, sink audit.Sink, options Options) (*Service, error) {
	if store == nil || provider == nil || principal == nil || sessions == nil || options.BaseURL == "" || len(options.EncryptionKey) < 32 {
		return nil, errors.New("oidc: store, provider, provisioner, sessions, base URL and a 32-byte key are required")
	}
	digest := sha256.Sum256(append([]byte("tikti/oidc/client-secret/v1\x00"), options.EncryptionKey...))
	block, err := aes.NewCipher(digest[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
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
	return &Service{store: store, provider: provider, principal: principal, sessions: sessions, audit: sink, aead: aead, options: options, presets: presets, random: rand.Reader}, nil
}

// EnableAccounts turns on account linking and linked-account sign-in.
func (s *Service) EnableAccounts(deps AccountDeps) error {
	if deps.Principals == nil || deps.Accounts == nil || deps.Sessions == nil || deps.Verification == nil {
		return errors.New("oidc: account linking requires principals, accounts, sessions and e-mail verification")
	}
	s.accounts = &deps
	return nil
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
	if cmd.Preset == "" {
		cmd.Preset = PresetOIDC
	}
	preset, known := s.presets[cmd.Preset]
	if cmd.TenantID == "" || cmd.Actor == "" || !ValidProviderID(cmd.ProviderID) || !known || cmd.ClientID == "" || len(cmd.ClientID) > 256 ||
		cmd.ClientSecret == "" || len(cmd.ClientSecret) > 1024 {
		return nil, ErrInvalidConfig
	}
	issuer := ""
	switch {
	case cmd.Preset == PresetOIDC:
		if !s.provider.ValidIssuer(cmd.Issuer) {
			return nil, ErrInvalidConfig
		}
		issuer = cmd.Issuer
	case cmd.Preset == PresetMicrosoft:
		if !validDirectoryTenant(cmd.DirectoryTenant) {
			return nil, ErrInvalidConfig
		}
		issuer = strings.ReplaceAll(preset.Issuer, "{tenant}", cmd.DirectoryTenant)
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
	switch cmd.Signup {
	case "", SignupOpen, SignupExisting:
	case SignupDomains:
		if len(domains) == 0 {
			return nil, ErrInvalidConfig
		}
	default:
		return nil, ErrInvalidConfig
	}
	if cmd.Signup == SignupExisting {
		if _, ok := s.principal.(FederatedLookup); !ok {
			return nil, ErrInvalidConfig
		}
	}
	if preset.Protocol == ProtocolOIDC {
		if _, err := s.provider.Metadata(ctx, issuer); err != nil {
			return nil, ErrInvalidConfig
		}
	}
	sealed, err := s.seal(cmd.TenantID, cmd.ClientSecret)
	if err != nil {
		return nil, ErrUnavailable
	}
	providerID := cmd.ProviderID
	if providerID == DefaultProvider {
		providerID = "" // keep IAM-08 records byte-compatible
	}
	preset0 := cmd.Preset
	if preset0 == PresetOIDC {
		preset0 = ""
	}
	config := &IdPConfig{
		TenantID: cmd.TenantID, ProviderID: providerID, Preset: preset0, DirectoryTenant: cmd.DirectoryTenant,
		Issuer: issuer, ClientID: cmd.ClientID, SealedSecret: sealed, AllowedDomains: domains, Signup: cmd.Signup,
		Scopes: scopes, UpdatedAt: time.Now().UTC(), UpdatedBy: cmd.Actor,
	}
	if err := s.store.PutProvider(ctx, config); err != nil {
		return nil, ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.idp.configure", Outcome: audit.OutcomeSuccess, TenantID: cmd.TenantID, Actor: cmd.Actor, Target: cmd.ProviderID, Details: map[string]string{"preset": cmd.Preset}})
	view := s.view(config)
	return &view, nil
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

// RemoveProvider deletes one provider.
func (s *Service) RemoveProvider(ctx context.Context, tenantID, providerID, actor string) error {
	if !ValidProviderID(providerID) {
		return ErrNotConfigured
	}
	if err := s.store.DeleteProvider(ctx, tenantID, providerID); err != nil {
		return ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.idp.remove", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor, Target: providerID})
	return nil
}

func (s *Service) view(config *IdPConfig) IdPView {
	return IdPView{
		TenantID: config.TenantID, ProviderID: config.Provider(), Preset: config.PresetID(), DirectoryTenant: config.DirectoryTenant,
		Issuer: config.Issuer, ClientID: config.ClientID, AllowedDomains: config.AllowedDomains, Signup: config.SignupPolicy(),
		Scopes: config.Scopes, RedirectURI: s.ProviderRedirectURI(config.TenantID, config.Provider()), UpdatedAt: config.UpdatedAt, UpdatedBy: config.UpdatedBy,
	}
}

// LoginRequest starts a login (or a link when LinkUserID is set).
type LoginRequest struct {
	TenantID     string
	ProviderID   string
	ReturnTo     string
	Response     string
	AppChallenge string
	LinkUserID   string
}

// BeginLogin returns the default provider's authorization URL (IAM-08).
func (s *Service) BeginLogin(ctx context.Context, tenantID, returnTo string) (string, error) {
	return s.Begin(ctx, LoginRequest{TenantID: tenantID, ProviderID: DefaultProvider, ReturnTo: returnTo})
}

// Begin returns the provider authorization URL.
func (s *Service) Begin(ctx context.Context, req LoginRequest) (string, error) {
	if req.ProviderID == "" {
		req.ProviderID = DefaultProvider
	}
	if req.Response == "" {
		req.Response = ResponseCookie
	}
	if !s.validReturnTo(req.ReturnTo) || !ValidProviderID(req.ProviderID) || (req.Response != ResponseCookie && req.Response != ResponseCode) ||
		(req.AppChallenge != "" && !validChallenge(req.AppChallenge)) {
		return "", ErrDenied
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
	login := LoginState{TenantID: req.TenantID, ProviderID: req.ProviderID, Nonce: nonce, Verifier: verifier, ReturnTo: req.ReturnTo,
		Response: req.Response, AppChallenge: req.AppChallenge, LinkUserID: req.LinkUserID}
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

// Callback completes a default-provider login (IAM-08).
func (s *Service) Callback(ctx context.Context, tenantID, state, code string) (*LoginResult, error) {
	return s.ProviderCallback(ctx, tenantID, DefaultProvider, state, code)
}

// ProviderCallback completes a login or a link.
func (s *Service) ProviderCallback(ctx context.Context, tenantID, providerID, state, code string) (*LoginResult, error) {
	if state == "" || code == "" {
		return nil, ErrInvalidState
	}
	login, err := s.store.ConsumeState(ctx, state)
	if err != nil {
		return nil, err
	}
	if login.ProviderID == "" {
		login.ProviderID = DefaultProvider
	}
	if login.TenantID != tenantID || login.ProviderID != providerID {
		return nil, ErrInvalidState
	}
	config, err := s.store.GetProvider(ctx, tenantID, providerID)
	if err != nil || config == nil {
		return nil, ErrNotConfigured
	}
	identity, err := s.identify(ctx, config, login, code)
	if err != nil {
		return nil, err
	}
	email := strings.ToLower(strings.TrimSpace(identity.Email))
	if email == "" || !identity.EmailVerified {
		s.deny(ctx, tenantID, providerID, "email_not_verified")
		return nil, ErrDenied
	}
	subject := subjectFor(config, identity.Subject)
	result := &LoginResult{ReturnTo: login.ReturnTo, Response: login.Response}
	if login.LinkUserID != "" {
		return s.link(ctx, config, login, subject, result)
	}
	if linked, err := s.store.GetLink(ctx, tenantID, providerID, subject); err != nil {
		return nil, ErrUnavailable
	} else if linked != "" {
		return s.linkedSession(ctx, config, login, linked, result)
	}
	switch config.SignupPolicy() {
	case SignupDomains:
		if !allowedDomain(email, config.AllowedDomains) {
			s.deny(ctx, tenantID, providerID, "email_not_allowed")
			return nil, ErrDenied
		}
	case SignupExisting:
		lookup, ok := s.principal.(FederatedLookup)
		if !ok {
			return nil, ErrUnavailable
		}
		existing, err := lookup.FindFederated(ctx, tenantID, subject)
		if err != nil {
			return nil, ErrUnavailable
		}
		if existing == nil {
			s.deny(ctx, tenantID, providerID, "signup_refused")
			return nil, ErrDenied
		}
	}
	user, err := s.principal.ProvisionFederated(ctx, tenantID, subject, email, identity.Name)
	if err != nil {
		return nil, ErrUnavailable
	}
	idToken, expiresIn, err := s.sessions.IssueIDTokenWithAMR(user, amrFor(config), "")
	if err != nil {
		s.deny(ctx, tenantID, providerID, "session_refused")
		return nil, ErrDenied
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.login", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: user.Id, Target: providerID})
	result.IDToken, result.ExpiresIn = idToken, expiresIn
	return s.deliver(ctx, login, result)
}

func (s *Service) identify(ctx context.Context, config *IdPConfig, login *LoginState, code string) (*Identity, error) {
	preset, ok := s.presets[config.PresetID()]
	if !ok {
		return nil, ErrUnavailable
	}
	secret, err := s.open(config.TenantID, config.SealedSecret)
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
		identity, err := s.provider.FetchProfile(ctx, preset, accessToken)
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
	claims, err := s.provider.VerifyIDToken(ctx, config.Issuer, config.ClientID, login.Nonce, rawIDToken, s.options.ClockSkew)
	if err != nil {
		s.deny(ctx, config.TenantID, config.Provider(), "id_token_invalid")
		return nil, ErrDenied
	}
	return &Identity{Subject: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified, Name: claims.Name}, nil
}

// link binds the identity to the account that started the link flow.
func (s *Service) link(ctx context.Context, config *IdPConfig, login *LoginState, subject string, result *LoginResult) (*LoginResult, error) {
	if s.accounts == nil {
		return nil, ErrLinkNotAllowed
	}
	user, err := s.accounts.Accounts.FindAccountByID(ctx, login.LinkUserID)
	if err != nil || !linkable(user) {
		return nil, ErrLinkNotAllowed
	}
	if lookup, ok := s.principal.(FederatedLookup); ok {
		if existing, err := lookup.FindFederated(ctx, config.TenantID, subject); err != nil {
			return nil, ErrUnavailable
		} else if existing != nil {
			s.deny(ctx, config.TenantID, config.Provider(), "link_conflict")
			return nil, ErrLinkConflict
		}
	}
	created, err := s.store.PutLink(ctx, LinkedIdentity{TenantID: config.TenantID, Provider: config.Provider(), Subject: subject}, user.Id)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !created {
		if owner, _ := s.store.GetLink(ctx, config.TenantID, config.Provider(), subject); owner != user.Id {
			s.deny(ctx, config.TenantID, config.Provider(), "link_conflict")
			return nil, ErrLinkConflict
		}
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "federation.link", Outcome: audit.OutcomeSuccess, TenantID: config.TenantID, Actor: user.Id, Target: config.Provider()})
	result.Linked = config.Provider()
	return result, nil
}

// linkedSession signs in the password account an identity is linked to,
// never skipping its second factor.
func (s *Service) linkedSession(ctx context.Context, config *IdPConfig, login *LoginState, userID string, result *LoginResult) (*LoginResult, error) {
	if s.accounts == nil {
		return nil, ErrUnavailable
	}
	user, err := s.accounts.Accounts.FindAccountByID(ctx, userID)
	if err != nil || user == nil || user.Status != domain.UserStatusActive {
		s.deny(ctx, config.TenantID, config.Provider(), "linked_account_inactive")
		return nil, ErrDenied
	}
	if s.accounts.SecondFactor != nil {
		challenge, err := s.accounts.SecondFactor.BeginSignIn(ctx, user)
		if err != nil {
			return nil, ErrUnavailable
		}
		if challenge != nil {
			result.MFA = challenge
			return result, nil
		}
	}
	session, err := s.accounts.Sessions.IssueMFASession(ctx, user.Id, user.TokenVersion, amrFor(config))
	if err != nil {
		s.deny(ctx, config.TenantID, config.Provider(), "session_refused")
		return nil, ErrDenied
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "federation.login", Outcome: audit.OutcomeSuccess, TenantID: config.TenantID, Actor: user.Id, Target: config.Provider()})
	result.IDToken, result.ExpiresIn, result.RefreshToken = session.IdToken, session.ExpiresIn, session.RefreshToken
	return s.deliver(ctx, login, result)
}

// deliver converts a session into a login code when the app asked for one.
func (s *Service) deliver(ctx context.Context, login *LoginState, result *LoginResult) (*LoginResult, error) {
	if login.Response != ResponseCode {
		return result, nil
	}
	code := s.token()
	payload, err := json.Marshal(loginCodePayload{Tokens: SessionTokens{IDToken: result.IDToken, ExpiresIn: result.ExpiresIn, RefreshToken: result.RefreshToken}, Challenge: login.AppChallenge})
	if err != nil || code == "" {
		return nil, ErrUnavailable
	}
	sealed, err := s.seal(loginCodeAAD, string(payload))
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := s.store.PutLoginCode(ctx, code, sealed, loginCodeTTL); err != nil {
		return nil, ErrUnavailable
	}
	result.LoginCode = code
	result.IDToken, result.RefreshToken = "", ""
	return result, nil
}

type loginCodePayload struct {
	Tokens    SessionTokens `json:"tokens"`
	Challenge string        `json:"challenge,omitempty"`
}

// RedeemLoginCode exchanges a single-use login code for the session tokens.
func (s *Service) RedeemLoginCode(ctx context.Context, code, verifier string) (*SessionTokens, error) {
	if strings.TrimSpace(code) == "" {
		return nil, ErrInvalidLoginCode
	}
	sealed, err := s.store.ConsumeLoginCode(ctx, code)
	if err != nil {
		return nil, ErrUnavailable
	}
	if sealed == nil {
		return nil, ErrInvalidLoginCode
	}
	plain, err := s.open(loginCodeAAD, sealed)
	if err != nil {
		return nil, ErrInvalidLoginCode
	}
	var payload loginCodePayload
	if err := json.Unmarshal([]byte(plain), &payload); err != nil {
		return nil, ErrInvalidLoginCode
	}
	if payload.Challenge != "" {
		digest := sha256.Sum256([]byte(verifier))
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(digest[:])), []byte(payload.Challenge)) != 1 {
			return nil, ErrInvalidLoginCode
		}
	}
	return &payload.Tokens, nil
}

// BeginLink starts linking an identity of (tenant, provider) to the caller.
func (s *Service) BeginLink(ctx context.Context, idToken, tenantID, providerID, returnTo string) (string, error) {
	if s.accounts == nil {
		return "", ErrLinkNotAllowed
	}
	user, err := s.accounts.Principals.FromIDToken(ctx, idToken)
	if err != nil || user == nil {
		return "", ErrUnauthenticated
	}
	if !linkable(user) {
		return "", ErrLinkNotAllowed
	}
	verified, err := s.accounts.Verification.EmailVerified(ctx, user)
	if err != nil {
		return "", ErrUnavailable
	}
	if !verified {
		return "", ErrLinkNotAllowed
	}
	return s.Begin(ctx, LoginRequest{TenantID: tenantID, ProviderID: providerID, ReturnTo: returnTo, LinkUserID: user.Id})
}

// ListLinks returns the caller's linked identities.
func (s *Service) ListLinks(ctx context.Context, idToken string) ([]LinkedIdentity, error) {
	if s.accounts == nil {
		return nil, ErrLinkNotAllowed
	}
	user, err := s.accounts.Principals.FromIDToken(ctx, idToken)
	if err != nil || user == nil {
		return nil, ErrUnauthenticated
	}
	return s.store.ListLinks(ctx, user.Id)
}

// Unlink removes the caller's identities of (tenant, provider). The password
// stays, so the account always keeps a sign-in method.
func (s *Service) Unlink(ctx context.Context, idToken, tenantID, providerID string) (int, error) {
	links, err := s.ListLinks(ctx, idToken)
	if err != nil {
		return 0, err
	}
	user, _ := s.accounts.Principals.FromIDToken(ctx, idToken)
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

func (s *Service) validReturnTo(returnTo string) bool {
	if returnTo == "" {
		return true
	}
	if strings.HasPrefix(returnTo, "/") && !strings.HasPrefix(returnTo, "//") && !strings.ContainsAny(returnTo, "\\\r\n") {
		return true
	}
	u, err := url.Parse(returnTo)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	return slices.Contains(s.options.AllowedReturnOrigins, u.Scheme+"://"+u.Host)
}

func (s *Service) token() string {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (s *Service) seal(tenantID, secret string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(s.random, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, []byte(secret), []byte(tenantID)), nil
}

func (s *Service) open(tenantID string, sealed []byte) (string, error) {
	size := s.aead.NonceSize()
	if len(sealed) <= size {
		return "", errors.New("oidc: malformed sealed secret")
	}
	plain, err := s.aead.Open(nil, sealed[:size], sealed[size:], []byte(tenantID))
	return string(plain), err
}

func (s *Service) deny(ctx context.Context, tenantID, providerID, reason string) {
	_ = s.audit.Record(ctx, audit.Event{Action: "federation.denied", Outcome: audit.OutcomeDenied, TenantID: tenantID, Target: providerID, Reason: reason})
}
