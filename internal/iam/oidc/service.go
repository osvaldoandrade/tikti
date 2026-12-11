package oidc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const stateTTL = 10 * time.Minute

// PrincipalProvisioner creates/updates the tenant-local federated principal.
type PrincipalProvisioner interface {
	ProvisionFederated(ctx context.Context, tenantID, externalSubject, email, name string) (*domain.User, error)
}

// SessionIssuer issues an idToken for a federated principal.
type SessionIssuer interface {
	IssueIDTokenWithAMR(user *domain.User, amr []string, platformPrivilege string) (string, int, error)
}

// Options configures the service.
type Options struct {
	BaseURL              string
	EncryptionKey        []byte
	AllowedReturnOrigins []string
	ClockSkew            time.Duration
}

// Service implements inbound OIDC federation.
type Service struct {
	store     Store
	provider  *ProviderClient
	principal PrincipalProvisioner
	sessions  SessionIssuer
	audit     audit.Sink
	aead      cipher.AEAD
	options   Options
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
	options.BaseURL = strings.TrimRight(options.BaseURL, "/")
	return &Service{store: store, provider: provider, principal: principal, sessions: sessions, audit: sink, aead: aead, options: options, random: rand.Reader}, nil
}

// RedirectURI is the callback registered at the IdP for tenantID.
func (s *Service) RedirectURI(tenantID string) string {
	return s.options.BaseURL + "/oidc/" + url.PathEscape(tenantID) + "/callback"
}

// ConfigureCommand is the admin input.
type ConfigureCommand struct {
	TenantID       string
	Actor          string
	Issuer         string
	ClientID       string
	ClientSecret   string
	AllowedDomains []string
	Scopes         []string
}

// Configure validates the IdP (live discovery) and stores the configuration.
func (s *Service) Configure(ctx context.Context, cmd ConfigureCommand) (*IdPView, error) {
	if cmd.TenantID == "" || cmd.Actor == "" || cmd.ClientID == "" || len(cmd.ClientID) > 256 || cmd.ClientSecret == "" || len(cmd.ClientSecret) > 1024 || !s.provider.ValidIssuer(cmd.Issuer) {
		return nil, ErrInvalidConfig
	}
	scopes := []string{"openid", "email", "profile"}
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
	if _, err := s.provider.Metadata(ctx, cmd.Issuer); err != nil {
		return nil, ErrInvalidConfig
	}
	sealed, err := s.seal(cmd.TenantID, cmd.ClientSecret)
	if err != nil {
		return nil, ErrUnavailable
	}
	config := &IdPConfig{TenantID: cmd.TenantID, Issuer: cmd.Issuer, ClientID: cmd.ClientID, SealedSecret: sealed, AllowedDomains: domains, Scopes: scopes, UpdatedAt: time.Now().UTC(), UpdatedBy: cmd.Actor}
	if err := s.store.PutIdP(ctx, config); err != nil {
		return nil, ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.idp.configure", Outcome: audit.OutcomeSuccess, TenantID: cmd.TenantID, Actor: cmd.Actor, Target: cmd.Issuer})
	view := s.view(config)
	return &view, nil
}

// Get returns the configuration without the secret.
func (s *Service) Get(ctx context.Context, tenantID string) (*IdPView, error) {
	config, err := s.store.GetIdP(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, ErrNotConfigured
	}
	view := s.view(config)
	return &view, nil
}

// Remove deletes the configuration.
func (s *Service) Remove(ctx context.Context, tenantID, actor string) error {
	if err := s.store.DeleteIdP(ctx, tenantID); err != nil {
		return ErrUnavailable
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.idp.remove", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: actor})
	return nil
}

func (s *Service) view(config *IdPConfig) IdPView {
	return IdPView{TenantID: config.TenantID, Issuer: config.Issuer, ClientID: config.ClientID, AllowedDomains: config.AllowedDomains, Scopes: config.Scopes, RedirectURI: s.RedirectURI(config.TenantID), UpdatedAt: config.UpdatedAt, UpdatedBy: config.UpdatedBy}
}

// BeginLogin returns the IdP authorization URL.
func (s *Service) BeginLogin(ctx context.Context, tenantID, returnTo string) (string, error) {
	if !s.validReturnTo(returnTo) {
		return "", ErrDenied
	}
	config, err := s.store.GetIdP(ctx, tenantID)
	if err != nil {
		return "", err
	}
	if config == nil {
		return "", ErrNotConfigured
	}
	metadata, err := s.provider.Metadata(ctx, config.Issuer)
	if err != nil {
		return "", ErrUnavailable
	}
	state, nonce, verifier := s.token(), s.token(), s.token()
	if state == "" || nonce == "" || verifier == "" {
		return "", ErrUnavailable
	}
	if err := s.store.PutState(ctx, state, LoginState{TenantID: tenantID, Nonce: nonce, Verifier: verifier, ReturnTo: returnTo}, stateTTL); err != nil {
		return "", ErrUnavailable
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {config.ClientID}, "redirect_uri": {s.RedirectURI(tenantID)},
		"scope": {strings.Join(config.Scopes, " ")}, "state": {state}, "nonce": {nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	separator := "?"
	if strings.Contains(metadata.AuthorizationEndpoint, "?") {
		separator = "&"
	}
	return metadata.AuthorizationEndpoint + separator + query.Encode(), nil
}

// LoginResult is a completed federated login.
type LoginResult struct {
	IDToken   string
	ExpiresIn int
	ReturnTo  string
}

// Callback completes the login.
func (s *Service) Callback(ctx context.Context, tenantID, state, code string) (*LoginResult, error) {
	if state == "" || code == "" {
		return nil, ErrInvalidState
	}
	login, err := s.store.ConsumeState(ctx, state)
	if err != nil {
		return nil, err
	}
	if login.TenantID != tenantID {
		return nil, ErrInvalidState
	}
	config, err := s.store.GetIdP(ctx, tenantID)
	if err != nil || config == nil {
		return nil, ErrNotConfigured
	}
	metadata, err := s.provider.Metadata(ctx, config.Issuer)
	if err != nil {
		return nil, ErrUnavailable
	}
	secret, err := s.open(tenantID, config.SealedSecret)
	if err != nil {
		return nil, ErrUnavailable
	}
	rawIDToken, err := s.provider.ExchangeCode(ctx, metadata.TokenEndpoint, config.ClientID, secret, code, s.RedirectURI(tenantID), login.Verifier)
	if err != nil {
		s.deny(ctx, tenantID, "code_exchange_failed")
		return nil, ErrDenied
	}
	claims, err := s.provider.VerifyIDToken(ctx, config.Issuer, config.ClientID, login.Nonce, rawIDToken, s.options.ClockSkew)
	if err != nil {
		s.deny(ctx, tenantID, "id_token_invalid")
		return nil, ErrDenied
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" || !claims.EmailVerified || !allowedDomain(email, config.AllowedDomains) {
		s.deny(ctx, tenantID, "email_not_allowed")
		return nil, ErrDenied
	}
	user, err := s.principal.ProvisionFederated(ctx, tenantID, "oidc|"+config.Issuer+"|"+claims.Subject, email, claims.Name)
	if err != nil {
		return nil, ErrUnavailable
	}
	idToken, expiresIn, err := s.sessions.IssueIDTokenWithAMR(user, []string{"fed", "oidc"}, "")
	if err != nil {
		s.deny(ctx, tenantID, "session_refused")
		return nil, ErrDenied
	}
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.login", Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: user.Id, Target: config.Issuer})
	return &LoginResult{IDToken: idToken, ExpiresIn: expiresIn, ReturnTo: login.ReturnTo}, nil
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

func (s *Service) deny(ctx context.Context, tenantID, reason string) {
	_ = s.audit.Record(ctx, audit.Event{Action: "oidc.login", Outcome: audit.OutcomeDenied, TenantID: tenantID, Reason: reason})
}
