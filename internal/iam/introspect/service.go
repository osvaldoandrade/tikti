// Package introspect publishes Tikti's discovery document and implements
// RFC 7662 token introspection (spec: docs/iam/08-oidc.md).
package introspect

import (
	"context"
	"errors"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// ErrUnauthorized is returned when the calling resource server fails
// client authentication.
var ErrUnauthorized = errors.New("invalid introspection client")

// ClientAuthenticator verifies a tenant client (resource server) secret.
type ClientAuthenticator interface {
	Authenticate(ctx context.Context, tenantID, clientID, secret string) error
}

// TokenValidator validates a Tikti user access token including revocation.
type TokenValidator interface {
	ValidateAccessToken(ctx context.Context, token, issuer, audience string) (jwt.MapClaims, error)
}

// SignatureVerifier verifies signature, issuer, audience and expiry only.
type SignatureVerifier func(token, issuer, audience string) (jwt.MapClaims, error)

// PartnerKeyStatus reports whether a partner API key may still be used.
type PartnerKeyStatus interface {
	Active(ctx context.Context, keyID string) (bool, error)
}

// Service implements introspection.
type Service struct {
	issuer   string
	clients  ClientAuthenticator
	users    TokenValidator
	verify   SignatureVerifier
	partners PartnerKeyStatus
}

// NewService wires introspection. partners may be nil when partner keys are
// disabled (partner tokens are then reported inactive).
func NewService(issuer string, clients ClientAuthenticator, users TokenValidator, verify SignatureVerifier, partners PartnerKeyStatus) (*Service, error) {
	if issuer == "" || clients == nil || users == nil || verify == nil {
		return nil, errors.New("introspect: issuer, client authenticator, validator and verifier are required")
	}
	return &Service{issuer: issuer, clients: clients, users: users, verify: verify, partners: partners}, nil
}

// Caller is an authenticated resource server.
type Caller struct {
	TenantID string
	ClientID string
}

// Authenticate parses `clientId@tenantId` and verifies the secret.
func (s *Service) Authenticate(ctx context.Context, rawClientID, secret string) (Caller, error) {
	clientID, tenantID, found := strings.Cut(rawClientID, "@")
	if !found || clientID == "" || tenantID == "" || secret == "" {
		return Caller{}, ErrUnauthorized
	}
	if err := s.clients.Authenticate(ctx, tenantID, clientID, secret); err != nil {
		return Caller{}, ErrUnauthorized
	}
	return Caller{TenantID: tenantID, ClientID: clientID}, nil
}

// Inactive is the RFC 7662 negative response.
var Inactive = map[string]any{"active": false}

// Introspect returns the RFC 7662 response for token as seen by caller.
func (s *Service) Introspect(ctx context.Context, caller Caller, token string) map[string]any {
	token = strings.TrimSpace(token)
	if token == "" {
		return Inactive
	}
	// The audience is pinned to the caller: a resource server cannot probe
	// tokens minted for someone else.
	claims, err := s.verify(token, s.issuer, caller.ClientID)
	if err != nil {
		return Inactive
	}
	if !s.tenantMatches(claims, caller) {
		return Inactive
	}
	subject, _ := claims["sub"].(string)
	if keyID, partner := strings.CutPrefix(subject, "apikey:"); partner {
		if s.partners == nil {
			return Inactive
		}
		if active, err := s.partners.Active(ctx, keyID); err != nil || !active {
			return Inactive
		}
	} else if claims, err = s.users.ValidateAccessToken(ctx, token, s.issuer, caller.ClientID); err != nil {
		return Inactive
	}
	out := map[string]any{"active": true, "token_type": "access_token", "aud": caller.ClientID}
	for _, key := range []string{"sub", "tid", "scope", "client_id", "exp", "iat", "iss", "sid", "amr", "email", "roles", "token_use"} {
		if value, ok := claims[key]; ok {
			out[key] = value
		}
	}
	return out
}

// tenantMatches requires tenant-bound tokens to belong to the caller tenant.
func (s *Service) tenantMatches(claims jwt.MapClaims, caller Caller) bool {
	tid, _ := claims["tid"].(string)
	return tid == "" || tid == caller.TenantID
}

// DiscoveryOptions selects optional endpoints of the discovery document.
type DiscoveryOptions struct {
	TokenEndpoint         bool
	IntrospectionEndpoint bool
}

// Discovery returns the OpenID Provider metadata for Tikti's issuer.
func Discovery(issuer string, options DiscoveryOptions) map[string]any {
	base := strings.TrimRight(issuer, "/")
	grants := []string{"urn:ietf:params:oauth:grant-type:token-exchange"}
	doc := map[string]any{
		"issuer":                                base,
		"jwks_uri":                              base + "/v1/.well-known/jwks.json",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"subject_types_supported":               []string{"public"},
		"response_types_supported":              []string{"code"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"claims_supported":                      []string{"sub", "tid", "scope", "sid", "amr", "email", "roles"},
	}
	if options.TokenEndpoint {
		doc["token_endpoint"] = base + "/v1/oauth2/token"
		grants = append([]string{"client_credentials"}, grants...)
	}
	if options.IntrospectionEndpoint {
		doc["introspection_endpoint"] = base + "/v1/oauth2/introspect"
		doc["introspection_endpoint_auth_methods_supported"] = []string{"client_secret_basic", "client_secret_post"}
	}
	doc["grant_types_supported"] = grants
	return doc
}
