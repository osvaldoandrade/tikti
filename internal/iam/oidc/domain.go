// Package oidc implements per-tenant inbound OpenID Connect federation
// (spec: docs/iam/08-oidc.md).
package oidc

import (
	"errors"
	"time"
)

// Errors returned by the use cases.
var (
	ErrNotConfigured = errors.New("oidc federation is not configured for this tenant")
	ErrInvalidState  = errors.New("invalid or expired oidc login state")
	ErrInvalidConfig = errors.New("invalid oidc identity provider configuration")
	ErrDenied        = errors.New("oidc identity is not allowed for this tenant")
	ErrUnavailable   = errors.New("oidc identity provider unavailable")
)

// IdPConfig is the per-tenant identity provider configuration.
type IdPConfig struct {
	TenantID       string    `json:"tenantId"`
	Issuer         string    `json:"issuer"`
	ClientID       string    `json:"clientId"`
	SealedSecret   []byte    `json:"sealedSecret"`
	AllowedDomains []string  `json:"allowedDomains,omitempty"`
	Scopes         []string  `json:"scopes"`
	UpdatedAt      time.Time `json:"updatedAt"`
	UpdatedBy      string    `json:"updatedBy"`
}

// IdPView is the secret-free admin projection.
type IdPView struct {
	TenantID       string    `json:"tenantId"`
	Issuer         string    `json:"issuer"`
	ClientID       string    `json:"clientId"`
	AllowedDomains []string  `json:"allowedDomains,omitempty"`
	Scopes         []string  `json:"scopes"`
	RedirectURI    string    `json:"redirectUri"`
	UpdatedAt      time.Time `json:"updatedAt"`
	UpdatedBy      string    `json:"updatedBy"`
}

// LoginState is the single-use continuation between login and callback.
type LoginState struct {
	TenantID string `json:"tenantId"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	ReturnTo string `json:"returnTo"`
}
