// Package apikey implements partner API keys and the OAuth 2.0
// client_credentials grant (spec: docs/iam/00-partner-api-keys.md).
//
// Layering: domain.go and credential.go are pure; service.go holds the use
// cases and depends only on the ports declared in ports.go; adapters and
// HTTP delivery live in their own files.
package apikey

import (
	"errors"
	"net/netip"
	"slices"
	"time"
)

// Status of an API key. REVOKED is terminal.
type Status string

const (
	StatusActive  Status = "ACTIVE"
	StatusRevoked Status = "REVOKED"
)

// GrantTypeClientCredentials is the opt-in marker an audience client must
// carry in AllowedGrantTypes before partner keys may target it.
const GrantTypeClientCredentials = "client_credentials"

// MaxSecretVersions bounds how many secrets can authenticate a key at once.
const MaxSecretVersions = 2

// Sentinel errors returned by the use cases.
var (
	ErrNotFound          = errors.New("api key not found")
	ErrInvalidArgument   = errors.New("invalid api key request")
	ErrInvalidCredential = errors.New("invalid client credentials")
	ErrQuotaExceeded     = errors.New("api key quota exceeded")
	ErrRateLimited       = errors.New("api key rate limited")
	ErrInvalidScope      = errors.New("requested scope is not allowed")
	ErrInvalidAudience   = errors.New("audience is not eligible for partner keys")
	ErrRevoked           = errors.New("api key is revoked")
	ErrUnavailable       = errors.New("api key authority unavailable")
	ErrConflict          = errors.New("api key was modified concurrently")
)

// SecretVersion is one verifier for a key. Only the SHA-256 hash is stored.
type SecretVersion struct {
	Version  int       `json:"version"`
	Hash     []byte    `json:"hash"`
	NotAfter time.Time `json:"notAfter,omitempty"`
}

// APIKey is the aggregate root.
type APIKey struct {
	ID           string          `json:"id"`
	TenantID     string          `json:"tenantId"`
	Name         string          `json:"name"`
	Description  string          `json:"description,omitempty"`
	Audience     string          `json:"audience"`
	Scopes       []string        `json:"scopes"`
	AllowedCIDRs []string        `json:"allowedCidrs,omitempty"`
	Status       Status          `json:"status"`
	Secrets      []SecretVersion `json:"secrets"`
	CreatedAt    time.Time       `json:"createdAt"`
	CreatedBy    string          `json:"createdBy"`
	ExpiresAt    time.Time       `json:"expiresAt"`
	RevokedAt    time.Time       `json:"revokedAt,omitempty"`
	RevokedBy    string          `json:"revokedBy,omitempty"`
	LastUsedAt   time.Time       `json:"lastUsedAt,omitempty"`
	// Revision supports optimistic concurrency in the repository.
	Revision int `json:"revision"`
}

// Usable reports whether the key may authenticate at instant now.
func (k *APIKey) Usable(now time.Time) bool {
	return k != nil && k.Status == StatusActive && now.Before(k.ExpiresAt)
}

// MatchSecret reports whether hash matches a live secret version. Every
// candidate is compared so timing does not reveal which version matched.
func (k *APIKey) MatchSecret(hash []byte, now time.Time) bool {
	matched := false
	for _, secret := range k.Secrets {
		live := secret.NotAfter.IsZero() || now.Before(secret.NotAfter)
		if constantTimeEqual(secret.Hash, hash) && live {
			matched = true
		}
	}
	return matched
}

// AllowsSource reports whether ip satisfies the optional CIDR allowlist.
func (k *APIKey) AllowsSource(ip string) bool {
	if len(k.AllowedCIDRs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range k.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// rotate installs a new current secret and keeps the previous one alive until
// overlapUntil, evicting anything older (at most MaxSecretVersions remain).
func (k *APIKey) rotate(hash []byte, overlapUntil time.Time, now time.Time) int {
	next := 1
	live := make([]SecretVersion, 0, MaxSecretVersions)
	for _, secret := range k.Secrets {
		if secret.Version >= next {
			next = secret.Version + 1
		}
		if secret.NotAfter.IsZero() {
			secret.NotAfter = overlapUntil
		}
		if now.Before(secret.NotAfter) {
			live = append(live, secret)
		}
	}
	slices.SortFunc(live, func(a, b SecretVersion) int { return b.Version - a.Version })
	if len(live) > MaxSecretVersions-1 {
		live = live[:MaxSecretVersions-1]
	}
	k.Secrets = append([]SecretVersion{{Version: next, Hash: hash}}, live...)
	return next
}

// View is the secret-free projection returned to administrators.
type View struct {
	ID             string     `json:"id"`
	TenantID       string     `json:"tenantId"`
	Name           string     `json:"name"`
	Description    string     `json:"description,omitempty"`
	Audience       string     `json:"audience"`
	Scopes         []string   `json:"scopes"`
	AllowedCIDRs   []string   `json:"allowedCidrs,omitempty"`
	Status         Status     `json:"status"`
	SecretVersions []int      `json:"secretVersions"`
	CreatedAt      time.Time  `json:"createdAt"`
	CreatedBy      string     `json:"createdBy"`
	ExpiresAt      time.Time  `json:"expiresAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
}

// ViewOf projects a key without verifiers.
func ViewOf(k *APIKey) View {
	v := View{
		ID: k.ID, TenantID: k.TenantID, Name: k.Name, Description: k.Description,
		Audience: k.Audience, Scopes: slices.Clone(k.Scopes), AllowedCIDRs: slices.Clone(k.AllowedCIDRs),
		Status: k.Status, CreatedAt: k.CreatedAt, CreatedBy: k.CreatedBy, ExpiresAt: k.ExpiresAt,
	}
	for _, s := range k.Secrets {
		v.SecretVersions = append(v.SecretVersions, s.Version)
	}
	if !k.RevokedAt.IsZero() {
		t := k.RevokedAt
		v.RevokedAt = &t
	}
	if !k.LastUsedAt.IsZero() {
		t := k.LastUsedAt
		v.LastUsedAt = &t
	}
	return v
}

// IssuedSecret is returned exactly once, on create and rotate.
type IssuedSecret struct {
	View
	Credential    string `json:"credential"`
	SecretVersion int    `json:"secretVersion"`
}

// Token is the result of a successful client_credentials grant.
type Token struct {
	AccessToken string
	ExpiresIn   int
	Scopes      []string
}
