package oidc

import (
	"regexp"
	"strings"
)

// Preset ids.
const (
	PresetOIDC      = "oidc"
	PresetGoogle    = "google"
	PresetMicrosoft = "microsoft"
	PresetFacebook  = "facebook"
	PresetGitHub    = "github"
)

// Protocols.
const (
	ProtocolOIDC   = "oidc"
	ProtocolOAuth2 = "oauth2"
)

// Preset pins every endpoint of a provider. Nothing here comes from request
// input; Issuer may contain {tenant} (Microsoft directory tenant).
type Preset struct {
	ID           string
	Protocol     string
	Issuer       string
	AuthorizeURL string
	TokenURL     string
	ProfileURL   string
	EmailsURL    string
	Scopes       []string
}

// DefaultPresets returns the reviewed provider catalogue.
func DefaultPresets() map[string]Preset {
	return map[string]Preset{
		PresetOIDC:      {ID: PresetOIDC, Protocol: ProtocolOIDC, Scopes: []string{"openid", "email", "profile"}},
		PresetGoogle:    {ID: PresetGoogle, Protocol: ProtocolOIDC, Issuer: "https://accounts.google.com", Scopes: []string{"openid", "email", "profile"}},
		PresetMicrosoft: {ID: PresetMicrosoft, Protocol: ProtocolOIDC, Issuer: "https://login.microsoftonline.com/{tenant}/v2.0", Scopes: []string{"openid", "email", "profile"}},
		PresetFacebook: {
			ID: PresetFacebook, Protocol: ProtocolOAuth2,
			AuthorizeURL: "https://www.facebook.com/v19.0/dialog/oauth",
			TokenURL:     "https://graph.facebook.com/v19.0/oauth/access_token",
			ProfileURL:   "https://graph.facebook.com/v19.0/me?fields=id,name,email",
			Scopes:       []string{"email", "public_profile"},
		},
		PresetGitHub: {
			ID: PresetGitHub, Protocol: ProtocolOAuth2,
			AuthorizeURL: "https://github.com/login/oauth/authorize",
			TokenURL:     "https://github.com/login/oauth/access_token",
			ProfileURL:   "https://api.github.com/user",
			EmailsURL:    "https://api.github.com/user/emails",
			Scopes:       []string{"read:user", "user:email"},
		},
	}
}

var (
	guidPattern   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	domainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// validDirectoryTenant accepts a GUID or a domain; the multi-tenant aliases
// have no fixed issuer and are refused.
func validDirectoryTenant(value string) bool {
	switch strings.ToLower(value) {
	case "", "common", "organizations", "consumers":
		return false
	}
	return guidPattern.MatchString(value) || domainPattern.MatchString(strings.ToLower(value))
}
