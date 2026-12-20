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

// facebookGraphVersion pins the Graph API version. Graph versions expire
// about two years after release (v19.0 ended on 2026-05-21); review this
// pin with the changelog at https://developers.facebook.com/docs/graph-api/changelog.
const facebookGraphVersion = "v25.0"

// socialPreset reports the consumer social providers. Their identities are
// not administered by the tenant and their e-mail domains prove nothing about
// employment, so they never use open signup (docs/iam/11-social-login.md §2.3).
func socialPreset(id string) bool {
	return id == PresetGoogle || id == PresetGitHub || id == PresetFacebook
}

// linkablePreset reports the presets whose identities may be linked to a
// global password account: platform-wide issuers that no tenant administers.
// A tenant-controlled IdP (generic OIDC, an Entra directory, a Google
// Workspace account) must never be able to sign in to an account that reaches
// other tenants; Workspace identities (hd) are refused at the callback.
func linkablePreset(id string) bool { return socialPreset(id) }

// msaConsumersDirectory is the Microsoft personal-account (MSA) directory:
// anyone can create an identity there, so it is never a tenant's directory.
const msaConsumersDirectory = "9188040d-6c67-4c5b-b112-36a304b66dad"

// consumerIssuer reports the consumer identity platform behind an OIDC
// issuer ("google" or "msa"), or "". The generic preset may not point at
// one: the dedicated preset carries the right signup and linking rules.
func consumerIssuer(issuer string) string {
	trimmed := strings.TrimRight(strings.ToLower(strings.TrimSpace(issuer)), "/")
	switch {
	case trimmed == "https://accounts.google.com" || trimmed == "accounts.google.com":
		return PresetGoogle
	case strings.Contains(trimmed, "login.microsoftonline.com/"+msaConsumersDirectory) ||
		strings.Contains(trimmed, "login.microsoftonline.com/consumers") || strings.Contains(trimmed, "login.live.com"):
		return "msa"
	}
	return ""
}

// DefaultPresets returns the reviewed provider catalogue.
func DefaultPresets() map[string]Preset {
	return map[string]Preset{
		PresetOIDC:      {ID: PresetOIDC, Protocol: ProtocolOIDC, Scopes: []string{"openid", "email", "profile"}},
		PresetGoogle:    {ID: PresetGoogle, Protocol: ProtocolOIDC, Issuer: "https://accounts.google.com", Scopes: []string{"openid", "email", "profile"}},
		PresetMicrosoft: {ID: PresetMicrosoft, Protocol: ProtocolOIDC, Issuer: "https://login.microsoftonline.com/{tenant}/v2.0", Scopes: []string{"openid", "email", "profile"}},
		PresetFacebook: {
			ID: PresetFacebook, Protocol: ProtocolOAuth2,
			AuthorizeURL: "https://www.facebook.com/" + facebookGraphVersion + "/dialog/oauth",
			TokenURL:     "https://graph.facebook.com/" + facebookGraphVersion + "/oauth/access_token",
			ProfileURL:   "https://graph.facebook.com/" + facebookGraphVersion + "/me?fields=id,name,email",
			Scopes:       []string{"email", "public_profile"},
		},
		PresetGitHub: { // #nosec G101 -- public OAuth2 endpoint URLs, not credentials.
			ID: PresetGitHub, Protocol: ProtocolOAuth2,
			AuthorizeURL: "https://github.com/login/oauth/authorize",
			TokenURL:     "https://github.com/login/oauth/access_token",
			ProfileURL:   "https://api.github.com/user",
			EmailsURL:    "https://api.github.com/user/emails?per_page=100",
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

// directoryGUID returns the lower-case GUID of a directory tenant, or "".
func directoryGUID(value string) string {
	if guidPattern.MatchString(value) {
		return strings.ToLower(value)
	}
	return ""
}
