package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ExchangeAccessToken redeems an OAuth2 authorization code (Facebook,
// GitHub) for an access token, using PKCE where the provider supports it.
func (p *ProviderClient) ExchangeAccessToken(ctx context.Context, tokenURL, clientID, clientSecret, code, redirectURI, verifier string) (string, error) {
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"client_id": {clientID}, "client_secret": {clientSecret}, "code_verifier": {verifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := p.http.Do(request)
	if err != nil {
		return "", err
	}
	raw, err := readBounded(response)
	if err != nil {
		return "", err
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.AccessToken == "" {
		return "", errors.New("oidc: token response without access_token")
	}
	return body.AccessToken, nil
}

func (p *ProviderClient) bearerJSON(ctx context.Context, target, token string, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "tikti")
	response, err := p.http.Do(request)
	if err != nil {
		return err
	}
	raw, err := readBounded(response)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// FetchProfile reads the identity of an OAuth2 preset. clientSecret signs
// Graph calls (appsecret_proof), which apps may require.
func (p *ProviderClient) FetchProfile(ctx context.Context, preset Preset, accessToken, clientSecret string) (*Identity, error) {
	switch preset.ID {
	case PresetFacebook:
		var me struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Email string `json:"email"`
		}
		mac := hmac.New(sha256.New, []byte(clientSecret))
		_, _ = mac.Write([]byte(accessToken))
		profileURL := preset.ProfileURL + "&appsecret_proof=" + hex.EncodeToString(mac.Sum(nil))
		if err := p.bearerJSON(ctx, profileURL, accessToken, &me); err != nil || me.ID == "" {
			return nil, errors.New("oidc: facebook profile unavailable")
		}
		// Graph does not attest that the address was verified, so it never
		// counts as verified: Facebook identities only sign in to accounts
		// they were explicitly linked to (docs/iam/11-social-login.md §2.2).
		return &Identity{Subject: me.ID, Email: me.Email, EmailVerified: false, Name: me.Name}, nil
	case PresetGitHub:
		var user struct {
			ID    int64  `json:"id"`
			Name  string `json:"name"`
			Login string `json:"login"`
		}
		if err := p.bearerJSON(ctx, preset.ProfileURL, accessToken, &user); err != nil || user.ID == 0 {
			return nil, errors.New("oidc: github profile unavailable")
		}
		var emails []struct {
			Email    string `json:"email"`
			Primary  bool   `json:"primary"`
			Verified bool   `json:"verified"`
		}
		if err := p.bearerJSON(ctx, preset.EmailsURL, accessToken, &emails); err != nil {
			return nil, errors.New("oidc: github e-mails unavailable")
		}
		identity := &Identity{Subject: strconv.FormatInt(user.ID, 10), Name: user.Name}
		if identity.Name == "" {
			identity.Name = user.Login
		}
		for _, email := range emails {
			if email.Primary {
				identity.Email, identity.EmailVerified = email.Email, email.Verified
			}
		}
		return identity, nil
	default:
		return nil, errors.New("oidc: no profile adapter for preset")
	}
}
