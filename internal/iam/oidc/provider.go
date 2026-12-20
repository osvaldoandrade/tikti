package oidc

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	metadataTTL     = time.Hour
	unknownKIDDelay = time.Minute
)

// Metadata is the subset of OpenID Provider metadata Tikti needs.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type cachedProvider struct {
	metadata    Metadata
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	lastRefresh time.Time
}

// ProviderClient fetches and caches IdP metadata and keys.
type ProviderClient struct {
	http          *http.Client
	allowInsecure bool
	now           func() time.Time
	mu            sync.Mutex
	cache         map[string]*cachedProvider
}

// NewProviderClient returns a caching provider client. allowInsecure
// permits http:// issuers and private addresses (tests only).
func NewProviderClient(client *http.Client, allowInsecure bool) *ProviderClient {
	return &ProviderClient{http: client, allowInsecure: allowInsecure, now: time.Now, cache: map[string]*cachedProvider{}}
}

// ValidIssuer reports whether issuer is an acceptable HTTPS URL.
func (p *ProviderClient) ValidIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || p.allowInsecure && u.Scheme == "http"
}

// Metadata returns cached (or freshly fetched) discovery metadata.
func (p *ProviderClient) Metadata(ctx context.Context, issuer string) (Metadata, error) {
	entry, err := p.load(ctx, issuer, false)
	if err != nil {
		return Metadata{}, err
	}
	return entry.metadata, nil
}

func (p *ProviderClient) load(ctx context.Context, issuer string, refreshKeys bool) (*cachedProvider, error) {
	if !p.ValidIssuer(issuer) {
		return nil, errors.New("oidc: issuer must be an https URL")
	}
	p.mu.Lock()
	entry := p.cache[issuer]
	fresh := entry != nil && p.now().Sub(entry.fetchedAt) < metadataTTL
	p.mu.Unlock()
	if fresh && !refreshKeys {
		return entry, nil
	}
	raw, err := getJSONBytes(ctx, p.http, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	var metadata Metadata
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return nil, errors.New("oidc: malformed discovery document")
	}
	// OpenID Connect Discovery §4.3: the document must name the same issuer.
	if metadata.Issuer != issuer {
		return nil, errors.New("oidc: discovery issuer mismatch")
	}
	for _, endpoint := range []string{metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.JWKSURI} {
		if !p.ValidIssuer(strings.SplitN(endpoint, "?", 2)[0]) {
			return nil, errors.New("oidc: discovery endpoints must be https URLs")
		}
	}
	keys, err := p.fetchKeys(ctx, metadata.JWKSURI)
	if err != nil {
		return nil, err
	}
	entry = &cachedProvider{metadata: metadata, keys: keys, fetchedAt: p.now(), lastRefresh: p.now()}
	p.mu.Lock()
	p.cache[issuer] = entry
	p.mu.Unlock()
	return entry, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (p *ProviderClient) fetchKeys(ctx context.Context, jwksURI string) (map[string]*rsa.PublicKey, error) {
	raw, err := getJSONBytes(ctx, p.http, jwksURI)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, errors.New("oidc: malformed JWKS")
	}
	keys := map[string]*rsa.PublicKey{}
	for _, key := range set.Keys {
		if key.Kty != "RSA" || key.Use != "" && key.Use != "sig" || key.Alg != "" && key.Alg != "RS256" {
			continue
		}
		n, nErr := base64.RawURLEncoding.DecodeString(key.N)
		e, eErr := base64.RawURLEncoding.DecodeString(key.E)
		if nErr != nil || eErr != nil || len(e) > 4 {
			continue
		}
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if public.N.BitLen() < 2048 || public.E < 3 {
			continue
		}
		keys[key.Kid] = public
	}
	if len(keys) == 0 {
		return nil, errors.New("oidc: JWKS has no usable RS256 keys")
	}
	return keys, nil
}

// key returns the verification key for kid, refreshing the JWKS at most
// once per unknownKIDDelay when the kid is unknown (key rollover).
func (p *ProviderClient) key(ctx context.Context, issuer, kid string) (*rsa.PublicKey, error) {
	entry, err := p.load(ctx, issuer, false)
	if err != nil {
		return nil, err
	}
	if key, ok := entry.keys[kid]; ok {
		return key, nil
	}
	p.mu.Lock()
	allowed := p.now().Sub(entry.lastRefresh) >= unknownKIDDelay
	if allowed {
		entry.lastRefresh = p.now()
	}
	p.mu.Unlock()
	if !allowed {
		return nil, errors.New("oidc: unknown signing key")
	}
	keys, err := p.fetchKeys(ctx, entry.metadata.JWKSURI)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	entry.keys = keys
	p.mu.Unlock()
	if key, ok := keys[kid]; ok {
		return key, nil
	}
	return nil, errors.New("oidc: unknown signing key")
}

// IDTokenClaims are the verified identity claims. TenantID (tid),
// HostedDomain (hd) and EmailDomainOwnerVerified (xms_edov) are
// provider-specific and empty when absent.
type IDTokenClaims struct {
	Subject                  string
	Email                    string
	EmailVerified            bool
	Name                     string
	TenantID                 string
	ObjectID                 string
	HostedDomain             string
	EmailDomainOwnerVerified *bool
}

// IDTokenCheck describes one id_token verification. Keys come from Issuer's
// discovery document; the iss claim must be Issuer or one of AlsoIssuers.
type IDTokenCheck struct {
	Issuer      string
	AlsoIssuers []string
	ClientID    string
	Nonce       string
	Raw         string
	Skew        time.Duration
}

// VerifyIDToken checks signature, issuer, audience, expiry and nonce.
func (p *ProviderClient) VerifyIDToken(ctx context.Context, issuer, clientID, nonce, raw string, skew time.Duration) (*IDTokenClaims, error) {
	return p.VerifyIDTokenFor(ctx, IDTokenCheck{Issuer: issuer, ClientID: clientID, Nonce: nonce, Raw: raw, Skew: skew})
}

// VerifyIDTokenFor is VerifyIDToken with alternative issuer spellings.
func (p *ProviderClient) VerifyIDTokenFor(ctx context.Context, check IDTokenCheck) (*IDTokenClaims, error) {
	issuer, clientID, nonce := check.Issuer, check.ClientID, check.Nonce
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithAudience(clientID),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(check.Skew),
		jwt.WithTimeFunc(p.now),
	)
	claims := jwt.MapClaims{}
	_, err := parser.ParseWithClaims(check.Raw, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		return p.key(ctx, issuer, kid)
	})
	if err != nil {
		return nil, errors.New("oidc: invalid id_token")
	}
	if got, _ := claims["iss"].(string); got == "" || got != issuer && !slices.Contains(check.AlsoIssuers, got) {
		return nil, errors.New("oidc: issuer mismatch")
	}
	if got, _ := claims["nonce"].(string); got == "" || got != nonce {
		return nil, errors.New("oidc: nonce mismatch")
	}
	// OIDC Core §3.1.3.7: with several audiences azp must be the client.
	if audiences, _ := claims.GetAudience(); len(audiences) > 1 {
		if azp, _ := claims["azp"].(string); azp != clientID {
			return nil, errors.New("oidc: azp mismatch")
		}
	}
	out := &IDTokenClaims{}
	out.Subject, _ = claims["sub"].(string)
	out.Email, _ = claims["email"].(string)
	out.Name, _ = claims["name"].(string)
	out.TenantID, _ = claims["tid"].(string)
	out.ObjectID, _ = claims["oid"].(string)
	out.HostedDomain, _ = claims["hd"].(string)
	out.EmailVerified = claimBool(claims["email_verified"])
	if value, present := claims["xms_edov"]; present {
		owner := claimBool(value)
		out.EmailDomainOwnerVerified = &owner
	}
	if out.Subject == "" {
		return nil, errors.New("oidc: id_token without subject")
	}
	return out, nil
}

func claimBool(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return typed == "true" || typed == "1"
	case float64:
		return typed == 1
	}
	return false
}

// DiscoverIssuer returns the issuer a discovery document names, without
// requiring it to equal the URL it was fetched from (Entra answers a domain
// with its directory's GUID issuer).
func (p *ProviderClient) DiscoverIssuer(ctx context.Context, issuerURL string) (string, error) {
	if !p.ValidIssuer(issuerURL) {
		return "", errors.New("oidc: issuer must be an https URL")
	}
	raw, err := getJSONBytes(ctx, p.http, strings.TrimRight(issuerURL, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return "", err
	}
	var metadata Metadata
	if err := json.Unmarshal(raw, &metadata); err != nil || !p.ValidIssuer(metadata.Issuer) {
		return "", errors.New("oidc: malformed discovery document")
	}
	return metadata.Issuer, nil
}

// ExchangeCode redeems an authorization code (client_secret_post + PKCE).
func (p *ProviderClient) ExchangeCode(ctx context.Context, tokenEndpoint, clientID, clientSecret, code, redirectURI, verifier string) (string, error) {
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"client_id": {clientID}, "client_secret": {clientSecret}, "code_verifier": {verifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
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
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.IDToken == "" {
		return "", errors.New("oidc: token response without id_token")
	}
	return body.IDToken, nil
}
