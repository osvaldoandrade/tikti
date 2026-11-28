package nativeauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/go-redis/redis/v8"
	"maps"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// CLIPreviewRequest is submitted by the trusted Console BFF after exchanging
// its identity cookie for a fresh baseline session bound to the login target.
type CLIPreviewRequest struct {
	Request string      `json:"request"`
	Session *CLISession `json:"session"`
}
type CLIPreview struct {
	ApprovalID        string   `json:"approvalId"`
	Account           string   `json:"account"`
	Subject           string   `json:"subject"`
	ClientID          string   `json:"clientId"`
	TenantID          string   `json:"tenantId"`
	PrincipalTenantID string   `json:"principalTenantId"`
	Scopes            []string `json:"scopes"`
	IdentityScopes    []string `json:"identityScopes"`
	Roles             []string `json:"roles"`
	IdentityRoles     []string `json:"identityRoles"`
	ExpiresIn         int64    `json:"expiresIn"`
}

func cliStrings(c jwt.MapClaims, key string) []string {
	result := []string{}
	switch v := c[key].(type) {
	case []string:
		result = append(result, v...)
	case []any:
		for _, raw := range v {
			if item, ok := raw.(string); ok {
				result = append(result, item)
			}
		}
	case string:
		result = append(result, strings.Fields(v)...)
	}
	slices.Sort(result)
	return slices.Compact(result)
}
func cliDisplayRoles(c jwt.MapClaims) []string {
	roles := append(cliStrings(c, "roles"), cliStrings(c, "role")...)
	slices.Sort(roles)
	return slices.Compact(roles)
}
func cliStableClaims(c jwt.MapClaims) jwt.MapClaims {
	stable := maps.Clone(c)
	for _, field := range []string{"iat", "exp", "jti"} {
		delete(stable, field)
	}
	return stable
}
func cliAuthorityDigest(a CLIApproval) (string, error) {
	a.Workload = cliStableClaims(a.Workload)
	a.Identity = cliStableClaims(a.Identity)
	a.AuthorizedTenants = slices.Clone(a.AuthorizedTenants)
	slices.Sort(a.AuthorizedTenants)
	a.ExpiresAt = 0
	raw, err := json.Marshal(a)
	if err != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (b *CLIBroker) Preview(ctx context.Context, in CLIPreviewRequest) (CLIPreview, error) {
	var out CLIPreview
	r, raw, err := b.load(ctx, "cli-request", in.Request)
	if err != nil {
		return out, err
	}
	if in.Session == nil || b.Authority == nil {
		return out, ErrCLIAuthority
	}
	a, err := b.Authority.ApproveCLISession(ctx, r.Start.TenantID, in.Session)
	if err != nil {
		return out, err
	}
	digest, err := cliAuthorityDigest(a)
	if err != nil {
		return out, err
	}
	r, err = b.review(ctx, in.Request, r, raw, digest, a.ExpiresAt)
	if err != nil {
		return out, err
	}
	id := b.approvalID(in.Request, r.ReviewNonce)
	email, _ := a.Workload["email"].(string)
	subject, _ := a.Workload["sub"].(string)
	return CLIPreview{
		ApprovalID: id, Account: email, Subject: subject, ClientID: CLIClientID,
		TenantID: a.TenantID, PrincipalTenantID: a.PrincipalTenantID,
		Scopes: cliStrings(a.Workload, "scope"), IdentityScopes: cliStrings(a.Identity, "scope"),
		Roles: cliDisplayRoles(a.Workload), IdentityRoles: cliDisplayRoles(a.Identity),
		ExpiresIn: min(r.ExpiresAt, r.SessionDeadline) - b.Store.now().Unix(),
	}, nil
}

// Replace the reviewed authority inside the original request without extending
// its TTL. Consent consumes this exact record, so a concurrent replacement
// cannot authorize an earlier snapshot.
var replaceReview = redis.NewScript(`
if redis.call("GET",KEYS[1]) ~= ARGV[1] then return 0 end
local ttl=redis.call("PTTL",KEYS[1])
if ttl <= 0 then return 0 end
redis.call("SET",KEYS[1],ARGV[2],"PX",ttl)
return 1
`)

func (b *CLIBroker) approvalID(request, nonce string) string {
	return base64.RawURLEncoding.EncodeToString(b.tag("cli-approval", request, []byte(nonce)))
}

func (b *CLIBroker) review(ctx context.Context, request string, r cliRecord, raw, digest string, deadline int64) (cliRecord, error) {
	for range 4 {
		now := b.Store.now().Unix()
		if min(deadline, r.ExpiresAt) <= now {
			return cliRecord{}, ErrInvalidGrant
		}
		if r.AuthorityDigest == digest && r.ReviewNonce != "" && r.SessionDeadline > now {
			return r, nil
		}
		var entropy [32]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			return cliRecord{}, ErrUnavailable
		}
		r.ReviewNonce = base64.RawURLEncoding.EncodeToString(entropy[:])
		r.AuthorityDigest = digest
		r.SessionDeadline = deadline
		payload, err := json.Marshal(r)
		if err != nil {
			return cliRecord{}, ErrUnavailable
		}
		sealed, err := json.Marshal(sealedCLIRecord{payload, b.tag("cli-request", request, payload)})
		if err != nil || len(sealed) > maximumRecord {
			return cliRecord{}, ErrUnavailable
		}
		updated, err := replaceReview.Eval(ctx, b.Store.client, []string{stateKey("cli-request", request)}, raw, sealed).Int64()
		if err != nil {
			return cliRecord{}, ErrUnavailable
		}
		if updated == 1 {
			return r, nil
		}
		r, raw, err = b.load(ctx, "cli-request", request)
		if err != nil {
			return cliRecord{}, err
		}
	}
	return cliRecord{}, ErrUnavailable
}

func (b *CLIBroker) confirmPreview(r cliRecord, in CLIConsent, a *CLIApproval) error {
	if r.ReviewNonce == "" || !hmac.Equal([]byte(b.approvalID(in.Request, r.ReviewNonce)), []byte(in.ApprovalID)) {
		return ErrCLIAuthority
	}
	if r.SessionDeadline <= b.Store.now().Unix() {
		return ErrInvalidGrant
	}
	digest, err := cliAuthorityDigest(*a)
	if err != nil {
		return err
	}
	if r.AuthorityDigest != digest {
		return ErrCLIAuthority
	}
	a.ExpiresAt = min(a.ExpiresAt, r.SessionDeadline)
	return nil
}
