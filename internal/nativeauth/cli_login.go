package nativeauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/osvaldoandrade/tikti/internal/nativepolicy"
)

const CLIClientID = "code-admin"
const CLIPolicy = "code-foundry-console-v1"
const CLITargetTenantClaim = "native_cli_target_tid"

var cliTenant = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var ErrCLIAuthority = errors.New("console session is not eligible for cli authorization")

// A zero enrollment keeps the existing subject rollout available to all tenants.
type CLITenantEnrollment struct{ targets map[string]struct{} }

func NewCLITenantEnrollment(ids []string) (CLITenantEnrollment, error) {
	if ids == nil {
		return CLITenantEnrollment{}, nil
	}
	if len(ids) < 1 || len(ids) > 100 {
		return CLITenantEnrollment{}, fmt.Errorf("codeAdminCLIAllowedTenants must contain 1 to 100 tenants")
	}
	targets := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !cliTenant.MatchString(id) {
			return CLITenantEnrollment{}, fmt.Errorf("codeAdminCLIAllowedTenants contains an invalid tenant")
		}
		if _, exists := targets[id]; exists {
			return CLITenantEnrollment{}, fmt.Errorf("codeAdminCLIAllowedTenants contains a duplicate tenant")
		}
		targets[id] = struct{}{}
	}
	return CLITenantEnrollment{targets: targets}, nil
}

func (e CLITenantEnrollment) Allows(target string) bool {
	_, enrolled := e.targets[target]
	return e.targets == nil || enrolled
}

// Both CLI bearers are issued for one reviewed target, even when the principal
// bearer belongs to a different tenant. Older grants did not record this target.
func (e CLITenantEnrollment) AllowsProjection(claims jwt.MapClaims) bool {
	value, present := claims[CLITargetTenantClaim]
	if !present {
		return e.targets == nil
	}
	target, ok := value.(string)
	return ok && cliTenant.MatchString(target) && e.Allows(target)
}

// IsCLIBearer reports claims of a bearer the Code Foundry CLI login issued.
// Any one marker is enough, so a partial marker set fails closed.
func IsCLIBearer(claims jwt.MapClaims) bool {
	if claims == nil {
		return false
	}
	_, target := claims[CLITargetTenantClaim]
	client, _ := claims["native_client_id"].(string)
	policy, _ := claims["native_policy"].(string)
	return target || client == CLIClientID || policy == CLIPolicy
}

type CLIStart struct {
	ClientID    string `json:"clientId"`
	RedirectURI string `json:"redirectUri"`
	State       string `json:"state"`
	Challenge   string `json:"codeChallenge"`
	Method      string `json:"codeChallengeMethod"`
	TenantID    string `json:"tenantId"`
}

type CLIRequestInfo struct {
	ClientID  string `json:"clientId"`
	TenantID  string `json:"tenantId"`
	ExpiresIn int64  `json:"expiresIn"`
}

type CLISession struct {
	AccessToken         string   `json:"accessToken"`
	IdentityAccessToken string   `json:"identityAccessToken"`
	TokenType           string   `json:"tokenType"`
	ExpiresIn           int      `json:"expiresIn"`
	TenantID            string   `json:"tenantId"`
	PrincipalTenantID   string   `json:"principalTenantId,omitempty"`
	AuthorizedTenants   []string `json:"authorizedTenants"`
	Scopes              []string `json:"scopes"`
	Profile             string   `json:"profile"`
}

type CLIConsent struct {
	ApprovalID string      `json:"approvalId,omitempty"`
	Request    string      `json:"request"`
	Decision   string      `json:"decision"`
	Session    *CLISession `json:"session,omitempty"`
}
type CLIRedirect struct {
	RedirectURI string `json:"redirectUri"`
	State       string `json:"state"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
}
type CLIRedeem struct {
	ClientID    string `json:"clientId"`
	RedirectURI string `json:"redirectUri"`
	Code        string `json:"code"`
	Verifier    string `json:"codeVerifier"`
}

// CLIApproval contains only approved, server-validated identity claims. Each
// record's integrity tag binds the claims to the Redis key and PKCE request.
type CLIApproval struct {
	Workload          jwt.MapClaims
	Identity          jwt.MapClaims
	TenantID          string
	PrincipalTenantID string
	AuthorizedTenants []string
	ExpiresAt         int64
}

type CLIAuthority interface {
	ApproveCLISession(context.Context, string, *CLISession) (CLIApproval, error)
	RedeemCLISession(context.Context, CLIApproval) (CLISession, error)
}

type CLIBroker struct {
	Store        *Store
	IntegrityKey []byte
	Authority    CLIAuthority
	Audit        Auditor
	Enrollment   CLITenantEnrollment
}

type cliRecord struct {
	ReviewNonce     string `json:",omitempty"`
	AuthorityDigest string `json:",omitempty"`
	SessionDeadline int64  `json:",omitempty"`
	Start           CLIStart
	Approval        *CLIApproval `json:",omitempty"`
	ExpiresAt       int64
}

type sealedCLIRecord struct {
	Record json.RawMessage
	Tag    []byte
}

func (b *CLIBroker) tag(kind, id string, payload []byte) []byte {
	mac := hmac.New(sha256.New, b.IntegrityKey)
	mac.Write([]byte("tikti.code-admin.cli.v1\x00" + kind + "\x00" + id + "\x00"))
	mac.Write(payload)
	return mac.Sum(nil)
}

func (b *CLIBroker) save(ctx context.Context, kind string, r cliRecord) (string, error) {
	if b.Store == nil || b.Store.client == nil || len(b.IntegrityKey) < 32 {
		return "", ErrUnavailable
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return "", ErrUnavailable
	}
	return b.Store.putBound(ctx, kind, r.ExpiresAt, func(id string) ([]byte, error) {
		return json.Marshal(sealedCLIRecord{payload, b.tag(kind, id, payload)})
	})
}

func (b *CLIBroker) load(ctx context.Context, kind, id string) (cliRecord, string, error) {
	var r cliRecord
	if b.Store == nil || len(b.IntegrityKey) < 32 {
		return r, "", ErrUnavailable
	}
	raw, err := b.Store.read(ctx, kind, id)
	if err != nil {
		return r, "", err
	}
	var sealed sealedCLIRecord
	if decode(raw, &sealed) != nil || !hmac.Equal(b.tag(kind, id, sealed.Record), sealed.Tag) || decode(string(sealed.Record), &r) != nil {
		return r, "", ErrUnavailable
	}
	if r.ExpiresAt <= b.Store.now().Unix() {
		return r, "", ErrInvalidGrant
	}
	if !b.Enrollment.Allows(r.Start.TenantID) {
		return cliRecord{}, "", ErrCLIAuthority
	}
	return r, raw, nil
}

func (b *CLIBroker) Start(ctx context.Context, in CLIStart) (string, error) {
	if b.Store == nil {
		return "", ErrUnavailable
	}
	policy := nativepolicy.Client{RedirectPath: "/oauth/callback"}
	if in.ClientID != CLIClientID || !cliTenant.MatchString(in.TenantID) ||
		!strings.HasPrefix(in.RedirectURI, "http://127.0.0.1:") || policy.ValidateRedirect(in.RedirectURI) != nil ||
		!nativepolicy.ValidState(in.State) || in.Method != "S256" || !nativepolicy.ValidS256Challenge(in.Challenge) {
		return "", ErrInvalidGrant
	}
	if !b.Enrollment.Allows(in.TenantID) {
		return "", ErrCLIAuthority
	}
	return b.save(ctx, "cli-request", cliRecord{Start: in, ExpiresAt: b.Store.now().Add(RequestTTL).Unix()})
}

func (b *CLIBroker) Inspect(ctx context.Context, id string) (CLIRequestInfo, error) {
	r, _, err := b.load(ctx, "cli-request", id)
	if err != nil {
		return CLIRequestInfo{}, err
	}
	return CLIRequestInfo{CLIClientID, r.Start.TenantID, r.ExpiresAt - b.Store.now().Unix()}, nil
}

func (b *CLIBroker) consume(ctx context.Context, kind, id, raw string) error {
	ok, err := b.Store.consume(ctx, kind, id, raw)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidGrant
	}
	return nil
}

func (b *CLIBroker) audit(ctx context.Context, event string, approval CLIApproval) error {
	if b.Audit == nil {
		return ErrUnavailable
	}
	subject, _ := approval.Workload["sub"].(string)
	hash := sha256.Sum256([]byte(subject))
	return b.Audit.Emit(ctx, AuditRecord{Event: event, Phase: "outcome", Decision: "approve", ClientID: CLIClientID, TenantID: approval.TenantID, IdentityTenantID: approval.PrincipalTenantID, SubjectHash: hex.EncodeToString(hash[:]), Timestamp: b.Store.now().UTC().Format(time.RFC3339Nano)})
}

func (b *CLIBroker) Consent(ctx context.Context, in CLIConsent) (CLIRedirect, error) {
	var out CLIRedirect
	r, raw, err := b.load(ctx, "cli-request", in.Request)
	if err != nil {
		return out, err
	}
	if in.Decision != "deny" && in.Decision != "approve" {
		return out, ErrInvalidGrant
	}
	out = CLIRedirect{RedirectURI: r.Start.RedirectURI, State: r.Start.State}
	if in.Decision == "deny" {
		out.Error = "access_denied"
		return out, b.consume(ctx, "cli-request", in.Request, raw)
	}
	if in.Session == nil || b.Authority == nil {
		return CLIRedirect{}, ErrCLIAuthority
	}
	a, err := b.Authority.ApproveCLISession(ctx, r.Start.TenantID, in.Session)
	if err != nil {
		return CLIRedirect{}, err
	}
	if err := b.confirmPreview(r, in, &a); err != nil {
		return CLIRedirect{}, err
	}
	r.Approval = &a
	r.ExpiresAt = min(a.ExpiresAt, b.Store.now().Add(CodeTTL).Unix())
	if r.ExpiresAt <= b.Store.now().Unix() {
		return CLIRedirect{}, ErrInvalidGrant
	}
	if err := b.consume(ctx, "cli-request", in.Request, raw); err != nil {
		return CLIRedirect{}, err
	}
	if err := b.audit(ctx, "native.consent", a); err != nil {
		return CLIRedirect{}, err
	}
	out.Code, err = b.save(ctx, "cli-code", r)
	return out, err
}

func (b *CLIBroker) Redeem(ctx context.Context, in CLIRedeem) (CLISession, error) {
	r, raw, err := b.load(ctx, "cli-code", in.Code)
	if err != nil {
		return CLISession{}, err
	}
	if r.Approval == nil || in.ClientID != r.Start.ClientID || in.RedirectURI != r.Start.RedirectURI || !nativepolicy.VerifyS256(in.Verifier, r.Start.Challenge) {
		return CLISession{}, ErrInvalidGrant
	}
	if err = b.consume(ctx, "cli-code", in.Code, raw); err != nil {
		return CLISession{}, err
	}
	sess, err := b.Authority.RedeemCLISession(ctx, *r.Approval)
	if err != nil {
		return CLISession{}, err
	}
	if err = b.audit(ctx, "native.token", *r.Approval); err != nil {
		return CLISession{}, err
	}
	return sess, nil
}
