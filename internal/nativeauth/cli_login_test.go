package nativeauth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/osvaldoandrade/tikti/internal/nativepolicy"
)

func TestCodeAdminCLIRequestAndProof(t *testing.T) {
	store, _, now := storeFixture(t)
	broker := &CLIBroker{Store: store, IntegrityKey: []byte(strings.Repeat("k", 32))}
	verifier := strings.Repeat("v", 43)
	challenge, _ := nativepolicy.S256Challenge(verifier)
	in := CLIStart{ClientID: "code-admin", RedirectURI: "http://127.0.0.1:43210/oauth/callback", State: strings.Repeat("s", 43), Challenge: challenge, Method: "S256", TenantID: "local-tenant"}
	ctx := context.Background()
	for _, change := range []func(*CLIStart){func(s *CLIStart) { s.ClientID = "other" }, func(s *CLIStart) { s.RedirectURI = "https://foreign.example/oauth/callback" }, func(s *CLIStart) { s.Method = "plain" }, func(s *CLIStart) { s.TenantID = "../other" }} {
		bad := in
		change(&bad)
		if _, err := broker.Start(ctx, bad); err == nil {
			t.Fatal("accepted invalid request")
		}
	}
	id, err := broker.Start(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := broker.Inspect(ctx, id)
	if err != nil || meta.TenantID != in.TenantID {
		t.Fatal("request not found", err)
	}
	redirect, err := broker.Consent(ctx, CLIConsent{Request: id, Decision: "deny"})
	if err != nil || redirect.Error != "access_denied" || redirect.State != in.State || redirect.RedirectURI != in.RedirectURI {
		t.Fatal("denial not bound", err)
	}
	if _, err := broker.Inspect(ctx, id); !errors.Is(err, ErrInvalidGrant) {
		t.Fatal("consumed request remained usable")
	}
	id, err = broker.Start(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(6 * time.Minute)
	if _, err := broker.Inspect(ctx, id); !errors.Is(err, ErrInvalidGrant) {
		t.Fatal("expired request remained usable")
	}
}

type cliAuthorityFixture struct {
	expires int64
	denied  bool
}

func (f *cliAuthorityFixture) ApproveCLISession(_ context.Context, t string, _ *CLISession) (CLIApproval, error) {
	return CLIApproval{TenantID: t, PrincipalTenantID: t, Workload: map[string]any{"sub": "fixture-user"}, ExpiresAt: f.expires}, nil
}
func (f *cliAuthorityFixture) RedeemCLISession(_ context.Context, a CLIApproval) (CLISession, error) {
	if f.denied {
		return CLISession{}, ErrCLIAuthority
	}
	return CLISession{TenantID: a.TenantID, TokenType: "Bearer"}, nil
}

func TestCodeAdminCLIConsentAndRedemption(t *testing.T) {
	store, server, now := storeFixture(t)
	ctx := context.Background()
	authority := &cliAuthorityFixture{expires: now.Add(time.Hour).Unix()}
	b := CLIBroker{Store: store, IntegrityKey: []byte(strings.Repeat("k", 32)), Authority: authority, Audit: RedisAuditor{Client: store.client}}
	verifier := strings.Repeat("v", 43)
	c, _ := nativepolicy.S256Challenge(verifier)
	start := CLIStart{CLIClientID, "http://127.0.0.1:3333/oauth/callback", strings.Repeat("s", 43), c, "S256", "tenant-a"}
	issue := func() string {
		t.Helper()
		id, err := b.Start(ctx, start)
		if err != nil {
			t.Fatal(err)
		}
		preview, err := b.Preview(ctx, CLIPreviewRequest{Request: id, Session: &CLISession{AccessToken: "sentinel-source-token"}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := b.Consent(ctx, CLIConsent{Request: id, ApprovalID: preview.ApprovalID, Decision: "approve", Session: &CLISession{AccessToken: "sentinel-source-token"}})
		if err != nil || r.State != start.State || !opaque(r.Code) {
			t.Fatal("consent failed", err)
		}
		for _, key := range server.Keys() {
			raw, _ := server.Get(key)
			if strings.Contains(key, r.Code) || strings.Contains(raw, r.Code) || strings.Contains(raw, "sentinel-source-token") || strings.Contains(raw, verifier) {
				t.Fatal("stored a credential")
			}
		}
		return r.Code
	}
	token := CLIRedeem{CLIClientID, start.RedirectURI, issue(), verifier}
	for _, bad := range []CLIRedeem{{"other", token.RedirectURI, token.Code, verifier}, {CLIClientID, "http://127.0.0.1:4444/oauth/callback", token.Code, verifier}, {CLIClientID, token.RedirectURI, token.Code, strings.Repeat("w", 43)}} {
		if _, err := b.Redeem(ctx, bad); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("wrong binding %v", err)
		}
	}
	const n = 8
	done := make(chan error, n)
	for range n {
		go func() { _, err := b.Redeem(ctx, token); done <- err }()
	}
	got := 0
	for range n {
		err := <-done
		if err == nil {
			got++
		} else if !errors.Is(err, ErrInvalidGrant) {
			t.Fatal(err)
		}
	}
	if got != 1 {
		t.Fatalf("redemptions %d", got)
	}
	token.Code = issue()
	authority.denied = true
	if _, err := b.Redeem(ctx, token); !errors.Is(err, ErrCLIAuthority) {
		t.Fatal("revoked grant accepted")
	}
	authority.denied = false
	if _, err := b.Redeem(ctx, token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatal("revoked code survived")
	}
	token.Code = issue()
	key := stateKey("cli-code", token.Code)
	raw, _ := server.Get(key)
	_ = server.Set(key, strings.ReplaceAll(raw, "tenant-a", "tenant-b"))
	if _, err := b.Redeem(ctx, token); !errors.Is(err, ErrUnavailable) {
		t.Fatal("record modification accepted")
	}
	token.Code = issue()
	*now = now.Add(61 * time.Second)
	if _, err := b.Redeem(ctx, token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatal("expired code accepted")
	}
}

func TestCLIConsentComparesReviewedAuthority(t *testing.T) {
	store, server, now := storeFixture(t)
	ctx := context.Background()
	challenge, _ := nativepolicy.S256Challenge(strings.Repeat("v", 43))
	start := CLIStart{CLIClientID, "http://127.0.0.1:4040/oauth/callback", strings.Repeat("s", 43), challenge, "S256", "apps"}
	auth := &previewAuthorityFixture{cliAuthorityFixture: cliAuthorityFixture{expires: now.Add(time.Hour).Unix()}, scope: "services:read", subject: "local-user"}
	b := &CLIBroker{Store: store, IntegrityKey: []byte(strings.Repeat("k", 32)), Authority: auth, Audit: RedisAuditor{Client: store.client}}
	id, err := b.Start(ctx, start)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := b.Preview(ctx, CLIPreviewRequest{Request: id, Session: &CLISession{}})
	if err != nil || preview.Account != "local@example.test" || len(preview.Scopes) != 1 {
		t.Fatal("preview", err)
	}
	for range 8 {
		again, err := b.Preview(ctx, CLIPreviewRequest{Request: id, Session: &CLISession{}})
		if err != nil || again.ApprovalID != preview.ApprovalID {
			t.Fatal("refresh replaced current receipt", err)
		}
	}
	if len(server.Keys()) != 1 {
		t.Fatal("preview added unbounded records")
	}
	consent := CLIConsent{Request: id, ApprovalID: preview.ApprovalID, Decision: "approve", Session: &CLISession{}}
	auth.scope = "identity:admin"
	if _, err := b.Consent(ctx, consent); !errors.Is(err, ErrCLIAuthority) {
		t.Fatal("changed authority accepted")
	}
	drift, err := b.Preview(ctx, CLIPreviewRequest{Request: id, Session: &CLISession{}})
	if err != nil || drift.ApprovalID == preview.ApprovalID {
		t.Fatal("new authority reused old preview", err)
	}
	auth.scope = "services:read"
	if _, err := b.Consent(ctx, consent); !errors.Is(err, ErrCLIAuthority) {
		t.Fatal("superseded preview accepted")
	}
	restored, err := b.Preview(ctx, CLIPreviewRequest{Request: id, Session: &CLISession{}})
	if err != nil || restored.ApprovalID == preview.ApprovalID || len(server.Keys()) != 1 {
		t.Fatal("superseded approval restored or extra keys", err)
	}
	consent.ApprovalID = restored.ApprovalID
	auth.subject = "new-user"
	if _, err := b.Consent(ctx, consent); !errors.Is(err, ErrCLIAuthority) {
		t.Fatal("changed account accepted")
	}
	auth.subject = "local-user"
	other, _ := b.Start(ctx, start)
	consent.Request = other
	if _, err := b.Consent(ctx, consent); !errors.Is(err, ErrCLIAuthority) {
		t.Fatal("foreign login request accepted")
	}
	consent.Request = id
	if _, err := b.Consent(ctx, consent); err != nil {
		t.Fatal("unchanged authority rejected", err)
	}
}

type previewAuthorityFixture struct {
	cliAuthorityFixture
	scope, subject string
}

func (a *previewAuthorityFixture) ApproveCLISession(_ context.Context, t string, _ *CLISession) (CLIApproval, error) {
	return CLIApproval{TenantID: t, PrincipalTenantID: t, Workload: map[string]any{"sub": a.subject, "email": "local@example.test", "scope": "services:read"}, Identity: map[string]any{"sub": a.subject, "scope": a.scope}, ExpiresAt: a.expires}, nil
}
