package domain

import (
	"errors"
	"testing"
	"time"
)

const testSessionID = "AAAAAAAAAAAAAAAAAAAAAA"

func testFreshPolicy() PlatformUpdateFreshAuthenticationPolicy {
	return PlatformUpdateFreshAuthenticationPolicy{MaxAge: 15 * time.Minute, RequireMFA: true}
}

func testVersion(v int) *int { return &v }

func TestPlatformUpdateFreshAuthentication(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	presented := &PlatformUpdateAuthentication{SessionID: testSessionID, TokenVersion: testVersion(3)}
	fresh := func() *PlatformUpdateSessionEvidence {
		return &PlatformUpdateSessionEvidence{
			UserID: testGrantee, SessionID: testSessionID, AuthenticatedAt: now.Add(-5 * time.Minute), ExpiresAt: now.Add(time.Hour),
			AMR: []string{"mfa", "otp", "pwd"}, UserActive: true, TokenVersion: 3,
		}
	}
	if err := VerifyPlatformUpdateFreshAuthentication(testFreshPolicy(), now, testGrantee, presented, fresh()); err != nil {
		t.Fatalf("fresh MFA session refused: %v", err)
	}
	webauthn := fresh()
	webauthn.AMR = []string{"hwk", "mfa", "pwd"}
	if err := VerifyPlatformUpdateFreshAuthentication(testFreshPolicy(), now, testGrantee, presented, webauthn); err != nil {
		t.Fatalf("fresh WebAuthn session refused: %v", err)
	}
	singleFactor := fresh()
	singleFactor.AMR = []string{"pwd"}
	if err := VerifyPlatformUpdateFreshAuthentication(PlatformUpdateFreshAuthenticationPolicy{MaxAge: 15 * time.Minute}, now, testGrantee, presented, singleFactor); err != nil {
		t.Fatalf("single factor refused although MFA is not required: %v", err)
	}

	for _, test := range []struct {
		name      string
		policy    PlatformUpdateFreshAuthenticationPolicy
		principal string
		presented *PlatformUpdateAuthentication
		mutate    func(*PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence
		want      error
	}{
		{"zero policy", PlatformUpdateFreshAuthenticationPolicy{}, testGrantee, presented, nil, ErrPlatformUpdateGrantDenied},
		{"window above one hour", PlatformUpdateFreshAuthenticationPolicy{MaxAge: 2 * time.Hour}, testGrantee, presented, nil, ErrPlatformUpdateGrantDenied},
		{"invalid principal", testFreshPolicy(), "", presented, nil, ErrInvalidArgument},
		{"no authentication", testFreshPolicy(), testGrantee, nil, nil, ErrPlatformUpdateStepUpRequired},
		{"bearer without sid", testFreshPolicy(), testGrantee, &PlatformUpdateAuthentication{TokenVersion: testVersion(3)}, nil, ErrPlatformUpdateStepUpRequired},
		{"malformed sid", testFreshPolicy(), testGrantee, &PlatformUpdateAuthentication{SessionID: "../x", TokenVersion: testVersion(3)}, nil, ErrInvalidArgument},
		{"omitted token version", testFreshPolicy(), testGrantee, &PlatformUpdateAuthentication{SessionID: testSessionID}, nil, ErrInvalidArgument},
		{"session missing", testFreshPolicy(), testGrantee, presented, func(*PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence { return nil }, ErrPlatformUpdateStepUpRequired},
		{"another user's session", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence { e.UserID = "other"; return e }, ErrPlatformUpdateStepUpRequired},
		{"another session", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.SessionID = "BBBBBBBBBBBBBBBBBBBBBB"
			return e
		}, ErrPlatformUpdateStepUpRequired},
		{"inactive user", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence { e.UserActive = false; return e }, ErrPlatformUpdateGrantDenied},
		{"revoked token version", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence { e.TokenVersion = 4; return e }, ErrPlatformUpdateStepUpRequired},
		{"expired session", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence { e.ExpiresAt = now; return e }, ErrPlatformUpdateStepUpRequired},
		{"stale authentication", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.AuthenticatedAt = now.Add(-16 * time.Minute)
			return e
		}, ErrPlatformUpdateStepUpRequired},
		{"authentication in the future", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.AuthenticatedAt = now.Add(time.Minute)
			return e
		}, ErrPlatformUpdateStepUpRequired},
		{"unknown authentication time", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.AuthenticatedAt = time.Time{}
			return e
		}, ErrPlatformUpdateStepUpRequired},
		{"password only", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.AMR = []string{"pwd"}
			return e
		}, ErrPlatformUpdateStepUpRequired},
		{"federated OIDC", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.AMR = []string{"fed", "oidc"}
			return e
		}, ErrPlatformUpdateStepUpRequired},
		{"SAML", testFreshPolicy(), testGrantee, presented, func(e *PlatformUpdateSessionEvidence) *PlatformUpdateSessionEvidence {
			e.AMR = []string{"saml"}
			return e
		}, ErrPlatformUpdateStepUpRequired},
	} {
		t.Run(test.name, func(t *testing.T) {
			evidence := fresh()
			if test.mutate != nil {
				evidence = test.mutate(evidence)
			}
			if err := VerifyPlatformUpdateFreshAuthentication(test.policy, now, test.principal, test.presented, evidence); !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}

	skewed := fresh()
	skewed.AuthenticatedAt = now.Add(10 * time.Second)
	if err := VerifyPlatformUpdateFreshAuthentication(testFreshPolicy(), now, testGrantee, presented, skewed); err != nil {
		t.Fatalf("replica clock skew refused: %v", err)
	}
}

// A lookup's authentication names the tid its tver belongs to; a missing tver
// reads as 0, as everywhere in Tikti (docs/iam/04).
func TestPlatformUpdateAuthenticationLookupTenant(t *testing.T) {
	var none *PlatformUpdateAuthentication
	if none.ValidLookupTenant() || none.PresentedTenantVersion() != 0 {
		t.Fatal("nil authentication names a tenant")
	}
	three, negative := int64(3), int64(-1)
	for name, test := range map[string]struct {
		auth PlatformUpdateAuthentication
		ok   bool
		tver int64
	}{
		"tid, no tver":  {PlatformUpdateAuthentication{SessionTenantID: "codecompany"}, true, 0},
		"tid and tver":  {PlatformUpdateAuthentication{SessionTenantID: "codecompany", TenantVersion: &three}, true, 3},
		"no tid":        {PlatformUpdateAuthentication{TenantVersion: &three}, false, 3},
		"malformed tid": {PlatformUpdateAuthentication{SessionTenantID: "code company"}, false, 0},
		"negative tver": {PlatformUpdateAuthentication{SessionTenantID: "codecompany", TenantVersion: &negative}, false, -1},
	} {
		if got := test.auth.ValidLookupTenant(); got != test.ok {
			t.Fatalf("%s: ValidLookupTenant() = %v", name, got)
		}
		if got := test.auth.PresentedTenantVersion(); got != test.tver {
			t.Fatalf("%s: PresentedTenantVersion() = %d", name, got)
		}
	}
}
