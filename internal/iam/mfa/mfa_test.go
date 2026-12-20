package mfa

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestHOTPMatchesRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		if got := hotp(secret, uint64(unix/30)); got != want {
			t.Fatalf("T=%d got %s want %s", unix, got, want)
		}
	}
}

func TestMatchTOTPWindow(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	current := step(now)
	if matchTOTP(secret, hotp(secret, uint64(current-1)), now) != current-1 {
		t.Fatal("previous step rejected")
	}
	if matchTOTP(secret, hotp(secret, uint64(current+1)), now) != current+1 {
		t.Fatal("next step rejected")
	}
	if matchTOTP(secret, hotp(secret, uint64(current-2)), now) != -1 {
		t.Fatal("step outside skew accepted")
	}
	if matchTOTP(secret, "12345", now) != -1 || matchTOTP(secret, "abcdef", now) != -1 {
		t.Fatal("malformed code accepted")
	}
}

func TestSealerBindsSecretToUser(t *testing.T) {
	sealer, err := NewSealer([]byte(strings.Repeat("k", 32)), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := sealer.Seal("alice", []byte("secret"))
	if plain, err := sealer.Open("alice", sealed); err != nil || string(plain) != "secret" {
		t.Fatalf("round trip: %q %v", plain, err)
	}
	if _, err := sealer.Open("bob", sealed); err == nil {
		t.Fatal("ciphertext moved to another user decrypted")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := sealer.Open("alice", sealed); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
	if _, err := NewSealer([]byte("short"), rand.Reader); err == nil {
		t.Fatal("weak master key accepted")
	}
}

type fakeSessions struct {
	users map[string]*domain.User
	last  []string
}

func (f *fakeSessions) IssueMFASession(_ context.Context, userID string, version int, amr []string) (*domain.SignInResp, error) {
	u := f.users[userID]
	if u == nil || u.TokenVersion != version {
		return nil, domain.ErrInvalidCreds
	}
	f.last = amr
	return &domain.SignInResp{IdToken: "id-token-for-" + userID, LocalId: userID}, nil
}

func (f *fakeSessions) FindByID(_ context.Context, id string) (*domain.User, error) {
	if u := f.users[id]; u != nil {
		return u, nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeSessions) RevokeIDTokenSubject(_ context.Context, id string) error {
	f.users[id].TokenVersion++
	return nil
}

type mfaFixture struct {
	svc      *Service
	sessions *fakeSessions
	now      time.Time
	alice    *domain.User
	admin    *domain.User
}

func newMFAFixture(t *testing.T, requiredForAdmins bool) *mfaFixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &mfaFixture{
		now:   time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC),
		alice: &domain.User{Id: "alice", Email: "alice@example.com", Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive},
		admin: &domain.User{Id: "root", Email: "root@example.com", Role: domain.RoleAdmin, Status: domain.UserStatusActive},
	}
	f.sessions = &fakeSessions{users: map[string]*domain.User{"alice": f.alice, "root": f.admin}}
	sealer, _ := NewSealer([]byte(strings.Repeat("m", 32)), rand.Reader)
	svc, err := NewService(NewRedisStore(client), NewRedisChallengeStore(client), sealer, f.sessions, f.sessions, nil, nil,
		Policy{RequiredForAdmins: requiredForAdmins, ChallengeTTL: 5 * time.Minute}, WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func secretOf(t *testing.T, start *EnrollmentStart) []byte {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(start.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func (f *mfaFixture) code(secret []byte) string { return hotp(secret, uint64(step(f.now))) }

func (f *mfaFixture) enroll(t *testing.T, user *domain.User) ([]byte, []string) {
	t.Helper()
	start, err := f.svc.StartEnrollment(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse(start.ProvisioningURI)
	if uri.Scheme != "otpauth" || uri.Query().Get("secret") != start.Secret {
		t.Fatalf("bad provisioning uri %s", start.ProvisioningURI)
	}
	secret := secretOf(t, start)
	codes, err := f.svc.Activate(context.Background(), user, f.code(secret))
	if err != nil || len(codes) != recoveryCodeCount {
		t.Fatalf("activate: %v %v", codes, err)
	}
	f.now = f.now.Add(30 * time.Second) // the activation step is now spent
	return secret, codes
}

func TestSignInGateDecisions(t *testing.T) {
	f := newMFAFixture(t, true)
	if challenge, err := f.svc.BeginSignIn(context.Background(), f.alice); err != nil || challenge != nil {
		t.Fatalf("unenrolled user should sign in directly: %v %v", challenge, err)
	}
	challenge, err := f.svc.BeginSignIn(context.Background(), f.admin)
	if err != nil || challenge == nil || challenge.Kind != domain.MFAChallengeEnrollmentRequired {
		t.Fatalf("admin must be forced to enrol: %+v %v", challenge, err)
	}
	f.enroll(t, f.alice)
	challenge, err = f.svc.BeginSignIn(context.Background(), f.alice)
	if err != nil || challenge == nil || challenge.Kind != domain.MFAChallengeRequired || len(challenge.Methods) != 2 {
		t.Fatalf("enrolled user must be challenged: %+v %v", challenge, err)
	}
}

func TestFinalizeWithTOTPIsSingleUseAndReplaySafe(t *testing.T) {
	f := newMFAFixture(t, false)
	secret, _ := f.enroll(t, f.alice)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	code := f.code(secret)
	session, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, code)
	if err != nil || session.IdToken == "" || strings.Join(f.sessions.last, ",") != "mfa,otp,pwd" {
		t.Fatalf("finalize: %+v %v amr=%v", session, err, f.sessions.last)
	}
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, code); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("challenge reused: %v", err)
	}
	second, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	if _, err := f.svc.Finalize(context.Background(), second.Credential, MethodTOTP, code); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("replayed TOTP step accepted: %v", err)
	}
}

func TestFinalizeBurnsChallengeAfterFiveFailures(t *testing.T) {
	f := newMFAFixture(t, false)
	secret, _ := f.enroll(t, f.alice)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	for i := 0; i < maxChallengeAttempts; i++ {
		if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, "000000"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, f.code(secret)); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("challenge survived brute force: %v", err)
	}
}

func TestChallengeBoundToTokenVersion(t *testing.T) {
	f := newMFAFixture(t, false)
	secret, _ := f.enroll(t, f.alice)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	f.alice.TokenVersion++ // revoked between password and second factor
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, f.code(secret)); err == nil {
		t.Fatal("revoked user completed MFA")
	}
}

func TestRecoveryCodesAreSingleUse(t *testing.T) {
	f := newMFAFixture(t, false)
	_, codes := f.enroll(t, f.alice)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodRecoveryCode, strings.ToUpper(codes[0])); err != nil {
		t.Fatalf("recovery code rejected: %v", err)
	}
	if strings.Join(f.sessions.last, ",") != "mfa,pwd" {
		t.Fatalf("amr %v", f.sessions.last)
	}
	challenge, _ = f.svc.BeginSignIn(context.Background(), f.alice)
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodRecoveryCode, codes[0]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("recovery code reused: %v", err)
	}
	status, _ := f.svc.Status(context.Background(), f.alice)
	if status.RecoveryCodesRemaining != recoveryCodeCount-1 {
		t.Fatalf("remaining %d", status.RecoveryCodesRemaining)
	}
}

func TestForcedEnrollmentWithTicket(t *testing.T) {
	f := newMFAFixture(t, true)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.admin)
	user, _, err := f.svc.EnrollmentTicketUser(context.Background(), challenge.Credential)
	if err != nil || user.Id != "root" {
		t.Fatalf("ticket: %v", err)
	}
	start, err := f.svc.StartEnrollment(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, "000000"); err == nil {
		t.Fatal("enrolment ticket accepted as sign-in challenge")
	}
	codes, session, err := f.svc.ActivateWithTicket(context.Background(), challenge.Credential, f.code(secretOf(t, start)))
	if err != nil || len(codes) != recoveryCodeCount || session == nil {
		t.Fatalf("activate with ticket: %v", err)
	}
	if _, _, err := f.svc.ActivateWithTicket(context.Background(), challenge.Credential, f.code(secretOf(t, start))); err == nil {
		t.Fatal("ticket reused")
	}
	if err := f.svc.Disable(context.Background(), f.admin, MethodRecoveryCode, codes[0]); !errors.Is(err, ErrPolicy) {
		t.Fatalf("admin disabled required MFA: %v", err)
	}
}

func TestDisableRegenerateAndReset(t *testing.T) {
	f := newMFAFixture(t, false)
	secret, oldCodes := f.enroll(t, f.alice)
	newCodes, err := f.svc.RegenerateRecoveryCodes(context.Background(), f.alice, f.code(secret))
	if err != nil || newCodes[0] == oldCodes[0] {
		t.Fatalf("regenerate: %v", err)
	}
	if err := f.svc.Disable(context.Background(), f.alice, MethodRecoveryCode, oldCodes[1]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old recovery code still valid: %v", err)
	}
	if err := f.svc.Disable(context.Background(), f.alice, MethodRecoveryCode, newCodes[1]); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if status, _ := f.svc.Status(context.Background(), f.alice); status.Enrolled {
		t.Fatal("still enrolled after disable")
	}
	f.enroll(t, f.alice)
	version := f.alice.TokenVersion
	if err := f.svc.Reset(context.Background(), "alice", "operator"); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.svc.Status(context.Background(), f.alice); status.Enrolled || f.alice.TokenVersion != version+1 {
		t.Fatal("reset must remove enrolment and end sessions")
	}
	if _, err := f.svc.StartEnrollment(context.Background(), f.alice); err != nil {
		t.Fatalf("re-enrol after reset: %v", err)
	}
}

func TestEnrollmentStateMachine(t *testing.T) {
	f := newMFAFixture(t, false)
	if _, err := f.svc.Activate(context.Background(), f.alice, "123456"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("activate without start: %v", err)
	}
	f.enroll(t, f.alice)
	if _, err := f.svc.StartEnrollment(context.Background(), f.alice); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("restart over active enrolment: %v", err)
	}
}

type recordingSink struct{ events []audit.Event }

func (r *recordingSink) Record(_ context.Context, event audit.Event) error {
	r.events = append(r.events, event)
	return nil
}

// MFA events must carry the user's home tenant, or a tenant administrator
// reading /v1/admin/tenants/{tid}/audit-events never sees them.
func TestAuditEventsCarryHomeTenant(t *testing.T) {
	f := newMFAFixture(t, false)
	tenant := "acme"
	f.alice.CompanyId = &tenant
	sink := &recordingSink{}
	f.svc.audit = sink
	secret, _ := f.enroll(t, f.alice)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, "000000"); err == nil {
		t.Fatal("wrong code accepted")
	}
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, f.code(secret)); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Reset(context.Background(), "alice", "root"); err != nil {
		t.Fatal(err)
	}
	if len(sink.events) < 4 {
		t.Fatalf("expected enroll, denied verify, verify and reset events: %+v", sink.events)
	}
	for _, event := range sink.events {
		if event.TenantID != "acme" {
			t.Fatalf("%s event lacks the home tenant: %+v", event.Action, event)
		}
	}
}

// A second factor completed after a federated first factor yields an amr
// naming that factor, never "pwd" (docs/iam/11-social-login.md §2.6).
func TestFirstFactorIsRecordedInTheSessionAMR(t *testing.T) {
	f := newMFAFixture(t, true)
	secret, codes := f.enroll(t, f.alice)
	challenge, err := f.svc.BeginSignInAfter(context.Background(), f.alice, []string{"fed", "github"})
	if err != nil || challenge == nil {
		t.Fatalf("challenge: %v", err)
	}
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodTOTP, f.code(secret)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.sessions.last, ","); got != "fed,github,mfa,otp" {
		t.Fatalf("amr after federated sign-in: %s", got)
	}
	f.now = f.now.Add(30 * time.Second)
	challenge, _ = f.svc.BeginSignInAfter(context.Background(), f.alice, []string{"fed", "google"})
	if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodRecoveryCode, codes[0]); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.sessions.last, ","); got != "fed,google,mfa" {
		t.Fatalf("amr after a recovery code: %s", got)
	}
	// Forced enrolment of an administrator who arrived through federation.
	ticket, _ := f.svc.BeginSignInAfter(context.Background(), f.admin, []string{"fed", "github"})
	user, _, _ := f.svc.EnrollmentTicketUser(context.Background(), ticket.Credential)
	start, _ := f.svc.StartEnrollment(context.Background(), user)
	if _, _, err := f.svc.ActivateWithTicket(context.Background(), ticket.Credential, f.code(secretOf(t, start))); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.sessions.last, ","); got != "fed,github,mfa,otp" {
		t.Fatalf("amr after forced enrolment: %s", got)
	}
	// The password path is unchanged.
	if got := strings.Join(withFirstFactor(amrTOTP, nil), ","); got != "mfa,otp,pwd" {
		t.Fatalf("password amr: %s", got)
	}
}
