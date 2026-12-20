package recovery

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type policyError struct{}

func (policyError) Error() string        { return "invalid argument: password rejected by policy (length)" }
func (policyError) PolicyReason() string { return "length" }

type fakeAccounts struct {
	mu       sync.Mutex
	users    map[string]*domain.User // by e-mail
	codes    map[string]string       // code -> email
	rejected map[string]int
}

func (f *fakeAccounts) FindRecoverableAccount(_ context.Context, email string) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u := f.users[email]; u != nil && (u.AuthSource == "" || u.AuthSource == domain.AuthSourcePassword) {
		return u, nil
	}
	return nil, nil
}
func (f *fakeAccounts) FindAccountByID(_ context.Context, id string) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.Id == id {
			return u, nil
		}
	}
	return nil, nil
}
func (f *fakeAccounts) IssueAccountCode(_ context.Context, u *domain.User, purpose string) (string, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	code := purpose + "-" + u.Id
	f.codes[code] = u.Email
	return code, time.Now().Add(15 * time.Minute), nil
}
func (f *fakeAccounts) PeekAccountCode(_ context.Context, code, purpose string) (*domain.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	email, ok := f.codes[code]
	if !ok || !strings.HasPrefix(code, purpose+"-") {
		return nil, errors.New("invalid")
	}
	return f.users[email], nil
}
func (f *fakeAccounts) ConsumeAccountCode(ctx context.Context, code, purpose string) (*domain.User, error) {
	u, err := f.PeekAccountCode(ctx, code, purpose)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	delete(f.codes, code)
	f.mu.Unlock()
	return u, nil
}
func (f *fakeAccounts) RejectAccountCode(_ context.Context, code, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rejected == nil {
		f.rejected = map[string]int{}
	}
	f.rejected[code]++
	if f.rejected[code] >= 3 {
		delete(f.codes, code)
	}
	return nil
}
func (f *fakeAccounts) CheckRecoveredPassword(_ context.Context, _ *domain.User, password string) error {
	if len(password) < 12 {
		return policyError{}
	}
	return nil
}
func (f *fakeAccounts) SetRecoveredPassword(ctx context.Context, u *domain.User, password string) (*domain.User, error) {
	if err := f.CheckRecoveredPassword(ctx, u, password); err != nil {
		return nil, err
	}
	next := *u
	next.TokenVersion++
	return &next, nil
}

type fakePrincipals struct{ accounts *fakeAccounts }

func (p fakePrincipals) FromIDToken(_ context.Context, token string) (*domain.User, error) {
	if u := p.accounts.users[token]; u != nil {
		return u, nil
	}
	return nil, errors.New("invalid")
}

// countingLimiter allows limit attempts per (bucket, subject).
type countingLimiter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *countingLimiter) AllowAuthenticationAttempt(_ context.Context, bucket, subject string, limit int, _ time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[bucket+"|"+subject]++
	return l.counts[bucket+"|"+subject] <= limit, nil
}

type members struct{}

func (members) HasTenantAccess(context.Context, string, string) (bool, error) { return true, nil }

type recordingPublisher struct {
	mu     sync.Mutex
	events []notify.Event
	fail   bool
	gate   chan struct{} // when set, Publish waits for it to close
}

func (p *recordingPublisher) Publish(ctx context.Context, e notify.Event) error {
	if p.gate != nil {
		<-p.gate
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		return notify.ErrUnavailable
	}
	p.events = append(p.events, e)
	return nil
}

func (p *recordingPublisher) all() []notify.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]notify.Event(nil), p.events...)
}

type spy struct {
	mu                                     sync.Mutex
	sessionsEnded, lockoutCleared, revoked []string
}

func (s *spy) EndAllSessions(_ context.Context, userID, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionsEnded = append(s.sessionsEnded, userID)
	return nil
}
func (s *spy) Success(_ context.Context, email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockoutCleared = append(s.lockoutCleared, email)
}
func (s *spy) RevokeAfterRecovery(_ context.Context, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = append(s.revoked, userID)
	return 1, nil
}

type auditSpy struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *auditSpy) Record(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *auditSpy) all() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Event(nil), a.events...)
}

type metricSpy struct {
	mu     sync.Mutex
	counts map[string]int
}

func (m *metricSpy) Count(flow, outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.counts[flow+"/"+outcome]++
}

func (m *metricSpy) get(key string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[key]
}

type fixture struct {
	svc       *Service
	accounts  *fakeAccounts
	publisher *recordingPublisher
	effects   *spy
	audit     *auditSpy
	metrics   *metricSpy
}

func newFixture(t *testing.T, policy Policy) *fixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	home := "acme"
	f := &fixture{
		accounts: &fakeAccounts{users: map[string]*domain.User{
			"alice@example.com": {Id: "u1", Email: "alice@example.com", Status: domain.UserStatusActive, CompanyId: &home},
			"saml@example.com":  {Id: "u2", Email: "saml@example.com", Status: domain.UserStatusActive, AuthSource: domain.AuthSourceSAML},
		}, codes: map[string]string{}},
		publisher: &recordingPublisher{}, effects: &spy{}, audit: &auditSpy{}, metrics: &metricSpy{counts: map[string]int{}},
	}
	if policy.ResetURL == "" {
		policy.ResetURL, policy.VerifyEmailURL = "https://app.example/reset", "https://app.example/verify"
	}
	if policy.RequestsPerEmail == 0 {
		policy.RequestsPerEmail, policy.RequestsPerIP, policy.ConfirmsPerIP, policy.Window = 3, 10, 10, time.Minute
	}
	svc, err := NewService(Dependencies{
		Accounts: f.accounts, Principals: fakePrincipals{f.accounts}, Membership: members{}, Publisher: f.publisher,
		Verifications: NewRedisVerificationStore(client), Limiter: &countingLimiter{counts: map[string]int{}},
		Sessions: f.effects, Lockout: f.effects, Revoker: f.effects, Audit: f.audit, Metrics: f.metrics,
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func TestConfirmEndsSessionsClearsLockoutRevokesAndNotifies(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	if err := f.svc.RequestPasswordReset(ctx, "Alice@Example.com ", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	f.svc.Drain()
	events := f.publisher.all()
	if len(events) != 1 || !strings.HasPrefix(events[0].ActionURL, "https://app.example/reset#code=ACCOUNT_RECOVERY-") || events[0].TenantID != "acme" {
		t.Fatalf("reset event: %+v", events)
	}
	if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "new pass phrase", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if len(f.effects.sessionsEnded) != 1 || len(f.effects.lockoutCleared) != 1 || f.effects.lockoutCleared[0] != "alice@example.com" || len(f.effects.revoked) != 1 {
		t.Fatalf("post-reset effects: %+v", f.effects)
	}
	if events := f.publisher.all(); len(events) != 2 || events[1].Type != notify.TypePasswordChanged || events[1].ActionURL != "" {
		t.Fatalf("events: %+v", events)
	}
	if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "new pass phrase", "198.51.100.1"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("reused code: %v", err)
	}
	// Neither a verification code nor a code of the orchestrator's
	// PASSWORD_RESET type can reset a password.
	_ = f.svc.RequestEmailVerification(ctx, "alice@example.com", "198.51.100.1")
	f.accounts.codes["PASSWORD_RESET-u1"] = "alice@example.com"
	for _, code := range []string{"VERIFY_EMAIL-u1", "PASSWORD_RESET-u1"} {
		if err := f.svc.ConfirmPasswordReset(ctx, code, "new pass phrase", "198.51.100.1"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("cross-purpose code %s: %v", code, err)
		}
	}
}

func TestRejectedPasswordDoesNotSpendTheCode(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	_ = f.svc.RequestPasswordReset(ctx, "alice@example.com", "ip")
	f.svc.Drain()
	var violation interface{ PolicyReason() string }
	if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "short", "ip"); !errors.As(err, &violation) || violation.PolicyReason() != "length" {
		t.Fatalf("weak password: %v", err)
	}
	if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "a long enough pass phrase", "ip"); err != nil {
		t.Fatalf("the same link must still work after a rejected password: %v", err)
	}
}

// The answer must not wait for anything that only happens for an eligible
// account: a publisher that never returns cannot delay the response.
func TestResetRequestAnswersWithoutWaitingForDelivery(t *testing.T) {
	f := newFixture(t, Policy{})
	f.publisher.gate = make(chan struct{})
	ctx := context.Background()
	for _, email := range []string{"alice@example.com", "nobody@example.com", "saml@example.com"} {
		done := make(chan error, 1)
		go func() { done <- f.svc.RequestPasswordReset(ctx, email, "ip") }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", email, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the answer waited for delivery", email)
		}
	}
	close(f.publisher.gate)
	f.svc.Drain()
	if events := f.publisher.all(); len(events) != 1 || events[0].UserID != "u1" {
		t.Fatalf("only the eligible account gets an event: %+v", events)
	}
	// Nothing observable outside the audit trail depends on eligibility.
	if len(f.metrics.counts) != 0 {
		t.Fatalf("metrics split by eligibility: %+v", f.metrics.counts)
	}
}

func TestFullQueueDropsTheDeliveryNotTheAnswer(t *testing.T) {
	f := newFixture(t, Policy{Workers: 1, Queue: 1})
	f.publisher.gate = make(chan struct{})
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if err := f.svc.RequestPasswordReset(ctx, "alice@example.com", "ip-"+string(rune('a'+i))); err != nil && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	close(f.publisher.gate)
	f.svc.Drain()
	if f.metrics.get(FlowResetRequest+"/"+OutcomeDropped) == 0 {
		t.Fatalf("a full queue must drop deliveries: %+v", f.metrics.counts)
	}
}

func TestDeliveryFailureKeepsTheSameAnswer(t *testing.T) {
	f := newFixture(t, Policy{})
	f.publisher.fail = true
	if err := f.svc.RequestPasswordReset(context.Background(), "alice@example.com", "198.51.100.1"); err != nil {
		t.Fatalf("a delivery failure must not become an enumeration oracle: %v", err)
	}
	f.svc.Drain()
	failed := false
	for _, e := range f.audit.all() {
		if e.Action == "notification.publish" && e.Outcome == audit.OutcomeError {
			failed = true
		}
		if strings.Contains(e.Reason+e.Target+e.Actor, "ACCOUNT_RECOVERY-") {
			t.Fatalf("code leaked into audit: %+v", e)
		}
	}
	if !failed || len(f.metrics.counts) != 0 {
		t.Fatalf("delivery failure must be audited, never counted by eligibility: %+v %+v", f.audit.all(), f.metrics.counts)
	}
	if err := f.svc.AdminRequestPasswordReset(context.Background(), "acme", "u1", "admin"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("administrators see delivery failures: %v", err)
	}
}

func TestAnonymousDenialsStayOutOfTheAudit(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	_ = f.svc.RequestPasswordReset(ctx, "nobody@example.com", "ip")
	f.svc.Drain()
	_ = f.svc.ConfirmPasswordReset(ctx, "bogus", "a long enough pass phrase", "ip")
	_ = f.svc.ConfirmEmailVerification(ctx, "bogus", "ip")
	if events := f.audit.all(); len(events) != 0 {
		t.Fatalf("anonymous denials must not reach the audit trail: %+v", events)
	}
	if f.metrics.get(FlowResetConfirm+"/"+OutcomeInvalidCode) != 1 || f.metrics.get(FlowVerifyConfirm+"/"+OutcomeInvalidCode) != 1 {
		t.Fatalf("metrics: %+v", f.metrics.counts)
	}
}

func TestRequestFlowsHaveSeparateBuckets(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_ = f.svc.RequestPasswordReset(ctx, "alice@example.com", "ip")
	}
	if err := f.svc.RequestPasswordReset(ctx, "alice@example.com", "ip"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("4th reset request: %v", err)
	}
	f.svc.Drain()
	// A stranger exhausting the reset bucket cannot block the owner's own
	// verification request.
	if err := f.svc.RequestEmailVerification(ctx, "alice@example.com", "ip"); err != nil {
		t.Fatalf("verification blocked by reset traffic: %v", err)
	}
}

func TestAdminResetIsBoundedAndRecordsTheActingTenant(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := f.svc.AdminRequestPasswordReset(ctx, "globex", "u1", "admin"); err != nil {
			t.Fatalf("admin reset %d: %v", i, err)
		}
	}
	if err := f.svc.AdminRequestPasswordReset(ctx, "globex", "u1", "admin"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("admin flood: %v", err)
	}
	events := f.publisher.all()
	if len(events) != 3 || events[0].TenantID != "globex" {
		t.Fatalf("admin reset event must carry the acting tenant: %+v", events)
	}
	for _, e := range f.audit.all() {
		if e.Action == notify.TypePasswordResetRequested && (e.TenantID != "globex" || e.Actor != "admin") {
			t.Fatalf("admin reset audit: %+v", e)
		}
	}
}

func TestFederatedPrincipalsCannotRequestVerification(t *testing.T) {
	f := newFixture(t, Policy{})
	if err := f.svc.RequestEmailVerification(context.Background(), "saml@example.com", "ip"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("SAML principal asked for a verification e-mail: %v", err)
	}
	if events := f.publisher.all(); len(events) != 0 {
		t.Fatalf("e-mail sent to a federated principal: %+v", events)
	}
}

func TestVerificationIsVoidedByAnEmailChange(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	if err := f.svc.RequestEmailVerification(ctx, "alice@example.com", "ip"); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.ConfirmEmailVerification(ctx, "VERIFY_EMAIL-u1", "ip"); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.svc.Status(ctx, f.accounts.users["alice@example.com"]); !status.Verified {
		t.Fatal("not verified")
	}
	changed := *f.accounts.users["alice@example.com"]
	changed.Email = "alice@new.example"
	if status, _ := f.svc.Status(ctx, &changed); status.Verified {
		t.Fatal("verification of the previous address still counts")
	}
}

// A code holder cannot use the policy answers ("reused", "breached") as a
// password oracle: three refusals burn the code.
func TestRejectedPasswordsBurnTheCodeAfterThreeTries(t *testing.T) {
	f := newFixture(t, Policy{})
	ctx := context.Background()
	_ = f.svc.RequestPasswordReset(ctx, "alice@example.com", "ip")
	f.svc.Drain()
	for i := 0; i < 3; i++ {
		if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "short", "ip"); errors.Is(err, ErrInvalidCode) {
			t.Fatalf("refusal %d: the code died early", i)
		}
	}
	if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "a long enough pass phrase", "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("a code survived three refused passwords: %v", err)
	}
}

func TestResetConfirmsAreLimitedPerAccount(t *testing.T) {
	f := newFixture(t, Policy{ConfirmsPerAccount: 2})
	ctx := context.Background()
	_ = f.svc.RequestPasswordReset(ctx, "alice@example.com", "ip")
	f.svc.Drain()
	for i := 0; i < 2; i++ {
		_ = f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "short", "ip-"+string(rune('a'+i)))
	}
	if err := f.svc.ConfirmPasswordReset(ctx, "ACCOUNT_RECOVERY-u1", "short", "ip-z"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("per-account confirm limit: %v", err)
	}
}

// After the code is spent the remaining steps finish even if the client
// disconnects: the "was this you?" notice is never lost.
func TestPostWriteStepsSurviveAClientDisconnect(t *testing.T) {
	f := newFixture(t, Policy{})
	_ = f.svc.RequestPasswordReset(context.Background(), "alice@example.com", "ip")
	f.svc.Drain()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.svc.ConfirmPasswordReset(gone, "ACCOUNT_RECOVERY-u1", "new pass phrase", "ip"); err != nil {
		t.Fatal(err)
	}
	if events := f.publisher.all(); len(events) != 2 || events[1].Type != notify.TypePasswordChanged {
		t.Fatalf("password_changed lost on disconnect: %+v", events)
	}
	if len(f.effects.revoked) != 1 || len(f.effects.sessionsEnded) != 1 {
		t.Fatalf("post-write effects: %+v", f.effects)
	}
}

func TestVerificationRequestsAreLimitedPerClient(t *testing.T) {
	f := newFixture(t, Policy{RequestsPerIP: 2, RequestsPerEmail: 5, ConfirmsPerIP: 10, Window: time.Minute})
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		_ = f.svc.RequestEmailVerification(ctx, "alice@example.com", "198.51.100.9")
	}
	if err := f.svc.RequestEmailVerification(ctx, "alice@example.com", "198.51.100.9"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("verification requests per client: %v", err)
	}
}

func TestAnEmailChangeDeletesTheVerification(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := NewRedisVerificationStore(client)
	_ = store.Put(context.Background(), "u1", Verification{Email: "a@example.com", VerifiedAt: time.Now()})
	store.EmailChanged(context.Background(), "u1")
	if record, err := store.Get(context.Background(), "u1"); err != nil || record != nil {
		t.Fatalf("a changed e-mail kept its verification (A→B→A would revive it): %+v %v", record, err)
	}
}

func TestClientBucketGroupsIPv6ByPrefix(t *testing.T) {
	if clientBucket("2001:db8:1:2:aaaa::1") != clientBucket("2001:db8:1:2:ffff::9") {
		t.Fatal("one /64 must share a bucket")
	}
	if clientBucket("2001:db8:1:2::1") == clientBucket("2001:db8:1:3::1") {
		t.Fatal("different /64s must not share a bucket")
	}
	if clientBucket("::ffff:198.51.100.7") != "198.51.100.7" || clientBucket("198.51.100.7") != "198.51.100.7" {
		t.Fatal("IPv4 (and IPv4-mapped) keep the exact address")
	}
}

func TestActionURLValidation(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://app.example/reset": true, "http://localhost:3000/reset": true,
		"http://app.example/reset": false, "https://app.example/reset#x": false, "https://u:p@app.example/r": false,
	} {
		if ValidActionURL(raw) != ok {
			t.Fatalf("%s", raw)
		}
	}
}
