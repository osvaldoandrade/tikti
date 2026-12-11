package recovery

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type fakeAccounts struct {
	users map[string]*domain.User // by e-mail
	codes map[string]string       // code -> email
}

func (f *fakeAccounts) FindRecoverableAccount(_ context.Context, email string) (*domain.User, error) {
	return f.users[email], nil
}
func (f *fakeAccounts) FindAccountByID(_ context.Context, id string) (*domain.User, error) {
	for _, u := range f.users {
		if u.Id == id {
			return u, nil
		}
	}
	return nil, nil
}
func (f *fakeAccounts) IssueAccountCode(_ context.Context, u *domain.User, purpose string) (string, time.Time, error) {
	code := purpose + "-" + u.Id
	f.codes[code] = u.Email
	return code, time.Now().Add(15 * time.Minute), nil
}
func (f *fakeAccounts) ConsumeAccountCode(_ context.Context, code, purpose string) (*domain.User, error) {
	email, ok := f.codes[code]
	if !ok || !strings.HasPrefix(code, purpose+"-") {
		return nil, errors.New("invalid")
	}
	delete(f.codes, code)
	return f.users[email], nil
}
func (f *fakeAccounts) SetRecoveredPassword(_ context.Context, u *domain.User, _ string) (*domain.User, error) {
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

type allowAll struct{}

func (allowAll) AllowAuthenticationAttempt(context.Context, string, string, int, time.Duration) (bool, error) {
	return true, nil
}

type members struct{}

func (members) HasTenantAccess(context.Context, string, string) (bool, error) { return true, nil }

type recordingPublisher struct {
	events []notify.Event
	fail   bool
}

func (p *recordingPublisher) Publish(_ context.Context, e notify.Event) error {
	if p.fail {
		return notify.ErrUnavailable
	}
	p.events = append(p.events, e)
	return nil
}

type spy struct{ sessionsEnded, lockoutCleared []string }

func (s *spy) EndAllSessions(_ context.Context, userID, _ string) error {
	s.sessionsEnded = append(s.sessionsEnded, userID)
	return nil
}
func (s *spy) Success(_ context.Context, email string) {
	s.lockoutCleared = append(s.lockoutCleared, email)
}

type auditSpy struct{ events []audit.Event }

func (a *auditSpy) Record(_ context.Context, e audit.Event) error {
	a.events = append(a.events, e)
	return nil
}

func newTestService(t *testing.T) (*Service, *fakeAccounts, *recordingPublisher, *spy, *auditSpy) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	accounts := &fakeAccounts{users: map[string]*domain.User{"alice@example.com": {Id: "u1", Email: "alice@example.com", Status: domain.UserStatusActive}}, codes: map[string]string{}}
	publisher, effects, sink := &recordingPublisher{}, &spy{}, &auditSpy{}
	svc, err := NewService(Dependencies{
		Accounts: accounts, Principals: fakePrincipals{accounts}, Membership: members{}, Publisher: publisher,
		Verifications: NewRedisVerificationStore(client), Limiter: allowAll{}, Sessions: effects, Lockout: effects, Audit: sink,
	}, Policy{ResetURL: "https://app.example/reset", VerifyEmailURL: "https://app.example/verify", RequestsPerEmail: 3, RequestsPerIP: 10, ConfirmsPerIP: 10, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return svc, accounts, publisher, effects, sink
}

func TestConfirmEndsSessionsClearsLockoutAndNotifies(t *testing.T) {
	svc, _, publisher, effects, _ := newTestService(t)
	if err := svc.RequestPasswordReset(context.Background(), "Alice@Example.com ", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmPasswordReset(context.Background(), "PASSWORD_RESET-u1", "new pass phrase", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if len(effects.sessionsEnded) != 1 || len(effects.lockoutCleared) != 1 || effects.lockoutCleared[0] != "alice@example.com" {
		t.Fatalf("post-reset effects: %+v", effects)
	}
	if len(publisher.events) != 2 || publisher.events[1].Type != notify.TypePasswordChanged {
		t.Fatalf("events: %+v", publisher.events)
	}
	if err := svc.ConfirmPasswordReset(context.Background(), "PASSWORD_RESET-u1", "new pass phrase", "198.51.100.1"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("reused code: %v", err)
	}
	// A verification code cannot reset a password.
	_ = svc.RequestEmailVerification(context.Background(), "alice@example.com", "198.51.100.1")
	if err := svc.ConfirmPasswordReset(context.Background(), "VERIFY_EMAIL-u1", "new pass phrase", "198.51.100.1"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("cross-purpose code: %v", err)
	}
}

func TestDeliveryFailureKeepsTheSameAnswer(t *testing.T) {
	svc, _, publisher, _, sink := newTestService(t)
	publisher.fail = true
	if err := svc.RequestPasswordReset(context.Background(), "alice@example.com", "198.51.100.1"); err != nil {
		t.Fatalf("a delivery failure must not become an enumeration oracle: %v", err)
	}
	failed := false
	for _, e := range sink.events {
		if e.Action == "notification.publish" && e.Outcome == audit.OutcomeError {
			failed = true
		}
		if strings.Contains(e.Reason+e.Target+e.Actor, "PASSWORD_RESET-") {
			t.Fatalf("code leaked into audit: %+v", e)
		}
	}
	if !failed {
		t.Fatalf("delivery failure not audited: %+v", sink.events)
	}
	if err := svc.AdminRequestPasswordReset(context.Background(), "acme", "u1", "admin"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("administrators see delivery failures: %v", err)
	}
}

func TestVerificationIsVoidedByAnEmailChange(t *testing.T) {
	svc, accounts, _, _, _ := newTestService(t)
	ctx := context.Background()
	if err := svc.RequestEmailVerification(ctx, "alice@example.com", "ip"); err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmEmailVerification(ctx, "VERIFY_EMAIL-u1", "ip"); err != nil {
		t.Fatal(err)
	}
	if status, _ := svc.Status(ctx, accounts.users["alice@example.com"]); !status.Verified {
		t.Fatal("not verified")
	}
	changed := *accounts.users["alice@example.com"]
	changed.Email = "alice@new.example"
	if status, _ := svc.Status(ctx, &changed); status.Verified {
		t.Fatal("verification of the previous address still counts")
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
