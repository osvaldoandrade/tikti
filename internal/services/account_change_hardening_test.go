package services

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const hardeningPassword = "current pass phrase"

// hardeningFixture is a user service over real Redis repositories with the
// identity directory as access authority.
type hardeningFixture struct {
	ctx       context.Context
	users     repository.UserRepository
	directory repository.IdentityDirectoryRepository
	service   *userService
}

func newHardeningFixture(t *testing.T, options ...UserServiceOption) *hardeningFixture {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	directory := repository.NewIdentityDirectoryRepository(client)
	all := append([]UserServiceOption{WithIdentityDirectoryAccess(directory)}, options...)
	service := NewUserService(users, repository.NewMembershipRepo(client), nil, nil, strings.Repeat("j", 32), "https://tikti", "tikti", makePEMKey(t), "kid", all...).(*userService)
	return &hardeningFixture{ctx: context.Background(), users: users, directory: directory, service: service}
}

// account creates an active password account with direct access to tenants.
func (f *hardeningFixture) account(t *testing.T, id, email string, role domain.UserRole, home string, tenants ...string) *domain.User {
	t.Helper()
	u := &domain.User{Id: id, Email: email, Role: role, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, Password: bcryptHash(t, hardeningPassword)}
	if home != "" {
		u.CompanyId = &home
	}
	if err := f.users.CreateUser(f.ctx, u); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range tenants {
		if _, _, err := f.directory.PutAccessAssignment(f.ctx, tenant, domain.AccessPrincipalUser, id, []string{"VIEWER"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

func (f *hardeningFixture) signIn(t *testing.T, email, password string) *domain.SignInResp {
	t.Helper()
	resp, err := f.service.SignIn(f.ctx, domain.SignInReq{Email: email, Password: password})
	if err != nil {
		t.Fatalf("sign in %s: %v", email, err)
	}
	return resp
}

func (f *hardeningFixture) stored(t *testing.T, email string) *domain.User {
	t.Helper()
	u, err := f.users.FindByEmail(f.ctx, email)
	if err != nil || u == nil {
		t.Fatalf("stored %s: %#v %v", email, u, err)
	}
	return u
}

func TestTenantEmailSignInCodeOnlyForAccountsConfinedToTheTenant(t *testing.T) {
	f := newHardeningFixture(t)
	f.account(t, "u-local", "local@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	f.account(t, "u-shared", "shared@acme.example", domain.RoleCompanyEmployee, "acme", "acme", "globex")
	f.account(t, "u-guest", "guest@globex.example", domain.RoleCompanyEmployee, "globex", "acme")
	f.account(t, "u-admin", "admin@acme.example", domain.RoleAdmin, "acme", "acme")

	signInWith := func(email, code string) error {
		_, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: email, OobCode: code})
		return err
	}
	for _, refused := range []struct{ name, email string }{
		{"access to another tenant", "shared@acme.example"},
		{"legacy home in another tenant", "guest@globex.example"},
		{"global ADMIN role", "admin@acme.example"},
	} {
		resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: refused.email})
		if err != nil || resp == nil || resp.OobCode == "" {
			t.Fatalf("%s: the refusal must keep the anti-enumeration shape: %#v %v", refused.name, resp, err)
		}
		if err := signInWith(refused.email, resp.OobCode); !errors.Is(err, domain.ErrInvalidOob) {
			t.Fatalf("%s: the returned code must not sign in: %v", refused.name, err)
		}
	}

	resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "local@acme.example"})
	if err != nil || resp.OobCode == "" {
		t.Fatalf("confined account: %#v %v", resp, err)
	}
	if err := signInWith("local@acme.example", resp.OobCode); err != nil {
		t.Fatalf("confined account must keep e-mail sign-in: %v", err)
	}

	// Access granted elsewhere after the code was issued: the code was
	// checked at issuance, so the grant must come before; a fresh request is
	// refused once the account reaches another tenant.
	if _, _, err := f.directory.PutAccessAssignment(f.ctx, "globex", domain.AccessPrincipalUser, "u-local", []string{"VIEWER"}, ""); err != nil {
		t.Fatal(err)
	}
	later, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "local@acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := signInWith("local@acme.example", later.OobCode); !errors.Is(err, domain.ErrInvalidOob) {
		t.Fatalf("an account that gained another tenant must not get a usable code: %v", err)
	}
}

type recordingDelivery struct {
	mu    sync.Mutex
	codes []string
	users []string
	full  bool
}

func (d *recordingDelivery) DeliverEmailSignIn(_ context.Context, tenantID string, user *domain.User, code string, expiresAt time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.full {
		return false
	}
	if tenantID == "" || time.Until(expiresAt) <= 0 {
		panic("delivery without tenant or with an expired deadline")
	}
	d.codes = append(d.codes, code)
	d.users = append(d.users, user.Id)
	return true
}

func TestTenantEmailSignInDeliveredByTiktiNeverReturnsTheCode(t *testing.T) {
	delivery := &recordingDelivery{}
	f := newHardeningFixture(t, WithEmailSignInDelivery(delivery))
	f.account(t, "u-local", "local@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	f.account(t, "u-shared", "shared@acme.example", domain.RoleCompanyEmployee, "acme", "acme", "globex")

	for _, email := range []string{"local@acme.example", "shared@acme.example", "nobody@acme.example"} {
		resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: email})
		if err != nil || resp == nil || resp.OobCode != "" || resp.ExpiresIn != 900 || resp.RequestType != "EMAIL_SIGNIN" {
			t.Fatalf("%s: a delivered request must answer without a code, the same way for every address: %#v %v", email, resp, err)
		}
	}
	if len(delivery.codes) != 1 || delivery.users[0] != "u-local" {
		t.Fatalf("only the confined account gets a message: %#v", delivery.users)
	}
	if _, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: "local@acme.example", OobCode: delivery.codes[0]}); err != nil {
		t.Fatalf("the delivered code signs in: %v", err)
	}

	delivery.full = true
	if resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "local@acme.example"}); err != nil || resp.OobCode != "" {
		t.Fatalf("a full delivery queue answers the same way: %#v %v", resp, err)
	}
}

type recordingGate struct {
	firstFactor []string
	challenge   *domain.MFAChallengeError
	err         error
}

func (g *recordingGate) BeginSignIn(ctx context.Context, user *domain.User) (*domain.MFAChallengeError, error) {
	return g.BeginSignInAfter(ctx, user, nil)
}

func (g *recordingGate) BeginSignInAfter(_ context.Context, _ *domain.User, firstFactor []string) (*domain.MFAChallengeError, error) {
	g.firstFactor = append([]string(nil), firstFactor...)
	return g.challenge, g.err
}

func TestEmailSignInCompletesTheSecondFactorFirst(t *testing.T) {
	gate := &recordingGate{challenge: &domain.MFAChallengeError{Kind: domain.MFAChallengeRequired, Credential: "continuation", Methods: []string{"totp"}}}
	f := newHardeningFixture(t, WithMFAGate(gate))
	f.account(t, "u-local", "local@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	code := func() string {
		resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "local@acme.example"})
		if err != nil || resp.OobCode == "" {
			t.Fatal(resp, err)
		}
		return resp.OobCode
	}

	resp, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: "local@acme.example", OobCode: code()})
	var challenge *domain.MFAChallengeError
	if resp != nil || !errors.As(err, &challenge) || challenge.Credential != "continuation" {
		t.Fatalf("an enrolled account must get the second-factor continuation, not a session: %#v %v", resp, err)
	}
	if len(gate.firstFactor) != 1 || gate.firstFactor[0] != "email" {
		t.Fatalf("the continuation must record the e-mail first factor, not a password: %#v", gate.firstFactor)
	}

	gate.challenge, gate.err = nil, errors.New("mfa store down")
	if _, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: "local@acme.example", OobCode: code()}); !errors.Is(err, domain.ErrAuthenticationUnavailable) {
		t.Fatalf("an unavailable second-factor authority must fail closed: %v", err)
	}

	gate.err = nil
	session, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: "local@acme.example", OobCode: code()})
	if err != nil {
		t.Fatalf("an account without a second factor keeps e-mail sign-in: %v", err)
	}
	claims, err := utils.ParseToken(session.IdToken, strings.Repeat("j", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, present := claims["amr"]; present {
		t.Fatalf("a single-factor e-mail session keeps its historical claims (no amr): %v", claims["amr"])
	}
}

type recordingAccountChanges struct {
	mu       sync.Mutex
	password []string
	email    []string
}

func (n *recordingAccountChanges) NotifyPasswordChanged(_ context.Context, user *domain.User) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.password = append(n.password, user.Email)
}

func (n *recordingAccountChanges) NotifyEmailChanged(_ context.Context, _ *domain.User, previousEmail string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.email = append(n.email, previousEmail)
}

func TestSelfServiceChangesRequireTheCurrentPassword(t *testing.T) {
	notifier := &recordingAccountChanges{}
	f := newHardeningFixture(t, WithAccountChangeNotifier(notifier))
	f.account(t, "u-alice", "alice@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	session := f.signIn(t, "alice@acme.example", hardeningPassword)

	for _, attempt := range []struct {
		name string
		req  domain.UpdateReq
		want error
	}{
		{"e-mail without current password", domain.UpdateReq{IdToken: session.IdToken, Email: "mallory@evil.example"}, domain.ErrReauthenticationRequired},
		{"password without current password", domain.UpdateReq{IdToken: session.IdToken, Password: "brand new pass phrase"}, domain.ErrReauthenticationRequired},
		{"e-mail with a wrong password", domain.UpdateReq{IdToken: session.IdToken, Email: "mallory@evil.example", CurrentPassword: "guess"}, domain.ErrReauthenticationFailed},
		// The password policy compares with the current hash: it must not
		// answer before the step-up, or it would confirm a guessed password.
		{"current password reused, wrong step-up", domain.UpdateReq{IdToken: session.IdToken, Password: hardeningPassword, CurrentPassword: "guess"}, domain.ErrReauthenticationFailed},
	} {
		if _, err := f.service.UpdateUser(f.ctx, attempt.req); !errors.Is(err, attempt.want) {
			t.Fatalf("%s: %v, want %v", attempt.name, err, attempt.want)
		}
	}
	if stored := f.stored(t, "alice@acme.example"); stored.TokenVersion != 0 || !utils.VerifyPassword(stored.Password, hardeningPassword) {
		t.Fatalf("a refused change must not touch the account: %#v", stored)
	}
	if len(notifier.email)+len(notifier.password) != 0 {
		t.Fatal("a refused change must not notify")
	}
	if _, err := f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: session.IdToken, Email: "  Alice@ACME.example "}); err != nil {
		t.Fatalf("restating the current address is not a change and needs no step-up: %v", err)
	}

	if _, err := f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: session.IdToken, Email: "Alice.New@ACME.example", CurrentPassword: hardeningPassword}); err != nil {
		t.Fatalf("e-mail change with the current password: %v", err)
	}
	moved := f.stored(t, "alice.new@acme.example")
	if moved.TokenVersion != 1 {
		t.Fatalf("an e-mail change must end the sessions opened under the old address: version %d", moved.TokenVersion)
	}
	if _, err := f.service.Lookup(f.ctx, domain.LookupReq{IdToken: session.IdToken}); err == nil {
		t.Fatal("the idToken issued before the e-mail change must stop working")
	}
	if len(notifier.email) != 1 || notifier.email[0] != "alice@acme.example" {
		t.Fatalf("the previous address must be warned: %#v", notifier.email)
	}

	fresh := f.signIn(t, "alice.new@acme.example", hardeningPassword)
	if _, err := f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: fresh.IdToken, Password: "brand new pass phrase", CurrentPassword: hardeningPassword}); err != nil {
		t.Fatalf("password change with the current password: %v", err)
	}
	if len(notifier.password) != 1 || notifier.password[0] != "alice.new@acme.example" {
		t.Fatalf("the account must be warned of the password change: %#v", notifier.password)
	}
}

func TestSelfServiceDeletionRequiresTheCurrentPassword(t *testing.T) {
	f := newHardeningFixture(t)
	f.account(t, "u-alice", "alice@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	session := f.signIn(t, "alice@acme.example", hardeningPassword)

	if err := f.service.DeleteUser(f.ctx, domain.DeleteReq{IdToken: session.IdToken}); !errors.Is(err, domain.ErrReauthenticationRequired) {
		t.Fatalf("deletion without the current password: %v", err)
	}
	if err := f.service.DeleteUser(f.ctx, domain.DeleteReq{IdToken: session.IdToken, CurrentPassword: "guess"}); !errors.Is(err, domain.ErrReauthenticationFailed) {
		t.Fatalf("deletion with a wrong password: %v", err)
	}
	f.stored(t, "alice@acme.example")
	if err := f.service.DeleteUser(f.ctx, domain.DeleteReq{IdToken: session.IdToken, CurrentPassword: hardeningPassword}); err != nil {
		t.Fatalf("deletion with the current password: %v", err)
	}
	if u, _ := f.users.FindByEmail(f.ctx, "alice@acme.example"); u != nil {
		t.Fatal("the account must be gone")
	}
}

type countingGuard struct {
	mu       sync.Mutex
	failures int
	locked   bool
}

func (g *countingGuard) Check(context.Context, string, string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.locked {
		return domain.ErrRateLimited
	}
	return nil
}

func (g *countingGuard) Failure(context.Context, string, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failures++
}

func (g *countingGuard) Success(context.Context, string) {}

type denyingLimiter struct{ bucket string }

func (l denyingLimiter) AllowAuthenticationAttempt(_ context.Context, bucket, _ string, _ int, _ time.Duration) (bool, error) {
	return bucket != l.bucket, nil
}

func TestSelfServiceStepUpIsThrottledLikeSignIn(t *testing.T) {
	guard := &countingGuard{}
	f := newHardeningFixture(t, WithCredentialGuard(guard))
	f.account(t, "u-alice", "alice@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	session := f.signIn(t, "alice@acme.example", hardeningPassword)

	_, _ = f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: session.IdToken, Password: "brand new pass phrase", CurrentPassword: "guess"})
	if guard.failures != 1 {
		t.Fatalf("a wrong current password must count toward the sign-in lockout: %d", guard.failures)
	}
	guard.locked = true
	if _, err := f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: session.IdToken, Password: "brand new pass phrase", CurrentPassword: hardeningPassword}); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("a locked account must refuse the step-up even with the right password: %v", err)
	}
	guard.locked = false

	f.service.authenticationAttempts = denyingLimiter{bucket: authenticationBucketPasswordEmail}
	if err := f.service.DeleteUser(f.ctx, domain.DeleteReq{IdToken: session.IdToken, CurrentPassword: hardeningPassword}); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("the per-address password throttle must cover the step-up: %v", err)
	}
}
