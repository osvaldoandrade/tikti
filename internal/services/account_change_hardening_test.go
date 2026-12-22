package services

import (
	"context"
	"errors"
	"fmt"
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
	redis     *miniredis.Miniredis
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
	return &hardeningFixture{ctx: context.Background(), redis: server, users: users, directory: directory, service: service}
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

func TestTenantOOBCodesAreWithheldFromTenantAdministrators(t *testing.T) {
	f := newHardeningFixture(t)
	f.account(t, "u-local", "local@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	f.account(t, "u-shared", "shared@acme.example", domain.RoleCompanyEmployee, "acme", "acme", "globex")

	for _, requestType := range []string{"EMAIL_SIGNIN", "PASSWORD_RESET"} {
		for _, email := range []string{"local@acme.example", "shared@acme.example", "nobody@acme.example"} {
			resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: requestType, Email: email})
			if !errors.Is(err, domain.ErrOOBCodeWithheld) || resp != nil {
				t.Fatalf("%s %s: a tenant administrator must never receive a code: %#v %v", requestType, email, resp, err)
			}
		}
	}

	// The provenance-bound platform operator keeps the compatibility
	// contract of the orchestrator.
	platform := WithPlatformOOBCaller(f.ctx)
	if !PlatformOOBCaller(platform) || PlatformOOBCaller(f.ctx) {
		t.Fatal("the caller mark must be explicit")
	}
	for _, email := range []string{"local@acme.example", "shared@acme.example"} {
		resp, err := f.service.SendOobForTenant(platform, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: email})
		if err != nil || resp.OobCode == "" {
			t.Fatalf("%s: platform compatibility response: %#v %v", email, resp, err)
		}
		if _, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: email, OobCode: resp.OobCode}); err != nil {
			t.Fatalf("%s: the platform operator's code signs in: %v", email, err)
		}
	}
}

type recordingDelivery struct {
	mu    sync.Mutex
	jobs  []func(context.Context)
	codes []string
	users []string
	full  bool
}

func (d *recordingDelivery) Go(tenantID string, job func(context.Context)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.full || tenantID == "" {
		return false
	}
	d.jobs = append(d.jobs, job)
	return true
}

// run executes the queued jobs, as the background workers would.
func (d *recordingDelivery) run(ctx context.Context) {
	d.mu.Lock()
	jobs := d.jobs
	d.jobs = nil
	d.mu.Unlock()
	for _, job := range jobs {
		job(ctx)
	}
}

func (d *recordingDelivery) DeliverEmailSignIn(_ context.Context, tenantID string, user *domain.User, code string, expiresAt time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if tenantID == "" || time.Until(expiresAt) <= 0 {
		return errors.New("delivery without tenant or with an expired deadline")
	}
	d.codes = append(d.codes, code)
	d.users = append(d.users, user.Id)
	return nil
}

func TestTenantEmailSignInIsDeliveredInTheBackgroundOnly(t *testing.T) {
	delivery := &recordingDelivery{}
	f := newHardeningFixture(t, WithEmailSignInDelivery(delivery))
	f.account(t, "u-local", "local@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	f.account(t, "u-shared", "shared@acme.example", domain.RoleCompanyEmployee, "acme", "acme", "globex")
	f.account(t, "u-outside", "outside@globex.example", domain.RoleCompanyEmployee, "globex", "globex")

	// The tenant's volume buckets start on its first request in a window
	// (one extra PEXPIRE), whatever the address: warm them up first.
	if _, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "warm-up@acme.example"}); err != nil {
		t.Fatal(err)
	}
	commands := map[string]int{}
	for _, email := range []string{"local@acme.example", "shared@acme.example", "outside@globex.example", "nobody@acme.example"} {
		before := f.redis.CommandCount()
		resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: email})
		commands[email] = f.redis.CommandCount() - before
		if err != nil || resp == nil || resp.OobCode != "" || resp.ExpiresIn != 900 || resp.RequestType != "EMAIL_SIGNIN" || resp.Email != email {
			t.Fatalf("%s: a delivered request answers without a code, the same way for every address: %#v %v", email, resp, err)
		}
	}
	for email, count := range commands {
		if count != commands["nobody@acme.example"] {
			t.Fatalf("the request path must cost the same for every address: %v (%s)", commands, email)
		}
	}
	if len(delivery.codes) != 0 {
		t.Fatal("no lookup, code or message may happen on the request path")
	}

	delivery.run(f.ctx)
	if len(delivery.users) != 2 || delivery.users[0] != "u-local" || delivery.users[1] != "u-shared" {
		t.Fatalf("every member of the tenant, and only members, get the link in their own mailbox: %v", delivery.users)
	}
	for index, email := range []string{"local@acme.example", "shared@acme.example"} {
		if _, err := f.service.SignInWithOobCode(f.ctx, domain.SignInWithOobCodeReq{Email: email, OobCode: delivery.codes[index]}); err != nil {
			t.Fatalf("%s: the delivered code signs in: %v", email, err)
		}
	}

	// A platform operator gets no code either once Tikti delivers.
	resp, err := f.service.SendOobForTenant(WithPlatformOOBCaller(f.ctx), "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "local@acme.example"})
	if err != nil || resp.OobCode != "" {
		t.Fatalf("delivery applies to every caller: %#v %v", resp, err)
	}
	// A full queue is backpressure, the same for every address, never a
	// silently lost link.
	delivery.full = true
	for _, email := range []string{"local@acme.example", "nobody@acme.example"} {
		if resp, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: email + ".x"}); !errors.Is(err, domain.ErrRateLimited) || resp != nil {
			t.Fatalf("%s: a full queue answers 429: %#v %v", email, resp, err)
		}
	}
}

func TestDeliveredSignInVolumeIsBoundedPerCallerAndTenant(t *testing.T) {
	limiter := &countingLimiter{}
	f := newHardeningFixture(t, WithEmailSignInDelivery(&recordingDelivery{}))
	f.service.authenticationAttempts = limiter
	send := func(caller, tenant, email string) error {
		_, err := f.service.SendOobForTenant(WithOOBCaller(f.ctx, caller), tenant, domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: email})
		return err
	}
	for i := 0; i < oobCallerRequests; i++ {
		if err := send("admin-1", "acme", fmt.Sprintf("member-%d@acme.example", i)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	// A caller over its own budget is refused whatever the address, and its
	// refusals do not spend the budget its tenant shares with others.
	for i := 0; i < 4*oobCallerRequests; i++ {
		if err := send("admin-1", "acme", fmt.Sprintf("extra-%d@acme.example", i)); !errors.Is(err, domain.ErrRateLimited) {
			t.Fatalf("a caller's volume is bounded whatever the address: %v", err)
		}
	}
	callers := oobTenantRequests / oobCallerRequests
	for c := 2; c <= callers; c++ {
		for i := 0; i < oobCallerRequests; i++ {
			if err := send(fmt.Sprintf("admin-%d", c), "acme", fmt.Sprintf("member-%d-%d@acme.example", c, i)); err != nil {
				t.Fatalf("caller %d, request %d: the tenant budget must still be available: %v", c, i, err)
			}
		}
	}
	if err := send("admin-new", "acme", "fresh@acme.example"); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("a tenant's volume is bounded across its callers: %v", err)
	}
	if err := send("admin-globex", "globex", "fresh@globex.example"); err != nil {
		t.Fatalf("other tenants are unaffected: %v", err)
	}
}

func TestDeliveredSignInSkipsAccountsThatMustChangeTheirPassword(t *testing.T) {
	delivery := &recordingDelivery{}
	f := newHardeningFixture(t, WithEmailSignInDelivery(delivery))
	pending := f.account(t, "u-pending", "pending@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	pending.PasswordChangeRequired = true
	if err := f.users.UpdateUser(f.ctx, pending); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.SendOobForTenant(f.ctx, "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "pending@acme.example"}); err != nil {
		t.Fatal(err)
	}
	delivery.run(f.ctx)
	if len(delivery.codes) != 0 {
		t.Fatal("a link that can only fail must not be sent")
	}
}

func TestTenantOOBThrottleIsPerTenantAndAddress(t *testing.T) {
	limiter := &countingLimiter{limits: map[string]int{authenticationBucketOOBEmail: 1}}
	f := newHardeningFixture(t, WithEmailSignInDelivery(&recordingDelivery{}))
	f.service.authenticationAttempts = limiter
	f.account(t, "u-shared", "shared@acme.example", domain.RoleCompanyEmployee, "acme", "acme", "globex")
	send := func(tenant string) error {
		_, err := f.service.SendOobForTenant(f.ctx, tenant, domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "shared@acme.example"})
		return err
	}
	if err := send("acme"); err != nil {
		t.Fatal(err)
	}
	if err := send("acme"); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("the per-address budget applies within a tenant: %v", err)
	}
	if err := send("globex"); err != nil {
		t.Fatalf("one tenant must not spend another tenant's budget for the same address: %v", err)
	}
}

// countingLimiter enforces the limit the service asks for, or an override
// per bucket.
type countingLimiter struct {
	mu     sync.Mutex
	limits map[string]int
	counts map[string]int
}

func (l *countingLimiter) AllowAuthenticationAttempt(_ context.Context, bucket, subject string, limit int, _ time.Duration) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	if override, ok := l.limits[bucket]; ok {
		limit = override
	}
	l.counts[bucket+"\x00"+subject]++
	return l.counts[bucket+"\x00"+subject] <= limit, nil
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
		resp, err := f.service.SendOobForTenant(WithPlatformOOBCaller(f.ctx), "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "local@acme.example"})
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
		{"e-mail without current password", domain.UpdateReq{IdToken: session.IdToken, Email: "alice.other@acme.example"}, domain.ErrReauthenticationRequired},
		{"password without current password", domain.UpdateReq{IdToken: session.IdToken, Password: "brand new pass phrase"}, domain.ErrReauthenticationRequired},
		{"e-mail with a wrong password", domain.UpdateReq{IdToken: session.IdToken, Email: "alice.other@acme.example", CurrentPassword: "guess"}, domain.ErrReauthenticationFailed},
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

// keyedGuard locks a key after threshold failures, like the sign-in
// lockout, and lets tests lock a key directly.
type keyedGuard struct {
	mu        sync.Mutex
	threshold int
	failures  map[string]int
	locked    map[string]bool
}

func newKeyedGuard(threshold int) *keyedGuard {
	return &keyedGuard{threshold: threshold, failures: map[string]int{}, locked: map[string]bool{}}
}

func (g *keyedGuard) Check(_ context.Context, key, _ string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.locked[key] {
		return domain.ErrRateLimited
	}
	return nil
}

func (g *keyedGuard) Failure(_ context.Context, key, _ string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failures[key]++; g.failures[key] >= g.threshold {
		g.locked[key] = true
	}
}

func (g *keyedGuard) Success(_ context.Context, key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.failures, key)
	delete(g.locked, key)
}

func (g *keyedGuard) lock(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.locked[key] = true
}

type denyingLimiter struct{ bucket string }

func (l denyingLimiter) AllowAuthenticationAttempt(_ context.Context, bucket, _ string, _ int, _ time.Duration) (bool, error) {
	return bucket != l.bucket, nil
}

func TestSelfServiceStepUpIsThrottledPerAccount(t *testing.T) {
	guard := newKeyedGuard(5)
	f := newHardeningFixture(t, WithCredentialGuard(guard))
	f.account(t, "u-alice", "alice@acme.example", domain.RoleCompanyEmployee, "acme", "acme")
	session := f.signIn(t, "alice@acme.example", hardeningPassword)

	_, _ = f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: session.IdToken, Password: "brand new pass phrase", CurrentPassword: "guess"})
	if guard.failures["alice@acme.example"] != 1 || guard.failures[stepUpLockoutSubject("u-alice")] != 1 {
		t.Fatalf("a wrong current password counts toward the sign-in and the step-up lockouts: %v", guard.failures)
	}

	// Strangers who know the address can fill its sign-in lockout and
	// e-mail bucket; the owner holding a session must still rotate a leaked
	// password.
	guard.lock("alice@acme.example")
	f.service.authenticationAttempts = denyingLimiter{bucket: authenticationBucketPasswordEmail}
	if _, err := f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: session.IdToken, Password: "brand new pass phrase", CurrentPassword: hardeningPassword}); err != nil {
		t.Fatalf("the owner's step-up must not depend on buckets strangers can fill: %v", err)
	}
	f.service.authenticationAttempts = nil

	// A session holder guessing the password is locked out like sign-in,
	// on a key only session holders reach.
	fresh := f.signIn(t, "alice@acme.example", "brand new pass phrase")
	for i := 0; i < 5; i++ {
		if _, err := f.service.UpdateUser(f.ctx, domain.UpdateReq{IdToken: fresh.IdToken, Email: "other@acme.example", CurrentPassword: fmt.Sprintf("guess-%d", i)}); !errors.Is(err, domain.ErrReauthenticationFailed) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	if err := f.service.DeleteUser(f.ctx, domain.DeleteReq{IdToken: fresh.IdToken, CurrentPassword: "brand new pass phrase"}); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("a locked step-up refuses even the right password: %v", err)
	}

	fromClient := WithAuthenticationClientIP(f.ctx, "203.0.113.7")
	guard = newKeyedGuard(5)
	f.service.credentialGuard = guard
	for _, bucket := range []string{authenticationBucketStepUpUser, authenticationBucketStepUpUserHour, authenticationBucketPasswordIP} {
		f.service.authenticationAttempts = denyingLimiter{bucket: bucket}
		if err := f.service.DeleteUser(fromClient, domain.DeleteReq{IdToken: fresh.IdToken, CurrentPassword: "brand new pass phrase"}); !errors.Is(err, domain.ErrRateLimited) {
			t.Fatalf("%s must throttle the step-up: %v", bucket, err)
		}
	}
}
