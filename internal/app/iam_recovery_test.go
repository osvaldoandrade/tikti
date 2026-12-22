package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type capturePublisher struct {
	mu     sync.Mutex
	events []notify.Event
}

func (p *capturePublisher) Publish(_ context.Context, event notify.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, event)
	return nil
}

func (p *capturePublisher) take() []notify.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.events
	p.events = nil
	return out
}

// recoveryUsers adds a fixed administrator token to the real service.
type recoveryUsers struct {
	services.UserService
	services.AccountCodes
}

func (u recoveryUsers) ValidateAccessToken(ctx context.Context, token, issuer, audience string) (jwt.MapClaims, error) {
	if token == "acme-writer" {
		return jwt.MapClaims{"sub": "admin-1", "tid": "acme", "scope": "code-admin:identity:write"}, nil
	}
	return u.UserService.ValidateAccessToken(ctx, token, issuer, audience)
}

type recoveryFixture struct {
	router    *gin.Engine
	publisher *capturePublisher
	users     repository.UserRepository
	service   services.UserService
	cfg       *config.Config
	recovery  *recovery.Service
}

// drain waits for the background reset deliveries, then returns the events.
func (f *recoveryFixture) drain() []notify.Event {
	f.recovery.Drain()
	return f.publisher.take()
}

func newRecoveryFixture(t *testing.T) *recoveryFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{ApiKey: "server-key", JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://tikti.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	cfg.IAM.Sessions.Enabled = true
	cfg.IAM.Credentials.Enabled = true
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "identity-notifications"}
	cfg.IAM.AccountRecovery = config.AccountRecoveryConfig{Enabled: true, ResetURL: "https://app.example/reset", VerifyEmailURL: "https://app.example/verify"}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	tenant, other := "acme", "globex"
	for _, u := range []*domain.User{
		{Id: "u-alice", Email: "alice@example.com", Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, CompanyId: &tenant},
		{Id: "u-bob", Email: "bob@example.com", Role: domain.RoleCompanyEmployee, Status: domain.UserStatusSuspended, AuthSource: domain.AuthSourcePassword, CompanyId: &tenant},
		{Id: "u-carol", Email: "carol@example.com", Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, CompanyId: &other},
	} {
		hash, _ := bcrypt.GenerateFromPassword([]byte("original pass phrase"), bcrypt.MinCost)
		u.Password = string(hash)
		if err := users.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	sessions, err := newSessionService(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	features, err := newCredentialFeatures(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	observer := &lazyEmailObserver{}
	options := append([]services.UserServiceOption{sessionRegistryOption(cfg, sessions), services.WithEmailChangeObserver(observer)}, credentialUserOptions(features)...)
	real := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, options...)
	publisher := &capturePublisher{}
	fixture := &recoveryFixture{publisher: publisher, users: users, service: real, cfg: cfg}
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, users: recoveryUsers{UserService: real, AccountCodes: real.(services.AccountCodes)}, userByID: users.(repository.UserIDRepository),
		userRepo: users, limiter: repository.NewIdentityDirectoryRepository(client), audit: audit.Discard, sessions: sessions,
		credentialGuard: credentialGuardOf(features), notifications: publisher, clientIP: func(*gin.Context) string { return "203.0.113.9" },
		recoveryReady: func(svc *recovery.Service) { fixture.recovery = svc }, emailObserver: observer,
	}); err != nil {
		t.Fatal(err)
	}
	fixture.router = router
	return fixture
}

func (f *recoveryFixture) post(path string, body any, headers ...string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func codeFrom(t *testing.T, event notify.Event, prefix string) string {
	t.Helper()
	link, err := url.Parse(event.ActionURL)
	if err != nil || !strings.HasPrefix(event.ActionURL, prefix+"#code=") || link.RawQuery != "" {
		t.Fatalf("action url %q", event.ActionURL)
	}
	code, _ := url.QueryUnescape(strings.TrimPrefix(link.Fragment, "code="))
	return code
}

func TestPasswordResetRoundTrip(t *testing.T) {
	f := newRecoveryFixture(t)
	// A live session and refresh-free idToken from before the reset.
	before, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "original pass phrase"})
	if err != nil {
		t.Fatal(err)
	}

	// Enumeration safety: identical answers for eligible, unknown and suspended.
	for _, email := range []string{"alice@example.com", "nobody@example.com", "bob@example.com"} {
		rec := f.post("/v1/accounts/password-reset/request", map[string]string{"email": email})
		if rec.Code != http.StatusAccepted || rec.Body.String() != "{}" {
			t.Fatalf("%s: %d %s", email, rec.Code, rec.Body)
		}
	}
	events := f.drain()
	if len(events) != 1 || events[0].Type != notify.TypePasswordResetRequested || events[0].UserID != "u-alice" || events[0].TenantID != "acme" {
		t.Fatalf("only the eligible account gets an event: %+v", events)
	}
	code := codeFrom(t, events[0], "https://app.example/reset")

	// Policy still applies and reports its reason; the code survives it.
	rec := f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "short"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"reason":"length"`) {
		t.Fatalf("weak password: %d %s", rec.Code, rec.Body)
	}
	rec = f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "a brand new pass phrase"})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm after a rejected password: %d %s", rec.Code, rec.Body)
	}
	if rec := f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "another new pass phrase"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("code reuse: %d", rec.Code)
	}
	changed := f.publisher.take()
	if len(changed) != 1 || changed[0].Type != notify.TypePasswordChanged || changed[0].ActionURL != "" {
		t.Fatalf("password_changed event: %+v", changed)
	}
	// Every earlier token is dead; the new password works; the old does not.
	if _, err := f.service.ValidateIDToken(t.Context(), before.IdToken, f.cfg.IssuerBaseURL, f.cfg.DefaultAudience); err == nil {
		t.Fatal("pre-reset idToken still valid")
	}
	if _, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "original pass phrase"}); err == nil {
		t.Fatal("old password still accepted")
	}
	if _, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "a brand new pass phrase"}); err != nil {
		t.Fatalf("new password: %v", err)
	}
}

// The tenant OOB orchestrator route hands its PASSWORD_RESET codes to a
// provenance-bound platform operator (tenant administrators get none). Such
// a code must never reset a password through the public recovery route.
func TestOrchestratorResetCodeCannotResetPassword(t *testing.T) {
	f := newRecoveryFixture(t)
	issued, err := f.service.SendOobForTenant(services.WithPlatformOOBCaller(t.Context()), "acme", domain.SendOobReq{RequestType: "PASSWORD_RESET", Email: "alice@example.com"})
	if err != nil || issued.OobCode == "" {
		t.Fatalf("orchestrator code: %+v %v", issued, err)
	}
	rec := f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": issued.OobCode, "newPassword": "attacker chosen pass phrase"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid or expired code") {
		t.Fatalf("orchestrator code reset a password: %d %s", rec.Code, rec.Body)
	}
	if _, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "original pass phrase"}); err != nil {
		t.Fatalf("the password changed: %v", err)
	}
}

// Three passwords refused by the policy burn the code (the policy answers
// must not become a password oracle for whoever holds a link).
func TestRefusedPasswordsBurnTheResetCode(t *testing.T) {
	f := newRecoveryFixture(t)
	f.post("/v1/accounts/password-reset/request", map[string]string{"email": "alice@example.com"})
	code := codeFrom(t, f.drain()[0], "https://app.example/reset")
	for i := 0; i < 3; i++ {
		if rec := f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "short"}); !strings.Contains(rec.Body.String(), `"reason"`) {
			t.Fatalf("refusal %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if rec := f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "a brand new pass phrase"}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid or expired code") {
		t.Fatalf("a code survived three refusals: %d %s", rec.Code, rec.Body)
	}
}

// Changing the e-mail voids its verification, and changing it back does
// not revive it.
func TestEmailChangeVoidsTheVerification(t *testing.T) {
	f := newRecoveryFixture(t)
	session, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "original pass phrase"})
	if err != nil {
		t.Fatal(err)
	}
	f.post("/v1/accounts/email-verification/request", map[string]string{"idToken": session.IdToken})
	code := codeFrom(t, f.publisher.take()[0], "https://app.example/verify")
	if rec := f.post("/v1/accounts/email-verification/confirm", map[string]string{"code": code}); rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d", rec.Code)
	}
	verified := func(idToken string) bool {
		rec := f.post("/v1/accounts/email-verification/status", map[string]string{"idToken": idToken})
		return strings.Contains(rec.Body.String(), `"verified":true`)
	}
	if !verified(session.IdToken) {
		t.Fatal("not verified")
	}
	for _, email := range []string{"alice@other.example", "alice@example.com"} {
		if _, err := f.service.UpdateUser(t.Context(), domain.UpdateReq{IdToken: session.IdToken, Email: email, CurrentPassword: "original pass phrase"}); err != nil {
			t.Fatalf("update e-mail to %s: %v", email, err)
		}
		next, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: email, Password: "original pass phrase"})
		if err != nil {
			t.Fatal(err)
		}
		session = next
		if verified(session.IdToken) {
			t.Fatalf("verification survived a change to %s", email)
		}
	}
}

func TestPendingResetCodeDiesWithRevocation(t *testing.T) {
	f := newRecoveryFixture(t)
	f.post("/v1/accounts/password-reset/request", map[string]string{"email": "alice@example.com"})
	code := codeFrom(t, f.drain()[0], "https://app.example/reset")
	if _, _, err := f.users.(repository.UserIDRepository).IncrementTokenVersionByID(t.Context(), "u-alice"); err != nil {
		t.Fatal(err)
	}
	if rec := f.post("/v1/accounts/password-reset/confirm", map[string]string{"code": code, "newPassword": "a brand new pass phrase"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("revoked account code accepted: %d", rec.Code)
	}
}

func TestPasswordResetRequestRateLimit(t *testing.T) {
	f := newRecoveryFixture(t)
	for i := 0; i < 3; i++ {
		f.post("/v1/accounts/password-reset/request", map[string]string{"email": "nobody@example.com"})
	}
	if rec := f.post("/v1/accounts/password-reset/request", map[string]string{"email": "nobody@example.com"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request per e-mail: %d", rec.Code)
	}
	// The same answer for an existing address: the limit is no oracle.
	for i := 0; i < 3; i++ {
		f.post("/v1/accounts/password-reset/request", map[string]string{"email": "alice@example.com"})
	}
	if rec := f.post("/v1/accounts/password-reset/request", map[string]string{"email": "alice@example.com"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request for an existing address: %d", rec.Code)
	}
	f.drain()
}

func TestAdminPasswordReset(t *testing.T) {
	f := newRecoveryFixture(t)
	admin := []string{"X-API-Key", "server-key", "Authorization", "Bearer acme-writer"}
	if rec := f.post("/v1/admin/tenants/acme/users/u-alice/password-reset", nil, admin...); rec.Code != http.StatusAccepted {
		t.Fatalf("admin reset: %d %s", rec.Code, rec.Body)
	}
	if events := f.publisher.take(); len(events) != 1 || events[0].UserID != "u-alice" || events[0].TenantID != "acme" {
		t.Fatalf("admin reset event: %+v", events)
	}
	if rec := f.post("/v1/admin/tenants/globex/users/u-alice/password-reset", nil, admin...); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant admin: %d", rec.Code)
	}
	if rec := f.post("/v1/admin/tenants/acme/users/u-bob/password-reset", nil, admin...); rec.Code != http.StatusNotFound {
		t.Fatalf("suspended member: %d", rec.Code)
	}
	if rec := f.post("/v1/admin/tenants/acme/users/u-carol/password-reset", nil, admin...); rec.Code != http.StatusNotFound {
		t.Fatalf("active non-member: %d", rec.Code)
	}
	// An administrator cannot flood one account with reset e-mails.
	for i := 0; i < 2; i++ {
		if rec := f.post("/v1/admin/tenants/acme/users/u-alice/password-reset", nil, admin...); rec.Code != http.StatusAccepted {
			t.Fatalf("admin reset %d: %d", i, rec.Code)
		}
	}
	if rec := f.post("/v1/admin/tenants/acme/users/u-alice/password-reset", nil, admin...); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("admin flood: %d", rec.Code)
	}
}

func TestFederatedPrincipalCannotRequestVerification(t *testing.T) {
	f := newRecoveryFixture(t)
	principal, _, err := f.users.UpsertFromSAML(t.Context(), "acme", "saml-subject-1", "fed@example.com", "Fed", nil, domain.MergeStrategyExternalSubject)
	if err != nil {
		t.Fatal(err)
	}
	idToken, _, err := f.service.(interface {
		IssueIDTokenWithAMR(*domain.User, []string, string) (string, int, error)
	}).IssueIDTokenWithAMR(&principal, []string{"fed"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.post("/v1/accounts/email-verification/request", map[string]string{"idToken": idToken}); rec.Code != http.StatusForbidden {
		t.Fatalf("federated principal asked for a verification e-mail: %d %s", rec.Code, rec.Body)
	}
	if events := f.publisher.take(); len(events) != 0 {
		t.Fatalf("e-mail sent: %+v", events)
	}
}

func TestEmailVerificationRoundTrip(t *testing.T) {
	f := newRecoveryFixture(t)
	session, err := f.service.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "original pass phrase"})
	if err != nil {
		t.Fatal(err)
	}
	status := func() map[string]any {
		rec := f.post("/v1/accounts/email-verification/status", map[string]string{"idToken": session.IdToken})
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if status()["verified"] != false {
		t.Fatal("unverified account reported verified")
	}
	if rec := f.post("/v1/accounts/email-verification/request", map[string]string{"idToken": session.IdToken}); rec.Code != http.StatusAccepted {
		t.Fatalf("request: %d %s", rec.Code, rec.Body)
	}
	code := codeFrom(t, f.publisher.take()[0], "https://app.example/verify")
	if rec := f.post("/v1/accounts/email-verification/confirm", map[string]string{"code": code}); rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	if status()["verified"] != true {
		t.Fatal("verification not recorded")
	}
	// A verified address needs no new link.
	f.post("/v1/accounts/email-verification/request", map[string]string{"idToken": session.IdToken})
	if events := f.publisher.take(); len(events) != 0 {
		t.Fatalf("re-verification sent: %+v", events)
	}
	if rec := f.post("/v1/accounts/email-verification/request", map[string]string{"idToken": "bogus"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bogus idToken: %d", rec.Code)
	}
}

func TestAccountRecoveryRequiresNotifications(t *testing.T) {
	cfg := &config.Config{IssuerBaseURL: "https://tikti.example"}
	cfg.IAM.AccountRecovery = config.AccountRecoveryConfig{Enabled: true, ResetURL: "https://app.example/reset", VerifyEmailURL: "https://app.example/verify"}
	if err := cfg.ValidateIAM(); err == nil {
		t.Fatal("account recovery without a notification channel must not start")
	}
	cfg.JwksPrivateKey = "x"
	// The queue tenant's workers read every code: MASTER is refused.
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: domain.MasterTenantID}
	if err := cfg.ValidateIAM(); err == nil || !strings.Contains(err.Error(), "MASTER") {
		t.Fatalf("MASTER notification tenant accepted: %v", err)
	}
	// Plain http to a public host would carry tokens and links in clear.
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "http://codeq.example:80/v1/codeq/tasks", TenantID: "t"}
	if err := cfg.ValidateIAM(); err == nil {
		t.Fatal("public plain-http CodeQ endpoint accepted")
	}
	// Producer tokens must never be accepted as user tokens.
	cfg.DefaultAudience = "codeq-producer"
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "t"}
	if err := cfg.ValidateIAM(); err == nil || !strings.Contains(err.Error(), "audience") {
		t.Fatalf("producer audience equal to the default audience accepted: %v", err)
	}
	cfg.DefaultAudience = "tikti"
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "t"}
	cfg.IAM.AccountRecovery.ResetURL = "https://app.example/reset#frag"
	if err := cfg.ValidateIAM(); err == nil {
		t.Fatal("fragment in reset URL accepted")
	}
}
