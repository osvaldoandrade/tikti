package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func hardeningUsers(t *testing.T, client *redis.Client) repository.UserRepository {
	t.Helper()
	users := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	acme := "acme"
	for _, u := range []*domain.User{
		{Id: "u-alice", Email: "alice@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, CompanyId: &acme},
		{Id: "u-root", Email: "root@example.com", Password: string(hash), Role: domain.RoleAdmin, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, CompanyId: &acme},
	} {
		if err := users.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	return users
}

func TestEmailSignInWithMFAEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{
		JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti",
		JwksPrivateKey: keyPEM, JwksKeyID: "k1", ApiKey: "server-key",
	}
	cfg.IAM.MFA = config.MFAConfig{Enabled: true, EncryptionKey: strings.Repeat("e", 32), RequiredForAdmins: true}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := hardeningUsers(t, client)
	gate := &lazyMFAGate{}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, mfaGateOption(cfg, gate))
	router := gin.New()
	router.POST("/v1/accounts/signIn", controllers.NewSignInController(userService, cfg).Handle)
	router.POST("/v1/accounts/signInWithOobCode", controllers.NewOobSignInController(userService, cfg).Handle)
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, users: userService, userByID: users.(repository.UserIDRepository), mfaGate: gate,
		audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.1" },
	}); err != nil {
		t.Fatal(err)
	}
	emailCode := func(email string) string {
		resp, err := userService.SendOobForTenant(services.WithPlatformOOBCaller(t.Context()), "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: email})
		if err != nil || resp.OobCode == "" {
			t.Fatalf("send %s: %#v %v", email, resp, err)
		}
		return resp.OobCode
	}

	_, body := postJSON(router, "/v1/accounts/signIn", map[string]string{"email": "alice@example.com", "password": "correct horse battery"})
	idToken, _ := body["idToken"].(string)
	_, start := postJSON(router, "/v1/accounts/mfa/totp/enroll", map[string]string{"idToken": idToken})
	secret, _ := start["secret"].(string)
	rec, activated := postJSON(router, "/v1/accounts/mfa/totp/activate", map[string]string{"idToken": idToken, "code": totpNow(t, secret)})
	if rec.Code != http.StatusOK {
		t.Fatalf("activate: %d", rec.Code)
	}
	recoveryCode := activated["recoveryCodes"].([]any)[0].(string)

	rec, body = postJSON(router, "/v1/accounts/signInWithOobCode", map[string]string{"email": "alice@example.com", "oobCode": emailCode("alice@example.com")})
	if rec.Code != http.StatusUnauthorized || body["code"] != domain.MFAChallengeRequired || body["idToken"] != nil {
		t.Fatalf("an enrolled account must complete the second factor after the e-mail code: %d %v", rec.Code, body)
	}
	rec, session := postJSON(router, "/v1/accounts/mfa/finalize", map[string]string{"mfaPendingCredential": body["mfaPendingCredential"].(string), "method": "recovery_code", "code": recoveryCode})
	if rec.Code != http.StatusOK || session["idToken"] == nil {
		t.Fatalf("finalize: %d %v", rec.Code, session)
	}
	claims, err := utils.ParseToken(session["idToken"].(string), cfg.JwtSecret)
	if err != nil {
		t.Fatal(err)
	}
	if amr := anyStrings(claims["amr"]); !slices.Equal(amr, []string{"email", "mfa"}) {
		t.Fatalf("the session must record the e-mail first factor and never claim a password: %v", amr)
	}

	// requiredForAdmins forces an ADMIN through enrolment after the code.
	rec, body = postJSON(router, "/v1/accounts/signInWithOobCode", map[string]string{"email": "root@example.com", "oobCode": emailCode("root@example.com")})
	if rec.Code != http.StatusForbidden || body["code"] != domain.MFAChallengeEnrollmentRequired || body["idToken"] != nil {
		t.Fatalf("ADMIN e-mail sign-in must go through forced enrolment: %d %v", rec.Code, body)
	}
}

func TestAccountNotificationsReachTheOwnerOnly(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "identity-notifications"}
	cfg.IAM.EmailSignIn = config.EmailSignInConfig{Deliver: true, SignInURL: "https://console.example/signin/email"}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := hardeningUsers(t, client)
	publisher := &capturePublisher{}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID,
		accountNotificationOptions(cfg, publisher, t.Context())...)
	await := func(n int) []notify.Event {
		t.Helper()
		var events []notify.Event
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && len(events) < n; time.Sleep(10 * time.Millisecond) {
			events = append(events, publisher.take()...)
		}
		if len(events) != n {
			t.Fatalf("want %d events, got %#v", n, events)
		}
		return events
	}

	resp, err := userService.SendOobForTenant(t.Context(), "acme", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "alice@example.com"})
	if err != nil || resp.OobCode != "" {
		t.Fatalf("delivered request: %#v %v", resp, err)
	}
	link := await(1)[0]
	if link.Type != notify.TypeEmailSignInRequested || link.Email != "alice@example.com" || link.TenantID != "acme" || link.ExpiresAt.Before(time.Now()) {
		t.Fatalf("sign-in event: %#v", link)
	}
	parsed, err := url.Parse(link.ActionURL)
	if err != nil || parsed.RawQuery != "" || parsed.Scheme+"://"+parsed.Host+parsed.Path != "https://console.example/signin/email" {
		t.Fatalf("the code must travel only in the fragment: %q", link.ActionURL)
	}
	fragment, _ := url.ParseQuery(parsed.Fragment)
	if fragment.Get("email") != "alice@example.com" || fragment.Get("oobCode") == "" {
		t.Fatalf("fragment: %q", parsed.Fragment)
	}
	session, err := userService.SignInWithOobCode(t.Context(), domain.SignInWithOobCodeReq{Email: "alice@example.com", OobCode: fragment.Get("oobCode")})
	if err != nil {
		t.Fatalf("the delivered link signs in: %v", err)
	}

	if _, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: session.IdToken, Email: "alice.new@example.com", CurrentPassword: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	moved := await(1)[0]
	if moved.Type != notify.TypeEmailChanged || moved.Email != "alice@example.com" || moved.ActionURL != "" {
		t.Fatalf("the previous address must be warned, without a link: %#v", moved)
	}
	fresh, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice.new@example.com", Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: fresh.IdToken, Password: "a fresh long pass phrase", CurrentPassword: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	if changed := await(1)[0]; changed.Type != notify.TypePasswordChanged || changed.Email != "alice.new@example.com" {
		t.Fatalf("password change warning: %#v", changed)
	}
}

func TestEmailSignInDeliveryNeedsTheNotifierAndASafeLink(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	base := func() *config.Config {
		cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
		cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "identity-notifications"}
		return cfg
	}
	for name, mutate := range map[string]func(*config.Config){
		"no notifier":           func(c *config.Config) { c.IAM.Notifications.CodeQ.Enabled = false },
		"no link":               func(*config.Config) {},
		"plain http":            func(c *config.Config) { c.IAM.EmailSignIn.SignInURL = "http://console.example/signin" },
		"link with a fragment":  func(c *config.Config) { c.IAM.EmailSignIn.SignInURL = "https://console.example/signin#x" },
		"link with credentials": func(c *config.Config) { c.IAM.EmailSignIn.SignInURL = "https://u:p@console.example/signin" },
	} {
		cfg := base()
		cfg.IAM.EmailSignIn = config.EmailSignInConfig{Deliver: true, SignInURL: "https://console.example/signin"}
		mutate(cfg)
		if name == "no link" {
			cfg.IAM.EmailSignIn.SignInURL = ""
		}
		if err := cfg.ValidateIAM(); err == nil {
			t.Fatalf("%s: delivery must be refused", name)
		}
	}
	cfg := base()
	cfg.IAM.EmailSignIn = config.EmailSignInConfig{Deliver: true, SignInURL: "https://console.example/signin"}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatalf("a valid delivery configuration: %v", err)
	}
	if options := accountNotificationOptions(cfg, nil, t.Context()); options != nil {
		t.Fatal("without a publisher nothing is wired")
	}
}

// gatedPublisher holds e-mail sign-in publications until released and lets
// every other event through.
type gatedPublisher struct {
	capturePublisher
	gate chan struct{}
}

func (p *gatedPublisher) Publish(ctx context.Context, event notify.Event) error {
	if event.Type == notify.TypeEmailSignInRequested {
		select {
		case <-p.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return p.capturePublisher.Publish(ctx, event)
}

func TestSignInFloodCannotCrowdOutWarningsOrOtherTenants(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	cfg.IAM.Notifications.CodeQ = config.CodeQNotificationsConfig{Enabled: true, Endpoint: "https://codeq.example/v1/codeq/tasks", TenantID: "identity-notifications"}
	cfg.IAM.EmailSignIn = config.EmailSignInConfig{Deliver: true, SignInURL: "https://console.example/signin/email"}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := hardeningUsers(t, client)
	publisher := &gatedPublisher{gate: make(chan struct{})}
	t.Cleanup(func() { close(publisher.gate) })
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID,
		accountNotificationOptions(cfg, publisher, t.Context())...)
	send := func(tenant string, n int) error {
		_, err := userService.SendOobForTenant(t.Context(), tenant, domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: fmt.Sprintf("member-%d@%s.example", n, tenant)})
		return err
	}

	// One tenant may hold only its share of the sign-in queue.
	accepted := 0
	for n := 0; n < 3*emailSignInTenantShare; n++ {
		if err := send("acme", n); err == nil {
			accepted++
		} else if !errors.Is(err, domain.ErrRateLimited) {
			t.Fatal(err)
		}
	}
	if accepted != emailSignInTenantShare {
		t.Fatalf("one tenant must hold at most its share of the queue: %d accepted", accepted)
	}
	if err := send("globex", 0); err != nil {
		t.Fatalf("another tenant is still served: %v", err)
	}

	// Security warnings travel on their own queue.
	session, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: session.IdToken, Email: "alice.new@example.com", CurrentPassword: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, event := range publisher.take() {
			if event.Type == notify.TypeEmailChanged && event.Email == "alice@example.com" {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the e-mail change warning must not wait behind sign-in links")
}

// The step-up is locked out like sign-in, on a key of its own per account:
// a session holder guessing the password slows down as at sign-in, and
// strangers locking the address do not block the owner.
func TestStepUpLockoutMatchesSignInWithTheRealGuard(t *testing.T) {
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti"}
	cfg.IAM.Credentials.Enabled = true
	cfg.IAM.Credentials.Lockout.Threshold = 3
	cfg.IAM.Credentials.Lockout.BaseSeconds = 60
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := hardeningUsers(t, client)
	features, err := newCredentialFeatures(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, "", "", credentialUserOptions(features)...)
	session, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}

	// Strangers lock the address at sign-in; the owner still changes the
	// password with the session and the right current password.
	for i := 0; i < 3; i++ {
		_, _ = userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: fmt.Sprintf("guess-%d", i)})
	}
	if _, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"}); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("the address should be locked at sign-in: %v", err)
	}
	if _, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: session.IdToken, Password: "a fresh long pass phrase", CurrentPassword: "correct horse battery"}); err != nil {
		t.Fatalf("the owner's step-up must survive a lockout others caused: %v", err)
	}

	// A session holder guessing the current password is locked out.
	fresh, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "a fresh long pass phrase"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := userService.DeleteUser(t.Context(), domain.DeleteReq{IdToken: fresh.IdToken, CurrentPassword: fmt.Sprintf("guess-%d", i)}); !errors.Is(err, domain.ErrReauthenticationFailed) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	if err := userService.DeleteUser(t.Context(), domain.DeleteReq{IdToken: fresh.IdToken, CurrentPassword: "a fresh long pass phrase"}); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("a locked step-up refuses even the right password: %v", err)
	}
	mini.FastForward(61 * time.Second)
	if _, err := userService.Lookup(t.Context(), domain.LookupReq{IdToken: fresh.IdToken}); err != nil {
		t.Fatal(err)
	}
	if _, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: fresh.IdToken, Email: "alice.moved@example.com", CurrentPassword: "a fresh long pass phrase"}); err != nil {
		t.Fatalf("the lock expires like the sign-in lock: %v", err)
	}
}
