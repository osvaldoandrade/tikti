package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/session"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type failingRegistry struct{ services.SessionRegistry }

func (failingRegistry) Start(context.Context, services.SessionStart) (string, error) {
	return "", errors.New("redis down")
}

func TestSessionsBindIDTokensAndSupportRevocation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1", ApiKey: "server-key"}
	cfg.IAM.Sessions.Enabled = true
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	if err := users.CreateUser(t.Context(), &domain.User{Id: "u-alice", Email: "alice@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}); err != nil {
		t.Fatal(err)
	}
	sessions, err := newSessionService(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, sessionRegistryOption(cfg, sessions))
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{redis: client, users: userService, sessions: sessions, audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.4" }}); err != nil {
		t.Fatal(err)
	}

	signIn := func() string {
		resp, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"})
		if err != nil {
			t.Fatal(err)
		}
		return resp.IdToken
	}
	laptop, phone := signIn(), signIn()
	claims, err := utils.ParseToken(laptop, cfg.JwtSecret)
	if err != nil || claims["sid"] == nil {
		t.Fatalf("idToken lacks sid: %v %v", claims, err)
	}

	rec, body := postJSON(router, "/v1/accounts/sessions/list", map[string]string{"idToken": laptop})
	if rec.Code != http.StatusOK || len(body["sessions"].([]any)) != 2 {
		t.Fatalf("list: %d %v", rec.Code, body)
	}
	rec, body = postJSON(router, "/v1/accounts/sessions/revoke-others", map[string]string{"idToken": laptop})
	if rec.Code != http.StatusOK || body["revoked"].(float64) != 1 {
		t.Fatalf("revoke others: %d %v", rec.Code, body)
	}
	if _, err := userService.ValidateIDToken(t.Context(), phone, cfg.IssuerBaseURL, cfg.DefaultAudience); err == nil {
		t.Fatal("revoked session's idToken still valid")
	}
	if _, err := userService.ValidateIDToken(t.Context(), laptop, cfg.IssuerBaseURL, cfg.DefaultAudience); err != nil {
		t.Fatalf("kept session invalidated: %v", err)
	}
	if rec, _ := postJSON(router, "/v1/accounts/sessions/list", map[string]string{"idToken": phone}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token listed sessions: %d", rec.Code)
	}

	// Tenant-scoped revocation through the existing RevokeTokens contract.
	resp, err := userService.RevokeTokens(t.Context(), "alice@example.com", "acme", "tenant")
	if err != nil || resp.TenantVersion != 1 || resp.Scope != "tenant" {
		t.Fatalf("tenant revoke: %+v %v", resp, err)
	}
	if _, err := userService.ValidateIDToken(t.Context(), laptop, cfg.IssuerBaseURL, cfg.DefaultAudience); err != nil {
		t.Fatalf("tenant revocation must not end the browser session: %v", err)
	}

	// Fail closed when the registry is unavailable.
	broken := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, services.WithSessionRegistry(failingRegistry{}, false))
	if _, err := broken.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"}); !errors.Is(err, domain.ErrAuthenticationUnavailable) {
		t.Fatalf("sign-in without registry: %v", err)
	}
	_ = session.AssignmentRemovalRoute
}

func TestMembershipRemovalHookRevokesTenantSessions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	svc, _ := session.NewService(session.NewRedisStore(client), nil, 10)
	router := gin.New()
	router.Use(session.MembershipRevocationHook(svc))
	status := http.StatusNoContent
	router.DELETE(session.AssignmentRemovalRoute, func(c *gin.Context) { c.Status(status) })
	call := func() {
		req, _ := http.NewRequest(http.MethodDelete, "/v1/admin/identity/tenants/acme/access-assignments/users/u-1", nil)
		router.ServeHTTP(httptestRecorder(), req)
	}
	status = http.StatusForbidden
	call()
	if v, _ := svc.TenantVersion(t.Context(), "u-1", "acme"); v != 0 {
		t.Fatal("failed removal revoked sessions")
	}
	status = http.StatusNoContent
	call()
	if v, _ := svc.TenantVersion(t.Context(), "u-1", "acme"); v != 1 {
		t.Fatal("successful removal did not revoke tenant sessions")
	}
}

func httptestRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }
