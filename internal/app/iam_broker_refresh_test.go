package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// A broker client that opts into refresh tokens gets bound families without
// turning on refresh tokens for interactive sign-ins or the public endpoints.
func TestBrokerRefreshTokensStayBoundAndPrivate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, interactive := range []bool{false, true} {
		keyPEM, _ := testRSAKeyPEM(t)
		cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1", ApiKey: "server-key"}
		cfg.IAM.RefreshTokens.Enabled = interactive
		cfg.WorkloadAccountBFF = config.WorkloadAccountBFFConfig{Enabled: true, Clients: []config.WorkloadAccountBFFClientConfig{{
			TenantID: "bereia", Namespace: "workload-bereia", ServiceAccount: "bereia-api", Audience: "bereia-api",
			Role: "bereia-user", Scopes: []string{"bereia-api:read", "bereia-api:write"}, TTLSeconds: 900, RefreshTokens: true,
		}}}
		if err := cfg.ValidateIAM(); err != nil {
			t.Fatal(err)
		}
		if cfg.IAM.RefreshTokens.AbsoluteLifetimeHours != 720 || cfg.IAM.RefreshTokens.IdleTimeoutHours != 168 {
			t.Fatalf("broker families need the default lifetimes: %+v", cfg.IAM.RefreshTokens)
		}
		mini := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		users := repository.NewRedisRepo(client)
		hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
		if err := users.CreateUser(t.Context(), &domain.User{Id: "u-reader", Email: "reader@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword}); err != nil {
			t.Fatal(err)
		}
		refreshSvc, err := newRefreshService(cfg, client, nil, audit.Discard)
		if err != nil || refreshSvc == nil {
			t.Fatalf("an opted-in broker client needs the refresh authority: %v", err)
		}
		userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, refreshOptions(cfg, refreshSvc)...)
		router := gin.New()
		if err := setupIAMFeatures(router, cfg, iamDependencies{redis: client, users: userService, refresh: refreshSvc, audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.5" }}); err != nil {
			t.Fatal(err)
		}

		plain, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "reader@example.com", Password: "correct horse battery"})
		if err != nil || (plain.RefreshToken != "") != interactive {
			t.Fatalf("interactive=%v: plain sign-in refresh token %q err=%v", interactive, plain.RefreshToken, err)
		}
		none, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "reader@example.com", Password: "correct horse battery", WithoutRefreshToken: true})
		if err != nil || none.RefreshToken != "" {
			t.Fatalf("WithoutRefreshToken started a family: %q %v", none.RefreshToken, err)
		}
		const binding = "workload-account-bff:v1:bereia:workload-bereia:bereia-api:bereia-api"
		bound, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "reader@example.com", Password: "correct horse battery", RefreshBinding: binding})
		if err != nil || bound.RefreshToken == "" || bound.RefreshExpiresIn != 168*3600 {
			t.Fatalf("bound sign-in: %+v %v", bound, err)
		}
		rec, _ := postJSON(router, "/v1/accounts/token/refresh", map[string]string{"refreshToken": bound.RefreshToken})
		if want := map[bool]int{false: http.StatusNotFound, true: http.StatusUnauthorized}[interactive]; rec.Code != want {
			t.Fatalf("interactive=%v: public refresh of a bound family answered %d, want %d", interactive, rec.Code, want)
		}
		rotated, err := refreshSvc.RefreshBound(t.Context(), binding, bound.RefreshToken, func(context.Context, *domain.SignInResp) error { return nil })
		if err != nil || rotated.RefreshToken == "" || rotated.LocalId != "u-reader" {
			t.Fatalf("bound rotation: %+v %v", rotated, err)
		}
	}
}

func TestBrokerRefreshRequiresABoundIssuer(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	if svc, err := newRefreshService(cfg, nil, nil, audit.Discard); svc != nil || err != nil {
		t.Fatalf("no opt-in must build no refresh authority: %v %v", svc, err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	_ = users.CreateUser(t.Context(), &domain.User{Id: "u-reader", Email: "reader@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword})
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, refreshOptions(cfg, nil)...)
	if _, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "reader@example.com", Password: "correct horse battery", RefreshBinding: "broker"}); err == nil {
		t.Fatal("a bound sign-in without a refresh authority must fail closed")
	}
}

// Bound-family successors are recognized under every jwtSecret the key
// rotation still accepts; the active secret derives new ones.
func TestRefreshSuccessorKeysFollowTheKeyRotation(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	active, previous := strings.Repeat("a", 32), strings.Repeat("p", 32)
	plain := &config.Config{JwtSecret: active, JwksPrivateKey: keyPEM, JwksKeyID: "k1", IssuerBaseURL: "https://issuer.example"}
	if keys := refreshSuccessorKeys(plain); len(keys) != 1 || string(keys[0]) != string(refreshSuccessorKey(active)) {
		t.Fatalf("without rotation only the active secret derives: %d keys", len(keys))
	}
	rotated := &config.Config{JwtSecret: active, JwksPrivateKey: keyPEM, JwksKeyID: "k1", IssuerBaseURL: "https://issuer.example"}
	rotated.IAM.KeyRotation = config.KeyRotationConfig{Enabled: true, PreviousJWTSecrets: []config.PreviousSecretConfig{{Secret: previous, NotAfter: time.Now().Add(time.Hour)}}}
	if err := rotated.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	keys := refreshSuccessorKeys(rotated)
	if len(keys) != 2 || string(keys[0]) != string(refreshSuccessorKey(active)) || string(keys[1]) != string(refreshSuccessorKey(previous)) {
		t.Fatalf("the active secret first, then the previous one: %d keys", len(keys))
	}
	if string(keys[0]) == active || string(keys[1]) == previous {
		t.Fatal("successor keys are derived, never the secrets themselves")
	}
}

// A previous jwtSecret stops deriving successors at its notAfter, while the
// process keeps running.
func TestRefreshSuccessorKeysDropAPreviousSecretAtItsNotAfter(t *testing.T) {
	keyPEM, _ := testRSAKeyPEM(t)
	active, previous := strings.Repeat("a", 32), strings.Repeat("p", 32)
	cfg := &config.Config{JwtSecret: active, JwksPrivateKey: keyPEM, JwksKeyID: "k1", IssuerBaseURL: "https://issuer.example"}
	cfg.IAM.KeyRotation = config.KeyRotationConfig{Enabled: true, PreviousJWTSecrets: []config.PreviousSecretConfig{{Secret: previous, NotAfter: time.Now().Add(300 * time.Millisecond)}}}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	if keys := refreshSuccessorKeys(cfg); len(keys) != 2 {
		t.Fatalf("before notAfter both secrets derive: %d", len(keys))
	}
	time.Sleep(400 * time.Millisecond)
	if keys := refreshSuccessorKeys(cfg); len(keys) != 1 || string(keys[0]) != string(refreshSuccessorKey(active)) {
		t.Fatalf("after notAfter only the active secret derives: %d", len(keys))
	}
}
