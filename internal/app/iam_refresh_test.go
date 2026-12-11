package app

import (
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
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestRefreshTokensRotateOnTheSameSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1", ApiKey: "server-key"}
	cfg.IAM.Sessions.Enabled = true
	cfg.IAM.RefreshTokens = config.RefreshTokensConfig{Enabled: true, IDTokenTTLSeconds: 900}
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
	sessions, _ := newSessionService(cfg, client, audit.Discard)
	refreshSvc, err := newRefreshService(cfg, client, sessions, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	options := append([]services.UserServiceOption{sessionRegistryOption(cfg, sessions)}, refreshOptions(cfg, refreshSvc)...)
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, options...)
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{redis: client, users: userService, sessions: sessions, refresh: refreshSvc, audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.5" }}); err != nil {
		t.Fatal(err)
	}

	signed, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"})
	if err != nil || signed.RefreshToken == "" || signed.ExpiresIn > 900 {
		t.Fatalf("sign-in: %+v %v", signed, err)
	}
	originalClaims, _ := utils.ParseToken(signed.IdToken, cfg.JwtSecret)

	time.Sleep(1100 * time.Millisecond) // distinct iat
	rec, body := postJSON(router, "/v1/accounts/token/refresh", map[string]string{"refreshToken": signed.RefreshToken})
	if rec.Code != http.StatusOK || body["refreshToken"] == signed.RefreshToken || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("refresh: %d %v", rec.Code, body)
	}
	refreshedClaims, _ := utils.ParseToken(body["idToken"].(string), cfg.JwtSecret)
	if refreshedClaims["sid"] != originalClaims["sid"] {
		t.Fatalf("refresh must stay on the same session: %v vs %v", refreshedClaims["sid"], originalClaims["sid"])
	}
	if list, _ := sessions.List(t.Context(), "u-alice", ""); len(list) != 1 {
		t.Fatalf("refresh created extra sessions: %d", len(list))
	}

	// Replaying the rotated token inside the concurrency grace is a conflict
	// (reuse outside the grace is covered by the refresh package tests).
	if rec, _ := postJSON(router, "/v1/accounts/token/refresh", map[string]string{"refreshToken": signed.RefreshToken}); rec.Code != http.StatusConflict {
		t.Fatalf("replay inside grace: %d", rec.Code)
	}

	// Logout ends the family.
	next := body["refreshToken"].(string)
	if rec, _ := postJSON(router, "/v1/accounts/token/revoke", map[string]string{"refreshToken": next}); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec, _ := postJSON(router, "/v1/accounts/token/refresh", map[string]string{"refreshToken": next}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked family refreshed: %d", rec.Code)
	}

	// A revoked session cannot be refreshed.
	again, _ := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"})
	claims, _ := utils.ParseToken(again.IdToken, cfg.JwtSecret)
	if err := sessions.Revoke(t.Context(), "u-alice", claims["sid"].(string), "test"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := postJSON(router, "/v1/accounts/token/refresh", map[string]string{"refreshToken": again.RefreshToken}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("refresh after session revocation: %d", rec.Code)
	}
}
