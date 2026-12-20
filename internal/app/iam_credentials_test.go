package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestCredentialHardeningOnRealUserService(t *testing.T) {
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti"}
	cfg.IAM.Credentials.Enabled = true
	cfg.IAM.Credentials.Lockout.Threshold = 3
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
	features, err := newCredentialFeatures(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, "", "", credentialUserOptions(features)...)

	signIn := func(password string) (*domain.SignInResp, error) {
		return userService.SignIn(services.WithAuthenticationClientIP(t.Context(), "198.51.100.9"), domain.SignInReq{Email: "alice@example.com", Password: password})
	}
	session, err := signIn("correct horse battery")
	if err != nil {
		t.Fatalf("baseline sign-in: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := signIn("wrong guess number"); !errors.Is(err, domain.ErrInvalidCreds) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if _, err := signIn("correct horse battery"); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("locked account accepted the right password: %v", err)
	}
	mini.FastForward(2 * time.Minute)

	// Self-service update: reuse and blocklist are refused; a good one passes.
	for candidate, want := range map[string]string{"correct horse battery": "reused", "Welcome2026!": "blocklisted"} {
		_, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: session.IdToken, Password: candidate, CurrentPassword: "correct horse battery"})
		if !errors.Is(err, domain.ErrInvalidArgument) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: %v", candidate, err)
		}
	}
	if _, err := userService.UpdateUser(t.Context(), domain.UpdateReq{IdToken: session.IdToken, Password: "a fresh long pass phrase", CurrentPassword: "correct horse battery"}); err != nil {
		t.Fatalf("valid update: %v", err)
	}
	if history, _ := client.LLen(t.Context(), "iam:cred:v1:history:u-alice").Result(); history != 1 {
		t.Fatalf("previous verifier not recorded: %d", history)
	}

	// Delivery: the 400 body carries the stable policy reason.
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/v1/accounts/update", controllers.NewUpdateController(userService, cfg).Handle)
	fresh, err := signIn("a fresh long pass phrase")
	if err != nil {
		t.Fatal(err)
	}
	for candidate, reason := range map[string]string{"Welcome2026!": "blocklisted", "short": "length"} {
		body, _ := json.Marshal(domain.UpdateReq{IdToken: fresh.IdToken, Password: candidate, CurrentPassword: "a fresh long pass phrase"})
		req := httptest.NewRequest(http.MethodPost, "/v1/accounts/update", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var answer map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		if rec.Code != http.StatusBadRequest || answer["reason"] != reason || answer["error"] != domain.ErrInvalidArgument.Error() {
			t.Fatalf("%q: policy rejection must carry reason %q: %d %s", candidate, reason, rec.Code, rec.Body)
		}
	}
}
