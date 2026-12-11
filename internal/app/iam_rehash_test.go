package app

import (
	"strings"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestSignInRehashesBcryptToArgon2id(t *testing.T) {
	cfg := &config.Config{JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti"}
	cfg.IAM.Credentials.Enabled = true
	cfg.IAM.Credentials.PasswordPolicy.RehashToArgon2id = true
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.DefaultCost)
	temp, _ := bcrypt.GenerateFromPassword([]byte("temporary pass phrase"), bcrypt.DefaultCost)
	for _, u := range []*domain.User{
		{Id: "u-alice", Email: "alice@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword},
		{Id: "u-new", Email: "new@example.com", Password: string(temp), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, PasswordChangeRequired: true},
	} {
		if err := users.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	features, err := newCredentialFeatures(cfg, client, audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, "", "", credentialUserOptions(features)...)

	if _, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	stored, _ := users.FindByEmail(t.Context(), "alice@example.com")
	if !utils.IsArgon2idHash(stored.Password) || !utils.VerifyPassword(stored.Password, "correct horse battery") || stored.TokenVersion != 0 {
		t.Fatalf("verifier not upgraded transparently: %+v", stored)
	}
	if _, err := userService.SignIn(t.Context(), domain.SignInReq{Email: "alice@example.com", Password: "correct horse battery"}); err != nil {
		t.Fatalf("sign-in with the upgraded verifier: %v", err)
	}
	// Temporary credentials keep the bcrypt cost-10 verifier the
	// temporary-password rotation requires.
	_, _ = userService.SignIn(t.Context(), domain.SignInReq{Email: "new@example.com", Password: "temporary pass phrase"})
	pending, _ := users.FindByEmail(t.Context(), "new@example.com")
	if utils.IsArgon2idHash(pending.Password) {
		t.Fatal("temporary password was rehashed")
	}
}
