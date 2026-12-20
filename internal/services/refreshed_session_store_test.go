package services

import (
	"context"
	"errors"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// A refresh must never end a family because the user store is unreachable:
// the refresh service deletes families on every error except unavailability.
func TestIssueRefreshedSessionReportsStoreFailuresAsUnavailable(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr(), MaxRetries: -1, DialTimeout: 200 * time.Millisecond})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	userID := "6f4f5a1e-1b1a-4c55-9b0d-3a8e2f1c7d10"
	if err := users.CreateUser(context.Background(), &domain.User{
		Id: userID, Email: "reader@example.com", Password: "x", Role: domain.RoleCompanyEmployee,
		Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword,
	}); err != nil {
		t.Fatal(err)
	}
	svc := NewUserService(users, nil, nil, nil, "jwt-secret-jwt-secret-jwt-secret", "https://issuer", "tikti", makePEMKey(t), "kid")
	issuer := svc.(interface {
		IssueRefreshedSession(context.Context, string, int, []string, string, time.Time) (*domain.SignInResp, error)
	})

	if session, err := issuer.IssueRefreshedSession(context.Background(), userID, 0, nil, "", time.Now()); err != nil || session.IdToken == "" {
		t.Fatalf("healthy store: %+v %v", session, err)
	}
	if _, err := issuer.IssueRefreshedSession(context.Background(), "9a1e4c2b-7f3d-4b8e-a6c5-1d2f3e4a5b6c", 0, nil, "", time.Now()); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("a deleted user must end the family: %v", err)
	}
	mini.Close()
	if _, err := issuer.IssueRefreshedSession(context.Background(), userID, 0, nil, "", time.Now()); !errors.Is(err, domain.ErrAuthenticationUnavailable) {
		t.Fatalf("a store outage must be unavailable, not invalid: %v", err)
	}
}
