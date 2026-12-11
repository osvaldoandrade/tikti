package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type stubRegistry struct {
	active   map[string]bool
	versions map[string]int64
	err      error
}

func (r *stubRegistry) Start(context.Context, SessionStart) (string, error) { return "sid", r.err }
func (r *stubRegistry) Active(_ context.Context, _ string, sid string) (bool, error) {
	return r.active[sid], r.err
}
func (r *stubRegistry) TenantVersion(_ context.Context, user, tenant string) (int64, error) {
	return r.versions[user+"/"+tenant], r.err
}
func (r *stubRegistry) Extend(context.Context, string, string, time.Time) error { return r.err }
func (r *stubRegistry) RevokeTenant(_ context.Context, user, tenant string) (int64, error) {
	r.versions[user+"/"+tenant]++
	return r.versions[user+"/"+tenant], r.err
}

func TestAccessTokenTenantAndSessionBinding(t *testing.T) {
	registry := &stubRegistry{active: map[string]bool{"live": true}, versions: map[string]int64{}}
	s := &userService{sessions: registry}
	ctx := context.Background()
	token := jwt.MapClaims{"sid": "live", "tid": "acme"}
	if err := s.validateSession(ctx, "u1", token); err != nil {
		t.Fatalf("live session rejected: %v", err)
	}
	if err := s.validateTenantSession(ctx, "u1", token); err != nil {
		t.Fatalf("missing tver must equal version 0: %v", err)
	}
	_, _ = registry.RevokeTenant(ctx, "u1", "acme")
	if err := s.validateTenantSession(ctx, "u1", token); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("tenant revocation ignored: %v", err)
	}
	if err := s.validateTenantSession(ctx, "u1", jwt.MapClaims{"tid": "acme", "tver": float64(1)}); err != nil {
		t.Fatalf("re-issued token rejected: %v", err)
	}
	if err := s.validateTenantSession(ctx, "u1", jwt.MapClaims{"tid": "globex"}); err != nil {
		t.Fatalf("other tenant affected: %v", err)
	}
	if err := s.validateTenantSession(ctx, "u1", jwt.MapClaims{"tid": "acme", "tver": "1"}); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("non-numeric tver accepted: %v", err)
	}
	if err := s.validateSession(ctx, "u1", jwt.MapClaims{"sid": "gone"}); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("revoked sid accepted: %v", err)
	}
	if err := s.validateSession(ctx, "u1", jwt.MapClaims{}); err != nil {
		t.Fatalf("legacy token without sid must pass unless required: %v", err)
	}
	s.requireSessionID = true
	if err := s.validateSession(ctx, "u1", jwt.MapClaims{}); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("requireSessionId ignored: %v", err)
	}
	registry.err = errors.New("down")
	if err := s.validateSession(ctx, "u1", token); !errors.Is(err, domain.ErrAuthenticationUnavailable) {
		t.Fatalf("registry outage must fail closed: %v", err)
	}
}
