package session

import (
	"context"
	"errors"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func newService(t *testing.T, max int) (*Service, *miniredis.Miniredis) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	svc, err := NewService(NewRedisStore(client), nil, max)
	if err != nil {
		t.Fatal(err)
	}
	return svc, mini
}

func start(t *testing.T, svc *Service, user string) string {
	t.Helper()
	id, err := svc.Start(context.Background(), services.SessionStart{UserID: user, AMR: []string{"pwd"}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSessionLifecycle(t *testing.T) {
	svc, _ := newService(t, 10)
	ctx := context.Background()
	a, b, c := start(t, svc, "alice"), start(t, svc, "alice"), start(t, svc, "alice")
	other := start(t, svc, "bob")
	for _, id := range []string{a, b, c} {
		if ok, _ := svc.Active(ctx, "alice", id); !ok {
			t.Fatalf("session %s inactive", id)
		}
	}
	if ok, _ := svc.Active(ctx, "alice", other); ok {
		t.Fatal("another user's session accepted")
	}
	if ok, _ := svc.Active(ctx, "alice", "not-a-session"); ok {
		t.Fatal("malformed id accepted")
	}
	list, _ := svc.List(ctx, "alice", b)
	if len(list) != 3 || !list[1].Current && !list[0].Current && !list[2].Current {
		t.Fatalf("list %+v", list)
	}
	if err := svc.Revoke(ctx, "alice", other, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked another user's session: %v", err)
	}
	if err := svc.Revoke(ctx, "alice", a, "alice"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := svc.Active(ctx, "alice", a); ok {
		t.Fatal("revoked session still active")
	}
	if n, err := svc.RevokeOthers(ctx, "alice", b, "alice"); err != nil || n != 1 {
		t.Fatalf("revoke others: %d %v", n, err)
	}
	if ok, _ := svc.Active(ctx, "alice", b); !ok {
		t.Fatal("kept session revoked")
	}
	if ok, _ := svc.Active(ctx, "bob", other); !ok {
		t.Fatal("other user's session affected")
	}
}

func TestSessionCapEvictsOldest(t *testing.T) {
	svc, _ := newService(t, 2)
	first := start(t, svc, "alice")
	time.Sleep(time.Millisecond)
	start(t, svc, "alice")
	time.Sleep(time.Millisecond)
	start(t, svc, "alice")
	if ok, _ := svc.Active(context.Background(), "alice", first); ok {
		t.Fatal("oldest session survived the cap")
	}
	list, _ := svc.List(context.Background(), "alice", "")
	if len(list) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(list))
	}
}

func TestSessionExpiryAndTenantVersion(t *testing.T) {
	svc, mini := newService(t, 10)
	ctx := context.Background()
	id := start(t, svc, "alice")
	mini.FastForward(2 * time.Hour)
	if ok, _ := svc.Active(ctx, "alice", id); ok {
		t.Fatal("expired session active")
	}
	if list, _ := svc.List(ctx, "alice", ""); len(list) != 0 {
		t.Fatal("expired session listed")
	}
	if v, _ := svc.TenantVersion(ctx, "alice", "acme"); v != 0 {
		t.Fatal("initial tenant version must be 0")
	}
	if v, err := svc.RevokeTenant(ctx, "alice", "acme"); err != nil || v != 1 {
		t.Fatalf("revoke tenant: %d %v", v, err)
	}
	if v, _ := svc.TenantVersion(ctx, "alice", "globex"); v != 0 {
		t.Fatal("tenant revocation leaked to another tenant")
	}
	if _, err := svc.Start(ctx, services.SessionStart{UserID: "alice", ExpiresAt: time.Now().Add(-time.Minute)}); err == nil {
		t.Fatal("expired session started")
	}
}

func TestSessionAuthenticationEvidence(t *testing.T) {
	svc, mini := newService(t, 10)
	ctx := context.Background()
	// The Redis store derives TTLs from the wall clock.
	at := time.Now().UTC().Truncate(time.Second)
	svc.now = func() time.Time { return at }
	id, err := svc.Start(ctx, services.SessionStart{UserID: "alice", AMR: []string{"mfa", "otp", "pwd"}, ExpiresAt: at.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	other := start(t, svc, "bob")

	// A refresh moves the expiry, never the authentication instant.
	svc.now = func() time.Time { return at.Add(time.Second) }
	if err := svc.Extend(ctx, "alice", id, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := svc.SessionAuthentication(ctx, "alice", id)
	if err != nil || got == nil || !got.AuthenticatedAt.Equal(at) || !got.ExpiresAt.Equal(at.Add(2*time.Hour)) ||
		got.UserID != "alice" || got.SessionID != id || len(got.AMR) != 3 || got.AMR[0] != "mfa" {
		t.Fatalf("SessionAuthentication() = %+v, %v", got, err)
	}

	for _, test := range []struct{ name, user, sid string }{
		{"another user's session", "alice", other},
		{"malformed id", "alice", "not-a-session"},
		{"empty user", "", id},
	} {
		if got, err := svc.SessionAuthentication(ctx, test.user, test.sid); got != nil || err != nil {
			t.Fatalf("%s: SessionAuthentication() = %+v, %v", test.name, got, err)
		}
	}
	if err := svc.Revoke(ctx, "alice", id, "alice"); err != nil {
		t.Fatal(err)
	}
	if got, err := svc.SessionAuthentication(ctx, "alice", id); got != nil || err != nil {
		t.Fatalf("revoked session: %+v, %v", got, err)
	}
	mini.Close()
	if _, err := svc.SessionAuthentication(ctx, "bob", other); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable registry error = %v", err)
	}
}

// A session that a refresh starts carries the family's original sign-in, so
// its new CreatedAt never reads as a recent (MFA) authentication.
func TestSessionAuthenticationIsTheOriginalSignInNotCreation(t *testing.T) {
	svc, mini := newService(t, 10)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	svc.now = func() time.Time { return at }
	signedIn := at.Add(-40 * time.Minute)

	refreshed, err := svc.Start(ctx, services.SessionStart{UserID: "alice", AMR: []string{"mfa", "otp", "pwd"}, ExpiresAt: at.Add(time.Hour), AuthenticatedAt: signedIn})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.SessionAuthentication(ctx, "alice", refreshed)
	if err != nil || got == nil || !got.AuthenticatedAt.Equal(signedIn) {
		t.Fatalf("refresh-started session = %+v, %v; want authenticatedAt %v", got, err, signedIn)
	}
	list, _ := svc.List(ctx, "alice", "")
	if len(list) != 1 || !list[0].CreatedAt.Equal(at) || !list[0].AuthenticatedAt.Equal(signedIn) {
		t.Fatalf("stored session = %+v", list)
	}

	// A sign-in (zero) is now; a future instant (clock drift) is clamped to now.
	for name, start := range map[string]time.Time{"sign-in": {}, "future": at.Add(time.Hour)} {
		id, err := svc.Start(ctx, services.SessionStart{UserID: "alice", ExpiresAt: at.Add(time.Hour), AuthenticatedAt: start})
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := svc.SessionAuthentication(ctx, "alice", id); got == nil || !got.AuthenticatedAt.Equal(at) {
			t.Fatalf("%s: SessionAuthentication() = %+v", name, got)
		}
	}

	// A record written without AuthenticatedAt (before the field existed, or
	// by an older replica) is never recent: it reports a zero instant, which
	// the recent-authentication proof reads as step-up. CreatedAt is display.
	legacy := "BBBBBBBBBBBBBBBBBBBBBB"
	created := at.Add(-2 * time.Minute)
	if err := mini.Set(sessionKey(legacy), `{"id":"`+legacy+`","userId":"alice","createdAt":"`+created.Format(time.RFC3339Nano)+
		`","expiresAt":"`+at.Add(time.Hour).Format(time.RFC3339Nano)+`","amr":["pwd"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := mini.ZAdd(userKey("alice"), float64(created.UnixNano()), legacy); err != nil {
		t.Fatal(err)
	}
	got, err = svc.SessionAuthentication(ctx, "alice", legacy)
	if err != nil || got == nil || !got.AuthenticatedAt.IsZero() || got.SessionID != legacy {
		t.Fatalf("legacy record = %+v, %v; want a zero authenticatedAt", got, err)
	}
	// Created two minutes ago, single factor allowed: still step-up.
	version := 0
	if err := domain.VerifyPlatformUpdateFreshAuthentication(domain.PlatformUpdateFreshAuthenticationPolicy{MaxAge: 15 * time.Minute}, at, "alice",
		&domain.PlatformUpdateAuthentication{SessionID: legacy, TokenVersion: &version},
		&domain.PlatformUpdateSessionEvidence{UserID: got.UserID, SessionID: got.SessionID, AuthenticatedAt: got.AuthenticatedAt,
			ExpiresAt: got.ExpiresAt, AMR: got.AMR, UserActive: true}); !errors.Is(err, domain.ErrPlatformUpdateStepUpRequired) {
		t.Fatalf("legacy record proved recent authentication: %v", err)
	}
	list, _ = svc.List(ctx, "alice", "")
	var listed *Session
	for i := range list {
		if list[i].ID == legacy {
			listed = &list[i]
		}
	}
	if listed == nil || !listed.AuthenticationInstant().Equal(created) {
		t.Fatalf("legacy record display = %+v; want createdAt %v", listed, created)
	}
}
