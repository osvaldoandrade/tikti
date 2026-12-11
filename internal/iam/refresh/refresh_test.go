package refresh

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type fakeIssuer struct {
	err             error
	issued          int
	authenticatedAt []time.Time
}

func (f *fakeIssuer) IssueRefreshedSession(_ context.Context, userID string, _ int, _ []string, sid string, authenticatedAt time.Time) (*domain.SignInResp, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.issued++
	f.authenticatedAt = append(f.authenticatedAt, authenticatedAt)
	return &domain.SignInResp{IdToken: "id-" + userID + "-" + sid, LocalId: userID}, nil
}

type fakeRevoker struct{ revoked []string }

func (f *fakeRevoker) Revoke(_ context.Context, _ string, sid, _ string) error {
	f.revoked = append(f.revoked, sid)
	return nil
}

type fixture struct {
	svc     *Service
	issuer  *fakeIssuer
	revoker *fakeRevoker
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &fixture{issuer: &fakeIssuer{}, revoker: &fakeRevoker{}, now: time.Now()}
	svc, err := NewService(NewRedisStore(client), f.revoker, nil, Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour}, WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	svc.BindSessionIssuer(f.issuer)
	f.svc = svc
	return f
}

func TestRotationChain(t *testing.T) {
	f := newFixture(t)
	token, expiresIn, err := f.svc.IssueFamily(context.Background(), "alice", 0, []string{"pwd"}, "sid-1")
	if err != nil || !strings.HasPrefix(token, "rt_") || expiresIn != 7*24*3600 {
		t.Fatalf("issue: %q %d %v", token, expiresIn, err)
	}
	for i := 0; i < 3; i++ {
		f.now = f.now.Add(time.Minute)
		resp, err := f.svc.Refresh(context.Background(), token)
		if err != nil || resp.RefreshToken == "" || resp.RefreshToken == token || resp.IdToken != "id-alice-sid-1" {
			t.Fatalf("refresh %d: %+v %v", i, resp, err)
		}
		token = resp.RefreshToken
	}
	// Every rotation passes the family's original sign-in, never its own time.
	signedIn := f.now.Add(-3 * time.Minute).UTC()
	for i, at := range f.issuer.authenticatedAt {
		if !at.Equal(signedIn) {
			t.Fatalf("rotation %d passed authenticatedAt %v, want the sign-in %v", i, at, signedIn)
		}
	}
}

func TestReuseRevokesFamilyAndSession(t *testing.T) {
	f := newFixture(t)
	first, _, _ := f.svc.IssueFamily(context.Background(), "alice", 0, nil, "sid-1")
	f.now = f.now.Add(time.Minute)
	resp, _ := f.svc.Refresh(context.Background(), first)
	second := resp.RefreshToken

	if _, err := f.svc.Refresh(context.Background(), first); !errors.Is(err, ErrConcurrentRefresh) {
		t.Fatalf("replay inside grace should be a conflict: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	if _, err := f.svc.Refresh(context.Background(), first); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("replay outside grace: %v", err)
	}
	if len(f.revoker.revoked) != 1 || f.revoker.revoked[0] != "sid-1" {
		t.Fatalf("session not revoked on reuse: %v", f.revoker.revoked)
	}
	if _, err := f.svc.Refresh(context.Background(), second); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("family survived reuse detection: %v", err)
	}
}

func TestExpiryAndRevalidation(t *testing.T) {
	f := newFixture(t)
	token, _, _ := f.svc.IssueFamily(context.Background(), "alice", 0, nil, "")
	f.now = f.now.Add(8 * 24 * time.Hour)
	if _, err := f.svc.Refresh(context.Background(), token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("idle-expired family refreshed: %v", err)
	}

	f = newFixture(t)
	token, _, _ = f.svc.IssueFamily(context.Background(), "alice", 0, nil, "")
	f.issuer.err = domain.ErrAuthenticationUnavailable
	if _, err := f.svc.Refresh(context.Background(), token); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("transient failure: %v", err)
	}
	f.issuer.err = nil
	if _, err := f.svc.Refresh(context.Background(), token); err != nil {
		t.Fatalf("token consumed by a transient failure: %v", err)
	}

	token, _, _ = f.svc.IssueFamily(context.Background(), "bob", 0, nil, "")
	f.issuer.err = domain.ErrInvalidToken // tokenVersion bumped / session revoked
	if _, err := f.svc.Refresh(context.Background(), token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("revalidation failure: %v", err)
	}
	f.issuer.err = nil
	if _, err := f.svc.Refresh(context.Background(), token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("family survived failed revalidation: %v", err)
	}
}

func TestLogoutAndMalformedTokens(t *testing.T) {
	f := newFixture(t)
	token, _, _ := f.svc.IssueFamily(context.Background(), "alice", 0, nil, "")
	if err := f.svc.Revoke(context.Background(), "garbage"); err != nil {
		t.Fatalf("garbage revoke must be a no-op: %v", err)
	}
	if err := f.svc.Revoke(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Refresh(context.Background(), token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("logged-out token refreshed: %v", err)
	}
	for _, raw := range []string{"", "rt_", "rt_a.b", strings.Replace(token, "rt_", "xx_", 1)} {
		if _, err := f.svc.Refresh(context.Background(), raw); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("malformed %q: %v", raw, err)
		}
	}
	other, _, _ := f.svc.IssueFamily(context.Background(), "carol", 0, nil, "")
	if n, err := f.svc.RevokeUser(context.Background(), "carol"); err != nil || n != 1 {
		t.Fatalf("revoke user: %d %v", n, err)
	}
	if _, err := f.svc.Refresh(context.Background(), other); !errors.Is(err, ErrInvalidGrant) {
		t.Fatal("family survived revoke-all")
	}
}
