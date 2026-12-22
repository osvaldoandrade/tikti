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

func TestBoundFamilyRotatesOnlyThroughItsBinding(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, _, err := f.svc.IssueBoundFamily(ctx, "", "alice", 0, nil, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an empty binding must not start a public family: %v", err)
	}
	token, expiresIn, err := f.svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "sid-1")
	if err != nil || !strings.HasPrefix(token, "rtb_") || expiresIn != 7*24*3600 {
		t.Fatalf("issue: %q %d %v", token, expiresIn, err)
	}
	if _, err := f.svc.Refresh(ctx, token); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("the public endpoint rotated a bound family: %v", err)
	}
	for _, binding := range []string{"", "broker:wecare"} {
		if _, err := f.svc.RefreshBound(ctx, binding, token, nil); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("binding %q rotated another caller's family: %v", binding, err)
		}
	}
	if len(f.revoker.revoked) != 0 {
		t.Fatalf("a misapplied binding must not revoke the session: %v", f.revoker.revoked)
	}
	f.now = f.now.Add(time.Minute)
	resp, err := f.svc.RefreshBound(ctx, "broker:bereia", token, nil)
	if err != nil || resp.RefreshToken == "" || resp.RefreshToken == token || resp.IdToken != "id-alice-sid-1" {
		t.Fatalf("bound refresh: %+v %v", resp, err)
	}
	f.now = f.now.Add(time.Minute)
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", token, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("a rotated bound token must be reuse: %v", err)
	}
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", resp.RefreshToken, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("reuse detection must end the bound family: %v", err)
	}
	if len(f.revoker.revoked) != 1 || f.revoker.revoked[0] != "sid-1" {
		t.Fatalf("reuse must revoke the bound session: %v", f.revoker.revoked)
	}
	public, _, _ := f.svc.IssueFamily(ctx, "bob", 0, nil, "")
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", public, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("a broker rotated an interactive family: %v", err)
	}
}

func TestBoundRotationCommitsOnlyAfterMint(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	token, _, _ := f.svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "")
	exchangeDown := errors.New("exchange unavailable")
	var minted []string
	mint := func(_ context.Context, session *domain.SignInResp) error {
		minted = append(minted, session.IdToken)
		return exchangeDown
	}
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", token, mint); !errors.Is(err, exchangeDown) {
		t.Fatalf("the mint error must be returned unchanged: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	resp, err := f.svc.RefreshBound(ctx, "broker:bereia", token, func(context.Context, *domain.SignInResp) error { return nil })
	if err != nil || resp.RefreshToken == "" {
		t.Fatalf("a failed mint consumed the token: %+v %v", resp, err)
	}
	if len(minted) != 1 || minted[0] != "id-alice-" {
		t.Fatalf("mint must receive the refreshed idToken: %v", minted)
	}
	if resp.RefreshExpiresIn != 7*24*3600 {
		t.Fatalf("idle expiry must slide on use: %d", resp.RefreshExpiresIn)
	}
}

func TestBoundRevokeRequiresTheBinding(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	token, _, _ := f.svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "")
	for _, binding := range []string{"", "broker:wecare"} {
		if err := f.svc.RevokeBound(ctx, binding, token); err != nil {
			t.Fatalf("foreign revoke must be a no-op: %v", err)
		}
	}
	rotated, err := f.svc.RefreshBound(ctx, "broker:bereia", token, nil)
	if err != nil {
		t.Fatalf("a foreign revoke ended the family: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	// The token just rotated: the previous secret still revokes the family.
	if err := f.svc.RevokeBound(ctx, "broker:bereia", token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", rotated.RefreshToken, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("a revoked family refreshed: %v", err)
	}
	if err := f.svc.RevokeBound(ctx, "broker:bereia", "garbage"); err != nil {
		t.Fatalf("garbage revoke must be a no-op: %v", err)
	}
	public, _, _ := f.svc.IssueFamily(ctx, "bob", 0, nil, "")
	if err := f.svc.RevokeBound(ctx, "broker:bereia", public); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Refresh(ctx, public); err != nil {
		t.Fatalf("a broker revoked an interactive family: %v", err)
	}
}

func newKeyedFixture(t *testing.T) *fixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &fixture{issuer: &fakeIssuer{}, revoker: &fakeRevoker{}, now: time.Now()}
	svc, err := NewService(NewRedisStore(client), f.revoker, nil, Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour},
		WithClock(func() time.Time { return f.now }), WithSuccessorKey([]byte("successor-key-for-tests-32-bytes!")))
	if err != nil {
		t.Fatal(err)
	}
	svc.BindSessionIssuer(f.issuer)
	f.svc = svc
	return f
}

func TestBoundReplayReturnsTheSameSuccessor(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	first, _, _ := f.svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "sid-1")
	f.now = f.now.Add(time.Minute)
	rotated, err := f.svc.RefreshBound(ctx, "broker:bereia", first, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The response was lost: the client presents the old token again.
	f.now = f.now.Add(45 * time.Second)
	replayed, err := f.svc.RefreshBound(ctx, "broker:bereia", first, nil)
	if err != nil || replayed.RefreshToken != rotated.RefreshToken {
		t.Fatalf("replay inside the bound grace must return the same successor: %+v %v", replayed, err)
	}
	if f.issuer.issued != 2 {
		t.Fatalf("a replay must mint fresh credentials: issued=%d", f.issuer.issued)
	}
	if len(f.revoker.revoked) != 0 {
		t.Fatalf("a replay is not reuse: %v", f.revoker.revoked)
	}
	// The successor keeps working, and the chain continues.
	f.now = f.now.Add(time.Minute)
	next, err := f.svc.RefreshBound(ctx, "broker:bereia", rotated.RefreshToken, nil)
	if err != nil || next.RefreshToken == rotated.RefreshToken {
		t.Fatalf("successor after replay: %+v %v", next, err)
	}
	// Two generations back is reuse, whatever the timing.
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", first, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("an older token must be reuse: %v", err)
	}
	if len(f.revoker.revoked) != 1 {
		t.Fatalf("reuse must revoke the session: %v", f.revoker.revoked)
	}
}

func TestBoundReplayExpiresAfterTheGrace(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	first, _, _ := f.svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "sid-1")
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", first, nil); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(boundReplayGrace + time.Second)
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", first, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("a replay after the grace is reuse: %v", err)
	}
	if len(f.revoker.revoked) != 1 {
		t.Fatalf("late replay must revoke: %v", f.revoker.revoked)
	}
}

func TestBoundReplayCommitsNothingWhenMintFails(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	first, _, _ := f.svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "")
	rotated, _ := f.svc.RefreshBound(ctx, "broker:bereia", first, nil)
	down := errors.New("exchange down")
	if _, err := f.svc.RefreshBound(ctx, "broker:bereia", first, func(context.Context, *domain.SignInResp) error { return down }); !errors.Is(err, down) {
		t.Fatalf("mint error: %v", err)
	}
	again, err := f.svc.RefreshBound(ctx, "broker:bereia", first, nil)
	if err != nil || again.RefreshToken != rotated.RefreshToken {
		t.Fatalf("the replay must still succeed after a failed mint: %+v %v", again, err)
	}
}

func TestInteractiveFamiliesKeepTheConflictAnswer(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	first, _, _ := f.svc.IssueFamily(ctx, "alice", 0, nil, "sid-1")
	if _, err := f.svc.Refresh(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Refresh(ctx, first); !errors.Is(err, ErrConcurrentRefresh) {
		t.Fatalf("interactive families keep 409 inside the grace: %v", err)
	}
}

// conflictingStore makes the first Save lose to a parallel writer that
// stored exactly what the caller computed.
type conflictingStore struct {
	Store
	raced bool
}

func (c *conflictingStore) Save(ctx context.Context, family *Family) error {
	if !c.raced {
		c.raced = true
		if err := c.Store.Save(ctx, family); err != nil {
			return err
		}
		return ErrConflict
	}
	return c.Store.Save(ctx, family)
}

func TestParallelBoundRefreshesShareTheSuccessor(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := &conflictingStore{Store: NewRedisStore(client)}
	svc, err := NewService(store, nil, nil, Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour},
		WithSuccessorKey([]byte("successor-key-for-tests-32-bytes!")))
	if err != nil {
		t.Fatal(err)
	}
	svc.BindSessionIssuer(&fakeIssuer{})
	ctx := context.Background()
	first, _, _ := svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "")
	lost, err := svc.RefreshBound(ctx, "broker:bereia", first, nil)
	if err != nil || lost.RefreshToken == "" {
		t.Fatalf("the loser of a parallel derived rotation must get the stored successor: %+v %v", lost, err)
	}
	if _, err := svc.RefreshBound(ctx, "broker:bereia", lost.RefreshToken, nil); err != nil {
		t.Fatalf("the shared successor must be current: %v", err)
	}
}

// storeDown fails every read, as Kvrocks does in a timeout spike.
type storeDown struct{ Store }

func (storeDown) Get(context.Context, string, bool) (*Family, error) { return nil, ErrUnavailable }

func TestStoreFailuresNeverEndAFamily(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	healthy := NewRedisStore(client)
	issuer := &fakeIssuer{}
	svc, _ := NewService(healthy, nil, nil, Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour})
	svc.BindSessionIssuer(issuer)
	ctx := context.Background()
	token, _, _ := svc.IssueBoundFamily(ctx, "broker:bereia", "alice", 0, nil, "")

	down, _ := NewService(storeDown{healthy}, nil, nil, Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour})
	down.BindSessionIssuer(issuer)
	if _, err := down.RefreshBound(ctx, "broker:bereia", token, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("store outage: %v", err)
	}
	issuer.err = domain.ErrAuthenticationUnavailable
	if _, err := svc.RefreshBound(ctx, "broker:bereia", token, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("user store outage: %v", err)
	}
	issuer.err = nil
	if _, err := svc.RefreshBound(ctx, "broker:bereia", token, nil); err != nil {
		t.Fatalf("the family must survive both outages: %v", err)
	}
}
