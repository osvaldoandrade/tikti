package refresh

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const reviewBinding = "workload-account-bff:v1:bereia:workload-bereia:bereia-api:bereia-api"

func TestPublicRevokeLeavesBoundFamiliesAlone(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newKeyedFixture(t)
	ctx := context.Background()
	token, _, err := f.svc.IssueBoundFamily(ctx, reviewBinding, "alice", 0, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	NewHandler(f.svc).Register(router.Group("/v1/accounts"))
	forged := strings.Replace(token, boundTokenPrefix, tokenPrefix, 1)
	for _, presented := range []string{token, forged} {
		req := httptest.NewRequest(http.MethodPost, "/v1/accounts/token/revoke", strings.NewReader(`{"refreshToken":"`+presented+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("the public revoke answers as for an unknown token: %d", rec.Code)
		}
	}
	if _, err := f.svc.RefreshBound(ctx, reviewBinding, token, nil); err != nil {
		t.Fatalf("only the bound caller may end a bound family: %v", err)
	}
}

func TestBoundReplayRefusesAFamilyRevokedDuringTheExchange(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	first, _, _ := f.svc.IssueBoundFamily(ctx, reviewBinding, "alice", 0, nil, "sid-1")
	f.now = f.now.Add(time.Minute)
	second, err := f.svc.RefreshBound(ctx, reviewBinding, first, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(5 * time.Second)
	logoutDuringExchange := func(ctx context.Context, _ *domain.SignInResp) error {
		return f.svc.RevokeBound(ctx, reviewBinding, second.RefreshToken)
	}
	if resp, err := f.svc.RefreshBound(ctx, reviewBinding, first, logoutDuringExchange); !errors.Is(err, ErrInvalidGrant) || resp != nil {
		t.Fatalf("a replay must not return credentials for a family revoked meanwhile: %#v %v", resp, err)
	}

	g := newKeyedFixture(t)
	start, _, _ := g.svc.IssueBoundFamily(ctx, reviewBinding, "bob", 0, nil, "")
	g.now = g.now.Add(time.Minute)
	next, err := g.svc.RefreshBound(ctx, reviewBinding, start, nil)
	if err != nil {
		t.Fatal(err)
	}
	rotateDuringExchange := func(ctx context.Context, _ *domain.SignInResp) error {
		_, err := g.svc.RefreshBound(ctx, reviewBinding, next.RefreshToken, nil)
		return err
	}
	if resp, err := g.svc.RefreshBound(ctx, reviewBinding, start, rotateDuringExchange); !errors.Is(err, ErrInvalidGrant) || resp != nil {
		t.Fatalf("a replay overtaken by a later rotation is stale: %#v %v", resp, err)
	}
}

func TestBoundReplayAcrossASuccessorKeyRotation(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	now := time.Now()
	clock := func() time.Time { return now }
	revoker := &fakeRevoker{}
	policy := Policy{AbsoluteLifetime: 30 * 24 * time.Hour, IdleTimeout: 7 * 24 * time.Hour}
	oldKey, newKey := []byte("old-jwt-secret-derived-key-32-bytes"), []byte("new-jwt-secret-derived-key-32-bytes")
	replica := func(keys ...[]byte) *Service {
		svc, err := NewService(NewRedisStore(client), revoker, nil, policy, WithClock(clock), WithSuccessorKeys(keys...))
		if err != nil {
			t.Fatal(err)
		}
		svc.BindSessionIssuer(&fakeIssuer{})
		return svc
	}
	// Two-phase rotation: every replica accepts the next key before any
	// replica derives with it; afterwards the old key is the previous one.
	before, after := replica(oldKey, newKey), replica(newKey, oldKey)
	ctx := context.Background()

	first, _, _ := before.IssueBoundFamily(ctx, reviewBinding, "alice", 0, nil, "sid-1")
	lost, err := before.RefreshBound(ctx, reviewBinding, first, nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Second)
	retried, err := after.RefreshBound(ctx, reviewBinding, first, nil)
	if err != nil || retried.RefreshToken != lost.RefreshToken {
		t.Fatalf("a retry on the replica with the new key must recover the same successor: %v", err)
	}
	now = now.Add(time.Minute)
	second, err := after.RefreshBound(ctx, reviewBinding, lost.RefreshToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Second)
	if again, err := before.RefreshBound(ctx, reviewBinding, lost.RefreshToken, nil); err != nil || again.RefreshToken != second.RefreshToken {
		t.Fatalf("a retry on a replica still deriving with the old key must recover too: %v", err)
	}
	if len(revoker.revoked) != 0 {
		t.Fatalf("no retry may be mistaken for reuse: %v", revoker.revoked)
	}

	// A replica that knows only one key keeps refusing successors it cannot
	// derive: the old token past its successor is reuse.
	lone := replica([]byte("unrelated-key-unrelated-key-32by"))
	now = now.Add(5 * time.Second)
	if _, err := lone.RefreshBound(ctx, reviewBinding, lost.RefreshToken, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("an underivable successor stays reuse: %v", err)
	}
}

func TestBoundTokensAreDistinctFromInteractiveOnes(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	bound, _, err := f.svc.IssueBoundFamily(ctx, reviewBinding, "alice", 0, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	interactive, _, err := f.svc.IssueFamily(ctx, "alice", 0, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	// Code predating bound families accepts only "rt_": it cannot rotate a
	// bound token after an image rollback and strip its binding.
	if strings.HasPrefix(bound, tokenPrefix) || !strings.HasPrefix(bound, boundTokenPrefix) || !strings.HasPrefix(interactive, tokenPrefix) {
		t.Fatalf("prefixes: bound %q interactive %q", bound[:4], interactive[:3])
	}
	asInteractive := strings.Replace(bound, boundTokenPrefix, tokenPrefix, 1)
	if _, err := f.svc.RefreshBound(ctx, reviewBinding, asInteractive, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("a bound family presented with the interactive prefix: %v", err)
	}
	if _, err := f.svc.Refresh(ctx, asInteractive); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("the public refresh with a relabelled bound token: %v", err)
	}
	asBound := strings.Replace(interactive, tokenPrefix, boundTokenPrefix, 1)
	if _, err := f.svc.RefreshBound(ctx, reviewBinding, asBound, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("an interactive family presented as bound: %v", err)
	}
	if _, err := f.svc.RefreshBound(ctx, reviewBinding, bound, nil); err != nil {
		t.Fatalf("the relabelling attempts must leave the bound family usable: %v", err)
	}
	if _, err := f.svc.Refresh(ctx, interactive); err != nil {
		t.Fatalf("and the interactive one: %v", err)
	}
}
