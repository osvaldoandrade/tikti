package review

import (
	"context"
	"errors"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
)

type fakeCatalog struct {
	assignments map[string]Assignment // principalID → assignment
	removed     []string
}

func (f *fakeCatalog) List(context.Context, string) ([]Assignment, error) {
	out := []Assignment{}
	for _, a := range f.assignments {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeCatalog) Remove(_ context.Context, _ string, a Assignment) error {
	current, ok := f.assignments[a.PrincipalID]
	if !ok || current.Version != a.Version {
		return ErrStale
	}
	delete(f.assignments, a.PrincipalID)
	f.removed = append(f.removed, a.PrincipalID)
	return nil
}

type lastSeen map[string]time.Time

func (l lastSeen) LastSignIn(_ context.Context, user string) (time.Time, bool) {
	at, ok := l[user]
	return at, ok
}

type revoker struct{ revoked []string }

func (r *revoker) RevokeTenant(_ context.Context, user, tenant string) (int64, error) {
	r.revoked = append(r.revoked, tenant+"/"+user)
	return 1, nil
}

func newReview(t *testing.T, revokeUndecided bool) (*Service, *fakeCatalog, *revoker) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	catalog := &fakeCatalog{assignments: map[string]Assignment{
		"alice": {PrincipalType: "USER", PrincipalID: "alice", Roles: []string{"admin"}, Version: 3},
		"bob":   {PrincipalType: "USER", PrincipalID: "bob", Roles: []string{"viewer"}, Version: 1},
		"ops":   {PrincipalType: "GROUP", PrincipalID: "ops", Roles: []string{"operator"}, Version: 7},
		"carol": {PrincipalType: "USER", PrincipalID: "carol", Roles: []string{"admin"}, Version: 2},
	}}
	sessions := &revoker{}
	svc, err := NewService(NewRedisStore(client), catalog, lastSeen{"alice": time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}, sessions, nil, revokeUndecided)
	if err != nil {
		t.Fatal(err)
	}
	return svc, catalog, sessions
}

func itemFor(r *Review, principal string) Item {
	for _, item := range r.Items {
		if item.PrincipalID == principal {
			return item
		}
	}
	return Item{}
}

func TestReviewLifecycle(t *testing.T) {
	svc, catalog, sessions := newReview(t, false)
	ctx := context.Background()
	review, err := svc.Open(ctx, "acme", "auditor", "Q4 privileged access", 14)
	if err != nil || len(review.Items) != 4 {
		t.Fatalf("open: %v", err)
	}
	if itemFor(review, "alice").LastSignInAt == nil || itemFor(review, "bob").LastSignInAt != nil {
		t.Fatal("last sign-in not surfaced")
	}
	decide := func(principal, decision string) {
		if _, err := svc.Decide(ctx, "acme", review.ID, itemFor(review, principal).ID, "auditor", decision, "quarterly check"); err != nil {
			t.Fatalf("decide %s: %v", principal, err)
		}
	}
	decide("alice", DecisionKeep)
	decide("bob", DecisionRevoke)
	decide("carol", DecisionRevoke)
	if _, err := svc.Decide(ctx, "acme", review.ID, "nope", "auditor", DecisionKeep, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown item: %v", err)
	}
	if _, err := svc.Decide(ctx, "acme", review.ID, itemFor(review, "ops").ID, "auditor", "MAYBE", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid decision accepted")
	}
	// carol's assignment changes after the snapshot.
	carol := catalog.assignments["carol"]
	carol.Version++
	catalog.assignments["carol"] = carol

	done, err := svc.Complete(ctx, "acme", review.ID, "auditor")
	if err != nil || done.Status != StatusCompleted {
		t.Fatalf("complete: %v", err)
	}
	want := map[string]string{"alice": OutcomeKept, "bob": OutcomeRevoked, "carol": OutcomeStale, "ops": OutcomeKept}
	for principal, outcome := range want {
		if got := itemFor(done, principal).Outcome; got != outcome {
			t.Fatalf("%s: %s want %s", principal, got, outcome)
		}
	}
	if len(sessions.revoked) != 1 || sessions.revoked[0] != "acme/bob" {
		t.Fatalf("sessions: %v", sessions.revoked)
	}
	if _, err := svc.Complete(ctx, "acme", review.ID, "auditor"); !errors.Is(err, ErrState) {
		t.Fatal("completed twice")
	}
	if _, err := svc.Get(ctx, "globex", review.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant read")
	}
}

func TestRevokeUndecidedPolicy(t *testing.T) {
	svc, catalog, _ := newReview(t, true)
	ctx := context.Background()
	review, _ := svc.Open(ctx, "acme", "auditor", "strict review", 7)
	_, _ = svc.Decide(ctx, "acme", review.ID, itemFor(review, "alice").ID, "auditor", DecisionKeep, "")
	if _, err := svc.Complete(ctx, "acme", review.ID, "auditor"); err != nil {
		t.Fatal(err)
	}
	if len(catalog.removed) != 3 {
		t.Fatalf("undecided items must be revoked under the strict policy: %v", catalog.removed)
	}
}
