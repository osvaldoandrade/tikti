package credential

import (
	"context"
	"crypto/sha1" // #nosec G505 -- test mirrors the range protocol.
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func newRedis(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return client, mini
}

func TestLockDurationGrowsAndCaps(t *testing.T) {
	p := LockoutPolicy{Threshold: 5, Base: time.Minute, Max: time.Hour}
	for failures, want := range map[int64]time.Duration{4: 0, 5: time.Minute, 6: 2 * time.Minute, 7: 4 * time.Minute, 11: time.Hour, 200: time.Hour} {
		if got := p.LockDuration(failures); got != want {
			t.Fatalf("failures=%d got %v want %v", failures, got, want)
		}
	}
}

func TestGuardLocksResetsAndBlocksSprays(t *testing.T) {
	client, mini := newRedis(t)
	guard, err := NewGuard(client, LockoutPolicy{Threshold: 3, Base: time.Minute, Max: time.Hour, SprayDistinctAccounts: 5, SprayWindow: 10 * time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := guard.Check(ctx, "alice@example.com", "198.51.100.1"); err != nil {
			t.Fatalf("locked too early at %d: %v", i, err)
		}
		guard.Failure(ctx, "Alice@Example.com", "198.51.100.1")
	}
	if err := guard.Check(ctx, "alice@example.com", "198.51.100.2"); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("account not locked after threshold: %v", err)
	}
	mini.FastForward(61 * time.Second)
	if err := guard.Check(ctx, "alice@example.com", "198.51.100.2"); err != nil {
		t.Fatalf("lock did not expire: %v", err)
	}
	guard.Failure(ctx, "alice@example.com", "198.51.100.2") // 4th failure → 2 min lock
	if ttl := mini.TTL(lockKey("alice@example.com")); ttl != 2*time.Minute {
		t.Fatalf("lock not doubled: %v", ttl)
	}
	guard.Success(ctx, "alice@example.com")
	if err := guard.Check(ctx, "alice@example.com", "198.51.100.2"); err != nil {
		t.Fatalf("success did not reset: %v", err)
	}
	// Unknown accounts are counted exactly like real ones.
	for i := 0; i < 3; i++ {
		guard.Failure(ctx, "ghost@example.com", "203.0.113.7")
	}
	if err := guard.Check(ctx, "ghost@example.com", ""); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatal("unknown account not locked: lockout would be an enumeration oracle")
	}
	// Spray: one failure each on many accounts from one address.
	for i := 0; i < 6; i++ {
		guard.Failure(ctx, "user"+string(rune('a'+i))+"@example.com", "192.0.2.50")
	}
	if err := guard.Check(ctx, "fresh@example.com", "192.0.2.50"); !errors.Is(err, domain.ErrRateLimited) {
		t.Fatal("spraying address not blocked")
	}
	if err := guard.Check(ctx, "fresh@example.com", "192.0.2.51"); err != nil {
		t.Fatalf("spray block leaked to another address: %v", err)
	}
	mini.Close()
	if err := guard.Check(ctx, "fresh@example.com", "192.0.2.51"); !errors.Is(err, domain.ErrAuthenticationUnavailable) {
		t.Fatalf("guard must fail closed without Redis: %v", err)
	}
}

func reason(err error) string {
	var policyErr *PolicyError
	if errors.As(err, &policyErr) {
		return policyErr.Reason
	}
	return ""
}

func TestPolicyRules(t *testing.T) {
	client, _ := newRedis(t)
	history := NewRedisHistory(client)
	policy := NewPolicy(PolicyOptions{MinLength: 12, HistorySize: 2, Blocklist: NewBlocklist("corporate-secret\n"), History: history})
	ctx := context.Background()
	subject := services.PasswordSubject{UserID: "u1", Email: "alice.smith@example.com"}
	cases := map[string]string{
		"short":                        ReasonLength,
		strings.Repeat("x", 80):        ReasonLength,
		"aaaabbbbaaaabbbb":             ReasonLowEntropy,
		"my-alice.smith-pass":          ReasonContext,
		"tikti-is-great-2026":          ReasonContext,
		"Password2026!":                ReasonBlocklisted,
		"corporate-secret":             ReasonBlocklisted,
		"correct horse battery staple": "",
	}
	for candidate, want := range cases {
		err := policy.Validate(ctx, subject, candidate)
		if reason(err) != want {
			t.Fatalf("%q: got %v want %q", candidate, err, want)
		}
		if err != nil && !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("policy error must wrap ErrInvalidArgument: %v", err)
		}
	}
	current, _ := bcrypt.GenerateFromPassword([]byte("current pass phrase 1"), bcrypt.MinCost)
	old, _ := bcrypt.GenerateFromPassword([]byte("older pass phrase 22"), bcrypt.MinCost)
	policy.Replaced(ctx, "u1", string(old))
	subject.CurrentHash = string(current)
	if reason(policy.Validate(ctx, subject, "current pass phrase 1")) != ReasonReused {
		t.Fatal("current password accepted")
	}
	if reason(policy.Validate(ctx, subject, "older pass phrase 22")) != ReasonReused {
		t.Fatal("previous password accepted")
	}
	for i := 0; i < 3; i++ {
		filler, _ := bcrypt.GenerateFromPassword([]byte("filler"+string(rune('a'+i))), bcrypt.MinCost)
		policy.Replaced(ctx, "u1", string(filler))
	}
	if err := policy.Validate(ctx, subject, "older pass phrase 22"); err != nil {
		t.Fatalf("history must keep only the configured size: %v", err)
	}
}

func TestBreachRangeChecker(t *testing.T) {
	breached := "correct horse battery staple"
	sum := sha1.Sum([]byte(breached))
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	var seenPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		if r.Header.Get("Add-Padding") != "true" {
			t.Error("padding not requested")
		}
		_, _ = w.Write([]byte("0000000000000000000000000000000000A:0\r\n" + digest[5:] + ":42\r\n"))
	}))
	defer server.Close()
	checker, err := NewRangeBreachChecker(server.URL+"/range", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if hit, err := checker.Breached(context.Background(), breached); err != nil || !hit {
		t.Fatalf("breached password not detected: %v %v", hit, err)
	}
	if seenPath != "/range/"+digest[:5] {
		t.Fatalf("more than the 5-char prefix left the process: %s", seenPath)
	}
	if hit, _ := checker.Breached(context.Background(), "a different pass phrase"); hit {
		t.Fatal("false positive")
	}

	policy := NewPolicy(PolicyOptions{Breach: checker})
	if reason(policy.Validate(context.Background(), services.PasswordSubject{}, breached)) != ReasonBreached {
		t.Fatal("policy ignored breach result")
	}
	down, _ := NewRangeBreachChecker("http://127.0.0.1:1/", 50*time.Millisecond)
	if err := NewPolicy(PolicyOptions{Breach: down}).Validate(context.Background(), services.PasswordSubject{}, "an unrelated pass phrase"); err != nil {
		t.Fatalf("fail-open policy rejected on outage: %v", err)
	}
	if reason(NewPolicy(PolicyOptions{Breach: down, FailClosed: true}).Validate(context.Background(), services.PasswordSubject{}, "an unrelated pass phrase")) != ReasonUnavailable {
		t.Fatal("fail-closed policy accepted on outage")
	}
}
