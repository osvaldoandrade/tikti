package credential

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	redisPrefix    = "iam:cred:v1:"
	failureMemory  = 24 * time.Hour
	guardOpTimeout = time.Second
)

// LockoutPolicy configures the guard.
type LockoutPolicy struct {
	Threshold             int
	Base                  time.Duration
	Max                   time.Duration
	SprayDistinctAccounts int
	SprayWindow           time.Duration
}

// Guard implements services.CredentialGuard over Redis.
type Guard struct {
	client redis.UniversalClient
	policy LockoutPolicy
	audit  audit.Sink
}

var _ services.CredentialGuard = (*Guard)(nil)

// NewGuard returns a lockout guard.
func NewGuard(client redis.UniversalClient, policy LockoutPolicy, sink audit.Sink) (*Guard, error) {
	if client == nil || policy.Threshold < 1 || policy.Base <= 0 || policy.Max < policy.Base || policy.SprayDistinctAccounts < 1 || policy.SprayWindow <= 0 {
		return nil, errors.New("credential: invalid lockout policy")
	}
	if sink == nil {
		sink = audit.Discard
	}
	return &Guard{client: client, policy: policy, audit: sink}, nil
}

func opaque(value string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(value))))
	return hex.EncodeToString(sum[:16])
}

func failKey(email string) string { return redisPrefix + "fail:" + opaque(email) }
func lockKey(email string) string { return redisPrefix + "lock:" + opaque(email) }
func sprayKey(ip string) string   { return redisPrefix + "spray:" + opaque(ip) }
func ipBlockKey(ip string) string { return redisPrefix + "ipblock:" + opaque(ip) }

// Check implements services.CredentialGuard. Redis errors fail closed.
func (g *Guard) Check(ctx context.Context, email, clientIP string) error {
	ctx, cancel := context.WithTimeout(ctx, guardOpTimeout)
	defer cancel()
	keys := []string{lockKey(email)}
	if clientIP != "" {
		keys = append(keys, ipBlockKey(clientIP))
	}
	blocked, err := g.client.Exists(ctx, keys...).Result()
	if err != nil {
		return domain.ErrAuthenticationUnavailable
	}
	if blocked > 0 {
		return domain.ErrRateLimited
	}
	return nil
}

// LockDuration returns the lock applied after failures consecutive failures.
func (p LockoutPolicy) LockDuration(failures int64) time.Duration {
	if failures < int64(p.Threshold) {
		return 0
	}
	exponent := float64(failures - int64(p.Threshold))
	duration := time.Duration(float64(p.Base) * math.Pow(2, math.Min(exponent, 30)))
	if duration > p.Max || duration <= 0 {
		return p.Max
	}
	return duration
}

// Failure implements services.CredentialGuard.
func (g *Guard) Failure(ctx context.Context, email, clientIP string) {
	ctx, cancel := context.WithTimeout(ctx, guardOpTimeout)
	defer cancel()
	pipe := g.client.TxPipeline()
	failures := pipe.Incr(ctx, failKey(email))
	pipe.Expire(ctx, failKey(email), failureMemory)
	var distinct *redis.IntCmd
	if clientIP != "" {
		pipe.SAdd(ctx, sprayKey(clientIP), opaque(email))
		pipe.Expire(ctx, sprayKey(clientIP), g.policy.SprayWindow)
		distinct = pipe.SCard(ctx, sprayKey(clientIP))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		log.Printf("credential: failure accounting unavailable: %v", err)
		return
	}
	if lock := g.policy.LockDuration(failures.Val()); lock > 0 {
		if err := g.client.Set(ctx, lockKey(email), "1", lock).Err(); err == nil {
			_ = g.audit.Record(ctx, audit.Event{Action: "credential.lockout", Outcome: audit.OutcomeDenied, Target: "email:" + opaque(email), SourceIP: clientIP, Details: map[string]string{"failures": strconv.FormatInt(failures.Val(), 10), "duration": lock.String()}})
		}
	}
	if distinct != nil && distinct.Val() > int64(g.policy.SprayDistinctAccounts) {
		if set, err := g.client.SetNX(ctx, ipBlockKey(clientIP), "1", g.policy.SprayWindow).Result(); err == nil && set {
			_ = g.audit.Record(ctx, audit.Event{Action: "credential.spray_block", Outcome: audit.OutcomeDenied, SourceIP: clientIP, Details: map[string]string{"distinctAccounts": strconv.FormatInt(distinct.Val(), 10)}})
		}
	}
}

// Success implements services.CredentialGuard.
func (g *Guard) Success(ctx context.Context, email string) {
	ctx, cancel := context.WithTimeout(ctx, guardOpTimeout)
	defer cancel()
	_ = g.client.Del(ctx, failKey(email), lockKey(email)).Err()
}
