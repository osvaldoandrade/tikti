package apikey

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:apikey:v1:"

// createScript enforces the per-tenant quota and id uniqueness atomically.
// KEYS: record, index, tenant set. ARGV: json, tenant, id, max.
var createScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 1 then return -1 end
if redis.call('SCARD', KEYS[3]) >= tonumber(ARGV[4]) then return -2 end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SET', KEYS[2], ARGV[2])
redis.call('SADD', KEYS[3], ARGV[3])
return 1`)

// updateScript is a compare-and-swap on the record revision so a stale
// writer (e.g. a rotation racing a revocation) can never resurrect state.
// KEYS: record. ARGV: expected revision, new json (already at revision+1).
var updateScript = redis.NewScript(`
local current = redis.call('GET', KEYS[1])
if not current then return -1 end
local decoded = cjson.decode(current)
if tostring(decoded['revision'] or 0) ~= ARGV[1] then return -2 end
redis.call('SET', KEYS[1], ARGV[2])
return 1`)

// RedisRepository is the Repository adapter over go-redis.
type RedisRepository struct{ client redis.UniversalClient }

// NewRedisRepository returns a Redis-backed Repository.
func NewRedisRepository(client redis.UniversalClient) *RedisRepository {
	return &RedisRepository{client: client}
}

func recordKey(tenantID, id string) string { return redisPrefix + "key:" + tenantID + ":" + id }
func indexKey(id string) string            { return redisPrefix + "idx:" + id }
func tenantKey(tenantID string) string     { return redisPrefix + "tenant:" + tenantID }
func usedKey(id string) string             { return redisPrefix + "used:" + id }

// Create implements Repository.
func (r *RedisRepository) Create(ctx context.Context, key *APIKey, maxPerTenant int) error {
	raw, err := json.Marshal(key)
	if err != nil {
		return err
	}
	// EVAL, never EVALSHA: Kvrocks 2.7 answers a script-cache miss with
	// "ERR NOSCRIPT", which go-redis v8 Script.Run does not fall back on.
	result, err := createScript.Eval(ctx, r.client,
		[]string{recordKey(key.TenantID, key.ID), indexKey(key.ID), tenantKey(key.TenantID)},
		raw, key.TenantID, key.ID, maxPerTenant).Int()
	if err != nil {
		return ErrUnavailable
	}
	switch result {
	case -1:
		return ErrUnavailable // 100-bit id collision: treat as transient.
	case -2:
		return ErrQuotaExceeded
	}
	return nil
}

// Get implements Repository.
func (r *RedisRepository) Get(ctx context.Context, tenantID, id string) (*APIKey, error) {
	raw, err := r.client.Get(ctx, recordKey(tenantID, id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var key APIKey
	if err := json.Unmarshal(raw, &key); err != nil || key.TenantID != tenantID || key.ID != id {
		return nil, ErrUnavailable
	}
	if used, usedErr := r.client.Get(ctx, usedKey(id)).Result(); usedErr == nil {
		if at, parseErr := time.Parse(time.RFC3339Nano, used); parseErr == nil {
			key.LastUsedAt = at
		}
	}
	return &key, nil
}

// Lookup implements Repository.
func (r *RedisRepository) Lookup(ctx context.Context, id string) (*APIKey, error) {
	tenantID, err := r.client.Get(ctx, indexKey(id)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return r.Get(ctx, tenantID, id)
}

// List implements Repository.
func (r *RedisRepository) List(ctx context.Context, tenantID string) ([]*APIKey, error) {
	ids, err := r.client.SMembers(ctx, tenantKey(tenantID)).Result()
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]*APIKey, 0, len(ids))
	for _, id := range ids {
		key, err := r.Get(ctx, tenantID, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, nil
}

// Update implements Repository with optimistic concurrency: it succeeds only
// if the stored revision equals key.Revision, then advances it.
func (r *RedisRepository) Update(ctx context.Context, key *APIKey) error {
	expected := key.Revision
	next := *key
	next.Revision = expected + 1
	next.LastUsedAt = time.Time{}
	raw, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	result, err := updateScript.Eval(ctx, r.client, []string{recordKey(key.TenantID, key.ID)}, strconv.Itoa(expected), raw).Int()
	if err != nil {
		return ErrUnavailable
	}
	switch result {
	case -1:
		return ErrNotFound
	case -2:
		return ErrConflict
	}
	key.Revision = next.Revision
	return nil
}

// TouchLastUsed implements Repository. lastUsedAt lives in its own key so a
// concurrent Update (for example a revocation) can never be overwritten by
// the hot path. Writes are coalesced to one per minute.
func (r *RedisRepository) TouchLastUsed(ctx context.Context, key *APIKey, at time.Time) error {
	if !key.LastUsedAt.IsZero() && at.Sub(key.LastUsedAt) < time.Minute {
		return nil
	}
	if err := r.client.Set(ctx, usedKey(key.ID), at.UTC().Format(time.RFC3339Nano), 0).Err(); err != nil {
		return ErrUnavailable
	}
	return nil
}
