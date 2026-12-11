package jit

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:jit:v1:"

func grantKey(id string) string        { return redisPrefix + "grant:" + id }
func tenantKey(tenantID string) string { return redisPrefix + "tenant:" + tenantID }
func ownedKey(tenantID, userID, role string) string {
	return redisPrefix + "owned:" + tenantID + ":" + userID + ":" + role
}

const dueKey = redisPrefix + "due"

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

// Put implements Store.
func (r *RedisStore) Put(ctx context.Context, grant *Grant) error {
	raw, err := json.Marshal(grant)
	if err != nil {
		return err
	}
	pipe := r.client.TxPipeline()
	pipe.Set(ctx, grantKey(grant.ID), raw, 0)
	pipe.ZAdd(ctx, tenantKey(grant.TenantID), &redis.Z{Score: float64(grant.CreatedAt.UnixNano()), Member: grant.ID})
	_, err = pipe.Exec(ctx)
	return err
}

// Get implements Store (tenant-checked).
func (r *RedisStore) Get(ctx context.Context, tenantID, id string) (*Grant, error) {
	raw, err := r.client.Get(ctx, grantKey(id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var grant Grant
	if json.Unmarshal(raw, &grant) != nil || grant.TenantID != tenantID {
		return nil, ErrNotFound
	}
	return &grant, nil
}

// List implements Store.
func (r *RedisStore) List(ctx context.Context, tenantID string) ([]*Grant, error) {
	ids, err := r.client.ZRevRange(ctx, tenantKey(tenantID), 0, 999).Result()
	if err != nil {
		return nil, err
	}
	out := make([]*Grant, 0, len(ids))
	for _, id := range ids {
		grant, err := r.Get(ctx, tenantID, id)
		if err == nil {
			out = append(out, grant)
		}
	}
	return out, nil
}

// Schedule implements Store. Members carry the tenant for ClaimDue.
func (r *RedisStore) Schedule(ctx context.Context, grant *Grant) error {
	return r.client.ZAdd(ctx, dueKey, &redis.Z{Score: float64(grant.ExpiresAt.Unix()), Member: grant.TenantID + "|" + grant.ID}).Err()
}

// Unschedule implements Store.
func (r *RedisStore) Unschedule(ctx context.Context, grant *Grant) error {
	return r.client.ZRem(ctx, dueKey, grant.TenantID+"|"+grant.ID).Err()
}

// ClaimDue implements Store: ZREM decides which replica owns each member.
func (r *RedisStore) ClaimDue(ctx context.Context, now time.Time, limit int) ([]*Grant, error) {
	members, err := r.client.ZRangeByScore(ctx, dueKey, &redis.ZRangeBy{Min: "-inf", Max: strconv.FormatInt(now.Unix(), 10), Count: int64(limit)}).Result()
	if err != nil {
		return nil, err
	}
	claimed := make([]*Grant, 0, len(members))
	for _, member := range members {
		removed, err := r.client.ZRem(ctx, dueKey, member).Result()
		if err != nil || removed != 1 {
			continue
		}
		tenantID, id, found := strings.Cut(member, "|")
		if found {
			claimed = append(claimed, &Grant{TenantID: tenantID, ID: id})
		}
	}
	return claimed, nil
}

// SetOwned implements Store.
func (r *RedisStore) SetOwned(ctx context.Context, tenantID, userID, role string) error {
	return r.client.Set(ctx, ownedKey(tenantID, userID, role), "1", 0).Err()
}

// ClearOwned implements Store.
func (r *RedisStore) ClearOwned(ctx context.Context, tenantID, userID, role string) (bool, error) {
	removed, err := r.client.Del(ctx, ownedKey(tenantID, userID, role)).Result()
	return removed == 1, err
}
