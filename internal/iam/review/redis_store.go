package review

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:review:v1:"

func reviewKey(tenantID, id string) string { return redisPrefix + tenantID + ":" + id }
func indexKey(tenantID string) string      { return redisPrefix + "index:" + tenantID }

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

// Put implements Store.
func (r *RedisStore) Put(ctx context.Context, review *Review) error {
	raw, err := json.Marshal(review)
	if err != nil {
		return err
	}
	pipe := r.client.TxPipeline()
	pipe.Set(ctx, reviewKey(review.TenantID, review.ID), raw, 0)
	pipe.ZAdd(ctx, indexKey(review.TenantID), &redis.Z{Score: float64(review.CreatedAt.UnixNano()), Member: review.ID})
	_, err = pipe.Exec(ctx)
	return err
}

// Get implements Store.
func (r *RedisStore) Get(ctx context.Context, tenantID, id string) (*Review, error) {
	raw, err := r.client.Get(ctx, reviewKey(tenantID, id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var review Review
	if json.Unmarshal(raw, &review) != nil || review.TenantID != tenantID {
		return nil, ErrNotFound
	}
	return &review, nil
}

// List implements Store.
func (r *RedisStore) List(ctx context.Context, tenantID string) ([]*Review, error) {
	ids, err := r.client.ZRevRange(ctx, indexKey(tenantID), 0, 199).Result()
	if err != nil {
		return nil, err
	}
	out := make([]*Review, 0, len(ids))
	for _, id := range ids {
		if review, err := r.Get(ctx, tenantID, id); err == nil {
			out = append(out, review)
		}
	}
	return out, nil
}
