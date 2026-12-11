package credential

import (
	"context"

	"github.com/go-redis/redis/v8"
)

// HistoryStore remembers previous password verifiers (bcrypt hashes only).
type HistoryStore interface {
	Previous(ctx context.Context, userID string) ([]string, error)
	Push(ctx context.Context, userID, hash string, keep int) error
}

// RedisHistory implements HistoryStore.
type RedisHistory struct{ client redis.UniversalClient }

// NewRedisHistory returns the Redis adapter.
func NewRedisHistory(client redis.UniversalClient) *RedisHistory {
	return &RedisHistory{client: client}
}

func historyKey(userID string) string { return redisPrefix + "history:" + userID }

// Previous implements HistoryStore.
func (r *RedisHistory) Previous(ctx context.Context, userID string) ([]string, error) {
	return r.client.LRange(ctx, historyKey(userID), 0, -1).Result()
}

// Push implements HistoryStore.
func (r *RedisHistory) Push(ctx context.Context, userID, hash string, keep int) error {
	pipe := r.client.TxPipeline()
	pipe.LPush(ctx, historyKey(userID), hash)
	pipe.LTrim(ctx, historyKey(userID), 0, int64(keep-1))
	_, err := pipe.Exec(ctx)
	return err
}
