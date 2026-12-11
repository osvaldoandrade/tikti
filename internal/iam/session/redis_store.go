package session

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:session:v1:"

func sessionKey(id string) string              { return redisPrefix + "s:" + id }
func userKey(userID string) string             { return redisPrefix + "u:" + userID }
func tenantKey(userID, tenantID string) string { return redisPrefix + "tv:" + userID + ":" + tenantID }
func lastKey(userID string) string             { return redisPrefix + "last:" + userID }

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

// Create implements Store. Beyond maxPerUser the oldest sessions are evicted.
func (r *RedisStore) Create(ctx context.Context, session Session, maxPerUser int) error {
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	ttl := time.Until(session.ExpiresAt)
	if ttl <= 0 {
		return errors.New("session already expired")
	}
	pipe := r.client.TxPipeline()
	pipe.Set(ctx, sessionKey(session.ID), raw, ttl)
	pipe.ZAdd(ctx, userKey(session.UserID), &redis.Z{Score: float64(session.CreatedAt.UnixNano()), Member: session.ID})
	pipe.ZRemRangeByScore(ctx, userKey(session.UserID), "-inf", strconv.FormatInt(time.Now().Add(-24*time.Hour).UnixNano(), 10))
	pipe.Set(ctx, lastKey(session.UserID), session.CreatedAt.UTC().Format(time.RFC3339Nano), 0)
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	count, err := r.client.ZCard(ctx, userKey(session.UserID)).Result()
	if err != nil || count <= int64(maxPerUser) {
		return err
	}
	oldest, err := r.client.ZRange(ctx, userKey(session.UserID), 0, count-int64(maxPerUser)-1).Result()
	if err != nil {
		return err
	}
	_, err = r.Delete(ctx, session.UserID, oldest...)
	return err
}

// Exists implements Store. The record must belong to userID.
func (r *RedisStore) Exists(ctx context.Context, userID, sessionID string) (bool, error) {
	raw, err := r.client.Get(ctx, sessionKey(sessionID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	var session Session
	if err := json.Unmarshal(raw, &session); err != nil {
		return false, ErrUnavailable
	}
	return session.UserID == userID, nil
}

// Extend implements Store with a WATCH/MULTI read-modify-write so a
// concurrent revocation (DEL) wins.
func (r *RedisStore) Extend(ctx context.Context, userID, sessionID string, expiresAt time.Time) error {
	key := sessionKey(sessionID)
	err := r.client.Watch(ctx, func(tx *redis.Tx) error {
		raw, err := tx.Get(ctx, key).Bytes()
		if errors.Is(err, redis.Nil) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var session Session
		if json.Unmarshal(raw, &session) != nil || session.UserID != userID {
			return ErrNotFound
		}
		session.ExpiresAt = expiresAt
		updated, err := json.Marshal(session)
		if err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, updated, time.Until(expiresAt))
			return nil
		})
		return err
	}, key)
	if errors.Is(err, redis.TxFailedErr) {
		return ErrNotFound
	}
	return err
}

// List implements Store, pruning index entries whose record expired.
func (r *RedisStore) List(ctx context.Context, userID string, now time.Time) ([]Session, error) {
	ids, err := r.client.ZRange(ctx, userKey(userID), 0, -1).Result()
	if err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(ids))
	stale := []string{}
	for _, id := range ids {
		raw, err := r.client.Get(ctx, sessionKey(id)).Bytes()
		if errors.Is(err, redis.Nil) {
			stale = append(stale, id)
			continue
		}
		if err != nil {
			return nil, err
		}
		var session Session
		if json.Unmarshal(raw, &session) != nil || session.UserID != userID || !now.Before(session.ExpiresAt) {
			stale = append(stale, id)
			continue
		}
		out = append(out, session)
	}
	if len(stale) > 0 {
		members := make([]any, len(stale))
		for i, id := range stale {
			members[i] = id
		}
		_ = r.client.ZRem(ctx, userKey(userID), members...).Err()
	}
	return out, nil
}

// Delete implements Store; only sessions owned by userID are deleted.
func (r *RedisStore) Delete(ctx context.Context, userID string, sessionIDs ...string) (int, error) {
	deleted := 0
	for _, id := range sessionIDs {
		owned, err := r.Exists(ctx, userID, id)
		if err != nil {
			return deleted, err
		}
		_ = r.client.ZRem(ctx, userKey(userID), id).Err()
		if !owned {
			continue
		}
		n, err := r.client.Del(ctx, sessionKey(id)).Result()
		if err != nil {
			return deleted, err
		}
		deleted += int(n)
	}
	return deleted, nil
}

// TenantVersion implements Store.
func (r *RedisStore) TenantVersion(ctx context.Context, userID, tenantID string) (int64, error) {
	value, err := r.client.Get(ctx, tenantKey(userID, tenantID)).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	return value, err
}

// IncrementTenantVersion implements Store.
func (r *RedisStore) IncrementTenantVersion(ctx context.Context, userID, tenantID string) (int64, error) {
	return r.client.Incr(ctx, tenantKey(userID, tenantID)).Result()
}

// LastSignIn returns the creation time of the user's most recent session.
func (r *RedisStore) LastSignIn(ctx context.Context, userID string) (time.Time, bool) {
	raw, err := r.client.Get(ctx, lastKey(userID)).Result()
	if err != nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, raw)
	return at, err == nil
}
