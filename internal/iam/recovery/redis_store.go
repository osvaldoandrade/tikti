package recovery

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/go-redis/redis/v8"
)

const verificationPrefix = "iam:recovery:v1:verified:"

// RedisVerificationStore keeps one verification record per user.
type RedisVerificationStore struct{ client redis.UniversalClient }

// NewRedisVerificationStore builds the adapter.
func NewRedisVerificationStore(client redis.UniversalClient) *RedisVerificationStore {
	return &RedisVerificationStore{client: client}
}

// Put implements VerificationStore.
func (r *RedisVerificationStore) Put(ctx context.Context, userID string, verification Verification) error {
	raw, err := json.Marshal(verification)
	if err != nil {
		return err
	}
	return r.client.Set(ctx, verificationPrefix+userID, raw, 0).Err()
}

// Get implements VerificationStore; (nil, nil) when absent.
func (r *RedisVerificationStore) Get(ctx context.Context, userID string) (*Verification, error) {
	raw, err := r.client.Get(ctx, verificationPrefix+userID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var verification Verification
	if err := json.Unmarshal(raw, &verification); err != nil {
		return nil, err
	}
	return &verification, nil
}
