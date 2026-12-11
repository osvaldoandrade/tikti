package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:oidc:v1:"

// Store persists IdP configurations and login states.
type Store interface {
	GetIdP(ctx context.Context, tenantID string) (*IdPConfig, error)
	PutIdP(ctx context.Context, config *IdPConfig) error
	DeleteIdP(ctx context.Context, tenantID string) error
	PutState(ctx context.Context, state string, value LoginState, ttl time.Duration) error
	// ConsumeState atomically reads and deletes a state.
	ConsumeState(ctx context.Context, state string) (*LoginState, error)
}

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

func idpKey(tenantID string) string { return redisPrefix + "idp:" + tenantID }
func stateKey(state string) string {
	sum := sha256.Sum256([]byte(state))
	return redisPrefix + "state:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

// GetIdP implements Store; (nil, nil) when unset.
func (r *RedisStore) GetIdP(ctx context.Context, tenantID string) (*IdPConfig, error) {
	raw, err := r.client.Get(ctx, idpKey(tenantID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var config IdPConfig
	if err := json.Unmarshal(raw, &config); err != nil || config.TenantID != tenantID {
		return nil, ErrUnavailable
	}
	return &config, nil
}

// PutIdP implements Store.
func (r *RedisStore) PutIdP(ctx context.Context, config *IdPConfig) error {
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	return r.client.Set(ctx, idpKey(config.TenantID), raw, 0).Err()
}

// DeleteIdP implements Store.
func (r *RedisStore) DeleteIdP(ctx context.Context, tenantID string) error {
	return r.client.Del(ctx, idpKey(tenantID)).Err()
}

// PutState implements Store.
func (r *RedisStore) PutState(ctx context.Context, state string, value LoginState, ttl time.Duration) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return r.client.Set(ctx, stateKey(state), raw, ttl).Err()
}

// ConsumeState implements Store (MULTI GET+DEL for Redis < 6.2).
func (r *RedisStore) ConsumeState(ctx context.Context, state string) (*LoginState, error) {
	pipe := r.client.TxPipeline()
	get := pipe.Get(ctx, stateKey(state))
	pipe.Del(ctx, stateKey(state))
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, ErrUnavailable
	}
	raw, err := get.Bytes()
	if err != nil {
		return nil, ErrInvalidState
	}
	var value LoginState
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, ErrInvalidState
	}
	return &value, nil
}
