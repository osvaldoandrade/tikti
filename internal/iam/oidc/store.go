package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:oidc:v1:"

// Store persists provider configurations, login states, identity links and
// login codes.
type Store interface {
	GetIdP(ctx context.Context, tenantID string) (*IdPConfig, error)
	PutIdP(ctx context.Context, config *IdPConfig) error
	DeleteIdP(ctx context.Context, tenantID string) error
	GetProvider(ctx context.Context, tenantID, providerID string) (*IdPConfig, error)
	PutProvider(ctx context.Context, config *IdPConfig) error
	DeleteProvider(ctx context.Context, tenantID, providerID string) error
	ListProviders(ctx context.Context, tenantID string) ([]*IdPConfig, error)
	PutState(ctx context.Context, state string, value LoginState, ttl time.Duration) error
	// ConsumeState atomically reads and deletes a state.
	ConsumeState(ctx context.Context, state string) (*LoginState, error)
	GetLink(ctx context.Context, tenantID, providerID, subject string) (string, error)
	// PutLink binds an identity unless it is already bound (false).
	PutLink(ctx context.Context, link LinkedIdentity, userID string) (bool, error)
	DeleteLink(ctx context.Context, link LinkedIdentity, userID string) (bool, error)
	ListLinks(ctx context.Context, userID string) ([]LinkedIdentity, error)
	PutLoginCode(ctx context.Context, code string, sealed []byte, ttl time.Duration) error
	ConsumeLoginCode(ctx context.Context, code string) ([]byte, error)
}

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

func idpKey(tenantID string) string { return redisPrefix + "idp:" + tenantID }
func providerKey(tenantID, providerID string) string {
	if providerID == DefaultProvider {
		return idpKey(tenantID)
	}
	return idpKey(tenantID) + ":" + providerID
}
func providersKey(tenantID string) string { return redisPrefix + "idps:" + tenantID }
func hashed(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func stateKey(state string) string { return redisPrefix + "state:" + hashed(state) }
func linkKey(tenantID, providerID, subject string) string {
	return redisPrefix + "link:" + tenantID + ":" + providerID + ":" + hashed(subject)
}
func linksKey(userID string) string { return redisPrefix + "links:" + userID }
func codeKey(code string) string    { return redisPrefix + "code:" + hashed(code) }

// GetIdP implements Store (provider "default").
func (r *RedisStore) GetIdP(ctx context.Context, tenantID string) (*IdPConfig, error) {
	return r.GetProvider(ctx, tenantID, DefaultProvider)
}

// PutIdP implements Store (provider "default").
func (r *RedisStore) PutIdP(ctx context.Context, config *IdPConfig) error {
	return r.PutProvider(ctx, config)
}

// DeleteIdP implements Store (provider "default").
func (r *RedisStore) DeleteIdP(ctx context.Context, tenantID string) error {
	return r.DeleteProvider(ctx, tenantID, DefaultProvider)
}

// GetProvider implements Store; (nil, nil) when unset.
func (r *RedisStore) GetProvider(ctx context.Context, tenantID, providerID string) (*IdPConfig, error) {
	raw, err := r.client.Get(ctx, providerKey(tenantID, providerID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var config IdPConfig
	if err := json.Unmarshal(raw, &config); err != nil || config.TenantID != tenantID || config.Provider() != providerID {
		return nil, ErrUnavailable
	}
	return &config, nil
}

// PutProvider implements Store.
func (r *RedisStore) PutProvider(ctx context.Context, config *IdPConfig) error {
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	_, err = r.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, providerKey(config.TenantID, config.Provider()), raw, 0)
		pipe.SAdd(ctx, providersKey(config.TenantID), config.Provider())
		return nil
	})
	return err
}

// DeleteProvider implements Store.
func (r *RedisStore) DeleteProvider(ctx context.Context, tenantID, providerID string) error {
	_, err := r.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Del(ctx, providerKey(tenantID, providerID))
		pipe.SRem(ctx, providersKey(tenantID), providerID)
		return nil
	})
	return err
}

// ListProviders implements Store. IAM-08 records written before the index
// existed are still found through their fixed key.
func (r *RedisStore) ListProviders(ctx context.Context, tenantID string) ([]*IdPConfig, error) {
	ids, err := r.client.SMembers(ctx, providersKey(tenantID)).Result()
	if err != nil {
		return nil, ErrUnavailable
	}
	if !containsString(ids, DefaultProvider) {
		ids = append(ids, DefaultProvider)
	}
	sort.Strings(ids)
	out := make([]*IdPConfig, 0, len(ids))
	for _, id := range ids {
		config, err := r.GetProvider(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		if config != nil {
			out = append(out, config)
		}
	}
	return out, nil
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
	raw, err := r.consume(ctx, stateKey(state))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, ErrInvalidState
	}
	var value LoginState
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, ErrInvalidState
	}
	return &value, nil
}

func (r *RedisStore) consume(ctx context.Context, key string) ([]byte, error) {
	pipe := r.client.TxPipeline()
	get := pipe.Get(ctx, key)
	pipe.Del(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, ErrUnavailable
	}
	raw, err := get.Bytes()
	if err != nil {
		return nil, nil
	}
	return raw, nil
}

// GetLink implements Store; "" when the identity is not linked.
func (r *RedisStore) GetLink(ctx context.Context, tenantID, providerID, subject string) (string, error) {
	userID, err := r.client.Get(ctx, linkKey(tenantID, providerID, subject)).Result()
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return userID, nil
}

func linkMember(link LinkedIdentity) string {
	return link.TenantID + "|" + link.Provider + "|" + link.Subject
}

// PutLink implements Store with SETNX, so one identity maps to one account.
func (r *RedisStore) PutLink(ctx context.Context, link LinkedIdentity, userID string) (bool, error) {
	created, err := r.client.SetNX(ctx, linkKey(link.TenantID, link.Provider, link.Subject), userID, 0).Result()
	if err != nil {
		return false, ErrUnavailable
	}
	if !created {
		return false, nil
	}
	if err := r.client.SAdd(ctx, linksKey(userID), linkMember(link)).Err(); err != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

// DeleteLink implements Store; only the owner can remove a link.
func (r *RedisStore) DeleteLink(ctx context.Context, link LinkedIdentity, userID string) (bool, error) {
	owner, err := r.GetLink(ctx, link.TenantID, link.Provider, link.Subject)
	if err != nil {
		return false, err
	}
	if owner != userID {
		return false, nil
	}
	_, err = r.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Del(ctx, linkKey(link.TenantID, link.Provider, link.Subject))
		pipe.SRem(ctx, linksKey(userID), linkMember(link))
		return nil
	})
	return err == nil, err
}

// ListLinks implements Store.
func (r *RedisStore) ListLinks(ctx context.Context, userID string) ([]LinkedIdentity, error) {
	members, err := r.client.SMembers(ctx, linksKey(userID)).Result()
	if err != nil {
		return nil, ErrUnavailable
	}
	sort.Strings(members)
	out := make([]LinkedIdentity, 0, len(members))
	for _, member := range members {
		parts := strings.SplitN(member, "|", 3)
		if len(parts) == 3 {
			out = append(out, LinkedIdentity{TenantID: parts[0], Provider: parts[1], Subject: parts[2]})
		}
	}
	return out, nil
}

// PutLoginCode implements Store.
func (r *RedisStore) PutLoginCode(ctx context.Context, code string, sealed []byte, ttl time.Duration) error {
	return r.client.Set(ctx, codeKey(code), sealed, ttl).Err()
}

// ConsumeLoginCode implements Store; (nil, nil) for an unknown code.
func (r *RedisStore) ConsumeLoginCode(ctx context.Context, code string) ([]byte, error) {
	return r.consume(ctx, codeKey(code))
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
