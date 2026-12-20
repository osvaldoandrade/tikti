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

// Store persists provider configurations, login states, identity links,
// pending links and login codes.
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
	// GetLink returns the account an identity of tenantID is linked to and
	// the provider it was linked through; "" when not linked.
	GetLink(ctx context.Context, tenantID, subject string) (userID, provider string, err error)
	// PutLink binds (tenant, subject) to userID unless it is already bound,
	// atomically. It returns the existing owner when it was not created.
	PutLink(ctx context.Context, link LinkedIdentity, userID string) (owner string, created bool, err error)
	// DeleteLink removes a link only when userID owns it through its provider.
	DeleteLink(ctx context.Context, link LinkedIdentity, userID string) (bool, error)
	ListLinks(ctx context.Context, userID string) ([]LinkedIdentity, error)
	// DeleteUserLinks removes every link of an account.
	DeleteUserLinks(ctx context.Context, userID string) (int, error)
	// DeleteProviderLinks removes every link made through a provider.
	DeleteProviderLinks(ctx context.Context, tenantID, providerID string) (int, error)
	PutPendingLink(ctx context.Context, code string, link PendingLink, ttl time.Duration) error
	ConsumePendingLink(ctx context.Context, code string) (*PendingLink, error)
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

// Links are keyed by (tenant, subject): one external identity maps to at
// most one account per tenant, whichever provider id authenticated it.
func linkKey(tenantID, subject string) string {
	return redisPrefix + "link:" + tenantID + ":" + hashed(subject)
}
func linksKey(userID string) string { return redisPrefix + "links:" + userID }
func providerLinksKey(tenantID, providerID string) string {
	return redisPrefix + "plinks:" + tenantID + ":" + providerID
}
func pendingKey(code string) string { return redisPrefix + "pending:" + hashed(code) }
func codeKey(code string) string    { return redisPrefix + "code:" + hashed(code) }

func userLinkMember(link LinkedIdentity) string {
	return link.TenantID + "|" + link.Provider + "|" + link.Subject
}

// providerLinkMember indexes a link under its provider as "{userId}|{h(subject)}".
func providerLinkMember(userID, subject string) string { return userID + "|" + hashed(subject) }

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

// GetLink implements Store.
func (r *RedisStore) GetLink(ctx context.Context, tenantID, subject string) (string, string, error) {
	values, err := r.client.HMGet(ctx, linkKey(tenantID, subject), "userId", "provider").Result()
	if err != nil {
		return "", "", ErrUnavailable
	}
	userID, _ := values[0].(string)
	provider, _ := values[1].(string)
	return userID, provider, nil
}

// putLinkScript binds a link and indexes it unless it exists; then it
// returns the current owner. KEYS: link, user set, provider set. ARGV:
// userId, provider, subject, user member, provider member.
const putLinkScript = `
local owner = redis.call("HGET", KEYS[1], "userId")
if owner then return owner end
redis.call("HSET", KEYS[1], "userId", ARGV[1], "provider", ARGV[2], "subject", ARGV[3])
redis.call("SADD", KEYS[2], ARGV[4])
redis.call("SADD", KEYS[3], ARGV[5])
return ""
`

// PutLink implements Store.
func (r *RedisStore) PutLink(ctx context.Context, link LinkedIdentity, userID string) (string, bool, error) {
	owner, err := r.client.Eval(ctx, putLinkScript,
		[]string{linkKey(link.TenantID, link.Subject), linksKey(userID), providerLinksKey(link.TenantID, link.Provider)},
		userID, link.Provider, link.Subject, userLinkMember(link), providerLinkMember(userID, link.Subject)).Text()
	if err != nil {
		return "", false, ErrUnavailable
	}
	if owner != "" {
		return owner, false, nil
	}
	return userID, true, nil
}

// deleteLinkScript removes a link and its index entries when ARGV[1] owns it
// through ARGV[2]; stale index entries are dropped either way. KEYS: link,
// user set, provider set. ARGV: userId, provider, user member, provider member.
const deleteLinkScript = `
local owned = redis.call("HGET", KEYS[1], "userId") == ARGV[1] and redis.call("HGET", KEYS[1], "provider") == ARGV[2]
redis.call("SREM", KEYS[2], ARGV[3])
redis.call("SREM", KEYS[3], ARGV[4])
if not owned then return 0 end
redis.call("DEL", KEYS[1])
return 1
`

// DeleteLink implements Store.
func (r *RedisStore) DeleteLink(ctx context.Context, link LinkedIdentity, userID string) (bool, error) {
	deleted, err := r.client.Eval(ctx, deleteLinkScript,
		[]string{linkKey(link.TenantID, link.Subject), linksKey(userID), providerLinksKey(link.TenantID, link.Provider)},
		userID, link.Provider, userLinkMember(link), providerLinkMember(userID, link.Subject)).Int()
	if err != nil {
		return false, ErrUnavailable
	}
	return deleted == 1, nil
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

// DeleteUserLinks implements Store.
func (r *RedisStore) DeleteUserLinks(ctx context.Context, userID string) (int, error) {
	links, err := r.ListLinks(ctx, userID)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, link := range links {
		deleted, err := r.DeleteLink(ctx, link, userID)
		if err != nil {
			return removed, err
		}
		if deleted {
			removed++
		}
	}
	return removed, nil
}

// deleteProviderLinksScript removes, in one atomic step, every link made
// through a provider and its index entries; a link written concurrently can
// never lose its index. KEYS[1]: the provider index. ARGV: link key prefix
// ("…link:{tid}:"), user set prefix ("…links:"), tenant, provider.
const deleteProviderLinksScript = `
local removed = 0
for _, member in ipairs(redis.call("SMEMBERS", KEYS[1])) do
  local sep = string.find(member, "|", 1, true)
  if sep then
    local userId = string.sub(member, 1, sep - 1)
    local subjectHash = string.sub(member, sep + 1)
    local link = ARGV[1] .. subjectHash
    if redis.call("HGET", link, "userId") == userId and redis.call("HGET", link, "provider") == ARGV[4] then
      local subject = redis.call("HGET", link, "subject")
      redis.call("DEL", link)
      if subject then
        redis.call("SREM", ARGV[2] .. userId, ARGV[3] .. "|" .. ARGV[4] .. "|" .. subject)
      end
      removed = removed + 1
    end
  end
end
redis.call("DEL", KEYS[1])
return removed
`

// DeleteProviderLinks implements Store.
func (r *RedisStore) DeleteProviderLinks(ctx context.Context, tenantID, providerID string) (int, error) {
	removed, err := r.client.Eval(ctx, deleteProviderLinksScript, []string{providerLinksKey(tenantID, providerID)},
		redisPrefix+"link:"+tenantID+":", redisPrefix+"links:", tenantID, providerID).Int()
	if err != nil {
		return 0, ErrUnavailable
	}
	return removed, nil
}

// PutPendingLink implements Store.
func (r *RedisStore) PutPendingLink(ctx context.Context, code string, link PendingLink, ttl time.Duration) error {
	raw, err := json.Marshal(link)
	if err != nil {
		return err
	}
	return r.client.Set(ctx, pendingKey(code), raw, ttl).Err()
}

// ConsumePendingLink implements Store; (nil, nil) for an unknown code.
func (r *RedisStore) ConsumePendingLink(ctx context.Context, code string) (*PendingLink, error) {
	raw, err := r.consume(ctx, pendingKey(code))
	if err != nil || raw == nil {
		return nil, err
	}
	var link PendingLink
	if err := json.Unmarshal(raw, &link); err != nil {
		return nil, nil
	}
	return &link, nil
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
