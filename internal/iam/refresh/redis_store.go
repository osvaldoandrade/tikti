package refresh

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:refresh:v1:"

func familyKey(id string) string   { return redisPrefix + "f:" + id }
func userKey(userID string) string { return redisPrefix + "u:" + userID }

// boundFamilyKey keeps bound families out of the key space that images
// predating them read, so a rollback can neither rotate nor revoke one.
func boundFamilyKey(id string) string { return redisPrefix + "b:" + id }

// keyOf returns the family's key and its member in the user index.
func keyOf(family *Family) (key, member string) {
	if family.Binding != "" {
		return boundFamilyKey(family.ID), "b:" + family.ID
	}
	return familyKey(family.ID), family.ID
}

// saveScript is a compare-and-swap on revision. KEYS: family. ARGV: expected
// revision, json, ttl ms.
var saveScript = redis.NewScript(`
local current = redis.call('GET', KEYS[1])
if not current then return -1 end
if tostring(cjson.decode(current)['revision'] or 0) ~= ARGV[1] then return -2 end
redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
return 1`)

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

// Create implements Store.
func (r *RedisStore) Create(ctx context.Context, family *Family) error {
	raw, err := json.Marshal(family)
	if err != nil {
		return err
	}
	key, member := keyOf(family)
	pipe := r.client.TxPipeline()
	pipe.SetNX(ctx, key, raw, time.Until(family.AbsoluteExpiry))
	pipe.SAdd(ctx, userKey(family.UserID), member)
	pipe.ExpireAt(ctx, userKey(family.UserID), family.AbsoluteExpiry)
	_, err = pipe.Exec(ctx)
	return err
}

// Get implements Store.
func (r *RedisStore) Get(ctx context.Context, familyID string, bound bool) (*Family, error) {
	key := familyKey(familyID)
	if bound {
		key = boundFamilyKey(familyID)
	}
	raw, err := r.client.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidGrant
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var family Family
	if err := json.Unmarshal(raw, &family); err != nil || family.ID != familyID || (family.Binding != "") != bound {
		return nil, ErrUnavailable
	}
	return &family, nil
}

// Save implements Store.
func (r *RedisStore) Save(ctx context.Context, family *Family) error {
	next := *family
	next.Revision = family.Revision + 1
	raw, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	ttl := time.Until(family.AbsoluteExpiry).Milliseconds()
	if ttl <= 0 {
		return ErrInvalidGrant
	}
	// Use EVAL directly: Kvrocks 2.7 prefixes EVALSHA cache misses with
	// "ERR NOSCRIPT", which go-redis v8 does not recognise, so Script.Run
	// never falls back and every rotation would fail as unavailable.
	key, _ := keyOf(family)
	result, err := saveScript.Eval(ctx, r.client, []string{key}, strconv.Itoa(family.Revision), raw, ttl).Int()
	if err != nil {
		return ErrUnavailable
	}
	switch result {
	case -1:
		return ErrInvalidGrant
	case -2:
		return ErrConflict
	}
	family.Revision = next.Revision
	return nil
}

// Delete implements Store.
func (r *RedisStore) Delete(ctx context.Context, family *Family) error {
	key, member := keyOf(family)
	pipe := r.client.TxPipeline()
	pipe.Del(ctx, key)
	pipe.SRem(ctx, userKey(family.UserID), member)
	_, err := pipe.Exec(ctx)
	return err
}

// DeleteUser implements Store.
func (r *RedisStore) DeleteUser(ctx context.Context, userID string) (int, error) {
	ids, err := r.client.SMembers(ctx, userKey(userID)).Result()
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, member := range ids {
		key := familyKey(member)
		if id, bound := strings.CutPrefix(member, "b:"); bound {
			key = boundFamilyKey(id)
		}
		n, err := r.client.Del(ctx, key).Result()
		if err != nil {
			return deleted, err
		}
		deleted += int(n)
	}
	return deleted, r.client.Del(ctx, userKey(userID)).Err()
}
