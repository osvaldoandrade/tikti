package mfa

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:mfa:v1:"

// saveScript is a compare-and-swap on the enrollment revision. A missing
// record has revision 0. KEYS: record. ARGV: expected revision, new json.
var saveScript = redis.NewScript(`
local current = redis.call('GET', KEYS[1])
local revision = 0
if current then revision = cjson.decode(current)['revision'] or 0 end
if tostring(revision) ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], ARGV[2])
return 1`)

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

func enrollmentKey(userID string) string { return redisPrefix + "enrollment:" + userID }
func challengeRedisKey(id string) string { return redisPrefix + "challenge:" + challengeKey(id) }

// Get implements Store.
func (r *RedisStore) Get(ctx context.Context, userID string) (*Enrollment, error) {
	raw, err := r.client.Get(ctx, enrollmentKey(userID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var enrollment Enrollment
	if err := json.Unmarshal(raw, &enrollment); err != nil || enrollment.UserID != userID {
		return nil, ErrUnavailable
	}
	return &enrollment, nil
}

// Save implements Store.
func (r *RedisStore) Save(ctx context.Context, enrollment *Enrollment) error {
	next := *enrollment
	next.Revision = enrollment.Revision + 1
	raw, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	ok, err := saveScript.Eval(ctx, r.client, []string{enrollmentKey(enrollment.UserID)}, strconv.Itoa(enrollment.Revision), raw).Int()
	if err != nil {
		return ErrUnavailable
	}
	if ok != 1 {
		return ErrConflict
	}
	enrollment.Revision = next.Revision
	return nil
}

// Delete implements Store.
func (r *RedisStore) Delete(ctx context.Context, userID string) error {
	return r.client.Del(ctx, enrollmentKey(userID)).Err()
}

// RedisChallengeStore implements ChallengeStore.
type RedisChallengeStore struct{ client redis.UniversalClient }

// NewRedisChallengeStore returns the Redis challenge adapter.
func NewRedisChallengeStore(client redis.UniversalClient) *RedisChallengeStore {
	return &RedisChallengeStore{client: client}
}

// Create implements ChallengeStore.
func (r *RedisChallengeStore) Create(ctx context.Context, challenge *Challenge, ttl time.Duration) error {
	key := challengeRedisKey(challenge.ID)
	pipe := r.client.TxPipeline()
	fields := map[string]any{
		"purpose": challenge.Purpose, "userId": challenge.UserID,
		"tokenVersion": challenge.TokenVersion, "attempts": 0,
		"expiresAt": challenge.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}
	if len(challenge.FirstFactor) > 0 {
		// amr values are RFC 8176 tokens and never contain a comma.
		fields["firstFactor"] = strings.Join(challenge.FirstFactor, ",")
	}
	pipe.HSet(ctx, key, fields)
	pipe.Expire(ctx, key, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

// Get implements ChallengeStore.
func (r *RedisChallengeStore) Get(ctx context.Context, id string) (*Challenge, error) {
	values, err := r.client.HGetAll(ctx, challengeRedisKey(id)).Result()
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(values) == 0 {
		return nil, ErrInvalidChallenge
	}
	version, versionErr := strconv.Atoi(values["tokenVersion"])
	attempts, attemptsErr := strconv.Atoi(values["attempts"])
	expires, expiresErr := time.Parse(time.RFC3339Nano, values["expiresAt"])
	if versionErr != nil || attemptsErr != nil || expiresErr != nil {
		return nil, ErrInvalidChallenge
	}
	challenge := &Challenge{ID: id, Purpose: values["purpose"], UserID: values["userId"], TokenVersion: version, Attempts: attempts, ExpiresAt: expires}
	if first := values["firstFactor"]; first != "" {
		challenge.FirstFactor = strings.Split(first, ",")
	}
	return challenge, nil
}

// RecordFailure implements ChallengeStore.
func (r *RedisChallengeStore) RecordFailure(ctx context.Context, id string) (int, error) {
	attempts, err := r.client.HIncrBy(ctx, challengeRedisKey(id), "attempts", 1).Result()
	return int(attempts), err
}

// Consume implements ChallengeStore.
func (r *RedisChallengeStore) Consume(ctx context.Context, id string) (bool, error) {
	deleted, err := r.client.Del(ctx, challengeRedisKey(id)).Result()
	return deleted == 1, err
}

// RedisCeremonyStore implements CeremonyStore.
type RedisCeremonyStore struct{ client redis.UniversalClient }

// NewRedisCeremonyStore returns the Redis ceremony adapter.
func NewRedisCeremonyStore(client redis.UniversalClient) *RedisCeremonyStore {
	return &RedisCeremonyStore{client: client}
}

func ceremonyKey(id string) string { return redisPrefix + "ceremony:" + challengeKey(id) }

// Put implements CeremonyStore.
func (r *RedisCeremonyStore) Put(ctx context.Context, id string, ceremony Ceremony, ttl time.Duration) error {
	raw, err := json.Marshal(ceremony)
	if err != nil {
		return err
	}
	return r.client.Set(ctx, ceremonyKey(id), raw, ttl).Err()
}

// Take implements CeremonyStore (GET+DEL in one transaction).
func (r *RedisCeremonyStore) Take(ctx context.Context, id string) (*Ceremony, error) {
	pipe := r.client.TxPipeline()
	get := pipe.Get(ctx, ceremonyKey(id))
	pipe.Del(ctx, ceremonyKey(id))
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, ErrUnavailable
	}
	raw, err := get.Bytes()
	if err != nil {
		return nil, ErrInvalidChallenge
	}
	var ceremony Ceremony
	if json.Unmarshal(raw, &ceremony) != nil {
		return nil, ErrInvalidChallenge
	}
	return &ceremony, nil
}
