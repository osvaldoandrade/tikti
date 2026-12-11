package scim

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/go-redis/redis/v8"
)

const redisPrefix = "iam:scim:v1:"

func tokenKey(tid string) string    { return redisPrefix + "token:" + tid }
func userKey(tid, id string) string { return redisPrefix + "user:" + tid + ":" + id }
func usersKey(tid string) string    { return redisPrefix + "users:" + tid }
func userNameKey(tid, name string) string {
	return redisPrefix + "username:" + tid + ":" + strings.ToLower(name)
}
func groupKey(tid, id string) string { return redisPrefix + "group:" + tid + ":" + id }
func groupsKey(tid string) string    { return redisPrefix + "groups:" + tid }

// RedisStore implements Store.
type RedisStore struct{ client redis.UniversalClient }

// NewRedisStore returns the Redis adapter.
func NewRedisStore(client redis.UniversalClient) *RedisStore { return &RedisStore{client: client} }

func (r *RedisStore) getJSON(ctx context.Context, key string, out any) error {
	raw, err := r.client.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return errNotFound
	}
	if err != nil {
		return errUnavailable
	}
	if json.Unmarshal(raw, out) != nil {
		return errUnavailable
	}
	return nil
}

// GetUser implements Store.
func (r *RedisStore) GetUser(ctx context.Context, tid, id string) (*User, error) {
	var user User
	if err := r.getJSON(ctx, userKey(tid, id), &user); err != nil {
		return nil, err
	}
	return &user, nil
}

// PutUser implements Store.
func (r *RedisStore) PutUser(ctx context.Context, tid string, user *User) error {
	raw, err := json.Marshal(user)
	if err != nil {
		return err
	}
	pipe := r.client.TxPipeline()
	pipe.Set(ctx, userKey(tid, user.ID), raw, 0)
	pipe.SAdd(ctx, usersKey(tid), user.ID)
	_, err = pipe.Exec(ctx)
	return err
}

// DeleteUser implements Store.
func (r *RedisStore) DeleteUser(ctx context.Context, tid string, user *User) error {
	pipe := r.client.TxPipeline()
	pipe.Del(ctx, userKey(tid, user.ID), userNameKey(tid, user.UserName))
	pipe.SRem(ctx, usersKey(tid), user.ID)
	_, err := pipe.Exec(ctx)
	return err
}

// ListUsers implements Store.
func (r *RedisStore) ListUsers(ctx context.Context, tid string) ([]*User, error) {
	ids, err := r.client.SMembers(ctx, usersKey(tid)).Result()
	if err != nil {
		return nil, err
	}
	out := make([]*User, 0, len(ids))
	for _, id := range ids {
		user, err := r.GetUser(ctx, tid, id)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, user)
	}
	return out, nil
}

// ReserveUserName implements Store.
func (r *RedisStore) ReserveUserName(ctx context.Context, tid, name, id string) (bool, error) {
	set, err := r.client.SetNX(ctx, userNameKey(tid, name), id, 0).Result()
	if err != nil || set {
		return set, err
	}
	owner, err := r.client.Get(ctx, userNameKey(tid, name)).Result()
	return owner == id, err
}

// UserIDByName implements Store.
func (r *RedisStore) UserIDByName(ctx context.Context, tid, name string) (string, error) {
	id, err := r.client.Get(ctx, userNameKey(tid, name)).Result()
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	return id, err
}

// GetGroup implements Store.
func (r *RedisStore) GetGroup(ctx context.Context, tid, id string) (*Group, error) {
	var group Group
	if err := r.getJSON(ctx, groupKey(tid, id), &group); err != nil {
		return nil, err
	}
	return &group, nil
}

// PutGroup implements Store.
func (r *RedisStore) PutGroup(ctx context.Context, tid string, group *Group) error {
	raw, err := json.Marshal(group)
	if err != nil {
		return err
	}
	pipe := r.client.TxPipeline()
	pipe.Set(ctx, groupKey(tid, group.ID), raw, 0)
	pipe.SAdd(ctx, groupsKey(tid), group.ID)
	_, err = pipe.Exec(ctx)
	return err
}

// DeleteGroup implements Store.
func (r *RedisStore) DeleteGroup(ctx context.Context, tid, id string) error {
	pipe := r.client.TxPipeline()
	pipe.Del(ctx, groupKey(tid, id))
	pipe.SRem(ctx, groupsKey(tid), id)
	_, err := pipe.Exec(ctx)
	return err
}

// ListGroups implements Store.
func (r *RedisStore) ListGroups(ctx context.Context, tid string) ([]*Group, error) {
	ids, err := r.client.SMembers(ctx, groupsKey(tid)).Result()
	if err != nil {
		return nil, err
	}
	out := make([]*Group, 0, len(ids))
	for _, id := range ids {
		group, err := r.GetGroup(ctx, tid, id)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, group)
	}
	return out, nil
}

// SetTokenHash implements Store.
func (r *RedisStore) SetTokenHash(ctx context.Context, tid string, hash []byte) error {
	return r.client.Set(ctx, tokenKey(tid), hash, 0).Err()
}

// TokenHash implements Store.
func (r *RedisStore) TokenHash(ctx context.Context, tid string) ([]byte, error) {
	hash, err := r.client.Get(ctx, tokenKey(tid)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return hash, err
}

// DeleteToken implements Store.
func (r *RedisStore) DeleteToken(ctx context.Context, tid string) error {
	return r.client.Del(ctx, tokenKey(tid)).Err()
}
