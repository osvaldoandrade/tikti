package repository

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// platformUpdateProvisionedByMaxTries bounds one marker write under
// contention on the users hash.
const platformUpdateProvisionedByMaxTries = 16

// PlatformUpdateProvisionedByStore is what the CFP-121 ProvisionedBy backfill
// reads and writes: the password users of the identity directory (users_v2),
// where the workload account BFF creates its accounts.
type PlatformUpdateProvisionedByStore interface {
	// ScanUserIDs returns one page of user IDs; cursor 0 starts and ends.
	ScanUserIDs(ctx context.Context, cursor uint64, count int64) ([]string, uint64, error)
	// FindByID returns the user, nil when absent.
	FindByID(ctx context.Context, userID string) (*domain.User, error)
	// MarkProvisionedBy sets the marker on an unmarked user and bumps its
	// revision, so a writer holding an older copy cannot erase it. Every other
	// field is kept byte for byte. It reports whether this call wrote it; an
	// already marked user is left unchanged.
	MarkProvisionedBy(ctx context.Context, userID, marker string) (bool, error)
}

type platformUpdateProvisionedByStore struct {
	client *redis.Client
}

// NewPlatformUpdateProvisionedByStore returns the Redis implementation.
func NewPlatformUpdateProvisionedByStore(client *redis.Client) PlatformUpdateProvisionedByStore {
	return &platformUpdateProvisionedByStore{client: client}
}

func (s *platformUpdateProvisionedByStore) ScanUserIDs(ctx context.Context, cursor uint64, count int64) ([]string, uint64, error) {
	if s == nil || s.client == nil || count < 1 {
		return nil, 0, domain.ErrInvalidArgument
	}
	pairs, next, err := s.client.HScan(ctx, usersHashV2, cursor, "", count).Result()
	if err != nil {
		return nil, 0, err
	}
	ids := make([]string, 0, len(pairs)/2)
	for index := 0; index+1 < len(pairs); index += 2 {
		ids = append(ids, pairs[index])
	}
	return ids, next, nil
}

func (s *platformUpdateProvisionedByStore) FindByID(ctx context.Context, userID string) (*domain.User, error) {
	if s == nil || s.client == nil || !canonicalUserIdentity(userID) {
		return nil, domain.ErrInvalidArgument
	}
	raw, err := s.client.HGet(ctx, usersHashV2, userID).Result()
	if errors.Is(err, redis.Nil) || (err == nil && raw == "") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var user domain.User
	if json.Unmarshal([]byte(raw), &user) != nil || user.Id != userID {
		return nil, domain.ErrDirectoryInvariant
	}
	return &user, nil
}

func (s *platformUpdateProvisionedByStore) MarkProvisionedBy(ctx context.Context, userID, marker string) (bool, error) {
	if s == nil || s.client == nil || !canonicalUserIdentity(userID) || marker == "" || len(marker) > 64 {
		return false, domain.ErrInvalidArgument
	}
	encodedMarker, err := json.Marshal(marker)
	if err != nil {
		return false, domain.ErrInvalidArgument
	}
	for range platformUpdateProvisionedByMaxTries {
		wrote := false
		err := s.client.Watch(ctx, func(tx *redis.Tx) error {
			raw, readErr := tx.HGet(ctx, usersHashV2, userID).Result()
			if errors.Is(readErr, redis.Nil) || (readErr == nil && raw == "") {
				return domain.ErrNotFound
			}
			if readErr != nil {
				return readErr
			}
			// A raw field map keeps every other field, known or not, as stored.
			var fields map[string]json.RawMessage
			var user domain.User
			if json.Unmarshal([]byte(raw), &fields) != nil || json.Unmarshal([]byte(raw), &user) != nil || user.Id != userID {
				return domain.ErrDirectoryInvariant
			}
			if user.ProvisionedBy != "" {
				return nil
			}
			fields["provisionedBy"] = encodedMarker
			fields["revision"] = json.RawMessage(strconv.FormatInt(user.Revision+1, 10))
			// #nosec G117 -- the stored User.Password is a one-way hash; it is
			// written back unchanged and never leaves Redis.
			payload, marshalErr := json.Marshal(fields)
			if marshalErr != nil {
				return domain.ErrInvalidArgument
			}
			_, writeErr := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.HSet(ctx, usersHashV2, userID, payload)
				return nil
			})
			wrote = writeErr == nil
			return writeErr
		}, usersHashV2)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		return wrote, err
	}
	return false, domain.ErrVersionConflict
}
