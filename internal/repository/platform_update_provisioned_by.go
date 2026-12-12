package repository

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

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
	PlatformUpdateProvisionedByRecords
}

// PlatformUpdateProvisionedByRecordKey holds the one backfill record
// (domain.PlatformUpdateProvisionedByRecord), under the grant keyspace.
const PlatformUpdateProvisionedByRecordKey = "platformUpdateGrants:v1:provisionedByBackfill"

// PlatformUpdateProvisionedByRecords reads and writes the record that proves
// a verified ProvisionedBy backfill.
type PlatformUpdateProvisionedByRecords interface {
	// ReadProvisionedByRecord returns the record, nil when absent, and
	// domain.ErrDirectoryInvariant when it does not decode strictly or is
	// not well formed under the current schema.
	ReadProvisionedByRecord(ctx context.Context) (*domain.PlatformUpdateProvisionedByRecord, error)
	// WriteProvisionedByRecord stores a verified record only while the
	// stored generation is still previousGeneration (0: absent), as
	// generation previousGeneration+1, and returns what it stored.
	// Otherwise it returns domain.ErrVersionConflict: an invalidation or
	// another run wrote in between.
	WriteProvisionedByRecord(ctx context.Context, previousGeneration int64, record domain.PlatformUpdateProvisionedByRecord) (domain.PlatformUpdateProvisionedByRecord, error)
	// InvalidateProvisionedByRecord marks a verified record invalidated for
	// userID, an unmarked workload account found after the verification,
	// and bumps its generation. It reports whether this call wrote it; an
	// absent or already invalidated record is left unchanged (the first
	// cause is kept).
	InvalidateProvisionedByRecord(ctx context.Context, userID string, at time.Time) (bool, error)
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

func decodePlatformUpdateProvisionedByRecord(raw string) (*domain.PlatformUpdateProvisionedByRecord, error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record domain.PlatformUpdateProvisionedByRecord
	if decoder.Decode(&record) != nil || decoder.More() || !record.WellFormed() {
		return nil, domain.ErrDirectoryInvariant
	}
	return &record, nil
}

// readProvisionedByRecord reads the record through getter: a plain client
// or a WATCH transaction.
func readProvisionedByRecord(ctx context.Context, getter redis.Cmdable) (*domain.PlatformUpdateProvisionedByRecord, error) {
	raw, err := getter.Get(ctx, PlatformUpdateProvisionedByRecordKey).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodePlatformUpdateProvisionedByRecord(raw)
}

func (s *platformUpdateProvisionedByStore) ReadProvisionedByRecord(ctx context.Context) (*domain.PlatformUpdateProvisionedByRecord, error) {
	if s == nil || s.client == nil {
		return nil, domain.ErrInvalidArgument
	}
	return readProvisionedByRecord(ctx, s.client)
}

func (s *platformUpdateProvisionedByStore) WriteProvisionedByRecord(ctx context.Context, previousGeneration int64,
	record domain.PlatformUpdateProvisionedByRecord) (domain.PlatformUpdateProvisionedByRecord, error) {
	record.SchemaVersion = domain.PlatformUpdateProvisionedBySchemaVersion
	record.Generation = previousGeneration + 1
	record.VerifiedAt = record.VerifiedAt.UTC()
	if s == nil || s.client == nil || previousGeneration < 0 || !record.Attests() {
		return domain.PlatformUpdateProvisionedByRecord{}, domain.ErrInvalidArgument
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return domain.PlatformUpdateProvisionedByRecord{}, domain.ErrInvalidArgument
	}
	err = s.client.Watch(ctx, func(tx *redis.Tx) error {
		current, readErr := readProvisionedByRecord(ctx, tx)
		if readErr != nil {
			return readErr
		}
		if current == nil && previousGeneration != 0 || current != nil && current.Generation != previousGeneration {
			return domain.ErrVersionConflict
		}
		_, writeErr := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, PlatformUpdateProvisionedByRecordKey, payload, 0)
			return nil
		})
		return writeErr
	}, PlatformUpdateProvisionedByRecordKey)
	if errors.Is(err, redis.TxFailedErr) {
		return domain.PlatformUpdateProvisionedByRecord{}, domain.ErrVersionConflict
	}
	if err != nil {
		return domain.PlatformUpdateProvisionedByRecord{}, err
	}
	return record, nil
}

func (s *platformUpdateProvisionedByStore) InvalidateProvisionedByRecord(ctx context.Context, userID string, at time.Time) (bool, error) {
	if s == nil || s.client == nil || !canonicalUserIdentity(userID) || !domain.ValidPlatformUpdatePrincipal(userID) || at.IsZero() {
		return false, domain.ErrInvalidArgument
	}
	invalidatedAt := at.UTC()
	for range platformUpdateProvisionedByMaxTries {
		wrote := false
		err := s.client.Watch(ctx, func(tx *redis.Tx) error {
			current, readErr := readProvisionedByRecord(ctx, tx)
			if readErr != nil || current == nil || !current.Attests() {
				return readErr
			}
			current.Generation++
			current.InvalidatedAt, current.InvalidatedFor = &invalidatedAt, userID
			payload, marshalErr := json.Marshal(current)
			if marshalErr != nil {
				return domain.ErrInvalidArgument
			}
			_, writeErr := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, PlatformUpdateProvisionedByRecordKey, payload, 0)
				return nil
			})
			wrote = writeErr == nil
			return writeErr
		}, PlatformUpdateProvisionedByRecordKey)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		return wrote, err
	}
	return false, domain.ErrVersionConflict
}
