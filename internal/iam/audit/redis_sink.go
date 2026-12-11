package audit

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis/v8"
)

const (
	redisPrefix     = "iam:audit:v1:"
	chainStream     = redisPrefix + "chain"
	headKey         = redisPrefix + "head"
	maxAppendTries  = 16
	maxPageSize     = 200
	defaultPageSize = 50
)

// ErrContention is returned when the chain head could not be advanced.
var ErrContention = errors.New("audit chain contention")

func tenantStream(tenantID string) string { return redisPrefix + "tenant:" + tenantID }

// RedisChainSink appends events to a hash-chained Redis stream.
type RedisChainSink struct {
	// mu serializes appends from this process; optimistic retries then only
	// arbitrate between replicas.
	mu        sync.Mutex
	client    *redis.Client
	maxEvents int64
	now       func() time.Time
}

// NewRedisChainSink returns a chained sink that keeps about maxEvents per stream.
func NewRedisChainSink(client *redis.Client, maxEvents int64) *RedisChainSink {
	return &RedisChainSink{client: client, maxEvents: maxEvents, now: time.Now}
}

// Record implements Sink. It retries optimistic head updates.
func (s *RedisChainSink) Record(ctx context.Context, event Event) error {
	if event.Time.IsZero() {
		event.Time = s.now()
	}
	event.Time = event.Time.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for attempt := range maxAppendTries {
		if attempt > 0 {
			// Jittered backoff between replicas contending for the head.
			backoff := time.Duration(1+rand.IntN(4*attempt)) * time.Millisecond // #nosec G404 -- jitter, not a secret.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
		}
		err := s.client.Watch(ctx, func(tx *redis.Tx) error {
			seq, prev, err := readHead(ctx, tx)
			if err != nil {
				return err
			}
			stored := StoredEvent{Event: event, Seq: seq + 1, PrevHash: prev}
			if stored.Hash, err = ComputeHash(prev, stored.Seq, event); err != nil {
				return err
			}
			raw, err := json.Marshal(stored)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.XAdd(ctx, &redis.XAddArgs{Stream: chainStream, MaxLen: s.maxEvents, Approx: true, Values: map[string]any{"e": raw}})
				if event.TenantID != "" {
					pipe.XAdd(ctx, &redis.XAddArgs{Stream: tenantStream(event.TenantID), MaxLen: s.maxEvents, Approx: true, Values: map[string]any{"e": raw}})
				}
				pipe.Set(ctx, headKey, strconv.FormatInt(stored.Seq, 10)+" "+stored.Hash, 0)
				return nil
			})
			return err
		}, headKey)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		return err
	}
	return ErrContention
}

func readHead(ctx context.Context, tx *redis.Tx) (int64, string, error) {
	raw, err := tx.Get(ctx, headKey).Result()
	if errors.Is(err, redis.Nil) {
		return 0, GenesisHash, nil
	}
	if err != nil {
		return 0, "", err
	}
	seqText, hash, found := strings.Cut(raw, " ")
	seq, parseErr := strconv.ParseInt(seqText, 10, 64)
	if !found || parseErr != nil || len(hash) != len(GenesisHash) {
		return 0, "", errors.New("audit chain head is corrupt")
	}
	return seq, hash, nil
}

// Page is one page of events, newest first.
type Page struct {
	Events     []StoredEvent `json:"events"`
	NextCursor string        `json:"nextCursor,omitempty"`
}

// QueryTenant returns a page of a tenant's events.
func (s *RedisChainSink) QueryTenant(ctx context.Context, tenantID, cursor string, limit int) (*Page, error) {
	return s.query(ctx, tenantStream(tenantID), cursor, limit)
}

// QueryAll returns a page of the global chain.
func (s *RedisChainSink) QueryAll(ctx context.Context, cursor string, limit int) (*Page, error) {
	return s.query(ctx, chainStream, cursor, limit)
}

func (s *RedisChainSink) query(ctx context.Context, stream, cursor string, limit int) (*Page, error) {
	if limit <= 0 {
		limit = defaultPageSize
	}
	if limit > maxPageSize {
		limit = maxPageSize
	}
	end := "+"
	if cursor != "" {
		if !validStreamID(cursor) {
			return nil, errors.New("invalid cursor")
		}
		end = "(" + cursor
	}
	messages, err := s.client.XRevRangeN(ctx, stream, end, "-", int64(limit)+1).Result()
	if err != nil {
		return nil, err
	}
	page := &Page{Events: make([]StoredEvent, 0, len(messages))}
	for i, message := range messages {
		if i == limit {
			page.NextCursor = messages[i-1].ID
			break
		}
		stored, err := decode(message)
		if err != nil {
			return nil, err
		}
		page.Events = append(page.Events, stored)
	}
	return page, nil
}

// Verify walks the retained global chain in ascending order.
func (s *RedisChainSink) Verify(ctx context.Context) (VerifyResult, error) {
	events := []StoredEvent{}
	start := "-"
	for {
		messages, err := s.client.XRangeN(ctx, chainStream, start, "+", 1000).Result()
		if err != nil {
			return VerifyResult{}, err
		}
		for _, message := range messages {
			stored, err := decode(message)
			if err != nil {
				return VerifyResult{Valid: false}, nil
			}
			events = append(events, stored)
		}
		if len(messages) < 1000 {
			break
		}
		start = "(" + messages[len(messages)-1].ID
	}
	result := VerifyChain(events)
	if result.Valid {
		seq, hash, err := readHeadPlain(ctx, s.client)
		if err != nil {
			return VerifyResult{}, err
		}
		// The head must point at the last retained event: a deleted tail is
		// otherwise invisible to a pure window check.
		if len(events) > 0 && (seq != result.HeadSeq || hash != result.HeadHash) || len(events) == 0 && seq != 0 {
			result.Valid, result.BrokenAt = false, seq
		}
	}
	return result, nil
}

func readHeadPlain(ctx context.Context, client *redis.Client) (int64, string, error) {
	var seq int64
	var hash string
	err := client.Watch(ctx, func(tx *redis.Tx) error {
		var err error
		seq, hash, err = readHead(ctx, tx)
		return err
	}, headKey)
	return seq, hash, err
}

func decode(message redis.XMessage) (StoredEvent, error) {
	raw, _ := message.Values["e"].(string)
	var stored StoredEvent
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return StoredEvent{}, err
	}
	stored.Cursor = message.ID
	return stored, nil
}

func validStreamID(id string) bool {
	ms, seq, found := strings.Cut(id, "-")
	if !found || ms == "" || seq == "" {
		return false
	}
	isDigits := func(value string) bool {
		return !slices.ContainsFunc([]rune(value), func(r rune) bool { return r < '0' || r > '9' })
	}
	return isDigits(ms) && isDigits(seq) && len(id) <= 41
}
