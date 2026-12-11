package repository

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Platform update grants (CFP-121) live in their own additive keyspace. No
// existing key is read or written, so no migration or backfill is needed.
//
//	platformUpdateGrants:v1                       HASH  <role>/<scope>/<principal> -> grant JSON
//	platformUpdateGrants:v1:scope:<role>/<scope>  SET   principals holding <role> on <scope>
//
// "/" is outside the role, scope and principal grammars, so fields cannot
// collide.
const (
	platformUpdateGrantsKey        = "platformUpdateGrants:v1"
	platformUpdateGrantScopePrefix = "platformUpdateGrants:v1:scope:"
)

var (
	// ErrPlatformUpdateGrantScopeOccupied refuses a bootstrap or attach grant
	// when the scope already has a holder of the role.
	ErrPlatformUpdateGrantScopeOccupied = errors.New("platform update grant scope already has a holder")
	// ErrPlatformUpdateGrantorChanged refuses a delegated grant whose
	// grantor's entitling grant is gone or changed since it was validated.
	ErrPlatformUpdateGrantorChanged = errors.New("platform update grantor grant changed")
	// ErrPlatformUpdateGrantScopeFull bounds the holders of one role on one scope.
	ErrPlatformUpdateGrantScopeFull = errors.New("platform update grant scope is full")
)

// platformUpdateGrantCreateScript writes a grant only if, atomically:
// the grant is absent; the scope is vacant when required; the grantor's
// entitling record is byte-identical to the one the service validated; and
// the scope stays within its bound. It returns the status followed by the
// scope's holders after the write.
var platformUpdateGrantCreateScript = redis.NewScript(`
if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 1 then return {'exists'} end
local holders = redis.call('SCARD', KEYS[2])
if ARGV[4] == '1' and holders ~= 0 then return {'occupied'} end
if holders >= tonumber(ARGV[7]) then return {'full'} end
if ARGV[5] ~= '' then
  local current = redis.call('HGET', KEYS[1], ARGV[5])
  if (not current) or current ~= ARGV[6] then return {'grantor'} end
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
redis.call('SADD', KEYS[2], ARGV[3])
local result = {'created'}
for _, member in ipairs(redis.call('SMEMBERS', KEYS[2])) do table.insert(result, member) end
return result
`)

// StoredPlatformUpdateGrant is a decoded grant plus its exact stored bytes,
// which a later Create uses to prove the record did not change.
type StoredPlatformUpdateGrant struct {
	Grant *domain.PlatformUpdateGrant
	Raw   string
}

// PlatformUpdateGrantRepository persists explicit platform update grants.
type PlatformUpdateGrantRepository interface {
	// Create writes grant atomically under requirement. grantor is the
	// validated entitling record when requirement.GrantorGrant is set. It
	// returns the scope's holders after the write.
	Create(ctx context.Context, grant *domain.PlatformUpdateGrant, requirement domain.PlatformUpdateGrantRequirement, grantor *StoredPlatformUpdateGrant) ([]string, error)
	// Get returns the exact record, nil when absent. A record that does not
	// decode strictly or disagrees with its key is an invariant error.
	Get(ctx context.Context, key domain.PlatformUpdateGrantKey) (*StoredPlatformUpdateGrant, error)
}

type platformUpdateGrantRepo struct {
	client redis.Cmdable
}

// NewPlatformUpdateGrantRepo returns the Redis implementation.
func NewPlatformUpdateGrantRepo(client redis.Cmdable) PlatformUpdateGrantRepository {
	return &platformUpdateGrantRepo{client: client}
}

func platformUpdateGrantField(key domain.PlatformUpdateGrantKey) string {
	return string(key.Role) + "/" + key.Scope + "/" + key.Principal
}

func platformUpdateGrantScopeKey(role domain.PlatformUpdateRole, scope string) string {
	return platformUpdateGrantScopePrefix + string(role) + "/" + scope
}

func validPlatformUpdateGrantKey(key domain.PlatformUpdateGrantKey) bool {
	return domain.ValidPlatformUpdatePrincipal(key.Principal) && domain.ValidPlatformUpdateRole(key.Role) &&
		key.Scope != "" && len(key.Scope) <= 128 && !bytes.ContainsAny([]byte(key.Scope), "/\x00")
}

func (r *platformUpdateGrantRepo) Create(ctx context.Context, grant *domain.PlatformUpdateGrant, requirement domain.PlatformUpdateGrantRequirement, grantor *StoredPlatformUpdateGrant) ([]string, error) {
	if r == nil || r.client == nil || grant == nil || !validPlatformUpdateGrantKey(grant.Key()) ||
		(requirement.GrantorGrant == nil) != (grantor == nil) || (!requirement.ScopeMustBeVacant && requirement.GrantorGrant == nil) {
		return nil, domain.ErrInvalidArgument
	}
	grantorField, grantorRaw := "", ""
	if requirement.GrantorGrant != nil {
		if grantor.Grant == nil || grantor.Grant.Key() != *requirement.GrantorGrant || grantor.Raw == "" ||
			!validPlatformUpdateGrantKey(*requirement.GrantorGrant) {
			return nil, domain.ErrInvalidArgument
		}
		grantorField, grantorRaw = platformUpdateGrantField(*requirement.GrantorGrant), grantor.Raw
	}
	raw, err := json.Marshal(grant)
	if err != nil {
		return nil, err
	}
	vacant := "0"
	if requirement.ScopeMustBeVacant {
		vacant = "1"
	}
	values, err := platformUpdateGrantCreateScript.Run(ctx, r.client,
		[]string{platformUpdateGrantsKey, platformUpdateGrantScopeKey(grant.Role, grant.Scope)},
		platformUpdateGrantField(grant.Key()), string(raw), grant.Principal, vacant, grantorField, grantorRaw,
		domain.MaxPlatformUpdateGrantsPerScope,
	).StringSlice()
	if err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, domain.ErrPlatformUpdateGrantInvariant
	}
	switch values[0] {
	case "created":
		return values[1:], nil
	case "exists":
		return nil, domain.ErrPlatformUpdateGrantExists
	case "occupied":
		return nil, ErrPlatformUpdateGrantScopeOccupied
	case "grantor":
		return nil, ErrPlatformUpdateGrantorChanged
	case "full":
		return nil, ErrPlatformUpdateGrantScopeFull
	}
	return nil, domain.ErrPlatformUpdateGrantInvariant
}

func (r *platformUpdateGrantRepo) Get(ctx context.Context, key domain.PlatformUpdateGrantKey) (*StoredPlatformUpdateGrant, error) {
	if r == nil || r.client == nil || !validPlatformUpdateGrantKey(key) {
		return nil, domain.ErrInvalidArgument
	}
	raw, err := r.client.HGet(ctx, platformUpdateGrantsKey, platformUpdateGrantField(key)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(raw)))
	decoder.DisallowUnknownFields()
	var grant domain.PlatformUpdateGrant
	if err := decoder.Decode(&grant); err != nil {
		return nil, fmt.Errorf("%w: undecodable record", domain.ErrPlatformUpdateGrantInvariant)
	}
	if decoder.More() || grant.Key() != key {
		// A record whose content disagrees with its key is never authority.
		return nil, domain.ErrPlatformUpdateGrantInvariant
	}
	return &StoredPlatformUpdateGrant{Grant: &grant, Raw: raw}, nil
}
