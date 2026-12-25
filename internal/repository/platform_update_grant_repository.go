package repository

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Platform update grants (CFP-121) live in their own additive keyspace. No
// existing key is read or written, so no migration or backfill is needed.
//
//	platformUpdateGrants:v1                       HASH  <role>/<scope>/<principal> -> grant JSON
//	platformUpdateGrants:v1:scope:<role>/<scope>  SET   principals holding <role> on <scope>
//	platformUpdateGrants:v1:id                    HASH  <grant ID> -> <role>/<scope>/<principal>
//
// "/" is outside the role, scope, principal and grant ID grammars, so fields
// cannot collide. One Lua script writes all three keys of a grant, and one
// removes them.
const (
	platformUpdateGrantsKey        = "platformUpdateGrants:v1"
	platformUpdateGrantScopePrefix = "platformUpdateGrants:v1:scope:"
	platformUpdateGrantIDsKey      = "platformUpdateGrants:v1:id"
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
	// ErrPlatformUpdateGrantChanged refuses a revocation whose target record
	// changed since the service validated it.
	ErrPlatformUpdateGrantChanged = errors.New("platform update grant changed")
	// ErrPlatformUpdateRevokerChanged refuses a revocation whose revoker's
	// entitling grant is gone or changed since it was validated.
	ErrPlatformUpdateRevokerChanged = errors.New("platform update revoker grant changed")
)

// platformUpdateGrantCreateScript writes a grant only if, atomically:
// the grant is absent; the scope is vacant when required; the grantor's
// entitling record is byte-identical to the one the service validated; and
// the scope stays within its bound. It returns the status followed by the
// scope's holders after the write.
var platformUpdateGrantCreateScript = redis.NewScript(`
if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 1 then return {'exists'} end
if redis.call('HEXISTS', KEYS[3], ARGV[8]) == 1 then return {'id'} end
local holders = redis.call('SCARD', KEYS[2])
if ARGV[4] == '1' and holders ~= 0 then return {'occupied'} end
if holders >= tonumber(ARGV[7]) then return {'full'} end
if ARGV[5] ~= '' then
  local current = redis.call('HGET', KEYS[1], ARGV[5])
  if (not current) or current ~= ARGV[6] then return {'grantor'} end
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
redis.call('SADD', KEYS[2], ARGV[3])
redis.call('HSET', KEYS[3], ARGV[8], ARGV[1])
local result = {'created'}
for _, member in ipairs(redis.call('SMEMBERS', KEYS[2])) do table.insert(result, member) end
return result
`)

// platformUpdateGrantRevokeScript removes a grant only if, atomically: the
// ID still names the field; the record is byte-identical to the one the
// service validated; the revoker's entitling record, when one is required, is
// byte-identical too; and, when required, the scope keeps another holder. It
// removes the record, its ID and its scope membership together.
var platformUpdateGrantRevokeScript = redis.NewScript(`
if redis.call('HGET', KEYS[2], ARGV[1]) ~= ARGV[2] then return 'absent' end
local current = redis.call('HGET', KEYS[1], ARGV[2])
if not current then return 'absent' end
if current ~= ARGV[3] then return 'changed' end
if ARGV[5] ~= '' then
  local revoker = redis.call('HGET', KEYS[1], ARGV[5])
  if (not revoker) or revoker ~= ARGV[6] then return 'revoker' end
end
if ARGV[7] == '1' and redis.call('SCARD', KEYS[3]) <= 1 then return 'last' end
redis.call('HDEL', KEYS[1], ARGV[2])
redis.call('HDEL', KEYS[2], ARGV[1])
redis.call('SREM', KEYS[3], ARGV[4])
return 'revoked'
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
	// GetByID returns the record the ID names, nil when no grant has it. An
	// ID that names a missing or different record is an invariant error.
	GetByID(ctx context.Context, id string) (*StoredPlatformUpdateGrant, error)
	// Revoke removes target atomically: the record, its ID and its scope
	// membership. revoker, when set, is the revoker's validated entitling
	// record, which must be unchanged; keepOne refuses the scope's last holder.
	Revoke(ctx context.Context, target *StoredPlatformUpdateGrant, revoker *StoredPlatformUpdateGrant, keepOne bool) error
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
	if r == nil || r.client == nil || grant == nil || !validPlatformUpdateGrantKey(grant.Key()) || !domain.ValidPlatformUpdateGrantID(grant.ID) ||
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
	values, err := platformUpdateGrantCreateScript.Eval(ctx, r.client,
		[]string{platformUpdateGrantsKey, platformUpdateGrantScopeKey(grant.Role, grant.Scope), platformUpdateGrantIDsKey},
		platformUpdateGrantField(grant.Key()), string(raw), grant.Principal, vacant, grantorField, grantorRaw,
		domain.MaxPlatformUpdateGrantsPerScope, grant.ID,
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
	case "id":
		// A duplicate ID is never written: the ID index names one grant.
		return nil, domain.ErrPlatformUpdateGrantInvariant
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

// parsePlatformUpdateGrantField inverts platformUpdateGrantField.
func parsePlatformUpdateGrantField(field string) (domain.PlatformUpdateGrantKey, bool) {
	parts := strings.Split(field, "/")
	if len(parts) != 3 {
		return domain.PlatformUpdateGrantKey{}, false
	}
	key := domain.PlatformUpdateGrantKey{Role: domain.PlatformUpdateRole(parts[0]), Scope: parts[1], Principal: parts[2]}
	return key, validPlatformUpdateGrantKey(key) && platformUpdateGrantField(key) == field
}

func (r *platformUpdateGrantRepo) GetByID(ctx context.Context, id string) (*StoredPlatformUpdateGrant, error) {
	if r == nil || r.client == nil || !domain.ValidPlatformUpdateGrantID(id) {
		return nil, domain.ErrInvalidArgument
	}
	field, err := r.client.HGet(ctx, platformUpdateGrantIDsKey, id).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, ok := parsePlatformUpdateGrantField(field)
	if !ok {
		return nil, domain.ErrPlatformUpdateGrantInvariant
	}
	stored, err := r.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	// The index and the record are written and removed together; one without
	// the other, or a record with another ID, is never a grant.
	if stored == nil || stored.Grant.ID != id {
		return nil, domain.ErrPlatformUpdateGrantInvariant
	}
	return stored, nil
}

func (r *platformUpdateGrantRepo) Revoke(ctx context.Context, target *StoredPlatformUpdateGrant, revoker *StoredPlatformUpdateGrant, keepOne bool) error {
	if r == nil || r.client == nil || target == nil || target.Grant == nil || target.Raw == "" ||
		!validPlatformUpdateGrantKey(target.Grant.Key()) || !domain.ValidPlatformUpdateGrantID(target.Grant.ID) {
		return domain.ErrInvalidArgument
	}
	revokerField, revokerRaw := "", ""
	if revoker != nil {
		if revoker.Grant == nil || revoker.Raw == "" || !validPlatformUpdateGrantKey(revoker.Grant.Key()) {
			return domain.ErrInvalidArgument
		}
		revokerField, revokerRaw = platformUpdateGrantField(revoker.Grant.Key()), revoker.Raw
	}
	last := "0"
	if keepOne {
		last = "1"
	}
	status, err := platformUpdateGrantRevokeScript.Eval(ctx, r.client,
		[]string{platformUpdateGrantsKey, platformUpdateGrantIDsKey, platformUpdateGrantScopeKey(target.Grant.Role, target.Grant.Scope)},
		target.Grant.ID, platformUpdateGrantField(target.Grant.Key()), target.Raw, target.Grant.Principal, revokerField, revokerRaw, last,
	).Text()
	if err != nil {
		return err
	}
	switch status {
	case "revoked":
		return nil
	case "absent":
		return domain.ErrPlatformUpdateGrantNotFound
	case "changed":
		return ErrPlatformUpdateGrantChanged
	case "revoker":
		return ErrPlatformUpdateRevokerChanged
	case "last":
		return domain.ErrPlatformUpdateGrantLastHolder
	}
	return domain.ErrPlatformUpdateGrantInvariant
}
