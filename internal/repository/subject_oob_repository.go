package repository

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// OOBSubject binds a one-time credential to the original immutable account generation.
type OOBSubject struct {
	UserID       string
	Email        string
	TokenVersion int
}

// SubjectBoundOOBRepository never resolves an old credential through a reused email.
type SubjectBoundOOBRepository interface {
	SaveSubjectOobCode(context.Context, string, OOBSubject, string) error
	ConsumeSubjectOobCode(context.Context, string, string) (OOBSubject, error)
}

var _ SubjectBoundOOBRepository = (*redisRepo)(nil)

const consumeSubjectOobScript = `
local request = redis.call("HGET", KEYS[1], "reqType")
if not request or request ~= ARGV[1] then return {} end
local email = redis.call("HGET", KEYS[1], "email")
local subject = redis.call("HGET", KEYS[1], "userId")
local version = redis.call("HGET", KEYS[1], "tokenVersion")
local expiry = tonumber(redis.call("HGET", KEYS[1], "expiresAt"))
redis.call("DEL", KEYS[1])
if not email or not subject or not version or not expiry or expiry < tonumber(ARGV[2]) then return {} end
return {subject, email, version}
`

// OOBRequestVerifyEmail binds a code to e-mail verification
// (docs/iam/10-account-recovery.md).
const OOBRequestVerifyEmail = "VERIFY_EMAIL"

// OOBRequestAccountRecovery binds a code to the IAM-10 password reset. Only
// the recovery service issues it. The tenant OOB orchestrator route returns
// its PASSWORD_RESET codes to the caller, so those must never reset a password
// (docs/iam/10-account-recovery.md §4).
const OOBRequestAccountRecovery = "ACCOUNT_RECOVERY"

func validOOBRequest(request string) bool {
	switch request {
	case "EMAIL_SIGNIN", "PASSWORD_RESET", OOBRequestVerifyEmail, OOBRequestAccountRecovery:
		return true
	}
	return false
}

// SubjectBoundOOBPeeker reads a live code without consuming it, so a caller
// can validate the rest of a request before spending the code, and counts
// rejected uses so the code dies after a few of them.
type SubjectBoundOOBPeeker interface {
	PeekSubjectOobCode(ctx context.Context, code, request string) (OOBSubject, error)
	RejectSubjectOobCode(ctx context.Context, code, request string, maximum int) (int, error)
}

var _ SubjectBoundOOBPeeker = (*redisRepo)(nil)

// rejectSubjectOobScript counts a rejected use of a live code (for example a
// password the policy refused) and deletes the code at ARGV[2] rejections,
// so a code holder cannot probe without bound. KEYS[1]: code. ARGV: request,
// maximum. Returns the rejection count, or -1 when there is no such code.
const rejectSubjectOobScript = `
local request = redis.call("HGET", KEYS[1], "reqType")
if not request or request ~= ARGV[1] then return -1 end
local rejected = redis.call("HINCRBY", KEYS[1], "rejected", 1)
if rejected >= tonumber(ARGV[2]) then redis.call("DEL", KEYS[1]) end
return rejected
`

// RejectSubjectOobCode implements SubjectBoundOOBPeeker.
func (r *redisRepo) RejectSubjectOobCode(ctx context.Context, code, request string, maximum int) (int, error) {
	if strings.TrimSpace(code) == "" || !validOOBRequest(request) || maximum < 1 {
		return 0, domain.ErrInvalidOob
	}
	return r.client.Eval(ctx, rejectSubjectOobScript, []string{oobKey(code)}, request, maximum).Int()
}

// PeekSubjectOobCode implements SubjectBoundOOBPeeker with the same checks as
// the consume script, minus the delete.
func (r *redisRepo) PeekSubjectOobCode(ctx context.Context, code, request string) (OOBSubject, error) {
	if strings.TrimSpace(code) == "" || !validOOBRequest(request) {
		return OOBSubject{}, domain.ErrInvalidOob
	}
	values, err := r.client.HMGet(ctx, oobKey(code), "reqType", "userId", "email", "tokenVersion", "expiresAt").Result()
	if err != nil {
		return OOBSubject{}, domain.ErrAuthenticationUnavailable
	}
	fields := make([]string, len(values))
	for i, value := range values {
		text, ok := value.(string)
		if !ok {
			return OOBSubject{}, domain.ErrInvalidOob
		}
		fields[i] = text
	}
	expiry, expiryErr := strconv.ParseInt(fields[4], 10, 64)
	version, versionErr := strconv.Atoi(fields[3])
	subject := OOBSubject{UserID: fields[1], Email: fields[2], TokenVersion: version}
	if fields[0] != request || expiryErr != nil || expiry < time.Now().Unix() || versionErr != nil ||
		strconv.Itoa(version) != fields[3] || !validOOBSubject(subject) {
		return OOBSubject{}, domain.ErrInvalidOob
	}
	return subject, nil
}

func (r *redisRepo) SaveSubjectOobCode(ctx context.Context, code string, subject OOBSubject, request string) error {
	if strings.TrimSpace(code) == "" || !validOOBSubject(subject) || !validOOBRequest(request) {
		return domain.ErrInvalidArgument
	}
	key := oobKey(code)
	_, err := r.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.HSet(ctx, key, map[string]interface{}{"email": subject.Email, "userId": subject.UserID, "tokenVersion": subject.TokenVersion, "reqType": request, "expiresAt": time.Now().Add(15 * time.Minute).Unix()})
		pipe.Expire(ctx, key, 15*time.Minute)
		return nil
	})
	return err
}

func (r *redisRepo) ConsumeSubjectOobCode(ctx context.Context, code, request string) (OOBSubject, error) {
	if strings.TrimSpace(code) == "" || !validOOBRequest(request) {
		return OOBSubject{}, domain.ErrInvalidOob
	}
	values, err := r.client.Eval(ctx, consumeSubjectOobScript, []string{oobKey(code)}, request, time.Now().Unix()).StringSlice()
	if err != nil {
		return OOBSubject{}, err
	}
	if len(values) != 3 {
		return OOBSubject{}, domain.ErrInvalidOob
	}
	version, err := strconv.Atoi(values[2])
	subject := OOBSubject{UserID: values[0], Email: values[1], TokenVersion: version}
	if err != nil || strconv.Itoa(version) != values[2] || !validOOBSubject(subject) {
		return OOBSubject{}, domain.ErrInvalidOob
	}
	return subject, nil
}

func validOOBSubject(subject OOBSubject) bool {
	return canonicalUserIdentity(subject.UserID) && normalizeDirectoryEmail(subject.Email) == subject.Email && subject.Email != "" && subject.TokenVersion >= 0
}
