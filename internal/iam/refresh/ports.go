package refresh

import (
	"context"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Store persists families. Save is a compare-and-swap on Revision.
type Store interface {
	Create(ctx context.Context, family *Family) error
	Get(ctx context.Context, familyID string) (*Family, error)
	Save(ctx context.Context, family *Family) error
	Delete(ctx context.Context, family *Family) error
	DeleteUser(ctx context.Context, userID string) (int, error)
}

// SessionIssuer re-validates the user/session and issues a new idToken.
type SessionIssuer interface {
	IssueRefreshedSession(ctx context.Context, userID string, tokenVersion int, amr []string, sessionID string) (*domain.SignInResp, error)
}

// SessionRevoker ends the session bound to a compromised family (optional).
type SessionRevoker interface {
	Revoke(ctx context.Context, userID, sessionID, actor string) error
}
