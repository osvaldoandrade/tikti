package refresh

import (
	"context"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Store persists families. Save is a compare-and-swap on Revision.
type Store interface {
	Create(ctx context.Context, family *Family) error
	// Get reads an interactive family, or a bound one when bound is set:
	// the two live in separate key spaces.
	Get(ctx context.Context, familyID string, bound bool) (*Family, error)
	Save(ctx context.Context, family *Family) error
	Delete(ctx context.Context, family *Family) error
	DeleteUser(ctx context.Context, userID string) (int, error)
}

// SessionIssuer re-validates the user/session and issues a new idToken.
// authenticatedAt is the family's original sign-in (Family.CreatedAt): a
// refresh never renews the authentication instant.
type SessionIssuer interface {
	IssueRefreshedSession(ctx context.Context, userID string, tokenVersion int, amr []string, sessionID string, authenticatedAt time.Time) (*domain.SignInResp, error)
}

// SessionRevoker ends the session bound to a compromised family (optional).
type SessionRevoker interface {
	Revoke(ctx context.Context, userID, sessionID, actor string) error
}
