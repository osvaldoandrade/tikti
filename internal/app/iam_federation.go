package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// verifiedEmail answers from the IAM-10 verification record: a link needs
// proof that the account controls its current e-mail.
type verifiedEmail struct{ store recovery.VerificationStore }

func (v verifiedEmail) EmailVerified(ctx context.Context, user *domain.User) (bool, error) {
	record, err := v.store.Get(ctx, user.Id)
	if err != nil {
		return false, err
	}
	return record != nil && record.Email == user.Email, nil
}

// activeTenants answers whether a tenant exists and is active; federation of
// a missing or disabled tenant is refused.
type activeTenants struct{ tenants repository.TenantRepository }

func (a activeTenants) TenantActive(ctx context.Context, tenantID string) (bool, error) {
	tenant, err := a.tenants.Get(ctx, tenantID)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return tenant != nil && tenant.Status == domain.TenantStatusActive, nil
}

// canonicalTenantParam refuses a non-canonical :tenantId on public routes
// before any storage key is built from it.
func canonicalTenantParam() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !controllers.ValidTenantIDPath(c.Param("tenantId")) {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": oidc.ErrNotConfigured.Error()})
			return
		}
		c.Next()
	}
}

// passwordReauthentication carries the client IP to the sign-in lockout.
type passwordReauthentication struct {
	users services.PasswordReauthenticator
}

func (p passwordReauthentication) ReauthenticatePassword(ctx context.Context, user *domain.User, password, clientIP string) error {
	return p.users.ReauthenticatePassword(services.WithAuthenticationClientIP(ctx, clientIP), user, password)
}

// federatedLinkRevoker removes the linked identities of a recovered account
// (IAM-10 → IAM-11) and audits it.
type federatedLinkRevoker struct {
	store oidc.Store
	audit audit.Sink
}

func (r federatedLinkRevoker) RevokeAfterRecovery(ctx context.Context, userID string) (int, error) {
	removed, err := r.store.DeleteUserLinks(ctx, userID)
	if err == nil && removed > 0 && r.audit != nil {
		_ = r.audit.Record(ctx, audit.Event{Action: "federation.unlink", Outcome: audit.OutcomeSuccess, Actor: userID, Target: userID, Reason: "account_recovered"})
	}
	return removed, err
}

type fullSessionIssuer interface {
	IssueMFASession(ctx context.Context, userID string, tokenVersion int, amr []string) (*domain.SignInResp, error)
}

// enableFederatedAccounts turns on account linking. Every port is required:
// a partial set would silently disable the safeguards. The MFA gate is used
// while MFA is enabled.
func enableFederatedAccounts(svc *oidc.Service, cfg *config.Config, deps iamDependencies) error {
	sessions, okSessions := deps.users.(fullSessionIssuer)
	codes, okCodes := deps.users.(services.AccountCodes)
	reauth, okReauth := deps.users.(services.PasswordReauthenticator)
	if !okSessions || !okCodes || !okReauth || deps.userByID == nil || deps.redis == nil {
		return errors.New("oidc account linking requires full sessions, account codes, password reauthentication, the user repository and redis")
	}
	accountDeps := oidc.AccountDeps{
		Principals:       idTokenPrincipals{cfg: cfg, users: deps.users, byID: deps.userByID},
		Accounts:         codes,
		Sessions:         sessions,
		Verification:     verifiedEmail{store: recovery.NewRedisVerificationStore(deps.redis)},
		Membership:       directoryMembership{directory: deps.directory, byID: deps.userByID},
		Reauthentication: passwordReauthentication{users: reauth},
	}
	if cfg.IAM.MFA.Enabled && deps.mfaGate != nil {
		accountDeps.SecondFactor = deps.mfaGate
	}
	publisher := deps.notifications
	if publisher == nil {
		var err error
		if publisher, err = newNotificationPublisher(cfg); err != nil {
			return err
		}
	}
	if publisher != nil {
		accountDeps.Notifier = publisher
	}
	return svc.EnableAccounts(accountDeps)
}
