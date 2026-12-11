package app

import (
	"context"

	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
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

type fullSessionIssuer interface {
	IssueMFASession(ctx context.Context, userID string, tokenVersion int, amr []string) (*domain.SignInResp, error)
}

// enableFederatedAccounts turns on account linking when the user service can
// issue full sessions. The MFA gate is used only while MFA is enabled.
func enableFederatedAccounts(svc *oidc.Service, cfg *config.Config, deps iamDependencies) error {
	sessions, ok := deps.users.(fullSessionIssuer)
	codes, okCodes := deps.users.(services.AccountCodes)
	if !ok || !okCodes || deps.userByID == nil || deps.redis == nil {
		return nil
	}
	accountDeps := oidc.AccountDeps{
		Principals:   idTokenPrincipals{cfg: cfg, users: deps.users, byID: deps.userByID},
		Accounts:     codes,
		Sessions:     sessions,
		Verification: verifiedEmail{store: recovery.NewRedisVerificationStore(deps.redis)},
	}
	if cfg.IAM.MFA.Enabled && deps.mfaGate != nil {
		accountDeps.SecondFactor = deps.mfaGate
	}
	return svc.EnableAccounts(accountDeps)
}
