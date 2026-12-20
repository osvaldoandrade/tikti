package app

import (
	"context"
	"crypto/rsa"
	"errors"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/credential"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
	"github.com/osvaldoandrade/tikti/internal/iam/session"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// producerTokenMinter signs CodeQ producer tokens with the installation
// RS256 key, so CodeQ validates them through the JWKS it already trusts.
type producerTokenMinter struct {
	issuer string
	kid    string
	key    *rsa.PrivateKey
}

func (m producerTokenMinter) MintProducerToken(_ context.Context, audience, tenantID, subject string, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": m.issuer, "aud": audience, "sub": subject, "tid": tenantID,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(ttl).Unix(), "jti": uuid.NewString(),
	})
	if m.kid != "" {
		token.Header["kid"] = m.kid
	}
	return token.SignedString(m.key)
}

// newNotificationPublisher builds the CodeQ publisher, or nil when disabled.
func newNotificationPublisher(cfg *config.Config) (notify.Publisher, error) {
	q := cfg.IAM.Notifications.CodeQ
	if !q.Enabled {
		return nil, nil
	}
	key, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return nil, errors.New("notifications: invalid RS256 signing key")
	}
	return notify.NewCodeQPublisher(notify.CodeQOptions{
		Endpoint: q.Endpoint, Audience: q.Audience, TenantID: q.TenantID, Command: q.Command,
		Timeout: time.Duration(q.TimeoutMs) * time.Millisecond, TokenTTL: time.Duration(q.TokenTTLSeconds) * time.Second,
	}, producerTokenMinter{issuer: cfg.IssuerBaseURL, kid: cfg.JwksKeyID, key: key}, nil)
}

// idTokenPrincipals resolves a self-service idToken to its active account.
type idTokenPrincipals struct {
	cfg   *config.Config
	users services.UserService
	byID  repository.UserIDRepository
}

func (p idTokenPrincipals) FromIDToken(ctx context.Context, idToken string) (*domain.User, error) {
	claims, err := p.users.ValidateIDToken(ctx, idToken, p.cfg.IssuerBaseURL, p.cfg.DefaultAudience)
	if err != nil {
		return nil, err
	}
	subject, _ := claims["sub"].(string)
	user, err := p.byID.FindByID(ctx, subject)
	if err != nil || user == nil || user.Status != domain.UserStatusActive {
		return nil, domain.ErrInvalidToken
	}
	return user, nil
}

// directoryMembership answers tenant access from effective directory roles,
// falling back to the legacy home tenant.
type directoryMembership struct {
	directory services.IdentityDirectoryService
	byID      repository.UserIDRepository
}

func (m directoryMembership) HasTenantAccess(ctx context.Context, userID, tenantID string) (bool, error) {
	if m.directory != nil {
		roles, _, err := m.directory.GetEffectiveTenantRoles(ctx, userID, tenantID)
		if err == nil && len(roles) > 0 {
			return true, nil
		}
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return false, err
		}
	}
	user, err := m.byID.FindByID(ctx, userID)
	if err != nil || user == nil {
		return false, nil
	}
	return user.CompanyId != nil && strings.TrimSpace(*user.CompanyId) == tenantID, nil
}

// recoveryMetrics counts the recovery outcomes that stay out of the audit
// trail (closed flow/outcome labels only; never an address or user).
type recoveryMetrics struct{ events *prometheus.CounterVec }

func newRecoveryMetrics(registerer prometheus.Registerer) recoveryMetrics {
	events := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "tikti_account_recovery_events_total",
		Help: "Account recovery outcomes kept out of the audit trail, by closed flow and outcome.",
	}, []string{"flow", "outcome"})
	if err := registerer.Register(events); err != nil {
		if existing, ok := err.(prometheus.AlreadyRegisteredError); ok {
			if value, cast := existing.ExistingCollector.(*prometheus.CounterVec); cast {
				events = value
			}
		}
	}
	return recoveryMetrics{events: events}
}

func (m recoveryMetrics) Count(flow, outcome string) { m.events.WithLabelValues(flow, outcome).Inc() }

// lazyEmailObserver forwards e-mail changes to the verification store once
// account recovery exists (UserService is built before the IAM features).
type lazyEmailObserver struct{ target services.EmailChangeObserver }

func (o *lazyEmailObserver) EmailChanged(ctx context.Context, userID string) {
	if o != nil && o.target != nil {
		o.target.EmailChanged(ctx, userID)
	}
}

// sessionTerminator ends every registered session (IAM-04).
type sessionTerminator struct{ sessions *session.Service }

func (t sessionTerminator) EndAllSessions(ctx context.Context, userID, actor string) error {
	_, err := t.sessions.RevokeOthers(ctx, userID, "", actor)
	return err
}

func setupAccountRecovery(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	codes, ok := deps.users.(services.AccountCodes)
	if !ok || deps.userByID == nil || deps.redis == nil || deps.limiter == nil {
		return errors.New("account codes, user repository, redis and rate limiter are required")
	}
	publisher := deps.notifications
	if publisher == nil {
		var err error
		if publisher, err = newNotificationPublisher(cfg); err != nil {
			return err
		}
	}
	if publisher == nil {
		return errors.New("a notification publisher is required")
	}
	verifications := recovery.NewRedisVerificationStore(deps.redis)
	if deps.emailObserver != nil {
		deps.emailObserver.target = verifications
	}
	recoveryDeps := recovery.Dependencies{
		Accounts: codes, Principals: idTokenPrincipals{cfg: cfg, users: deps.users, byID: deps.userByID},
		Membership: directoryMembership{directory: deps.directory, byID: deps.userByID},
		Publisher:  publisher, Verifications: verifications,
		Limiter: deps.limiter, Audit: deps.audit, Metrics: newRecoveryMetrics(prometheus.DefaultRegisterer),
		Background: deps.background,
	}
	if deps.sessions != nil {
		recoveryDeps.Sessions = sessionTerminator{sessions: deps.sessions}
	}
	if deps.credentialGuard != nil {
		recoveryDeps.Lockout = deps.credentialGuard
	}
	if cfg.IAM.OIDC.Enabled {
		// A recovered account loses the identities linked to it (IAM-11).
		recoveryDeps.Revoker = federatedLinkRevoker{store: oidc.NewRedisStore(deps.redis), audit: deps.audit}
	}
	svc, err := recovery.NewService(recoveryDeps, recovery.Policy{
		ResetURL: cfg.IAM.AccountRecovery.ResetURL, VerifyEmailURL: cfg.IAM.AccountRecovery.VerifyEmailURL,
		RequestsPerEmail: 3, RequestsPerIP: 20, ConfirmsPerIP: 20, AdminRequestsPerTarget: 3, AdminRequestsPerActor: 60,
		Window: 15 * time.Minute,
	})
	if err != nil {
		return err
	}
	if deps.recoveryReady != nil {
		deps.recoveryReady(svc)
	}
	handler := recovery.NewHandler(svc, deps.clientIP, controllers.CurrentAdminSubject)
	handler.Register(engine.Group("/v1/accounts"))
	engine.POST("/v1/admin/tenants/:tenantId/users/:userId/password-reset",
		installationAPIKey(cfg),
		controllers.RequireCurrentAdminToken(deps.users, cfg),
		controllers.RequireTenantIdentityAuthority(cfg, true),
		handler.AdminReset,
	)
	return nil
}

func credentialGuardOf(features *credentialFeatures) *credential.Guard {
	if features == nil {
		return nil
	}
	return features.guard
}
