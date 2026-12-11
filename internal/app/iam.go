package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/aigateway"
	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/httpidentity"
	"github.com/osvaldoandrade/tikti/internal/iam/apikey"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/credential"
	"github.com/osvaldoandrade/tikti/internal/iam/keyring"
	"github.com/osvaldoandrade/tikti/internal/iam/mfa"
	"github.com/osvaldoandrade/tikti/internal/iam/refresh"
	"github.com/osvaldoandrade/tikti/internal/iam/scim"
	"github.com/osvaldoandrade/tikti/internal/iam/session"
	"github.com/osvaldoandrade/tikti/internal/managedlogs"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// iamDependencies are the shared collaborators IAM features may use. The
// composition root is the only place that knows concrete types (DIP).
type iamDependencies struct {
	redis      redis.UniversalClient
	userRepo   repository.UserRepository
	userByID   repository.UserIDRepository
	mfaGate    *lazyMFAGate
	clients    services.ClientService
	users      services.UserService
	limiter    repository.AuthenticationAttemptLimiter
	audit      audit.Sink
	auditChain *audit.RedisChainSink
	sessions   *session.Service
	refresh    *refresh.Service
	clientIP   func(*gin.Context) string
}

// newRefreshService returns the refresh-token service when enabled. The
// session issuer is bound after UserService exists.
func newRefreshService(cfg *config.Config, client redis.UniversalClient, sessions *session.Service, sink audit.Sink) (*refresh.Service, error) {
	if cfg == nil || !cfg.IAM.RefreshTokens.Enabled {
		return nil, nil
	}
	var revoker refresh.SessionRevoker
	if sessions != nil {
		revoker = sessions
	}
	return refresh.NewService(refresh.NewRedisStore(client), revoker, sink, refresh.Policy{
		AbsoluteLifetime: time.Duration(cfg.IAM.RefreshTokens.AbsoluteLifetimeHours) * time.Hour,
		IdleTimeout:      time.Duration(cfg.IAM.RefreshTokens.IdleTimeoutHours) * time.Hour,
	})
}

// refreshOptions returns the UserService options for refresh tokens.
func refreshOptions(cfg *config.Config, svc *refresh.Service) []services.UserServiceOption {
	if svc == nil {
		return []services.UserServiceOption{services.WithRefreshTokens(nil)}
	}
	r := cfg.IAM.RefreshTokens
	return []services.UserServiceOption{
		services.WithRefreshTokens(svc),
		services.WithTokenLifetimes(time.Duration(r.IDTokenTTLSeconds)*time.Second, time.Duration(r.AccessTokenMaxTTLSeconds)*time.Second),
	}
}

func setupRefresh(engine *gin.Engine, deps iamDependencies) error {
	issuer, ok := deps.users.(refresh.SessionIssuer)
	if !ok {
		return errors.New("token authority cannot issue refreshed sessions")
	}
	deps.refresh.BindSessionIssuer(issuer)
	refresh.NewHandler(deps.refresh).Register(engine.Group("/v1/accounts"))
	return nil
}

// newSessionService returns the session registry when enabled.
func newSessionService(cfg *config.Config, client redis.UniversalClient, sink audit.Sink) (*session.Service, error) {
	if cfg == nil || !cfg.IAM.Sessions.Enabled {
		return nil, nil
	}
	return session.NewService(session.NewRedisStore(client), sink, cfg.IAM.Sessions.MaxSessionsPerUser)
}

// sessionRegistryOption avoids a typed-nil registry in the service.
func sessionRegistryOption(cfg *config.Config, svc *session.Service) services.UserServiceOption {
	if svc == nil {
		return services.WithSessionRegistry(nil, false)
	}
	return services.WithSessionRegistry(svc, cfg.IAM.Sessions.RequireSessionID)
}

func setupSessions(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	if deps.users == nil {
		return errors.New("token authority is required")
	}
	principal := func(ctx context.Context, idToken string) (session.Principal, error) {
		claims, err := deps.users.ValidateIDToken(ctx, idToken, cfg.IssuerBaseURL, cfg.DefaultAudience)
		if err != nil {
			return session.Principal{}, err
		}
		subject, _ := claims["sub"].(string)
		sid, _ := claims["sid"].(string)
		return session.Principal{UserID: subject, SessionID: sid}, nil
	}
	handler := session.NewHandler(deps.sessions, principal, controllers.CurrentAdminSubject)
	handler.RegisterSelfService(engine.Group("/v1/accounts"))
	admin := []gin.HandlerFunc{installationAPIKey(cfg), controllers.RequireCurrentAdminToken(deps.users, cfg)}
	engine.GET("/v1/admin/identity/users/:userId/sessions", append(admin, controllers.RequirePlatformTenantAdmin(cfg), handler.AdminList)...)
	engine.DELETE("/v1/admin/identity/users/:userId/sessions/:sessionId", append(admin, controllers.RequirePlatformTenantAdmin(cfg), handler.AdminRevoke)...)
	engine.POST("/v1/admin/tenants/:tenantId/users/:userId/sessions/revoke", append(admin, controllers.RequireTenantIdentityAuthority(cfg, true), handler.TenantRevoke)...)
	return nil
}

// newAuditSink returns the process-wide audit sink and, when the chained
// trail is enabled, the chain used by the read API.
func newAuditSink(cfg *config.Config, client *redis.Client) (audit.Sink, *audit.RedisChainSink) {
	if cfg == nil || !cfg.IAM.Audit.Enabled || client == nil {
		return audit.LogSink{}, nil
	}
	chain := audit.NewRedisChainSink(client, cfg.IAM.Audit.MaxEvents)
	if cfg.IAM.Audit.LogSinkEnabled() {
		return audit.Tee(chain, audit.LogSink{}), chain
	}
	return chain, chain
}

// ginClientIP resolves the canonical client address behind trusted proxies.
func ginClientIP(cfg *config.Config) func(*gin.Context) string {
	resolver, err := httpidentity.NewClientIPResolver(cfg.HTTP.TrustedProxyCIDRs)
	if err != nil {
		return func(*gin.Context) string { return "unknown" }
	}
	return func(c *gin.Context) string { return resolver.Resolve(c.Request) }
}

func setupAuditRoutes(engine *gin.Engine, cfg *config.Config, deps iamDependencies) {
	handler := audit.NewHandler(deps.auditChain)
	admin := []gin.HandlerFunc{installationAPIKey(cfg), controllers.RequireCurrentAdminToken(deps.users, cfg)}
	engine.GET("/v1/admin/tenants/:tenantId/audit-events", append(admin, controllers.RequireTenantIdentityAuthority(cfg, false), handler.Tenant)...)
	engine.GET("/v1/admin/audit-events", append(admin, controllers.RequirePlatformTenantAdmin(cfg), handler.All)...)
	engine.GET("/v1/admin/audit-events/verify", append(admin, controllers.RequirePlatformTenantAdmin(cfg), handler.Verify)...)
}

// setupIAMFeatures wires every enabled IAM roadmap feature (docs/iam).
func setupIAMFeatures(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	if deps.audit == nil {
		deps.audit = audit.LogSink{}
	}
	if deps.clientIP == nil {
		resolver, err := httpidentity.NewClientIPResolver(cfg.HTTP.TrustedProxyCIDRs)
		if err != nil {
			return err
		}
		deps.clientIP = func(c *gin.Context) string { return resolver.Resolve(c.Request) }
	}
	if deps.auditChain != nil {
		if deps.users == nil {
			return errors.New("iam audit: token authority is required")
		}
		setupAuditRoutes(engine, cfg, deps)
	}
	if deps.sessions != nil {
		if err := setupSessions(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam sessions: %w", err)
		}
	}
	if deps.refresh != nil {
		if err := setupRefresh(engine, deps); err != nil {
			return fmt.Errorf("iam refresh tokens: %w", err)
		}
	}
	if cfg.IAM.SCIM.Enabled {
		if err := setupSCIM(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam scim: %w", err)
		}
	}
	if cfg.IAM.APIKeys.Enabled {
		if err := setupAPIKeys(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam api keys: %w", err)
		}
	}
	if cfg.IAM.MFA.Enabled {
		if err := setupMFA(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam mfa: %w", err)
		}
	}
	return nil
}

// lazyMFAGate breaks the construction cycle between UserService (which
// consults the gate) and the MFA service (which issues sessions through
// UserService). Until bound it fails closed.
type lazyMFAGate struct{ target services.MFAGate }

func (g *lazyMFAGate) BeginSignIn(ctx context.Context, user *domain.User) (*domain.MFAChallengeError, error) {
	if g == nil || g.target == nil {
		return nil, errors.New("mfa gate is not bound")
	}
	return g.target.BeginSignIn(ctx, user)
}

// mfaGateOption returns the UserService option for an enabled MFA feature.
func mfaGateOption(cfg *config.Config, gate *lazyMFAGate) services.UserServiceOption {
	if cfg == nil || !cfg.IAM.MFA.Enabled || gate == nil {
		return services.WithMFAGate(nil)
	}
	return services.WithMFAGate(gate)
}

type mfaUserDirectory struct {
	byID  repository.UserIDRepository
	users services.UserService
}

func (d mfaUserDirectory) FindByID(ctx context.Context, id string) (*domain.User, error) {
	return d.byID.FindByID(ctx, id)
}

func (d mfaUserDirectory) RevokeIDTokenSubject(ctx context.Context, id string) error {
	revoker, ok := d.users.(interface {
		RevokeIDTokenSubject(context.Context, string) error
	})
	if !ok {
		return errors.New("session revocation is unavailable")
	}
	return revoker.RevokeIDTokenSubject(ctx, id)
}

func setupMFA(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	issuer, ok := deps.users.(mfa.SessionIssuer)
	if !ok || deps.userByID == nil || deps.redis == nil || deps.mfaGate == nil {
		return errors.New("session issuer, user directory, redis and gate are required")
	}
	master := cfg.IAM.MFA.EncryptionKey
	if cfg.IAM.MFA.EncryptionKeyFile != "" {
		var err error
		if master, err = keyring.ReadKeyFile(cfg.IAM.MFA.EncryptionKeyFile); err != nil {
			return err
		}
	}
	sealer, err := mfa.NewSealer([]byte(master), rand.Reader)
	if err != nil {
		return err
	}
	directory := mfaUserDirectory{byID: deps.userByID, users: deps.users}
	svc, err := mfa.NewService(
		mfa.NewRedisStore(deps.redis), mfa.NewRedisChallengeStore(deps.redis), sealer,
		issuer, directory, deps.limiter, deps.audit,
		mfa.Policy{Issuer: cfg.IAM.MFA.Issuer, RequiredForAdmins: cfg.IAM.MFA.RequiredForAdmins, ChallengeTTL: time.Duration(cfg.IAM.MFA.ChallengeTTLSeconds) * time.Second},
	)
	if err != nil {
		return err
	}
	deps.mfaGate.target = svc
	resolveUser := func(ctx context.Context, idToken string) (*domain.User, error) {
		claims, err := deps.users.ValidateIDToken(ctx, idToken, cfg.IssuerBaseURL, cfg.DefaultAudience)
		if err != nil {
			return nil, err
		}
		subject, _ := claims["sub"].(string)
		user, err := deps.userByID.FindByID(ctx, subject)
		if err != nil || user == nil || user.Status != domain.UserStatusActive {
			return nil, domain.ErrInvalidToken
		}
		return user, nil
	}
	handler := mfa.NewHandler(svc, resolveUser, controllers.CurrentAdminSubject)
	handler.Register(engine.Group("/v1/accounts"))
	engine.POST("/v1/admin/identity/users/:userId/mfa/reset",
		installationAPIKey(cfg),
		controllers.RequireCurrentAdminToken(deps.users, cfg),
		controllers.RequirePlatformTenantAdmin(cfg),
		handler.Reset,
	)
	return nil
}

func setupAPIKeys(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	if deps.clients == nil || deps.users == nil || deps.redis == nil {
		return errors.New("client catalog, token authority and redis are required")
	}
	key, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return err
	}
	keys := cfg.IAM.APIKeys
	svc, err := apikey.NewService(
		apikey.NewRedisRepository(deps.redis),
		clientAudienceCatalog{clients: deps.clients},
		apikey.RS256Signer{Issuer: cfg.IssuerBaseURL, KeyID: cfg.JwksKeyID, Key: key},
		deps.limiter,
		deps.audit,
		apikey.Policy{
			AccessTokenTTL:   time.Duration(keys.AccessTokenTTLSeconds) * time.Second,
			MaxLifetime:      time.Duration(keys.MaxKeyLifetimeDays) * 24 * time.Hour,
			MaxKeysPerTenant: keys.MaxKeysPerTenant,
			RateRequests:     keys.RateLimit.Requests,
			RateWindow:       time.Duration(keys.RateLimit.WindowSeconds) * time.Second,
			ReservedAudience: reservedPartnerAudience(cfg),
			ReservedScope:    reservedPartnerScope,
		},
	)
	if err != nil {
		return err
	}
	handler := apikey.NewHandler(svc, controllers.CurrentAdminSubject, deps.clientIP)
	admin := engine.Group("/v1/admin/tenants/:tenantId/api-keys",
		installationAPIKey(cfg),
		controllers.RequireCurrentAdminToken(deps.users, cfg),
	)
	read := controllers.RequireTenantIdentityAuthority(cfg, false)
	write := controllers.RequireTenantIdentityAuthority(cfg, true)
	admin.POST("", write, handler.Create)
	admin.GET("", read, handler.List)
	admin.GET("/:keyId", read, handler.Get)
	admin.POST("/:keyId/rotate", write, handler.Rotate)
	admin.DELETE("/:keyId", write, handler.Revoke)
	engine.POST("/v1/oauth2/token", handler.Token)
	return nil
}

// clientAudienceCatalog adapts the tenant client registry to the use-case port.
type clientAudienceCatalog struct{ clients services.ClientService }

func (c clientAudienceCatalog) Audience(ctx context.Context, tenantID, id string) (*apikey.Audience, error) {
	client, err := c.clients.GetClient(ctx, tenantID, id)
	if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrInvalidTenant) || (err == nil && client == nil) {
		return nil, apikey.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &apikey.Audience{
		ID:                client.Id,
		Active:            client.Status == domain.ClientStatusActive,
		Managed:           client.ManagedBy != "",
		AllowedGrantTypes: client.AllowedGrantTypes,
		ScopeCeiling:      client.DefaultScopes,
	}, nil
}

// reservedPartnerAudience lists audiences whose tokens carry Tikti or platform
// authority. Partner keys must never mint tokens for them.
func reservedPartnerAudience(cfg *config.Config) func(string) bool {
	exact := map[string]struct{}{
		strings.ToLower(cfg.DefaultAudience):              {},
		strings.ToLower(domain.CodeAdminAudienceClientID): {},
		strings.ToLower(domain.AIGatewayAudienceClientID): {},
		strings.ToLower(managedlogs.StoreAudience):        {},
		"codeq-worker": {},
		strings.ToLower(cfg.WorkloadIdentity.Audience): {},
	}
	return func(audience string) bool {
		normalized := strings.ToLower(strings.TrimSpace(audience))
		if _, reserved := exact[normalized]; reserved || aigateway.ReservedAudience(audience) {
			return true
		}
		for _, prefix := range []string{"trino:", "tikti", "code-admin"} {
			if strings.HasPrefix(normalized, prefix) {
				return true
			}
		}
		return false
	}
}

// reservedPartnerScope rejects namespaces that confer Tikti or platform
// administration.
func reservedPartnerScope(scope string) bool {
	normalized := strings.ToLower(scope)
	for _, prefix := range []string{"code-admin:", "tikti:", "platform:", "trino:"} {
		if strings.HasPrefix(normalized, prefix) {
			return true
		}
	}
	return false
}

// installationAPIKey guards routes with the installation API key. With key
// rotation enabled every live previous key is accepted until its notAfter.
func installationAPIKey(cfg *config.Config) gin.HandlerFunc {
	ring, err := keyring.ForConfig(cfg)
	if err != nil {
		// NewApplication validates the keyring first; fail closed regardless.
		return utils.RequiredAPIKeyHeaderSet(func() []string { return nil })
	}
	if ring == nil {
		return utils.RequiredApiKeyHeader(cfg.ApiKey)
	}
	return utils.RequiredAPIKeyHeaderSet(ring.AcceptedAPIKeys)
}

// credentialFeatures holds the lockout guard and password policy.
type credentialFeatures struct {
	guard  *credential.Guard
	policy *credential.Policy
}

// newCredentialFeatures builds lockout and policy when enabled.
func newCredentialFeatures(cfg *config.Config, client redis.UniversalClient, sink audit.Sink) (*credentialFeatures, error) {
	if cfg == nil || !cfg.IAM.Credentials.Enabled {
		return nil, nil
	}
	c := cfg.IAM.Credentials
	guard, err := credential.NewGuard(client, credential.LockoutPolicy{
		Threshold: c.Lockout.Threshold, Base: time.Duration(c.Lockout.BaseSeconds) * time.Second,
		Max: time.Duration(c.Lockout.MaxSeconds) * time.Second, SprayDistinctAccounts: c.Lockout.SprayDistinctAccounts,
		SprayWindow: time.Duration(c.Lockout.SprayWindowSeconds) * time.Second,
	}, sink)
	if err != nil {
		return nil, err
	}
	extra := ""
	if c.PasswordPolicy.BlocklistFile != "" {
		if extra, err = keyring.ReadKeyFile(c.PasswordPolicy.BlocklistFile); err != nil {
			return nil, fmt.Errorf("password blocklist: %w", err)
		}
	}
	options := credential.PolicyOptions{
		MinLength: c.PasswordPolicy.MinLength, HistorySize: c.PasswordPolicy.History(),
		Blocklist: credential.NewBlocklist(extra), History: credential.NewRedisHistory(client), Audit: sink,
	}
	if c.PasswordPolicy.BreachCheck.Enabled {
		checker, err := credential.NewRangeBreachChecker(c.PasswordPolicy.BreachCheck.RangeURL, time.Duration(c.PasswordPolicy.BreachCheck.TimeoutMs)*time.Millisecond)
		if err != nil {
			return nil, err
		}
		options.Breach, options.FailClosed = checker, c.PasswordPolicy.BreachCheck.FailClosed
	}
	return &credentialFeatures{guard: guard, policy: credential.NewPolicy(options)}, nil
}

// credentialUserOptions returns UserService options (typed-nil safe).
func credentialUserOptions(features *credentialFeatures) []services.UserServiceOption {
	if features == nil {
		return []services.UserServiceOption{services.WithCredentialGuard(nil), services.WithPasswordPolicy(nil)}
	}
	return []services.UserServiceOption{services.WithCredentialGuard(features.guard), services.WithPasswordPolicy(features.policy)}
}

// credentialDirectoryOption returns the directory policy option.
func credentialDirectoryOption(features *credentialFeatures) services.IdentityDirectoryServiceOption {
	if features == nil {
		return services.WithDirectoryPasswordPolicy(nil)
	}
	return services.WithDirectoryPasswordPolicy(features.policy)
}

// scimDirectory provisions SCIM users as tenant-local SAML principals.
type scimDirectory struct {
	users repository.UserRepository
	byID  repository.UserIDRepository
}

func (d scimDirectory) Provision(ctx context.Context, tenantID, userName, email string, roles []string) (string, error) {
	user, _, err := d.users.UpsertFromSAML(ctx, tenantID, userName, email, "", roles, domain.MergeStrategyExternalSubject)
	if err != nil {
		return "", err
	}
	return user.Id, nil
}

// SetActive suspends (bumping tokenVersion so every credential dies) or
// re-activates a principal. Only tenant-local SAML principals of tenantID
// are ever touched.
func (d scimDirectory) SetActive(ctx context.Context, tenantID, userID string, active bool) error {
	for range 8 {
		user, err := d.byID.FindByID(ctx, userID)
		if err != nil || user == nil {
			return domain.ErrNotFound
		}
		if user.AuthSource != domain.AuthSourceSAML || user.CompanyId == nil || *user.CompanyId != tenantID {
			return domain.ErrDirectoryInvariant
		}
		target := domain.UserStatusSuspended
		if active {
			target = domain.UserStatusActive
		}
		if user.Status == target {
			return nil
		}
		user.Status = target
		if !active {
			user.TokenVersion++
		}
		err = d.users.UpdateUser(ctx, user)
		if errors.Is(err, domain.ErrVersionConflict) {
			continue
		}
		return err
	}
	return domain.ErrVersionConflict
}

func setupSCIM(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	byID, ok := deps.userRepo.(repository.UserIDRepository)
	if deps.userRepo == nil || !ok || deps.redis == nil || deps.users == nil {
		return errors.New("user repository, redis and token authority are required")
	}
	svc, err := scim.NewService(scim.NewRedisStore(deps.redis), scimDirectory{users: deps.userRepo, byID: byID}, deps.audit, cfg.IssuerBaseURL, cfg.IAM.SCIM.MaxPageSize)
	if err != nil {
		return err
	}
	handler := scim.NewHandler(svc, controllers.CurrentAdminSubject)
	handler.Register(engine.Group("/scim/v2/:tenantId"))
	admin := []gin.HandlerFunc{installationAPIKey(cfg), controllers.RequireCurrentAdminToken(deps.users, cfg), controllers.RequireTenantIdentityAuthority(cfg, true)}
	engine.POST("/v1/admin/tenants/:tenantId/scim/token", append(admin, handler.IssueToken)...)
	engine.DELETE("/v1/admin/tenants/:tenantId/scim/token", append(admin, handler.RevokeToken)...)
	return nil
}
