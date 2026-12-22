package app

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/aigateway"
	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/httpidentity"
	"github.com/osvaldoandrade/tikti/internal/iam/apikey"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/credential"
	"github.com/osvaldoandrade/tikti/internal/iam/introspect"
	"github.com/osvaldoandrade/tikti/internal/iam/jit"
	"github.com/osvaldoandrade/tikti/internal/iam/keyring"
	"github.com/osvaldoandrade/tikti/internal/iam/mfa"
	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/iam/oidc"
	"github.com/osvaldoandrade/tikti/internal/iam/recovery"
	"github.com/osvaldoandrade/tikti/internal/iam/refresh"
	"github.com/osvaldoandrade/tikti/internal/iam/review"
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
	// credentialGuard clears lockout after a password reset (optional).
	credentialGuard *credential.Guard
	// notifications overrides the configured publisher (tests only).
	notifications notify.Publisher
	// tenants answers tenant status for federation (optional).
	tenants repository.TenantRepository
	// recoveryReady receives the recovery service (tests only: Drain).
	recoveryReady func(*recovery.Service)
	// emailObserver is bound to the verification store by account recovery.
	emailObserver *lazyEmailObserver
	// oidcHTTP overrides the SSRF-safe client (tests only).
	oidcHTTP     *http.Client
	oidcPresets  map[string]oidc.Preset
	oidcInsecure bool
	directory    services.IdentityDirectoryService
	// background is the lifetime context for background workers.
	background context.Context
	clientIP   func(*gin.Context) string
}

// newRefreshService returns the refresh-token service when interactive
// refresh tokens are enabled or a workload account broker client opted into
// bound families. The session issuer is bound after UserService exists.
func newRefreshService(cfg *config.Config, client redis.UniversalClient, sessions *session.Service, sink audit.Sink) (*refresh.Service, error) {
	if cfg == nil || !cfg.IAM.RefreshTokens.Enabled && !cfg.WorkloadAccountBFF.RefreshTokensRequested() {
		return nil, nil
	}
	var revoker refresh.SessionRevoker
	if sessions != nil {
		revoker = sessions
	}
	return refresh.NewService(refresh.NewRedisStore(client), revoker, sink, refresh.Policy{
		AbsoluteLifetime: time.Duration(cfg.IAM.RefreshTokens.AbsoluteLifetimeHours) * time.Hour,
		IdleTimeout:      time.Duration(cfg.IAM.RefreshTokens.IdleTimeoutHours) * time.Hour,
	}, refresh.WithSuccessorKeySource(func() [][]byte { return refreshSuccessorKeys(cfg) }))
}

// refreshSuccessorKeys derives the bound-family successor keys: from the
// active jwtSecret first, then from each previous one still accepted by the
// key rotation (docs/iam/01), so a retry served by a replica on the other
// secret during a rotation is recognized. It is read on every refresh, so a
// previous secret stops counting at its notAfter.
func refreshSuccessorKeys(cfg *config.Config) [][]byte {
	secrets := [][]byte{[]byte(cfg.JwtSecret)}
	if ring, err := keyring.ForConfig(cfg); err == nil && ring != nil {
		secrets = ring.HMACSecrets()
	}
	keys := make([][]byte, 0, len(secrets))
	for _, secret := range secrets {
		if key := refreshSuccessorKey(string(secret)); key != nil {
			keys = append(keys, key)
		}
	}
	return keys
}

// refreshSuccessorKey derives the key of bound-family successors from the
// server secret, separated from its token-signing use by a fixed label.
func refreshSuccessorKey(secret string) []byte {
	if secret == "" {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("tikti/refresh/successor-key/v1"))
	return mac.Sum(nil)
}

// refreshOptions returns the UserService options for refresh tokens. Bound
// families serve broker clients that opted in; interactive sign-ins receive
// refresh tokens (and the shorter lifetimes) only with iam.refreshTokens.
func refreshOptions(cfg *config.Config, svc *refresh.Service) []services.UserServiceOption {
	if svc == nil {
		return []services.UserServiceOption{services.WithRefreshTokens(nil)}
	}
	options := []services.UserServiceOption{services.WithBoundRefreshTokens(svc)}
	if !cfg.IAM.RefreshTokens.Enabled {
		return append(options, services.WithRefreshTokens(nil))
	}
	r := cfg.IAM.RefreshTokens
	return append(options,
		services.WithRefreshTokens(svc),
		services.WithTokenLifetimes(time.Duration(r.IDTokenTTLSeconds)*time.Second, time.Duration(r.AccessTokenMaxTTLSeconds)*time.Second),
	)
}

func setupRefresh(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	issuer, ok := deps.users.(refresh.SessionIssuer)
	if !ok {
		return errors.New("token authority cannot issue refreshed sessions")
	}
	deps.refresh.BindSessionIssuer(issuer)
	if cfg.IAM.RefreshTokens.Enabled {
		// Broker-only families rotate through the broker; the public
		// endpoints exist only when interactive refresh tokens are on.
		refresh.NewHandler(deps.refresh).Register(engine.Group("/v1/accounts"))
	}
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
		if err := setupRefresh(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam refresh tokens: %w", err)
		}
	}
	if cfg.IAM.SCIM.Enabled {
		if err := setupSCIM(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam scim: %w", err)
		}
	}
	if cfg.IAM.JIT.Enabled || cfg.IAM.AccessReviews.Enabled {
		if err := setupAccessGovernance(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam access governance: %w", err)
		}
	}
	var partnerKeys *apikey.Service
	if cfg.IAM.APIKeys.Enabled {
		var err error
		if partnerKeys, err = setupAPIKeys(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam api keys: %w", err)
		}
	}
	if cfg.IAM.OIDC.Enabled {
		if err := setupOIDC(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam oidc: %w", err)
		}
	}
	if cfg.IAM.Introspection.Enabled || cfg.IAM.APIKeys.Enabled || cfg.IAM.OIDC.Enabled {
		if err := setupDiscoveryAndIntrospection(engine, cfg, deps, partnerKeys); err != nil {
			return fmt.Errorf("iam introspection: %w", err)
		}
	}
	if cfg.IAM.MFA.Enabled {
		if err := setupMFA(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam mfa: %w", err)
		}
	}
	if cfg.IAM.AccountRecovery.Enabled {
		if err := setupAccountRecovery(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam account recovery: %w", err)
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

// BeginSignInAfter starts the second factor after a non-password first
// factor, so the resulting session's amr names that factor.
func (g *lazyMFAGate) BeginSignInAfter(ctx context.Context, user *domain.User, firstFactor []string) (*domain.MFAChallengeError, error) {
	if g == nil || g.target == nil {
		return nil, errors.New("mfa gate is not bound")
	}
	after, ok := g.target.(interface {
		BeginSignInAfter(context.Context, *domain.User, []string) (*domain.MFAChallengeError, error)
	})
	if !ok {
		return nil, errors.New("mfa gate cannot record the first factor")
	}
	return after.BeginSignInAfter(ctx, user, firstFactor)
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
	var options []mfa.Option
	if w := cfg.IAM.MFA.WebAuthn; w.Enabled {
		option, err := mfa.WithWebAuthn(mfa.WebAuthnConfig{RPID: w.RPID, RPDisplayName: w.RPDisplayName, Origins: w.Origins}, mfa.NewRedisCeremonyStore(deps.redis))
		if err != nil {
			return err
		}
		options = append(options, option)
	}
	svc, err := mfa.NewService(
		mfa.NewRedisStore(deps.redis), mfa.NewRedisChallengeStore(deps.redis), sealer,
		issuer, directory, deps.limiter, deps.audit,
		mfa.Policy{Issuer: cfg.IAM.MFA.Issuer, RequiredForAdmins: cfg.IAM.MFA.RequiredForAdmins, ChallengeTTL: time.Duration(cfg.IAM.MFA.ChallengeTTLSeconds) * time.Second},
		options...,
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

func setupAPIKeys(engine *gin.Engine, cfg *config.Config, deps iamDependencies) (*apikey.Service, error) {
	if deps.clients == nil || deps.users == nil || deps.redis == nil {
		return nil, errors.New("client catalog, token authority and redis are required")
	}
	key, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return nil, err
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
		return nil, err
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
	return svc, nil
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
	rehash bool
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
	return &credentialFeatures{guard: guard, policy: credential.NewPolicy(options), rehash: c.PasswordPolicy.RehashToArgon2id}, nil
}

// credentialUserOptions returns UserService options (typed-nil safe).
func credentialUserOptions(features *credentialFeatures) []services.UserServiceOption {
	if features == nil {
		return []services.UserServiceOption{services.WithCredentialGuard(nil), services.WithPasswordPolicy(nil)}
	}
	options := []services.UserServiceOption{services.WithCredentialGuard(features.guard), services.WithPasswordPolicy(features.policy)}
	if features.rehash {
		options = append(options, services.WithPasswordUpgrader(credential.Argon2idUpgrader{}))
	}
	return options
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

// federatedProvisioner adapts the SAML principal store for OIDC principals.
type federatedProvisioner struct{ users repository.UserRepository }

// FindFederated implements oidc.FederatedLookup (signup=existing, linking).
func (p federatedProvisioner) FindFederated(ctx context.Context, tenantID, subject string) (*domain.User, error) {
	lookup, ok := p.users.(repository.ExternalSubjectRepository)
	if !ok {
		return nil, errors.New("federated lookup unavailable")
	}
	return lookup.FindByExternalSubject(ctx, tenantID, subject)
}

func (p federatedProvisioner) ProvisionFederated(ctx context.Context, tenantID, subject, email, name string) (*domain.User, error) {
	user, _, err := p.users.UpsertFromSAML(ctx, tenantID, subject, email, name, nil, domain.MergeStrategyExternalSubject)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func setupOIDC(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	issuer, ok := deps.users.(oidc.SessionIssuer)
	if !ok || deps.userRepo == nil || deps.redis == nil {
		return errors.New("session issuer, user repository and redis are required")
	}
	key := cfg.IAM.OIDC.EncryptionKey
	if cfg.IAM.OIDC.EncryptionKeyFile != "" {
		var err error
		if key, err = keyring.ReadKeyFile(cfg.IAM.OIDC.EncryptionKeyFile); err != nil {
			return err
		}
	}
	client := deps.oidcHTTP
	if client == nil {
		client = oidc.NewSafeHTTPClient(false)
	}
	svc, err := oidc.NewService(
		oidc.NewRedisStore(deps.redis), oidc.NewProviderClient(client, deps.oidcInsecure),
		federatedProvisioner{users: deps.userRepo}, issuer, deps.audit,
		oidc.Options{BaseURL: cfg.IssuerBaseURL, EncryptionKey: []byte(key), AllowedReturnOrigins: cfg.IAM.OIDC.AllowedReturnOrigins, ClockSkew: time.Duration(cfg.IAM.OIDC.ClockSkewSeconds) * time.Second, Presets: deps.oidcPresets},
	)
	if err != nil {
		return err
	}
	guards := oidc.GuardDeps{}
	if deps.limiter != nil {
		guards.Limiter = deps.limiter
	}
	if deps.tenants != nil {
		guards.Tenants = activeTenants{tenants: deps.tenants}
	}
	svc.EnableGuards(guards)
	handler := oidc.NewHandler(svc, oidc.CookieOptions{Name: cfg.IAM.OIDC.CookieName, Domain: cfg.IAM.OIDC.CookieDomain}, controllers.CurrentAdminSubject, deps.clientIP)
	tenantPath := canonicalTenantParam()
	engine.GET("/oidc/:tenantId/login", tenantPath, handler.Login)
	engine.GET("/oidc/:tenantId/callback", tenantPath, handler.Callback)
	engine.GET("/federation/:tenantId/:provider/login", tenantPath, handler.ProviderLogin)
	engine.GET("/federation/:tenantId/:provider/callback", tenantPath, handler.ProviderCallback)
	if err := enableFederatedAccounts(svc, cfg, deps); err != nil {
		return err
	}
	handler.RegisterAccounts(engine.Group("/v1/accounts"))
	admin := []gin.HandlerFunc{installationAPIKey(cfg), controllers.RequireCurrentAdminToken(deps.users, cfg)}
	engine.GET("/v1/admin/tenants/:tenantId/identity-providers", append(admin, controllers.RequireTenantIdentityAuthority(cfg, false), handler.List)...)
	engine.GET("/v1/admin/tenants/:tenantId/identity-providers/:provider", append(admin, controllers.RequireTenantIdentityAuthority(cfg, false), handler.Get)...)
	engine.PUT("/v1/admin/tenants/:tenantId/identity-providers/:provider", append(admin, controllers.RequireTenantIdentityAuthority(cfg, true), handler.Put)...)
	engine.DELETE("/v1/admin/tenants/:tenantId/identity-providers/:provider", append(admin, controllers.RequireTenantIdentityAuthority(cfg, true), handler.Delete)...)
	engine.GET("/v1/admin/tenants/:tenantId/oidc/idp", append(admin, controllers.RequireTenantIdentityAuthority(cfg, false), handler.Get)...)
	engine.PUT("/v1/admin/tenants/:tenantId/oidc/idp", append(admin, controllers.RequireTenantIdentityAuthority(cfg, true), handler.Put)...)
	engine.DELETE("/v1/admin/tenants/:tenantId/oidc/idp", append(admin, controllers.RequireTenantIdentityAuthority(cfg, true), handler.Delete)...)
	return nil
}

// clientSecretAuthenticator verifies tenant client secrets (bcrypt).
type clientSecretAuthenticator struct{ clients services.ClientService }

func (a clientSecretAuthenticator) Authenticate(ctx context.Context, tenantID, clientID, secret string) error {
	client, err := a.clients.GetClient(ctx, tenantID, clientID)
	if err != nil || client == nil || client.Status != domain.ClientStatusActive || client.SecretHash == "" || client.ManagedBy != "" {
		// Equalize cost with a real comparison.
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$E0ITma.2mszCHfbNPAFTK.XtwO7m/I6pZzFSnlhYM6wbTc612RWze"), []byte(secret))
		return errors.New("invalid client")
	}
	return bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(secret))
}

func setupDiscoveryAndIntrospection(engine *gin.Engine, cfg *config.Config, deps iamDependencies, partnerKeys *apikey.Service) error {
	discovery := introspect.Discovery(cfg.IssuerBaseURL, introspect.DiscoveryOptions{
		TokenEndpoint: cfg.IAM.APIKeys.Enabled, IntrospectionEndpoint: cfg.IAM.Introspection.Enabled,
	})
	var svc *introspect.Service
	if cfg.IAM.Introspection.Enabled {
		if deps.clients == nil || deps.users == nil {
			return errors.New("client registry and token authority are required")
		}
		verify, err := signatureVerifier(cfg)
		if err != nil {
			return err
		}
		var partners introspect.PartnerKeyStatus
		if partnerKeys != nil {
			partners = partnerKeys
		}
		if svc, err = introspect.NewService(cfg.IssuerBaseURL, clientSecretAuthenticator{clients: deps.clients}, deps.users, verify, partners); err != nil {
			return err
		}
	}
	handler := introspect.NewHandler(svc, discovery)
	engine.GET("/.well-known/openid-configuration", handler.Discovery)
	if svc != nil {
		engine.POST("/v1/oauth2/introspect", handler.Introspect)
	}
	return nil
}

// signatureVerifier verifies RS256 tokens with the keyring when rotation is
// enabled, otherwise with the single installation key.
func signatureVerifier(cfg *config.Config) (introspect.SignatureVerifier, error) {
	ring, err := keyring.ForConfig(cfg)
	if err != nil {
		return nil, err
	}
	if ring != nil {
		return func(token, issuer, audience string) (jwt.MapClaims, error) {
			return ring.VerifyRS256(token, issuer, audience)
		}, nil
	}
	key, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return nil, err
	}
	return func(token, issuer, audience string) (jwt.MapClaims, error) {
		return utils.ValidateRS256(token, &key.PublicKey, issuer, audience)
	}, nil
}

// directoryAssignments adapts direct user assignments for JIT and reviews.
type directoryAssignments struct {
	directory services.IdentityDirectoryService
}

func (d directoryAssignments) etag(assignment *domain.AccessAssignment) string {
	if assignment == nil {
		return ""
	}
	return repository.IdentityETag(assignment.Version)
}

func (d directoryAssignments) current(ctx context.Context, tenantID, userID string) (*domain.AccessAssignment, error) {
	assignment, err := d.directory.GetAssignment(ctx, tenantID, domain.AccessPrincipalUser, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	return assignment, err
}

// AddRole implements jit.Assignments with version CAS and bounded retries.
func (d directoryAssignments) AddRole(ctx context.Context, tenantID, userID, role string) (bool, error) {
	for range 8 {
		assignment, err := d.current(ctx, tenantID, userID)
		if err != nil {
			return false, jit.ErrUnavailable
		}
		roles := []string{}
		if assignment != nil {
			if slices.Contains(assignment.Roles, role) {
				return false, nil
			}
			roles = append(roles, assignment.Roles...)
		}
		_, _, err = d.directory.PutAssignment(ctx, tenantID, domain.AccessPrincipalUser, userID, append(roles, role), d.etag(assignment))
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, domain.ErrVersionConflict):
			continue
		case errors.Is(err, domain.ErrMembershipDependencyNotFound), errors.Is(err, domain.ErrDirectoryInvariant),
			errors.Is(err, domain.ErrNotFound), errors.Is(err, domain.ErrMembershipDependencyInactive), errors.Is(err, domain.ErrInvalidArgument):
			return false, jit.ErrInvalid
		default:
			return false, jit.ErrUnavailable
		}
	}
	return false, jit.ErrUnavailable
}

// RemoveRole implements jit.Assignments.
func (d directoryAssignments) RemoveRole(ctx context.Context, tenantID, userID, role string) error {
	for range 8 {
		assignment, err := d.current(ctx, tenantID, userID)
		if err != nil {
			return jit.ErrUnavailable
		}
		if assignment == nil || !slices.Contains(assignment.Roles, role) {
			return nil
		}
		remaining := slices.DeleteFunc(slices.Clone(assignment.Roles), func(r string) bool { return r == role })
		if len(remaining) == 0 {
			_, err = d.directory.DeleteAssignment(ctx, tenantID, domain.AccessPrincipalUser, userID, d.etag(assignment))
		} else {
			_, _, err = d.directory.PutAssignment(ctx, tenantID, domain.AccessPrincipalUser, userID, remaining, d.etag(assignment))
		}
		if errors.Is(err, domain.ErrVersionConflict) {
			continue
		}
		if err != nil {
			return jit.ErrUnavailable
		}
		return nil
	}
	return jit.ErrUnavailable
}

// List implements review.AssignmentCatalog.
func (d directoryAssignments) List(ctx context.Context, tenantID string) ([]review.Assignment, error) {
	out := []review.Assignment{}
	token := ""
	for range 1000 {
		page, err := d.directory.ListAssignments(ctx, tenantID, token, 200)
		if err != nil {
			return nil, err
		}
		for _, assignment := range page.Assignments {
			out = append(out, review.Assignment{PrincipalType: string(assignment.PrincipalType), PrincipalID: assignment.PrincipalID, Roles: assignment.Roles, Version: assignment.Version})
		}
		if page.NextPageToken == "" {
			return out, nil
		}
		token = page.NextPageToken
	}
	return nil, errors.New("assignment listing did not terminate")
}

// Remove implements review.AssignmentCatalog.
func (d directoryAssignments) Remove(ctx context.Context, tenantID string, assignment review.Assignment) error {
	deleted, err := d.directory.DeleteAssignment(ctx, tenantID, domain.AccessPrincipalType(assignment.PrincipalType), assignment.PrincipalID, repository.IdentityETag(assignment.Version))
	switch {
	case errors.Is(err, domain.ErrVersionConflict), errors.Is(err, domain.ErrNotFound), err == nil && !deleted:
		return review.ErrStale
	case err != nil:
		return err
	}
	return nil
}

func setupAccessGovernance(engine *gin.Engine, cfg *config.Config, deps iamDependencies) error {
	if deps.directory == nil || deps.redis == nil || deps.users == nil {
		return errors.New("identity directory, redis and token authority are required")
	}
	assignments := directoryAssignments{directory: deps.directory}
	base := "/v1/admin/tenants/:tenantId"
	admin := []gin.HandlerFunc{installationAPIKey(cfg), controllers.RequireCurrentAdminToken(deps.users, cfg)}
	read := append(slices.Clone(admin), controllers.RequireTenantIdentityAuthority(cfg, false))
	write := append(slices.Clone(admin), controllers.RequireTenantIdentityAuthority(cfg, true))
	if cfg.IAM.JIT.Enabled {
		var revoker jit.SessionRevoker
		if deps.sessions != nil {
			revoker = deps.sessions
		}
		svc, err := jit.NewService(jit.NewRedisStore(deps.redis), assignments, revoker, deps.audit, jit.Policy{
			MaxDuration:        time.Duration(cfg.IAM.JIT.MaxDurationMinutes) * time.Minute,
			BreakGlassDuration: time.Duration(cfg.IAM.JIT.BreakGlassMaxMinutes) * time.Minute,
		})
		if err != nil {
			return err
		}
		handler := jit.NewHandler(svc, controllers.CurrentAdminSubject, func(c *gin.Context) bool {
			return controllers.HasTenantIdentityWrite(c, cfg, c.Param("tenantId"))
		})
		engine.POST(base+"/access-requests", append(slices.Clone(read), handler.Request)...)
		engine.POST(base+"/access-requests/break-glass", append(slices.Clone(write), handler.BreakGlass)...)
		engine.GET(base+"/access-requests", append(slices.Clone(read), handler.List)...)
		engine.POST(base+"/access-requests/:id/approve", append(slices.Clone(write), handler.Approve)...)
		engine.POST(base+"/access-requests/:id/deny", append(slices.Clone(write), handler.Deny)...)
		engine.POST(base+"/access-requests/:id/revoke", append(slices.Clone(write), handler.Revoke)...)
		if deps.background != nil {
			go svc.RunSweeper(deps.background, 30*time.Second)
		}
	}
	if cfg.IAM.AccessReviews.Enabled {
		var lastSignIn review.LastSignIn
		var revoker review.SessionRevoker
		if deps.sessions != nil {
			lastSignIn, revoker = deps.sessions, deps.sessions
		}
		svc, err := review.NewService(review.NewRedisStore(deps.redis), assignments, lastSignIn, revoker, deps.audit, cfg.IAM.AccessReviews.RevokeUndecided)
		if err != nil {
			return err
		}
		handler := review.NewHandler(svc, controllers.CurrentAdminSubject)
		engine.POST(base+"/access-reviews", append(slices.Clone(write), handler.Open)...)
		engine.GET(base+"/access-reviews", append(slices.Clone(read), handler.List)...)
		engine.GET(base+"/access-reviews/:id", append(slices.Clone(read), handler.Get)...)
		engine.POST(base+"/access-reviews/:id/items/:itemId/decision", append(slices.Clone(write), handler.Decide)...)
		engine.POST(base+"/access-reviews/:id/complete", append(slices.Clone(write), handler.Complete)...)
	}
	return nil
}
