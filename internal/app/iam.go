package app

import (
	"context"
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
	"github.com/osvaldoandrade/tikti/internal/iam/keyring"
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
	redis    redis.UniversalClient
	clients  services.ClientService
	users    services.UserService
	limiter  repository.AuthenticationAttemptLimiter
	audit    audit.Sink
	clientIP func(*gin.Context) string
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
	if cfg.IAM.APIKeys.Enabled {
		if err := setupAPIKeys(engine, cfg, deps); err != nil {
			return fmt.Errorf("iam api keys: %w", err)
		}
	}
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
