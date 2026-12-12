package app

import (
	"fmt"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/session"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
)

// platformUpdateGrantsPrefix is the CFP-121 grant API (docs/18,
// docs/openapi/platform-update-grants.yaml). Nothing under it is registered
// while platformUpdateGrants.enabled is false.
const platformUpdateGrantsPrefix = "/v1/internal/platform-update-grants"

// newPlatformUpdateGrantService wires the grant service only when the feature
// is enabled, and refuses to start when it is enabled without every
// collaborator the service fails closed without: the hash-chained trail, the
// session registry, the user records and a trusted bootstrap provider.
func newPlatformUpdateGrantService(cfg *config.Config, client *redis.Client, users repository.UserIDRepository, sessions *session.Service,
	chain *audit.RedisChainSink, roles services.PlatformUpdateTenantRoleReader) (services.PlatformUpdateGrantService, error) {
	if cfg == nil || !cfg.PlatformUpdateGrants.Enabled {
		return nil, nil
	}
	if err := cfg.ValidatePlatformUpdateGrants(); err != nil {
		return nil, err
	}
	grants := cfg.PlatformUpdateGrants
	switch {
	case client == nil:
		return nil, fmt.Errorf("platformUpdateGrants.enabled requires the identity store")
	case chain == nil:
		return nil, fmt.Errorf("platformUpdateGrants.enabled requires the IAM audit chain")
	case sessions == nil:
		return nil, fmt.Errorf("platformUpdateGrants.enabled requires the IAM session registry")
	case users == nil || roles == nil:
		return nil, fmt.Errorf("platformUpdateGrants.enabled requires the user and identity directory repositories")
	case !slices.Contains(cfg.WorkloadIdentity.TrustedClusterRefs(), grants.BootstrapWorkload.ClusterRef):
		// The bootstrap caller is proven by a projected token from this
		// provider; an untrusted clusterRef could never be proven.
		return nil, fmt.Errorf("platformUpdateGrants.bootstrapWorkload.clusterRef must name a trusted workload identity provider")
	}
	var mirrors []audit.Sink
	if cfg.IAM.Audit.LogSinkEnabled() {
		mirrors = append(mirrors, audit.LogSink{})
	}
	return services.NewPlatformUpdateGrantService(grants.Policy(), repository.NewPlatformUpdateGrantRepo(client),
		services.WithPlatformUpdateGrantAudit(chain, mirrors...),
		services.WithPlatformUpdateFreshAuthentication(grants.FreshAuthenticationPolicy(), sessions, users),
		services.WithPlatformUpdateWorkloadAccounts(services.NewPlatformUpdateWorkloadAccountReader(cfg.WorkloadAccountBFF.Clients, roles)),
	), nil
}

// setupPlatformUpdateGrantMappings registers the grant routes only while the
// feature is enabled.
//   - The delegated grant, the revocations and the lookup are the API's
//     internal calls: the installation service API key, as every API-to-Tikti
//     call, and never a browser session (no Cookie, Origin or bearer).
//   - The bootstrap grant accepts only a projected ServiceAccount token, which
//     the service matches against bootstrapWorkload.
//
// Preflight on every path is refused before the browser CORS middleware runs.
func setupPlatformUpdateGrantMappings(engine *gin.Engine, cfg *config.Config, service services.PlatformUpdateGrantService, verifier controllers.PlatformUpdateProjectedTokenVerifier) {
	if engine == nil || cfg == nil || !cfg.PlatformUpdateGrants.Enabled || service == nil {
		return
	}
	machine := func(handler gin.HandlerFunc) []gin.HandlerFunc {
		return []gin.HandlerFunc{controllers.RequirePlatformUpdateGrantMachineCaller(false), installationAPIKey(cfg), handler}
	}
	routes := map[string][]gin.HandlerFunc{
		platformUpdateGrantsPrefix:                     machine(controllers.NewPlatformUpdateGrantHandler(service)),
		platformUpdateGrantsPrefix + "/revoke":         machine(controllers.NewPlatformUpdateGrantRevokeHandler(service)),
		platformUpdateGrantsPrefix + "/revoke-retired": machine(controllers.NewPlatformUpdateGrantRetiredRevokeHandler(service)),
		platformUpdateGrantsPrefix + "/lookup":         machine(controllers.NewPlatformUpdateGrantLookupHandler(service)),
		platformUpdateGrantsPrefix + "/bootstrap": {controllers.RequirePlatformUpdateGrantMachineCaller(true),
			controllers.NewPlatformUpdateGrantBootstrapHandler(service, verifier)},
	}
	for path, handlers := range routes {
		engine.POST(path, handlers...)
		engine.OPTIONS(path, controllers.RejectPlatformUpdateGrantPreflight)
	}
}
