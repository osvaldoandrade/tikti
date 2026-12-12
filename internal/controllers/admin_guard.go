package controllers

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/keyring"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	platformTenantAdminScope = domain.PlatformTenantAdminScope
	tenantIdentityReadScope  = "code-admin:identity:read"
	tenantIdentityWriteScope = "code-admin:identity:write"
	currentAdminClaimsKey    = "tikti.current-admin-claims"
)

// RequireCurrentAdminToken makes the mutable user record authoritative for
// every administrative access token. Signature validation alone cannot honor
// suspension, forced password rotation, SLO, or tokenVersion revocation.
func RequireCurrentAdminToken(service services.UserService, cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		parts := strings.Fields(c.GetHeader("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing or invalid bearer token"})
			c.Abort()
			return
		}
		if service == nil || cfg == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "token authority is unavailable"})
			c.Abort()
			return
		}
		claims, err := service.ValidateAccessToken(
			c.Request.Context(), parts[1], cfg.IssuerBaseURL, cfg.DefaultAudience,
		)
		if err != nil || claims == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			c.Abort()
			return
		}
		if nativeCLIAdminBearerRefused(cfg, claims, c.Request.Method, c.FullPath()) {
			c.JSON(http.StatusForbidden, gin.H{"error": nativeCLIAdminRefusal})
			c.Abort()
			return
		}
		c.Set(currentAdminClaimsKey, claims)
		c.Next()
	}
}

const nativeCLIAdminRefusal = "native client bearer is not accepted on this route"

// nativeCLIAdminRoutes lists the Tikti administrative routes (method and
// registered path) that accept a Code Foundry CLI bearer while
// codeAdminCLISessionBinding is on (CFP-121 S3 security review). Deny by
// default: every other route that RequireCurrentAdminToken guards refuses
// it. The one entry is the CLI's `cf identity list`, which the API proxies
// to the directory with the CLI's identity bearer; it is a read. No Tikti
// write, tenant, session, client, role, SAML/OIDC or AI-identity route is
// listed. A new CLI command that needs a Tikti administrative route adds its
// row here, reviewed, together with the API's own route table.
var nativeCLIAdminRoutes = map[string]struct{}{
	http.MethodGet + " /v1/admin/identity/directory/users": {},
}

// NativeCLIAdminRoutes returns the listed routes, "METHOD path", sorted, so
// the application can prove each one is mounted.
func NativeCLIAdminRoutes() []string {
	routes := make([]string, 0, len(nativeCLIAdminRoutes))
	for route := range nativeCLIAdminRoutes {
		routes = append(routes, route)
	}
	slices.Sort(routes)
	return routes
}

// nativeCLIAdminBearerRefused applies nativeCLIAdminRoutes. With
// codeAdminCLISessionBinding off it refuses nothing, as before.
func nativeCLIAdminBearerRefused(cfg *config.Config, claims jwt.MapClaims, method, route string) bool {
	if cfg == nil || !cfg.CodeAdminCLISessionBinding || !nativeauth.IsCLIBearer(claims) {
		return false
	}
	_, listed := nativeCLIAdminRoutes[method+" "+route]
	return route == "" || !listed
}

func requireTenantIAMWrite(c *gin.Context, cfg *config.Config, tenantID string) (jwt.MapClaims, bool) {
	claims, ok := privilegedBearerClaims(c, cfg)
	if !ok {
		return nil, false
	}
	platform := hasPlatformTenantAdminProvenance(claims)
	local := hasClaimScope(claims, tenantIdentityWriteScope) && claimString(claims, "tid") == tenantID
	if claimString(claims, "sub") == "" || !platform && !local {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient tenant administration scope"})
		return nil, false
	}
	return claims, true
}

func requirePlatformTenantAdmin(c *gin.Context, cfg *config.Config) (jwt.MapClaims, bool) {
	claims, ok := privilegedBearerClaims(c, cfg)
	if !ok {
		return nil, false
	}
	if claimString(claims, "sub") == "" || !hasPlatformTenantAdminProvenance(claims) {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient platform tenant administration scope"})
		return nil, false
	}
	return claims, true
}

func requireTenantIAMRead(c *gin.Context, cfg *config.Config, tenantID string) (jwt.MapClaims, bool) {
	claims, ok := privilegedBearerClaims(c, cfg)
	if !ok {
		return nil, false
	}
	platform := hasPlatformTenantAdminProvenance(claims)
	local := claimString(claims, "tid") == tenantID &&
		(hasClaimScope(claims, tenantIdentityReadScope) || hasClaimScope(claims, tenantIdentityWriteScope))
	if claimString(claims, "sub") == "" || !platform && !local {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient tenant administration scope"})
		return nil, false
	}
	return claims, true
}

// requireTenantIdentityRead confines a tenant-local access token to its signed
// tid. Cross-tenant administration requires provenance-bound platform access.
func requireTenantIdentityRead(c *gin.Context, cfg *config.Config, tenantID string) bool {
	return requireTenantIdentityAuthority(c, cfg, tenantID, false)
}

func requireTenantMembershipRead(c *gin.Context, cfg *config.Config, tenantID string) bool {
	return requireTenantIdentityRead(c, cfg, tenantID)
}

func requireTenantMembershipWrite(c *gin.Context, cfg *config.Config, tenantID string) bool {
	return requireTenantIdentityAuthority(c, cfg, tenantID, true)
}

func requireTenantIdentityAuthority(c *gin.Context, cfg *config.Config, tenantID string, write bool) bool {
	claims, ok := privilegedBearerClaims(c, cfg)
	if !ok {
		return false
	}
	if !canonicalTenantIDPath(tenantID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": domain.ErrInvalidArgument.Error()})
		return false
	}
	localScope := hasClaimScope(claims, tenantIdentityWriteScope)
	if !write {
		localScope = localScope || hasClaimScope(claims, tenantIdentityReadScope)
	}
	platform := hasPlatformTenantAdminProvenance(claims)
	local := localScope && claimString(claims, "tid") == tenantID
	if claimString(claims, "sub") == "" || !platform && !local {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient tenant administration scope"})
		return false
	}
	return true
}

func privilegedBearerClaims(c *gin.Context, cfg *config.Config) (jwt.MapClaims, bool) {
	if value, exists := c.Get(currentAdminClaimsKey); exists {
		claims, ok := value.(jwt.MapClaims)
		if !ok || claims == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return nil, false
		}
		return claims, true
	}
	parts := strings.Fields(c.GetHeader("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing or invalid bearer token"})
		return nil, false
	}
	claims, err := strictAdminClaims(parts[1], cfg)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
		return nil, false
	}
	// A route that did not run RequireCurrentAdminToken is never listed for
	// a native CLI bearer.
	if cfg != nil && cfg.CodeAdminCLISessionBinding && nativeauth.IsCLIBearer(claims) {
		c.JSON(http.StatusForbidden, gin.H{"error": nativeCLIAdminRefusal})
		return nil, false
	}
	return claims, true
}

func strictAdminClaims(token string, cfg *config.Config) (jwt.MapClaims, error) {
	ring, err := keyring.ForConfig(cfg)
	if err != nil {
		return nil, err
	}
	if ring != nil {
		return ring.VerifyRS256(token, cfg.IssuerBaseURL, cfg.DefaultAudience)
	}
	key, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return nil, err
	}
	return utils.ValidateRS256(token, &key.PublicKey, cfg.IssuerBaseURL, cfg.DefaultAudience)
}

func hasClaimScope(claims jwt.MapClaims, required string) bool {
	return slices.Contains(strings.Fields(claimString(claims, "scope")), required)
}

func hasPlatformTenantAdminProvenance(claims jwt.MapClaims) bool {
	return hasClaimScope(claims, platformTenantAdminScope) &&
		claimString(claims, "role") == string(domain.RoleAdmin) &&
		claimString(claims, domain.PlatformPrivilegeClaim) == domain.PlatformPrivilegeAdmin
}

func dynamicPlatformTenantTargetAllowed(cfg *config.Config, claims jwt.MapClaims) bool {
	return cfg != nil && cfg.TenantTargetDiscoveryV2 &&
		hasPlatformTenantAdminProvenance(claims)
}

func dynamicLocalTenantTargetAllowed(cfg *config.Config, claims jwt.MapClaims, tenantID string, scopes ...string) bool {
	if cfg == nil || !cfg.TenantTargetDiscoveryV2 || claimString(claims, "tid") != tenantID {
		return false
	}
	for _, scope := range scopes {
		if hasClaimScope(claims, scope) {
			return true
		}
	}
	return false
}
