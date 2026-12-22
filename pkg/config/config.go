package config

import (
	"fmt"
	"io"
	"log"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/pkg/domain"
	"gopkg.in/yaml.v3"
)

// Config captures runtime parameters loaded from YAML or the environment.
type Config struct {
	CodeAdminCLIAllowedTenants              []string                   `yaml:"codeAdminCLIAllowedTenants"`
	CodeAdminCLIRolloutPercent              *int                       `yaml:"codeAdminCLIRolloutPercent"`
	CodeAdminCLIEnabled                     bool                       `yaml:"codeAdminCLIEnabled"`
	CodeAdminCLISessionBinding              bool                       `yaml:"codeAdminCLISessionBinding"`
	Port                                    int                        `yaml:"port"`
	RedisAddr                               string                     `yaml:"redisAddr"`
	RedisHost                               string                     `yaml:"redisHost"`
	RedisPort                               int                        `yaml:"redisPort"`
	RedisDB                                 int                        `yaml:"redisDb"`
	RedisPassword                           string                     `yaml:"redisPassword"`
	RedisURL                                string                     `yaml:"redisUrl"`
	JwtSecret                               string                     `yaml:"jwtSecret"`
	ApiKey                                  string                     `yaml:"apiKey"`
	IssuerBaseURL                           string                     `yaml:"issuerBaseUrl"`
	DefaultAudience                         string                     `yaml:"defaultAudience"`
	JwksPrivateKey                          string                     `yaml:"jwksPrivateKey"`
	JwksKeyID                               string                     `yaml:"jwksKeyId"`
	WorkloadIdentity                        WorkloadIdentityConfig     `yaml:"workloadIdentity"`
	AIGateway                               AIGatewayConfig            `yaml:"aiGateway"`
	WorkloadAccountBFF                      WorkloadAccountBFFConfig   `yaml:"workloadAccountBFF"`
	StorageSTS                              StorageSTSConfig           `yaml:"storageSTS"`
	ObjectStorageBrowser                    ObjectStorageBrowserConfig `yaml:"objectStorageBrowser"`
	SAML                                    SAMLConfig                 `yaml:"saml"`
	NativeSAML                              NativeSAMLConfig           `yaml:"nativeSaml"`
	HTTP                                    HTTPConfig                 `yaml:"http"`
	ForwardAuth                             ForwardAuthConfig          `yaml:"forwardAuth"`
	TenantScopedTokenClaimsV1               bool                       `yaml:"tenantScopedTokenClaimsV1"`
	TenantScopedTokenClaimsV1Tenants        []string                   `yaml:"tenantScopedTokenClaimsV1Tenants"`
	TenantTargetDiscoveryV2                 bool                       `yaml:"tenantTargetDiscoveryV2"`
	TenantTargetDiscoveryV2PrincipalTenants []string                   `yaml:"tenantTargetDiscoveryV2PrincipalTenants"`
	IdentityGroupsV1                        bool                       `yaml:"identityGroupsV1"`
	TenantRuntimeAuthorityV1                bool                       `yaml:"tenantRuntimeAuthorityV1"`
	IAM                                     IAMConfig                  `yaml:"iam"`
	PlatformUpdateGrants                    PlatformUpdateGrantsConfig `yaml:"platformUpdateGrants"`
}

// HTTPConfig defines the public server boundary.
type HTTPConfig struct {
	AllowedOrigins           []string                       `yaml:"allowedOrigins"`
	TrustedProxyCIDRs        []string                       `yaml:"trustedProxyCIDRs"`
	ReadHeaderTimeoutSeconds int                            `yaml:"readHeaderTimeoutSeconds"`
	ReadTimeoutSeconds       int                            `yaml:"readTimeoutSeconds"`
	WriteTimeoutSeconds      int                            `yaml:"writeTimeoutSeconds"`
	IdleTimeoutSeconds       int                            `yaml:"idleTimeoutSeconds"`
	MaxHeaderBytes           int                            `yaml:"maxHeaderBytes"`
	RateLimits               AuthenticationRateLimitsConfig `yaml:"rateLimits"`
}

// AuthenticationRateLimitsConfig defines Redis-backed security limits. A
// deployment may tighten these defaults but cannot loosen the reviewed maxima.
type AuthenticationRateLimitsConfig struct {
	Login         RateLimitConfig `yaml:"login"`
	OOBSignIn     RateLimitConfig `yaml:"oobSignIn"`
	TokenExchange RateLimitConfig `yaml:"tokenExchange"`
	Lookup        RateLimitConfig `yaml:"lookup"`
	OOB           RateLimitConfig `yaml:"oob"`
	SAML          RateLimitConfig `yaml:"saml"`
}

type RateLimitConfig struct {
	Requests      int `yaml:"requests"`
	WindowSeconds int `yaml:"windowSeconds"`
}

func DefaultAuthenticationRateLimits() AuthenticationRateLimitsConfig {
	return AuthenticationRateLimitsConfig{
		Login:     RateLimitConfig{Requests: 5, WindowSeconds: 60},
		OOBSignIn: RateLimitConfig{Requests: 10, WindowSeconds: 60},
		// A cross-tenant Console session exchanges both the selected-tenant token
		// and the principal-tenant Identity token. Ten requests preserve the
		// reviewed five logical session starts per user and minute.
		TokenExchange: RateLimitConfig{Requests: 10, WindowSeconds: 60},
		Lookup:        RateLimitConfig{Requests: 60, WindowSeconds: 60},
		OOB:           RateLimitConfig{Requests: 3, WindowSeconds: 3600},
		SAML:          RateLimitConfig{Requests: 10, WindowSeconds: 60},
	}
}

// ForwardAuthConfig defines credentials accepted only by the edge
// authentication endpoint.
type ForwardAuthConfig struct {
	AccessCookieName string `yaml:"accessCookieName"`
}

// CodeQTopicControllerConfig pins the installation-owned MASTER controller identity.
type CodeQTopicControllerConfig struct {
	Enabled           bool   `yaml:"enabled"`
	Issuer            string `yaml:"issuer"`
	ClusterRef        string `yaml:"clusterRef"`
	Namespace         string `yaml:"namespace"`
	ServiceAccount    string `yaml:"serviceAccount"`
	ServiceAccountUID string `yaml:"serviceAccountUID"`
}

// WorkloadIdentityConfig validates projected tokens and controls short-lived exchanges.
type WorkloadIdentityConfig struct {
	CodeQTopicController  CodeQTopicControllerConfig       `yaml:"codeqTopicController"`
	ClusterRef            string                           `yaml:"clusterRef"`
	Issuer                string                           `yaml:"issuer"`
	Audience              string                           `yaml:"audience"`
	JWKSURL               string                           `yaml:"jwksUrl"`
	JWKSBearerTokenFile   string                           `yaml:"jwksBearerTokenFile"`
	Providers             []WorkloadIdentityProviderConfig `yaml:"providers"`
	HTTPTimeoutSeconds    int                              `yaml:"httpTimeoutSeconds"`
	JWKSCacheTTLSeconds   int                              `yaml:"jwksCacheTtlSeconds"`
	AccessTokenTTLSeconds int                              `yaml:"accessTokenTtlSeconds"`
	// ScopedWorkloadBindings (ADR-0022 R4, default false): with more than one
	// trusted provider, WorkloadBinding upserts must carry clusterRef and
	// unscoped records stop being authority.
	ScopedWorkloadBindings bool `yaml:"scopedWorkloadBindings"`
	// LegacyCodeQAdminGrant (ADR-0022 R4, default true when absent): false
	// refuses legacy codeq:admin workload exchanges.
	LegacyCodeQAdminGrant *bool `yaml:"legacyCodeQAdminGrant"`
	// CodeQBindings is the default-off ADR-0022 C3 binding-scoped CodeQ grant.
	CodeQBindings CodeQBindingsConfig `yaml:"codeqBindings"`
	ManagedLogs   ManagedLogsConfig   `yaml:"managedLogs"`
	// Communications is the default-off CFP-122 Communications grant pair.
	Communications CommunicationsConfig `yaml:"communications"`
}

// LegacyCodeQAdminGrantEnabled resolves the default-true legacy grant flag.
func (c WorkloadIdentityConfig) LegacyCodeQAdminGrantEnabled() bool {
	return c.LegacyCodeQAdminGrant == nil || *c.LegacyCodeQAdminGrant
}

// StorageSTSConfig defines the independent, default-off S3 web-identity
// broker. Every authority-bearing value is fixed by trusted configuration.
type StorageSTSConfig struct {
	Enabled                    bool                           `yaml:"enabled"`
	SyntheticAccountID         string                         `yaml:"syntheticAccountId"`
	AuthorizerURL              string                         `yaml:"authorizerUrl"`
	MinIOSTSEndpoint           string                         `yaml:"minioStsEndpoint"`
	OIDCJWKSURL                string                         `yaml:"oidcJwksUrl"`
	ServiceSubject             string                         `yaml:"serviceSubject"`
	CredentialTTLSeconds       int                            `yaml:"credentialTtlSeconds"`
	ServiceAssertionTTLSeconds int                            `yaml:"serviceAssertionTtlSeconds"`
	DependencyTimeoutSeconds   int                            `yaml:"dependencyTimeoutSeconds"`
	MaximumConcurrent          int                            `yaml:"maximumConcurrent"`
	ReadOnlyPolicy             string                         `yaml:"readOnlyPolicy"`
	ReadWritePolicy            string                         `yaml:"readWritePolicy"`
	RetainedBuckets            []domain.StorageRetainedBucket `yaml:"retainedBuckets"`
}

// ObjectStorageBrowserConfig gates the administrative list/upload/download
// surface independently from the workload STS endpoint.
type ObjectStorageBrowserConfig struct {
	Enabled                  bool     `yaml:"enabled"`
	AdminAuthorizerURL       string   `yaml:"adminAuthorizerUrl"`
	MaximumPresignTTLSeconds int      `yaml:"maximumPresignTtlSeconds"`
	CohortTenants            []string `yaml:"cohortTenants"`
	DeleteEnabled            bool     `yaml:"deleteEnabled"`
	DeleteCohortTenants      []string `yaml:"deleteCohortTenants"`
}

// WorkloadIdentityProviderConfig declares one trusted Kubernetes token issuer.
// ClusterRef is an operator-facing identifier and is not trusted as a claim.
type WorkloadIdentityProviderConfig struct {
	ClusterRef          string `yaml:"clusterRef"`
	Issuer              string `yaml:"issuer"`
	JWKSURL             string `yaml:"jwksUrl"`
	JWKSBearerTokenFile string `yaml:"jwksBearerTokenFile"`
	Authentication      string `yaml:"authentication"`
}

// WorkloadAccountBFFConfig enables a secretless account broker for an exact
// set of tenant workloads. Browser credentials never authenticate this route;
// each caller must present a verified projected ServiceAccount token.
type WorkloadAccountBFFConfig struct {
	Enabled bool                             `yaml:"enabled"`
	Clients []WorkloadAccountBFFClientConfig `yaml:"clients"`
}

// WorkloadAccountBFFClientConfig fixes every authorization dimension on the
// server. Tenant, audience, scopes and role are never accepted from a request.
type WorkloadAccountBFFClientConfig struct {
	TenantID               string                         `json:"tenantId" yaml:"tenantId"`
	Namespace              string                         `json:"namespace" yaml:"namespace"`
	ServiceAccount         string                         `json:"serviceAccount" yaml:"serviceAccount"`
	Audience               string                         `json:"audience" yaml:"audience"`
	Role                   string                         `json:"role" yaml:"role"`
	Scopes                 []string                       `json:"scopes" yaml:"scopes"`
	MemberScopes           []string                       `json:"memberScopes,omitempty" yaml:"memberScopes"`
	PreviousBaseRoleScopes []string                       `json:"previousBaseRoleScopes,omitempty" yaml:"previousBaseRoleScopes"`
	AdditionalRoles        []WorkloadAccountBFFRoleConfig `json:"additionalRoles,omitempty" yaml:"additionalRoles"`
	TTLSeconds             int                            `json:"ttlSeconds" yaml:"ttlSeconds"`
	// RefreshTokens opts this client into rotating refresh tokens bound to it
	// (docs/iam/05): sessions also return a refresh token, and the client may
	// call the broker's session refresh and revoke operations. Default off;
	// the family lifetimes come from iam.refreshTokens.
	RefreshTokens bool `json:"refreshTokens,omitempty" yaml:"refreshTokens"`
}

// RefreshTokensRequested reports whether an enabled broker has at least one
// client that opted into refresh tokens.
func (c WorkloadAccountBFFConfig) RefreshTokensRequested() bool {
	if !c.Enabled {
		return false
	}
	for _, client := range c.Clients {
		if client.RefreshTokens {
			return true
		}
	}
	return false
}

// WorkloadAccountBFFRoleConfig grants scopes only when the user has this
// exact tenant role. The base role above remains the registration role.
type WorkloadAccountBFFRoleConfig struct {
	Role   string   `json:"role" yaml:"role"`
	Scopes []string `json:"scopes" yaml:"scopes"`
}

// SAMLConfig holds top-level SAML integration settings.
type SAMLConfig struct {
	Enabled                bool                        `yaml:"enabled"`
	PlatformAdministrators []SAMLPlatformAdministrator `yaml:"platformAdministrators"`
	SP                     SPConfig                    `yaml:"sp"`
	ACS                    ACSConfig                   `yaml:"acs"`
	IdP                    IdPSectionConfig            `yaml:"idp"`
	Discover               DiscoverConfig              `yaml:"discover"`
	Metrics                MetricsConfig               `yaml:"metrics"`
}

// SAMLPlatformAdministrator binds platform authority to one exact identity in
// one trusted tenant. Tenant-controlled SAML roles remain tenant-scoped unless
// this server-side configuration explicitly names the principal.
type SAMLPlatformAdministrator struct {
	TenantID string `yaml:"tenantId"`
	Email    string `yaml:"email"`
}

// SPConfig holds SAML Service Provider parameters.
type SPConfig struct {
	EntityID                  string        `yaml:"entityID"`
	ACSURL                    string        `yaml:"acsURL"`
	SLOURL                    string        `yaml:"sloURL"`
	SigningKeyPath            string        `yaml:"signingKeyPath"`
	SigningCertPath           string        `yaml:"signingCertPath"`
	EncryptionKeyPath         string        `yaml:"encryptionKeyPath"`
	EncryptionCertPath        string        `yaml:"encryptionCertPath"`
	KeyBits                   int           `yaml:"keyBits"`
	ClockSkew                 time.Duration `yaml:"-"`
	RequestTTL                time.Duration `yaml:"-"`
	AllowedSigAlgs            []string      `yaml:"allowedSigAlgs"`
	AllowedDigestAlgs         []string      `yaml:"allowedDigestAlgs"`
	Canonicalization          string        `yaml:"canonicalization"`
	WatchFile                 bool          `yaml:"watchFile"`
	RequireAssertionSigned    bool          `yaml:"requireAssertionSigned"`
	RequireEncryptedAssertion bool          `yaml:"requireEncryptedAssertion"`
}

// UnmarshalYAML converts clockSkewSeconds and requestTTLSeconds from integer
// seconds into time.Duration values.
func (s *SPConfig) UnmarshalYAML(value *yaml.Node) error {
	type raw SPConfig // prevent recursion
	var aux struct {
		raw           `yaml:",inline"`
		ClockSkewSec  int `yaml:"clockSkewSeconds"`
		RequestTTLSec int `yaml:"requestTTLSeconds"`
	}
	if err := value.Decode(&aux); err != nil {
		return err
	}
	*s = SPConfig(aux.raw)
	s.ClockSkew = time.Duration(aux.ClockSkewSec) * time.Second
	s.RequestTTL = time.Duration(aux.RequestTTLSec) * time.Second
	return nil
}

// ACSConfig holds Assertion Consumer Service settings.
type ACSConfig struct {
	DeliveryMode   string `yaml:"deliveryMode"`
	CookieName     string `yaml:"cookieName"`
	CookieDomain   string `yaml:"cookieDomain"`
	CookieSameSite string `yaml:"cookieSameSite"`
	CookieSecure   bool   `yaml:"cookieSecure"`
	CookieHTTPOnly bool   `yaml:"cookieHTTPOnly"`
	SessionTTL     int    `yaml:"sessionTTL"`
	PostLoginURL   string `yaml:"postLoginURL"`
}

// IdPSectionConfig holds Identity Provider settings.
type IdPSectionConfig struct {
	MetadataURL        string        `yaml:"metadataURL"`
	MetadataPath       string        `yaml:"metadataPath"`
	RefreshInterval    time.Duration `yaml:"-"`
	TrustedCertPaths   []string      `yaml:"trustedCertPaths"`
	SkipSignatureCheck bool          `yaml:"skipSignatureCheck"`
}

// UnmarshalYAML converts refreshIntervalHours from integer hours into a
// time.Duration value.
func (i *IdPSectionConfig) UnmarshalYAML(value *yaml.Node) error {
	type raw IdPSectionConfig // prevent recursion
	var aux struct {
		raw                  `yaml:",inline"`
		RefreshIntervalHours int `yaml:"refreshIntervalHours"`
	}
	if err := value.Decode(&aux); err != nil {
		return err
	}
	*i = IdPSectionConfig(aux.raw)
	i.RefreshInterval = time.Duration(aux.RefreshIntervalHours) * time.Hour
	return nil
}

// DiscoverConfig holds IdP discovery settings.
type DiscoverConfig struct {
	Enabled      bool   `yaml:"enabled"`
	ProtocolType string `yaml:"protocolType"`
	ServiceURL   string `yaml:"serviceURL"`
}

// MetricsConfig holds SAML metrics settings.
type MetricsConfig struct {
	Enabled   bool   `yaml:"enabled"`
	Namespace string `yaml:"namespace"`
}

// Validate checks SAMLConfig invariants. When SAML is enabled the SP must
// provide signing key/cert paths, entityID, and acsURL.
func (s SAMLConfig) Validate() error {
	if !s.Enabled {
		return nil
	}
	if len(s.PlatformAdministrators) > 16 {
		return fmt.Errorf("saml: platformAdministrators supports at most 16 identities")
	}
	seenPlatformAdministrators := make(map[string]struct{}, len(s.PlatformAdministrators))
	for index, administrator := range s.PlatformAdministrators {
		tenantID := strings.TrimSpace(administrator.TenantID)
		email := strings.TrimSpace(administrator.Email)
		if tenantID != administrator.TenantID || tenantID != "local-tenant" {
			return fmt.Errorf("saml: platformAdministrators[%d].tenantId must be the immutable MASTER tenant local-tenant", index)
		}
		if email != administrator.Email || email != strings.ToLower(email) || !canonicalPlatformAdministratorEmail(email) {
			return fmt.Errorf("saml: platformAdministrators[%d].email must be a canonical lowercase address", index)
		}
		key := tenantID + "\x00" + email
		if _, duplicate := seenPlatformAdministrators[key]; duplicate {
			return fmt.Errorf("saml: platformAdministrators contains a duplicate identity")
		}
		seenPlatformAdministrators[key] = struct{}{}
	}
	if s.SP.SigningKeyPath == "" {
		return fmt.Errorf("saml: signingKeyPath is required when SAML is enabled")
	}
	if s.SP.SigningCertPath == "" {
		return fmt.Errorf("saml: signingCertPath is required when SAML is enabled")
	}
	if !validSAMLHTTPSURL(s.SP.EntityID) {
		return fmt.Errorf("saml: entityID must be an absolute HTTPS URL without credentials, query, or fragment")
	}
	if !validSAMLHTTPSURL(s.SP.ACSURL) {
		return fmt.Errorf("saml: acsURL must be an absolute HTTPS URL without credentials, query, or fragment")
	}
	if s.SP.SLOURL != "" && !validSAMLHTTPSURL(s.SP.SLOURL) {
		return fmt.Errorf("saml: sloURL must be an absolute HTTPS URL without credentials, query, or fragment")
	}
	if s.ACS.DeliveryMode != "cookie" {
		return fmt.Errorf("saml: acs.deliveryMode must be cookie")
	}
	if !s.ACS.CookieSecure || !s.ACS.CookieHTTPOnly {
		return fmt.Errorf("saml: the identity cookie must be Secure and HttpOnly")
	}
	if s.ACS.CookieDomain != "" {
		return fmt.Errorf("saml: acs.cookieDomain must be empty so the identity cookie is host-only")
	}
	if s.ACS.CookieSameSite != "Lax" && s.ACS.CookieSameSite != "Strict" {
		return fmt.Errorf("saml: the identity cookie SameSite must be Lax or Strict")
	}
	if s.ACS.SessionTTL < 1 || s.ACS.SessionTTL > 3600 {
		return fmt.Errorf("saml: acs.sessionTTL must be between 1 and 3600 seconds")
	}
	if !validSAMLPostLoginURL(s.ACS.PostLoginURL) {
		return fmt.Errorf("saml: acs.postLoginURL must be a local absolute path without query, fragment, or backslash")
	}
	return nil
}

func validSAMLHTTPSURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		parsed.RawQuery == "" && parsed.Fragment == ""
}

func validSAMLPostLoginURL(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 2048 || raw[0] != '/' ||
		strings.HasPrefix(raw, "//") || strings.Contains(raw, `\`) {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil && !parsed.IsAbs() && parsed.Host == "" && parsed.User == nil &&
		parsed.RawQuery == "" && parsed.Fragment == ""
}

func canonicalPlatformAdministratorEmail(value string) bool {
	if len(value) < 3 || len(value) > 254 || strings.Count(value, "@") != 1 {
		return false
	}
	at := strings.IndexByte(value, '@')
	if at == 0 || at == len(value)-1 {
		return false
	}
	for index := range len(value) {
		if value[index] < '!' || value[index] > '~' {
			return false
		}
	}
	return true
}

func applyRateLimitDefault(target *RateLimitConfig, fallback RateLimitConfig) {
	if target.Requests == 0 {
		target.Requests = fallback.Requests
	}
	if target.WindowSeconds == 0 {
		target.WindowSeconds = fallback.WindowSeconds
	}
}

func validateAuthenticationRateLimits(actual, maximum AuthenticationRateLimitsConfig) error {
	limits := []struct {
		name    string
		actual  RateLimitConfig
		maximum RateLimitConfig
	}{
		{name: "login", actual: actual.Login, maximum: maximum.Login},
		{name: "oobSignIn", actual: actual.OOBSignIn, maximum: maximum.OOBSignIn},
		{name: "tokenExchange", actual: actual.TokenExchange, maximum: maximum.TokenExchange},
		{name: "lookup", actual: actual.Lookup, maximum: maximum.Lookup},
		{name: "oob", actual: actual.OOB, maximum: maximum.OOB},
		{name: "saml", actual: actual.SAML, maximum: maximum.SAML},
	}
	for _, limit := range limits {
		if limit.actual.Requests < 1 || limit.actual.Requests > limit.maximum.Requests ||
			limit.actual.WindowSeconds < limit.maximum.WindowSeconds || limit.actual.WindowSeconds > 86400 {
			return fmt.Errorf("http.rateLimits.%s weakens or exceeds the reviewed security bounds", limit.name)
		}
	}
	return nil
}

func normalizeTrustedProxyCIDRs(values []string) ([]string, error) {
	if len(values) > 16 {
		return nil, fmt.Errorf("http.trustedProxyCIDRs supports at most 16 entries")
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, raw := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || prefix.Bits() == 0 {
			return nil, fmt.Errorf("http.trustedProxyCIDRs contains an invalid or unbounded prefix")
		}
		prefix = prefix.Masked()
		canonical := prefix.String()
		if _, exists := seen[canonical]; exists {
			return nil, fmt.Errorf("http.trustedProxyCIDRs contains a duplicate prefix")
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}

// YAML normally interprets an explicit null as an omitted slice and coerces numbers
// to strings. Neither is a safe interpretation of an enabled CLI enrollment policy.
func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	type plain Config
	if err := node.Decode((*plain)(c)); err != nil || !c.CodeAdminCLIEnabled {
		return err
	}
	var raw struct {
		Tenants yaml.Node `yaml:"codeAdminCLIAllowedTenants"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	if raw.Tenants.Kind == 0 {
		return nil
	}
	if raw.Tenants.Kind != yaml.SequenceNode {
		return fmt.Errorf("codeAdminCLIAllowedTenants must be a list of tenant IDs")
	}
	for _, id := range raw.Tenants.Content {
		if id.Kind != yaml.ScalarNode || id.ShortTag() != "!!str" {
			return fmt.Errorf("codeAdminCLIAllowedTenants entries must be strings")
		}
	}
	return nil
}

// LoadConfig reads a YAML file, expands environment variables, and returns Config defaults.
func LoadConfig(filePath string) (*Config, error) {
	// #nosec G304 -- the process entrypoint supplies the operator-selected configuration path.
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	expanded := os.Expand(string(data), func(key string) string {
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		return "${" + key + "}"
	})
	data = []byte(expanded)

	c := Config{StorageSTS: defaultStorageSTSConfig(), ObjectStorageBrowser: defaultObjectStorageBrowserConfig()}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	for _, secret := range []struct {
		env    string
		target *string
	}{
		{env: "JWT_SECRET_FILE", target: &c.JwtSecret},
		{env: "API_KEY_FILE", target: &c.ApiKey},
		{env: "REDIS_PASSWORD_FILE", target: &c.RedisPassword},
		{env: "JWKS_PRIVATE_KEY_FILE", target: &c.JwksPrivateKey},
	} {
		if err := loadSecretFile(secret.env, secret.target); err != nil {
			return nil, err
		}
	}
	if c.Port == 0 {
		c.Port = 8080
	}
	if c.RedisAddr == "" {
		c.RedisAddr = "localhost:6379"
	}
	if c.RedisHost == "" {
		c.RedisHost = "localhost"
	}
	if c.RedisPort == 0 {
		c.RedisPort = 6379
	}
	if c.RedisDB < 0 {
		c.RedisDB = 0
	}
	if len(c.JwtSecret) < 32 || strings.TrimSpace(c.JwtSecret) != c.JwtSecret {
		return nil, fmt.Errorf("jwtSecret must be an explicitly configured secret of at least 32 bytes")
	}
	if c.ApiKey == "" {
		log.Println("WARNING: No API key set.")
	}
	if v := os.Getenv("ISSUER_BASE_URL"); v != "" {
		c.IssuerBaseURL = v
	}
	if v := os.Getenv("DEFAULT_AUDIENCE"); v != "" {
		c.DefaultAudience = v
	}
	if v := os.Getenv("JWKS_PRIVATE_KEY"); v != "" {
		c.JwksPrivateKey = v
	}
	if v := os.Getenv("JWKS_KEY_ID"); v != "" {
		c.JwksKeyID = v
	}
	if raw, exists := os.LookupEnv("TENANT_SCOPED_TOKEN_CLAIMS_V1"); exists {
		switch strings.TrimSpace(raw) {
		case "true":
			c.TenantScopedTokenClaimsV1 = true
		case "false":
			c.TenantScopedTokenClaimsV1 = false
		default:
			return nil, fmt.Errorf("TENANT_SCOPED_TOKEN_CLAIMS_V1 must be true or false")
		}
	}
	if raw, exists := os.LookupEnv("TENANT_SCOPED_TOKEN_CLAIMS_V1_TENANTS"); exists {
		c.TenantScopedTokenClaimsV1Tenants = nil
		if strings.TrimSpace(raw) != "" {
			c.TenantScopedTokenClaimsV1Tenants = strings.Split(raw, ",")
		}
	}
	c.TenantScopedTokenClaimsV1Tenants, err = canonicalTenantAllowlist(c.TenantScopedTokenClaimsV1Tenants)
	if err != nil {
		return nil, err
	}
	if c.TenantScopedTokenClaimsV1 && len(c.TenantScopedTokenClaimsV1Tenants) == 0 {
		return nil, fmt.Errorf("tenantScopedTokenClaimsV1 requires a non-empty tenant allowlist")
	}
	if raw, exists := os.LookupEnv("TENANT_TARGET_DISCOVERY_V2"); exists {
		switch strings.TrimSpace(raw) {
		case "true":
			c.TenantTargetDiscoveryV2 = true
		case "false":
			c.TenantTargetDiscoveryV2 = false
		default:
			return nil, fmt.Errorf("TENANT_TARGET_DISCOVERY_V2 must be true or false")
		}
	}
	if raw, exists := os.LookupEnv("TENANT_TARGET_DISCOVERY_V2_PRINCIPAL_TENANTS"); exists {
		c.TenantTargetDiscoveryV2PrincipalTenants = nil
		if strings.TrimSpace(raw) != "" {
			c.TenantTargetDiscoveryV2PrincipalTenants = strings.Split(raw, ",")
		}
	}
	c.TenantTargetDiscoveryV2PrincipalTenants, err = canonicalNamedTenantAllowlist(
		"tenantTargetDiscoveryV2PrincipalTenants", c.TenantTargetDiscoveryV2PrincipalTenants,
	)
	if err != nil {
		return nil, err
	}
	if c.TenantTargetDiscoveryV2 && len(c.TenantTargetDiscoveryV2PrincipalTenants) == 0 {
		return nil, fmt.Errorf("tenantTargetDiscoveryV2 requires a non-empty principal tenant allowlist")
	}
	if c.TenantTargetDiscoveryV2 && !c.TenantScopedTokenClaimsV1 {
		return nil, fmt.Errorf("tenantTargetDiscoveryV2 requires tenantScopedTokenClaimsV1 while the v1 fallback remains active")
	}
	if raw, exists := os.LookupEnv("IDENTITY_GROUPS_V1"); exists {
		switch strings.TrimSpace(raw) {
		case "true":
			c.IdentityGroupsV1 = true
		case "false":
			c.IdentityGroupsV1 = false
		default:
			return nil, fmt.Errorf("IDENTITY_GROUPS_V1 must be true or false")
		}
	}
	if raw, exists := os.LookupEnv("TENANT_RUNTIME_AUTHORITY_V1"); exists {
		switch strings.TrimSpace(raw) {
		case "true":
			c.TenantRuntimeAuthorityV1 = true
		case "false":
			c.TenantRuntimeAuthorityV1 = false
		default:
			return nil, fmt.Errorf("TENANT_RUNTIME_AUTHORITY_V1 must be true or false")
		}
	}
	if err := c.ValidateTenantRuntimeAuthority(); err != nil {
		return nil, err
	}
	if c.IssuerBaseURL == "" {
		log.Println("WARNING: IssuerBaseURL not set. Using http://localhost:8080")
		c.IssuerBaseURL = "http://localhost:8080"
	}
	if c.DefaultAudience == "" {
		c.DefaultAudience = "tikti"
	}
	if c.JwksKeyID == "" {
		c.JwksKeyID = "tikti-local-1"
	}
	if c.HTTP.ReadHeaderTimeoutSeconds == 0 {
		c.HTTP.ReadHeaderTimeoutSeconds = 2
	}
	if c.HTTP.ReadTimeoutSeconds == 0 {
		c.HTTP.ReadTimeoutSeconds = 5
	}
	if c.HTTP.WriteTimeoutSeconds == 0 {
		c.HTTP.WriteTimeoutSeconds = 10
	}
	if c.HTTP.IdleTimeoutSeconds == 0 {
		c.HTTP.IdleTimeoutSeconds = 60
	}
	if c.HTTP.MaxHeaderBytes == 0 {
		c.HTTP.MaxHeaderBytes = 1 << 20
	}
	defaults := DefaultAuthenticationRateLimits()
	applyRateLimitDefault(&c.HTTP.RateLimits.Login, defaults.Login)
	applyRateLimitDefault(&c.HTTP.RateLimits.OOBSignIn, defaults.OOBSignIn)
	applyRateLimitDefault(&c.HTTP.RateLimits.TokenExchange, defaults.TokenExchange)
	applyRateLimitDefault(&c.HTTP.RateLimits.Lookup, defaults.Lookup)
	applyRateLimitDefault(&c.HTTP.RateLimits.OOB, defaults.OOB)
	applyRateLimitDefault(&c.HTTP.RateLimits.SAML, defaults.SAML)
	if c.HTTP.ReadHeaderTimeoutSeconds < 1 || c.HTTP.ReadHeaderTimeoutSeconds > 2 ||
		c.HTTP.ReadTimeoutSeconds < 1 || c.HTTP.ReadTimeoutSeconds > 60 ||
		c.HTTP.WriteTimeoutSeconds < 1 || c.HTTP.WriteTimeoutSeconds > 120 ||
		c.HTTP.IdleTimeoutSeconds < 1 || c.HTTP.IdleTimeoutSeconds > 300 ||
		c.HTTP.MaxHeaderBytes < 4096 || c.HTTP.MaxHeaderBytes > 1<<20 {
		return nil, fmt.Errorf("http server limits are outside the supported production bounds")
	}
	origins, err := normalizeOrigins(c.HTTP.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	c.HTTP.AllowedOrigins = origins
	trustedProxyCIDRs, err := normalizeTrustedProxyCIDRs(c.HTTP.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	c.HTTP.TrustedProxyCIDRs = trustedProxyCIDRs
	if err := validateAuthenticationRateLimits(c.HTTP.RateLimits, defaults); err != nil {
		return nil, err
	}
	c.ForwardAuth.AccessCookieName = strings.TrimSpace(c.ForwardAuth.AccessCookieName)
	if strings.ContainsAny(c.ForwardAuth.AccessCookieName, " \t\r\n;,=") {
		return nil, fmt.Errorf("forwardAuth.accessCookieName contains invalid characters")
	}
	if value := strings.TrimSpace(os.Getenv("WORKLOAD_IDENTITY_ISSUER")); value != "" {
		c.WorkloadIdentity.Issuer = value
	}
	if value := strings.TrimSpace(os.Getenv("WORKLOAD_IDENTITY_CLUSTER_REF")); value != "" {
		c.WorkloadIdentity.ClusterRef = value
	}
	if value := strings.TrimSpace(os.Getenv("WORKLOAD_IDENTITY_AUDIENCE")); value != "" {
		c.WorkloadIdentity.Audience = value
	}
	if value := strings.TrimSpace(os.Getenv("WORKLOAD_IDENTITY_JWKS_URL")); value != "" {
		c.WorkloadIdentity.JWKSURL = value
	}
	if value := strings.TrimSpace(os.Getenv("WORKLOAD_IDENTITY_JWKS_BEARER_TOKEN_FILE")); value != "" {
		c.WorkloadIdentity.JWKSBearerTokenFile = value
	}
	c.WorkloadIdentity.ClusterRef = optionalExpandedValue(c.WorkloadIdentity.ClusterRef)
	c.WorkloadIdentity.Issuer = optionalExpandedValue(c.WorkloadIdentity.Issuer)
	c.WorkloadIdentity.JWKSURL = optionalExpandedValue(c.WorkloadIdentity.JWKSURL)
	c.WorkloadIdentity.JWKSBearerTokenFile = optionalExpandedValue(c.WorkloadIdentity.JWKSBearerTokenFile)
	if len(c.WorkloadIdentity.Providers) > 16 {
		return nil, fmt.Errorf("workload identity supports at most 16 providers")
	}
	seenProviderRefs := make(map[string]struct{}, len(c.WorkloadIdentity.Providers)+1)
	seenProviderIssuers := make(map[string]struct{}, len(c.WorkloadIdentity.Providers)+1)
	if strings.TrimSpace(c.WorkloadIdentity.Issuer) != "" {
		seenProviderIssuers[c.WorkloadIdentity.Issuer] = struct{}{}
		if c.WorkloadIdentity.ClusterRef != "" {
			if !validClusterRef(c.WorkloadIdentity.ClusterRef) {
				return nil, fmt.Errorf("workload identity clusterRef is invalid")
			}
			seenProviderRefs[c.WorkloadIdentity.ClusterRef] = struct{}{}
		}
	}
	for index := range c.WorkloadIdentity.Providers {
		provider := &c.WorkloadIdentity.Providers[index]
		provider.ClusterRef = strings.TrimSpace(provider.ClusterRef)
		provider.Issuer = optionalExpandedValue(provider.Issuer)
		provider.JWKSURL = optionalExpandedValue(provider.JWKSURL)
		provider.JWKSBearerTokenFile = optionalExpandedValue(provider.JWKSBearerTokenFile)
		provider.Authentication = strings.ToLower(strings.TrimSpace(provider.Authentication))
		if provider.Authentication == "" {
			provider.Authentication = "none"
		}
		if provider.ClusterRef == "" || provider.Issuer == "" || provider.JWKSURL == "" {
			return nil, fmt.Errorf("workload identity provider %d requires clusterRef, issuer, and jwksUrl", index)
		}
		if !validClusterRef(provider.ClusterRef) {
			return nil, fmt.Errorf("workload identity provider %d has an invalid clusterRef", index)
		}
		if provider.Authentication != "none" && provider.Authentication != "gcp" {
			return nil, fmt.Errorf("workload identity provider %d has an invalid authentication mode", index)
		}
		if provider.Authentication == "gcp" {
			if !validAuthenticatedGKEJWKSURL(provider.JWKSURL) || provider.JWKSBearerTokenFile != "" {
				return nil, fmt.Errorf("workload identity provider %d must use the authenticated GKE JWKS endpoint", index)
			}
		} else if strings.HasPrefix(provider.JWKSURL, "file:") {
			if !validInstallationJWKSFileURL(provider.JWKSURL, provider.ClusterRef) || provider.JWKSBearerTokenFile != "" {
				return nil, fmt.Errorf("workload identity provider %d must use its installation-owned public JWKS file without a bearer token", index)
			}
		}
		if _, exists := seenProviderRefs[provider.ClusterRef]; exists {
			return nil, fmt.Errorf("workload identity provider clusterRef %q is duplicated", provider.ClusterRef)
		}
		if _, exists := seenProviderIssuers[provider.Issuer]; exists {
			return nil, fmt.Errorf("workload identity provider issuer %q is duplicated", provider.Issuer)
		}
		seenProviderRefs[provider.ClusterRef] = struct{}{}
		seenProviderIssuers[provider.Issuer] = struct{}{}
	}
	if err := c.WorkloadIdentity.ValidateTrustedProviderUniqueness(); err != nil {
		return nil, err
	}

	if p := c.WorkloadIdentity.CodeQTopicController; p.Enabled {
		u, e := url.Parse(p.Issuer)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || p.Namespace == "" || p.ServiceAccount == "" || p.ServiceAccountUID == "" || !validClusterRef(p.ClusterRef) {
			return nil, fmt.Errorf("invalid CodeQ topic controller identity")
		}
		trusted := c.WorkloadIdentity.Issuer == p.Issuer && c.WorkloadIdentity.ClusterRef == p.ClusterRef
		for _, provider := range c.WorkloadIdentity.Providers {
			if provider.Issuer == p.Issuer && provider.ClusterRef == p.ClusterRef {
				trusted = true
			}
		}
		if !trusted {
			return nil, fmt.Errorf("CodeQ topic controller requires exact trusted issuer and cluster provider")
		}
	}
	if c.WorkloadIdentity.Audience == "" {
		c.WorkloadIdentity.Audience = "tikti-workload-exchange"
	}
	if c.WorkloadIdentity.HTTPTimeoutSeconds == 0 {
		c.WorkloadIdentity.HTTPTimeoutSeconds = 5
	}
	if c.WorkloadIdentity.JWKSCacheTTLSeconds == 0 {
		c.WorkloadIdentity.JWKSCacheTTLSeconds = 300
	}
	if c.WorkloadIdentity.AccessTokenTTLSeconds == 0 {
		c.WorkloadIdentity.AccessTokenTTLSeconds = 300
	}
	if c.WorkloadIdentity.HTTPTimeoutSeconds, err = positiveEnvInt("WORKLOAD_IDENTITY_HTTP_TIMEOUT_SECONDS", c.WorkloadIdentity.HTTPTimeoutSeconds, 60); err != nil {
		return nil, err
	}
	if c.WorkloadIdentity.JWKSCacheTTLSeconds, err = positiveEnvInt("WORKLOAD_IDENTITY_JWKS_CACHE_TTL_SECONDS", c.WorkloadIdentity.JWKSCacheTTLSeconds, 86400); err != nil {
		return nil, err
	}
	if c.WorkloadIdentity.AccessTokenTTLSeconds, err = positiveEnvInt("WORKLOAD_IDENTITY_ACCESS_TOKEN_TTL_SECONDS", c.WorkloadIdentity.AccessTokenTTLSeconds, 3600); err != nil {
		return nil, err
	}
	c.WorkloadIdentity.CodeQBindings.applyDefaults()
	c.WorkloadIdentity.ManagedLogs.applyDefaults()
	c.WorkloadIdentity.Communications.applyDefaults()
	c.AIGateway.applyDefaults()
	if err := c.ValidateAIGateway(); err != nil {
		return nil, err
	}
	if err := c.ValidateManagedLogs(); err != nil {
		return nil, err
	}
	if err := c.ValidateCodeQBindings(); err != nil {
		return nil, err
	}
	if err := c.ValidateCommunications(); err != nil {
		return nil, err
	}
	if err := c.ValidatePlatformUpdateGrants(); err != nil {
		return nil, err
	}
	if (strings.TrimSpace(c.WorkloadIdentity.Issuer) == "") != (strings.TrimSpace(c.WorkloadIdentity.JWKSURL) == "") {
		return nil, fmt.Errorf("workload identity issuer and jwksUrl must be configured together")
	}
	if err := validateStorageSTS(&c); err != nil {
		return nil, err
	}
	if err := validateObjectStorageBrowser(&c); err != nil {
		return nil, err
	}
	if err := validateWorkloadAccountBFF(&c); err != nil {
		return nil, err
	}
	// SAML defaults
	if c.SAML.ACS.DeliveryMode == "" {
		c.SAML.ACS.DeliveryMode = "cookie"
	}
	if c.SAML.ACS.CookieSameSite == "" {
		c.SAML.ACS.CookieSameSite = "Lax"
	}
	if c.SAML.ACS.CookieName == "" {
		c.SAML.ACS.CookieName = "tikti_idt"
	}
	if c.SAML.ACS.PostLoginURL == "" {
		c.SAML.ACS.PostLoginURL = "/dashboard"
	}
	if len(c.SAML.SP.AllowedSigAlgs) == 0 {
		c.SAML.SP.AllowedSigAlgs = []string{"rsa-sha256"}
	}
	if err := c.ValidateNativeSAML(); err != nil {
		return nil, err
	}
	return &c, nil
}

func validateStorageSTS(c *Config) error {
	broker := &c.StorageSTS
	broker.SyntheticAccountID = strings.TrimSpace(broker.SyntheticAccountID)
	broker.AuthorizerURL = strings.TrimSpace(broker.AuthorizerURL)
	broker.MinIOSTSEndpoint = strings.TrimSpace(broker.MinIOSTSEndpoint)
	broker.OIDCJWKSURL = strings.TrimSpace(broker.OIDCJWKSURL)
	broker.ServiceSubject = strings.TrimSpace(broker.ServiceSubject)
	broker.ReadOnlyPolicy = strings.TrimSpace(broker.ReadOnlyPolicy)
	broker.ReadWritePolicy = strings.TrimSpace(broker.ReadWritePolicy)
	if len(broker.RetainedBuckets) != 0 && !broker.Enabled {
		return fmt.Errorf("storageSTS.retainedBuckets requires storageSTS.enabled")
	}
	if err := domain.ValidateStorageRetainedBuckets(broker.RetainedBuckets); err != nil {
		return err
	}
	if !broker.Enabled {
		return nil
	}
	if len(broker.SyntheticAccountID) != 12 {
		return fmt.Errorf("storageSTS.syntheticAccountId must contain exactly 12 digits")
	}
	for _, character := range broker.SyntheticAccountID {
		if character < '0' || character > '9' {
			return fmt.Errorf("storageSTS.syntheticAccountId must contain exactly 12 digits")
		}
	}
	if !validStorageDependencyURL(broker.AuthorizerURL, "/internal/v1/object-storage:authorize") {
		return fmt.Errorf("storageSTS.authorizerUrl must be the exact bounded internal authorizer endpoint")
	}
	if !validStorageDependencyURL(broker.MinIOSTSEndpoint, "") {
		return fmt.Errorf("storageSTS.minioStsEndpoint must be one exact private endpoint origin")
	}
	if !validStorageDependencyURL(broker.OIDCJWKSURL, "/internal/v1/storage/jwks.json") {
		return fmt.Errorf("storageSTS.oidcJwksUrl must be the exact machine-only JWKS endpoint")
	}
	if broker.ServiceSubject != "tikti:object-storage-sts" {
		return fmt.Errorf("storageSTS.serviceSubject must equal tikti:object-storage-sts")
	}
	if broker.CredentialTTLSeconds != 900 || broker.ServiceAssertionTTLSeconds < 1 || broker.ServiceAssertionTTLSeconds > 60 {
		return fmt.Errorf("storageSTS token lifetimes are outside the reviewed bounds")
	}
	if broker.DependencyTimeoutSeconds < 1 || broker.DependencyTimeoutSeconds > 10 ||
		broker.MaximumConcurrent < 1 || broker.MaximumConcurrent > 32 {
		return fmt.Errorf("storageSTS dependency or concurrency bounds are invalid")
	}
	if broker.ReadOnlyPolicy != "code-admin-object-readonly-v1" || broker.ReadWritePolicy != "code-admin-object-readwrite-v1" {
		return fmt.Errorf("storageSTS policies must equal the two fixed reviewed policy names")
	}
	if c.WorkloadIdentity.Audience != "tikti-workload-exchange" ||
		(!c.ObjectStorageBrowser.Enabled && strings.TrimSpace(c.WorkloadIdentity.Issuer) == "" && len(c.WorkloadIdentity.Providers) == 0) ||
		(strings.TrimSpace(c.WorkloadIdentity.Issuer) != "" && !validClusterRef(c.WorkloadIdentity.ClusterRef)) {
		return fmt.Errorf("storageSTS requires exact workload identity issuer, cluster, and audience configuration")
	}
	if !validHTTPSOrigin(c.IssuerBaseURL) {
		return fmt.Errorf("storageSTS requires issuerBaseUrl to be one exact HTTPS origin")
	}
	return nil
}

func defaultStorageSTSConfig() StorageSTSConfig {
	return StorageSTSConfig{
		SyntheticAccountID: "000000000000", ServiceSubject: "tikti:object-storage-sts",
		CredentialTTLSeconds: 900, ServiceAssertionTTLSeconds: 60,
		DependencyTimeoutSeconds: 3, MaximumConcurrent: 8,
		ReadOnlyPolicy: "code-admin-object-readonly-v1", ReadWritePolicy: "code-admin-object-readwrite-v1",
	}
}

func defaultObjectStorageBrowserConfig() ObjectStorageBrowserConfig {
	return ObjectStorageBrowserConfig{MaximumPresignTTLSeconds: 60}
}

func validateObjectStorageBrowser(c *Config) error {
	browser := &c.ObjectStorageBrowser
	browser.AdminAuthorizerURL = strings.TrimSpace(browser.AdminAuthorizerURL)
	tenants, err := canonicalStorageBrowserCohort("objectStorageBrowser.cohortTenants", browser.CohortTenants)
	if err != nil {
		return err
	}
	browser.CohortTenants = tenants
	deleteTenants, err := canonicalNamedTenantAllowlist("objectStorageBrowser.deleteCohortTenants", browser.DeleteCohortTenants)
	if err != nil {
		return err
	}
	browser.DeleteCohortTenants = deleteTenants
	if !browser.Enabled {
		if browser.DeleteEnabled {
			return fmt.Errorf("objectStorageBrowser.deleteEnabled requires objectStorageBrowser.enabled")
		}
		return nil
	}
	if !c.StorageSTS.Enabled {
		return fmt.Errorf("objectStorageBrowser.enabled requires storageSTS.enabled")
	}
	if !validStorageDependencyURL(browser.AdminAuthorizerURL, "/internal/v1/object-storage/authorize-admin") {
		return fmt.Errorf("objectStorageBrowser.adminAuthorizerUrl must be the exact bounded internal authorizer endpoint")
	}
	if browser.MaximumPresignTTLSeconds != 60 {
		return fmt.Errorf("objectStorageBrowser.maximumPresignTtlSeconds must equal 60")
	}
	if len(browser.CohortTenants) == 0 {
		return fmt.Errorf("objectStorageBrowser.cohortTenants must not be empty when enabled")
	}
	if strings.TrimSpace(c.DefaultAudience) != "code-admin-api" {
		return fmt.Errorf("objectStorageBrowser requires defaultAudience code-admin-api")
	}
	if browser.DeleteEnabled {
		if len(browser.DeleteCohortTenants) == 0 {
			return fmt.Errorf("objectStorageBrowser.deleteCohortTenants must not be empty when delete is enabled")
		}
		cohort := make(map[string]struct{}, len(browser.CohortTenants))
		for _, tenantID := range browser.CohortTenants {
			cohort[tenantID] = struct{}{}
		}
		_, allTenants := cohort["*"]
		for _, tenantID := range browser.DeleteCohortTenants {
			if _, enabled := cohort[tenantID]; !enabled && !allTenants {
				return fmt.Errorf("objectStorageBrowser.deleteCohortTenants must be a subset of cohortTenants")
			}
		}
	}
	return nil
}

func canonicalStorageBrowserCohort(name string, values []string) ([]string, error) {
	if len(values) == 1 && strings.TrimSpace(values[0]) == "*" {
		return []string{"*"}, nil
	}
	for _, value := range values {
		if strings.TrimSpace(value) == "*" {
			return nil, fmt.Errorf("%s wildcard must be exclusive", name)
		}
	}
	return canonicalNamedTenantAllowlist(name, values)
}

func validClusterRef(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 1 || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, character := range []byte(value) {
		if character != '-' && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func validHTTPSOrigin(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		(parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == ""
}

func validStorageDependencyURL(raw, exactPath string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	path := parsed.EscapedPath()
	if exactPath == "" {
		if path != "" && path != "/" {
			return false
		}
	} else if path != exactPath {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if parsed.Scheme != "http" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return host == "localhost" || strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
}

func validateWorkloadAccountBFF(c *Config) error {
	broker := &c.WorkloadAccountBFF
	if !broker.Enabled {
		if len(broker.Clients) != 0 {
			return fmt.Errorf("workloadAccountBFF clients require the feature to be enabled")
		}
		return nil
	}
	if len(broker.Clients) < 1 || len(broker.Clients) > 16 {
		return fmt.Errorf("workloadAccountBFF requires between 1 and 16 clients")
	}
	if strings.TrimSpace(c.WorkloadIdentity.Issuer) == "" && len(c.WorkloadIdentity.Providers) == 0 {
		return fmt.Errorf("workloadAccountBFF requires workload identity verification")
	}
	if !c.TenantScopedTokenClaimsV1 {
		return fmt.Errorf("workloadAccountBFF requires tenant-scoped tokens")
	}
	seenSubjects := make(map[string]struct{}, len(broker.Clients))
	for index := range broker.Clients {
		client := &broker.Clients[index]
		client.TenantID = strings.TrimSpace(client.TenantID)
		client.Namespace = strings.TrimSpace(client.Namespace)
		client.ServiceAccount = strings.TrimSpace(client.ServiceAccount)
		client.Audience = strings.TrimSpace(client.Audience)
		client.Role = strings.TrimSpace(client.Role)
		if client.TTLSeconds == 0 {
			client.TTLSeconds = 900
		}
		if !canonicalTenantID(client.TenantID) || client.Namespace != "workload-"+client.TenantID ||
			!validWorkloadAccountName(client.ServiceAccount, 63) || client.Audience != client.ServiceAccount ||
			!validWorkloadAccountName(client.Role, 128) || client.Role == "ADMIN" ||
			client.Role == "COMPANY_ADMIN" || client.Role == "COMPANY_EMPLOYEE" ||
			client.TTLSeconds < 60 || client.TTLSeconds > 3600 ||
			!slices.Contains(c.TenantScopedTokenClaimsV1Tenants, client.TenantID) {
			return fmt.Errorf("workloadAccountBFF client %d is outside the exact tenant workload boundary", index)
		}
		if !validWorkloadAccountScopes(client.Audience, client.Scopes) {
			return fmt.Errorf("workloadAccountBFF client %d has invalid scopes", index)
		}
		if !validWorkloadAccountMemberScopes(client.TenantID, client.MemberScopes) ||
			!validWorkloadAccountBaseRoleScopes(client.Audience, client.TenantID, client.PreviousBaseRoleScopes) ||
			len(client.PreviousBaseRoleScopes) > 0 && slices.Equal(client.PreviousBaseRoleScopes, baseRoleScopes(*client)) {
			return fmt.Errorf("workloadAccountBFF client %d has invalid base role migration", index)
		}
		if len(client.AdditionalRoles) > 8 {
			return fmt.Errorf("workloadAccountBFF client %d has too many additional roles", index)
		}
		previousRole := ""
		for _, extra := range client.AdditionalRoles {
			if !validWorkloadAccountName(extra.Role, 128) || extra.Role <= previousRole ||
				extra.Role == client.Role || !strings.HasPrefix(extra.Role, client.TenantID+"-") ||
				!validWorkloadAccountTenantScopes(client.TenantID, extra.Scopes) {
				return fmt.Errorf("workloadAccountBFF client %d has invalid additional roles", index)
			}
			previousRole = extra.Role
		}
		subject := "system:serviceaccount:" + client.Namespace + ":" + client.ServiceAccount
		if _, duplicate := seenSubjects[subject]; duplicate {
			return fmt.Errorf("workloadAccountBFF contains a duplicate workload subject")
		}
		seenSubjects[subject] = struct{}{}
	}
	return nil
}

func validWorkloadAccountName(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, character := range []byte(value) {
		if strings.IndexByte("abcdefghijklmnopqrstuvwxyz0123456789-", character) < 0 {
			return false
		}
	}
	return true
}

func validWorkloadAccountScopes(audience string, scopes []string) bool {
	if len(scopes) < 1 || len(scopes) > 32 {
		return false
	}
	prefix := audience + ":"
	for index, scope := range scopes {
		if !strings.HasPrefix(scope, prefix) || len(scope) <= len(prefix) || len(scope) > 256 ||
			index > 0 && scopes[index-1] >= scope || !validWorkloadAccountName(strings.TrimPrefix(scope, prefix), 63) {
			return false
		}
	}
	return true
}

func validWorkloadAccountMemberScopes(tenantID string, scopes []string) bool {
	if len(scopes) == 0 {
		return true
	}
	if len(scopes) > 32 || !scopepolicy.ValidCanonicalPermissions(scopes) ||
		!scopepolicy.ValidCanonicalAudienceScopes(scopes) {
		return false
	}
	for _, scope := range scopes {
		if !strings.HasPrefix(scope, tenantID+":") || !strings.HasSuffix(scope, ":self") {
			return false
		}
	}
	return true
}

func validWorkloadAccountBaseRoleScopes(audience, tenantID string, scopes []string) bool {
	if len(scopes) == 0 {
		return true
	}
	if len(scopes) > 64 || !scopepolicy.ValidCanonicalPermissions(scopes) ||
		!scopepolicy.ValidCanonicalAudienceScopes(scopes) {
		return false
	}
	for _, scope := range scopes {
		if strings.HasPrefix(scope, audience+":") ||
			strings.HasPrefix(scope, tenantID+":") && strings.HasSuffix(scope, ":self") {
			continue
		}
		return false
	}
	return true
}

func baseRoleScopes(client WorkloadAccountBFFClientConfig) []string {
	scopes := append(append([]string(nil), client.Scopes...), client.MemberScopes...)
	slices.Sort(scopes)
	return scopes
}

func validWorkloadAccountTenantScopes(tenantID string, scopes []string) bool {
	if len(scopes) < 1 || len(scopes) > 64 ||
		!scopepolicy.ValidCanonicalPermissions(scopes) ||
		!scopepolicy.ValidCanonicalAudienceScopes(scopes) {
		return false
	}
	prefix := tenantID + ":"
	for index, scope := range scopes {
		if !strings.HasPrefix(scope, prefix) || len(scope) <= len(prefix) || len(scope) > 256 ||
			index > 0 && scopes[index-1] >= scope {
			return false
		}
	}
	return true
}

func validAuthenticatedGKEJWKSURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.Port() != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	path := parsed.EscapedPath()
	if host == "container.googleapis.com" {
		return strings.HasPrefix(path, "/v1/projects/") && strings.HasSuffix(path, "/jwks")
	}
	dnsPrefix, found := strings.CutSuffix(host, ".gke.goog")
	return found && dnsPrefix != "" && path == "/openid/v1/jwks"
}

func validInstallationJWKSFileURL(rawURL, clusterRef string) bool {
	return validClusterRef(clusterRef) && rawURL == "file:///app/etc/workload-jwks/"+clusterRef+".json"
}

func loadSecretFile(environmentVariable string, target *string) error {
	path := strings.TrimSpace(os.Getenv(environmentVariable))
	if path == "" {
		return nil
	}
	// #nosec G304 G703 -- the path is supplied only by the trusted deployment
	// manifest and is validated as one bounded regular Secret Manager CSI file.
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s: %w", environmentVariable, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<20 {
		return fmt.Errorf("%s must not point to an empty file and must be a regular file no larger than 1 MiB", environmentVariable)
	}
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return fmt.Errorf("%s could not be read within the 1 MiB limit", environmentVariable)
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return fmt.Errorf("%s points to an empty file", environmentVariable)
	}
	*target = value
	return nil
}

func positiveEnvInt(name string, fallback, maximum int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		if fallback < 1 || fallback > maximum {
			return 0, fmt.Errorf("%s must be between 1 and %d", name, maximum)
		}
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > maximum {
		return 0, fmt.Errorf("%s must be between 1 and %d", name, maximum)
	}
	return value, nil
}

func optionalExpandedValue(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") {
		return ""
	}
	return value
}

func canonicalTenantAllowlist(values []string) ([]string, error) {
	return canonicalNamedTenantAllowlist("tenantScopedTokenClaimsV1Tenants", values)
}

func canonicalNamedTenantAllowlist(name string, values []string) ([]string, error) {
	if len(values) > 128 {
		return nil, fmt.Errorf("%s supports at most 128 tenants", name)
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if !canonicalTenantID(value) {
			return nil, fmt.Errorf("%s contains an invalid tenant", name)
		}
		if _, exists := seen[value]; exists {
			return nil, fmt.Errorf("%s contains a duplicate tenant", name)
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func canonicalTenantID(value string) bool {
	if len(value) < 1 || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, character := range []byte(value) {
		if strings.IndexByte("abcdefghijklmnopqrstuvwxyz0123456789-", character) < 0 {
			return false
		}
	}
	return true
}

func normalizeOrigins(origins []string) ([]string, error) {
	normalized := make([]string, 0, len(origins))
	seen := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		origin = strings.TrimSpace(origin)
		if origin == "*" {
			return nil, fmt.Errorf("http.allowedOrigins must not contain a wildcard")
		}
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.Host == "" || (parsed.Path != "" && parsed.Path != "/") ||
			parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("http.allowedOrigins must contain HTTP(S) origins")
		}
		value := strings.ToLower(parsed.Scheme + "://" + parsed.Host)
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		normalized = append(normalized, value)
	}
	return normalized, nil
}
