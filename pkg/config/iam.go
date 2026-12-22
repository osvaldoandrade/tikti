package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// IAMConfig groups the IAM roadmap features (docs/iam). Every feature is
// default-off and validated independently so enabling one never changes the
// behavior of another.
type IAMConfig struct {
	APIKeys       APIKeysConfig       `yaml:"apiKeys"`
	KeyRotation   KeyRotationConfig   `yaml:"keyRotation"`
	MFA           MFAConfig           `yaml:"mfa"`
	Audit         AuditConfig         `yaml:"audit"`
	Sessions      SessionsConfig      `yaml:"sessions"`
	RefreshTokens RefreshTokensConfig `yaml:"refreshTokens"`
	Credentials   CredentialsConfig   `yaml:"credentials"`
	SCIM          SCIMConfig          `yaml:"scim"`
	OIDC          OIDCConfig          `yaml:"oidc"`
	Introspection FeatureToggle       `yaml:"introspection"`
	JIT           JITConfig           `yaml:"jit"`
	AccessReviews AccessReviewsConfig `yaml:"accessReviews"`
	Notifications NotificationsConfig `yaml:"notifications"`
	// AccountRecovery enables password reset and e-mail verification
	// (docs/iam/10-account-recovery.md).
	AccountRecovery AccountRecoveryConfig `yaml:"accountRecovery"`
	// EmailSignIn controls how e-mail sign-in codes from
	// /v1/tenants/{tenantId}/oob/send reach the user.
	EmailSignIn EmailSignInConfig `yaml:"emailSignIn"`
}

// NotificationsConfig selects how identity notification events are delivered.
type NotificationsConfig struct {
	CodeQ CodeQNotificationsConfig `yaml:"codeq"`
}

// CodeQNotificationsConfig publishes events as CodeQ tasks.
type CodeQNotificationsConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Endpoint        string `yaml:"endpoint"`
	Audience        string `yaml:"audience"`
	TenantID        string `yaml:"tenantId"`
	Command         string `yaml:"command"`
	TimeoutMs       int    `yaml:"timeoutMs"`
	TokenTTLSeconds int    `yaml:"tokenTTLSeconds"`
}

// AccountRecoveryConfig configures the reset and verification links.
type AccountRecoveryConfig struct {
	Enabled        bool   `yaml:"enabled"`
	ResetURL       string `yaml:"resetUrl"`
	VerifyEmailURL string `yaml:"verifyEmailUrl"`
}

// EmailSignInConfig makes Tikti deliver e-mail sign-in codes itself. With
// Deliver, /v1/tenants/{tenantId}/oob/send publishes the code through
// iam.notifications.codeq to the account's own address and its response
// carries no oobCode; the caller never holds the credential.
type EmailSignInConfig struct {
	Deliver bool `yaml:"deliver"`
	// SignInURL is the page that completes the sign-in; the code and the
	// address travel in its fragment.
	SignInURL string `yaml:"signInUrl"`
}

// JITConfig controls just-in-time elevation (docs/iam/09).
type JITConfig struct {
	Enabled              bool `yaml:"enabled"`
	MaxDurationMinutes   int  `yaml:"maxDurationMinutes"`
	BreakGlassMaxMinutes int  `yaml:"breakGlassMaxMinutes"`
}

// AccessReviewsConfig controls access reviews (docs/iam/09).
type AccessReviewsConfig struct {
	Enabled         bool `yaml:"enabled"`
	RevokeUndecided bool `yaml:"revokeUndecided"`
}

// FeatureToggle is a feature with no settings besides its flag.
type FeatureToggle struct {
	Enabled bool `yaml:"enabled"`
}

// OIDCConfig controls inbound OIDC federation (docs/iam/08-oidc.md).
type OIDCConfig struct {
	Enabled              bool     `yaml:"enabled"`
	EncryptionKey        string   `yaml:"encryptionKey"`
	EncryptionKeyFile    string   `yaml:"encryptionKeyFile"`
	CookieName           string   `yaml:"cookieName"`
	CookieDomain         string   `yaml:"cookieDomain"`
	AllowedReturnOrigins []string `yaml:"allowedReturnOrigins"`
	ClockSkewSeconds     int      `yaml:"clockSkewSeconds"`
}

// SCIMConfig controls SCIM 2.0 provisioning (docs/iam/07-scim.md).
type SCIMConfig struct {
	Enabled     bool `yaml:"enabled"`
	MaxPageSize int  `yaml:"maxPageSize"`
}

// CredentialsConfig controls lockout and password policy (docs/iam/06).
type CredentialsConfig struct {
	Enabled        bool                 `yaml:"enabled"`
	Lockout        LockoutConfig        `yaml:"lockout"`
	PasswordPolicy PasswordPolicyConfig `yaml:"passwordPolicy"`
}

// LockoutConfig configures progressive lockout and spray detection.
type LockoutConfig struct {
	Threshold             int `yaml:"threshold"`
	BaseSeconds           int `yaml:"baseSeconds"`
	MaxSeconds            int `yaml:"maxSeconds"`
	SprayDistinctAccounts int `yaml:"sprayDistinctAccounts"`
	SprayWindowSeconds    int `yaml:"sprayWindowSeconds"`
}

// PasswordPolicyConfig configures the password rules.
type PasswordPolicyConfig struct {
	MinLength     int               `yaml:"minLength"`
	HistorySize   *int              `yaml:"historySize"`
	BlocklistFile string            `yaml:"blocklistFile"`
	BreachCheck   BreachCheckConfig `yaml:"breachCheck"`
	// RehashToArgon2id upgrades bcrypt verifiers to Argon2id on sign-in.
	RehashToArgon2id bool `yaml:"rehashToArgon2id"`
}

// History returns the effective history size (default 5).
func (p PasswordPolicyConfig) History() int {
	if p.HistorySize == nil {
		return 5
	}
	return *p.HistorySize
}

// BreachCheckConfig configures k-anonymity breach screening.
type BreachCheckConfig struct {
	Enabled    bool   `yaml:"enabled"`
	RangeURL   string `yaml:"rangeUrl"`
	TimeoutMs  int    `yaml:"timeoutMs"`
	FailClosed bool   `yaml:"failClosed"`
}

// RefreshTokensConfig controls rotating refresh tokens (docs/iam/05).
type RefreshTokensConfig struct {
	Enabled                  bool `yaml:"enabled"`
	AbsoluteLifetimeHours    int  `yaml:"absoluteLifetimeHours"`
	IdleTimeoutHours         int  `yaml:"idleTimeoutHours"`
	IDTokenTTLSeconds        int  `yaml:"idTokenTTLSeconds"`
	AccessTokenMaxTTLSeconds int  `yaml:"accessTokenMaxTTLSeconds"`
}

// SessionsConfig controls the session registry (docs/iam/04-sessions.md).
type SessionsConfig struct {
	Enabled            bool `yaml:"enabled"`
	RequireSessionID   bool `yaml:"requireSessionId"`
	MaxSessionsPerUser int  `yaml:"maxSessionsPerUser"`
}

// AuditConfig controls the chained audit trail (docs/iam/03-audit-trail.md).
type AuditConfig struct {
	Enabled   bool  `yaml:"enabled"`
	MaxEvents int64 `yaml:"maxEvents"`
	LogSink   *bool `yaml:"logSink"`
}

// LogSinkEnabled reports whether JSON audit lines are also logged (default true).
func (a AuditConfig) LogSinkEnabled() bool { return a.LogSink == nil || *a.LogSink }

// MFAConfig controls TOTP multi-factor authentication (docs/iam/02-mfa.md).
type MFAConfig struct {
	Enabled             bool           `yaml:"enabled"`
	Issuer              string         `yaml:"issuer"`
	EncryptionKey       string         `yaml:"encryptionKey"`
	EncryptionKeyFile   string         `yaml:"encryptionKeyFile"`
	RequiredForAdmins   bool           `yaml:"requiredForAdmins"`
	ChallengeTTLSeconds int            `yaml:"challengeTTLSeconds"`
	WebAuthn            WebAuthnConfig `yaml:"webauthn"`
}

// WebAuthnConfig is the RP-ID/origin contract for passkeys (docs/iam/02 §3.4).
type WebAuthnConfig struct {
	Enabled       bool     `yaml:"enabled"`
	RPID          string   `yaml:"rpId"`
	RPDisplayName string   `yaml:"rpDisplayName"`
	Origins       []string `yaml:"origins"`
}

// KeyRotationConfig declares overlapping keys (docs/iam/01-signing-key-rotation.md).
// The active keys remain jwksPrivateKey/jwksKeyId, jwtSecret and apiKey.
type KeyRotationConfig struct {
	Enabled                    bool                    `yaml:"enabled"`
	JWTSecretKeyID             string                  `yaml:"jwtSecretKeyId"`
	AdditionalVerificationKeys []VerificationKeyConfig `yaml:"additionalVerificationKeys"`
	PreviousJWTSecrets         []PreviousSecretConfig  `yaml:"previousJwtSecrets"`
	PreviousAPIKeys            []PreviousSecretConfig  `yaml:"previousApiKeys"`
}

// VerificationKeyConfig is an RS256 key that is published and accepted but
// never used to sign. Exactly one PEM source must be set.
type VerificationKeyConfig struct {
	KID            string    `yaml:"kid"`
	PublicKeyPEM   string    `yaml:"publicKeyPem"`
	PrivateKeyPEM  string    `yaml:"privateKeyPem"`
	PrivateKeyFile string    `yaml:"privateKeyFile"`
	PublicKeyFile  string    `yaml:"publicKeyFile"`
	NotAfter       time.Time `yaml:"notAfter"`
}

// PreviousSecretConfig is an HS256 secret or installation API key that is
// still accepted until NotAfter. Exactly one of Value/ValueFile (Secret/
// SecretFile for HS256) must be set.
type PreviousSecretConfig struct {
	KID        string    `yaml:"kid"`
	Secret     string    `yaml:"secret"`
	SecretFile string    `yaml:"secretFile"`
	Value      string    `yaml:"value"`
	ValueFile  string    `yaml:"valueFile"`
	NotAfter   time.Time `yaml:"notAfter"`
}

// Material returns the configured inline value or file name.
func (p PreviousSecretConfig) Material() (inline, file string) {
	if p.Secret != "" || p.SecretFile != "" {
		return p.Secret, p.SecretFile
	}
	return p.Value, p.ValueFile
}

// maxRotationEntries bounds every overlap list.
const maxRotationEntries = 4

// APIKeysConfig controls partner API keys (docs/iam/00-partner-api-keys.md).
type APIKeysConfig struct {
	Enabled               bool            `yaml:"enabled"`
	AccessTokenTTLSeconds int             `yaml:"accessTokenTTLSeconds"`
	MaxKeyLifetimeDays    int             `yaml:"maxKeyLifetimeDays"`
	MaxKeysPerTenant      int             `yaml:"maxKeysPerTenant"`
	RateLimit             RateLimitConfig `yaml:"rateLimit"`
}

func (c *APIKeysConfig) applyDefaults() {
	if c.AccessTokenTTLSeconds == 0 {
		c.AccessTokenTTLSeconds = 600
	}
	if c.MaxKeyLifetimeDays == 0 {
		c.MaxKeyLifetimeDays = 365
	}
	if c.MaxKeysPerTenant == 0 {
		c.MaxKeysPerTenant = 50
	}
	if c.RateLimit.Requests == 0 {
		c.RateLimit.Requests = 60
	}
	if c.RateLimit.WindowSeconds == 0 {
		c.RateLimit.WindowSeconds = 60
	}
}

// ValidateIAM applies IAM defaults and rejects out-of-bounds settings.
func (c *Config) ValidateIAM() error {
	if err := c.validateKeyRotation(); err != nil {
		return err
	}
	if err := c.validateMFA(); err != nil {
		return err
	}
	if c.IAM.Sessions.MaxSessionsPerUser == 0 {
		c.IAM.Sessions.MaxSessionsPerUser = 50
	}
	if c.IAM.Sessions.Enabled && (c.IAM.Sessions.MaxSessionsPerUser < 1 || c.IAM.Sessions.MaxSessionsPerUser > 1000) {
		return fmt.Errorf("iam.sessions.maxSessionsPerUser must be between 1 and 1000")
	}
	if err := c.validateRefreshTokens(); err != nil {
		return err
	}
	if err := c.validateCredentials(); err != nil {
		return err
	}
	if err := c.validateOIDC(); err != nil {
		return err
	}
	if err := c.validateAccountRecovery(); err != nil {
		return err
	}
	jit := &c.IAM.JIT
	if jit.MaxDurationMinutes == 0 {
		jit.MaxDurationMinutes = 480
	}
	if jit.BreakGlassMaxMinutes == 0 {
		jit.BreakGlassMaxMinutes = 60
	}
	if jit.Enabled && (jit.MaxDurationMinutes < 15 || jit.MaxDurationMinutes > 1440 || jit.BreakGlassMaxMinutes < 5 || jit.BreakGlassMaxMinutes > jit.MaxDurationMinutes) {
		return fmt.Errorf("iam.jit durations are outside the reviewed bounds")
	}
	if c.IAM.SCIM.MaxPageSize == 0 {
		c.IAM.SCIM.MaxPageSize = 200
	}
	if c.IAM.SCIM.Enabled && (c.IAM.SCIM.MaxPageSize < 1 || c.IAM.SCIM.MaxPageSize > 1000) {
		return fmt.Errorf("iam.scim.maxPageSize must be between 1 and 1000")
	}
	if c.IAM.Audit.MaxEvents == 0 {
		c.IAM.Audit.MaxEvents = 100000
	}
	if c.IAM.Audit.Enabled && (c.IAM.Audit.MaxEvents < 1000 || c.IAM.Audit.MaxEvents > 10_000_000) {
		return fmt.Errorf("iam.audit.maxEvents must be between 1000 and 10000000")
	}
	keys := &c.IAM.APIKeys
	keys.applyDefaults()
	if !keys.Enabled {
		return nil
	}
	switch {
	case keys.AccessTokenTTLSeconds < 60 || keys.AccessTokenTTLSeconds > 3600:
		return fmt.Errorf("iam.apiKeys.accessTokenTTLSeconds must be between 60 and 3600")
	case keys.MaxKeyLifetimeDays < 1 || keys.MaxKeyLifetimeDays > 730:
		return fmt.Errorf("iam.apiKeys.maxKeyLifetimeDays must be between 1 and 730")
	case keys.MaxKeysPerTenant < 1 || keys.MaxKeysPerTenant > 500:
		return fmt.Errorf("iam.apiKeys.maxKeysPerTenant must be between 1 and 500")
	case keys.RateLimit.Requests < 1 || keys.RateLimit.Requests > 600 || keys.RateLimit.WindowSeconds < 1 || keys.RateLimit.WindowSeconds > 3600:
		return fmt.Errorf("iam.apiKeys.rateLimit is outside the reviewed bounds")
	case c.JwksPrivateKey == "" || c.IssuerBaseURL == "":
		return fmt.Errorf("iam.apiKeys requires the RS256 signing key and issuer")
	}
	return nil
}

func (c *Config) validateKeyRotation() error {
	rotation := c.IAM.KeyRotation
	if !rotation.Enabled {
		return nil
	}
	if len(rotation.AdditionalVerificationKeys) > maxRotationEntries || len(rotation.PreviousJWTSecrets) > maxRotationEntries || len(rotation.PreviousAPIKeys) > maxRotationEntries {
		return fmt.Errorf("iam.keyRotation accepts at most %d entries per list", maxRotationEntries)
	}
	now := time.Now()
	kids := map[string]struct{}{c.JwksKeyID: {}}
	for _, key := range rotation.AdditionalVerificationKeys {
		if key.KID == "" {
			return fmt.Errorf("iam.keyRotation.additionalVerificationKeys entries require a kid")
		}
		if _, duplicate := kids[key.KID]; duplicate {
			return fmt.Errorf("iam.keyRotation kid %q is duplicated", key.KID)
		}
		kids[key.KID] = struct{}{}
		sources := 0
		for _, source := range []string{key.PublicKeyPEM, key.PrivateKeyPEM, key.PrivateKeyFile, key.PublicKeyFile} {
			if source != "" {
				sources++
			}
		}
		if sources != 1 {
			return fmt.Errorf("iam.keyRotation key %q requires exactly one PEM source", key.KID)
		}
		if !key.NotAfter.IsZero() && !key.NotAfter.After(now) {
			return fmt.Errorf("iam.keyRotation key %q notAfter is in the past", key.KID)
		}
	}
	hsKids := map[string]struct{}{}
	if rotation.JWTSecretKeyID != "" {
		hsKids[rotation.JWTSecretKeyID] = struct{}{}
	}
	for name, list := range map[string][]PreviousSecretConfig{"previousJwtSecrets": rotation.PreviousJWTSecrets, "previousApiKeys": rotation.PreviousAPIKeys} {
		for _, entry := range list {
			inline, file := entry.Material()
			if (inline == "") == (file == "") {
				return fmt.Errorf("iam.keyRotation.%s entries require exactly one value source", name)
			}
			if entry.NotAfter.IsZero() || !entry.NotAfter.After(now) {
				return fmt.Errorf("iam.keyRotation.%s entries require a future notAfter", name)
			}
			if name == "previousJwtSecrets" && entry.KID != "" {
				if _, duplicate := hsKids[entry.KID]; duplicate {
					return fmt.Errorf("iam.keyRotation HS256 kid %q is duplicated", entry.KID)
				}
				hsKids[entry.KID] = struct{}{}
			}
		}
	}
	return nil
}

func (c *Config) validateMFA() error {
	m := &c.IAM.MFA
	if m.ChallengeTTLSeconds == 0 {
		m.ChallengeTTLSeconds = 300
	}
	if m.Issuer == "" {
		m.Issuer = "Tikti"
	}
	if !m.Enabled {
		return nil
	}
	if (m.EncryptionKey == "") == (m.EncryptionKeyFile == "") {
		return fmt.Errorf("iam.mfa requires exactly one of encryptionKey or encryptionKeyFile")
	}
	if m.EncryptionKey != "" && len(m.EncryptionKey) < 32 {
		return fmt.Errorf("iam.mfa.encryptionKey must be at least 32 bytes")
	}
	if m.ChallengeTTLSeconds < 60 || m.ChallengeTTLSeconds > 600 {
		return fmt.Errorf("iam.mfa.challengeTTLSeconds must be between 60 and 600")
	}
	if len(m.Issuer) > 64 {
		return fmt.Errorf("iam.mfa.issuer must be at most 64 characters")
	}
	if w := &m.WebAuthn; w.Enabled {
		if w.RPDisplayName == "" {
			w.RPDisplayName = m.Issuer
		}
		if w.RPID == "" || strings.ContainsAny(w.RPID, ":/ ") || len(w.Origins) == 0 {
			return fmt.Errorf("iam.mfa.webauthn requires an rpId (domain) and at least one origin")
		}
		for _, origin := range w.Origins {
			u, err := url.Parse(origin)
			local := err == nil && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
			if err != nil || u.Path != "" && u.Path != "/" || !local && (u.Scheme != "https" || u.Host == "") {
				return fmt.Errorf("iam.mfa.webauthn.origins must be https origins (http only for localhost)")
			}
			host := u.Hostname()
			if host != w.RPID && !strings.HasSuffix(host, "."+w.RPID) && !local {
				return fmt.Errorf("iam.mfa.webauthn origin %q is not within rpId %q", origin, w.RPID)
			}
		}
	}
	return nil
}

func (c *Config) validateRefreshTokens() error {
	r := &c.IAM.RefreshTokens
	if r.AbsoluteLifetimeHours == 0 {
		r.AbsoluteLifetimeHours = 720
	}
	if r.IdleTimeoutHours == 0 {
		r.IdleTimeoutHours = 168
	}
	if !r.Enabled && !c.WorkloadAccountBFF.RefreshTokensRequested() {
		return nil
	}
	switch {
	case r.AbsoluteLifetimeHours < 1 || r.AbsoluteLifetimeHours > 2160:
		return fmt.Errorf("iam.refreshTokens.absoluteLifetimeHours must be between 1 and 2160")
	case r.IdleTimeoutHours < 1 || r.IdleTimeoutHours > r.AbsoluteLifetimeHours:
		return fmt.Errorf("iam.refreshTokens.idleTimeoutHours must be between 1 and absoluteLifetimeHours")
	case r.IDTokenTTLSeconds != 0 && (r.IDTokenTTLSeconds < 300 || r.IDTokenTTLSeconds > 3600):
		return fmt.Errorf("iam.refreshTokens.idTokenTTLSeconds must be 0 or between 300 and 3600")
	case r.AccessTokenMaxTTLSeconds != 0 && (r.AccessTokenMaxTTLSeconds < 300 || r.AccessTokenMaxTTLSeconds > 86400):
		return fmt.Errorf("iam.refreshTokens.accessTokenMaxTTLSeconds must be 0 or between 300 and 86400")
	}
	return nil
}

func (c *Config) validateCredentials() error {
	cred := &c.IAM.Credentials
	l := &cred.Lockout
	defaults := []struct {
		target *int
		value  int
	}{{&l.Threshold, 5}, {&l.BaseSeconds, 60}, {&l.MaxSeconds, 3600}, {&l.SprayDistinctAccounts, 20}, {&l.SprayWindowSeconds, 600},
		{&cred.PasswordPolicy.MinLength, 12}, {&cred.PasswordPolicy.BreachCheck.TimeoutMs, 1500}}
	for _, d := range defaults {
		if *d.target == 0 {
			*d.target = d.value
		}
	}
	if cred.PasswordPolicy.BreachCheck.RangeURL == "" {
		cred.PasswordPolicy.BreachCheck.RangeURL = "https://api.pwnedpasswords.com/range/"
	}
	if !cred.Enabled {
		return nil
	}
	p := cred.PasswordPolicy
	switch {
	case l.Threshold < 3 || l.Threshold > 20:
		return fmt.Errorf("iam.credentials.lockout.threshold must be between 3 and 20")
	case l.BaseSeconds < 1 || l.BaseSeconds > 3600 || l.MaxSeconds < l.BaseSeconds || l.MaxSeconds > 86400:
		return fmt.Errorf("iam.credentials.lockout durations are outside the reviewed bounds")
	case l.SprayDistinctAccounts < 5 || l.SprayDistinctAccounts > 1000 || l.SprayWindowSeconds < 60 || l.SprayWindowSeconds > 86400:
		return fmt.Errorf("iam.credentials.lockout spray settings are outside the reviewed bounds")
	case p.MinLength < 12 || p.MinLength > 64:
		return fmt.Errorf("iam.credentials.passwordPolicy.minLength must be between 12 and 64")
	case p.History() < 0 || p.History() > 24:
		return fmt.Errorf("iam.credentials.passwordPolicy.historySize must be between 0 and 24")
	case p.BreachCheck.Enabled && (p.BreachCheck.TimeoutMs < 100 || p.BreachCheck.TimeoutMs > 10000):
		return fmt.Errorf("iam.credentials.passwordPolicy.breachCheck.timeoutMs must be between 100 and 10000")
	}
	return nil
}

func (c *Config) validateOIDC() error {
	o := &c.IAM.OIDC
	if o.CookieName == "" {
		o.CookieName = "tikti_idt"
	}
	if o.ClockSkewSeconds == 0 {
		o.ClockSkewSeconds = 120
	}
	if !o.Enabled {
		return nil
	}
	if (o.EncryptionKey == "") == (o.EncryptionKeyFile == "") {
		return fmt.Errorf("iam.oidc requires exactly one of encryptionKey or encryptionKeyFile")
	}
	if o.EncryptionKey != "" && len(o.EncryptionKey) < 32 {
		return fmt.Errorf("iam.oidc.encryptionKey must be at least 32 bytes")
	}
	if o.ClockSkewSeconds < 0 || o.ClockSkewSeconds > 600 {
		return fmt.Errorf("iam.oidc.clockSkewSeconds must be between 0 and 600")
	}
	issuerOrigin := ""
	if issuer, err := url.Parse(c.IssuerBaseURL); err == nil && issuer.Host != "" {
		issuerOrigin = strings.ToLower(issuer.Scheme + "://" + issuer.Host)
	}
	for _, origin := range o.AllowedReturnOrigins {
		if !validHTTPSOrigin(origin) && !localHTTPOrigin(origin) {
			return fmt.Errorf("iam.oidc.allowedReturnOrigins entries must be https origins (http only for localhost)")
		}
		// Credentials are delivered to these origins in URL fragments. Tikti's
		// own origin has redirect routes that would carry them off-site.
		if strings.ToLower(strings.TrimRight(strings.TrimSpace(origin), "/")) == issuerOrigin {
			return fmt.Errorf("iam.oidc.allowedReturnOrigins must not include Tikti's own origin (%s)", issuerOrigin)
		}
	}
	if c.IssuerBaseURL == "" {
		return fmt.Errorf("iam.oidc requires issuerBaseUrl for the redirect URI")
	}
	return nil
}

// localHTTPOrigin accepts a plain-http origin on the loopback host, for
// local development of apps that receive federation login codes.
func localHTTPOrigin(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1") &&
		parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == ""
}

// ValidCodeQEndpoint accepts the CodeQ task endpoint: https, or plain http
// only to loopback or an in-cluster service name (*.svc, *.svc.cluster.local),
// whose path is exactly /v1/codeq/tasks. Producer tokens and reset links
// travel in the request, so they must never cross a public network in clear.
func ValidCodeQEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/codeq/tasks" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := strings.ToLower(u.Hostname())
		return host == "localhost" || host == "127.0.0.1" || host == "::1" ||
			strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
	}
	return false
}

func (c *Config) validateAccountRecovery() error {
	q := &c.IAM.Notifications.CodeQ
	if q.Audience == "" {
		q.Audience = "codeq-producer"
	}
	if q.Command == "" {
		q.Command = "IDENTITY_NOTIFICATION"
	}
	if q.TimeoutMs == 0 {
		q.TimeoutMs = 2000
	}
	if q.TokenTTLSeconds == 0 {
		q.TokenTTLSeconds = 60
	}
	q.TenantID = strings.TrimSpace(q.TenantID)
	if q.Enabled {
		switch {
		case !ValidCodeQEndpoint(q.Endpoint):
			return fmt.Errorf("iam.notifications.codeq.endpoint must be https (http only for loopback or *.svc cluster hosts) ending in /v1/codeq/tasks")
		case strings.TrimSpace(q.TenantID) == "":
			return fmt.Errorf("iam.notifications.codeq.tenantId is required")
		case strings.TrimSpace(q.TenantID) == domain.MasterTenantID:
			// Every worker of the queue tenant can read the codes in the
			// payloads; MASTER is shared by the whole platform.
			return fmt.Errorf("iam.notifications.codeq.tenantId must be a tenant dedicated to identity notifications, not the MASTER tenant")
		case strings.TrimSpace(q.Audience) == strings.TrimSpace(c.DefaultAudience):
			return fmt.Errorf("iam.notifications.codeq.audience must differ from defaultAudience (producer tokens are not user tokens)")
		case q.TimeoutMs < 100 || q.TimeoutMs > 10000:
			return fmt.Errorf("iam.notifications.codeq.timeoutMs must be between 100 and 10000")
		case q.TokenTTLSeconds < 30 || q.TokenTTLSeconds > 300:
			return fmt.Errorf("iam.notifications.codeq.tokenTTLSeconds must be between 30 and 300")
		case c.JwksPrivateKey == "" || c.IssuerBaseURL == "":
			return fmt.Errorf("iam.notifications.codeq requires the RS256 signing key and issuer")
		}
	}
	if s := c.IAM.EmailSignIn; s.Deliver {
		if !q.Enabled {
			return fmt.Errorf("iam.emailSignIn.deliver requires iam.notifications.codeq (codes are delivered only through events)")
		}
		if !validActionLink(s.SignInURL) {
			return fmt.Errorf("iam.emailSignIn.signInUrl must be an https URL without fragment (http only for localhost)")
		}
	}
	r := c.IAM.AccountRecovery
	if !r.Enabled {
		return nil
	}
	if !q.Enabled {
		return fmt.Errorf("iam.accountRecovery requires iam.notifications.codeq (codes are delivered only through events)")
	}
	for name, link := range map[string]string{"resetUrl": r.ResetURL, "verifyEmailUrl": r.VerifyEmailURL} {
		if !validActionLink(link) {
			return fmt.Errorf("iam.accountRecovery.%s must be an https URL without fragment (http only for localhost)", name)
		}
	}
	return nil
}

// validActionLink accepts an https URL without credentials or fragment;
// plain http only for localhost development. Codes are appended in the
// fragment, so the link itself must not carry one.
func validActionLink(link string) bool {
	u, err := url.Parse(link)
	local := err == nil && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
	return err == nil && u.Host != "" && u.User == nil && !strings.Contains(link, "#") && (u.Scheme == "https" || local)
}
