package config

import "fmt"

// IAMConfig groups the IAM roadmap features (docs/iam). Every feature is
// default-off and validated independently so enabling one never changes the
// behavior of another.
type IAMConfig struct {
	APIKeys APIKeysConfig `yaml:"apiKeys"`
}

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
