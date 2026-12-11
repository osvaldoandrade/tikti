package config

import "testing"

func TestValidateIAMAPIKeysDefaultsAndBounds(t *testing.T) {
	cfg := &Config{}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatalf("disabled feature must validate: %v", err)
	}
	if cfg.IAM.APIKeys.AccessTokenTTLSeconds != 600 || cfg.IAM.APIKeys.MaxKeysPerTenant != 50 {
		t.Fatalf("defaults not applied: %+v", cfg.IAM.APIKeys)
	}
	cases := map[string]func(*Config){
		"ttl too long":      func(c *Config) { c.IAM.APIKeys.AccessTokenTTLSeconds = 7200 },
		"lifetime too long": func(c *Config) { c.IAM.APIKeys.MaxKeyLifetimeDays = 1000 },
		"quota too large":   func(c *Config) { c.IAM.APIKeys.MaxKeysPerTenant = 501 },
		"rate too loose":    func(c *Config) { c.IAM.APIKeys.RateLimit.Requests = 10000 },
		"no signing key":    func(c *Config) { c.JwksPrivateKey = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := &Config{JwksPrivateKey: "pem", IssuerBaseURL: "https://issuer"}
			c.IAM.APIKeys.Enabled = true
			mutate(c)
			if err := c.ValidateIAM(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	ok := &Config{JwksPrivateKey: "pem", IssuerBaseURL: "https://issuer"}
	ok.IAM.APIKeys.Enabled = true
	if err := ok.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
}
