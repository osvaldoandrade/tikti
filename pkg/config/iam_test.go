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

func TestValidateIAMWebAuthnContract(t *testing.T) {
	base := func(rpID string, origins ...string) *Config {
		c := &Config{}
		c.IAM.MFA = MFAConfig{Enabled: true, EncryptionKey: "0123456789abcdef0123456789abcdef", WebAuthn: WebAuthnConfig{Enabled: true, RPID: rpID, Origins: origins}}
		return c
	}
	for name, c := range map[string]*Config{
		"no rp id":          base("", "https://console.example.com"),
		"no origins":        base("example.com"),
		"http origin":       base("example.com", "http://console.example.com"),
		"origin outside rp": base("example.com", "https://console.evil.com"),
		"origin with path":  base("example.com", "https://console.example.com/login"),
		"rp id with scheme": base("https://example.com", "https://example.com"),
	} {
		if c.ValidateIAM() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	for _, c := range []*Config{base("example.com", "https://console.example.com", "https://example.com"), base("example.com", "http://localhost:5173")} {
		if err := c.ValidateIAM(); err != nil {
			t.Fatalf("valid contract rejected: %v", err)
		}
		if c.IAM.MFA.WebAuthn.RPDisplayName != "Tikti" {
			t.Fatal("display name default not applied")
		}
	}
}

func TestValidateIAMRefreshLifetimesServeBrokerClients(t *testing.T) {
	broker := WorkloadAccountBFFConfig{Enabled: true, Clients: []WorkloadAccountBFFClientConfig{{TenantID: "bereia", RefreshTokens: true}}}
	if !broker.RefreshTokensRequested() {
		t.Fatal("an opted-in client must request refresh tokens")
	}
	if (WorkloadAccountBFFConfig{Clients: broker.Clients}).RefreshTokensRequested() {
		t.Fatal("a disabled broker requests nothing")
	}
	cfg := &Config{WorkloadAccountBFF: broker}
	cfg.IAM.RefreshTokens.IdleTimeoutHours = 900
	cfg.IAM.RefreshTokens.AbsoluteLifetimeHours = 720
	if err := cfg.validateRefreshTokens(); err == nil {
		t.Fatal("broker-only refresh tokens must still validate the family lifetimes")
	}
	cfg = &Config{WorkloadAccountBFF: broker}
	if err := cfg.validateRefreshTokens(); err != nil || cfg.IAM.RefreshTokens.AbsoluteLifetimeHours != 720 || cfg.IAM.RefreshTokens.IdleTimeoutHours != 168 {
		t.Fatalf("defaults: %+v %v", cfg.IAM.RefreshTokens, err)
	}
	if cfg.IAM.RefreshTokens.Enabled {
		t.Fatal("a broker client must not enable interactive refresh tokens")
	}
}
