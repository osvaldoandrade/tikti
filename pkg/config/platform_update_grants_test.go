package config

import (
	"testing"
	"time"
)

func TestPlatformUpdateGrantsConfig(t *testing.T) {
	defaults, err := LoadConfig(writeTempConfig(t, "port: 8080\n"))
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if defaults.PlatformUpdateGrants.Enabled || defaults.PlatformUpdateGrants.Policy().Valid() {
		t.Fatalf("platform update grants are not off by default: %+v", defaults.PlatformUpdateGrants)
	}
	if fresh := defaults.PlatformUpdateGrants.FreshAuthenticationPolicy(); fresh.MaxAge != 15*time.Minute || !fresh.RequireMFA {
		t.Fatalf("fresh authentication defaults = %+v", fresh)
	}
	const iam = "iam:\n  audit:\n    enabled: true\n  sessions:\n    enabled: true\n  mfa:\n    enabled: true\n    encryptionKey: 0123456789abcdef0123456789abcdef\n"
	const iamNoMFA = "iam:\n  audit:\n    enabled: true\n  sessions:\n    enabled: true\n"
	for _, test := range []struct {
		name          string
		body          string
		ok            bool
		licenseActive bool
	}{
		{"disabled with values", "platformUpdateGrants:\n  installationId: code\n", true, false},
		{"enabled on Code", iam + "platformUpdateGrants:\n  enabled: true\n  installationId: code\n  licenseInstallationId: code\n", true, true},
		{"enabled on a customer", iam + "platformUpdateGrants:\n  enabled: true\n  installationId: customer-one\n  licenseInstallationId: code\n", true, false},
		{"enabled without license installation", iam + "platformUpdateGrants:\n  enabled: true\n  installationId: code\n", true, false},
		{"enabled without installation", iam + "platformUpdateGrants:\n  enabled: true\n  licenseInstallationId: code\n", false, false},
		{"enabled without the audit trail", "iam:\n  sessions:\n    enabled: true\nplatformUpdateGrants:\n  enabled: true\n  installationId: code\n  freshAuthentication:\n    allowSingleFactor: true\n", false, false},
		{"enabled without the session registry", "iam:\n  audit:\n    enabled: true\nplatformUpdateGrants:\n  enabled: true\n  installationId: code\n  freshAuthentication:\n    allowSingleFactor: true\n", false, false},
		{"enabled without MFA", iamNoMFA + "platformUpdateGrants:\n  enabled: true\n  installationId: code\n", false, false},
		{"enabled single factor by choice", iamNoMFA + "platformUpdateGrants:\n  enabled: true\n  installationId: code\n  freshAuthentication:\n    allowSingleFactor: true\n", true, false},
		{"window too short", "platformUpdateGrants:\n  freshAuthentication:\n    maxAgeSeconds: 59\n", false, false},
		{"window too long", "platformUpdateGrants:\n  freshAuthentication:\n    maxAgeSeconds: 3601\n", false, false},
		{"window of five minutes", "platformUpdateGrants:\n  freshAuthentication:\n    maxAgeSeconds: 300\n", true, false},
		{"uppercase installation", "platformUpdateGrants:\n  installationId: Code\n", false, false},
		{"separator in license installation", "platformUpdateGrants:\n  installationId: code\n  licenseInstallationId: co/de\n", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := LoadConfig(writeTempConfig(t, test.body))
			if (err == nil) != test.ok {
				t.Fatalf("LoadConfig() error = %v, want ok %t", err, test.ok)
			}
			if err == nil && cfg.PlatformUpdateGrants.Policy().LicenseAuthority() != test.licenseActive {
				t.Fatalf("LicenseAuthority() = %t, want %t", !test.licenseActive, test.licenseActive)
			}
		})
	}
	var missing *Config
	if err := missing.ValidatePlatformUpdateGrants(); err == nil {
		t.Fatal("nil configuration was accepted")
	}
}
