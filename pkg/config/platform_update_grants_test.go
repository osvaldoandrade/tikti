package config

import "testing"

func TestPlatformUpdateGrantsConfig(t *testing.T) {
	defaults, err := LoadConfig(writeTempConfig(t, "port: 8080\n"))
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if defaults.PlatformUpdateGrants.Enabled || defaults.PlatformUpdateGrants.Policy().Valid() {
		t.Fatalf("platform update grants are not off by default: %+v", defaults.PlatformUpdateGrants)
	}
	for _, test := range []struct {
		name          string
		body          string
		ok            bool
		licenseActive bool
	}{
		{"disabled with values", "platformUpdateGrants:\n  installationId: code\n", true, false},
		{"enabled on Code", "platformUpdateGrants:\n  enabled: true\n  installationId: code\n  licenseInstallationId: code\n", true, true},
		{"enabled on a customer", "platformUpdateGrants:\n  enabled: true\n  installationId: customer-one\n  licenseInstallationId: code\n", true, false},
		{"enabled without license installation", "platformUpdateGrants:\n  enabled: true\n  installationId: code\n", true, false},
		{"enabled without installation", "platformUpdateGrants:\n  enabled: true\n  licenseInstallationId: code\n", false, false},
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
