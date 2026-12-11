package config

import (
	"fmt"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// PlatformUpdateGrantsConfig is the CFP-121 platform update grant policy
// (ADR-0031 §1). It is off by default; Phase 1 registers no route and wires
// no service from it.
type PlatformUpdateGrantsConfig struct {
	// Enabled is reserved for the Phase 2 routes and defaults to false.
	Enabled bool `yaml:"enabled"`
	// InstallationID is this installation: the only MASTER_ADMIN scope.
	InstallationID string `yaml:"installationId"`
	// LicenseInstallationID names Code's installation. LICENSE_ADMIN exists
	// only where it equals InstallationID; empty disables LICENSE_ADMIN.
	LicenseInstallationID string `yaml:"licenseInstallationId"`
}

// Policy returns the domain policy. It carries no secret.
func (c PlatformUpdateGrantsConfig) Policy() domain.PlatformUpdateGrantPolicy {
	return domain.PlatformUpdateGrantPolicy{InstallationID: c.InstallationID, LicenseInstallationID: c.LicenseInstallationID}
}

// ValidatePlatformUpdateGrants refuses an enabled policy that cannot
// authorize, and any malformed identifier even while disabled, so that
// enabling later never activates a value nobody validated.
func (c *Config) ValidatePlatformUpdateGrants() error {
	if c == nil {
		return fmt.Errorf("configuration is required")
	}
	grants := c.PlatformUpdateGrants
	if grants.InstallationID != "" && !domain.ValidPlatformUpdateInstallationID(grants.InstallationID) {
		return fmt.Errorf("platformUpdateGrants.installationId must be a lowercase installation ID")
	}
	if grants.LicenseInstallationID != "" && !domain.ValidPlatformUpdateInstallationID(grants.LicenseInstallationID) {
		return fmt.Errorf("platformUpdateGrants.licenseInstallationId must be a lowercase installation ID")
	}
	if grants.Enabled && !grants.Policy().Valid() {
		return fmt.Errorf("platformUpdateGrants.enabled requires installationId")
	}
	return nil
}
