package config

import (
	"fmt"
	"time"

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
	// OperatorTenantID is the installation's operator tenant: only its users
	// hold MASTER_ADMIN, LICENSE_ADMIN and WORKLOAD_ADMIN on the
	// installation's own clusters. Required when enabled.
	OperatorTenantID string `yaml:"operatorTenantId"`
	// FreshAuthentication is the recent-authentication proof required for
	// grant writes, and for apply, rollback and license changes through the
	// lookup (ADR-0031 §1 "Fresh sessions").
	FreshAuthentication PlatformUpdateFreshAuthenticationConfig `yaml:"freshAuthentication"`
	// BootstrapWorkload is the installation's workload identity: the
	// Kubernetes ServiceAccount, on one trusted workload-identity provider,
	// that alone may write the bootstrap grants. Never a user session.
	BootstrapWorkload PlatformUpdateBootstrapWorkloadConfig `yaml:"bootstrapWorkload"`
}

// PlatformUpdateBootstrapWorkloadConfig names the bootstrap ServiceAccount.
// ClusterRef is the operator-configured clusterRef of the provider whose
// projected tokens prove it; ServiceAccountUID pins the ServiceAccount object.
type PlatformUpdateBootstrapWorkloadConfig struct {
	ClusterRef        string `yaml:"clusterRef"`
	Namespace         string `yaml:"namespace"`
	ServiceAccount    string `yaml:"serviceAccount"`
	ServiceAccountUID string `yaml:"serviceAccountUid"`
}

func (w PlatformUpdateBootstrapWorkloadConfig) domain() domain.PlatformUpdateBootstrapWorkload {
	return domain.PlatformUpdateBootstrapWorkload{ClusterRef: w.ClusterRef, Namespace: w.Namespace, ServiceAccount: w.ServiceAccount,
		ServiceAccountUID: w.ServiceAccountUID}
}

// PlatformUpdateFreshAuthenticationConfig sets the window and the factor.
type PlatformUpdateFreshAuthenticationConfig struct {
	// MaxAgeSeconds is the longest time since the session's interactive
	// authentication: 60..3600, default 900.
	MaxAgeSeconds int `yaml:"maxAgeSeconds"`
	// AllowSingleFactor drops the MFA requirement. It defaults to false, so
	// the proof requires amr "mfa" unless an installation opts out.
	AllowSingleFactor bool `yaml:"allowSingleFactor"`
}

// FreshAuthenticationPolicy returns the domain policy. Call it after
// ValidatePlatformUpdateGrants applied the default window.
func (c PlatformUpdateGrantsConfig) FreshAuthenticationPolicy() domain.PlatformUpdateFreshAuthenticationPolicy {
	return domain.PlatformUpdateFreshAuthenticationPolicy{
		MaxAge:     time.Duration(c.FreshAuthentication.MaxAgeSeconds) * time.Second,
		RequireMFA: !c.FreshAuthentication.AllowSingleFactor,
	}
}

// Policy returns the domain policy. It carries no secret.
func (c PlatformUpdateGrantsConfig) Policy() domain.PlatformUpdateGrantPolicy {
	return domain.PlatformUpdateGrantPolicy{InstallationID: c.InstallationID, LicenseInstallationID: c.LicenseInstallationID,
		OperatorTenantID: c.OperatorTenantID, BootstrapWorkload: c.BootstrapWorkload.domain()}
}

// ValidatePlatformUpdateGrants refuses an enabled policy that cannot
// authorize, and any malformed identifier even while disabled, so that
// enabling later never activates a value nobody validated.
func (c *Config) ValidatePlatformUpdateGrants() error {
	if c == nil {
		return fmt.Errorf("configuration is required")
	}
	fresh := &c.PlatformUpdateGrants.FreshAuthentication
	if fresh.MaxAgeSeconds == 0 {
		fresh.MaxAgeSeconds = int(domain.DefaultPlatformUpdateFreshAuthenticationMaxAge / time.Second)
	}
	grants := c.PlatformUpdateGrants
	if !grants.FreshAuthenticationPolicy().Valid() {
		return fmt.Errorf("platformUpdateGrants.freshAuthentication.maxAgeSeconds must be between 60 and 3600")
	}
	if grants.InstallationID != "" && !domain.ValidPlatformUpdateInstallationID(grants.InstallationID) {
		return fmt.Errorf("platformUpdateGrants.installationId must be a lowercase installation ID")
	}
	if grants.LicenseInstallationID != "" && !domain.ValidPlatformUpdateInstallationID(grants.LicenseInstallationID) {
		return fmt.Errorf("platformUpdateGrants.licenseInstallationId must be a lowercase installation ID")
	}
	if grants.OperatorTenantID != "" && !domain.ValidPlatformUpdateOperatorTenantID(grants.OperatorTenantID) {
		return fmt.Errorf("platformUpdateGrants.operatorTenantId must be a tenant ID other than the retired default tenant")
	}
	if grants.BootstrapWorkload != (PlatformUpdateBootstrapWorkloadConfig{}) && !grants.BootstrapWorkload.domain().Valid() {
		return fmt.Errorf("platformUpdateGrants.bootstrapWorkload requires a valid clusterRef, namespace, serviceAccount and serviceAccountUid")
	}
	if !grants.Enabled {
		return nil
	}
	if !grants.Policy().Valid() {
		return fmt.Errorf("platformUpdateGrants.enabled requires installationId")
	}
	if grants.OperatorTenantID == "" {
		return fmt.Errorf("platformUpdateGrants.enabled requires operatorTenantId")
	}
	if !grants.BootstrapWorkload.domain().Valid() {
		return fmt.Errorf("platformUpdateGrants.enabled requires bootstrapWorkload")
	}
	// Every grant write appends to the hash-chained trail first, and every
	// fresh-authentication proof reads the session registry; MFA is needed
	// unless the installation opted out of it.
	if !c.IAM.Audit.Enabled {
		return fmt.Errorf("platformUpdateGrants.enabled requires iam.audit.enabled")
	}
	if !c.IAM.Sessions.Enabled {
		return fmt.Errorf("platformUpdateGrants.enabled requires iam.sessions.enabled")
	}
	if !grants.FreshAuthentication.AllowSingleFactor && !c.IAM.MFA.Enabled {
		return fmt.Errorf("platformUpdateGrants.enabled requires iam.mfa.enabled unless freshAuthentication.allowSingleFactor is true")
	}
	return nil
}
