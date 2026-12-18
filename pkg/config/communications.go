package config

import (
	"fmt"
	"strings"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CommunicationsConfig configures the two default-off CFP-122 (platform
// ADR-0032) Communications exchange branches. Every authority-bearing value is
// installation configuration, never request input.
type CommunicationsConfig struct {
	// Workload is the communicationsAccess branch and authority A
	// (/internal/v1/communications-bindings:authorize).
	Workload CommunicationsWorkloadConfig `yaml:"workload"`
	// Service is the Communications service's machine branch and authority B
	// (/internal/v1/communications-grants:authorize).
	Service CommunicationsServiceConfig `yaml:"service"`
}

type CommunicationsWorkloadConfig struct {
	Enabled                  bool   `yaml:"enabled"`
	AuthorityURL             string `yaml:"authorityUrl"`
	AccessTokenTTLSeconds    int    `yaml:"accessTokenTtlSeconds"`
	DependencyTimeoutSeconds int    `yaml:"dependencyTimeoutSeconds"`
	MaximumConcurrent        int    `yaml:"maximumConcurrent"`
	PerIdentityPerMinute     int    `yaml:"perIdentityPerMinute"`
}

// CommunicationsServiceConfig pins the service identity. The namespace
// (code-communications) and ServiceAccount (code-admin-communications) are
// fixed by the contract and are not configurable.
type CommunicationsServiceConfig struct {
	Enabled                  bool   `yaml:"enabled"`
	AuthorityURL             string `yaml:"authorityUrl"`
	Issuer                   string `yaml:"issuer"`
	ClusterRef               string `yaml:"clusterRef"`
	ServiceAccountUID        string `yaml:"serviceAccountUID"`
	AccessTokenTTLSeconds    int    `yaml:"accessTokenTtlSeconds"`
	DependencyTimeoutSeconds int    `yaml:"dependencyTimeoutSeconds"`
	MaximumConcurrent        int    `yaml:"maximumConcurrent"`
	PerIdentityPerMinute     int    `yaml:"perIdentityPerMinute"`
}

func (c *CommunicationsConfig) applyDefaults() {
	w, s := &c.Workload, &c.Service
	w.AuthorityURL, s.AuthorityURL = strings.TrimSpace(w.AuthorityURL), strings.TrimSpace(s.AuthorityURL)
	defaultInt(&w.AccessTokenTTLSeconds, 300)
	defaultInt(&w.DependencyTimeoutSeconds, 2)
	defaultInt(&w.MaximumConcurrent, 8)
	defaultInt(&w.PerIdentityPerMinute, 6)
	defaultInt(&s.AccessTokenTTLSeconds, 300)
	defaultInt(&s.DependencyTimeoutSeconds, 2)
	defaultInt(&s.MaximumConcurrent, 8)
	defaultInt(&s.PerIdentityPerMinute, 60)
}

func defaultInt(value *int, fallback int) {
	if *value == 0 {
		*value = fallback
	}
}

func communicationsBoundsValid(ttl, timeout, concurrent, perMinute int) bool {
	return ttl >= 30 && ttl <= 300 && timeout >= 1 && timeout <= 10 && concurrent >= 1 && concurrent <= 32 &&
		perMinute >= 1 && perMinute <= 60
}

// ValidateCommunications enforces the startup refusals of each enabled
// branch. It never contacts an authority.
func (c Config) ValidateCommunications() error {
	p := c.WorkloadIdentity.Communications
	if !p.Workload.Enabled && !p.Service.Enabled {
		return nil
	}
	if strings.TrimSpace(c.WorkloadIdentity.Audience) != "tikti-workload-exchange" || len(c.WorkloadIdentity.TrustedProviders()) == 0 || !validHTTPSOrigin(c.IssuerBaseURL) {
		return fmt.Errorf("workloadIdentity.communications requires trusted workload providers, the tikti-workload-exchange subject audience and an HTTPS issuer")
	}
	if err := c.WorkloadIdentity.ValidateTrustedProviderUniqueness(); err != nil {
		return err
	}
	for _, provider := range c.WorkloadIdentity.TrustedProviders() {
		if !validClusterRef(provider.ClusterRef) {
			return fmt.Errorf("workloadIdentity.communications requires a clusterRef for every trusted provider")
		}
	}
	if w := p.Workload; w.Enabled {
		if !communications.ValidAuthorityURL(w.AuthorityURL, communications.BindingAuthorityPath) {
			return fmt.Errorf("workloadIdentity.communications.workload.authorityUrl must be HTTPS or http://<svc>.<ns>.svc.cluster.local:<port>%s", communications.BindingAuthorityPath)
		}
		if !communicationsBoundsValid(w.AccessTokenTTLSeconds, w.DependencyTimeoutSeconds, w.MaximumConcurrent, w.PerIdentityPerMinute) {
			return fmt.Errorf("workloadIdentity.communications.workload bounds are invalid")
		}
	}
	if s := p.Service; s.Enabled {
		if !communications.ValidAuthorityURL(s.AuthorityURL, communications.GrantAuthorityPath) {
			return fmt.Errorf("workloadIdentity.communications.service.authorityUrl must be HTTPS or http://<svc>.<ns>.svc.cluster.local:<port>%s", communications.GrantAuthorityPath)
		}
		if !communicationsBoundsValid(s.AccessTokenTTLSeconds, s.DependencyTimeoutSeconds, s.MaximumConcurrent, s.PerIdentityPerMinute) {
			return fmt.Errorf("workloadIdentity.communications.service bounds are invalid")
		}
		trusted := false
		for _, provider := range c.WorkloadIdentity.TrustedProviders() {
			trusted = trusted || provider.Issuer == s.Issuer && provider.ClusterRef == s.ClusterRef
		}
		if !trusted || s.Issuer == "" || !domain.ValidWorkloadObjectUID(s.ServiceAccountUID) {
			return fmt.Errorf("workloadIdentity.communications.service requires an issuer and clusterRef of one trusted provider and the ServiceAccount UID")
		}
	}
	return nil
}
