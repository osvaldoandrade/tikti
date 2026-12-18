package app

import (
	"fmt"
	"time"

	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
)

// newCommunicationsOptions wires the two default-off CFP-122 branches. A
// disabled branch has no authority client and refuses every request with
// CommunicationsFeatureDisabled.
func newCommunicationsOptions(cfg *config.Config, tenants services.CodeQTopicTenantReader) ([]services.WorkloadIdentityServiceOption, error) {
	p := cfg.WorkloadIdentity.Communications
	options := []services.WorkloadIdentityServiceOption{
		services.WithCommunicationsWorkload(services.CommunicationsWorkloadExchangeConfig{}, nil, nil),
		services.WithCommunicationsService(services.CommunicationsServiceExchangeConfig{}, nil, nil),
	}
	if w := p.Workload; w.Enabled {
		client, err := communications.NewBindingClient(w.AuthorityURL, time.Duration(w.DependencyTimeoutSeconds)*time.Second)
		if err != nil {
			return nil, fmt.Errorf("initialize Communications binding authority client: %w", err)
		}
		options[0] = services.WithCommunicationsWorkload(services.CommunicationsWorkloadExchangeConfig{
			Enabled: true, AccessTokenTTL: time.Duration(w.AccessTokenTTLSeconds) * time.Second,
			MaximumConcurrent: w.MaximumConcurrent, PerIdentityPerMinute: w.PerIdentityPerMinute,
		}, client, tenants)
	}
	if s := p.Service; s.Enabled {
		client, err := communications.NewGrantClient(s.AuthorityURL, time.Duration(s.DependencyTimeoutSeconds)*time.Second)
		if err != nil {
			return nil, fmt.Errorf("initialize Communications grant authority client: %w", err)
		}
		options[1] = services.WithCommunicationsService(services.CommunicationsServiceExchangeConfig{
			Enabled: true,
			Identity: services.CommunicationsServiceIdentity{
				Issuer: s.Issuer, ClusterRef: s.ClusterRef, ServiceAccountUID: s.ServiceAccountUID,
			},
			AccessTokenTTL:    time.Duration(s.AccessTokenTTLSeconds) * time.Second,
			MaximumConcurrent: s.MaximumConcurrent, PerIdentityPerMinute: s.PerIdentityPerMinute,
		}, client, tenants)
	}
	return options, nil
}
