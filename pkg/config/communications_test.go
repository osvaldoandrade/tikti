package config

import (
	"strings"
	"testing"
)

const communicationsCodeCloudIssuer = "https://container.googleapis.com/v1/projects/project-9c21a81d-9fb1-477f-8cb/locations/us-central1/clusters/code-cloud"

func TestCommunicationsConfigDefaultsOff(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, convesteProvidersYAML))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.WorkloadIdentity.Communications
	if p.Workload.Enabled || p.Service.Enabled {
		t.Fatal("Communications must default off")
	}
	if p.Workload.AccessTokenTTLSeconds != 300 || p.Workload.PerIdentityPerMinute != 6 ||
		p.Service.AccessTokenTTLSeconds != 300 || p.Service.PerIdentityPerMinute != 60 {
		t.Fatalf("defaults = %+v", p)
	}
}

func TestCommunicationsConfigStartupRefusals(t *testing.T) {
	valid := "issuerBaseUrl: https://code.codefoundry.cc\n" + convesteProvidersYAML + `  communications:
    workload:
      enabled: true
      authorityUrl: http://code-admin-api.code-admin.svc.cluster.local:8080/internal/v1/communications-bindings:authorize
    service:
      enabled: true
      authorityUrl: https://api.code.codefoundry.cc/internal/v1/communications-grants:authorize
      issuer: ` + communicationsCodeCloudIssuer + `
      clusterRef: code-cloud
      serviceAccountUID: 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d
`
	cfg, err := LoadConfig(writeTempConfig(t, valid))
	if err != nil || !cfg.WorkloadIdentity.Communications.Workload.Enabled || !cfg.WorkloadIdentity.Communications.Service.Enabled {
		t.Fatalf("valid configuration refused: %v", err)
	}
	for name, body := range map[string]string{
		"workload path":     strings.Replace(valid, "communications-bindings:authorize", "communications-grants:authorize", 1),
		"service path":      strings.Replace(valid, "communications-grants:authorize", "codeq-bindings:authorize", 1),
		"plain HTTP":        strings.Replace(valid, "http://code-admin-api.code-admin.svc.cluster.local:8080", "http://api.example.test:8080", 1),
		"subject audience":  strings.Replace(valid, "tikti-workload-exchange", "logs-ingest", 1),
		"issuer origin":     strings.Replace(valid, "https://code.codefoundry.cc", "http://code.codefoundry.cc", 1),
		"untrusted issuer":  strings.Replace(valid, "issuer: "+communicationsCodeCloudIssuer+"\n      clusterRef", "issuer: https://other.example\n      clusterRef", 1),
		"wrong clusterRef":  strings.Replace(valid, "clusterRef: code-cloud\n      serviceAccountUID", "clusterRef: conveste-hostgator\n      serviceAccountUID", 1),
		"missing SA UID":    strings.Replace(valid, "serviceAccountUID: 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", "serviceAccountUID: \"\"", 1),
		"workload TTL":      strings.Replace(valid, "communications-bindings:authorize\n", "communications-bindings:authorize\n      accessTokenTtlSeconds: 301\n", 1),
		"workload limit":    strings.Replace(valid, "communications-bindings:authorize\n", "communications-bindings:authorize\n      perIdentityPerMinute: 61\n", 1),
		"service TTL":       valid + "      accessTokenTtlSeconds: 301\n",
		"service limit":     valid + "      perIdentityPerMinute: 61\n",
		"service timeout":   valid + "      dependencyTimeoutSeconds: 11\n",
		"service inflight":  valid + "      maximumConcurrent: 33\n",
		"workload no url":   strings.Replace(valid, "      authorityUrl: http://code-admin-api.code-admin.svc.cluster.local:8080/internal/v1/communications-bindings:authorize\n", "", 1),
		"no providers":      "issuerBaseUrl: https://code.codefoundry.cc\nworkloadIdentity:\n  audience: tikti-workload-exchange\n  communications:\n    workload:\n      enabled: true\n      authorityUrl: https://api.example.test/internal/v1/communications-bindings:authorize\n",
	} {
		if _, err := LoadConfig(writeTempConfig(t, body)); err == nil {
			t.Fatalf("%s: unsafe Communications configuration accepted", name)
		}
	}
}
