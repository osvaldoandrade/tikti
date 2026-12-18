package scopepolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestCompiledPolicyVersionDigestAndNamespaceBoundary(t *testing.T) {
	if err := ValidateCompiled(); err != nil {
		t.Fatalf("compiled policy: %v", err)
	}
	digest := sha256.Sum256(manifestJSON)
	if PolicyVersion != "2026-12-18.1" || hex.EncodeToString(digest[:]) != ManifestSHA256 {
		t.Fatalf("unexpected policy identity: %s %x", PolicyVersion, digest)
	}
	tests := []struct {
		scope string
		want  bool
	}{
		{scope: "code-admin:services:read", want: true},
		{scope: "code-admin:runs:create", want: true},
		{scope: "code-admin:runs:admin"},
		{scope: "code-admin:environments:read", want: true},
		{scope: "code-admin:repositories:read", want: true},
		{scope: "code-admin:identity:write", want: true},
		{scope: "code-admin:secrets:read", want: true},
		{scope: "code-admin:secrets:write", want: true},
		{scope: "codeq:claim", want: true},
		{scope: "bereia:read", want: true},
		{scope: "code-admin:tenants:admin"},
		{scope: "code-admin:platform:read"},
		{scope: "code-admin:clusters:read"},
		{scope: "code-admin:identity:read"},
		{scope: "code-admin:owners:delegate"},
		{scope: "code-admin:unknown:read"},
	}
	for _, test := range tests {
		t.Run(test.scope, func(t *testing.T) {
			got, ok := CanonicalPermissions([]string{test.scope})
			if ok != test.want || ok && !reflect.DeepEqual(got, []string{test.scope}) {
				t.Fatalf("CanonicalPermissions(%q) = %q, %v", test.scope, got, ok)
			}
		})
	}
}

func TestCanonicalPermissionsAreSortedUniqueAndDefensive(t *testing.T) {
	input := []string{"scope:z", "scope:a"}
	got, ok := CanonicalPermissions(input)
	if !ok || !reflect.DeepEqual(got, []string{"scope:a", "scope:z"}) ||
		ValidCanonicalPermissions(input) || !ValidCanonicalPermissions(got) {
		t.Fatalf("canonical permissions = %q, %v", got, ok)
	}
	got[0] = "mutated"
	if input[0] != "scope:z" {
		t.Fatal("canonicalization mutated its input")
	}
	for _, invalid := range [][]string{
		{}, {"scope:read", "scope:read"}, {" scope:read"}, {strings.Repeat("x", 129)},
	} {
		if _, ok := CanonicalPermissions(invalid); ok {
			t.Fatalf("invalid permissions accepted: %q", invalid)
		}
	}
}

func TestAudienceScopesUseOnlyExistingReservedNames(t *testing.T) {
	got, ok := CanonicalAudienceScopes([]string{
		" console:clusters:read ", "code-admin:workloads:read", "code-admin:clusters:read", "console:clusters:read",
	})
	want := []string{"code-admin:clusters:read", "code-admin:workloads:read", "console:clusters:read"}
	if !ok || !reflect.DeepEqual(got, want) || !ValidCanonicalAudienceScopes(got) {
		t.Fatalf("unexpected audience scopes: %v ok=%v", got, ok)
	}
	if _, ok := CanonicalAudienceScopes([]string{"code-admin:invented:read"}); ok {
		t.Fatal("accepted an unknown reserved scope")
	}
	for _, enabled := range []string{"code-admin:secrets:read", "code-admin:secrets:write"} {
		if scopes, ok := CanonicalAudienceScopes([]string{enabled}); !ok || !reflect.DeepEqual(scopes, []string{enabled}) {
			t.Fatalf("rejected runtime-backed tenant scope %q for an audience", enabled)
		}
		if RequiresHomeAuthority(enabled) || !TenantRoleAssignable(enabled) {
			t.Fatalf("misclassified runtime-backed tenant scope %q", enabled)
		}
	}
	for _, enabled := range []string{"code-admin:environments:read", "code-admin:repositories:read"} {
		if RequiresHomeAuthority(enabled) || !TenantRoleAssignable(enabled) {
			t.Fatalf("misclassified workload-safe read scope %q", enabled)
		}
	}
	if !RequiresHomeAuthority("code-admin:clusters:read") || RequiresHomeAuthority("code-admin:workloads:read") ||
		!RequiresHomeAuthority("console:clusters:read") || !TenantRoleAssignable("code-admin:workloads:read") ||
		TenantRoleAssignable("code-admin:clusters:read") || TenantRoleAssignable("console:clusters:read") {
		t.Fatal("scope boundary classification mismatch")
	}
}

func TestParseManifestFailsClosed(t *testing.T) {
	valid := []byte(`{"schemaVersion":1,"policyVersion":"v","scopes":[{"scope":"code-admin:test:read","boundary":"tenant","tenantAssignable":true}]}`)
	digest := func(data []byte) string { value := sha256.Sum256(data); return hex.EncodeToString(value[:]) }
	if scopes, err := parseManifest(valid, digest(valid), "v"); err != nil || !scopes["code-admin:test:read"].TenantAssignable {
		t.Fatalf("valid manifest = %#v, %v", scopes, err)
	}
	for _, test := range []struct {
		name                    string
		data                    []byte
		expectedDigest, version string
	}{
		{name: "digest", data: valid, expectedDigest: "wrong", version: "v"},
		{name: "JSON", data: []byte(`{`), version: "v"},
		{name: "schema", data: []byte(`{"schemaVersion":2,"policyVersion":"v","scopes":[]}`), version: "v"},
		{name: "version", data: valid, version: "other"},
		{name: "trailing", data: []byte(string(valid) + ` {}`), version: "v"},
		{name: "empty scope", data: []byte(`{"schemaVersion":1,"policyVersion":"v","scopes":[{"scope":"","boundary":"tenant"}]}`), version: "v"},
		{name: "global assignable", data: []byte(`{"schemaVersion":1,"policyVersion":"v","scopes":[{"scope":"code-admin:test:read","boundary":"global","tenantAssignable":true}]}`), version: "v"},
		{name: "boundary", data: []byte(`{"schemaVersion":1,"policyVersion":"v","scopes":[{"scope":"code-admin:test:read","boundary":"unknown"}]}`), version: "v"},
		{name: "duplicate", data: []byte(`{"schemaVersion":1,"policyVersion":"v","scopes":[{"scope":"code-admin:test:read","boundary":"tenant"},{"scope":"code-admin:test:read","boundary":"tenant"}]}`), version: "v"},
	} {
		t.Run(test.name, func(t *testing.T) {
			expectedDigest := test.expectedDigest
			if expectedDigest == "" {
				expectedDigest = digest(test.data)
			}
			if scopes, err := parseManifest(test.data, expectedDigest, test.version); err == nil || scopes != nil {
				t.Fatalf("invalid manifest accepted: %#v, %v", scopes, err)
			}
		})
	}
}

func TestPlatformDataAccessQueryScopeContract(t *testing.T) {
	for _, scope := range []string{"code-admin:trino:read", "code-admin:trino:write", "code-admin:trino:query"} {
		if !TenantRoleAssignable(scope) {
			t.Fatalf("scope not assignable: %s", scope)
		}
		if _, ok := CanonicalAudienceScopes([]string{scope}); !ok {
			t.Fatalf("scope not canonical: %s", scope)
		}
	}
	if _, ok := CanonicalAudienceScopes([]string{"code-admin:trino:*"}); ok {
		t.Fatal("wildcard granted")
	}
}

// CFP-122 (platform ADR-0032 section 6, contract section 6): read and write
// are tenant role scopes (Tenant Administrator), platform is home platform
// authority only, and the workload scopes send and templates:write can never
// enter a role or an audience ceiling.
func TestCommunicationsScopeReservations(t *testing.T) {
	for _, assignable := range []string{"code-admin:communications:read", "code-admin:communications:write"} {
		if got, ok := CanonicalPermissions([]string{assignable}); !ok || !reflect.DeepEqual(got, []string{assignable}) {
			t.Fatalf("tenant role refused %q", assignable)
		}
		if !TenantRoleAssignable(assignable) || RequiresHomeAuthority(assignable) {
			t.Fatalf("misclassified tenant scope %q", assignable)
		}
		if got, ok := CanonicalAudienceScopes([]string{assignable}); !ok || !reflect.DeepEqual(got, []string{assignable}) {
			t.Fatalf("audience refused %q", assignable)
		}
	}
	platform := "code-admin:communications:platform"
	if _, ok := CanonicalPermissions([]string{platform}); ok || TenantRoleAssignable(platform) || !RequiresHomeAuthority(platform) {
		t.Fatal("platform scope assignable to a tenant role")
	}
	if _, ok := CanonicalAudienceScopes([]string{platform}); !ok {
		t.Fatal("platform scope refused in the home platform audience ceiling")
	}
	for _, workloadOnly := range []string{"code-admin:communications:send", "code-admin:communications:templates:write"} {
		if _, ok := CanonicalPermissions([]string{workloadOnly}); ok {
			t.Fatalf("role accepted workload-only %q", workloadOnly)
		}
		if _, ok := CanonicalPermissions([]string{"code-admin:communications:write", workloadOnly}); ok {
			t.Fatalf("role accepted workload-only %q beside an assignable scope", workloadOnly)
		}
		if _, ok := CanonicalAudienceScopes([]string{workloadOnly}); ok {
			t.Fatalf("audience accepted workload-only %q", workloadOnly)
		}
		if TenantRoleAssignable(workloadOnly) || RequiresHomeAuthority(workloadOnly) {
			t.Fatalf("workload-only %q reachable through a role or home authority", workloadOnly)
		}
	}
	if _, ok := CanonicalPermissions([]string{"code-admin:communications:admin"}); ok {
		t.Fatal("unknown communications scope accepted")
	}
}
