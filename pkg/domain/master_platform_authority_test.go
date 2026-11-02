package domain

import "testing"

func TestMasterPlatformAdministratorRolesAcceptOnlyAdminAndTheManagedMasterAIRole(t *testing.T) {
	if MasterAIGatewayAdminRole != "local-tenant-ai-admin" {
		t.Fatalf("MASTER AI admin role drifted: %q", MasterAIGatewayAdminRole)
	}
	for _, test := range []struct {
		name  string
		roles []string
		want  bool
	}{
		{"exact ADMIN", []string{"ADMIN"}, true},
		{"ADMIN with the MASTER AI admin role", []string{"ADMIN", "local-tenant-ai-admin"}, true},
		{"empty", nil, false},
		{"MASTER AI admin role alone", []string{"local-tenant-ai-admin"}, false},
		{"MASTER AI user role", []string{"ADMIN", "local-tenant-ai-user"}, false},
		{"workload AI admin role", []string{"ADMIN", "conveste-ai-admin"}, false},
		{"another tenant role", []string{"ADMIN", "operator"}, false},
		{"AI role plus another role", []string{"ADMIN", "local-tenant-ai-admin", "operator"}, false},
		{"non-canonical order", []string{"local-tenant-ai-admin", "ADMIN"}, false},
		{"duplicate ADMIN", []string{"ADMIN", "ADMIN"}, false},
		{"similarly named ADMIN", []string{"admin"}, false},
		{"padded ADMIN", []string{"ADMIN "}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := MasterPlatformAdministratorRoles(test.roles); got != test.want {
				t.Fatalf("MasterPlatformAdministratorRoles(%q) = %t, want %t", test.roles, got, test.want)
			}
		})
	}
}
