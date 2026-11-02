package domain

import "slices"

// MasterAIGatewayAdminRole is the tenant AI admin role that Tikti's AI gateway
// identity activation adds to the enabling administrator's direct assignment
// when the AI gateway is enabled in MASTER (AIGatewayAdminRole(MasterTenantID)).
// Activation preserves every existing role and adds only this one.
const MasterAIGatewayAdminRole = MasterTenantID + "-ai-admin"

// MasterPlatformAdministratorRoles reports whether the canonical (sorted,
// de-duplicated) roles of a direct user assignment in MASTER carry the
// recovered platform administrator authority. They must be exactly ADMIN, or
// ADMIN plus the Tikti-managed MASTER AI admin role, because enabling the AI
// gateway in MASTER adds that role to the platform administrator who enables
// it. The AI role holds only tenant-assignable AI scopes and never a platform
// scope. Any other role set, a missing ADMIN, a group assignment or a
// similarly named role still withholds platform authority.
func MasterPlatformAdministratorRoles(roles []string) bool {
	return slices.Equal(roles, []string{string(RoleAdmin)}) ||
		slices.Equal(roles, []string{string(RoleAdmin), MasterAIGatewayAdminRole})
}
