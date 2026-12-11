package session

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
)

// AssignmentRemovalRoute is the identity-directory route whose success
// removes a user's direct access in a tenant.
const AssignmentRemovalRoute = "/v1/admin/identity/tenants/:tenantId/access-assignments/users/:userId"

// MembershipRevocationHook revokes the user's tenant sessions after a
// successful access-assignment removal. It is installed engine-wide so the
// identity directory stays unaware of sessions (OCP).
func MembershipRevocationHook(svc *Service) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if c.Request.Method != http.MethodDelete || c.FullPath() != AssignmentRemovalRoute || c.Writer.Status() >= 300 {
			return
		}
		if _, err := svc.RevokeTenant(c.Request.Context(), c.Param("userId"), c.Param("tenantId")); err != nil {
			log.Printf("session: tenant revocation after assignment removal failed: %v", err)
		}
	}
}
