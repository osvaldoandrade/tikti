package controllers

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// oobDispatchController generates tenant-scoped OOB codes for an external
// orchestrator. Tikti has no in-process email or queue dispatcher.
type oobDispatchController struct {
	userSvc services.UserService
	cfg     *config.Config
}

func NewOobDispatchController(svc services.UserService, configs ...*config.Config) *oobDispatchController {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	return &oobDispatchController{userSvc: svc, cfg: cfg}
}

func (ctrl *oobDispatchController) Handle(c *gin.Context) {
	tenantID := c.Param("tenantId")
	var req domain.SendOobReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	authContext := authenticationAPIRequestContext(c, ctrl.cfg)
	if subject, ok := CurrentAdminSubject(c); ok {
		authContext = services.WithOOBCaller(authContext, subject)
	}
	if platformOperatorCaller(c) {
		authContext = services.WithPlatformOOBCaller(authContext)
	}
	ch := runCommandAsync(func(context.Context) (interface{}, error) {
		return ctrl.userSvc.SendOobForTenant(authContext, tenantID, req)
	})
	result := <-ch
	if err, ok := result.(error); ok {
		switch err {
		case domain.ErrOOBCodeWithheld:
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "code": "OOB_DELIVERY_REQUIRED"})
		case domain.ErrRateLimited:
			c.Header("Retry-After", "3600")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": domain.ErrRateLimited.Error()})
		case domain.ErrInvalidTenant, domain.ErrInvalidArgument:
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case domain.ErrInvalidCreds:
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		case domain.ErrNotFound:
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": domain.ErrAuthenticationUnavailable.Error()})
		}
		return
	}
	if response, ok := result.(*domain.SendOobTenantResp); ok && response.OobCode == "" {
		// Tikti delivers the code to the account's own address
		// (iam.emailSignIn.deliver); the caller only learns it was accepted.
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.Header(oobDeliveryContractHeader, "tikti")
		c.JSON(http.StatusAccepted, response)
		return
	}
	markExternalOOBDelivery(c)
	c.JSON(http.StatusOK, result)
}

// platformOperatorCaller reports whether the administrator token validated
// for this request carries provenance-bound platform-admin authority, the
// only caller that may still receive a code from this route.
func platformOperatorCaller(c *gin.Context) bool {
	value, exists := c.Get(currentAdminClaimsKey)
	if !exists {
		return false
	}
	claims, ok := value.(jwt.MapClaims)
	return ok && hasPlatformTenantAdminProvenance(claims)
}
