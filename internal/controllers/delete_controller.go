package controllers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// deleteController orchestrates user deletions through the user service.
type deleteController struct {
	userSvc services.UserService
	cfg     *config.Config
}

// NewDeleteController wires dependencies for user deletion endpoints.
func NewDeleteController(svc services.UserService, cfg *config.Config) *deleteController {
	return &deleteController{userSvc: svc, cfg: cfg}
}

// Handle validates the JSON payload, invokes the deletion and returns a toolkit-style response.
func (ctrl *deleteController) Handle(c *gin.Context) {
	var req domain.DeleteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	preventSensitiveResponseCaching(c)
	// The client IP reaches the step-up throttle; the change and its side
	// effects (password history, notifications) outlive a disconnect.
	authContext := context.WithoutCancel(authenticationRequestContext(c, ctrl.cfg))
	ch := runCommandAsync(func(context.Context) (interface{}, error) {
		return nil, ctrl.userSvc.DeleteUser(authContext, req)
	})
	result := <-ch
	if err, ok := result.(error); ok {
		if writeReauthenticationError(c, err) {
			return
		}
		switch {
		case errors.Is(err, domain.ErrInvalidToken), errors.Is(err, domain.ErrInvalidCreds):
			c.JSON(http.StatusUnauthorized, gin.H{"error": domain.ErrInvalidToken.Error()})
		case errors.Is(err, domain.ErrInvalidArgument):
			c.JSON(http.StatusBadRequest, gin.H{"error": domain.ErrInvalidArgument.Error()})
		case errors.Is(err, domain.ErrNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": domain.ErrNotFound.Error()})
		case errors.Is(err, domain.ErrAuthenticationUnavailable):
			writeAuthenticationUnavailable(c, http.StatusServiceUnavailable)
		default:
			writeAuthenticationUnavailable(c)
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"kind": "identitytoolkit#DeleteAccountResponse"})
}
