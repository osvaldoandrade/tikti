package controllers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// writeReauthenticationError answers the step-up outcomes of a sensitive
// self-service change (e-mail, password, deletion). A missing or wrong
// current password is distinct from an invalid idToken, so a client asks
// for the password again instead of signing in again.
func writeReauthenticationError(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, domain.ErrReauthenticationRequired):
		c.JSON(http.StatusUnauthorized, gin.H{"error": domain.ErrReauthenticationRequired.Error(), "code": "REAUTHENTICATION_REQUIRED"})
	case errors.Is(err, domain.ErrReauthenticationFailed):
		c.JSON(http.StatusUnauthorized, gin.H{"error": domain.ErrReauthenticationFailed.Error(), "code": "REAUTHENTICATION_FAILED"})
	case errors.Is(err, domain.ErrRateLimited):
		c.Header("Retry-After", "60")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": domain.ErrRateLimited.Error()})
	default:
		return false
	}
	return true
}
