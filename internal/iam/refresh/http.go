package refresh

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// Handler is the Gin delivery adapter.
type Handler struct{ svc *Service }

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type tokenRequest struct {
	RefreshToken string `json:"refreshToken"`
}

// Register mounts the routes on group (typically /v1/accounts).
func (h *Handler) Register(group gin.IRoutes) {
	group.POST("/token/refresh", h.Refresh)
	group.POST("/token/revoke", h.Revoke)
}

// Refresh handles POST /v1/accounts/token/refresh.
func (h *Handler) Refresh(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req tokenRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.RefreshToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	session, err := h.svc.Refresh(c.Request.Context(), req.RefreshToken)
	switch {
	case err == nil:
		c.JSON(http.StatusOK, session)
	case errors.Is(err, ErrConcurrentRefresh):
		c.JSON(http.StatusConflict, gin.H{"error": "concurrent_refresh"})
	case errors.Is(err, ErrInvalidGrant):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_grant"})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
	}
}

// Revoke handles POST /v1/accounts/token/revoke (RFC 7009 semantics).
func (h *Handler) Revoke(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req tokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	if err := h.svc.Revoke(c.Request.Context(), req.RefreshToken); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return
	}
	c.Status(http.StatusOK)
}
