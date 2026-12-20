package recovery

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Handler is the delivery adapter.
type Handler struct {
	svc      *Service
	clientIP func(*gin.Context) string
	actor    func(*gin.Context) (string, bool)
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, clientIP func(*gin.Context) string, actor func(*gin.Context) (string, bool)) *Handler {
	return &Handler{svc: svc, clientIP: clientIP, actor: actor}
}

// Register mounts the self-service routes on group (typically /v1/accounts).
func (h *Handler) Register(group gin.IRoutes) {
	group.POST("/password-reset/request", h.requestReset)
	group.POST("/password-reset/confirm", h.confirmReset)
	group.POST("/email-verification/request", h.requestVerification)
	group.POST("/email-verification/confirm", h.confirmVerification)
	group.POST("/email-verification/status", h.verificationStatus)
}

type body struct {
	Email       string `json:"email"`
	Code        string `json:"code"`
	NewPassword string `json:"newPassword"`
	IDToken     string `json:"idToken"`
}

func (h *Handler) bind(c *gin.Context) (*body, bool) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8<<10)
	var req body
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": domain.ErrInvalidArgument.Error()})
		return nil, false
	}
	return &req, true
}

func (h *Handler) requestReset(c *gin.Context) {
	if req, ok := h.bind(c); ok {
		h.accepted(c, h.svc.RequestPasswordReset(c.Request.Context(), req.Email, h.clientIP(c)))
	}
}

func (h *Handler) confirmReset(c *gin.Context) {
	if req, ok := h.bind(c); ok {
		h.ok(c, h.svc.ConfirmPasswordReset(c.Request.Context(), req.Code, req.NewPassword, h.clientIP(c)))
	}
}

func (h *Handler) requestVerification(c *gin.Context) {
	if req, ok := h.bind(c); ok {
		h.accepted(c, h.svc.RequestEmailVerification(c.Request.Context(), req.IDToken, h.clientIP(c)))
	}
}

func (h *Handler) confirmVerification(c *gin.Context) {
	if req, ok := h.bind(c); ok {
		h.ok(c, h.svc.ConfirmEmailVerification(c.Request.Context(), req.Code, h.clientIP(c)))
	}
}

func (h *Handler) verificationStatus(c *gin.Context) {
	req, ok := h.bind(c)
	if !ok {
		return
	}
	status, err := h.svc.EmailVerificationStatus(c.Request.Context(), req.IDToken)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, status)
}

// AdminReset handles POST /v1/admin/tenants/:tenantId/users/:userId/password-reset.
func (h *Handler) AdminReset(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	actor, ok := h.actor(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
		return
	}
	h.accepted(c, h.svc.AdminRequestPasswordReset(c.Request.Context(), c.Param("tenantId"), c.Param("userId"), actor))
}

func (h *Handler) accepted(c *gin.Context, err error) {
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{})
}

func (h *Handler) ok(c *gin.Context, err error) {
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{})
}

// policyViolation is satisfied by password policy errors (IAM-06).
type policyViolation interface{ PolicyReason() string }

func writeError(c *gin.Context, err error) {
	var violation policyViolation
	switch {
	case errors.As(err, &violation):
		c.JSON(http.StatusBadRequest, gin.H{"error": domain.ErrInvalidArgument.Error(), "reason": violation.PolicyReason()})
	case errors.Is(err, domain.ErrInvalidArgument):
		c.JSON(http.StatusBadRequest, gin.H{"error": domain.ErrInvalidArgument.Error()})
	case errors.Is(err, ErrInvalidCode):
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidCode.Error()})
	case errors.Is(err, ErrUnauthenticated):
		c.JSON(http.StatusUnauthorized, gin.H{"error": ErrUnauthenticated.Error()})
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": ErrNotFound.Error()})
	case errors.Is(err, ErrNotEligible):
		c.JSON(http.StatusForbidden, gin.H{"error": ErrNotEligible.Error()})
	case errors.Is(err, ErrRateLimited):
		c.Header("Retry-After", "900")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": ErrRateLimited.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": ErrUnavailable.Error()})
	}
}
