package session

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// Principal is the authenticated caller of a self-service request.
type Principal struct {
	UserID    string
	SessionID string
}

// PrincipalResolver validates a self-service idToken.
type PrincipalResolver func(ctx context.Context, idToken string) (Principal, error)

// ActorResolver returns the administrator subject of the current request.
type ActorResolver func(*gin.Context) (string, bool)

// Handler is the Gin delivery adapter.
type Handler struct {
	svc       *Service
	principal PrincipalResolver
	actor     ActorResolver
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, principal PrincipalResolver, actor ActorResolver) *Handler {
	return &Handler{svc: svc, principal: principal, actor: actor}
}

type selfRequest struct {
	IDToken   string `json:"idToken"`
	SessionID string `json:"sessionId"`
}

func (h *Handler) self(c *gin.Context) (*selfRequest, Principal, bool) {
	c.Header("Cache-Control", "no-store")
	var req selfRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.IDToken) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return nil, Principal{}, false
	}
	principal, err := h.principal(c.Request.Context(), req.IDToken)
	if err != nil || principal.UserID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
		return nil, Principal{}, false
	}
	return &req, principal, true
}

// RegisterSelfService mounts /sessions/* on group (typically /v1/accounts).
func (h *Handler) RegisterSelfService(group gin.IRoutes) {
	group.POST("/sessions/list", h.listSelf)
	group.POST("/sessions/revoke", h.revokeSelf)
	group.POST("/sessions/revoke-others", h.revokeOthersSelf)
}

func (h *Handler) listSelf(c *gin.Context) {
	_, principal, ok := h.self(c)
	if !ok {
		return
	}
	sessions, err := h.svc.List(c.Request.Context(), principal.UserID, principal.SessionID)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

func (h *Handler) revokeSelf(c *gin.Context) {
	req, principal, ok := h.self(c)
	if !ok {
		return
	}
	if err := h.svc.Revoke(c.Request.Context(), principal.UserID, req.SessionID, principal.UserID); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) revokeOthersSelf(c *gin.Context) {
	_, principal, ok := h.self(c)
	if !ok {
		return
	}
	revoked, err := h.svc.RevokeOthers(c.Request.Context(), principal.UserID, principal.SessionID, principal.UserID)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"revoked": revoked})
}

// AdminList handles GET /v1/admin/identity/users/:userId/sessions.
func (h *Handler) AdminList(c *gin.Context) {
	sessions, err := h.svc.List(c.Request.Context(), c.Param("userId"), "")
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

// AdminRevoke handles DELETE /v1/admin/identity/users/:userId/sessions/:sessionId.
func (h *Handler) AdminRevoke(c *gin.Context) {
	actor, _ := h.actor(c)
	if err := h.svc.Revoke(c.Request.Context(), c.Param("userId"), c.Param("sessionId"), actor); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// TenantRevoke handles POST /v1/admin/tenants/:tenantId/users/:userId/sessions/revoke.
func (h *Handler) TenantRevoke(c *gin.Context) {
	version, err := h.svc.RevokeTenant(c.Request.Context(), c.Param("userId"), c.Param("tenantId"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"tenantId": c.Param("tenantId"), "userId": c.Param("userId"), "tenantVersion": version})
}

func writeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "session registry unavailable"})
	}
}
