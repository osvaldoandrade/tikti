package jit

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// ActorResolver returns the administrator subject of the current request.
type ActorResolver func(*gin.Context) (string, bool)

// WriteAuthority reports whether the caller holds identity:write on the path
// tenant (needed to request elevation for someone else).
type WriteAuthority func(*gin.Context) bool

// Handler is the Gin delivery adapter.
type Handler struct {
	svc      *Service
	actor    ActorResolver
	canWrite WriteAuthority
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, actor ActorResolver, canWrite WriteAuthority) *Handler {
	return &Handler{svc: svc, actor: actor, canWrite: canWrite}
}

type requestBody struct {
	UserID          string `json:"userId"`
	Role            string `json:"role"`
	Justification   string `json:"justification"`
	DurationMinutes int    `json:"durationMinutes"`
}

func (h *Handler) command(c *gin.Context) (RequestCommand, bool) {
	actor, ok := h.actor(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
		return RequestCommand{}, false
	}
	var body requestBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalid.Error()})
		return RequestCommand{}, false
	}
	userID := body.UserID
	if userID == "" {
		userID = actor
	}
	if userID != actor && (h.canWrite == nil || !h.canWrite(c)) {
		c.JSON(http.StatusForbidden, gin.H{"error": "requesting elevation for another user requires identity write authority"})
		return RequestCommand{}, false
	}
	return RequestCommand{TenantID: c.Param("tenantId"), UserID: userID, Actor: actor, Role: body.Role, Justification: body.Justification, DurationMinutes: body.DurationMinutes}, true
}

// Request handles POST /access-requests.
func (h *Handler) Request(c *gin.Context) {
	if cmd, ok := h.command(c); ok {
		grant, err := h.svc.Request(c.Request.Context(), cmd)
		respond(c, http.StatusCreated, grant, err)
	}
}

// BreakGlass handles POST /access-requests/break-glass.
func (h *Handler) BreakGlass(c *gin.Context) {
	if cmd, ok := h.command(c); ok {
		grant, err := h.svc.BreakGlass(c.Request.Context(), cmd)
		respond(c, http.StatusCreated, grant, err)
	}
}

// List handles GET /access-requests.
func (h *Handler) List(c *gin.Context) {
	grants, err := h.svc.List(c.Request.Context(), c.Param("tenantId"), c.Query("status"))
	respond(c, http.StatusOK, gin.H{"accessRequests": grants}, err)
}

func (h *Handler) decide(c *gin.Context, decide func(tenantID, id, actor string) (*Grant, error)) {
	actor, ok := h.actor(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
		return
	}
	grant, err := decide(c.Param("tenantId"), c.Param("id"), actor)
	respond(c, http.StatusOK, grant, err)
}

// Approve handles POST /access-requests/:id/approve.
func (h *Handler) Approve(c *gin.Context) {
	h.decide(c, func(t, id, a string) (*Grant, error) { return h.svc.Approve(c.Request.Context(), t, id, a) })
}

// Deny handles POST /access-requests/:id/deny.
func (h *Handler) Deny(c *gin.Context) {
	h.decide(c, func(t, id, a string) (*Grant, error) { return h.svc.Deny(c.Request.Context(), t, id, a) })
}

// Revoke handles POST /access-requests/:id/revoke.
func (h *Handler) Revoke(c *gin.Context) {
	h.decide(c, func(t, id, a string) (*Grant, error) { return h.svc.Revoke(c.Request.Context(), t, id, a) })
}

func respond(c *gin.Context, status int, body any, err error) {
	switch {
	case err == nil:
		c.JSON(status, body)
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ErrSelfApproval):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, ErrState):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access request authority unavailable"})
	}
}
