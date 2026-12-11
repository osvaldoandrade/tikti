package review

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// ActorResolver returns the administrator subject of the current request.
type ActorResolver func(*gin.Context) (string, bool)

// Handler is the Gin delivery adapter.
type Handler struct {
	svc   *Service
	actor ActorResolver
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, actor ActorResolver) *Handler { return &Handler{svc: svc, actor: actor} }

func (h *Handler) actorOf(c *gin.Context) (string, bool) {
	actor, ok := h.actor(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
	}
	return actor, ok
}

// Open handles POST /access-reviews.
func (h *Handler) Open(c *gin.Context) {
	actor, ok := h.actorOf(c)
	if !ok {
		return
	}
	var body struct {
		Name      string `json:"name"`
		DueInDays int    `json:"dueInDays"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		respond(c, 0, nil, ErrInvalid)
		return
	}
	review, err := h.svc.Open(c.Request.Context(), c.Param("tenantId"), actor, body.Name, body.DueInDays)
	respond(c, http.StatusCreated, review, err)
}

// List handles GET /access-reviews.
func (h *Handler) List(c *gin.Context) {
	reviews, err := h.svc.List(c.Request.Context(), c.Param("tenantId"))
	respond(c, http.StatusOK, gin.H{"accessReviews": reviews}, err)
}

// Get handles GET /access-reviews/:id.
func (h *Handler) Get(c *gin.Context) {
	review, err := h.svc.Get(c.Request.Context(), c.Param("tenantId"), c.Param("id"))
	respond(c, http.StatusOK, review, err)
}

// Decide handles POST /access-reviews/:id/items/:itemId/decision.
func (h *Handler) Decide(c *gin.Context) {
	actor, ok := h.actorOf(c)
	if !ok {
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		respond(c, 0, nil, ErrInvalid)
		return
	}
	item, err := h.svc.Decide(c.Request.Context(), c.Param("tenantId"), c.Param("id"), c.Param("itemId"), actor, body.Decision, body.Comment)
	respond(c, http.StatusOK, item, err)
}

// Complete handles POST /access-reviews/:id/complete.
func (h *Handler) Complete(c *gin.Context) {
	actor, ok := h.actorOf(c)
	if !ok {
		return
	}
	review, err := h.svc.Complete(c.Request.Context(), c.Param("tenantId"), c.Param("id"), actor)
	respond(c, http.StatusOK, review, err)
}

func respond(c *gin.Context, status int, body any, err error) {
	switch {
	case err == nil:
		c.JSON(status, body)
	case errors.Is(err, ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ErrState):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access review authority unavailable"})
	}
}
