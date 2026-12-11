package audit

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// Handler serves the audit read and verify API.
type Handler struct{ sink *RedisChainSink }

// NewHandler returns the read API over a chained sink.
func NewHandler(sink *RedisChainSink) *Handler { return &Handler{sink: sink} }

func pageParams(c *gin.Context) (string, int) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	return c.Query("cursor"), limit
}

// Tenant handles GET /v1/admin/tenants/:tenantId/audit-events.
func (h *Handler) Tenant(c *gin.Context) {
	cursor, limit := pageParams(c)
	page, err := h.sink.QueryTenant(c.Request.Context(), c.Param("tenantId"), cursor, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid audit query"})
		return
	}
	c.JSON(http.StatusOK, page)
}

// All handles GET /v1/admin/audit-events.
func (h *Handler) All(c *gin.Context) {
	cursor, limit := pageParams(c)
	page, err := h.sink.QueryAll(c.Request.Context(), cursor, limit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid audit query"})
		return
	}
	c.JSON(http.StatusOK, page)
}

// Verify handles GET /v1/admin/audit-events/verify.
func (h *Handler) Verify(c *gin.Context) {
	result, err := h.sink.Verify(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit store unavailable"})
		return
	}
	c.JSON(http.StatusOK, result)
}
