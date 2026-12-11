package introspect

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// Handler is the Gin delivery adapter.
type Handler struct {
	svc       *Service
	discovery map[string]any
}

// NewHandler builds the adapter. svc may be nil when only discovery is served.
func NewHandler(svc *Service, discovery map[string]any) *Handler {
	return &Handler{svc: svc, discovery: discovery}
}

// Discovery handles GET /.well-known/openid-configuration.
func (h *Handler) Discovery(c *gin.Context) {
	c.Header("Cache-Control", "public, max-age=300")
	c.JSON(http.StatusOK, h.discovery)
}

// Introspect handles POST /v1/oauth2/introspect.
func (h *Handler) Introspect(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if c.Request.URL.RawQuery != "" || !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "application/x-www-form-urlencoded") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if err := c.Request.ParseForm(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return
	}
	clientID, secret, ok := c.Request.BasicAuth()
	if ok {
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = c.Request.PostForm.Get("client_id"), c.Request.PostForm.Get("client_secret")
	}
	caller, err := h.svc.Authenticate(c.Request.Context(), clientID, secret)
	if err != nil {
		c.Header("WWW-Authenticate", `Basic realm="tikti"`)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_client"})
		return
	}
	c.JSON(http.StatusOK, h.svc.Introspect(c.Request.Context(), caller, c.Request.PostForm.Get("token")))
}
