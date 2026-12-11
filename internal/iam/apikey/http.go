package apikey

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const maxFormBytes = 8 << 10

// ActorResolver returns the authenticated administrator subject placed on the
// request by the authorization middleware chain.
type ActorResolver func(*gin.Context) (string, bool)

// ClientIPResolver returns the canonical client address for the request.
type ClientIPResolver func(*gin.Context) string

// Handler is the Gin delivery adapter for the use cases.
type Handler struct {
	svc      *Service
	actor    ActorResolver
	clientIP ClientIPResolver
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, actor ActorResolver, clientIP ClientIPResolver) *Handler {
	if clientIP == nil {
		clientIP = func(c *gin.Context) string { return c.ClientIP() }
	}
	return &Handler{svc: svc, actor: actor, clientIP: clientIP}
}

type createRequest struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Audience     string   `json:"audience"`
	Scopes       []string `json:"scopes"`
	AllowedCIDRs []string `json:"allowedCidrs"`
	TTLDays      int      `json:"ttlDays"`
}

type rotateRequest struct {
	OverlapSeconds int `json:"overlapSeconds"`
}

// Create handles POST /v1/admin/tenants/:tenantId/api-keys.
func (h *Handler) Create(c *gin.Context) {
	actor, ok := h.requireActor(c)
	if !ok {
		return
	}
	var req createRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.TTLDays <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidArgument.Error()})
		return
	}
	issued, err := h.svc.Create(c.Request.Context(), CreateCommand{
		TenantID: c.Param("tenantId"), Actor: actor, Name: req.Name, Description: req.Description,
		Audience: req.Audience, Scopes: req.Scopes, AllowedCIDRs: req.AllowedCIDRs,
		TTL: time.Duration(req.TTLDays) * 24 * time.Hour,
	})
	if err != nil {
		writeAdminError(c, err)
		return
	}
	noStore(c)
	c.JSON(http.StatusCreated, issued)
}

// List handles GET /v1/admin/tenants/:tenantId/api-keys.
func (h *Handler) List(c *gin.Context) {
	views, err := h.svc.List(c.Request.Context(), c.Param("tenantId"))
	if err != nil {
		writeAdminError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"apiKeys": views})
}

// Get handles GET /v1/admin/tenants/:tenantId/api-keys/:keyId.
func (h *Handler) Get(c *gin.Context) {
	view, err := h.svc.Get(c.Request.Context(), c.Param("tenantId"), c.Param("keyId"))
	if err != nil {
		writeAdminError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// Rotate handles POST /v1/admin/tenants/:tenantId/api-keys/:keyId/rotate.
func (h *Handler) Rotate(c *gin.Context) {
	actor, ok := h.requireActor(c)
	if !ok {
		return
	}
	var req rotateRequest
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil || req.OverlapSeconds < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidArgument.Error()})
			return
		}
	}
	issued, err := h.svc.Rotate(c.Request.Context(), c.Param("tenantId"), c.Param("keyId"), actor, time.Duration(req.OverlapSeconds)*time.Second)
	if err != nil {
		writeAdminError(c, err)
		return
	}
	noStore(c)
	c.JSON(http.StatusOK, issued)
}

// Revoke handles DELETE /v1/admin/tenants/:tenantId/api-keys/:keyId.
func (h *Handler) Revoke(c *gin.Context) {
	actor, ok := h.requireActor(c)
	if !ok {
		return
	}
	view, err := h.svc.Revoke(c.Request.Context(), c.Param("tenantId"), c.Param("keyId"), actor)
	if err != nil {
		writeAdminError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// Token handles POST /v1/oauth2/token (RFC 6749 §4.4).
func (h *Handler) Token(c *gin.Context) {
	noStore(c)
	c.Header("Pragma", "no-cache")
	if c.Request.URL.RawQuery != "" {
		// Credentials and grant parameters must never travel in the URL.
		oauthError(c, http.StatusBadRequest, "invalid_request")
		return
	}
	if !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "application/x-www-form-urlencoded") {
		oauthError(c, http.StatusBadRequest, "invalid_request")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxFormBytes)
	if err := c.Request.ParseForm(); err != nil {
		oauthError(c, http.StatusBadRequest, "invalid_request")
		return
	}
	form := c.Request.PostForm
	if form.Get("grant_type") != GrantTypeClientCredentials {
		oauthError(c, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	clientID, secret, ok := clientAuthentication(c, form)
	if !ok {
		c.Header("WWW-Authenticate", `Basic realm="tikti"`)
		oauthError(c, http.StatusUnauthorized, "invalid_client")
		return
	}
	token, err := h.svc.IssueToken(c.Request.Context(), IssueTokenCommand{
		KeyID: clientID, Credential: secret, Scopes: strings.Fields(form.Get("scope")), SourceIP: h.clientIP(c),
	})
	switch {
	case err == nil:
	case errors.Is(err, ErrInvalidCredential):
		c.Header("WWW-Authenticate", `Basic realm="tikti"`)
		oauthError(c, http.StatusUnauthorized, "invalid_client")
		return
	case errors.Is(err, ErrInvalidScope):
		oauthError(c, http.StatusBadRequest, "invalid_scope")
		return
	case errors.Is(err, ErrRateLimited):
		c.Header("Retry-After", "60")
		oauthError(c, http.StatusTooManyRequests, "slow_down")
		return
	default:
		oauthError(c, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"access_token": token.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   token.ExpiresIn,
		"scope":        strings.Join(token.Scopes, " "),
	})
}

// clientAuthentication accepts exactly one of HTTP Basic or form credentials.
func clientAuthentication(c *gin.Context, form url.Values) (string, string, bool) {
	basicID, basicSecret, hasBasic := c.Request.BasicAuth()
	formSecret := form.Get("client_secret")
	if hasBasic && formSecret != "" {
		return "", "", false
	}
	if hasBasic {
		id, idErr := url.QueryUnescape(basicID)
		secret, secretErr := url.QueryUnescape(basicSecret)
		return id, secret, idErr == nil && secretErr == nil && secret != ""
	}
	return form.Get("client_id"), formSecret, formSecret != ""
}

func (h *Handler) requireActor(c *gin.Context) (string, bool) {
	if h.actor == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
		return "", false
	}
	actor, ok := h.actor(c)
	if !ok || strings.TrimSpace(actor) == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing administrator identity"})
		return "", false
	}
	return actor, true
}

func writeAdminError(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrInvalidArgument), errors.Is(err, ErrInvalidScope), errors.Is(err, ErrInvalidAudience):
		status = http.StatusBadRequest
	case errors.Is(err, ErrQuotaExceeded), errors.Is(err, ErrRevoked), errors.Is(err, ErrConflict):
		status = http.StatusConflict
	case errors.Is(err, ErrUnavailable):
		status = http.StatusServiceUnavailable
	}
	message := err.Error()
	if status == http.StatusInternalServerError {
		message = "api key operation failed"
	}
	c.JSON(status, gin.H{"error": message})
}

func oauthError(c *gin.Context, status int, code string) {
	c.AbortWithStatusJSON(status, gin.H{"error": code})
}

func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
}
