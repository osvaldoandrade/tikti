package oidc

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// CookieOptions configures session delivery.
type CookieOptions struct {
	Name   string
	Domain string
}

// ActorResolver returns the administrator subject of the current request.
type ActorResolver func(*gin.Context) (string, bool)

// Handler is the Gin delivery adapter.
type Handler struct {
	svc    *Service
	cookie CookieOptions
	actor  ActorResolver
}

// NewHandler builds the delivery adapter.
func NewHandler(svc *Service, cookie CookieOptions, actor ActorResolver) *Handler {
	if cookie.Name == "" {
		cookie.Name = "tikti_idt"
	}
	return &Handler{svc: svc, cookie: cookie, actor: actor}
}

// Login handles GET /oidc/:tenantId/login.
func (h *Handler) Login(c *gin.Context) {
	target, err := h.svc.BeginLogin(c.Request.Context(), c.Param("tenantId"), c.Query("returnTo"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, target)
}

// Callback handles GET /oidc/:tenantId/callback.
func (h *Handler) Callback(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if c.Query("error") != "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "identity provider refused the login"})
		return
	}
	result, err := h.svc.Callback(c.Request.Context(), c.Param("tenantId"), c.Query("state"), c.Query("code"))
	if err != nil {
		writeError(c, err)
		return
	}
	// #nosec G124 -- the session cookie is always Secure, HttpOnly and Lax.
	http.SetCookie(c.Writer, &http.Cookie{
		Name: h.cookie.Name, Value: result.IDToken, Path: "/", Domain: h.cookie.Domain,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: result.ExpiresIn,
	})
	returnTo := result.ReturnTo
	if returnTo == "" {
		returnTo = "/"
	}
	c.Redirect(http.StatusFound, returnTo)
}

type configureRequest struct {
	Issuer         string   `json:"issuer"`
	ClientID       string   `json:"clientId"`
	ClientSecret   string   `json:"clientSecret"`
	AllowedDomains []string `json:"allowedDomains"`
	Scopes         []string `json:"scopes"`
}

// Put handles PUT /v1/admin/tenants/:tenantId/oidc/idp.
func (h *Handler) Put(c *gin.Context) {
	actor, _ := h.actor(c)
	var req configureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidConfig.Error()})
		return
	}
	view, err := h.svc.Configure(c.Request.Context(), ConfigureCommand{
		TenantID: c.Param("tenantId"), Actor: actor, Issuer: strings.TrimSpace(req.Issuer), ClientID: strings.TrimSpace(req.ClientID),
		ClientSecret: req.ClientSecret, AllowedDomains: req.AllowedDomains, Scopes: req.Scopes,
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// Get handles GET /v1/admin/tenants/:tenantId/oidc/idp.
func (h *Handler) Get(c *gin.Context) {
	view, err := h.svc.Get(c.Request.Context(), c.Param("tenantId"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// Delete handles DELETE /v1/admin/tenants/:tenantId/oidc/idp.
func (h *Handler) Delete(c *gin.Context) {
	actor, _ := h.actor(c)
	if err := h.svc.Remove(c.Request.Context(), c.Param("tenantId"), actor); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func writeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotConfigured):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalidConfig):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrDenied):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oidc identity provider unavailable"})
	}
}
