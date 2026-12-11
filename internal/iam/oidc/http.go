package oidc

import (
	"errors"
	"net/http"
	"net/url"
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
	h.finish(c, DefaultProvider)
}

// ProviderLogin handles GET /federation/:tenantId/:provider/login.
func (h *Handler) ProviderLogin(c *gin.Context) {
	target, err := h.svc.Begin(c.Request.Context(), LoginRequest{
		TenantID: c.Param("tenantId"), ProviderID: c.Param("provider"), ReturnTo: c.Query("returnTo"),
		Response: c.Query("response"), AppChallenge: c.Query("code_challenge"),
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, target)
}

// ProviderCallback handles GET /federation/:tenantId/:provider/callback.
func (h *Handler) ProviderCallback(c *gin.Context) {
	h.finish(c, c.Param("provider"))
}

func (h *Handler) finish(c *gin.Context, providerID string) {
	c.Header("Cache-Control", "no-store")
	if c.Query("error") != "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "identity provider refused the login"})
		return
	}
	result, err := h.svc.ProviderCallback(c.Request.Context(), c.Param("tenantId"), providerID, c.Query("state"), c.Query("code"))
	if err != nil {
		writeError(c, err)
		return
	}
	returnTo := result.ReturnTo
	if returnTo == "" {
		returnTo = "/"
	}
	switch {
	case result.MFA != nil:
		// The pending credential travels in the fragment, never to servers.
		fragment := url.Values{"mfaPendingCredential": {result.MFA.Credential}, "methods": {strings.Join(result.MFA.Methods, ",")}, "code": {result.MFA.Kind}}
		c.Redirect(http.StatusFound, returnTo+"#"+fragment.Encode())
	case result.Linked != "":
		c.Redirect(http.StatusFound, withQuery(returnTo, "linked", result.Linked))
	case result.LoginCode != "":
		c.Redirect(http.StatusFound, withQuery(returnTo, "login_code", result.LoginCode))
	default:
		// #nosec G124 -- the session cookie is always Secure, HttpOnly and Lax.
		http.SetCookie(c.Writer, &http.Cookie{
			Name: h.cookie.Name, Value: result.IDToken, Path: "/", Domain: h.cookie.Domain,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: result.ExpiresIn,
		})
		c.Redirect(http.StatusFound, returnTo)
	}
}

func withQuery(target, key, value string) string {
	separator := "?"
	if strings.Contains(target, "?") {
		separator = "&"
	}
	return target + separator + url.QueryEscape(key) + "=" + url.QueryEscape(value)
}

type accountRequest struct {
	IDToken      string `json:"idToken"`
	TenantID     string `json:"tenantId"`
	Provider     string `json:"provider"`
	ReturnTo     string `json:"returnTo"`
	LoginCode    string `json:"loginCode"`
	CodeVerifier string `json:"codeVerifier"`
}

func bindAccount(c *gin.Context) (*accountRequest, bool) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var req accountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return nil, false
	}
	return &req, true
}

// RegisterAccounts mounts the self-service routes on group (/v1/accounts).
func (h *Handler) RegisterAccounts(group gin.IRoutes) {
	group.POST("/federated/token", h.redeem)
	group.POST("/identities/list", h.listLinks)
	group.POST("/identities/link", h.beginLink)
	group.POST("/identities/unlink", h.unlink)
}

func (h *Handler) redeem(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	tokens, err := h.svc.RedeemLoginCode(c.Request.Context(), req.LoginCode, req.CodeVerifier)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, tokens)
}

func (h *Handler) listLinks(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	links, err := h.svc.ListLinks(c.Request.Context(), req.IDToken)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"identities": links})
}

func (h *Handler) beginLink(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	target, err := h.svc.BeginLink(c.Request.Context(), req.IDToken, req.TenantID, req.Provider, req.ReturnTo)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizationUrl": target})
}

func (h *Handler) unlink(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	removed, err := h.svc.Unlink(c.Request.Context(), req.IDToken, req.TenantID, req.Provider)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"removed": removed})
}

type configureRequest struct {
	Preset          string   `json:"preset"`
	DirectoryTenant string   `json:"directoryTenant"`
	Signup          string   `json:"signup"`
	Issuer          string   `json:"issuer"`
	ClientID        string   `json:"clientId"`
	ClientSecret    string   `json:"clientSecret"`
	AllowedDomains  []string `json:"allowedDomains"`
	Scopes          []string `json:"scopes"`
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
		ProviderID: h.providerParam(c), Preset: req.Preset, DirectoryTenant: req.DirectoryTenant, Signup: req.Signup,
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (h *Handler) providerParam(c *gin.Context) string {
	if provider := c.Param("provider"); provider != "" {
		return provider
	}
	return DefaultProvider
}

// List handles GET /v1/admin/tenants/:tenantId/identity-providers.
func (h *Handler) List(c *gin.Context) {
	views, err := h.svc.ListProviders(c.Request.Context(), c.Param("tenantId"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"identityProviders": views})
}

// Get handles GET /v1/admin/tenants/:tenantId/oidc/idp and
// /identity-providers/:provider.
func (h *Handler) Get(c *gin.Context) {
	view, err := h.svc.GetProvider(c.Request.Context(), c.Param("tenantId"), h.providerParam(c))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// Delete handles DELETE /v1/admin/tenants/:tenantId/oidc/idp.
func (h *Handler) Delete(c *gin.Context) {
	actor, _ := h.actor(c)
	if err := h.svc.RemoveProvider(c.Request.Context(), c.Param("tenantId"), h.providerParam(c), actor); err != nil {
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
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrDenied), errors.Is(err, ErrUnauthenticated), errors.Is(err, ErrInvalidLoginCode):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, ErrLinkNotAllowed):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, ErrLinkConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oidc identity provider unavailable"})
	}
}
