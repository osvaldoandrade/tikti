package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// BindingCookie ties a login to the browser that started it. The __Host-
// prefix pins it to this origin (Secure, Path=/, no Domain).
const (
	BindingCookie     = "__Host-tikti_fed"
	bindingCookieLife = 600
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
	svc      *Service
	cookie   CookieOptions
	actor    ActorResolver
	clientIP func(*gin.Context) string
}

// NewHandler builds the delivery adapter. clientIP may be nil.
func NewHandler(svc *Service, cookie CookieOptions, actor ActorResolver, clientIP func(*gin.Context) string) *Handler {
	if cookie.Name == "" {
		cookie.Name = "tikti_idt"
	}
	if clientIP == nil {
		clientIP = func(c *gin.Context) string { return c.ClientIP() }
	}
	return &Handler{svc: svc, cookie: cookie, actor: actor, clientIP: clientIP}
}

func bindingHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func validBinding(raw string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil && len(decoded) == 32
}

// bindBrowser returns the hash of this browser's binding secret and (re)sets
// the cookie, so it outlives every login it binds. Concurrent logins in one
// browser share the secret.
func (h *Handler) bindBrowser(c *gin.Context) string {
	raw, err := c.Cookie(BindingCookie)
	if err != nil || !validBinding(raw) {
		secret := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, secret); err != nil {
			return ""
		}
		raw = base64.RawURLEncoding.EncodeToString(secret)
	}
	// #nosec G124 -- the binding cookie is always Secure, HttpOnly and Lax.
	http.SetCookie(c.Writer, &http.Cookie{Name: BindingCookie, Value: raw, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: bindingCookieLife})
	return bindingHash(raw)
}

// toProvider redirects to an identity provider. The empty fragment stops the
// browser from carrying the current URL's fragment across the redirect
// (WHATWG Fetch), so this route can never forward a credential off-site.
func toProvider(c *gin.Context, target string) {
	if !strings.Contains(target, "#") {
		target += "#"
	}
	c.Redirect(http.StatusFound, target)
}

func browserBinding(c *gin.Context) string {
	raw, err := c.Cookie(BindingCookie)
	if err != nil || !validBinding(raw) {
		return ""
	}
	return bindingHash(raw)
}

// Login handles GET /oidc/:tenantId/login.
func (h *Handler) Login(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	target, err := h.svc.Begin(c.Request.Context(), LoginRequest{
		TenantID: c.Param("tenantId"), ProviderID: DefaultProvider, ReturnTo: c.Query("returnTo"),
		Binding: h.bindBrowser(c), ClientIP: h.clientIP(c),
	})
	if err != nil {
		writeError(c, err)
		return
	}
	toProvider(c, target)
}

// Callback handles GET /oidc/:tenantId/callback.
func (h *Handler) Callback(c *gin.Context) {
	h.finish(c, DefaultProvider)
}

// ProviderLogin handles GET /federation/:tenantId/:provider/login. The IAM-08
// provider is reachable only through its own routes.
func (h *Handler) ProviderLogin(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if c.Param("provider") == DefaultProvider {
		writeError(c, ErrNotConfigured)
		return
	}
	target, err := h.svc.Begin(c.Request.Context(), LoginRequest{
		TenantID: c.Param("tenantId"), ProviderID: c.Param("provider"), ReturnTo: c.Query("returnTo"),
		Response: c.Query("response"), AppChallenge: c.Query("code_challenge"),
		Binding: h.bindBrowser(c), ClientIP: h.clientIP(c),
	})
	if err != nil {
		writeError(c, err)
		return
	}
	toProvider(c, target)
}

// ProviderCallback handles GET /federation/:tenantId/:provider/callback.
func (h *Handler) ProviderCallback(c *gin.Context) {
	if c.Param("provider") == DefaultProvider {
		c.Header("Cache-Control", "no-store")
		writeError(c, ErrNotConfigured)
		return
	}
	h.finish(c, c.Param("provider"))
}

func (h *Handler) finish(c *gin.Context, providerID string) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	if c.Query("error") != "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "identity provider refused the login"})
		return
	}
	result, err := h.svc.Complete(c.Request.Context(), CallbackRequest{
		TenantID: c.Param("tenantId"), ProviderID: providerID, State: c.Query("state"), Code: c.Query("code"),
		Binding: browserBinding(c), ClientIP: h.clientIP(c),
	})
	if err != nil {
		writeError(c, err)
		return
	}
	returnTo := result.ReturnTo
	if returnTo == "" {
		returnTo = "/"
	}
	// Credentials travel only in the fragment: browsers never send it to a
	// server, so it stays out of access logs and Referer headers.
	switch {
	case result.MFA != nil:
		fragment := url.Values{"methods": {strings.Join(result.MFA.Methods, ",")}, "code": {result.MFA.Kind}}
		if result.MFA.Kind == domain.MFAChallengeEnrollmentRequired {
			fragment.Set("mfaEnrollmentTicket", result.MFA.Credential)
		} else {
			fragment.Set("mfaPendingCredential", result.MFA.Credential)
		}
		c.Redirect(http.StatusFound, returnTo+"#"+fragment.Encode())
	case result.LinkCode != "":
		c.Redirect(http.StatusFound, returnTo+"#"+url.Values{"link_code": {result.LinkCode}, "provider": {result.Provider}}.Encode())
	case result.LoginCode != "":
		c.Redirect(http.StatusFound, returnTo+"#"+url.Values{"login_code": {result.LoginCode}}.Encode())
	default:
		// #nosec G124 -- the session cookie is always Secure, HttpOnly and Lax.
		http.SetCookie(c.Writer, &http.Cookie{
			Name: h.cookie.Name, Value: result.IDToken, Path: "/", Domain: h.cookie.Domain,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: result.ExpiresIn,
		})
		c.Redirect(http.StatusFound, returnTo)
	}
}

type accountRequest struct {
	IDToken      string `json:"idToken"`
	Password     string `json:"password"`
	TenantID     string `json:"tenantId"`
	Provider     string `json:"provider"`
	ReturnTo     string `json:"returnTo"`
	LoginCode    string `json:"loginCode"`
	LinkCode     string `json:"linkCode"`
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
	group.POST("/identities/link/confirm", h.confirmLink)
	group.POST("/identities/unlink", h.unlink)
}

func (h *Handler) redeem(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	tokens, err := h.svc.RedeemLoginCode(c.Request.Context(), req.LoginCode, req.CodeVerifier, h.clientIP(c))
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
	links, err := h.svc.ListLinks(c.Request.Context(), req.IDToken, h.clientIP(c))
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
	target, err := h.svc.BeginLink(c.Request.Context(), LinkRequest{
		IDToken: req.IDToken, Password: req.Password, TenantID: req.TenantID, ProviderID: req.Provider, ReturnTo: req.ReturnTo, ClientIP: h.clientIP(c),
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizationUrl": target})
}

func (h *Handler) confirmLink(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	provider, err := h.svc.ConfirmLink(c.Request.Context(), req.IDToken, req.LinkCode, h.clientIP(c))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"linked": provider})
}

func (h *Handler) unlink(c *gin.Context) {
	req, ok := bindAccount(c)
	if !ok {
		return
	}
	removed, err := h.svc.Unlink(c.Request.Context(), req.IDToken, req.TenantID, req.Provider, h.clientIP(c))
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

// Put handles PUT /v1/admin/tenants/:tenantId/oidc/idp and
// /identity-providers/:provider.
func (h *Handler) Put(c *gin.Context) {
	actor, _ := h.actor(c)
	var req configureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidConfig.Error()})
		return
	}
	provider, ok := h.providerParam(c)
	if !ok {
		writeError(c, ErrNotConfigured)
		return
	}
	view, err := h.svc.Configure(c.Request.Context(), ConfigureCommand{
		TenantID: c.Param("tenantId"), Actor: actor, Issuer: strings.TrimSpace(req.Issuer), ClientID: strings.TrimSpace(req.ClientID),
		ClientSecret: req.ClientSecret, AllowedDomains: req.AllowedDomains, Scopes: req.Scopes,
		ProviderID: provider, Preset: req.Preset, DirectoryTenant: strings.TrimSpace(req.DirectoryTenant), Signup: req.Signup,
	})
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// providerParam names the provider of an admin route. The IAM-08 provider is
// managed only through its own /oidc/idp routes ("" means one of those).
func (h *Handler) providerParam(c *gin.Context) (string, bool) {
	provider := c.Param("provider")
	if provider == "" {
		return DefaultProvider, true
	}
	return provider, provider != DefaultProvider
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
	provider, ok := h.providerParam(c)
	if !ok {
		writeError(c, ErrNotConfigured)
		return
	}
	view, err := h.svc.GetProvider(c.Request.Context(), c.Param("tenantId"), provider)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

// Delete handles DELETE /v1/admin/tenants/:tenantId/oidc/idp and
// /identity-providers/:provider.
func (h *Handler) Delete(c *gin.Context) {
	actor, _ := h.actor(c)
	provider, ok := h.providerParam(c)
	if !ok {
		writeError(c, ErrNotConfigured)
		return
	}
	if err := h.svc.RemoveProvider(c.Request.Context(), c.Param("tenantId"), provider, actor); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func writeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrNotConfigured):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalidConfig), errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrInvalidLinkCode):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrDenied), errors.Is(err, ErrUnauthenticated), errors.Is(err, ErrInvalidLoginCode),
		errors.Is(err, ErrInvalidCredentials), errors.Is(err, ErrMFANeedsApp):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case errors.Is(err, ErrLinkNotAllowed):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, ErrLinkConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, ErrRateLimited):
		c.Header("Retry-After", "300")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oidc identity provider unavailable"})
	}
}
