package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// platformUpdateGrantWriteMaxBody bounds one grant, revocation or bootstrap
// request: a grant session carries at most a few hundred bytes of claims.
const platformUpdateGrantWriteMaxBody = 8192

// Stable codes of the grant write routes (docs/openapi/platform-update-grants.yaml).
const (
	PlatformUpdateGrantCodeInvalid      = "PlatformUpdateGrantInvalid"
	PlatformUpdateGrantCodeDenied       = "PlatformUpdateGrantDenied"
	PlatformUpdateGrantCodeStepUp       = "PlatformUpdateStepUpRequired"
	PlatformUpdateGrantCodeExists       = "PlatformUpdateGrantExists"
	PlatformUpdateGrantCodeNotFound     = "PlatformUpdateGrantNotFound"
	PlatformUpdateGrantCodeLastHolder   = "PlatformUpdateGrantLastHolder"
	PlatformUpdateGrantCodeUnauthorized = "PlatformUpdateGrantUnauthorized"
	PlatformUpdateGrantCodeTooLarge     = "PlatformUpdateGrantTooLarge"
	PlatformUpdateGrantCodeMediaType    = "PlatformUpdateGrantUnsupportedMediaType"
	PlatformUpdateGrantCodeUnavailable  = "PlatformUpdateGrantsUnavailable"
)

// PlatformUpdateProjectedTokenVerifier verifies a projected Kubernetes
// ServiceAccount token. The workload identity service implements it.
type PlatformUpdateProjectedTokenVerifier interface {
	VerifyProjectedToken(ctx context.Context, token string) (domain.WorkloadSubject, error)
}

// platformUpdateGrantWireRequest is the delegated grant input: the grantor's
// session as the API verified it. Its basis is always delegated; attach is
// Phase 2b.
type platformUpdateGrantWireRequest struct {
	Version   string                             `json:"version"`
	Principal string                             `json:"principal"`
	Role      domain.PlatformUpdateRole          `json:"role"`
	Scope     string                             `json:"scope"`
	Grantor   string                             `json:"grantor"`
	Session   *domain.PlatformUpdateGrantSession `json:"session"`
	Cluster   *domain.PlatformUpdateClusterOwner `json:"cluster,omitempty"`
}

// platformUpdateGrantWireResponse answers a grant write or a revocation.
type platformUpdateGrantWireResponse struct {
	Version string                      `json:"version"`
	Grant   *domain.PlatformUpdateGrant `json:"grant"`
	// Notification is the event for the cluster's WORKLOAD_ADMINs, for a
	// WORKLOAD_ADMIN grant only. The API delivers it.
	Notification *domain.PlatformUpdateGrantNotification `json:"notification,omitempty"`
	// NotificationUnavailable is true when the grant was written but its
	// notification could not be built; the caller must not skip delivery
	// silently.
	NotificationUnavailable bool `json:"notificationUnavailable,omitempty"`
}

// platformUpdateRevocationWireRequest is a role holder's revocation.
type platformUpdateRevocationWireRequest struct {
	Version string                             `json:"version"`
	GrantID string                             `json:"grantId"`
	Revoker string                             `json:"revoker"`
	Session *domain.PlatformUpdateGrantSession `json:"session"`
	Cluster *domain.PlatformUpdateClusterOwner `json:"cluster,omitempty"`
}

// platformUpdateRetiredRevocationWireRequest is the API's retire path.
type platformUpdateRetiredRevocationWireRequest struct {
	Version    string `json:"version"`
	GrantID    string `json:"grantId"`
	ClusterUID string `json:"clusterUid"`
}

// platformUpdateBootstrapWireRequest is the installation's bootstrap grant;
// the caller is the bearer, never a body field.
type platformUpdateBootstrapWireRequest struct {
	Version   string                    `json:"version"`
	Principal string                    `json:"principal"`
	Role      domain.PlatformUpdateRole `json:"role"`
	Scope     string                    `json:"scope"`
}

// platformUpdateGrantWireError is every refusal of the write routes.
type platformUpdateGrantWireError struct {
	Version string `json:"version"`
	Code    string `json:"code"`
}

// PlatformUpdateGrantHandlerOption configures the grant write, revocation
// and lookup handlers.
type PlatformUpdateGrantHandlerOption func(*platformUpdateGrantHandlerOptions)

type platformUpdateGrantHandlerOptions struct{ nativeClientBinding bool }

// WithPlatformUpdateGrantNativeClientBinding follows
// codeAdminCLISessionBinding. Without it, authentication.nativeClientId and
// authentication.nativeTargetTenantId are refused exactly as an unknown field
// was before the fields existed: the same status and body, before the service
// is called.
func WithPlatformUpdateGrantNativeClientBinding(enabled bool) PlatformUpdateGrantHandlerOption {
	return func(o *platformUpdateGrantHandlerOptions) { o.nativeClientBinding = enabled }
}

// platformUpdateNativeClientFieldRefused reports a nativeClientId or a
// nativeTargetTenantId the handler must refuse as an unknown field.
func platformUpdateNativeClientFieldRefused(options []PlatformUpdateGrantHandlerOption, presented *domain.PlatformUpdateAuthentication) bool {
	var resolved platformUpdateGrantHandlerOptions
	for _, option := range options {
		if option != nil {
			option(&resolved)
		}
	}
	return presented != nil && (presented.NativeClientID != nil || presented.NativeTargetTenantID != nil) && !resolved.nativeClientBinding
}

func platformUpdateGrantRefuse(c *gin.Context, status int, code string) {
	c.Header("Cache-Control", "no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.AbortWithStatusJSON(status, platformUpdateGrantWireError{Version: domain.PlatformUpdateGrantLookupVersion, Code: code})
}

// RequirePlatformUpdateGrantMachineCaller refuses anything a browser sends:
// a Cookie, an Origin or a bearer on a route that the API calls with its
// service credential. A user session is never accepted on these routes.
func RequirePlatformUpdateGrantMachineCaller(allowBearer bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.Request.Header
		if len(header.Values("Cookie")) != 0 || len(header.Values("Origin")) != 0 ||
			(!allowBearer && len(header.Values("Authorization")) != 0) {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		c.Next()
	}
}

// RejectPlatformUpdateGrantPreflight answers a browser preflight on a grant
// path before any CORS middleware can.
func RejectPlatformUpdateGrantPreflight(c *gin.Context) {
	platformUpdateGrantRefuse(c, http.StatusNotFound, PlatformUpdateGrantCodeInvalid)
}

// decodePlatformUpdateGrantBody admits one POST of exactly one JSON object
// with no unknown field and no query string.
func decodePlatformUpdateGrantBody(c *gin.Context, limit int64, into any) (int, string, bool) {
	if c.Request.Method != http.MethodPost || c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery {
		return http.StatusBadRequest, PlatformUpdateGrantCodeInvalid, false
	}
	mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return http.StatusUnsupportedMediaType, PlatformUpdateGrantCodeMediaType, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge, PlatformUpdateGrantCodeTooLarge, false
		}
		return http.StatusBadRequest, PlatformUpdateGrantCodeInvalid, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, PlatformUpdateGrantCodeInvalid, false
	}
	return 0, "", true
}

// platformUpdateGrantFailure maps a service error to a stable answer. Every
// unknown error is unavailable; no message text leaves Tikti.
func platformUpdateGrantFailure(err error) (int, string) {
	switch {
	case errors.Is(err, domain.ErrInvalidArgument):
		return http.StatusBadRequest, PlatformUpdateGrantCodeInvalid
	case errors.Is(err, domain.ErrPlatformUpdateStepUpRequired):
		return http.StatusForbidden, PlatformUpdateGrantCodeStepUp
	case errors.Is(err, domain.ErrPlatformUpdateGrantDenied):
		return http.StatusForbidden, PlatformUpdateGrantCodeDenied
	case errors.Is(err, domain.ErrPlatformUpdateGrantExists):
		return http.StatusConflict, PlatformUpdateGrantCodeExists
	case errors.Is(err, domain.ErrPlatformUpdateGrantLastHolder):
		return http.StatusConflict, PlatformUpdateGrantCodeLastHolder
	case errors.Is(err, domain.ErrPlatformUpdateGrantNotFound):
		return http.StatusNotFound, PlatformUpdateGrantCodeNotFound
	default:
		return http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable
	}
}

// platformUpdateGrantFail answers err with its stable status and code.
func platformUpdateGrantFail(c *gin.Context, err error) {
	status, code := platformUpdateGrantFailure(err)
	platformUpdateGrantRefuse(c, status, code)
}

func platformUpdateGrantWrite(service services.PlatformUpdateGrantService, handle func(*gin.Context)) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("X-Content-Type-Options", "nosniff")
		if service == nil {
			platformUpdateGrantRefuse(c, http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable)
			return
		}
		handle(c)
	}
}

// NewPlatformUpdateGrantHandler serves the delegated grant. The API calls it
// with its service credential and the grantor's verified session.
func NewPlatformUpdateGrantHandler(service services.PlatformUpdateGrantService, options ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc {
	return platformUpdateGrantWrite(service, func(c *gin.Context) {
		var request platformUpdateGrantWireRequest
		if status, code, ok := decodePlatformUpdateGrantBody(c, platformUpdateGrantWriteMaxBody, &request); !ok {
			platformUpdateGrantRefuse(c, status, code)
			return
		}
		if request.Session != nil && platformUpdateNativeClientFieldRefused(options, request.Session.Authentication) {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		if request.Version != domain.PlatformUpdateGrantLookupVersion || request.Session == nil {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		grant, notification, err := service.Grant(c.Request.Context(), domain.PlatformUpdateGrantRequest{
			Principal: request.Principal, Role: request.Role, Scope: request.Scope, Basis: domain.PlatformUpdateGrantBasisDelegated,
			Grantor: request.Grantor, Session: request.Session, Cluster: request.Cluster,
		})
		if grant != nil && (err == nil || errors.Is(err, domain.ErrPlatformUpdateGrantInvariant)) {
			// The grant is written. An unbuildable notification is reported,
			// never hidden.
			c.JSON(http.StatusCreated, platformUpdateGrantWireResponse{Version: domain.PlatformUpdateGrantLookupVersion, Grant: grant,
				Notification: notification, NotificationUnavailable: err != nil})
			return
		}
		if err == nil {
			err = domain.ErrPlatformUpdateGrantUnavailable
		}
		platformUpdateGrantFail(c, err)
	})
}

// NewPlatformUpdateGrantRevokeHandler serves a role holder's revocation by
// grant ID. The API calls it with its service credential and the revoker's
// verified session.
func NewPlatformUpdateGrantRevokeHandler(service services.PlatformUpdateGrantService, options ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc {
	return platformUpdateGrantWrite(service, func(c *gin.Context) {
		var request platformUpdateRevocationWireRequest
		if status, code, ok := decodePlatformUpdateGrantBody(c, platformUpdateGrantWriteMaxBody, &request); !ok {
			platformUpdateGrantRefuse(c, status, code)
			return
		}
		if request.Session != nil && platformUpdateNativeClientFieldRefused(options, request.Session.Authentication) {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		if request.Version != domain.PlatformUpdateGrantLookupVersion || request.Session == nil {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		grant, err := service.Revoke(c.Request.Context(), domain.PlatformUpdateGrantRevocationRequest{
			GrantID: request.GrantID, Revoker: request.Revoker, Session: request.Session, Cluster: request.Cluster,
		})
		if err != nil || grant == nil {
			if err == nil {
				err = domain.ErrPlatformUpdateGrantUnavailable
			}
			platformUpdateGrantFail(c, err)
			return
		}
		c.JSON(http.StatusOK, platformUpdateGrantWireResponse{Version: domain.PlatformUpdateGrantLookupVersion, Grant: grant})
	})
}

// NewPlatformUpdateGrantRetiredRevokeHandler serves the API's retire path, a
// machine principal authenticated by the service credential alone.
func NewPlatformUpdateGrantRetiredRevokeHandler(service services.PlatformUpdateGrantService) gin.HandlerFunc {
	return platformUpdateGrantWrite(service, func(c *gin.Context) {
		var request platformUpdateRetiredRevocationWireRequest
		if status, code, ok := decodePlatformUpdateGrantBody(c, platformUpdateGrantWriteMaxBody, &request); !ok {
			platformUpdateGrantRefuse(c, status, code)
			return
		}
		if request.Version != domain.PlatformUpdateGrantLookupVersion {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		grant, err := service.RevokeRetired(c.Request.Context(), request.GrantID, request.ClusterUID)
		if err != nil || grant == nil {
			if err == nil {
				err = domain.ErrPlatformUpdateGrantUnavailable
			}
			platformUpdateGrantFail(c, err)
			return
		}
		c.JSON(http.StatusOK, platformUpdateGrantWireResponse{Version: domain.PlatformUpdateGrantLookupVersion, Grant: grant})
	})
}

// NewPlatformUpdateGrantBootstrapHandler serves the installation's bootstrap
// grant. The only credential is the bearer: a projected ServiceAccount token
// that the verifier proves and the service matches against bootstrapWorkload.
// A user session never reaches it.
func NewPlatformUpdateGrantBootstrapHandler(service services.PlatformUpdateGrantService, verifier PlatformUpdateProjectedTokenVerifier) gin.HandlerFunc {
	return platformUpdateGrantWrite(service, func(c *gin.Context) {
		if verifier == nil {
			platformUpdateGrantRefuse(c, http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable)
			return
		}
		token, ok := workloadAccountBearer(c.Request.Header.Values("Authorization"))
		if !ok {
			platformUpdateGrantRefuse(c, http.StatusUnauthorized, PlatformUpdateGrantCodeUnauthorized)
			return
		}
		var request platformUpdateBootstrapWireRequest
		if status, code, ok := decodePlatformUpdateGrantBody(c, platformUpdateGrantWriteMaxBody, &request); !ok {
			platformUpdateGrantRefuse(c, status, code)
			return
		}
		if request.Version != domain.PlatformUpdateGrantLookupVersion {
			platformUpdateGrantRefuse(c, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid)
			return
		}
		subject, err := verifier.VerifyProjectedToken(c.Request.Context(), token)
		switch {
		case errors.Is(err, domain.ErrWorkloadTokenInvalid):
			platformUpdateGrantRefuse(c, http.StatusUnauthorized, PlatformUpdateGrantCodeUnauthorized)
			return
		case err != nil:
			platformUpdateGrantRefuse(c, http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable)
			return
		}
		grant, err := service.Bootstrap(c.Request.Context(),
			domain.PlatformUpdateGrantCaller{Kind: domain.PlatformUpdateGrantCallerInstallationWorkload, Workload: &subject},
			domain.PlatformUpdateGrantRequest{Principal: request.Principal, Role: request.Role, Scope: request.Scope,
				Basis: domain.PlatformUpdateGrantBasisBootstrap, Grantor: domain.PlatformUpdateBootstrapGrantor})
		if err != nil || grant == nil {
			if err == nil {
				err = domain.ErrPlatformUpdateGrantUnavailable
			}
			platformUpdateGrantFail(c, err)
			return
		}
		c.JSON(http.StatusCreated, platformUpdateGrantWireResponse{Version: domain.PlatformUpdateGrantLookupVersion, Grant: grant})
	})
}
