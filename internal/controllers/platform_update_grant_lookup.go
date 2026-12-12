package controllers

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// platformUpdateGrantLookupMaxBody bounds one v1 lookup request.
const platformUpdateGrantLookupMaxBody = 4096

// NewPlatformUpdateGrantLookupHandler serves the v1 lookup wire contract
// (docs/openapi/platform-update-grants.yaml). The application mounts it,
// only while platformUpdateGrants.enabled is true, behind the installation
// service key and RequirePlatformUpdateGrantMachineCaller, never a browser
// session. Every failure answers granted=false.
func NewPlatformUpdateGrantLookupHandler(service services.PlatformUpdateGrantService, options ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("X-Content-Type-Options", "nosniff")
		refuse := func(status int) {
			c.AbortWithStatusJSON(status, domain.NotGrantedPlatformUpdateLookup())
		}
		if service == nil {
			refuse(http.StatusServiceUnavailable)
			return
		}
		if c.Request.Method != http.MethodPost || c.Request.URL.RawQuery != "" {
			refuse(http.StatusBadRequest)
			return
		}
		mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
		if err != nil || mediaType != "application/json" {
			refuse(http.StatusUnsupportedMediaType)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, platformUpdateGrantLookupMaxBody))
		decoder.DisallowUnknownFields()
		var request domain.PlatformUpdateGrantLookupRequest
		if err := decoder.Decode(&request); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				refuse(http.StatusRequestEntityTooLarge)
				return
			}
			refuse(http.StatusBadRequest)
			return
		}
		if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			refuse(http.StatusBadRequest)
			return
		}
		if platformUpdateNativeClientFieldRefused(options, request.Authentication) {
			refuse(http.StatusBadRequest)
			return
		}
		c.JSON(http.StatusOK, service.Lookup(c.Request.Context(), request))
	}
}
