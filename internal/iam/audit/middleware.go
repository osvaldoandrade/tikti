package audit

import (
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// AuditedPrefixes are the route-template prefixes whose mutations are audited.
var AuditedPrefixes = []string{
	"/v1/admin/",
	"/v1/accounts/status",
	"/v1/accounts/revoke",
	"/v1/accounts/update",
	"/v1/accounts/delete",
	"/v1/workloads/bindings",
	"/v1/workloads/accounts/delete",
	"/identity/v1/workloads/accounts/delete",
	"/v1/tenants/:tenantId/oob/send",
}

var mutatingMethods = []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// MiddlewareOptions configures the HTTP audit middleware.
type MiddlewareOptions struct {
	Sink     Sink
	Actor    func(*gin.Context) (string, bool)
	ClientIP func(*gin.Context) string
	// OnError observes sink failures (metrics); defaults to logging.
	OnError func(error)
}

// ShouldAudit reports whether a method on a route template is audited.
func ShouldAudit(method, route string) bool {
	if route == "" || !slices.Contains(mutatingMethods, method) {
		return false
	}
	for _, prefix := range AuditedPrefixes {
		if strings.HasPrefix(route, prefix) {
			return true
		}
	}
	return false
}

// Middleware records audited requests after the handler chain completes.
// It never reads request or response bodies.
func Middleware(options MiddlewareOptions) gin.HandlerFunc {
	if options.OnError == nil {
		options.OnError = func(err error) { log.Printf("audit sink error: %v", err) }
	}
	return func(c *gin.Context) {
		c.Next()
		route := c.FullPath()
		if options.Sink == nil || !ShouldAudit(c.Request.Method, route) {
			return
		}
		status := c.Writer.Status()
		event := Event{
			Action:   c.Request.Method + " " + route,
			Outcome:  OutcomeFor(status),
			TenantID: c.Param("tenantId"),
			Target:   targetOf(c.Params),
			Details: map[string]string{
				"status": strconv.Itoa(status),
			},
		}
		if options.Actor != nil {
			if actor, ok := options.Actor(c); ok {
				event.Actor = actor
			}
		}
		if options.ClientIP != nil {
			event.SourceIP = options.ClientIP(c)
		}
		if requestID := strings.TrimSpace(c.GetHeader("X-Request-Id")); requestID != "" && len(requestID) <= 128 {
			event.Details["requestId"] = requestID
		}
		if err := options.Sink.Record(c.Request.Context(), event); err != nil {
			options.OnError(err)
		}
	}
}

// OutcomeFor maps an HTTP status to an audit outcome.
func OutcomeFor(status int) string {
	switch {
	case status < 400:
		return OutcomeSuccess
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return OutcomeDenied
	}
	return OutcomeError
}

func targetOf(params gin.Params) string {
	parts := make([]string, 0, len(params))
	for _, param := range params {
		if param.Key == "tenantId" {
			continue
		}
		value := param.Value
		if len(value) > 256 {
			value = value[:256]
		}
		parts = append(parts, param.Key+"="+value)
	}
	return strings.Join(parts, ",")
}
