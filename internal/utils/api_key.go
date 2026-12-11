package utils

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// ApiKey returns a Gin middleware that accepts X-API-Key and keeps the legacy
// ?key= query parameter for compatibility.
func ApiKey(expected string) gin.HandlerFunc {
	expected = strings.TrimSpace(expected)
	return func(c *gin.Context) {
		if expected == "" {
			// No API Key needed
			c.Next()
			return
		}
		key := strings.TrimSpace(c.GetHeader("X-API-Key"))
		if key == "" {
			key = strings.TrimSpace(c.Query("key"))
		}
		if !constantTimeEqual(key, expected) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key"})
			c.Abort()
			return
		}
		c.Next()
	}
}

// RequiredApiKeyHeader protects high-privilege routes without placing the key
// in URLs, access logs, browser history, or proxy query-string telemetry. An
// empty configured key fails closed.
func RequiredApiKeyHeader(expected string) gin.HandlerFunc {
	expected = strings.TrimSpace(expected)
	return func(c *gin.Context) {
		provided := strings.TrimSpace(c.GetHeader("X-API-Key"))
		query, queryErr := url.ParseQuery(c.Request.URL.RawQuery)
		_, queryKeyPresent := query["key"]
		if expected == "" || queryErr != nil || queryKeyPresent || !constantTimeEqual(provided, expected) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key"})
			c.Abort()
			return
		}
		c.Next()
	}
}

// RequiredAPIKeyHeaderSet is RequiredApiKeyHeader for a rotating set of
// accepted keys. accepted is evaluated per request so expiring keys stop
// working without a restart. Every candidate is compared in constant time.
func RequiredAPIKeyHeaderSet(accepted func() []string) gin.HandlerFunc {
	return func(c *gin.Context) {
		provided := strings.TrimSpace(c.GetHeader("X-API-Key"))
		query, queryErr := url.ParseQuery(c.Request.URL.RawQuery)
		_, queryKeyPresent := query["key"]
		matched := false
		if accepted != nil && provided != "" {
			for _, candidate := range accepted() {
				candidate = strings.TrimSpace(candidate)
				if candidate != "" && constantTimeEqual(provided, candidate) {
					matched = true
				}
			}
		}
		if queryErr != nil || queryKeyPresent || !matched {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key"})
			c.Abort()
			return
		}
		c.Next()
	}
}

func constantTimeEqual(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
