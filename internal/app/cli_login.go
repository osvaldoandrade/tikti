package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func setupCLILogin(engine *gin.Engine, apiKeyGuard gin.HandlerFunc, b *nativeauth.CLIBroker, limiter nativeauth.AttemptLimiter) {
	r := engine.Group("/v1/accounts/cli/login", apiKeyGuard, func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Next()
	})
	r.POST("/start", func(c *gin.Context) {
		var in nativeauth.CLIStart
		if !cliBody(c, &in) {
			return
		}
		allowed, err := limiter.AllowAuthenticationAttempt(c.Request.Context(), "cli:start", "code-admin", 120, time.Minute)
		if err != nil {
			cliResult(c, nil, nativeauth.ErrUnavailable)
			return
		}
		if !allowed {
			c.Header("Retry-After", "60")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "rate_limited"})
			return
		}
		id, err := b.Start(c.Request.Context(), in)
		cliResult(c, gin.H{"request": id, "expiresIn": int(nativeauth.RequestTTL.Seconds())}, err)
	})
	r.GET("/request/:id", func(c *gin.Context) {
		out, err := b.Inspect(c.Request.Context(), c.Param("id"))
		cliResult(c, out, err)
	})
	r.POST("/preview", func(c *gin.Context) {
		var in nativeauth.CLIPreviewRequest
		if !cliBody(c, &in) {
			return
		}
		out, err := b.Preview(c.Request.Context(), in)
		cliResult(c, out, err)
	})
	r.POST("/consent", func(c *gin.Context) {
		var in nativeauth.CLIConsent
		if !cliBody(c, &in) {
			return
		}
		out, err := b.Consent(c.Request.Context(), in)
		cliResult(c, out, err)
	})
	r.POST("/token", func(c *gin.Context) {
		var in nativeauth.CLIRedeem
		if !cliBody(c, &in) {
			return
		}
		out, err := b.Redeem(c.Request.Context(), in)
		cliResult(c, out, err)
	})
}

// nativeCLIRefusingValidator refuses Code Foundry CLI bearers on an
// administrative route that validates its bearer itself instead of through
// controllers.RequireCurrentAdminToken (the object-storage browser). It is
// wired only while codeAdminCLISessionBinding is on; no such route is listed
// for the CLI (CFP-121 S3 security review).
type nativeCLIRefusingValidator struct {
	inner interface {
		ValidateAccessToken(context.Context, string, string, string) (jwt.MapClaims, error)
	}
}

func (v nativeCLIRefusingValidator) ValidateAccessToken(ctx context.Context, token, issuer, audience string) (jwt.MapClaims, error) {
	claims, err := v.inner.ValidateAccessToken(ctx, token, issuer, audience)
	if err != nil {
		return nil, err
	}
	if nativeauth.IsCLIBearer(claims) {
		return nil, domain.ErrInvalidToken
	}
	return claims, nil
}

func cliBody(c *gin.Context, out any) bool {
	media, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || media != "application/json" {
		c.JSON(http.StatusUnsupportedMediaType, gin.H{"error": "invalid_request"})
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 96<<10))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return false
	}
	return true
}

func cliResult(c *gin.Context, out any, err error) {
	switch {
	case err == nil:
		c.JSON(http.StatusOK, out)
	case errors.Is(err, nativeauth.ErrInvalidGrant):
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
	case errors.Is(err, nativeauth.ErrCLIAuthority):
		c.JSON(http.StatusForbidden, gin.H{"error": "access_denied"})
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
	}
}
