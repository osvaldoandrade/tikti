package controllers

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-121 S3 security review: with codeAdminCLISessionBinding on, Tikti's
// administrative routes refuse a Code Foundry CLI bearer unless the route is
// listed. Off, nothing changes.

func nativeCLIClaims() jwt.MapClaims {
	return jwt.MapClaims{"sub": "operator", "tid": "codecompany", "principal_tid": "codecompany", "role": string(domain.RoleAdmin),
		"scope": platformTenantAdminScope, domain.PlatformPrivilegeClaim: domain.PlatformPrivilegeAdmin,
		"native_client_id": nativeauth.CLIClientID, "native_policy": nativeauth.CLIPolicy, nativeauth.CLITargetTenantClaim: "apps"}
}

func TestNativeCLIAdminRoutesTable(t *testing.T) {
	if got := slices.Sorted(maps.Keys(nativeCLIAdminRoutes)); !slices.Equal(got, []string{"GET /v1/admin/identity/directory/users"}) {
		t.Fatalf("native CLI admin routes = %v; review each addition", got)
	}
}

func TestRequireCurrentAdminTokenRefusesUnlistedNativeCLIBearers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	console := nativeCLIClaims()
	delete(console, "native_client_id")
	delete(console, "native_policy")
	delete(console, nativeauth.CLITargetTenantClaim)
	partial := func(keep string) jwt.MapClaims {
		claims := maps.Clone(console)
		claims[keep] = nativeCLIClaims()[keep]
		return claims
	}
	routes := []struct{ method, path string }{
		{http.MethodGet, "/v1/admin/identity/directory/users"},
		{http.MethodPost, "/v1/admin/identity/directory/users"},
		{http.MethodGet, "/v1/admin/identity/directory/users/:userId"},
		{http.MethodGet, "/v1/admin/identity/tenant-inventory"},
		{http.MethodPut, "/v1/admin/identity/tenants/:tenantId"},
		{http.MethodPost, "/v1/accounts/revoke"},
	}
	concrete := func(path string) string {
		return map[string]string{
			"/v1/admin/identity/directory/users/:userId": "/v1/admin/identity/directory/users/u1",
			"/v1/admin/identity/tenants/:tenantId":       "/v1/admin/identity/tenants/apps",
		}[path]
	}
	for _, test := range []struct {
		name    string
		binding bool
		claims  jwt.MapClaims
		listed  bool // accepted only on the listed route
		all     bool // accepted everywhere
	}{
		{"binding on, CLI bearer", true, nativeCLIClaims(), true, false},
		{"binding on, CLI target marker only", true, partial(nativeauth.CLITargetTenantClaim), true, false},
		{"binding on, CLI client marker only", true, partial("native_client_id"), true, false},
		{"binding on, CLI policy marker only", true, partial("native_policy"), true, false},
		{"binding on, Console bearer", true, console, true, true},
		{"binding off, CLI bearer", false, nativeCLIClaims(), true, true},
		{"binding off, Console bearer", false, console, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{IssuerBaseURL: "https://tikti", DefaultAudience: domain.CodeAdminAudienceClientID, CodeAdminCLISessionBinding: test.binding}
			service := &fakeUserService{validateAccessTokenFn: func(context.Context, string, string, string) (jwt.MapClaims, error) {
				return maps.Clone(test.claims), nil
			}}
			engine := gin.New()
			for _, route := range routes {
				engine.Handle(route.method, route.path, RequireCurrentAdminToken(service, cfg), func(c *gin.Context) { c.Status(http.StatusNoContent) })
			}
			for _, route := range routes {
				path := route.path
				if p := concrete(path); p != "" {
					path = p
				}
				request := httptest.NewRequest(route.method, path, nil)
				request.Header.Set("Authorization", "Bearer token")
				recorder := httptest.NewRecorder()
				engine.ServeHTTP(recorder, request)
				listed := route.method == http.MethodGet && route.path == "/v1/admin/identity/directory/users"
				want := http.StatusForbidden
				if test.all || listed && test.listed {
					want = http.StatusNoContent
				}
				if recorder.Code != want {
					t.Fatalf("%s %s: %d %s, want %d", route.method, path, recorder.Code, recorder.Body, want)
				}
			}
		})
	}
}

// A route that reads its bearer without RequireCurrentAdminToken is never
// listed: the signature-only fallback refuses a CLI bearer while the binding
// is on, and accepts it, as before, while off.
func TestPrivilegedBearerClaimsFallbackRefusesNativeCLIBearers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, binding := range []bool{false, true} {
		cfg, key := roleAccessConfig(t)
		cfg.CodeAdminCLISessionBinding = binding
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Authorization", "Bearer "+signRoleAccessToken(t, key, nativeCLIClaims()))
		ctx.Request = request
		_, ok := requirePlatformTenantAdmin(ctx, cfg)
		if ok == binding || binding && recorder.Code != http.StatusForbidden {
			t.Fatalf("binding %v: ok=%v status=%d", binding, ok, recorder.Code)
		}
	}
}
