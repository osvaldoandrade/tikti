package app

import (
	"context"
	"errors"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-121 S3 security review: every administrative route listed for a native
// CLI bearer is a mounted route, so the table cannot name a route that does
// not exist (and silently list a future one).
func TestNativeCLIAdminRoutesAreMounted(t *testing.T) {
	server := miniredis.RunT(t)
	application, err := NewApplication(&config.Config{RedisAddr: server.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = application.Redis.Close() })
	mounted := map[string]bool{}
	for _, route := range application.Engine.Routes() {
		mounted[route.Method+" "+route.Path] = true
	}
	listed := controllers.NativeCLIAdminRoutes()
	if len(listed) == 0 {
		t.Fatal("no listed route")
	}
	for _, route := range listed {
		if !mounted[route] {
			t.Fatalf("listed native CLI admin route %s is not mounted", route)
		}
	}
}

type staticAccessTokens struct{ claims jwt.MapClaims }

func (s staticAccessTokens) ValidateAccessToken(context.Context, string, string, string) (jwt.MapClaims, error) {
	return s.claims, nil
}

// The object-storage browser validates its bearer itself; with the binding on
// its validator refuses a CLI bearer (any marker) and passes a Console one.
func TestObjectStorageBrowserValidatorRefusesNativeCLIBearers(t *testing.T) {
	for name, claims := range map[string]jwt.MapClaims{
		"full CLI markers": {"sub": "u", "native_client_id": nativeauth.CLIClientID, "native_policy": nativeauth.CLIPolicy, nativeauth.CLITargetTenantClaim: "apps"},
		"target only":      {"sub": "u", nativeauth.CLITargetTenantClaim: "apps"},
		"client only":      {"sub": "u", "native_client_id": nativeauth.CLIClientID},
		"policy only":      {"sub": "u", "native_policy": nativeauth.CLIPolicy},
	} {
		if _, err := (nativeCLIRefusingValidator{inner: staticAccessTokens{claims}}).ValidateAccessToken(context.Background(), "t", "i", "a"); !errors.Is(err, domain.ErrInvalidToken) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	console := jwt.MapClaims{"sub": "u", "tid": "apps"}
	if got, err := (nativeCLIRefusingValidator{inner: staticAccessTokens{console}}).ValidateAccessToken(context.Background(), "t", "i", "a"); err != nil || got["sub"] != "u" {
		t.Fatalf("Console bearer: %v, %v", got, err)
	}
}
