package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"

	"github.com/osvaldoandrade/tikti/pkg/config"
)

// CFP-121 Phase 1 defines the grant contract only. No route serves it, even
// with its configuration enabled; Phase 2 adds the routes.
func TestPlatformUpdateGrantsRegisterNoRoute(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		server := miniredis.RunT(t)
		cfg := &config.Config{RedisAddr: server.Addr(), PlatformUpdateGrants: config.PlatformUpdateGrantsConfig{
			Enabled: enabled, InstallationID: "code", LicenseInstallationID: "code",
		}}
		application, err := NewApplication(cfg)
		if err != nil {
			t.Fatalf("NewApplication(enabled=%t) error = %v", enabled, err)
		}
		t.Cleanup(func() { _ = application.Redis.Close() })
		for _, route := range application.Engine.Routes() {
			if strings.Contains(strings.ToLower(route.Path), "platform-update") || strings.Contains(strings.ToLower(route.Path), "update-grant") {
				t.Fatalf("enabled=%t registered %s %s", enabled, route.Method, route.Path)
			}
		}
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/v1/internal/platform-update-grants/lookup", strings.NewReader("{}"))
		request.Header.Set("Content-Type", "application/json")
		application.Engine.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound && recorder.Code != http.StatusMethodNotAllowed {
			t.Fatalf("enabled=%t lookup path answered %d", enabled, recorder.Code)
		}
	}
}
