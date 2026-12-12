package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/internal/nativepolicy"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"gopkg.in/yaml.v3"
)

func TestCLIEnrollmentLimitsRequestsToExactConfiguredTenants(t *testing.T) {
	server := miniredis.RunT(t)
	key := strings.Repeat("a", 32)
	newConfig := func(enrollment string) *config.Config {
		t.Helper()
		cfg := &config.Config{RedisAddr: server.Addr(), ApiKey: key, JwtSecret: strings.Repeat("k", 32), CodeAdminCLIEnabled: true}
		if err := yaml.Unmarshal([]byte("codeAdminCLIAllowedTenants: "+enrollment), cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for _, invalid := range []string{"[]", "[local-tenant, local-tenant]", "[' local-tenant']", "[Invalid]", "['*']"} {
		app, err := NewApplication(newConfig(invalid))
		if app != nil {
			app.Redis.Close()
		}
		if err == nil {
			t.Fatalf("invalid enrollment was accepted: %s", invalid)
		}
	}
	for _, invalid := range []string{"null", "[123]", "local-tenant", "{}"} {
		var cfg config.Config
		if err := yaml.Unmarshal([]byte("codeAdminCLIEnabled: true\ncodeAdminCLIAllowedTenants: "+invalid), &cfg); err == nil {
			t.Fatalf("malformed enrollment was decoded: %s", invalid)
		}
	}
	app, err := NewApplication(newConfig("[local-tenant, second-tenant]"))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Redis.Close()
	challenge, _ := nativepolicy.S256Challenge(strings.Repeat("v", 43))
	start := nativeauth.CLIStart{ClientID: "code-admin", RedirectURI: "http://127.0.0.1:12345/oauth/callback", State: strings.Repeat("s", 43), Challenge: challenge, Method: "S256"}
	request := func(tenant string) int {
		t.Helper()
		start.TenantID = tenant
		body, err := json.Marshal(start)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/v1/accounts/cli/login/start", bytes.NewReader(body))
		r.Header.Set("X-API-Key", key)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		app.Engine.ServeHTTP(w, r)
		return w.Code
	}
	for _, tenant := range []string{"local-tenant", "second-tenant"} {
		if status := request(tenant); status != http.StatusOK {
			t.Fatalf("enrolled tenant got status %d", status)
		}
	}
	// Even excluded attempts count toward the unchanged budget of 120 per minute.
	for i := 2; i < 120; i++ {
		if status := request("local-tenant-extra"); status != http.StatusForbidden {
			t.Fatalf("excluded tenant got status %d", status)
		}
	}
	if status := request("local-tenant"); status != http.StatusTooManyRequests {
		t.Fatalf("exhausted budget got status %d", status)
	}
}

func TestCLIBackchannelRequiresFeatureServiceKeyAndPKCE(t *testing.T) {
	server := miniredis.RunT(t)
	key := strings.Repeat("a", 32)
	cfg := &config.Config{RedisAddr: server.Addr(), ApiKey: key, JwtSecret: strings.Repeat("k", 32)}
	request := func(app *Application, method, path, credential string, body any) *httptest.ResponseRecorder {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, "/v1/accounts/cli/login"+path, bytes.NewReader(data))
		r.Header.Set("X-API-Key", credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		app.Engine.ServeHTTP(w, r)
		return w
	}
	disabled, err := NewApplication(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer disabled.Redis.Close()
	if w := request(disabled, http.MethodPost, "/start", key, nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	cfg.CodeAdminCLIEnabled = true
	for _, percent := range []int{0, -1, 101} {
		cfg.CodeAdminCLIRolloutPercent = &percent
		if app, err := NewApplication(cfg); err == nil || app != nil {
			t.Fatalf("invalid rollout percentage %d", percent)
		}
	}
	cfg.CodeAdminCLIRolloutPercent = nil
	a, err := NewApplication(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Redis.Close()
	challenge, _ := nativepolicy.S256Challenge(strings.Repeat("v", 43))
	start := nativeauth.CLIStart{ClientID: "code-admin", RedirectURI: "http://127.0.0.1:12345/oauth/callback", State: strings.Repeat("s", 43), Challenge: challenge, Method: "S256", TenantID: "local-tenant"}
	if w := request(a, http.MethodPost, "/start", "", start); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := request(a, http.MethodPost, "/start", key, start)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body)
	}
	var initiated struct {
		Request   string
		ExpiresIn int
	}
	if json.Unmarshal(w.Body.Bytes(), &initiated) != nil || len(initiated.Request) != 43 || initiated.ExpiresIn != 300 {
		t.Fatal("invalid start contract")
	}
	if res := request(a, http.MethodGet, "/request/"+initiated.Request, key, nil); res.Code != 200 || !strings.Contains(res.Body.String(), start.TenantID) {
		t.Fatal(res.Code)
	}
	if res := request(a, http.MethodPost, "/consent", key, map[string]string{"request": initiated.Request, "decision": "approve"}); res.Code != 403 {
		t.Fatal(res.Code)
	}
	if res := request(a, http.MethodPost, "/consent", key, map[string]string{"request": initiated.Request, "decision": "deny"}); res.Code != 200 || !strings.Contains(res.Body.String(), "access_denied") {
		t.Fatal(res.Code)
	}
	if res := request(a, http.MethodPost, "/token", key, map[string]string{"code": "expired"}); res.Code != 400 {
		t.Fatal(res.Code)
	}
}

// codeAdminCLISessionBinding (CFP-121) refuses to start without the CLI login
// and the IAM session registry it proves sid and tver against.
func TestCLISessionBindingStartupRequiresTheLoginAndTheRegistry(t *testing.T) {
	server := miniredis.RunT(t)
	for name, cfg := range map[string]*config.Config{
		"no CLI login":        {CodeAdminCLISessionBinding: true},
		"no session registry": {CodeAdminCLISessionBinding: true, CodeAdminCLIEnabled: true},
	} {
		cfg.RedisAddr, cfg.ApiKey, cfg.JwtSecret = server.Addr(), strings.Repeat("a", 32), strings.Repeat("k", 32)
		app, err := NewApplication(cfg)
		if app != nil {
			app.Redis.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "codeAdminCLISessionBinding") {
			t.Fatalf("%s: started with an unprovable binding: %v", name, err)
		}
	}
}
