package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"

	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	pugAppAPIKey          = "platform-api-key"
	pugAppOperatorTenant  = "codecompany"
	pugAppBootstrapSAUID  = "6b0f8a52-4c55-4f3c-9d1e-1a2b3c4d5e6f"
	pugAppBootstrapNS     = "code-foundry"
	pugAppBootstrapSA     = "platform-bootstrap"
	pugAppBootstrapRef    = "code-master"
	pugAppProjectedIssuer = "https://kubernetes.default.svc.cluster.local"
)

var pugAppPaths = []string{
	platformUpdateGrantsPrefix,
	platformUpdateGrantsPrefix + "/bootstrap",
	platformUpdateGrantsPrefix + "/lookup",
	platformUpdateGrantsPrefix + "/revoke",
	platformUpdateGrantsPrefix + "/revoke-retired",
}

func platformUpdateGrantsAppConfig(t *testing.T, redisAddr, jwksURL string, enabled bool) *config.Config {
	t.Helper()
	cfg := workloadRuntimeConfig(pugAppAPIKey, applicationTestPrivateKey(t, 2048))
	cfg.RedisAddr = redisAddr
	cfg.WorkloadIdentity = config.WorkloadIdentityConfig{
		Audience: "tikti-workload-exchange", HTTPTimeoutSeconds: 2, JWKSCacheTTLSeconds: 60, AccessTokenTTLSeconds: 300,
		Providers: []config.WorkloadIdentityProviderConfig{{ClusterRef: pugAppBootstrapRef, Issuer: pugAppProjectedIssuer, JWKSURL: jwksURL}},
	}
	cfg.IAM.Audit.Enabled = true
	cfg.IAM.Sessions.Enabled = true
	cfg.PlatformUpdateGrants = config.PlatformUpdateGrantsConfig{
		Enabled: enabled, InstallationID: "code", LicenseInstallationID: "code", OperatorTenantID: pugAppOperatorTenant,
		FreshAuthentication: config.PlatformUpdateFreshAuthenticationConfig{AllowSingleFactor: true},
		BootstrapWorkload: config.PlatformUpdateBootstrapWorkloadConfig{ClusterRef: pugAppBootstrapRef, Namespace: pugAppBootstrapNS,
			ServiceAccount: pugAppBootstrapSA, ServiceAccountUID: pugAppBootstrapSAUID},
	}
	return cfg
}

// seedPlatformUpdateProvisionedByRecord stores the record a verified
// ProvisionedBy backfill leaves, which the enabled service requires.
func seedPlatformUpdateProvisionedByRecord(t *testing.T, addr string) {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: addr})
	defer func() { _ = client.Close() }()
	if _, err := repository.NewPlatformUpdateProvisionedByStore(client).WriteProvisionedByRecord(context.Background(), 0,
		domain.PlatformUpdateProvisionedByRecord{VerifiedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatalf("seed the provisionedBy backfill record: %v", err)
	}
}

func pugAppRequest(engine http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, request)
	return recorder
}

// With platformUpdateGrants.enabled false, nothing is mounted: no route, and
// every grant path answers as an unknown path, with or without credentials.
func TestPlatformUpdateGrantsMountNothingWhenDisabled(t *testing.T) {
	issuer := newProjectedIssuer(t, pugAppProjectedIssuer)
	server := miniredis.RunT(t)
	application, err := NewApplication(platformUpdateGrantsAppConfig(t, server.Addr(), issuer.server.URL+"/jwks", false))
	if err != nil {
		t.Fatalf("NewApplication(disabled) error = %v", err)
	}
	t.Cleanup(func() { _ = application.Redis.Close() })
	for _, route := range application.Engine.Routes() {
		if strings.Contains(strings.ToLower(route.Path), "platform-update") || strings.Contains(strings.ToLower(route.Path), "update-grant") {
			t.Fatalf("disabled registered %s %s", route.Method, route.Path)
		}
	}
	bearer := "Bearer " + issuer.token(t, pugAppBootstrapNS, pugAppBootstrapSA)
	for _, path := range pugAppPaths {
		for _, method := range []string{http.MethodPost, http.MethodOptions} {
			recorder := pugAppRequest(application.Engine, method, path, `{}`, map[string]string{"X-API-Key": pugAppAPIKey, "Authorization": bearer})
			if recorder.Code != http.StatusNotFound && recorder.Code != http.StatusMethodNotAllowed {
				t.Fatalf("disabled %s %s answered %d", method, path, recorder.Code)
			}
		}
	}
	if keys, _ := application.Redis.Keys(context.Background(), "platformUpdateGrants:*").Result(); len(keys) != 0 {
		t.Fatalf("disabled wrote %v", keys)
	}
}

// Enabled, the feature refuses to start without the trail, the session
// registry or a trusted bootstrap provider.
func TestPlatformUpdateGrantsRefuseAnIncompleteEnablement(t *testing.T) {
	issuer := newProjectedIssuer(t, pugAppProjectedIssuer)
	server := miniredis.RunT(t)
	// Each case fails for its own reason, not for a missing backfill.
	seedPlatformUpdateProvisionedByRecord(t, server.Addr())
	for name, mutate := range map[string]func(*config.Config){
		"no audit chain":          func(c *config.Config) { c.IAM.Audit.Enabled = false },
		"no session registry":     func(c *config.Config) { c.IAM.Sessions.Enabled = false },
		"no operator tenant":      func(c *config.Config) { c.PlatformUpdateGrants.OperatorTenantID = "" },
		"untrusted bootstrap ref": func(c *config.Config) { c.PlatformUpdateGrants.BootstrapWorkload.ClusterRef = "elsewhere" },
		"no bootstrap workload": func(c *config.Config) {
			c.PlatformUpdateGrants.BootstrapWorkload = config.PlatformUpdateBootstrapWorkloadConfig{}
		},
	} {
		cfg := platformUpdateGrantsAppConfig(t, server.Addr(), issuer.server.URL+"/jwks", true)
		mutate(cfg)
		if application, err := NewApplication(cfg); err == nil || application != nil {
			if application != nil {
				_ = application.Redis.Close()
			}
			t.Fatalf("%s: NewApplication() started", name)
		}
	}
}

// Enabled, the feature refuses to start until the ProvisionedBy backfill has
// stored its verified record; a malformed record refuses too. An invalidated
// record starts Tikti, and every grant fails closed on it in the service.
func TestPlatformUpdateGrantsRequireAVerifiedProvisionedByBackfill(t *testing.T) {
	issuer := newProjectedIssuer(t, pugAppProjectedIssuer)
	server := miniredis.RunT(t)
	cfg := platformUpdateGrantsAppConfig(t, server.Addr(), issuer.server.URL+"/jwks", true)
	start := func() (*Application, error) {
		application, err := NewApplication(cfg)
		if application != nil {
			t.Cleanup(func() { _ = application.Redis.Close() })
		}
		return application, err
	}
	if application, err := start(); !errors.Is(err, domain.ErrPlatformUpdateProvisionedByBackfillRequired) || application != nil {
		t.Fatalf("enabled without the record = %v, %v", application, err)
	}
	// The disabled flag starts unchanged without a record.
	cfg.PlatformUpdateGrants.Enabled = false
	if _, err := start(); err != nil {
		t.Fatalf("disabled without the record error = %v", err)
	}
	cfg.PlatformUpdateGrants.Enabled = true

	var out strings.Builder
	if err := RunPlatformUpdateProvisionedByBackfill(context.Background(), cfg, &out); err != nil {
		t.Fatalf("backfill error = %v, output %s", err, out.String())
	}
	if _, err := start(); err != nil {
		t.Fatalf("enabled after the backfill error = %v", err)
	}

	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	records := repository.NewPlatformUpdateProvisionedByStore(client)
	if wrote, err := records.InvalidateProvisionedByRecord(context.Background(), "u-late-workload", time.Now()); err != nil || !wrote {
		t.Fatalf("invalidate = %t, %v", wrote, err)
	}
	if _, err := start(); err != nil {
		t.Fatalf("enabled with an invalidated record error = %v", err)
	}

	client.Set(context.Background(), repository.PlatformUpdateProvisionedByRecordKey, `{"schemaVersion":2}`, 0)
	if application, err := start(); !errors.Is(err, domain.ErrPlatformUpdateProvisionedByBackfillRequired) || application != nil {
		t.Fatalf("enabled with a malformed record = %v, %v", application, err)
	}
}

// Enabled, exactly the grant routes are mounted. The API's routes take the
// installation service key and never a browser session; bootstrap takes only
// the installation workload's projected token.
func TestPlatformUpdateGrantsRoutesAndTheirAuthentication(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := newProjectedIssuer(t, pugAppProjectedIssuer)
	server := miniredis.RunT(t)
	seed := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = seed.Close() })
	seedPlatformUpdateProvisionedByRecord(t, server.Addr())
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	tenant := pugAppOperatorTenant
	if err := repository.NewRedisRepo(seed).CreateUser(context.Background(), &domain.User{Id: "u-operator", Email: "operator@example.com",
		Password: string(hash), Role: domain.RoleCompanyAdmin, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword, CompanyId: &tenant}); err != nil {
		t.Fatal(err)
	}
	application, err := NewApplication(platformUpdateGrantsAppConfig(t, server.Addr(), issuer.server.URL+"/jwks", true))
	if err != nil {
		t.Fatalf("NewApplication(enabled) error = %v", err)
	}
	t.Cleanup(func() { _ = application.Redis.Close() })
	engine := application.Engine
	// The browser CORS middleware is installed after NewApplication in main.
	engine.Use(cors.New(cors.Config{AllowOrigins: []string{"https://console.example.com"}, AllowMethods: []string{"POST"}, AllowCredentials: true}))

	var mounted []string
	for _, route := range engine.Routes() {
		if strings.HasPrefix(route.Path, platformUpdateGrantsPrefix) {
			mounted = append(mounted, route.Method+" "+route.Path)
		}
	}
	var want []string
	for _, path := range pugAppPaths {
		want = append(want, http.MethodPost+" "+path, http.MethodOptions+" "+path)
	}
	slices.Sort(mounted)
	slices.Sort(want)
	if !slices.Equal(mounted, want) {
		t.Fatalf("mounted %v, want %v", mounted, want)
	}
	// The OpenAPI document names exactly the mounted paths.
	raw, err := os.ReadFile("../../docs/openapi/platform-update-grants.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	documented := make([]string, 0, len(document.Paths))
	for path := range document.Paths {
		documented = append(documented, path)
	}
	slices.Sort(documented)
	if !slices.Equal(documented, pugAppPaths) {
		t.Fatalf("documented paths %v, mounted %v", documented, pugAppPaths)
	}

	key := map[string]string{"X-API-Key": pugAppAPIKey}
	lookup := `{"version":"platform-update-grants.tikti/v1","purpose":"recheck","principal":"u-operator","role":"MASTER_ADMIN","scope":"code"}`
	bootstrap := `{"version":"platform-update-grants.tikti/v1","principal":"u-operator","role":"MASTER_ADMIN","scope":"code"}`
	goodBearer := "Bearer " + issuer.token(t, pugAppBootstrapNS, pugAppBootstrapSA)
	otherBearer := "Bearer " + issuer.token(t, pugAppBootstrapNS, "someone-else")

	for _, test := range []struct {
		name    string
		method  string
		path    string
		body    string
		headers map[string]string
		status  int
	}{
		{"lookup without key", http.MethodPost, "/lookup", lookup, nil, http.StatusUnauthorized},
		{"lookup wrong key", http.MethodPost, "/lookup", lookup, map[string]string{"X-API-Key": "nope"}, http.StatusUnauthorized},
		{"lookup user bearer only", http.MethodPost, "/lookup", lookup, map[string]string{"Authorization": "Bearer user-session"}, http.StatusBadRequest},
		{"lookup key and bearer", http.MethodPost, "/lookup", lookup, map[string]string{"X-API-Key": pugAppAPIKey, "Authorization": "Bearer user-session"}, http.StatusBadRequest},
		{"lookup key and cookie", http.MethodPost, "/lookup", lookup, map[string]string{"X-API-Key": pugAppAPIKey, "Cookie": "session=x"}, http.StatusBadRequest},
		{"lookup key and origin", http.MethodPost, "/lookup", lookup, map[string]string{"X-API-Key": pugAppAPIKey, "Origin": "https://console.example.com"}, http.StatusBadRequest},
		{"lookup before bootstrap", http.MethodPost, "/lookup", lookup, key, http.StatusOK},
		{"grant without key", http.MethodPost, "", `{}`, nil, http.StatusUnauthorized},
		{"grant without session", http.MethodPost, "", bootstrap, key, http.StatusBadRequest},
		{"revoke without key", http.MethodPost, "/revoke", `{}`, nil, http.StatusUnauthorized},
		{"retire without key", http.MethodPost, "/revoke-retired", `{}`, nil, http.StatusUnauthorized},
		{"retire with a user bearer", http.MethodPost, "/revoke-retired", `{}`, map[string]string{"X-API-Key": pugAppAPIKey, "Authorization": "Bearer x"}, http.StatusBadRequest},
		{"bootstrap with the service key only", http.MethodPost, "/bootstrap", bootstrap, key, http.StatusUnauthorized},
		{"bootstrap with a forged bearer", http.MethodPost, "/bootstrap", bootstrap, map[string]string{"Authorization": "Bearer not-a-token"}, http.StatusUnauthorized},
		{"bootstrap by another workload", http.MethodPost, "/bootstrap", bootstrap, map[string]string{"Authorization": otherBearer}, http.StatusForbidden},
		{"bootstrap with a cookie", http.MethodPost, "/bootstrap", bootstrap, map[string]string{"Authorization": goodBearer, "Cookie": "session=x"}, http.StatusBadRequest},
		{"bootstrap from a browser", http.MethodPost, "/bootstrap", bootstrap, map[string]string{"Authorization": goodBearer, "Origin": "https://console.example.com"}, http.StatusBadRequest},
		{"preflight", http.MethodOptions, "/lookup", "", map[string]string{"Origin": "https://console.example.com", "Access-Control-Request-Method": "POST"}, http.StatusNotFound},
	} {
		recorder := pugAppRequest(engine, test.method, platformUpdateGrantsPrefix+test.path, test.body, test.headers)
		if recorder.Code != test.status || recorder.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(recorder.Body.String(), `"granted":true`) {
			t.Fatalf("%s: status=%d headers=%v body=%s", test.name, recorder.Code, recorder.Header(), recorder.Body.String())
		}
	}

	// The installation workload bootstraps the first MASTER_ADMIN, once.
	recorder := pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/bootstrap", bootstrap, map[string]string{"Authorization": goodBearer})
	var created struct {
		Version string                      `json:"version"`
		Grant   *domain.PlatformUpdateGrant `json:"grant"`
	}
	if recorder.Code != http.StatusCreated || json.Unmarshal(recorder.Body.Bytes(), &created) != nil || created.Grant == nil ||
		created.Grant.Basis != domain.PlatformUpdateGrantBasisBootstrap || created.Grant.Principal != "u-operator" {
		t.Fatalf("bootstrap: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder := pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/bootstrap", bootstrap, map[string]string{"Authorization": goodBearer}); recorder.Code != http.StatusConflict {
		t.Fatalf("repeated bootstrap: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// The lookup answers through the service key; an admission without
	// authentication is not granted.
	var answer domain.PlatformUpdateGrantLookupResponse
	recorder = pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/lookup", lookup, key)
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &answer) != nil || !answer.Granted || answer.GrantID != created.Grant.ID {
		t.Fatalf("recheck lookup: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	admission := strings.Replace(lookup, `"recheck"`, `"admission"`, 1)
	recorder = pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/lookup", admission, key)
	if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), `"granted":true`) {
		t.Fatalf("admission without authentication: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// The retire path never reaches MASTER_ADMIN.
	retire := `{"version":"platform-update-grants.tikti/v1","grantId":"` + created.Grant.ID + `","clusterUid":"6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"}`
	if recorder := pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/revoke-retired", retire, key); recorder.Code != http.StatusForbidden ||
		!strings.Contains(recorder.Body.String(), `"code":"PlatformUpdateGrantDenied"`) {
		t.Fatalf("retire MASTER_ADMIN: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	// A holder's revocation without a fresh session is refused, and the
	// grant stays.
	revoke := `{"version":"platform-update-grants.tikti/v1","grantId":"` + created.Grant.ID + `","revoker":"u-operator","session":{"principalTenantId":"codecompany","sessionTenantId":"codecompany","tenantRewritten":false,"authentication":{"sessionId":"AAAAAAAAAAAAAAAAAAAAAA","tokenVersion":0}}}`
	if recorder := pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/revoke", revoke, key); recorder.Code != http.StatusConflict && recorder.Code != http.StatusForbidden {
		t.Fatalf("revoke: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = pugAppRequest(engine, http.MethodPost, platformUpdateGrantsPrefix+"/lookup", lookup, key)
	if !strings.Contains(recorder.Body.String(), `"granted":true`) {
		t.Fatalf("lookup after refused revoke: %s", recorder.Body.String())
	}

	// Every write is in the hash-chained trail.
	entries, err := application.Redis.XRange(context.Background(), "iam:audit:v1:chain", "-", "+").Result()
	if err != nil || len(entries) == 0 {
		t.Fatalf("trail = %d entries, %v", len(entries), err)
	}
	var joined strings.Builder
	for _, entry := range entries {
		raw, _ := entry.Values["e"].(string)
		joined.WriteString(raw + "\n")
	}
	for _, action := range []string{"platform_update_grant.intent", "platform_update_grant.create", "platform_update_grant.revoke"} {
		if !strings.Contains(joined.String(), action) {
			t.Fatalf("trail lacks %s", action)
		}
	}
	if strings.Contains(joined.String(), "AAAAAAAAAAAAAAAAAAAAAA") || strings.Contains(joined.String(), goodBearer[7:]) {
		t.Fatal("trail holds a session ID or a token")
	}
}

// codeAdminCLISessionBinding reaches the mounted grant routes: off,
// authentication.nativeClientId and nativeTargetTenantId are refused as
// unknown fields; on, they are part of the contract and the service applies
// its allow table and the target binding.
func TestPlatformUpdateGrantsNativeClientFieldFollowsTheBinding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	issuer := newProjectedIssuer(t, pugAppProjectedIssuer)
	server := miniredis.RunT(t)
	seedPlatformUpdateProvisionedByRecord(t, server.Addr())
	lookup := `{"version":"platform-update-grants.tikti/v1","purpose":"admission","principal":"u-operator","role":"MASTER_ADMIN","scope":"code",` +
		`"authentication":{"sessionId":"AAAAAAAAAAAAAAAAAAAAAA","tokenVersion":0,"sessionTenantId":"codecompany","nativeClientId":"code-admin","nativeTargetTenantId":"codecompany"}}`
	for _, binding := range []bool{false, true} {
		cfg := platformUpdateGrantsAppConfig(t, server.Addr(), issuer.server.URL+"/jwks", true)
		cfg.CodeAdminCLIEnabled, cfg.CodeAdminCLISessionBinding = binding, binding
		cfg.JwtSecret = strings.Repeat("k", 32)
		application, err := NewApplication(cfg)
		if err != nil {
			t.Fatalf("binding %v: NewApplication() error = %v", binding, err)
		}
		recorder := pugAppRequest(application.Engine, http.MethodPost, platformUpdateGrantsPrefix+"/lookup", lookup, map[string]string{"X-API-Key": pugAppAPIKey})
		_ = application.Redis.Close()
		want := http.StatusBadRequest
		if binding {
			want = http.StatusOK
		}
		if recorder.Code != want || strings.Contains(recorder.Body.String(), `"granted":true`) {
			t.Fatalf("binding %v: status=%d body=%s", binding, recorder.Code, recorder.Body.String())
		}
	}
}
