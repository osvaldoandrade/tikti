package app

import (
	"encoding/json"
	"net/http"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestAuditTrailRecordsAdminMutationsAndScopesReads(t *testing.T) {
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{ApiKey: "server-key", IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti", JwksPrivateKey: keyPEM, JwksKeyID: "k1"}
	cfg.IAM.APIKeys.Enabled = true
	cfg.IAM.Audit.Enabled = true
	off := false
	cfg.IAM.Audit.LogSink = &off
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	sink, chain := newAuditSink(cfg, client)
	router := gin.New()
	router.Use(audit.Middleware(audit.MiddlewareOptions{Sink: sink, Actor: controllers.CurrentAdminSubject}))
	err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, audit: sink, auditChain: chain,
		clients: stubClientCatalog{clients: map[string]*domain.Client{
			"acme/orders-api": {Id: "orders-api", TenantId: "acme", Status: domain.ClientStatusActive, AllowedGrantTypes: []string{"client_credentials"}, DefaultScopes: []string{"orders:read"}},
		}},
		users: scopedAdminTokens{claims: map[string]jwt.MapClaims{
			"writer":   {"sub": "alice", "tid": "acme", "scope": "code-admin:identity:write"},
			"other":    {"sub": "eve", "tid": "globex", "scope": "code-admin:identity:write"},
			"platform": {"sub": "op", "tid": domain.MasterTenantID, "role": string(domain.RoleAdmin), "scope": domain.PlatformTenantAdminScope, domain.PlatformPrivilegeClaim: domain.PlatformPrivilegeAdmin},
		}},
		clientIP: func(*gin.Context) string { return "198.51.100.2" },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := adminCall(router, http.MethodPost, "/v1/admin/tenants/acme/api-keys", "writer", `{"name":"p","audience":"orders-api","scopes":["orders:read"],"ttlDays":1}`); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := adminCall(router, http.MethodPost, "/v1/admin/tenants/acme/api-keys", "other", `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("cross tenant: %d", rec.Code)
	}

	rec := adminCall(router, http.MethodGet, "/v1/admin/tenants/acme/audit-events", "writer", "")
	var page audit.Page
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if rec.Code != http.StatusOK || len(page.Events) < 2 {
		t.Fatalf("tenant trail: %d %s", rec.Code, rec.Body)
	}
	actions := map[string]string{}
	for _, e := range page.Events {
		actions[e.Action+"/"+e.Outcome] = e.Actor
	}
	if actions["apikey.create/success"] != "alice" || actions["POST /v1/admin/tenants/:tenantId/api-keys/success"] != "alice" {
		t.Fatalf("missing attributed events: %v", actions)
	}
	if _, denied := actions["POST /v1/admin/tenants/:tenantId/api-keys/denied"]; !denied {
		t.Fatalf("denied cross-tenant attempt not recorded: %v", actions)
	}
	if rec := adminCall(router, http.MethodGet, "/v1/admin/tenants/acme/audit-events", "other", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant audit read: %d", rec.Code)
	}
	if rec := adminCall(router, http.MethodGet, "/v1/admin/audit-events/verify", "writer", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("tenant admin verified global chain: %d", rec.Code)
	}
	rec = adminCall(router, http.MethodGet, "/v1/admin/audit-events/verify", "platform", "")
	var result audit.VerifyResult
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if rec.Code != http.StatusOK || !result.Valid || result.Checked < 3 {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
}
