package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func scimCall(router *gin.Engine, method, path, token, body string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestSCIMProvisioningEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{ApiKey: "server-key", IssuerBaseURL: "https://id.example", DefaultAudience: "tikti"}
	cfg.IAM.SCIM.Enabled = true
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, userRepo: users, audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.8" },
		users: scopedAdminTokens{claims: map[string]jwt.MapClaims{
			"writer": {"sub": "alice-admin", "tid": "acme", "scope": "code-admin:identity:write"},
			"other":  {"sub": "eve", "tid": "globex", "scope": "code-admin:identity:write"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if rec := adminCall(router, http.MethodPost, "/v1/admin/tenants/acme/scim/token", "other", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant token issuance: %d", rec.Code)
	}
	rec := adminCall(router, http.MethodPost, "/v1/admin/tenants/acme/scim/token", "writer", "")
	var issued struct{ Token string }
	_ = json.Unmarshal(rec.Body.Bytes(), &issued)
	if rec.Code != http.StatusCreated || !strings.HasPrefix(issued.Token, "scim_acme.") {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}

	if rec, body := scimCall(router, http.MethodGet, "/scim/v2/acme/Users", "scim_acme.wrong", ""); rec.Code != http.StatusUnauthorized || body["status"] != "401" {
		t.Fatalf("bad token: %d %v", rec.Code, body)
	}
	if rec, _ := scimCall(router, http.MethodGet, "/scim/v2/globex/Users", issued.Token, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token used on another tenant: %d", rec.Code)
	}

	rec, created := scimCall(router, http.MethodPost, "/scim/v2/acme/Users", issued.Token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bob@acme.com","name":{"givenName":"Bob"},"emails":[{"value":"bob@acme.com","primary":true,"type":"work"}],"active":true}`)
	if rec.Code != http.StatusCreated || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/scim+json") {
		t.Fatalf("create: %d %s ct=%q", rec.Code, rec.Body, rec.Header().Get("Content-Type"))
	}
	id := created["id"].(string)

	// The SCIM user is the SAML principal: the next JIT login converges.
	principal, _, err := users.UpsertFromSAML(t.Context(), "acme", "bob@acme.com", "bob@acme.com", "", nil, domain.MergeStrategyExternalSubject)
	if err != nil || principal.Id != id {
		t.Fatalf("SAML JIT did not converge on the SCIM principal: %v %s vs %s", err, principal.Id, id)
	}

	rec, _ = scimCall(router, http.MethodPatch, "/scim/v2/acme/Users/"+id, issued.Token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("deactivate: %d %s", rec.Code, rec.Body)
	}
	stored, _ := users.(repository.UserIDRepository).FindByID(t.Context(), id)
	if stored.Status != domain.UserStatusSuspended || stored.TokenVersion != principal.TokenVersion+1 {
		t.Fatalf("deprovisioning did not suspend and revoke: %+v", stored)
	}

	rec, list := scimCall(router, http.MethodGet, `/scim/v2/acme/Users?filter=userName%20eq%20%22bob@acme.com%22`, issued.Token, "")
	if rec.Code != http.StatusOK || list["totalResults"].(float64) != 1 {
		t.Fatalf("filter: %d %v", rec.Code, list)
	}
	if rec, _ := scimCall(router, http.MethodDelete, "/scim/v2/acme/Users/"+id, issued.Token, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec, body := scimCall(router, http.MethodGet, "/scim/v2/acme/Users/"+id, issued.Token, ""); rec.Code != http.StatusNotFound || body["schemas"] == nil {
		t.Fatalf("deleted user: %d %v", rec.Code, body)
	}
	if rec, _ := scimCall(router, http.MethodGet, "/scim/v2/acme/ServiceProviderConfig", issued.Token, ""); rec.Code != http.StatusOK {
		t.Fatalf("discovery: %d", rec.Code)
	}
	if rec := adminCall(router, http.MethodDelete, "/v1/admin/tenants/acme/scim/token", "writer", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke token: %d", rec.Code)
	}
	if rec, _ := scimCall(router, http.MethodGet, "/scim/v2/acme/Users", issued.Token, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", rec.Code)
	}
}
