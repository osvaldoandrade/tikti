package app

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/jit"
	"github.com/osvaldoandrade/tikti/internal/iam/review"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// versionedDirectory is an in-memory assignment store with If-Match CAS.
type versionedDirectory struct {
	services.IdentityDirectoryService
	mu          sync.Mutex
	assignments map[string]*domain.AccessAssignment
	roles       []string
}

func (d *versionedDirectory) key(tenant, principal string) string { return tenant + "/" + principal }

func (d *versionedDirectory) GetAssignment(_ context.Context, tenant string, _ domain.AccessPrincipalType, principal string) (*domain.AccessAssignment, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a, ok := d.assignments[d.key(tenant, principal)]; ok {
		copy := *a
		return &copy, nil
	}
	return nil, domain.ErrNotFound
}

func (d *versionedDirectory) PutAssignment(_ context.Context, tenant string, kind domain.AccessPrincipalType, principal string, roles []string, ifMatch string) (*domain.AccessAssignment, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, role := range roles {
		if !slices.Contains(d.roles, role) {
			return nil, false, domain.ErrMembershipDependencyNotFound
		}
	}
	current, exists := d.assignments[d.key(tenant, principal)]
	if exists && ifMatch != repository.IdentityETag(current.Version) || !exists && ifMatch != "" {
		return nil, false, domain.ErrVersionConflict
	}
	next := &domain.AccessAssignment{TenantID: tenant, PrincipalType: kind, PrincipalID: principal, Roles: slices.Clone(roles), Version: 1}
	if exists {
		next.Version = current.Version + 1
	}
	d.assignments[d.key(tenant, principal)] = next
	return next, !exists, nil
}

func (d *versionedDirectory) DeleteAssignment(_ context.Context, tenant string, _ domain.AccessPrincipalType, principal, ifMatch string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	current, exists := d.assignments[d.key(tenant, principal)]
	if !exists {
		return false, nil
	}
	if ifMatch != repository.IdentityETag(current.Version) {
		return false, domain.ErrVersionConflict
	}
	delete(d.assignments, d.key(tenant, principal))
	return true, nil
}

func (d *versionedDirectory) ListAssignments(_ context.Context, tenant, _ string, _ int) (*domain.AccessAssignmentPage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	page := &domain.AccessAssignmentPage{}
	for _, a := range d.assignments {
		if a.TenantID == tenant {
			page.Assignments = append(page.Assignments, *a)
		}
	}
	return page, nil
}

func TestJITAndAccessReviewsOverTheDirectory(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{ApiKey: "server-key", IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti"}
	cfg.IAM.JIT.Enabled = true
	cfg.IAM.AccessReviews.Enabled = true
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	directory := &versionedDirectory{assignments: map[string]*domain.AccessAssignment{}, roles: []string{"viewer", "db-admin"}}
	_, _, _ = directory.PutAssignment(t.Context(), "acme", domain.AccessPrincipalUser, "dave", []string{"viewer"}, "")
	router := gin.New()
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, directory: directory, audit: audit.Discard, clientIP: func(*gin.Context) string { return "x" },
		users: scopedAdminTokens{claims: map[string]jwt.MapClaims{
			"dave":  {"sub": "dave", "tid": "acme", "scope": "code-admin:identity:read"},
			"erin":  {"sub": "erin", "tid": "acme", "scope": "code-admin:identity:write"},
			"frank": {"sub": "frank", "tid": "acme", "scope": "code-admin:identity:write"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	const base = "/v1/admin/tenants/acme"
	if rec := adminCall(router, http.MethodPost, base+"/access-requests", "dave", `{"userId":"erin","role":"db-admin","justification":"rotate credentials","durationMinutes":30}`); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only admin requested elevation for someone else: %d", rec.Code)
	}
	rec := adminCall(router, http.MethodPost, base+"/access-requests", "dave", `{"role":"db-admin","justification":"rotate credentials for INC-77","durationMinutes":30}`)
	var grant jit.Grant
	_ = json.Unmarshal(rec.Body.Bytes(), &grant)
	if rec.Code != http.StatusCreated || grant.UserID != "dave" {
		t.Fatalf("self request: %d %s", rec.Code, rec.Body)
	}
	if rec := adminCall(router, http.MethodPost, base+"/access-requests/"+grant.ID+"/approve", "dave", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("requester approved own request: %d", rec.Code)
	}
	if rec := adminCall(router, http.MethodPost, base+"/access-requests/"+grant.ID+"/approve", "erin", ""); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if a, _ := directory.GetAssignment(t.Context(), "acme", domain.AccessPrincipalUser, "dave"); !slices.Contains(a.Roles, "db-admin") || !slices.Contains(a.Roles, "viewer") {
		t.Fatalf("elevation not merged into the assignment: %+v", a)
	}
	if rec := adminCall(router, http.MethodPost, base+"/access-requests/"+grant.ID+"/revoke", "frank", ""); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if a, _ := directory.GetAssignment(t.Context(), "acme", domain.AccessPrincipalUser, "dave"); slices.Contains(a.Roles, "db-admin") || !slices.Contains(a.Roles, "viewer") {
		t.Fatalf("revocation must remove only the JIT role: %+v", a)
	}
	if rec := adminCall(router, http.MethodPost, base+"/access-requests/break-glass", "dave", `{"role":"db-admin","justification":"outage on-call","durationMinutes":15}`); rec.Code != http.StatusForbidden {
		t.Fatalf("break-glass without write authority: %d", rec.Code)
	}

	// Access review over the same directory.
	rec = adminCall(router, http.MethodPost, base+"/access-reviews", "erin", `{"name":"Q4","dueInDays":7}`)
	var opened review.Review
	_ = json.Unmarshal(rec.Body.Bytes(), &opened)
	if rec.Code != http.StatusCreated || len(opened.Items) != 1 {
		t.Fatalf("open review: %d %s", rec.Code, rec.Body)
	}
	if rec := adminCall(router, http.MethodPost, base+"/access-reviews/"+opened.ID+"/items/"+opened.Items[0].ID+"/decision", "erin", `{"decision":"REVOKE","comment":"left the team"}`); rec.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	rec = adminCall(router, http.MethodPost, base+"/access-reviews/"+opened.ID+"/complete", "frank", "")
	var completed review.Review
	_ = json.Unmarshal(rec.Body.Bytes(), &completed)
	if rec.Code != http.StatusOK || completed.Items[0].Outcome != review.OutcomeRevoked {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body)
	}
	if _, err := directory.GetAssignment(t.Context(), "acme", domain.AccessPrincipalUser, "dave"); err == nil {
		t.Fatal("revoked assignment still present")
	}
}
