package controllers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

type fakePlatformUpdateGrantService struct {
	seen []domain.PlatformUpdateGrantLookupRequest
}

func (f *fakePlatformUpdateGrantService) Grant(context.Context, domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error) {
	return nil, nil, domain.ErrPlatformUpdateGrantDenied
}

func (f *fakePlatformUpdateGrantService) Bootstrap(context.Context, domain.PlatformUpdateGrantCaller, domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, error) {
	return nil, domain.ErrPlatformUpdateGrantDenied
}

func (f *fakePlatformUpdateGrantService) Revoke(context.Context, domain.PlatformUpdateGrantRevocationRequest) (*domain.PlatformUpdateGrant, error) {
	return nil, domain.ErrPlatformUpdateGrantDenied
}

func (f *fakePlatformUpdateGrantService) RevokeRetired(context.Context, string, string) (*domain.PlatformUpdateGrant, error) {
	return nil, domain.ErrPlatformUpdateGrantDenied
}

func (f *fakePlatformUpdateGrantService) Lookup(_ context.Context, req domain.PlatformUpdateGrantLookupRequest) domain.PlatformUpdateGrantLookupResponse {
	f.seen = append(f.seen, req)
	if req.GrantID != "" && req.GrantID != "pug_1" {
		refusal := domain.NotGrantedPlatformUpdateLookup()
		refusal.Reason = domain.PlatformUpdateGrantLookupReasonNotActive
		return refusal
	}
	if req.Principal == "operator" {
		return domain.PlatformUpdateGrantLookupResponse{Version: domain.PlatformUpdateGrantLookupVersion, Granted: true, GrantID: "pug_1", Grantor: domain.PlatformUpdateBootstrapGrantor}
	}
	return domain.NotGrantedPlatformUpdateLookup()
}

func TestPlatformUpdateGrantLookupWireContract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := &fakePlatformUpdateGrantService{}
	engine := gin.New()
	handler := NewPlatformUpdateGrantLookupHandler(fake)
	engine.Any("/lookup", handler)
	valid := `{"version":"platform-update-grants.tikti/v1","purpose":"recheck","principal":"operator","role":"MASTER_ADMIN","scope":"code"}`
	authenticated := strings.Replace(valid, `"scope":"code"`, `"scope":"code","authentication":{"sessionId":"AAAAAAAAAAAAAAAAAAAAAA","tokenVersion":2}`, 1)
	for _, test := range []struct {
		name        string
		method      string
		target      string
		contentType string
		body        string
		status      int
		granted     bool
	}{
		{"granted", http.MethodPost, "/lookup", "application/json", valid, http.StatusOK, true},
		{"not granted", http.MethodPost, "/lookup", "application/json; charset=utf-8", strings.Replace(valid, "operator", "stranger", 1), http.StatusOK, false},
		{"GET", http.MethodGet, "/lookup", "application/json", "", http.StatusBadRequest, false},
		{"query", http.MethodPost, "/lookup?principal=operator", "application/json", valid, http.StatusBadRequest, false},
		{"form body", http.MethodPost, "/lookup", "application/x-www-form-urlencoded", valid, http.StatusUnsupportedMediaType, false},
		{"with authentication", http.MethodPost, "/lookup", "application/json", authenticated, http.StatusOK, true},
		{"unknown authentication field", http.MethodPost, "/lookup", "application/json", strings.Replace(authenticated, `"tokenVersion"`, `"amr":["mfa"],"tokenVersion"`, 1), http.StatusBadRequest, false},
		{"unknown field", http.MethodPost, "/lookup", "application/json", strings.Replace(valid, `"scope"`, `"platformAdmin":true,"scope"`, 1), http.StatusBadRequest, false},
		{"trailing object", http.MethodPost, "/lookup", "application/json", valid + valid, http.StatusBadRequest, false},
		{"malformed", http.MethodPost, "/lookup", "application/json", "{", http.StatusBadRequest, false},
		{"oversized", http.MethodPost, "/lookup", "application/json", `{"version":"` + strings.Repeat("v", platformUpdateGrantLookupMaxBody) + `"}`, http.StatusRequestEntityTooLarge, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.target, strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.contentType)
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, request)
			var response domain.PlatformUpdateGrantLookupResponse
			if recorder.Code != test.status || json.Unmarshal(recorder.Body.Bytes(), &response) != nil ||
				response.Granted != test.granted || response.Version != domain.PlatformUpdateGrantLookupVersion ||
				recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d body=%s headers=%v", recorder.Code, recorder.Body.String(), recorder.Header())
			}
			if !test.granted && (response.GrantID != "" || response.Grantor != "") {
				t.Fatalf("refusal leaked a grant: %+v", response)
			}
		})
	}
	if len(fake.seen) != 3 {
		t.Fatalf("service saw %d requests, want only the 3 well-formed ones", len(fake.seen))
	}
	if got := fake.seen[2].Authentication; got == nil || got.SessionID != "AAAAAAAAAAAAAAAAAAAAAA" || got.TokenVersion == nil || *got.TokenVersion != 2 {
		t.Fatalf("authentication decoded as %+v", got)
	}
	if got := fake.seen[0].Purpose; got != domain.PlatformUpdateGrantLookupPurposeRecheck {
		t.Fatalf("purpose decoded as %q", got)
	}

	unavailable := gin.New()
	unavailable.POST("/lookup", NewPlatformUpdateGrantLookupHandler(nil))
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/lookup", strings.NewReader(valid))
	request.Header.Set("Content-Type", "application/json")
	unavailable.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable || strings.Contains(recorder.Body.String(), `"granted":true`) {
		t.Fatalf("nil service: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

// A recheck may name its admitted grant; the field decodes, and a refusal of a
// request that named a grant carries its reason on the wire.
func TestPlatformUpdateGrantLookupWireAdmittedGrant(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fake := &fakePlatformUpdateGrantService{}
	engine := gin.New()
	engine.POST("/lookup", NewPlatformUpdateGrantLookupHandler(fake))
	post := func(body string) (int, string) {
		request := httptest.NewRequest(http.MethodPost, "/lookup", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, request)
		return recorder.Code, recorder.Body.String()
	}
	base := `{"version":"platform-update-grants.tikti/v1","purpose":"recheck","principal":"operator","role":"MASTER_ADMIN","scope":"code"`
	if status, body := post(base + `,"grantId":"pug_1"}`); status != http.StatusOK ||
		body != `{"version":"platform-update-grants.tikti/v1","granted":true,"grantId":"pug_1","grantor":"@installation-bootstrap"}` {
		t.Fatalf("same grant: status=%d body=%s", status, body)
	}
	if status, body := post(base + `,"grantId":"pug_2"}`); status != http.StatusOK ||
		body != `{"version":"platform-update-grants.tikti/v1","granted":false,"reason":"PlatformUpdateGrantNotActive"}` {
		t.Fatalf("another grant: status=%d body=%s", status, body)
	}
	if status, body := post(base + `,"grantId":7}`); status != http.StatusBadRequest || strings.Contains(body, `"granted":true`) {
		t.Fatalf("non-string grantId: status=%d body=%s", status, body)
	}
	if len(fake.seen) != 2 || fake.seen[0].GrantID != "pug_1" || fake.seen[1].GrantID != "pug_2" {
		t.Fatalf("service saw %+v", fake.seen)
	}
}
