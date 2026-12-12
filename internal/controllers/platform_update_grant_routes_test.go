package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// scriptedPlatformUpdateGrantService answers every call with err and records
// what the handler passed.
type scriptedPlatformUpdateGrantService struct {
	fakePlatformUpdateGrantService
	err          error
	grant        *domain.PlatformUpdateGrant
	notification *domain.PlatformUpdateGrantNotification
	grantReq     *domain.PlatformUpdateGrantRequest
	revokeReq    *domain.PlatformUpdateGrantRevocationRequest
	retired      [2]string
	caller       *domain.PlatformUpdateGrantCaller
}

func (s *scriptedPlatformUpdateGrantService) Grant(_ context.Context, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, *domain.PlatformUpdateGrantNotification, error) {
	s.grantReq = &req
	return s.grant, s.notification, s.err
}

func (s *scriptedPlatformUpdateGrantService) Bootstrap(_ context.Context, caller domain.PlatformUpdateGrantCaller, req domain.PlatformUpdateGrantRequest) (*domain.PlatformUpdateGrant, error) {
	s.caller, s.grantReq = &caller, &req
	return s.grant, s.err
}

func (s *scriptedPlatformUpdateGrantService) Revoke(_ context.Context, req domain.PlatformUpdateGrantRevocationRequest) (*domain.PlatformUpdateGrant, error) {
	s.revokeReq = &req
	return s.grant, s.err
}

func (s *scriptedPlatformUpdateGrantService) RevokeRetired(_ context.Context, grantID, clusterUID string) (*domain.PlatformUpdateGrant, error) {
	s.retired = [2]string{grantID, clusterUID}
	return s.grant, s.err
}

type scriptedProjectedVerifier struct {
	subject domain.WorkloadSubject
	err     error
	tokens  []string
}

func (v *scriptedProjectedVerifier) VerifyProjectedToken(_ context.Context, token string) (domain.WorkloadSubject, error) {
	v.tokens = append(v.tokens, token)
	return v.subject, v.err
}

var routeTestGrant = &domain.PlatformUpdateGrant{ID: "pug_1", Principal: "u-2", Role: domain.PlatformUpdateRoleMasterAdmin, Scope: "code",
	Basis: domain.PlatformUpdateGrantBasisDelegated, Grantor: "u-1", GrantedAt: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}

const routeTestSession = `"session":{"principalTenantId":"codecompany","sessionTenantId":"codecompany","tenantRewritten":false,"authentication":{"sessionId":"AAAAAAAAAAAAAAAAAAAAAA","tokenVersion":2}}`

func routeTestCall(handler gin.HandlerFunc, body string, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Any("/route", handler)
	request := httptest.NewRequest(http.MethodPost, "/route", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, request)
	decoded := map[string]any{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &decoded)
	return recorder, decoded
}

func TestPlatformUpdateGrantHandlerMapsTheServiceAnswer(t *testing.T) {
	body := `{"version":"platform-update-grants.tikti/v1","principal":"u-2","role":"MASTER_ADMIN","scope":"code","grantor":"u-1",` + routeTestSession + `}`
	for _, test := range []struct {
		err    error
		grant  *domain.PlatformUpdateGrant
		status int
		code   string
	}{
		{nil, routeTestGrant, http.StatusCreated, ""},
		{domain.ErrInvalidArgument, nil, http.StatusBadRequest, PlatformUpdateGrantCodeInvalid},
		{domain.ErrPlatformUpdateGrantDenied, nil, http.StatusForbidden, PlatformUpdateGrantCodeDenied},
		{domain.ErrPlatformUpdateStepUpRequired, nil, http.StatusForbidden, PlatformUpdateGrantCodeStepUp},
		{domain.ErrPlatformUpdateGrantExists, nil, http.StatusConflict, PlatformUpdateGrantCodeExists},
		{domain.ErrPlatformUpdateGrantUnavailable, nil, http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable},
		{errors.New("redis: connection refused"), nil, http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable},
		{nil, nil, http.StatusServiceUnavailable, PlatformUpdateGrantCodeUnavailable},
	} {
		service := &scriptedPlatformUpdateGrantService{err: test.err, grant: test.grant}
		recorder, decoded := routeTestCall(NewPlatformUpdateGrantHandler(service), body, nil)
		if recorder.Code != test.status || recorder.Header().Get("Cache-Control") != "no-store" ||
			(test.code != "" && decoded["code"] != test.code) || strings.Contains(recorder.Body.String(), "redis") {
			t.Fatalf("err=%v: status=%d body=%s", test.err, recorder.Code, recorder.Body.String())
		}
		req := service.grantReq
		if req == nil || req.Basis != domain.PlatformUpdateGrantBasisDelegated || req.Grantor != "u-1" || req.Session == nil ||
			req.Session.Authentication == nil || req.Session.Authentication.SessionID != "AAAAAAAAAAAAAAAAAAAAAA" {
			t.Fatalf("service saw %+v", req)
		}
	}
	// A written grant whose notification could not be built is reported.
	service := &scriptedPlatformUpdateGrantService{err: domain.ErrPlatformUpdateGrantInvariant, grant: routeTestGrant}
	if recorder, decoded := routeTestCall(NewPlatformUpdateGrantHandler(service), body, nil); recorder.Code != http.StatusCreated || decoded["notificationUnavailable"] != true {
		t.Fatalf("notification invariant: %d %s", recorder.Code, recorder.Body.String())
	}

	for name, bad := range map[string]string{
		"no session":      `{"version":"platform-update-grants.tikti/v1","principal":"u-2","role":"MASTER_ADMIN","scope":"code","grantor":"u-1"}`,
		"wrong version":   strings.Replace(body, "tikti/v1", "tikti/v2", 1),
		"basis":           strings.Replace(body, `"grantor"`, `"basis":"bootstrap","grantor"`, 1),
		"unknown session": strings.Replace(body, `"tenantRewritten":false`, `"tenantRewritten":false,"platformAdmin":false`, 1),
		"two objects":     body + body,
	} {
		service := &scriptedPlatformUpdateGrantService{grant: routeTestGrant}
		if recorder, _ := routeTestCall(NewPlatformUpdateGrantHandler(service), bad, nil); recorder.Code != http.StatusBadRequest || service.grantReq != nil {
			t.Fatalf("%s: status=%d, service called=%t", name, recorder.Code, service.grantReq != nil)
		}
	}
	if recorder, _ := routeTestCall(NewPlatformUpdateGrantHandler(nil), body, nil); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil service: %d", recorder.Code)
	}
}

func TestPlatformUpdateGrantRevokeHandlers(t *testing.T) {
	revoke := `{"version":"platform-update-grants.tikti/v1","grantId":"pug_1","revoker":"u-1",` + routeTestSession + `}`
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{nil, http.StatusOK, ""},
		{domain.ErrPlatformUpdateGrantNotFound, http.StatusNotFound, PlatformUpdateGrantCodeNotFound},
		{domain.ErrPlatformUpdateGrantLastHolder, http.StatusConflict, PlatformUpdateGrantCodeLastHolder},
		{domain.ErrPlatformUpdateGrantDenied, http.StatusForbidden, PlatformUpdateGrantCodeDenied},
		{domain.ErrPlatformUpdateStepUpRequired, http.StatusForbidden, PlatformUpdateGrantCodeStepUp},
	} {
		grant := routeTestGrant
		if test.err != nil {
			grant = nil
		}
		service := &scriptedPlatformUpdateGrantService{err: test.err, grant: grant}
		recorder, decoded := routeTestCall(NewPlatformUpdateGrantRevokeHandler(service), revoke, nil)
		if recorder.Code != test.status || (test.code != "" && decoded["code"] != test.code) ||
			service.revokeReq == nil || service.revokeReq.GrantID != "pug_1" || service.revokeReq.Revoker != "u-1" || service.revokeReq.Session == nil {
			t.Fatalf("revoke err=%v: status=%d body=%s req=%+v", test.err, recorder.Code, recorder.Body.String(), service.revokeReq)
		}
	}
	service := &scriptedPlatformUpdateGrantService{grant: routeTestGrant}
	if recorder, _ := routeTestCall(NewPlatformUpdateGrantRevokeHandler(service), `{"version":"platform-update-grants.tikti/v1","grantId":"pug_1","revoker":"u-1"}`, nil); recorder.Code != http.StatusBadRequest || service.revokeReq != nil {
		t.Fatalf("revoke without session: %d", recorder.Code)
	}

	retire := `{"version":"platform-update-grants.tikti/v1","grantId":"pug_1","clusterUid":"6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"}`
	service = &scriptedPlatformUpdateGrantService{grant: routeTestGrant}
	if recorder, decoded := routeTestCall(NewPlatformUpdateGrantRetiredRevokeHandler(service), retire, nil); recorder.Code != http.StatusOK ||
		service.retired != [2]string{"pug_1", "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab"} || decoded["grant"] == nil {
		t.Fatalf("retire: %d %s %v", recorder.Code, recorder.Body.String(), service.retired)
	}
	service = &scriptedPlatformUpdateGrantService{}
	if recorder, _ := routeTestCall(NewPlatformUpdateGrantRetiredRevokeHandler(service), strings.Replace(retire, `"clusterUid"`, `"revoker":"u-1","clusterUid"`, 1), nil); recorder.Code != http.StatusBadRequest || service.retired[0] != "" {
		t.Fatalf("retire with a revoker field: %d", recorder.Code)
	}
}

func TestPlatformUpdateGrantBootstrapHandlerTakesOnlyTheProjectedToken(t *testing.T) {
	body := `{"version":"platform-update-grants.tikti/v1","principal":"u-1","role":"MASTER_ADMIN","scope":"code"}`
	subject := domain.WorkloadSubject{Subject: "system:serviceaccount:code-foundry:platform-bootstrap", Namespace: "code-foundry", ServiceAccount: "platform-bootstrap"}
	for _, test := range []struct {
		name          string
		authorization string
		verifyErr     error
		serviceErr    error
		status        int
	}{
		{"granted", "Bearer projected", nil, nil, http.StatusCreated},
		{"no bearer", "", nil, nil, http.StatusUnauthorized},
		{"basic", "Basic abc", nil, nil, http.StatusUnauthorized},
		{"invalid token", "Bearer projected", domain.ErrWorkloadTokenInvalid, nil, http.StatusUnauthorized},
		{"verifier down", "Bearer projected", domain.ErrWorkloadIdentityUnavailable, nil, http.StatusServiceUnavailable},
		{"another workload", "Bearer projected", nil, domain.ErrPlatformUpdateGrantDenied, http.StatusForbidden},
	} {
		service := &scriptedPlatformUpdateGrantService{err: test.serviceErr, grant: routeTestGrant}
		if test.serviceErr != nil {
			service.grant = nil
		}
		verifier := &scriptedProjectedVerifier{subject: subject, err: test.verifyErr}
		headers := map[string]string{}
		if test.authorization != "" {
			headers["Authorization"] = test.authorization
		}
		recorder, _ := routeTestCall(NewPlatformUpdateGrantBootstrapHandler(service, verifier), body, headers)
		if recorder.Code != test.status {
			t.Fatalf("%s: status=%d body=%s", test.name, recorder.Code, recorder.Body.String())
		}
		reached := test.verifyErr == nil && test.authorization == "Bearer projected"
		if reached != (service.caller != nil) {
			t.Fatalf("%s: service reached=%t", test.name, service.caller != nil)
		}
		if reached && (service.caller.Kind != domain.PlatformUpdateGrantCallerInstallationWorkload || service.caller.Workload.Subject != subject.Subject ||
			service.grantReq.Basis != domain.PlatformUpdateGrantBasisBootstrap || service.grantReq.Grantor != domain.PlatformUpdateBootstrapGrantor || service.grantReq.Session != nil) {
			t.Fatalf("%s: service saw caller=%+v req=%+v", test.name, service.caller, service.grantReq)
		}
	}
	// The caller cannot name its basis, grantor or session.
	for _, field := range []string{`"basis":"delegated",`, `"grantor":"u-9",`, `"session":{},`} {
		service := &scriptedPlatformUpdateGrantService{grant: routeTestGrant}
		verifier := &scriptedProjectedVerifier{subject: subject}
		bad := strings.Replace(body, `"principal"`, field+`"principal"`, 1)
		if recorder, _ := routeTestCall(NewPlatformUpdateGrantBootstrapHandler(service, verifier), bad, map[string]string{"Authorization": "Bearer projected"}); recorder.Code != http.StatusBadRequest || service.caller != nil {
			t.Fatalf("bootstrap with %s: %d", field, recorder.Code)
		}
	}
	if recorder, _ := routeTestCall(NewPlatformUpdateGrantBootstrapHandler(&scriptedPlatformUpdateGrantService{}, nil), body, map[string]string{"Authorization": "Bearer projected"}); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("no verifier: %d", recorder.Code)
	}
}

func TestPlatformUpdateGrantMachineCallerRefusesBrowserCredentials(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		allowBearer bool
		header      string
		value       string
		status      int
	}{
		{false, "", "", http.StatusNoContent},
		{false, "Cookie", "session=1", http.StatusBadRequest},
		{false, "Origin", "https://console.example.com", http.StatusBadRequest},
		{false, "Authorization", "Bearer user", http.StatusBadRequest},
		{true, "Authorization", "Bearer projected", http.StatusNoContent},
		{true, "Cookie", "session=1", http.StatusBadRequest},
		{true, "Origin", "null", http.StatusBadRequest},
	} {
		engine := gin.New()
		engine.POST("/route", RequirePlatformUpdateGrantMachineCaller(test.allowBearer), func(c *gin.Context) { c.Status(http.StatusNoContent) })
		request := httptest.NewRequest(http.MethodPost, "/route", nil)
		if test.header != "" {
			request.Header.Set(test.header, test.value)
		}
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, request)
		if recorder.Code != test.status {
			t.Fatalf("allowBearer=%t %s: status=%d", test.allowBearer, test.header, recorder.Code)
		}
	}
}
