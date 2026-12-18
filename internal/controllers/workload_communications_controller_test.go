package controllers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// CFP-122 contract section 1: the wire names of the two Communications
// grants decode strictly into the exchange request.
func TestWorkloadIdentityControllerDecodesCommunicationsFields(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var got []domain.WorkloadTokenExchangeReq
	service := &fakeWorkloadIdentityService{exchangeFn: func(_ context.Context, req domain.WorkloadTokenExchangeReq) (*domain.WorkloadTokenExchangeResp, error) {
		got = append(got, req)
		return nil, &domain.WorkloadExchangeError{Status: http.StatusForbidden, Code: "CommunicationsFeatureDisabled", CorrelationID: "c"}
	}}
	router := gin.New()
	router.POST("/v1/workloads/token/exchange", NewWorkloadIdentityController(service).Exchange)
	bodies := []string{
		`{"subjectToken":"t","subjectTokenType":"urn:ietf:params:oauth:token-type:jwt","audience":"code-admin-communications","tenantId":"conveste","communicationsAccess":true}`,
		`{"subjectToken":"t","subjectTokenType":"urn:ietf:params:oauth:token-type:jwt","audience":"codeq-worker","scopes":["codeq:claim"],"tenantId":"conveste","communicationsGrant":"Subscribe","grantKind":"CommunicationsSettings","settingsUID":"uid-1","settingsGeneration":7}`,
	}
	for _, body := range bodies {
		req := httptest.NewRequest(http.MethodPost, "/v1/workloads/token/exchange", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"code":"CommunicationsFeatureDisabled"`) {
			t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
		}
	}
	if len(got) != 2 || !got[0].CommunicationsAccess || got[0].Audience != "code-admin-communications" ||
		got[1].CommunicationsGrant != "Subscribe" || got[1].LogsGrantKind != "CommunicationsSettings" ||
		got[1].SettingsUID != "uid-1" || got[1].SettingsGeneration != 7 {
		t.Fatalf("decoded = %+v", got)
	}
	for _, invalid := range []string{
		`{"communicationsAccess":"true"}`,
		`{"communicationsAccess":true,"communicationsAccess":true}`,
		`{"CommunicationsAccess":true}`,
		`{"settingsGeneration":"7"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/workloads/token/exchange", strings.NewReader(invalid))
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d", invalid, recorder.Code)
		}
	}
	if len(got) != 2 {
		t.Fatal("invalid JSON reached the service")
	}
}
