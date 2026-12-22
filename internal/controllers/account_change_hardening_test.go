package controllers

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestSelfServiceChangesAnswerTheStepUpDistinctly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &fakeUserService{}
	r := gin.New()
	r.POST("/update", NewUpdateController(svc, &config.Config{}).Handle)
	r.POST("/delete", NewDeleteController(svc, &config.Config{}).Handle)

	for _, outcome := range []struct {
		err    error
		status int
		code   string
	}{
		// 403, not 401: the idToken was valid, so a client that signs out on
		// 401 keeps the session after a mistyped password.
		{domain.ErrReauthenticationRequired, http.StatusForbidden, "REAUTHENTICATION_REQUIRED"},
		{domain.ErrReauthenticationFailed, http.StatusForbidden, "REAUTHENTICATION_FAILED"},
		{domain.ErrRateLimited, http.StatusTooManyRequests, ""},
	} {
		var seen domain.UpdateReq
		svc.updateUserFn = func(_ context.Context, req domain.UpdateReq) (*domain.UpdateResp, error) {
			seen = req
			return nil, outcome.err
		}
		svc.deleteUserFn = func(context.Context, domain.DeleteReq) error { return outcome.err }
		for _, path := range []string{"/update", "/delete"} {
			rec := performJSON(t, r, http.MethodPost, path, map[string]string{"idToken": "x", "password": "new pass phrase", "currentPassword": "old pass phrase"}, "")
			var body map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != outcome.status || body["code"] != outcome.code || body["error"] != outcome.err.Error() {
				t.Fatalf("%s %v: %d %s", path, outcome.err, rec.Code, rec.Body)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: credential-bearing requests must not be cached: %q", path, rec.Header().Get("Cache-Control"))
			}
		}
		if seen.CurrentPassword != "old pass phrase" {
			t.Fatalf("the current password must reach the service: %#v", seen)
		}
	}
}

func TestEmailSignInAnswersTheSecondFactorContinuation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &fakeUserService{signInWithOobCodeFn: func(context.Context, domain.SignInWithOobCodeReq) (*domain.SignInResp, error) {
		return nil, &domain.MFAChallengeError{Kind: domain.MFAChallengeRequired, Credential: "continuation", Methods: []string{"totp"}}
	}}
	r := gin.New()
	r.POST("/oob", NewOobSignInController(svc, &config.Config{}).Handle)
	rec := performJSON(t, r, http.MethodPost, "/oob", domain.SignInWithOobCodeReq{Email: "user@example.com", OobCode: "code"}, "")
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusUnauthorized || body["code"] != "MFA_REQUIRED" || body["mfaPendingCredential"] != "continuation" {
		t.Fatalf("the e-mail sign-in must answer like a password sign-in that needs a second factor: %d %s", rec.Code, rec.Body)
	}
	if _, leaked := body["idToken"]; leaked {
		t.Fatal("no session before the second factor")
	}
}

func TestTenantEmailSignInDeliveredByTiktiAnswersAccepted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &fakeUserService{sendOobForTenantFn: func(context.Context, string, domain.SendOobReq) (*domain.SendOobTenantResp, error) {
		return &domain.SendOobTenantResp{Kind: "tikti#SendOobResponse", Email: "user@example.com", RequestType: "EMAIL_SIGNIN", ExpiresIn: 900}, nil
	}}
	r := gin.New()
	r.POST("/v1/tenants/:tenantId/oob/send", NewOobDispatchController(svc, &config.Config{}).Handle)
	rec := performJSON(t, r, http.MethodPost, "/v1/tenants/acme/oob/send", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "user@example.com"}, "")
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusAccepted || rec.Header().Get(oobDeliveryContractHeader) != "tikti" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("delivered request: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if _, present := body["oobCode"]; present {
		t.Fatalf("a delivered request must not carry the code: %s", rec.Body)
	}

	svc.sendOobForTenantFn = func(context.Context, string, domain.SendOobReq) (*domain.SendOobTenantResp, error) {
		return &domain.SendOobTenantResp{Kind: "tikti#SendOobResponse", Email: "user@example.com", RequestType: "EMAIL_SIGNIN", ExpiresIn: 900, OobCode: "code"}, nil
	}
	rec = performJSON(t, r, http.MethodPost, "/v1/tenants/acme/oob/send", domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "user@example.com"}, "")
	if rec.Code != http.StatusOK || rec.Header().Get(oobDeliveryContractHeader) != "external-required" {
		t.Fatalf("the compatibility response is unchanged without delivery: %d %v", rec.Code, rec.Header())
	}
}

func TestTenantOOBSendWithholdsCodesFromTenantAdministrators(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var platformCaller bool
	var caller string
	svc := &fakeUserService{sendOobForTenantFn: func(ctx context.Context, _ string, _ domain.SendOobReq) (*domain.SendOobTenantResp, error) {
		platformCaller, caller = services.PlatformOOBCaller(ctx), services.OOBCaller(ctx)
		if !platformCaller {
			return nil, domain.ErrOOBCodeWithheld
		}
		return &domain.SendOobTenantResp{Kind: "tikti#SendOobResponse", Email: "user@example.com", RequestType: "EMAIL_SIGNIN", ExpiresIn: 900, OobCode: "code"}, nil
	}}
	route := func(claims jwt.MapClaims) *gin.Engine {
		r := gin.New()
		r.POST("/v1/tenants/:tenantId/oob/send", func(c *gin.Context) {
			c.Set(currentAdminClaimsKey, claims)
			c.Next()
		}, NewOobDispatchController(svc, &config.Config{}).Handle)
		return r
	}
	body := domain.SendOobReq{RequestType: "EMAIL_SIGNIN", Email: "user@example.com"}

	local := jwt.MapClaims{"sub": "admin", "tid": "acme", "scope": tenantIdentityWriteScope}
	rec := performJSON(t, route(local), http.MethodPost, "/v1/tenants/acme/oob/send", body, "")
	var answer map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	if platformCaller || rec.Code != http.StatusForbidden || answer["code"] != "OOB_DELIVERY_REQUIRED" || answer["oobCode"] != nil {
		t.Fatalf("a tenant administrator gets no code: %d %s", rec.Code, rec.Body)
	}
	if caller != "admin" {
		t.Fatalf("the caller's subject must reach the per-caller volume limit: %q", caller)
	}

	platform := jwt.MapClaims{"sub": "operator", "tid": "home", "scope": platformTenantAdminScope, "role": string(domain.RoleAdmin), domain.PlatformPrivilegeClaim: domain.PlatformPrivilegeAdmin}
	rec = performJSON(t, route(platform), http.MethodPost, "/v1/tenants/acme/oob/send", body, "")
	if !platformCaller || rec.Code != http.StatusOK || rec.Header().Get(oobDeliveryContractHeader) != "external-required" {
		t.Fatalf("the platform operator keeps the compatibility contract: %d %v", rec.Code, rec.Header())
	}
}
