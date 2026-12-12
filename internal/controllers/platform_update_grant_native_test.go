package controllers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// CFP-121: authentication.nativeClientId and nativeTargetTenantId exist only while
// codeAdminCLISessionBinding is on. Off, a request carrying it is answered
// exactly as a request carrying an unknown field was before it existed: the
// same status, headers and body, and the service is never called.
func TestPlatformUpdateNativeClientFieldIsAnUnknownFieldWhileOff(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authentication := `"authentication":{"sessionId":"AAAAAAAAAAAAAAAAAAAAAA","tokenVersion":2,%s"sessionTenantId":"codecompany"}`
	with := func(body, extra string) string {
		return strings.Replace(body, "%AUTH%", strings.Replace(authentication, "%s", extra, 1), 1)
	}
	session := `"session":{"principalTenantId":"codecompany","sessionTenantId":"codecompany","tenantRewritten":false,%AUTH%}`
	for _, route := range []struct {
		name    string
		handler func(*fakePlatformUpdateGrantService, ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc
		body    string
		onCode  int
	}{
		{"grant", func(f *fakePlatformUpdateGrantService, o ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc {
			return NewPlatformUpdateGrantHandler(f, o...)
		}, `{"version":"platform-update-grants.tikti/v1","principal":"operator-2","role":"MASTER_ADMIN","scope":"code","grantor":"operator",` + session + `}`, http.StatusForbidden},
		{"revoke", func(f *fakePlatformUpdateGrantService, o ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc {
			return NewPlatformUpdateGrantRevokeHandler(f, o...)
		}, `{"version":"platform-update-grants.tikti/v1","grantId":"pug_1","revoker":"operator",` + session + `}`, http.StatusForbidden},
		{"lookup", func(f *fakePlatformUpdateGrantService, o ...PlatformUpdateGrantHandlerOption) gin.HandlerFunc {
			return NewPlatformUpdateGrantLookupHandler(f, o...)
		}, `{"version":"platform-update-grants.tikti/v1","purpose":"admission","principal":"operator","role":"MASTER_ADMIN","scope":"code",%AUTH%}`, http.StatusOK},
	} {
		serve := func(handler gin.HandlerFunc, body string) *httptest.ResponseRecorder {
			engine := gin.New()
			engine.POST("/", handler)
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, request)
			return recorder
		}
		native := with(route.body, `"nativeClientId":"code-admin","nativeTargetTenantId":"codecompany",`)
		unknown := with(route.body, `"unknownField":"code-admin",`)
		for _, options := range [][]PlatformUpdateGrantHandlerOption{nil, {WithPlatformUpdateGrantNativeClientBinding(false)}} {
			// Off, each new field alone, and both, answer as an unknown field.
			for _, field := range []string{native, with(route.body, `"nativeClientId":"code-admin",`), with(route.body, `"nativeTargetTenantId":"codecompany",`)} {
				fake := &fakePlatformUpdateGrantService{}
				got, want := serve(route.handler(fake, options...), field), serve(route.handler(fake, options...), unknown)
				if got.Code != http.StatusBadRequest || got.Code != want.Code || got.Body.String() != want.Body.String() ||
					got.Header().Get("Cache-Control") != want.Header().Get("Cache-Control") || len(fake.seen) != 0 {
					t.Fatalf("%s off: %d %s, unknown field: %d %s", route.name, got.Code, got.Body, want.Code, want.Body)
				}
			}
		}
		// Off, a request without the field is served as before.
		fake := &fakePlatformUpdateGrantService{}
		if got := serve(route.handler(fake), with(route.body, "")); got.Code != route.onCode {
			t.Fatalf("%s off without the field: %d %s", route.name, got.Code, got.Body)
		}
		// On, the field reaches the service, which applies the allow table.
		fake = &fakePlatformUpdateGrantService{}
		if got := serve(route.handler(fake, WithPlatformUpdateGrantNativeClientBinding(true)), native); got.Code != route.onCode {
			t.Fatalf("%s on: %d %s", route.name, got.Code, got.Body)
		}
		if route.name == "lookup" && (len(fake.seen) != 1 || fake.seen[0].Authentication == nil || fake.seen[0].Authentication.NativeClientID == nil ||
			*fake.seen[0].Authentication.NativeClientID != "code-admin" || fake.seen[0].Authentication.NativeTargetTenantID == nil ||
			*fake.seen[0].Authentication.NativeTargetTenantID != "codecompany") {
			t.Fatalf("lookup on: the service saw %+v", fake.seen)
		}
	}
}
