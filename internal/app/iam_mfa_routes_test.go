package app

import (
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"

	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/mfa"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func postJSON(router *gin.Engine, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func totpNow(t *testing.T, secret string) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return mfa.TOTPForTest(raw, time.Now())
}

func TestPasswordSignInWithMFAEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	keyPEM, _ := testRSAKeyPEM(t)
	cfg := &config.Config{
		JwtSecret: strings.Repeat("s", 32), IssuerBaseURL: "https://issuer.example", DefaultAudience: "tikti",
		JwksPrivateKey: keyPEM, JwksKeyID: "k1", ApiKey: "server-key",
	}
	cfg.IAM.MFA = config.MFAConfig{Enabled: true, EncryptionKey: strings.Repeat("e", 32), RequiredForAdmins: true}
	if err := cfg.ValidateIAM(); err != nil {
		t.Fatal(err)
	}
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	users := repository.NewRedisRepo(client)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	for _, u := range []*domain.User{
		{Id: "u-alice", Email: "alice@example.com", Password: string(hash), Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword},
		{Id: "u-root", Email: "root@example.com", Password: string(hash), Role: domain.RoleAdmin, Status: domain.UserStatusActive, AuthSource: domain.AuthSourcePassword},
	} {
		if err := users.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	gate := &lazyMFAGate{}
	userService := services.NewUserService(users, nil, nil, nil, cfg.JwtSecret, cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.JwksPrivateKey, cfg.JwksKeyID, mfaGateOption(cfg, gate))
	router := gin.New()
	router.POST("/v1/accounts/signIn", controllers.NewSignInController(userService, cfg).Handle)
	if err := setupIAMFeatures(router, cfg, iamDependencies{
		redis: client, users: userService, userByID: users.(repository.UserIDRepository), mfaGate: gate,
		audit: audit.Discard, clientIP: func(*gin.Context) string { return "203.0.113.1" },
	}); err != nil {
		t.Fatal(err)
	}

	// Unenrolled regular user: unchanged single-step sign-in.
	rec, body := postJSON(router, "/v1/accounts/signIn", map[string]string{"email": "alice@example.com", "password": "correct horse battery"})
	if rec.Code != http.StatusOK || body["idToken"] == nil {
		t.Fatalf("plain sign-in: %d %v", rec.Code, body)
	}
	idToken := body["idToken"].(string)

	// Self-service enrolment.
	_, start := postJSON(router, "/v1/accounts/mfa/totp/enroll", map[string]string{"idToken": idToken})
	secret, _ := start["secret"].(string)
	rec, activated := postJSON(router, "/v1/accounts/mfa/totp/activate", map[string]string{"idToken": idToken, "code": totpNow(t, secret)})
	if rec.Code != http.StatusOK || len(activated["recoveryCodes"].([]any)) != 10 {
		t.Fatalf("activate: %d %v", rec.Code, activated)
	}
	recovery := activated["recoveryCodes"].([]any)[0].(string)

	// Password now yields an MFA challenge and no token.
	rec, body = postJSON(router, "/v1/accounts/signIn", map[string]string{"email": "alice@example.com", "password": "correct horse battery"})
	if rec.Code != http.StatusUnauthorized || body["code"] != domain.MFAChallengeRequired || body["idToken"] != nil {
		t.Fatalf("expected MFA challenge: %d %v", rec.Code, body)
	}
	rec, session := postJSON(router, "/v1/accounts/mfa/finalize", map[string]string{"mfaPendingCredential": body["mfaPendingCredential"].(string), "method": "recovery_code", "code": recovery})
	if rec.Code != http.StatusOK || session["idToken"] == nil {
		t.Fatalf("finalize: %d %v", rec.Code, session)
	}
	claims, err := utils.ParseToken(session["idToken"].(string), cfg.JwtSecret)
	if err != nil || !strings.Contains(strings.Join(anyStrings(claims["amr"]), ","), "mfa") {
		t.Fatalf("idToken lacks mfa amr: %v %v", claims, err)
	}

	// Admin under requiredForAdmins is forced through enrolment.
	rec, body = postJSON(router, "/v1/accounts/signIn", map[string]string{"email": "root@example.com", "password": "correct horse battery"})
	if rec.Code != http.StatusForbidden || body["code"] != domain.MFAChallengeEnrollmentRequired {
		t.Fatalf("expected forced enrolment: %d %v", rec.Code, body)
	}
	ticket := body["mfaEnrollmentTicket"].(string)
	_, start = postJSON(router, "/v1/accounts/mfa/totp/enroll", map[string]string{"mfaEnrollmentTicket": ticket})
	rec, done := postJSON(router, "/v1/accounts/mfa/totp/activate", map[string]string{"mfaEnrollmentTicket": ticket, "code": totpNow(t, start["secret"].(string))})
	if rec.Code != http.StatusOK || done["session"] == nil {
		t.Fatalf("forced enrolment: %d %v", rec.Code, done)
	}
}

func anyStrings(value any) []string {
	items, _ := value.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
