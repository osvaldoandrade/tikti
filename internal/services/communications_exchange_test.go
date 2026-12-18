package services

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/internal/codeqbinding"
	"github.com/osvaldoandrade/tikti/internal/communications"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	cmSettingsUID  = "settings-uid-1"
	cmServiceSAUID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	cmServicePod   = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	cmMaster       = "code-master"
	cmK8sIssuer    = "https://container.googleapis.com/v1/projects/p/locations/l/clusters/master"
)

type stubBindingAuthority struct {
	mu         sync.Mutex
	requests   []communications.BindingRequest
	assertions []string
	respond    func(communications.BindingRequest) (communications.BindingDecision, error)
}

func (a *stubBindingAuthority) AuthorizeBinding(_ context.Context, request communications.BindingRequest, assertion string) (communications.BindingDecision, error) {
	a.mu.Lock()
	a.requests = append(a.requests, request)
	a.assertions = append(a.assertions, assertion)
	a.mu.Unlock()
	if a.respond != nil {
		return a.respond(request)
	}
	return cmResolvedBinding(request, communications.PolicyPublish), nil
}

func (a *stubBindingAuthority) calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.requests)
}

type stubGrantAuthority struct {
	mu       sync.Mutex
	requests []communications.GrantRequest
	respond  func(communications.GrantRequest) (communications.GrantDecision, error)
}

func (a *stubGrantAuthority) AuthorizeGrant(_ context.Context, request communications.GrantRequest, _ string) (communications.GrantDecision, error) {
	a.mu.Lock()
	a.requests = append(a.requests, request)
	a.mu.Unlock()
	if a.respond != nil {
		return a.respond(request)
	}
	return cmResolvedGrant(request), nil
}

func (a *stubGrantAuthority) calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.requests)
}

func cmResolvedBinding(request communications.BindingRequest, policy string) communications.BindingDecision {
	scopes, _ := communications.PolicyScopes(policy)
	return communications.BindingDecision{
		SchemaVersion: communications.BindingSchemaVersion, RequestID: request.RequestID, Allowed: boolPtr(true),
		Reason: communications.ReasonResolved, Scopes: scopes,
		Binding: &communications.Binding{UID: "binding-uid-7", Generation: 3, Policy: policy, ServiceUID: "service-uid-9",
			ServiceAccountUID: request.ServiceAccountUID, SettingsUID: cmSettingsUID},
	}
}

func cmResolvedGrant(request communications.GrantRequest) communications.GrantDecision {
	return communications.GrantDecision{
		SchemaVersion: communications.GrantSchemaVersion, RequestID: request.RequestID, Allowed: boolPtr(true),
		Reason: communications.ReasonResolved, TenantID: request.TenantID, SettingsUID: request.SettingsUID,
		SettingsGeneration: request.SettingsGeneration, TopicID: communications.TopicName,
	}
}

type cmFixture struct {
	service  *workloadIdentityService
	key      *rsa.PrivateKey
	binding  *stubBindingAuthority
	grant    *stubGrantAuthority
	verifier *fakeWorkloadVerifier
	tenants  *stubTenantReader
	audit    *[]string
}

func cmServiceIdentity() CommunicationsServiceIdentity {
	return CommunicationsServiceIdentity{Issuer: cmK8sIssuer, ClusterRef: cmMaster, ServiceAccountUID: cmServiceSAUID}
}

func newCMFixture(t *testing.T, workload func(*CommunicationsWorkloadExchangeConfig), service func(*CommunicationsServiceExchangeConfig), extra ...WorkloadIdentityServiceOption) *cmFixture {
	t.Helper()
	key, pem := workloadTestKey(t)
	workloadCfg := CommunicationsWorkloadExchangeConfig{Enabled: true, AccessTokenTTL: 300 * time.Second, MaximumConcurrent: 8, PerIdentityPerMinute: 6}
	serviceCfg := CommunicationsServiceExchangeConfig{Enabled: true, Identity: cmServiceIdentity(), AccessTokenTTL: 300 * time.Second, MaximumConcurrent: 8, PerIdentityPerMinute: 60}
	if workload != nil {
		workload(&workloadCfg)
	}
	if service != nil {
		service(&serviceCfg)
	}
	binding, grant := &stubBindingAuthority{}, &stubGrantAuthority{}
	tenants := &stubTenantReader{tenant: activeConveste()}
	verifier := cbVerifier()
	options := append([]WorkloadIdentityServiceOption{
		WithCommunicationsWorkload(workloadCfg, binding, tenants),
		WithCommunicationsService(serviceCfg, grant, tenants),
	}, extra...)
	svc := NewWorkloadIdentityService(nil, verifier, cbIssuer, pem, "tikti-kid", 5*time.Minute, options...).(*workloadIdentityService)
	svc.now = func() time.Time { return cbNow }
	audit := []string{}
	var auditMu sync.Mutex
	svc.communicationsAuditf = func(format string, args ...any) {
		auditMu.Lock()
		defer auditMu.Unlock()
		audit = append(audit, fmt.Sprintf(format, args...))
	}
	return &cmFixture{service: svc, key: key, binding: binding, grant: grant, verifier: verifier, tenants: tenants, audit: &audit}
}

func (f *cmFixture) useServiceSubject() {
	f.verifier.subject = domain.WorkloadSubject{
		Subject:   "system:serviceaccount:" + communications.ServiceNamespace + ":" + communications.ServiceAccountName,
		Namespace: communications.ServiceNamespace, ServiceAccount: communications.ServiceAccountName,
		Issuer: cmK8sIssuer, ClusterRef: cmMaster, ServiceAccountUID: cmServiceSAUID, PodUID: cmServicePod,
		ExpiresAt: cbNow.Add(time.Hour),
	}
}

func cmAccessRequest() domain.WorkloadTokenExchangeReq {
	return domain.WorkloadTokenExchangeReq{
		SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType,
		Audience: communications.Audience, TenantID: cbTenant, CommunicationsAccess: true,
	}
}

func cmGrantRequest(grant string) domain.WorkloadTokenExchangeReq {
	audience, scopes := domain.WorkloadProducerAudience, []string{"codeq:publish"}
	if grant == communications.GrantSubscribe {
		audience, scopes = domain.WorkloadWorkerAudience, []string{"codeq:result", "codeq:nack", "codeq:heartbeat", "codeq:claim", "codeq:abandon"}
	}
	return domain.WorkloadTokenExchangeReq{
		SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: audience, Scopes: scopes,
		TenantID: cbTenant, CommunicationsGrant: grant, LogsGrantKind: communications.GrantKind,
		SettingsUID: cmSettingsUID, SettingsGeneration: 4,
	}
}

func parseCMToken(t *testing.T, key *rsa.PrivateKey, raw, audience string) (jwt.MapClaims, *jwt.Token) {
	t.Helper()
	return parseCBToken(t, key, raw, audience)
}

func TestCommunicationsBranchesDisabledByDefault(t *testing.T) {
	_, pem := workloadTestKey(t)
	absent := NewWorkloadIdentityService(nil, cbVerifier(), cbIssuer, pem, "kid", time.Minute)
	binding, grant := &stubBindingAuthority{}, &stubGrantAuthority{}
	tenants := stubTenantReader{tenant: activeConveste()}
	disabled := NewWorkloadIdentityService(nil, cbVerifier(), cbIssuer, pem, "kid", time.Minute,
		WithCommunicationsWorkload(CommunicationsWorkloadExchangeConfig{AccessTokenTTL: 300 * time.Second, MaximumConcurrent: 8, PerIdentityPerMinute: 6}, binding, tenants),
		WithCommunicationsService(CommunicationsServiceExchangeConfig{Identity: cmServiceIdentity(), AccessTokenTTL: 300 * time.Second, MaximumConcurrent: 8, PerIdentityPerMinute: 60}, grant, tenants))
	for name, service := range map[string]WorkloadIdentityService{"absent": absent, "disabled": disabled} {
		for _, req := range []domain.WorkloadTokenExchangeReq{cmAccessRequest(), cmGrantRequest(communications.GrantPublish), cmGrantRequest(communications.GrantSubscribe)} {
			_, err := service.Exchange(context.Background(), req)
			expectRefusal(t, name, err, http.StatusForbidden, CommunicationsCodeFeatureDisabled)
		}
	}
	if binding.calls() != 0 || grant.calls() != 0 {
		t.Fatal("a disabled branch called an authority")
	}
}

func TestCommunicationsRefusesCombinedGrantFields(t *testing.T) {
	combos := map[string]func(*domain.WorkloadTokenExchangeReq){
		"access+logsGrant":        func(r *domain.WorkloadTokenExchangeReq) { r.LogsGrant = "Publish" },
		"access+logsConfigUID":    func(r *domain.WorkloadTokenExchangeReq) { r.LogsConfigUID = "cfg" },
		"access+logsConfigGen":    func(r *domain.WorkloadTokenExchangeReq) { r.LogsConfigGeneration = 1 },
		"access+codeqTopicId":     func(r *domain.WorkloadTokenExchangeReq) { r.CodeQTopicID = cbTopicID },
		"access+aiGrant":          func(r *domain.WorkloadTokenExchangeReq) { r.AIGrant = "Runtime" },
		"access+userToken":        func(r *domain.WorkloadTokenExchangeReq) { r.UserToken = "user.token.material" },
		"access+communicationsGr": func(r *domain.WorkloadTokenExchangeReq) { r.CommunicationsGrant = communications.GrantPublish },
	}
	grantCombos := map[string]func(*domain.WorkloadTokenExchangeReq){
		"grant+logsGrant":    func(r *domain.WorkloadTokenExchangeReq) { r.LogsGrant = "Publish" },
		"grant+logsConfig":   func(r *domain.WorkloadTokenExchangeReq) { r.LogsConfigUID = "cfg" },
		"grant+codeqTopicId": func(r *domain.WorkloadTokenExchangeReq) { r.CodeQTopicID = cbTopicID },
		"grant+aiGrant":      func(r *domain.WorkloadTokenExchangeReq) { r.AIGrant = "Runtime" },
		"grant+userToken":    func(r *domain.WorkloadTokenExchangeReq) { r.UserToken = "user.token.material" },
	}
	// The reserved audience, settings selector, grant kind or a reserved scope
	// without a Communications grant field selects no other branch.
	orphans := map[string]domain.WorkloadTokenExchangeReq{
		"reserved audience on the legacy path": {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: communications.Audience, TenantID: cbTenant},
		"reserved audience variant":            {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: " Code-Admin-Communications", TenantID: cbTenant},
		"reserved audience with an AI grant":   {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: communications.Audience, AIGrant: "Runtime", TenantID: cbTenant},
		"reserved audience with a Logs grant":  {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: communications.Audience, LogsGrant: "Ingest"},
		"reserved audience with a topic":       {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: communications.Audience, TenantID: cbTenant, CodeQTopicID: cbTopicID},
		"reserved audience with user token":    {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: communications.Audience, UserToken: "user.token", TenantID: cbTenant},
		"settings selector alone":              {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: domain.WorkloadWorkerAudience, SettingsUID: cmSettingsUID, SettingsGeneration: 1, TenantID: cbTenant},
		"grant kind alone on a Logs grant":     {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: domain.WorkloadProducerAudience, Scopes: []string{"codeq:publish"}, LogsGrant: "Publish", LogsGrantKind: communications.GrantKind, TenantID: cbTenant, LogsConfigUID: "cfg", LogsConfigGeneration: 1},
		"reserved scope on the legacy path":    {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: domain.WorkloadProducerAudience, Scopes: []string{communications.ScopeSend}, TenantID: cbTenant},
		"reserved scope on the AI path":        {SubjectToken: cbSubjectJWT, SubjectTokenType: domain.WorkloadSubjectTokenType, Audience: "code-llm-service", Scopes: []string{"Code-Admin:Communications:Templates:Write"}, TenantID: cbTenant},
	}
	for _, enabled := range []bool{true, false} {
		fixture := newCMFixture(t, func(c *CommunicationsWorkloadExchangeConfig) { c.Enabled = enabled }, func(c *CommunicationsServiceExchangeConfig) { c.Enabled = enabled })
		for name, mutate := range combos {
			req := cmAccessRequest()
			mutate(&req)
			_, err := fixture.service.Exchange(context.Background(), req)
			expectRefusal(t, name, err, http.StatusBadRequest, CommunicationsCodeInvalidRequest)
		}
		for name, mutate := range grantCombos {
			req := cmGrantRequest(communications.GrantPublish)
			mutate(&req)
			_, err := fixture.service.Exchange(context.Background(), req)
			expectRefusal(t, name, err, http.StatusBadRequest, CommunicationsCodeInvalidRequest)
		}
		for name, req := range orphans {
			_, err := fixture.service.Exchange(context.Background(), req)
			expectRefusal(t, name, err, http.StatusBadRequest, CommunicationsCodeInvalidRequest)
		}
		if fixture.binding.calls() != 0 || fixture.grant.calls() != 0 {
			t.Fatal("a refused combination reached an authority")
		}
	}
}

func TestCommunicationsWorkloadRequestShape(t *testing.T) {
	fixture := newCMFixture(t, nil, nil)
	invalid := map[string]func(*domain.WorkloadTokenExchangeReq){
		"audience":           func(r *domain.WorkloadTokenExchangeReq) { r.Audience = domain.WorkloadWorkerAudience },
		"audience variant":   func(r *domain.WorkloadTokenExchangeReq) { r.Audience = "CODE-ADMIN-COMMUNICATIONS" },
		"requested scopes":   func(r *domain.WorkloadTokenExchangeReq) { r.Scopes = []string{communications.ScopeSend} },
		"settings uid":       func(r *domain.WorkloadTokenExchangeReq) { r.SettingsUID = cmSettingsUID },
		"settings gen":       func(r *domain.WorkloadTokenExchangeReq) { r.SettingsGeneration = 1 },
		"grant kind":         func(r *domain.WorkloadTokenExchangeReq) { r.LogsGrantKind = communications.GrantKind },
		"tenant":             func(r *domain.WorkloadTokenExchangeReq) { r.TenantID = "Bad_Tenant" },
		"tenant missing":     func(r *domain.WorkloadTokenExchangeReq) { r.TenantID = "" },
		"subject token type": func(r *domain.WorkloadTokenExchangeReq) { r.SubjectTokenType = "urn:other" },
	}
	for name, mutate := range invalid {
		req := cmAccessRequest()
		mutate(&req)
		_, err := fixture.service.Exchange(context.Background(), req)
		expectRefusal(t, name, err, http.StatusBadRequest, CommunicationsCodeInvalidRequest)
	}
	if fixture.binding.calls() != 0 {
		t.Fatal("an invalid request reached authority A")
	}
}

func TestCommunicationsWorkloadSubjectAndTenantRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*cmFixture)
		status int
		code   string
	}{
		{"invalid token", func(f *cmFixture) { f.verifier.err = domain.ErrWorkloadTokenInvalid }, 401, CodeQBindingCodeSubjectTokenInvalid},
		{"verifier outage", func(f *cmFixture) { f.verifier.err = errors.New("jwks down") }, 503, CodeQBindingCodeIdentityUnavailable},
		{"no pod uid", func(f *cmFixture) { f.verifier.subject.PodUID = "" }, 401, CodeQBindingCodeUnboundSubjectToken},
		{"no sa uid", func(f *cmFixture) { f.verifier.subject.ServiceAccountUID = "" }, 401, CodeQBindingCodeUnboundSubjectToken},
		{"no exp", func(f *cmFixture) { f.verifier.subject.ExpiresAt = time.Time{} }, 401, CodeQBindingCodeSubjectTokenInvalid},
		{"no clusterRef", func(f *cmFixture) { f.verifier.subject.ClusterRef = "" }, 403, CodeQBindingCodeIssuerAmbiguous},
		{"tenant inactive", func(f *cmFixture) { f.tenants.tenant.Status = domain.TenantStatusDisabled }, 403, CodeQBindingCodeTenantInactive},
		{"tenant store down", func(f *cmFixture) { f.tenants.err = errors.New("redis down") }, 503, CodeQBindingCodeIdentityUnavailable},
		{"expiring subject", func(f *cmFixture) { f.verifier.subject.ExpiresAt = cbNow.Add(20 * time.Second) }, 401, CodeQBindingCodeSubjectTokenExpiring},
	}
	for _, test := range cases {
		fixture := newCMFixture(t, nil, nil)
		test.mutate(fixture)
		_, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
		expectRefusal(t, test.name, err, test.status, test.code)
	}
}

func TestCommunicationsWorkloadAuthorityDenialsPerReason(t *testing.T) {
	for _, reason := range communications.BindingDeniedReasons() {
		fixture := newCMFixture(t, nil, nil)
		fixture.binding.respond = func(request communications.BindingRequest) (communications.BindingDecision, error) {
			return communications.BindingDecision{SchemaVersion: communications.BindingSchemaVersion, RequestID: request.RequestID, Allowed: boolPtr(false), Reason: reason}, nil
		}
		_, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
		expectRefusal(t, reason, err, http.StatusForbidden, "Authority"+reason)
		if line := (*fixture.audit)[0]; !strings.Contains(line, `authorityReason="`+reason+`"`) || !strings.Contains(line, "decision=deny") {
			t.Fatalf("audit = %s", line)
		}
	}
}

func TestCommunicationsWorkloadAuthorityFailuresFailClosed(t *testing.T) {
	cases := map[string]struct {
		respond    func(communications.BindingRequest) (communications.BindingDecision, error)
		retryAfter int
	}{
		"transport": {respond: func(communications.BindingRequest) (communications.BindingDecision, error) {
			return communications.BindingDecision{}, &communications.AuthorityError{Class: codeqbinding.FailureTransport}
		}},
		"throttled": {respond: func(communications.BindingRequest) (communications.BindingDecision, error) {
			return communications.BindingDecision{}, &communications.AuthorityError{Class: codeqbinding.FailureThrottled, Status: 503}
		}, retryAfter: 1},
		"scope escalation": {respond: func(r communications.BindingRequest) (communications.BindingDecision, error) {
			d := cmResolvedBinding(r, communications.PolicyPublish)
			d.Scopes = append(d.Scopes, communications.ScopeTemplatesWrite)
			return d, nil
		}},
		"other ServiceAccount": {respond: func(r communications.BindingRequest) (communications.BindingDecision, error) {
			d := cmResolvedBinding(r, communications.PolicyPublish)
			d.Binding.ServiceAccountUID = cmServiceSAUID
			return d, nil
		}},
		"unknown policy": {respond: func(r communications.BindingRequest) (communications.BindingDecision, error) {
			d := cmResolvedBinding(r, communications.PolicyPublish)
			d.Binding.Policy = "Admin"
			return d, nil
		}},
		"unknown denial reason": {respond: func(r communications.BindingRequest) (communications.BindingDecision, error) {
			return communications.BindingDecision{SchemaVersion: communications.BindingSchemaVersion, RequestID: r.RequestID, Allowed: boolPtr(false), Reason: "Nope"}, nil
		}},
	}
	for name, test := range cases {
		fixture := newCMFixture(t, nil, nil)
		fixture.binding.respond = test.respond
		_, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
		refusal := expectRefusal(t, name, err, http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable)
		if refusal.RetryAfterSeconds != test.retryAfter {
			t.Fatalf("%s retryAfter = %d", name, refusal.RetryAfterSeconds)
		}
	}
	fixture := newCMFixture(t, func(c *CommunicationsWorkloadExchangeConfig) { c.AccessTokenTTL = 301 * time.Second }, nil)
	_, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
	expectRefusal(t, "unbounded configured TTL", err, http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable)
}

func TestCommunicationsWorkloadIssuesExactlyTheContractClaims(t *testing.T) {
	for _, policy := range []string{communications.PolicyPublish, communications.PolicyReadWrite} {
		fixture := newCMFixture(t, nil, nil)
		fixture.binding.respond = func(r communications.BindingRequest) (communications.BindingDecision, error) {
			return cmResolvedBinding(r, policy), nil
		}
		response, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
		if err != nil {
			t.Fatalf("%s exchange: %v", policy, err)
		}
		wantScopes, _ := communications.PolicyScopes(policy)
		if response.Audience != communications.Audience || response.TenantID != cbTenant || !slices.Equal(response.Scopes, wantScopes) ||
			response.ExpiresIn != 300 || len(response.EventTypes) != 0 || response.TokenType != "Bearer" {
			t.Fatalf("%s response = %+v", policy, response)
		}
		claims, token := parseCMToken(t, fixture.key, response.AccessToken, communications.Audience)
		if token.Header["kid"] != "tikti-kid" || token.Method.Alg() != "RS256" {
			t.Fatalf("header = %v", token.Header)
		}
		want := []string{"aud", "cfg", "cluster_ref", "communications_binding", "exp", "iat", "iss", "jti", "scope", "sub", "tid"}
		if got := claimKeys(claims); !slices.Equal(got, want) {
			t.Fatalf("claim set = %v, want %v", got, want)
		}
		if claims["iss"] != cbIssuer || claims["aud"] != communications.Audience || claims["tid"] != cbTenant ||
			claims["cluster_ref"] != cbCluster || claims["cfg"] != "communications" ||
			claims["sub"] != "codefoundry:workload:"+cbCluster+":"+cbNamespace+":"+cbSA+":"+cbPodUID ||
			claims["scope"] != strings.Join(wantScopes, " ") || claims["jti"] == "" {
			t.Fatalf("%s claims = %v", policy, claims)
		}
		binding, _ := claims["communications_binding"].(map[string]any)
		wantBinding := map[string]any{"uid": "binding-uid-7", "generation": float64(3), "policy": policy,
			"serviceUID": "service-uid-9", "saUID": cbSAUID, "settingsUID": cmSettingsUID}
		if fmt.Sprint(binding) != fmt.Sprint(wantBinding) {
			t.Fatalf("binding claim = %v, want %v", binding, wantBinding)
		}
		iat, exp := int64(claims["iat"].(float64)), int64(claims["exp"].(float64))
		if iat != cbNow.Unix() || exp-iat != 300 {
			t.Fatalf("lifetime iat=%d exp=%d", iat, exp)
		}
		for _, forbidden := range []string{"eventTypes", "codeq_binding", "role", "email", "tenant_uid"} {
			if _, present := claims[forbidden]; present {
				t.Fatalf("forbidden claim %s present", forbidden)
			}
		}
		line := (*fixture.audit)[0]
		if !strings.Contains(line, "decision=allow") || strings.Contains(line, response.AccessToken) || strings.Contains(line, cbSubjectJWT) {
			t.Fatalf("audit = %s", line)
		}
	}
}

func TestCommunicationsWorkloadAuthorityRequestIsExact(t *testing.T) {
	fixture := newCMFixture(t, nil, nil)
	if _, err := fixture.service.Exchange(context.Background(), cmAccessRequest()); err != nil {
		t.Fatal(err)
	}
	request := fixture.binding.requests[0]
	want := communications.BindingRequest{
		SchemaVersion: "communications-binding-authority/v1", RequestID: request.RequestID, TenantID: cbTenant,
		ClusterRef: cbCluster, Namespace: cbNamespace, ServiceAccountName: cbSA, ServiceAccountUID: cbSAUID, PodUID: cbPodUID,
	}
	if request != want || !communications.ValidBindingRequest(request) {
		t.Fatalf("authority request = %+v", request)
	}
	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(fixture.binding.assertions[0], claims, func(*jwt.Token) (any, error) { return &fixture.key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(codeqbinding.AuthorityAudience), jwt.WithTimeFunc(func() time.Time { return cbNow })); err != nil {
		t.Fatalf("assertion: %v", err)
	}
	if claims["sub"] != codeqbinding.ServiceSubject {
		t.Fatalf("assertion subject = %v", claims["sub"])
	}
	for _, forbidden := range []string{"tid", "scope", "eventTypes"} {
		if _, present := claims[forbidden]; present {
			t.Fatalf("assertion carries %s", forbidden)
		}
	}
}

func TestCommunicationsTTLNeverOutlivesTheSubject(t *testing.T) {
	fixture := newCMFixture(t, nil, nil)
	fixture.verifier.subject.ExpiresAt = cbNow.Add(100*time.Second + 500*time.Millisecond)
	response, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := parseCMToken(t, fixture.key, response.AccessToken, communications.Audience)
	if exp := int64(claims["exp"].(float64)); exp != cbNow.Add(100*time.Second).Unix() || response.ExpiresIn != 100 {
		t.Fatalf("exp=%d expiresIn=%d", exp, response.ExpiresIn)
	}
	shorter := newCMFixture(t, func(c *CommunicationsWorkloadExchangeConfig) { c.AccessTokenTTL = 60 * time.Second }, nil)
	response, err = shorter.service.Exchange(context.Background(), cmAccessRequest())
	if err != nil || response.ExpiresIn != 60 {
		t.Fatalf("configured TTL = %+v, %v", response, err)
	}
	if got, ok := communicationsTTL(time.Hour, domain.WorkloadSubject{ExpiresAt: cbNow.Add(2 * time.Hour)}, cbNow); !ok || got != 300*time.Second {
		t.Fatalf("hard bound = %v", got)
	}
}

func TestCommunicationsServiceIssuesCodeQBindingTokens(t *testing.T) {
	for _, grant := range []string{communications.GrantPublish, communications.GrantSubscribe} {
		fixture := newCMFixture(t, nil, nil)
		fixture.useServiceSubject()
		req := cmGrantRequest(grant)
		response, err := fixture.service.Exchange(context.Background(), req)
		if err != nil {
			t.Fatalf("%s: %v", grant, err)
		}
		audience, scopes, _ := communicationsServiceGrant(grant)
		if response.Audience != audience || !slices.Equal(response.Scopes, scopes) || response.ExpiresIn != 300 ||
			!slices.Equal(response.EventTypes, []string{"cf-communications"}) || response.TenantID != cbTenant {
			t.Fatalf("%s response = %+v", grant, response)
		}
		claims, _ := parseCMToken(t, fixture.key, response.AccessToken, audience)
		want := []string{"aud", "cluster_ref", "codeq_binding", "eventTypes", "exp", "iat", "iss", "jti", "scope", "sub", "tid"}
		if got := claimKeys(claims); !slices.Equal(got, want) {
			t.Fatalf("claim set = %v", got)
		}
		binding := claims["codeq_binding"].(map[string]any)
		if binding["uid"] != cmSettingsUID || binding["generation"] != float64(4) || binding["policy"] != grant ||
			binding["topicId"] != cbTenant+".cf-communications" || claims["tid"] != cbTenant ||
			fmt.Sprint(claims["eventTypes"]) != "[cf-communications]" || claims["scope"] != strings.Join(scopes, " ") ||
			claims["sub"] != "codefoundry:workload:"+cmMaster+":code-communications:code-admin-communications:"+cmServicePod {
			t.Fatalf("%s claims = %v", grant, claims)
		}
		if exp, iat := int64(claims["exp"].(float64)), int64(claims["iat"].(float64)); exp-iat != 300 {
			t.Fatalf("lifetime = %d", exp-iat)
		}
		request := fixture.grant.requests[0]
		wantRequest := communications.GrantRequest{
			SchemaVersion: "communications-grant/v1", RequestID: request.RequestID, Operation: "exchange",
			GrantKind: "CommunicationsSettings", Grant: grant,
			Identity: communications.Identity{ClusterRef: cmMaster, Namespace: "code-communications", ServiceAccountName: "code-admin-communications",
				ServiceAccountUID: cmServiceSAUID, PodUID: cmServicePod},
			TenantID: cbTenant, SettingsUID: cmSettingsUID, SettingsGeneration: 4,
		}
		if request != wantRequest || !communications.ValidGrantRequest(request) {
			t.Fatalf("authority B request = %+v", request)
		}
	}
}

func TestCommunicationsServicePinsTheIdentity(t *testing.T) {
	mismatches := map[string]func(*domain.WorkloadSubject){
		"issuer":     func(s *domain.WorkloadSubject) { s.Issuer = "https://other-issuer" },
		"clusterRef": func(s *domain.WorkloadSubject) { s.ClusterRef = "itransform" },
		"namespace": func(s *domain.WorkloadSubject) {
			s.Namespace, s.Subject = "workload-conveste", "system:serviceaccount:workload-conveste:"+communications.ServiceAccountName
		},
		"service account": func(s *domain.WorkloadSubject) {
			s.ServiceAccount, s.Subject = "default", "system:serviceaccount:"+communications.ServiceNamespace+":default"
		},
		"service account uid": func(s *domain.WorkloadSubject) { s.ServiceAccountUID = cbSAUID },
	}
	for name, mutate := range mismatches {
		fixture := newCMFixture(t, nil, nil)
		fixture.useServiceSubject()
		mutate(&fixture.verifier.subject)
		_, err := fixture.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish))
		expectRefusal(t, name, err, http.StatusForbidden, CommunicationsCodeIdentityMismatch)
		if fixture.grant.calls() != 0 {
			t.Fatalf("%s reached authority B", name)
		}
	}
	unpinned := newCMFixture(t, nil, func(c *CommunicationsServiceExchangeConfig) { c.Identity.ServiceAccountUID = "" })
	unpinned.useServiceSubject()
	_, err := unpinned.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish))
	expectRefusal(t, "unpinned", err, http.StatusForbidden, CommunicationsCodeIdentityMismatch)
	// A tenant workload can never use the machine branch.
	tenantWorkload := newCMFixture(t, nil, nil)
	_, err = tenantWorkload.service.Exchange(context.Background(), cmGrantRequest(communications.GrantSubscribe))
	expectRefusal(t, "tenant workload", err, http.StatusForbidden, CommunicationsCodeIdentityMismatch)
}

func TestCommunicationsServiceRequestShape(t *testing.T) {
	fixture := newCMFixture(t, nil, nil)
	fixture.useServiceSubject()
	invalid := map[string]func(*domain.WorkloadTokenExchangeReq){
		"grant":            func(r *domain.WorkloadTokenExchangeReq) { r.CommunicationsGrant = "Admin" },
		"grant kind":       func(r *domain.WorkloadTokenExchangeReq) { r.LogsGrantKind = "" },
		"other kind":       func(r *domain.WorkloadTokenExchangeReq) { r.LogsGrantKind = "ObservabilityConfig" },
		"audience":         func(r *domain.WorkloadTokenExchangeReq) { r.Audience = domain.WorkloadWorkerAudience },
		"reserved aud":     func(r *domain.WorkloadTokenExchangeReq) { r.Audience = communications.Audience },
		"scopes":           func(r *domain.WorkloadTokenExchangeReq) { r.Scopes = []string{"codeq:admin"} },
		"duplicate scope":  func(r *domain.WorkloadTokenExchangeReq) { r.Scopes = []string{"codeq:publish", "codeq:publish"} },
		"settings uid":     func(r *domain.WorkloadTokenExchangeReq) { r.SettingsUID = "" },
		"settings uid bad": func(r *domain.WorkloadTokenExchangeReq) { r.SettingsUID = "bad uid" },
		"generation":       func(r *domain.WorkloadTokenExchangeReq) { r.SettingsGeneration = -1 },
		"tenant":           func(r *domain.WorkloadTokenExchangeReq) { r.TenantID = "" },
		"subject type":     func(r *domain.WorkloadTokenExchangeReq) { r.SubjectTokenType = "" },
	}
	for name, mutate := range invalid {
		req := cmGrantRequest(communications.GrantPublish)
		mutate(&req)
		_, err := fixture.service.Exchange(context.Background(), req)
		expectRefusal(t, name, err, http.StatusBadRequest, CommunicationsCodeInvalidRequest)
	}
	if fixture.grant.calls() != 0 {
		t.Fatal("an invalid request reached authority B")
	}
}

func TestCommunicationsServiceAuthorityDenialAndFailure(t *testing.T) {
	fixture := newCMFixture(t, nil, nil)
	fixture.useServiceSubject()
	fixture.grant.respond = func(r communications.GrantRequest) (communications.GrantDecision, error) {
		return communications.GrantDecision{SchemaVersion: communications.GrantSchemaVersion, RequestID: r.RequestID, Allowed: boolPtr(false), Reason: "NotEnrolled"}, nil
	}
	_, err := fixture.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish))
	expectRefusal(t, "denied", err, http.StatusForbidden, CommunicationsCodeGrantDenied)
	for name, respond := range map[string]func(communications.GrantRequest) (communications.GrantDecision, error){
		"transport": func(communications.GrantRequest) (communications.GrantDecision, error) {
			return communications.GrantDecision{}, communications.ErrAuthorityUnavailable
		},
		"other generation": func(r communications.GrantRequest) (communications.GrantDecision, error) {
			d := cmResolvedGrant(r)
			d.SettingsGeneration++
			return d, nil
		},
		"other tenant": func(r communications.GrantRequest) (communications.GrantDecision, error) {
			d := cmResolvedGrant(r)
			d.TenantID = "wecare"
			return d, nil
		},
		"other topic": func(r communications.GrantRequest) (communications.GrantDecision, error) {
			d := cmResolvedGrant(r)
			d.TopicID = "cf-logs"
			return d, nil
		},
	} {
		fixture := newCMFixture(t, nil, nil)
		fixture.useServiceSubject()
		fixture.grant.respond = respond
		_, err := fixture.service.Exchange(context.Background(), cmGrantRequest(communications.GrantSubscribe))
		expectRefusal(t, name, err, http.StatusServiceUnavailable, CommunicationsCodeAuthorityUnavailable)
	}
	inactive := newCMFixture(t, nil, nil)
	inactive.useServiceSubject()
	inactive.tenants.tenant.Status = domain.TenantStatusDisabled
	_, err = inactive.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish))
	expectRefusal(t, "inactive tenant", err, http.StatusForbidden, CodeQBindingCodeTenantInactive)
}

func TestCommunicationsServiceLimiterIs60PerMinutePerIdentity(t *testing.T) {
	fixture := newCMFixture(t, nil, nil)
	fixture.useServiceSubject()
	for i := 0; i < 60; i++ {
		req := cmGrantRequest([]string{communications.GrantPublish, communications.GrantSubscribe}[i%2])
		if _, err := fixture.service.Exchange(context.Background(), req); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
	}
	_, err := fixture.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish))
	refusal := expectRefusal(t, "61st", err, http.StatusTooManyRequests, CommunicationsCodeRateLimited)
	if refusal.RetryAfterSeconds < 1 {
		t.Fatal("no Retry-After")
	}
	// Another Pod of the same ServiceAccount is another identity.
	fixture.verifier.subject.PodUID = "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"
	if _, err := fixture.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish)); err != nil {
		t.Fatalf("other Pod limited: %v", err)
	}
}

func TestCommunicationsLimitersAreIndependent(t *testing.T) {
	cbAuthority := &stubAuthority{}
	fixture := newCMFixture(t, nil, nil,
		WithCodeQBindingExchange(CodeQBindingExchangeConfig{Enabled: true, AccessTokenTTL: 300 * time.Second, MaximumConcurrent: 8, PerIdentityPerMinute: 6}, cbAuthority, stubTenantReader{tenant: activeConveste()}))
	fixture.service.codeqBindings.auditf = func(string, ...any) {}
	// Exhaust the workload Communications limiter of this Pod identity.
	for i := 0; i < 6; i++ {
		if _, err := fixture.service.Exchange(context.Background(), cmAccessRequest()); err != nil {
			t.Fatalf("workload exchange %d: %v", i, err)
		}
	}
	_, err := fixture.service.Exchange(context.Background(), cmAccessRequest())
	expectRefusal(t, "workload limited", err, http.StatusTooManyRequests, CommunicationsCodeRateLimited)
	// The same Pod identity still gets its CodeQ binding token: separate limiter.
	if _, err := fixture.service.Exchange(context.Background(), subscribeRequest()); err != nil {
		t.Fatalf("CodeQ binding shared the Communications limiter: %v", err)
	}
	// Exhaust the CodeQ binding limiter; Communications is still limited only by its own.
	for i := 0; i < 5; i++ {
		_, _ = fixture.service.Exchange(context.Background(), subscribeRequest())
	}
	_, err = fixture.service.Exchange(context.Background(), subscribeRequest())
	expectRefusal(t, "codeq limited", err, http.StatusTooManyRequests, CodeQBindingCodeRateLimited)
	// The machine branch has its own limiter too.
	fixture.useServiceSubject()
	fixture.verifier.subject.PodUID = cbPodUID
	fixture.verifier.subject.ClusterRef = cmMaster
	if _, err := fixture.service.Exchange(context.Background(), cmGrantRequest(communications.GrantPublish)); err != nil {
		t.Fatalf("machine branch shared a limiter: %v", err)
	}
	if fixture.service.communicationsWorkload.limiter == fixture.service.communicationsService.limiter ||
		fixture.service.communicationsWorkload.limiter == fixture.service.codeqBindings.limiter {
		t.Fatal("limiter instances are shared")
	}
}
