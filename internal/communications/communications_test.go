package communications

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/osvaldoandrade/tikti/internal/codeqbinding"
)

const (
	testSAUID  = "6b0f8a52-4c55-4f3c-9d1e-1a2b3c4d5e6f"
	testPodUID = "0f9e8d7c-6b5a-4f3e-9d2c-1b0a9f8e7d6c"
	testReqID  = "5d2c1b0a-9f8e-4d6c-8b5a-4f3e2d1c0b9a"
)

func allowed(value bool) *bool { return &value }

func bindingRequest() BindingRequest {
	return BindingRequest{
		SchemaVersion: BindingSchemaVersion, RequestID: testReqID, TenantID: "conveste", ClusterRef: "itransform",
		Namespace: "workload-conveste", ServiceAccountName: "billing", ServiceAccountUID: testSAUID, PodUID: testPodUID,
	}
}

func resolvedBinding(request BindingRequest, policy string, scopes ...string) BindingDecision {
	return BindingDecision{
		SchemaVersion: BindingSchemaVersion, RequestID: request.RequestID, Allowed: allowed(true), Reason: ReasonResolved,
		Binding: &Binding{UID: "binding-uid", Generation: 2, Policy: policy, ServiceUID: "service-uid",
			ServiceAccountUID: request.ServiceAccountUID, SettingsUID: "settings-uid"},
		Scopes: scopes,
	}
}

func grantRequest(grant string) GrantRequest {
	return GrantRequest{
		SchemaVersion: GrantSchemaVersion, RequestID: testReqID, Operation: GrantOperation, GrantKind: GrantKind, Grant: grant,
		Identity: Identity{ClusterRef: "code-master", Namespace: ServiceNamespace, ServiceAccountName: ServiceAccountName,
			ServiceAccountUID: testSAUID, PodUID: testPodUID},
		TenantID: "conveste", SettingsUID: "settings-uid", SettingsGeneration: 4,
	}
}

func resolvedGrant(request GrantRequest) GrantDecision {
	return GrantDecision{
		SchemaVersion: GrantSchemaVersion, RequestID: request.RequestID, Allowed: allowed(true), Reason: ReasonResolved,
		TenantID: request.TenantID, SettingsUID: request.SettingsUID, SettingsGeneration: request.SettingsGeneration,
		TopicID: TopicName,
	}
}

func TestReservations(t *testing.T) {
	for _, audience := range []string{Audience, " Code-Admin-Communications ", "CODE-ADMIN-COMMUNICATIONS"} {
		if !ReservedAudience(audience) {
			t.Fatalf("audience %q not reserved", audience)
		}
	}
	for _, audience := range []string{"", "code-admin", "code-admin-communications-x", "codeq-worker"} {
		if ReservedAudience(audience) {
			t.Fatalf("audience %q wrongly reserved", audience)
		}
	}
	for _, name := range []string{"cf-communications", "cf-logs", "cf-", "CF-anything", " cf-x"} {
		if !ReservedTopicName(name) {
			t.Fatalf("topic %q not reserved", name)
		}
	}
	for _, name := range []string{"orders", "cfx", "c-f", "my-cf-topic"} {
		if ReservedTopicName(name) {
			t.Fatalf("topic %q wrongly reserved", name)
		}
	}
}

func TestPolicyScopesAreExact(t *testing.T) {
	if scopes, ok := PolicyScopes(PolicyPublish); !ok || strings.Join(scopes, " ") != ScopeSend {
		t.Fatalf("Publish = %v", scopes)
	}
	if scopes, ok := PolicyScopes(PolicyReadWrite); !ok || strings.Join(scopes, " ") != ScopeSend+" "+ScopeTemplatesWrite {
		t.Fatalf("ReadWrite = %v", scopes)
	}
	for _, policy := range []string{"", "Subscribe", "publish", "Admin"} {
		if _, ok := PolicyScopes(policy); ok {
			t.Fatalf("policy %q mapped to scopes", policy)
		}
	}
}

func TestBindingDecisionValidation(t *testing.T) {
	request := bindingRequest()
	if !ValidBindingDecision(request, resolvedBinding(request, PolicyPublish, ScopeSend)) ||
		!ValidBindingDecision(request, resolvedBinding(request, PolicyReadWrite, ScopeTemplatesWrite, ScopeSend)) {
		t.Fatal("valid allowances refused")
	}
	for _, reason := range BindingDeniedReasons() {
		denied := BindingDecision{SchemaVersion: BindingSchemaVersion, RequestID: request.RequestID, Allowed: allowed(false), Reason: reason}
		if !ValidBindingDecision(request, denied) {
			t.Fatalf("closed denial %s refused", reason)
		}
	}
	invalid := map[string]func(*BindingDecision){
		"schema":              func(d *BindingDecision) { d.SchemaVersion = codeqbinding.SchemaVersion },
		"request id":          func(d *BindingDecision) { d.RequestID = "other" },
		"allowed absent":      func(d *BindingDecision) { d.Allowed = nil },
		"reason":              func(d *BindingDecision) { d.Reason = "Allowed" },
		"no binding":          func(d *BindingDecision) { d.Binding = nil },
		"policy":              func(d *BindingDecision) { d.Binding.Policy = "Subscribe" },
		"uid":                 func(d *BindingDecision) { d.Binding.UID = "bad uid" },
		"generation":          func(d *BindingDecision) { d.Binding.Generation = 0 },
		"service uid":         func(d *BindingDecision) { d.Binding.ServiceUID = "" },
		"settings uid":        func(d *BindingDecision) { d.Binding.SettingsUID = "x\ny" },
		"sa uid mismatch":     func(d *BindingDecision) { d.Binding.ServiceAccountUID = testPodUID },
		"scope escalation":    func(d *BindingDecision) { d.Scopes = []string{ScopeSend, ScopeTemplatesWrite} },
		"scope missing":       func(d *BindingDecision) { d.Scopes = nil },
		"scope duplicate":     func(d *BindingDecision) { d.Scopes = []string{ScopeSend, ScopeSend} },
		"scope foreign":       func(d *BindingDecision) { d.Scopes = []string{ScopePlatform} },
		"denied with binding": func(d *BindingDecision) { d.Allowed = allowed(false); d.Reason = "NoBinding" },
		"denied with scopes": func(d *BindingDecision) {
			d.Allowed, d.Reason, d.Binding = allowed(false), "NoBinding", nil
		},
		"denied unknown reason": func(d *BindingDecision) {
			d.Allowed, d.Reason, d.Binding, d.Scopes = allowed(false), "Whatever", nil, nil
		},
		"denied resolved": func(d *BindingDecision) {
			d.Allowed, d.Reason, d.Binding, d.Scopes = allowed(false), ReasonResolved, nil, nil
		},
	}
	for name, mutate := range invalid {
		decision := resolvedBinding(request, PolicyPublish, ScopeSend)
		mutate(&decision)
		if ValidBindingDecision(request, decision) {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestGrantDecisionValidation(t *testing.T) {
	request := grantRequest(GrantPublish)
	if !ValidGrantRequest(request) || !ValidGrantDecision(request, resolvedGrant(request)) {
		t.Fatal("valid grant refused")
	}
	denied := GrantDecision{SchemaVersion: GrantSchemaVersion, RequestID: request.RequestID, Allowed: allowed(false), Reason: "NotEnrolled"}
	if !ValidGrantDecision(request, denied) {
		t.Fatal("denial refused")
	}
	invalid := map[string]func(*GrantDecision){
		"schema":           func(d *GrantDecision) { d.SchemaVersion = "managed-logs-authority/v1" },
		"request id":       func(d *GrantDecision) { d.RequestID = "other" },
		"allowed absent":   func(d *GrantDecision) { d.Allowed = nil },
		"reason":           func(d *GrantDecision) { d.Reason = "Ok" },
		"tenant":           func(d *GrantDecision) { d.TenantID = "foreign" },
		"settings uid":     func(d *GrantDecision) { d.SettingsUID = "other" },
		"generation":       func(d *GrantDecision) { d.SettingsGeneration = 5 },
		"topic":            func(d *GrantDecision) { d.TopicID = "cf-logs" },
		"tenant topic":     func(d *GrantDecision) { d.TopicID = "conveste.orders" },
		"denied resolved":  func(d *GrantDecision) { d.Allowed = allowed(false) },
		"denied malformed": func(d *GrantDecision) { d.Allowed, d.Reason = allowed(false), "not authorized\n" },
	}
	for name, mutate := range invalid {
		decision := resolvedGrant(request)
		mutate(&decision)
		if ValidGrantDecision(request, decision) {
			t.Fatalf("%s accepted", name)
		}
	}
	badRequests := map[string]func(*GrantRequest){
		"schema":     func(r *GrantRequest) { r.SchemaVersion = "x" },
		"operation":  func(r *GrantRequest) { r.Operation = "Publish" },
		"kind":       func(r *GrantRequest) { r.GrantKind = "ObservabilityConfig" },
		"grant":      func(r *GrantRequest) { r.Grant = "Admin" },
		"tenant":     func(r *GrantRequest) { r.TenantID = "Bad" },
		"settings":   func(r *GrantRequest) { r.SettingsUID = "" },
		"generation": func(r *GrantRequest) { r.SettingsGeneration = 0 },
		"pod":        func(r *GrantRequest) { r.Identity.PodUID = "" },
		"request id": func(r *GrantRequest) { r.RequestID = "not-a-uuid" },
	}
	for name, mutate := range badRequests {
		r := grantRequest(GrantSubscribe)
		mutate(&r)
		if ValidGrantRequest(r) {
			t.Fatalf("request %s accepted", name)
		}
	}
}

func TestAuthorityURLValidation(t *testing.T) {
	valid := []string{
		"https://api.example.test" + BindingAuthorityPath,
		"http://code-admin-api.code-admin.svc.cluster.local:8080" + BindingAuthorityPath,
	}
	for _, raw := range valid {
		if !ValidAuthorityURL(raw, BindingAuthorityPath) {
			t.Fatalf("valid URL %q refused", raw)
		}
	}
	invalid := []string{
		"", " https://api.example.test" + BindingAuthorityPath, "http://api.example.test" + BindingAuthorityPath,
		"http://code-admin-api.code-admin.svc.cluster.local" + BindingAuthorityPath,
		"https://api.example.test" + GrantAuthorityPath, "https://user@api.example.test" + BindingAuthorityPath,
		"https://api.example.test" + BindingAuthorityPath + "?x=1", "https://api.example.test" + BindingAuthorityPath + "#f",
		"ftp://api.example.test" + BindingAuthorityPath,
	}
	for _, raw := range invalid {
		if ValidAuthorityURL(raw, BindingAuthorityPath) {
			t.Fatalf("invalid URL %q accepted", raw)
		}
	}
	if _, err := NewBindingClient("https://api.example.test"+GrantAuthorityPath, time.Second); err == nil {
		t.Fatal("binding client accepted the grant path")
	}
	if _, err := NewGrantClient("https://api.example.test"+GrantAuthorityPath, 11*time.Second); err == nil {
		t.Fatal("grant client accepted an unbounded timeout")
	}
}

func TestBindingClientIsStrictAndNonCacheable(t *testing.T) {
	request := bindingRequest()
	for _, kind := range []string{"valid", "denied null binding", "unknown", "duplicate", "case", "trailing", "missing no-store", "missing pragma", "redirect", "oversized", "503", "401", "500", "text"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var sent BindingRequest
				if r.URL.Path != BindingAuthorityPath || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer assertion" ||
					json.NewDecoder(r.Body).Decode(&sent) != nil || sent != request {
					t.Error("wrong request contract")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				raw, _ := json.Marshal(resolvedBinding(request, PolicyPublish, ScopeSend))
				switch kind {
				case "denied null binding":
					raw = []byte(`{"schemaVersion":"` + BindingSchemaVersion + `","requestId":"` + request.RequestID + `","allowed":false,"reason":"NoBinding","binding":null,"scopes":[]}`)
				case "unknown":
					raw = []byte(strings.Replace(string(raw), `"reason"`, `"extra":"secret-sentinel","reason"`, 1))
				case "duplicate":
					raw = append(raw[:len(raw)-1], []byte(`,"allowed":true}`)...)
				case "case":
					raw = []byte(strings.Replace(string(raw), `"allowed"`, `"Allowed"`, 1))
				case "trailing":
					raw = append(raw, []byte(` {}`)...)
				case "missing no-store":
					w.Header().Del("Cache-Control")
				case "missing pragma":
					w.Header().Del("Pragma")
				case "redirect":
					w.Header().Set("Location", "https://example.invalid/")
					w.WriteHeader(http.StatusTemporaryRedirect)
				case "oversized":
					raw = []byte(`{"reason":"` + strings.Repeat("x", maxResponseBytes) + `"}`)
				case "503":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "401":
					w.WriteHeader(http.StatusUnauthorized)
				case "500":
					w.WriteHeader(http.StatusInternalServerError)
				case "text":
					w.Header().Set("Content-Type", "text/plain")
				}
				_, _ = w.Write(raw)
			}))
			t.Cleanup(server.Close)
			client, err := NewBindingClient(server.URL+BindingAuthorityPath, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			client.http.Transport = server.Client().Transport
			decision, err := client.AuthorizeBinding(context.Background(), request, "assertion")
			switch kind {
			case "valid":
				if err != nil || !decision.IsAllowed() || decision.Binding.UID != "binding-uid" {
					t.Fatalf("valid decision = %+v, %v", decision, err)
				}
			case "denied null binding":
				if err != nil || decision.IsAllowed() || decision.Reason != "NoBinding" {
					t.Fatalf("denial = %+v, %v", decision, err)
				}
			default:
				if err == nil {
					t.Fatalf("%s accepted", kind)
				}
				if strings.Contains(err.Error(), "secret-sentinel") {
					t.Fatal("error leaked the response body")
				}
				class, _ := ClassifyFailure(err)
				want := map[string]string{"503": codeqbinding.FailureThrottled, "401": codeqbinding.FailureRejected, "500": codeqbinding.FailureStatus, "redirect": codeqbinding.FailureStatus}[kind]
				if want == "" {
					want = codeqbinding.FailureInvalid
				}
				if class != want {
					t.Fatalf("%s class = %s, want %s", kind, class, want)
				}
			}
		})
	}
}

func TestClientsRefuseLocallyInvalidRequests(t *testing.T) {
	binding, _ := NewBindingClient("https://api.example.test"+BindingAuthorityPath, time.Second)
	request := bindingRequest()
	request.PodUID = ""
	if _, err := binding.AuthorizeBinding(context.Background(), request, "assertion"); err == nil {
		t.Fatal("malformed binding request sent")
	} else if class, _ := ClassifyFailure(err); class != codeqbinding.FailureLocal {
		t.Fatalf("class = %s", class)
	}
	if _, err := binding.AuthorizeBinding(context.Background(), bindingRequest(), ""); err == nil {
		t.Fatal("request without assertion sent")
	}
	grant, _ := NewGrantClient("https://api.example.test"+GrantAuthorityPath, time.Second)
	bad := grantRequest(GrantPublish)
	bad.GrantKind = ""
	if _, err := grant.AuthorizeGrant(context.Background(), bad, "assertion"); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("malformed grant request = %v", err)
	}
}

func TestGrantClientRoundTrip(t *testing.T) {
	request := grantRequest(GrantSubscribe)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sent GrantRequest
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if r.URL.Path != GrantAuthorityPath || decoder.Decode(&sent) != nil || sent != request {
			t.Error("wrong request contract")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Pragma", "no-cache")
		_ = json.NewEncoder(w).Encode(resolvedGrant(request))
	}))
	t.Cleanup(server.Close)
	client, err := NewGrantClient(server.URL+GrantAuthorityPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client.http.Transport = server.Client().Transport
	decision, err := client.AuthorizeGrant(context.Background(), request, "assertion")
	if err != nil || !decision.IsAllowed() || decision.TopicID != TopicName {
		t.Fatalf("grant = %+v, %v", decision, err)
	}
}
