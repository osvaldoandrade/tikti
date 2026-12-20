package notify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type rsaMinter struct{ key *rsa.PrivateKey }

func (m rsaMinter) MintProducerToken(_ context.Context, audience, tenantID, subject string, ttl time.Duration) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://tikti.example", "aud": audience, "tid": tenantID, "sub": subject, "iat": now.Unix(), "exp": now.Add(ttl).Unix(),
	}).SignedString(m.key)
}

func newCodeQStub(t *testing.T, key *rsa.PrivateKey, status int) (*httptest.Server, *[]map[string]any, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var tasks []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/codeq/tasks" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims := jwt.MapClaims{}
		if _, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience("codeq-producer")); err != nil ||
			claims["tid"] != "local-tenant" || claims["sub"] != ProducerSubject || claims["scope"] != nil || claims["codeq_binding"] != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var task map[string]any
		_ = json.NewDecoder(r.Body).Decode(&task)
		mu.Lock()
		tasks = append(tasks, task)
		mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server, &tasks, &mu
}

func TestCodeQPublisherCreatesIdempotentTask(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	server, tasks, mu := newCodeQStub(t, key, http.StatusAccepted)
	publisher, err := NewCodeQPublisher(CodeQOptions{
		Endpoint: server.URL + "/v1/codeq/tasks", Audience: "codeq-producer", TenantID: "local-tenant",
		Command: "IDENTITY_NOTIFICATION", Timeout: time.Second, TokenTTL: time.Minute,
	}, rsaMinter{key: key}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	event := Event{EventID: "evt-1", Type: TypePasswordResetRequested, UserID: "u1", Email: "a@example.com", ActionURL: "https://app.example/reset#code=abc"}
	if err := publisher.Publish(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*tasks) != 1 {
		t.Fatalf("tasks: %v", *tasks)
	}
	task := (*tasks)[0]
	payload, _ := task["payload"].(map[string]any)
	if task["command"] != "IDENTITY_NOTIFICATION" || task["idempotencyKey"] != "evt-1" || payload["type"] != TypePasswordResetRequested || payload["actionUrl"] != event.ActionURL {
		t.Fatalf("task: %v", task)
	}
}

func TestCodeQPublisherFailures(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	server, _, _ := newCodeQStub(t, key, http.StatusInternalServerError)
	options := CodeQOptions{Endpoint: server.URL + "/v1/codeq/tasks", Audience: "codeq-producer", TenantID: "local-tenant", Command: "C", Timeout: time.Second, TokenTTL: time.Minute}
	publisher, _ := NewCodeQPublisher(options, rsaMinter{key: key}, server.Client())
	if err := publisher.Publish(context.Background(), Event{EventID: "e", Type: TypePasswordChanged}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("5xx must fail: %v", err)
	}
	// A token signed by another key is refused by CodeQ.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	accepting, _, _ := newCodeQStub(t, key, http.StatusAccepted)
	options.Endpoint = accepting.URL + "/v1/codeq/tasks"
	wrong, _ := NewCodeQPublisher(options, rsaMinter{key: other}, accepting.Client())
	if err := wrong.Publish(context.Background(), Event{EventID: "e", Type: TypePasswordChanged}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("401 must fail: %v", err)
	}
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) }))
	t.Cleanup(slow.Close)
	options.Endpoint, options.Timeout = slow.URL+"/v1/codeq/tasks", 50*time.Millisecond
	timed, _ := NewCodeQPublisher(options, rsaMinter{key: key}, slow.Client())
	if err := timed.Publish(context.Background(), Event{EventID: "e", Type: TypePasswordChanged}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("timeout must fail: %v", err)
	}
	if err := publisher.Publish(context.Background(), Event{Type: TypePasswordChanged}); err == nil {
		t.Fatal("event without id accepted")
	}
}

func TestValidateCodeQEndpoint(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://codeq.example/v1/codeq/tasks":                  true,
		"http://codeq.ns.svc.cluster.local:8080/v1/codeq/tasks": true,
		"http://codeq.ns.svc/v1/codeq/tasks":                    true,
		"http://127.0.0.1:8097/v1/codeq/tasks":                  true,
		"http://localhost:8097/v1/codeq/tasks":                  true,
		"http://codeq.example/v1/codeq/tasks":                   false,
		// Plain http to a public host leaks producer tokens and reset links,
		// with or without an explicit port.
		"http://codeq.example:80/v1/codeq/tasks":       false,
		"http://codeq.example:8080/v1/codeq/tasks":     false,
		"http://codeq.svc.example/v1/codeq/tasks":      false,
		"http://203.0.113.10:8080/v1/codeq/tasks":      false,
		"ftp://codeq.ns.svc/v1/codeq/tasks":            false,
		"http://codeq.ns.svc:8080/v1/codeq/tasks#x":    false,
		"https://codeq.example/v1/codeq/tasks/batch":   false,
		"https://user:pw@codeq.example/v1/codeq/tasks": false,
		"https://codeq.example/v1/codeq/tasks?x=1":     false,
	} {
		if got := ValidateCodeQEndpoint(raw) == nil; got != ok {
			t.Fatalf("%s: got %v", raw, got)
		}
	}
}
