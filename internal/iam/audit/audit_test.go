package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
)

func newChain(t *testing.T) (*RedisChainSink, *redis.Client) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return NewRedisChainSink(client, 1000), client
}

func event(i int, tenant string) Event {
	return Event{Time: time.Date(2026, 12, 11, 10, 0, i, 0, time.UTC), Action: "PUT /v1/admin/x", Outcome: OutcomeSuccess, TenantID: tenant, Actor: "alice", Target: fmt.Sprintf("id=%d", i), Details: map[string]string{"status": "200", "b": "a"}}
}

func TestChainVerificationDetectsTampering(t *testing.T) {
	var events []StoredEvent
	prev := GenesisHash
	for i := 1; i <= 4; i++ {
		e := event(i, "acme")
		hash, _ := ComputeHash(prev, int64(i), e)
		events = append(events, StoredEvent{Event: e, Seq: int64(i), PrevHash: prev, Hash: hash})
		prev = hash
	}
	if result := VerifyChain(events); !result.Valid || result.Truncated || result.Checked != 4 {
		t.Fatalf("pristine chain: %+v", result)
	}
	modified := append([]StoredEvent(nil), events...)
	modified[2].Actor = "mallory"
	if result := VerifyChain(modified); result.Valid || result.BrokenAt != 3 {
		t.Fatalf("modification undetected: %+v", result)
	}
	deleted := append(append([]StoredEvent(nil), events[:1]...), events[2:]...)
	if result := VerifyChain(deleted); result.Valid {
		t.Fatal("deletion undetected")
	}
	reordered := []StoredEvent{events[0], events[2], events[1], events[3]}
	if result := VerifyChain(reordered); result.Valid {
		t.Fatal("reordering undetected")
	}
	if result := VerifyChain(events[2:]); !result.Valid || !result.Truncated {
		t.Fatalf("trimmed window should be valid but truncated: %+v", result)
	}
}

func TestRedisChainConcurrentAppendsStayLinear(t *testing.T) {
	sink, _ := newChain(t)
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tenant := "acme"
			if i%2 == 0 {
				tenant = "globex"
			}
			if err := sink.Record(context.Background(), event(i, tenant)); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	result, err := sink.Verify(context.Background())
	if err != nil || !result.Valid || result.Checked != 40 || result.HeadSeq != 40 {
		t.Fatalf("verify: %+v %v", result, err)
	}
	page, err := sink.QueryTenant(context.Background(), "acme", "", 15)
	if err != nil || len(page.Events) != 15 || page.NextCursor == "" {
		t.Fatalf("page 1: %v %v", page, err)
	}
	rest, err := sink.QueryTenant(context.Background(), "acme", page.NextCursor, 15)
	if err != nil || len(rest.Events) != 5 || rest.NextCursor != "" {
		t.Fatalf("page 2: %d %v", len(rest.Events), err)
	}
	for _, e := range append(page.Events, rest.Events...) {
		if e.TenantID != "acme" {
			t.Fatalf("tenant isolation broken: %+v", e)
		}
	}
	if _, err := sink.QueryTenant(context.Background(), "acme", "../../etc", 10); err == nil {
		t.Fatal("malformed cursor accepted")
	}
}

func TestRedisChainVerifyDetectsStoreTampering(t *testing.T) {
	sink, client := newChain(t)
	for i := 1; i <= 3; i++ {
		_ = sink.Record(context.Background(), event(i, "acme"))
	}
	messages, _ := client.XRange(context.Background(), chainStream, "-", "+").Result()
	// Delete the newest event: the head no longer matches.
	client.XDel(context.Background(), chainStream, messages[2].ID)
	if result, _ := sink.Verify(context.Background()); result.Valid {
		t.Fatal("tail deletion undetected")
	}
	// Rewrite an event in place.
	var stored StoredEvent
	_ = json.Unmarshal([]byte(messages[1].Values["e"].(string)), &stored)
	stored.Outcome = OutcomeDenied
	raw, _ := json.Marshal(stored)
	client.XDel(context.Background(), chainStream, messages[1].ID)
	client.XAdd(context.Background(), &redis.XAddArgs{Stream: chainStream, Values: map[string]any{"e": raw}})
	if result, _ := sink.Verify(context.Background()); result.Valid {
		t.Fatal("rewritten event undetected")
	}
}

func TestShouldAuditMatrix(t *testing.T) {
	cases := []struct {
		method, route string
		want          bool
	}{
		{http.MethodPut, "/v1/admin/tenants/:tenantId/roles/:roleName", true},
		{http.MethodDelete, "/v1/admin/identity/directory/users/:userId", true},
		{http.MethodPost, "/v1/accounts/revoke", true},
		{http.MethodPost, "/v1/workloads/bindings/revoke", true},
		{http.MethodPost, "/v1/tenants/:tenantId/oob/send", true},
		{http.MethodGet, "/v1/admin/tenants/:tenantId/roles", false},
		{http.MethodPost, "/v1/accounts/signIn", false},
		{http.MethodPost, "/v1/oauth2/token", false},
		{http.MethodPost, "", false},
	}
	for _, tc := range cases {
		if got := ShouldAudit(tc.method, tc.route); got != tc.want {
			t.Fatalf("%s %s: got %v", tc.method, tc.route, got)
		}
	}
}

type memory struct {
	mu     sync.Mutex
	events []Event
}

func (m *memory) Record(_ context.Context, e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	return nil
}

func TestMiddlewareRecordsMutationsWithoutBodies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sink := &memory{}
	router := gin.New()
	router.Use(Middleware(MiddlewareOptions{
		Sink:     sink,
		Actor:    func(c *gin.Context) (string, bool) { return c.GetString("actor"), c.GetString("actor") != "" },
		ClientIP: func(*gin.Context) string { return "198.51.100.1" },
	}))
	router.PUT("/v1/admin/tenants/:tenantId/roles/:roleName", func(c *gin.Context) {
		c.Set("actor", "alice")
		c.Status(http.StatusOK)
	})
	router.DELETE("/v1/admin/tenants/:tenantId/clients/:clientId", func(c *gin.Context) { c.Status(http.StatusForbidden) })
	router.GET("/v1/admin/tenants/:tenantId/roles", func(c *gin.Context) { c.Status(http.StatusOK) })

	call := func(method, path, body string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Request-Id", "req-1")
		router.ServeHTTP(httptest.NewRecorder(), req)
	}
	call(http.MethodPut, "/v1/admin/tenants/acme/roles/editor", `{"password":"hunter2"}`)
	call(http.MethodDelete, "/v1/admin/tenants/acme/clients/c1", "")
	call(http.MethodGet, "/v1/admin/tenants/acme/roles", "")
	call(http.MethodPost, "/v1/admin/does-not-exist", "")

	if len(sink.events) != 2 {
		t.Fatalf("expected 2 events, got %+v", sink.events)
	}
	first := sink.events[0]
	if first.Action != "PUT /v1/admin/tenants/:tenantId/roles/:roleName" || first.TenantID != "acme" || first.Target != "roleName=editor" ||
		first.Actor != "alice" || first.Outcome != OutcomeSuccess || first.SourceIP != "198.51.100.1" || first.Details["requestId"] != "req-1" {
		t.Fatalf("unexpected event %+v", first)
	}
	if sink.events[1].Outcome != OutcomeDenied || sink.events[1].Actor != "" {
		t.Fatalf("denied event %+v", sink.events[1])
	}
	raw, _ := json.Marshal(sink.events)
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("request body leaked into audit")
	}
}
