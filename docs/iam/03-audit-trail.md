# IAM-03 — Unified, tamper-evident audit trail

Status: Implemented (feature flag `iam.audit.enabled`, default **off**)
Related: IAM-00 (`internal/iam/audit` port), IAM-02

## 1. Problem

Only the native/CLI login broker (`internal/nativeauth/audit.go`) and SAML
write audit records. Every other privileged mutation leaves no trace: role
writes, membership/access assignments, user status, revocation and deletion,
client registration, workload bindings, tenant lifecycle, SAML trust changes,
partner keys and MFA resets. Incident response and SOC 2 / ISO 27001 controls
(A.8.15 logging) need an attributable, ordered and tamper-evident record.

## 2. Goals / non-goals

Goals

1. Every administrative mutation is recorded with **who** (signed `sub`),
   **what** (route template + method), **where** (tenant), **which**
   (path parameters), **outcome** and **when**, without touching controllers.
2. Records are hash-chained so deletion or modification is detectable.
3. Tenant administrators read their tenant's trail; platform operators read
   and verify the global chain.
4. Feature events (partner keys, MFA) flow into the same trail.

Non-goals

* Request/response bodies are never recorded (they carry credentials,
  temporary passwords and PII).
* Long-term archival is delegated to the SIEM: the Redis trail is bounded
  (`maxEvents`) and exported through the read API or a log shipper reading
  the JSON log sink.

## 3. Event model

```
Event {time, action, outcome, tenantId, actor, target, sourceIp, reason,
       details{method, route, status, requestId}}
StoredEvent = Event + {seq, prevHash, hash}
hash = SHA-256(prevHash ‖ canonical JSON(Event ‖ seq))
```

Outcome from HTTP status: `< 400` success, `401/403` denied, otherwise error.
`action` for HTTP events is `"<METHOD> <route template>"`, for example
`PUT /v1/admin/tenants/:tenantId/roles/:roleName`; IDs live in `target`.

## 4. What is audited

The middleware records any non-safe method (`POST`, `PUT`, `PATCH`,
`DELETE`) whose route template starts with one of:

```
/v1/admin/                        (roles, clients, identity directory, tenants,
                                   SAML trust, AI gateway identity, api-keys,
                                   MFA reset, storage objects)
/v1/accounts/status  /revoke  /update  /delete
/v1/workloads/bindings
/v1/workloads/accounts/delete  /identity/v1/workloads/accounts/delete
/v1/tenants/:tenantId/oob/send
```

Unmatched routes (404) are never recorded, which keeps probes out of the trail.

## 5. Architecture

```
internal/iam/audit/
  audit.go        Event, Sink port, LogSink, Discard (from IAM-00)
  chain.go        StoredEvent, hashing, chain verification (pure)
  redis_sink.go   RedisChainSink: WATCH/MULTI append to the global chained
                  stream + per-tenant stream; Query; Verify
  tee.go          Tee(sinks...) — fan-out (Composite)
  middleware.go   Gin middleware (route classification, actor resolution)
  http.go         read/verify handlers
```

* The middleware depends on an `ActorResolver` (provided by
  `controllers.CurrentAdminSubject`) — no import of controllers (DIP).
* Chain append uses optimistic concurrency on the head key; up to 16
  retries, then the event is still written to the log sink and an error
  counter is incremented (availability over blocking admin traffic).

Redis layout:

```
iam:audit:v1:chain            STREAM (global, chained, MAXLEN ~ maxEvents)
iam:audit:v1:head             "seq hash"
iam:audit:v1:tenant:{tid}     STREAM (copy of tenant events, MAXLEN ~ maxEvents)
```

## 6. API

| Method | Path | Auth |
|---|---|---|
| GET | `/v1/admin/tenants/{tid}/audit-events?cursor=&limit=` | X-API-Key + admin bearer + identity:read on tid |
| GET | `/v1/admin/audit-events?cursor=&limit=` | X-API-Key + admin bearer + platform admin |
| GET | `/v1/admin/audit-events/verify` | X-API-Key + admin bearer + platform admin |

Pages are newest first; `cursor` is the stream id returned as `nextCursor`.
`limit` ≤ 200. Verification walks the retained window and reports the first
broken link (`seq`) if any; a trimmed tail is reported as `truncated` (the
oldest retained event's `prevHash` is trusted as anchor).

## 7. Configuration

```yaml
iam:
  audit:
    enabled: false
    maxEvents: 100000     # 1000..10000000, per stream (approximate trim)
    logSink: true         # also emit JSON lines for log shippers
```

## 8. Test plan

* Chain: deterministic hashing, verification detects modified, deleted and
  re-ordered events.
* Redis sink: concurrent appends keep a single linear chain; tenant copy;
  pagination; trimming reported as truncated.
* Middleware: classification matrix (mutations audited, reads and 404s not),
  actor/tenant/target extraction, outcome mapping, no body capture.
* HTTP: tenant isolation of the read API, platform-only verify.
