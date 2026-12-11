# IAM-00 — Partner API keys and the `client_credentials` grant

Status: Implemented (feature flag `iam.apiKeys.enabled`, default **off**)
Owner: Identity
Related: `docs/03_tokens_and_keys.md`, `docs/05_multi_tenant_authorization.md`

## 1. Problem

Tikti authenticates humans (password, OOB, SAML) and in-cluster workloads
(projected service-account tokens). A **partner** — an external system that
calls a tenant API on its own behalf — has no credential type today:

* `domain.Client` carries a bcrypt `SecretHash`, but the only grant is
  `token_exchange`, which requires a human idToken.
* The installation `apiKey` is a single platform secret for Tikti's own admin
  surface; handing it to a partner grants installation-wide administration.

## 2. Goals / non-goals

Goals

1. A tenant administrator issues a named, scoped, expiring **API key** to a
   partner and sees the secret exactly once.
2. The partner exchanges the key for a short-lived RS256 access token through
   the OAuth 2.0 `client_credentials` grant (RFC 6749 §4.4). Resource servers
   keep verifying through the existing JWKS — no downstream change.
3. Zero-downtime secret rotation (bounded overlap) and immediate revocation.
4. Per-key throttling, optional source-CIDR allowlist, `lastUsedAt` tracking,
   and audit events for every lifecycle and issuance decision.

Non-goals (v1)

* Using the raw key directly as a bearer on resource servers (keys never leave
  the partner ↔ Tikti channel; only short-lived JWTs reach resource servers).
* mTLS / `private_key_jwt` client authentication (candidate v2).
* Keys that hold Tikti administrative authority (see §6 invariants).

## 3. Domain model

```
APIKey
  ID            string      // "ak_" + 20 random base32 chars, public, immutable
  TenantID      string      // owning tenant, immutable
  Name          string      // 1..64 printable chars, unique per tenant not required
  Description   string      // 0..256
  Audience      string      // registered tenant client (resource server) id
  Scopes        []string    // canonical, sorted, ⊆ audience.DefaultScopes
  AllowedCIDRs  []netip.Prefix (optional)
  Status        ACTIVE | REVOKED
  Secrets       []SecretVersion (max 2: current + previous-in-overlap)
  CreatedAt / CreatedBy / ExpiresAt / RevokedAt / RevokedBy / LastUsedAt

SecretVersion
  Version   int
  Hash      [32]byte  // SHA-256(secret); secret is 256-bit random
  NotAfter  time.Time // zero for current; overlap deadline for previous
```

Credential wire format: `tk_<keyID>.<secret>` where `secret` is 43 chars of
base64url (32 random bytes). The `tk_` prefix makes leaked keys detectable by
secret scanners. Because the secret has 256 bits of entropy a fast hash
(SHA-256) is sufficient and keeps the token endpoint O(1); comparison is
constant time.

## 4. Use cases (application layer)

| Use case | Input | Rules |
|---|---|---|
| `Create` | tenant, actor, name, audience, scopes, ttl, cidrs | audience must be an ACTIVE, unmanaged tenant client that is not reserved and that opted in by listing `client_credentials` in `allowedGrantTypes`; scopes ⊆ client ceiling and not reserved; `ttl ∈ (0, maxLifetime]`; per-tenant key quota |
| `List` / `Get` | tenant, id | never returns hashes or secrets |
| `Rotate` | tenant, id, actor, overlap | new current secret; previous kept until `now+overlap` (`overlap ≤ 7d`, default 24h); a 3rd version evicts the oldest |
| `Revoke` | tenant, id, actor | terminal; all secrets dead immediately |
| `IssueToken` | credential, requested scopes, source IP | parse → load → status/expiry → CIDR → constant-time hash match → per-key rate limit → scopes ⊆ key scopes → audience still valid → sign |

Errors are domain sentinels (`ErrNotFound`, `ErrInvalidCredential`,
`ErrInvalidArgument`, `ErrQuotaExceeded`, `ErrRateLimited`, `ErrScope`,
`ErrUnavailable`). The token endpoint collapses every authentication failure
to OAuth `invalid_client` so callers cannot enumerate key ids.

## 5. Token contract

`POST /v1/oauth2/token` (`application/x-www-form-urlencoded`)

* Client authentication: HTTP Basic (`client_id` = key id, `client_secret` =
  full credential `tk_…`) **or** form `client_id` + `client_secret`; never the
  query string.
* `grant_type=client_credentials`, optional `scope` (space separated).

Response (`Cache-Control: no-store`):

```json
{"access_token":"…","token_type":"Bearer","expires_in":600,"scope":"orders:read"}
```

Access token claims:

| claim | value |
|---|---|
| `iss` | `issuerBaseUrl` |
| `aud` | key audience |
| `sub` | `apikey:<keyID>` |
| `tid` | owning tenant |
| `scope` | granted scopes |
| `client_id` | key id |
| `token_use` | `partner` |
| `iat`/`exp`/`jti` | TTL = `iam.apiKeys.accessTokenTTLSeconds` (default 600, max 3600) |

Header `kid` = installation JWKS key id.

## 6. Security invariants

1. **No admin escalation.** `aud` can never be `defaultAudience`,
   `code-admin-api`, the AI gateway audience, Trino, managed logs or
   `codeq-worker`; scopes in the `code-admin:`, `tikti:` and platform namespaces
   are rejected at create *and* at issuance. Tikti's own admin guards therefore
   never accept a partner token (wrong audience), and `sub` cannot resolve to a
   directory user.
2. **Re-evaluation at issuance.** The audience client must still be ACTIVE and
   the key's scopes must still be within its current ceiling; a narrowed
   ceiling silently narrows the next token instead of failing open.
3. **Secrets at rest.** Only SHA-256 hashes are stored; responses that carry a
   secret set `Cache-Control: no-store`.
4. **Enumeration resistance.** Unknown key, wrong secret, revoked, expired and
   CIDR mismatch all return `401 invalid_client` with identical bodies.
5. **Throttling.** `iam.apiKeys.rateLimit` per key id (default 60/min) via the
   existing Redis `AuthenticationAttemptLimiter`.
6. **Tenant isolation.** Admin routes require the installation API key, a
   *current* admin bearer (`RequireCurrentAdminToken`) and tenant identity
   authority (`code-admin:identity:write` bound to the path tenant, or platform
   provenance). Storage keys are tenant-prefixed and the tenant is re-checked on
   load.

## 7. Architecture (Clean Architecture / SOLID)

```
internal/iam/apikey/
  domain.go        entities, value objects, sentinel errors (no deps)
  credential.go    credential generation/parsing/hashing (pure)
  ports.go         Repository, AudienceCatalog, TokenSigner, RateLimiter,
                   Auditor, Clock — interfaces owned by the use-case layer
  service.go       use cases; depends only on ports (DIP)
  redis_repository.go  Repository adapter (go-redis)
  signer.go        RS256 TokenSigner adapter (installation JWKS key)
  http.go          Gin delivery: admin handler + OAuth token handler
internal/iam/audit/   Sink port + LogSink (generalized in IAM-03)
internal/app/iam.go   composition root: AudienceCatalog over ClientService,
                      reserved audience/scope policy, route registration
cmd/tikti-cli/partner_key.go  `tikti partner-key create|list|get|rotate|revoke`
```

* **SRP** — parsing, persistence, policy and transport live in separate types.
* **OCP** — new client-auth methods plug in as additional credential parsers
  in the delivery layer without touching the use cases.
* **LSP/ISP** — ports are narrow (one to three methods) so fakes in tests are
  trivial and adapters cannot leak unrelated capabilities.
* **DIP** — `Service` receives interfaces; wiring happens only in
  `internal/app/iam.go`.

Redis layout:

```
iam:apikey:v1:key:{tenant}:{id}   JSON record
iam:apikey:v1:idx:{id}            tenant id (lookup from credential)
iam:apikey:v1:tenant:{tenant}     SET of ids (listing + quota)
iam:apikey:v1:used:{id}           lastUsedAt (separate key: the hot path never
                                  rewrites the record)
```

Creates are atomic (Lua: uniqueness + quota). Updates are compare-and-swap on
the record `revision`, so a rotation racing a revocation fails with
`409 Conflict` instead of resurrecting the key.

## 8. Configuration

```yaml
iam:
  apiKeys:
    enabled: false
    accessTokenTTLSeconds: 600     # 60..3600
    maxKeyLifetimeDays: 365        # 1..730
    maxKeysPerTenant: 50           # 1..500
    rateLimit: { requests: 60, windowSeconds: 60 }
```

## 9. HTTP API

| Method | Path | Auth |
|---|---|---|
| POST | `/v1/admin/tenants/{tid}/api-keys` | X-API-Key + admin bearer + identity:write |
| GET | `/v1/admin/tenants/{tid}/api-keys` | … + identity:read |
| GET | `/v1/admin/tenants/{tid}/api-keys/{id}` | … + identity:read |
| POST | `/v1/admin/tenants/{tid}/api-keys/{id}/rotate` | … + identity:write |
| DELETE | `/v1/admin/tenants/{tid}/api-keys/{id}` | … + identity:write |
| POST | `/v1/oauth2/token` | partner credential |

## 10. Test plan

* Unit (pure): credential round-trip, malformed credentials, hash compare.
* Service (fakes): create validation matrix (reserved audience/scope, ceiling,
  ttl, quota), rotation overlap/expiry/eviction, revoke, issuance success,
  every `invalid_client` branch, scope down-scoping, ceiling narrowing,
  rate limit, CIDR.
* Repository: miniredis round-trip, tenant isolation, listing.
* HTTP: Basic vs form auth, query-string credential rejection, `no-store`,
  OAuth error shapes, admin authorization (missing write scope → 403).
* End-to-end: create → token → verify with JWKS public key → rotate (both
  secrets valid) → revoke (401).
