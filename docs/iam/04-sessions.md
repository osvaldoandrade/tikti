# IAM-04 — Session registry and tenant-scoped revocation

Status: Implemented (feature flag `iam.sessions.enabled`, default **off**)
Related: `docs/09_cli_spec.md` (revocation), IAM-03 (audit), IAM-05 (refresh)

## 1. Problem

Revocation is all-or-nothing: `tokenVersion` lives on the global user record,
so `RevokeTokens` explicitly refuses `scope=tenant` (`user_service.go`), and a
user cannot see or end an individual browser/CLI session. Removing a user from
a tenant leaves already-issued tenant access tokens valid until expiry
(`docs/09_cli_spec.md`: "Issued tokens remain valid until they expire").

## 2. Goals

1. Every idToken belongs to a server-side **session** (`sid`), listable and
   individually revocable by the user and by platform operators.
2. Access tokens derived from a session inherit its `sid`; revoking the
   session revokes them too.
3. **Tenant-scoped revocation**: bump a per-(user, tenant) version so every
   access token for that tenant dies while other tenants and the browser
   session keep working. `RevokeTokens(scope=tenant)` becomes supported.
4. Removing a user's access assignment in a tenant automatically performs
   the tenant-scoped revocation.

Non-goals: device fingerprinting; group-assignment removals (they fan out to
many users and are handled by the next exchange's membership check).

## 3. Claims

| Token | New claim | Meaning |
|---|---|---|
| idToken (HS256) | `sid` | session id (128-bit, base64url) |
| access token (RS256) | `sid` | copied from the idToken at exchange |
| access token with `tid` | `tver` | tenant session version at exchange |

Validation (only when the feature is enabled):

* idToken / access token with `sid` → the session must exist.
* access token with `tid` → `tver` (missing = 0) must equal the current
  tenant version of `(sub, tid)`.
* Tokens issued before the feature was enabled have no `sid`; they remain
  valid until their (≤ 1 h) expiry. `requireSessionId: true` refuses them.

## 4. Model and storage

```
Session {ID, UserID, CreatedAt, ExpiresAt, AMR, AuthenticatedAt}
iam:session:v1:s:{sid}            HASH, TTL = ExpiresAt
iam:session:v1:u:{userId}         ZSET sid → ExpiresAt (pruned on read)
iam:session:v1:tv:{userId}:{tid}  INT tenant version
```

`AuthenticatedAt` is the interactive authentication the session rests on: the
sign-in time, or, when a refresh of a family without a session starts one, the
family's original sign-in. Extend never moves it. A record written before it
existed (for example by an older replica) has none: such a record is never
evidence of a recent authentication, and only the display reads it as
`CreatedAt`.

Session creation is **fail-closed**: if the registry is unavailable no idToken
is issued (an unregistered session could not be revoked).

## 5. Use cases

| Use case | Effect |
|---|---|
| `Start` | create session at idToken issuance |
| `Active(user, sid)` | validation |
| `TenantVersion(user, tid)` / `RevokeTenant` | read / INCR tenant version |
| `List(user)` | live sessions, newest first |
| `Revoke(user, sid)` / `RevokeOthers(user, keep)` / `RevokeAll(user)` | delete sessions |

## 6. API

| Method | Path | Auth |
|---|---|---|
| POST | `/v1/accounts/sessions/list` | `{idToken}` (own sessions) |
| POST | `/v1/accounts/sessions/revoke` | `{idToken, sessionId}` |
| POST | `/v1/accounts/sessions/revoke-others` | `{idToken}` |
| GET | `/v1/admin/identity/users/{userId}/sessions` | API key + admin bearer + platform admin |
| DELETE | `/v1/admin/identity/users/{userId}/sessions/{sessionId}` | same |
| POST | `/v1/admin/tenants/{tid}/users/{userId}/sessions/revoke` | API key + admin bearer + identity:write on tid |
| POST | `/v1/accounts/revoke` `{scope:"tenant", tenantId}` | existing route, now supported |

Hook: a successful `DELETE /v1/admin/identity/tenants/{tid}/access-assignments/users/{userId}`
triggers `RevokeTenant(userId, tid)`.

## 7. Architecture

```
internal/iam/session/
  domain.go  ports.go  service.go  redis_store.go  http.go  hook.go
internal/services: SessionRegistry port + WithSessionRegistry option
```

`UserService` depends on the 3-method `services.SessionRegistry` port
(`Start`, `Active`, `TenantVersion`) plus an optional `TenantRevoker`;
everything else stays in the feature package.

## 8. Configuration

```yaml
iam:
  sessions:
    enabled: false
    requireSessionId: false
    maxSessionsPerUser: 50    # oldest sessions are evicted beyond this
```

## 9. Test plan

* Store/service: start/list/revoke/others/all, expiry pruning, eviction
  beyond the cap, tenant version bump.
* UserService: sid stamped on idTokens; revoked session invalidates the
  idToken and its access tokens; tenant revoke invalidates only that
  tenant's access tokens; fail-closed when the registry errors;
  `RevokeTokens(scope=tenant)`.
* HTTP: self-service list/revoke, platform admin, tenant revoke authority,
  membership-removal hook.
