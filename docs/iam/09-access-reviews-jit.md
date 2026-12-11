# IAM-09 — Just-in-time privileged access and access reviews

Status: Implemented (flags `iam.jit.enabled` and `iam.accessReviews.enabled`,
default **off**)
Related: Identity Directory v2 (`docs/11_identity_directory_v2.md`), IAM-03,
IAM-04

## 1. Problem

Tenant access assignments are **standing**: once a role is assigned it stays
until someone remembers to remove it. Privileged roles therefore accumulate
("privilege creep"), there is no way to grant an administrator a role for one
maintenance window, and no periodic recertification produces evidence for
SOC 2 CC6.2/CC6.3 or ISO 27001 A.5.18.

## 2. Goals

**JIT elevation**

1. A principal requests a tenant role for a bounded duration with a written
   justification.
2. Another tenant identity administrator approves or denies it
   (**separation of duties**: the requester can never approve their own
   request).
3. **Break-glass**: an identity:write administrator may self-activate for at
   most `breakGlassMaxMinutes`, with a mandatory justification; it is flagged
   and audited.
4. Activation adds the role to the user's direct access assignment using the
   directory's version CAS; expiry (sweeper) or early revocation removes it
   **only if no other active grant still needs it and only if JIT added it**
   (standing roles are never removed), then revokes the user's tenant
   sessions (IAM-04) so elevated tokens die immediately.

**Access reviews**

5. A tenant identity administrator opens a review: a snapshot of every
   access assignment (user and group principals) with its version.
6. Reviewers record `KEEP` / `REVOKE` per item (with comment); every decision
   is attributed and audited.
7. Completing the review applies `REVOKE` decisions with the **snapshot
   version as If-Match**: an assignment changed since the snapshot is marked
   `STALE` instead of being clobbered. Undecided items are kept (or revoked
   when `revokeUndecided: true`).
8. Items show the user's last sign-in (recorded by the session registry) so
   dormant privileged access is visible.

## 3. Model

```
Grant {ID, TenantID, UserID, Role, Justification, DurationMinutes,
       Status PENDING|ACTIVE|DENIED|EXPIRED|REVOKED, BreakGlass,
       RequestedBy, DecidedBy, ActivatedAt, ExpiresAt, ...}
iam:jit:v1:grant:{id}            JSON
iam:jit:v1:tenant:{tid}          ZSET id → createdAt
iam:jit:v1:due                   ZSET id → expiresAt (sweeper)
iam:jit:v1:owned:{tid}:{uid}:{role}  marker: role was added by JIT

Review {ID, TenantID, Name, Status OPEN|COMPLETED, CreatedBy, DueAt,
        Items[{ID, PrincipalType, PrincipalID, Roles, Version, LastSignInAt,
               Decision PENDING|KEEP|REVOKE, DecidedBy, Comment,
               Outcome KEPT|REVOKED|STALE}]}
iam:review:v1:{tid}:{id}         JSON
iam:review:v1:index:{tid}        ZSET
```

The sweeper claims due grants with `ZREM` (exactly one replica wins) and runs
every 30 s.

## 4. API (all under `/v1/admin/tenants/{tid}`, X-API-Key + admin bearer)

| Method | Path | Authority |
|---|---|---|
| POST | `/access-requests` `{role, justification, durationMinutes, userId?}` | identity:read (self) / identity:write (for others) |
| POST | `/access-requests/break-glass` `{role, justification, durationMinutes}` | identity:write |
| GET | `/access-requests?status=` | identity:read |
| POST | `/access-requests/{id}/approve` · `/deny` · `/revoke` | identity:write, approver ≠ requester |
| POST | `/access-reviews` `{name, dueInDays}` | identity:write |
| GET | `/access-reviews`, `/access-reviews/{id}` | identity:read |
| POST | `/access-reviews/{id}/items/{itemId}/decision` `{decision, comment}` | identity:write |
| POST | `/access-reviews/{id}/complete` | identity:write |

## 5. Architecture

```
internal/iam/jit/      domain, ports (Assignments, SessionRevoker), service,
                       redis_store, sweeper, http
internal/iam/review/   domain, ports (AssignmentCatalog, LastSignIn), service,
                       redis_store, http
internal/app/iam.go    adapters over services.IdentityDirectoryService
```

## 6. Configuration

```yaml
iam:
  jit:
    enabled: false
    maxDurationMinutes: 480       # 15..1440
    breakGlassMaxMinutes: 60      # 5..maxDuration
  accessReviews:
    enabled: false
    revokeUndecided: false
```

## 7. Test plan

* JIT: request → approve → role present; self-approval refused; deny;
  expiry removes a JIT-added role and revokes tenant sessions; a standing
  role is never removed; overlapping grants keep the role until the last
  expires; break-glass bounds and justification; sweeper claim is exclusive.
* Reviews: snapshot contents, decisions, completion revokes with version,
  concurrent change → STALE, undecided policy, last sign-in surfaced,
  tenant isolation.
