# IAM-10 — Account recovery: password reset and e-mail verification

Status: Implemented (flags `iam.accountRecovery.enabled`, `iam.notifications.codeq.enabled`, default **off**)
Related: IAM-04 (sessions), IAM-05 (refresh), IAM-06 (credential hardening), IAM-11 (linked identities), `docs/06_codeq_integration.md`

## 1. Problem

* CFP-096 unmounted the public routes `/v1/accounts/sendOobCode` and
  `/v1/accounts/resetPassword`. The code came back in the HTTP response,
  and `PASSWORD_RESET` answered 404 for unknown e-mails, which allowed
  account enumeration.
* Only the tenant orchestrator route `/v1/tenants/{tid}/oob/send` remains.
  It **generates** a `PASSWORD_RESET` code and returns it to its caller, but
  no route **consumes** it.
* As a result, a user who forgets their password cannot recover it.
* Tikti does not deliver e-mail. Delivery belongs to a notification worker.
* Accounts have no proof that their e-mail address is controlled by the
  user. Federated account linking (IAM-11) needs that proof.

## 2. Goals

1. **Request**: `POST /v1/accounts/password-reset/request {email}`.
   * Always answers `202 {}`, for unknown, suspended and federated accounts
     too, and **in the same time**. After the rate limits the request only
     enqueues a background job; the account lookup, the code and the publish
     happen off the request path (§4.1). It never reveals whether an account
     exists.
   * The response never carries the code.
   * For an eligible password account the job creates a subject-bound,
     single-use code of the dedicated type `ACCOUNT_RECOVERY` (15 min, bound
     to the user id, e-mail and `tokenVersion`). It then publishes an
     `identity.password_reset.requested` event whose `actionUrl` is
     `{resetUrl}#code=<code>`. The code is in the fragment, so it is never
     sent to servers or written to access logs.
   * Rate limited per e-mail and per client IP (IPv6 grouped by /64).
2. **Confirm**: `POST /v1/accounts/password-reset/confirm {code, newPassword}`.
   * The code is read without being spent, the new password goes through
     the IAM-06 policy (`reason` in the 400 body), and only then is the code
     consumed. A rejected password keeps the link usable, but the third
     rejection burns the code: the policy answers (`reused`, `breached`)
     must not become a password oracle for whoever holds a link. Confirms
     are also limited per account (10 per window).
   * Once the code is spent, the remaining steps run detached from the
     client's request, so a disconnect cannot skip the revocations, the
     notification or the audit.
   * Only `ACCOUNT_RECOVERY` codes are accepted. A `PASSWORD_RESET` code
     from the orchestrator route, which its caller has seen, can never reset
     a password, and neither can a `VERIFY_EMAIL` or `EMAIL_SIGNIN` code.
   * On success:
     * `tokenVersion++`, which kills every idToken, access token, refresh
       family (IAM-05 checks the version) and every other pending code;
     * every registered session is ended (IAM-04);
     * the lockout counters for the account are cleared (IAM-06);
     * sign-in methods a compromised account must not keep are removed
       first, before the new password exists (IAM-11 linked identities,
       through the optional `CredentialRevoker`);
     * an `identity.password_changed` event is published so the user is
       warned ("was this you?").
   * MFA is untouched: the next sign-in still requires the second factor.
3. **Administrator-initiated reset**:
   `POST /v1/admin/tenants/{tid}/users/{userId}/password-reset`.
   * Requires `code-admin:identity:write` on the tenant, and the user must
     have effective access to that tenant.
   * Publishes the same reset event, on behalf of the acting tenant: the
     event `tenantId` and the audit record name `{tid}`. The administrator
     never sees the code.
   * Answers `202`, `404` when the user is not an active password member,
     and `429` after 3 resets per target or 60 per administrator per window.
4. **E-mail verification**:
   * `POST /v1/accounts/email-verification/request {idToken}` publishes
     `identity.email_verification.requested`, with `{verifyEmailUrl}#code=`.
     Federated principals get `403`: their IdP owns their e-mail.
   * `POST /v1/accounts/email-verification/confirm {code}` records the
     verification for the account's current e-mail.
   * `POST /v1/accounts/email-verification/status {idToken}` returns
     `{email, verified, verifiedAt}`.
   * The verification is kept outside the user record:
     `iam:recovery:v1:verified:{userId}` stores `{email, verifiedAt}`. Any
     e-mail change deletes it (the user service notifies an
     `EmailChangeObserver`), so changing the address and back does not
     revive it; it is also void whenever the stored e-mail differs.
5. **Delivery**: events go to a **CodeQ topic** when
   `iam.notifications.codeq.enabled` (§4). Account recovery refuses to start
   without it, because a reset that nobody delivers only produces silent
   failures.

Non-goals:
* sending e-mail from Tikti, and templating (the notification worker owns both);
* SMS;
* changing the tenant orchestrator route, which keeps its current contract.

## 3. Events

Every event is one JSON object:

```json
{
  "eventId": "uuid",
  "type": "identity.password_reset.requested",
  "occurredAt": "RFC3339",
  "tenantId": "user home tenant, or the acting tenant of an admin reset",
  "userId": "…",
  "email": "user@example.com",
  "actionUrl": "https://app.example.com/reset#code=…",
  "expiresAt": "RFC3339"
}
```

Types:
* `identity.password_reset.requested`
* `identity.password_changed` (no `actionUrl`)
* `identity.email_verification.requested`

`actionUrl` is the only place the code appears. It never appears in logs, audit
events or HTTP responses.

## 4. CodeQ delivery

Tikti is a regular CodeQ producer. For each event it sends:

```
POST {endpoint}            (exactly …/v1/codeq/tasks)
Authorization: Bearer <RS256 token minted by Tikti>
{"command": "<command>", "payload": <event>, "idempotencyKey": "<eventId>"}
→ 202
```

The producer token is signed with Tikti's active RS256 key, so CodeQ
validates it through the JWKS it already trusts. Claims:
* `iss` = issuerBaseUrl, `aud` = `audience`;
* `sub` = `tikti:identity-notifications`;
* `tid` = configured queue tenant;
* a lifetime of `tokenTTLSeconds` (≤ 300).

The token never carries `codeq:publish` or a `codeq_binding`. Those are
reserved for binding-scoped workload tokens (ADR-0022).

Every worker of the queue tenant can read the live codes inside the task
payloads. The queue tenant must therefore be **dedicated** to identity
notifications, with the mail worker as its only worker; startup refuses the
MASTER tenant. Keep task retention short.

The endpoint must be https. Plain http is accepted only to loopback or to an
in-cluster service name (`*.svc`, `*.svc.cluster.local`), because the request
carries the producer token and the reset link.

A failed publish is audited as `notification.publish` with outcome `error`
(never with the payload). The public request still answers 202, so a failure
never becomes an enumeration oracle. The producer `audience` must differ from
Tikti's `defaultAudience`, and the plain-http in-cluster hop never goes
through an environment proxy.

Integrators: the notification worker must only send `actionUrl` values that
start with the configured reset or verification URL, and the reset page must
read the fragment before any redirect (browsers carry a fragment across
redirects that have none).

### 4.1 Background delivery

Public reset requests are delivered by a bounded worker pool (4 workers, a
queue of 256, 15 s per job, a panicking job is contained). The request path
does the same work for every address: input checks, two rate-limit counters,
one enqueue. Under overload the delivery is dropped and counted, never the
request. Deliveries still queued at shutdown are lost; the user asks again.

## 5. Configuration

```yaml
iam:
  notifications:
    codeq:
      enabled: false
      endpoint: https://codeq.example.com/v1/codeq/tasks  # https; http only to loopback or *.svc
      audience: codeq-producer
      tenantId: identity-notifications  # dedicated queue tenant; MASTER is refused
      command: IDENTITY_NOTIFICATION
      timeoutMs: 2000                 # 100..10000
      tokenTTLSeconds: 60             # 30..300
  accountRecovery:
    enabled: false                    # requires notifications.codeq.enabled
    resetUrl: https://app.example.com/reset-password
    verifyEmailUrl: https://app.example.com/verify-email
```

Both URLs must be https without a fragment. Plain http is accepted only for
localhost.

## 6. Architecture

```
internal/iam/notify/     Event, Publisher port, CodeQ adapter (token minting via a Signer port)
internal/iam/recovery/   ports (Accounts, Publisher, SessionTerminator, LockoutReset,
                         CredentialRevoker, VerificationStore, Metrics), service (use cases),
                         background dispatcher, redis verification store, http delivery
internal/services/       AccountCodes on userService: issue/peek/consume subject-bound
                         ACCOUNT_RECOVERY and VERIFY_EMAIL codes; check and set the password
internal/app/            composition, Prometheus counter tikti_account_recovery_events_total
```

## 7. Security properties

* No route reveals whether an account exists, by status, body or timing.
  Request endpoints answer 202 after the same work for every address.
* Codes are single use, expire after 15 minutes, and are bound to the
  account's id, e-mail and `tokenVersion`. Any revocation or completed reset
  invalidates them.
* Reset codes have their own type. Codes another route discloses
  (`PASSWORD_RESET` from the orchestrator) cannot reset a password.
* The code travels only inside the URL fragment of the event `actionUrl`,
  through a dedicated queue tenant, over https (or an in-cluster hop).
* A completed reset ends every session and token, removes linked
  identities, but never MFA.
* Rate limits: per e-mail and per IP on the request routes, with separate
  per-e-mail buckets for reset and verification so a stranger cannot block
  the owner's verification; per IP (separately for reset and verification)
  and per account on the confirm routes; per acting tenant and target, and
  per administrator, on the admin route. IPv6 clients are grouped by /64.
  Per-IP limits need `trustedProxyCIDRs` behind an ingress; otherwise every
  client shares the ingress address.
* Anonymous denials (unknown addresses, bad codes) never reach the audit
  trail, so anonymous traffic cannot rotate it. Only bad codes and dropped
  deliveries are counted in `tikti_account_recovery_events_total{flow,outcome}`;
  no metric depends on whether an address has an account, because `/metrics`
  may be reachable.

## 8. Tests

* **Unit:**
  * the answer never waits for delivery (a publisher that blocks forever
    does not delay it), for eligible, unknown and SAML addresses;
  * a full queue drops the delivery, not the answer;
  * the event carries the code only in the fragment;
  * `VERIFY_EMAIL` and `PASSWORD_RESET` codes are refused at confirm;
  * a rejected password does not spend the code;
  * post-reset effects: sessions, lockout, linked identities and the
    `password_changed` event;
  * separate request buckets; admin limits and the acting tenant;
  * anonymous denials stay out of the audit trail;
  * IPv6 /64 grouping; verification is voided when the e-mail changes.
* **CodeQ adapter**, against an `httptest` server:
  * token claims and signature verified with the JWKS key;
  * request body;
  * timeout, non-202 answers and the idempotency key;
  * endpoint rules (public plain http refused).
* **App (HTTP, real user service):** the reset round trip, an orchestrator
  `PASSWORD_RESET` code refused at confirm, revocation, rate limits with the
  same answer for existing and unknown addresses, admin reset (non-member,
  suspended, flood), SAML principals refused, startup refused without CodeQ,
  with a MASTER queue tenant or a public http endpoint.
* **e2e**, real binary plus a local CodeQ stub: the whole reset round trip
  and the e-mail verification round trip.
