# IAM-10 — Account recovery: password reset and e-mail verification

Status: Implemented (flags `iam.accountRecovery.enabled`, `iam.notifications.codeq.enabled`, default **off**)
Related: IAM-04 (sessions), IAM-05 (refresh), IAM-06 (credential hardening), `docs/06_codeq_integration.md`

## 1. Problem

* CFP-096 unmounted the public routes `/v1/accounts/sendOobCode` and
  `/v1/accounts/resetPassword`. The reason: the code came back in the
  HTTP response, and `PASSWORD_RESET` answered 404 for unknown e-mails, which
  allowed account enumeration.
* Only the tenant orchestrator route `/v1/tenants/{tid}/oob/send` remains.
  It **generates** a code, but no route **consumes** it.
* As a result, a user who forgets their password cannot recover it.
* Tikti does not deliver e-mail. Delivery belongs to a notification worker.
* Accounts have no proof that their e-mail address is controlled by the
  user. Federated account linking (IAM-11) needs that proof.

## 2. Goals

1. **Request**: `POST /v1/accounts/password-reset/request {email}`.
   * Always answers `202 {}`, for unknown, suspended or federated accounts
     too, so it never reveals whether an account exists.
   * The response never carries the code.
   * For an eligible password account it creates the existing subject-bound,
     single-use OOB code (15 min, bound to `tokenVersion`). It then publishes
     an `identity.password_reset.requested` event whose `actionUrl` is
     `{resetUrl}#code=<code>`. The code is in the fragment, so it is never
     sent to servers or written to access logs.
   * Rate limited per e-mail (existing OOB bucket) and per client IP.
2. **Confirm**: `POST /v1/accounts/password-reset/confirm {code, newPassword}`.
   * The new password goes through the same policy as IAM-06
     (`reason` in the 400 body).
   * On success:
     * `tokenVersion++`, which kills every idToken, access token, refresh
       family (IAM-05 checks the version) and every other pending OOB code;
     * every registered session is ended (IAM-04);
     * the lockout counters for the account are cleared (IAM-06);
     * an `identity.password_changed` event is published so the user is
       warned ("was this you?").
   * MFA is untouched: the next sign-in still requires the second factor.
3. **Administrator-initiated reset**:
   `POST /v1/admin/tenants/{tid}/users/{userId}/password-reset`.
   * Requires `code-admin:identity:write` on the tenant, and the user must
     have effective access to that tenant.
   * Publishes the same reset event. It answers `202`, or `404` if the user
     is not an eligible member.
4. **E-mail verification**:
   * `POST /v1/accounts/email-verification/request {idToken}` publishes
     `identity.email_verification.requested`, with `{verifyEmailUrl}#code=`.
   * `POST /v1/accounts/email-verification/confirm {code}` records the
     verification for the account's current e-mail.
   * `POST /v1/accounts/email-verification/status {idToken}` returns
     `{email, verified, verifiedAt}`.
   * The verification is kept outside the user record:
     `iam:recovery:v1:verified:{userId}` stores `{email, verifiedAt}`. It is
     void as soon as the e-mail differs, so the exact stored-user contract
     stays unchanged.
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
  "tenantId": "user home tenant or empty",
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

`eventId` as `idempotencyKey` makes retries safe. A failed publish is logged
(without the payload) and audited as `notification.publish` with outcome
`error`. The public request still answers 202, so a failure never becomes an
enumeration oracle.

## 5. Configuration

```yaml
iam:
  notifications:
    codeq:
      enabled: false
      endpoint: https://codeq.example.com/v1/codeq/tasks  # https, or http to an in-cluster service with explicit port
      audience: codeq-producer
      tenantId: local-tenant          # tenant that owns the notification queue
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
internal/iam/recovery/   ports (Accounts, Publisher, SessionTerminator, LockoutReset, VerificationStore),
                         service (use cases), redis verification store, http delivery
internal/services/       AccountCodes on userService: issue/consume subject-bound
                         OOB codes and set the password (reuses ResetPassword rules)
internal/app/iam.go      composition
```

## 7. Security properties

* No route reveals whether an account exists. Request endpoints answer 202
  whether or not the account is eligible.
* Codes are single use, expire after 15 minutes, and are bound to the
  account's `tokenVersion`. Any revocation or completed reset invalidates
  them.
* The code travels only inside the URL fragment of the event `actionUrl`.
* A completed reset ends every session and token, but never MFA.
* Rate limits apply per e-mail and per IP to the request routes, and per IP
  to the confirm routes.

## 8. Tests

* **Unit:**
  * anti-enumeration: same status and body for unknown, suspended, SAML and
    eligible accounts;
  * the event carries the code only in the fragment;
  * single use, expiry and `tokenVersion` binding;
  * policy reasons;
  * post-reset effects: sessions, refresh, lockout and the
    `password_changed` event;
  * verification is voided when the e-mail changes.
* **CodeQ adapter**, against an `httptest` server:
  * token claims and signature verified with the JWKS key;
  * request body;
  * timeout, non-202 answers and the idempotency key.
* **App:** routes are mounted only when enabled, and startup is refused
  without CodeQ.
* **e2e**, real binary plus a local CodeQ stub: the whole reset round trip
  and the e-mail verification round trip.
