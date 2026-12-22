# 04 API Specification

This document specifies the HTTP contract for Tikti. Every endpoint accepts and returns JSON with UTF-8 encoding unless stated otherwise. The base URL varies by environment; this document uses `https://api.storifly.ai`. Path structure does not change between environments.

## Conventions

Request and response bodies use JSON. Time values use RFC 3339 strings unless stated as epoch seconds.

### Error shape

Every error response uses a single object shape:

```json
{
  "error": "human readable message",
  "code": "MACHINE_CODE",
  "details": {"field": "reason"}
}
```

The `error` field is mandatory. Clients that predate the `code` and `details` fields parse only `error`, so the server must always populate it. The `code` and `details` fields are additive; their absence must not break existing parsers.

### Authentication

Protected endpoints accept the service API key only in `X-API-Key` and compare it in constant time. A `key` query parameter is rejected even when the correct header is present, preventing credentials from entering URLs, browser history, proxy telemetry, and access logs.

Administrative endpoints read a strict RS256 access token from `Authorization: Bearer ...` and validate the configured issuer and Code Admin audience. Platform authority requires `code-admin:tenants:admin`, persisted `ADMIN` role, and `tikti_platform_privilege=platform-admin`; tenant-local authority requires an identity read/write scope and exact signed `tid` according to the operation. Raw tokens, HS256 identity tokens, role-only claims, and scope-only platform claims are rejected.

## Identity endpoints

### POST /v1/accounts/signIn

Authenticates a user with email and password. This endpoint is public and does not require an API key.

Request:

```json
{
  "email": "user@company.com",
  "password": "secret",
  "returnSecureToken": true
}
```

Response 200:

```json
{
  "idToken": "<jwt>",
  "email": "user@company.com",
  "localId": "uuid",
  "expiresIn": 3600
}
```

Error cases:

| Status | Condition |
|--------|-----------|
| 401 | Credentials are invalid. |
| 400 | Request body is malformed. |

### POST /v1/accounts/signInWithPassword

Behaves identically to `/signIn` but requires an API key. This endpoint exists to match the Firebase API surface and to enforce API key usage in server-to-server calls.

### POST /v1/admin/identity/directory/users

Creates a global directory user. The caller must supply `X-API-Key` and a provenance-bound platform-admin RS256 access token. The temporary password is request-only, is persisted only as a bcrypt hash, and blocks every normal session/token path until it is changed.

Request:

```json
{
  "email": "new@company.com",
  "temporaryPassword": "OneTimeSecret123"
}
```

Response 201:

```json
{
  "id": "uuid",
  "email": "new@company.com",
  "status": "ACTIVE",
  "authSource": "PASSWORD",
  "passwordChangeRequired": true,
  "createdAt": "2026-01-28T12:00:00Z"
}
```

`email` is normalized and globally unique. No membership, including a
membership in a tenant named `default`, is created.

### POST /v1/accounts/changeTemporaryPassword

Accepts `email`, `temporaryPassword`, and `newPassword`. A successful response
is 204 and invalidates older tokens by incrementing the internal token version.
The route never returns either password or issues a session. A subsequent
normal sign-in is required.

### POST /v1/accounts/lookup

Resolves an idToken to user identity metadata. codeQ producers call this endpoint to validate tokens. The token is provided in the request body.

Request:

```json
{
  "idToken": "<jwt>"
}
```

Response 200:

```json
{
  "users": [
    {
      "localId": "uuid",
      "email": "user@company.com",
      "role": "ADMIN",
      "tenantId": "tenant-1",
      "status": "ACTIVE"
    }
  ]
}
```

The response includes `role` when the user has one. When multi-tenant mode is active, `tenantId` is present. Downstream services use these two fields to enforce admin operations and tenant scoping without issuing further calls.

### POST /v1/accounts/update

Updates email or password (or both) for the authenticated user. The idToken in the payload identifies the caller. Changing either also requires `currentPassword`, the account's current password: an idToken alone does not change the credentials or the address that signs in and recovers the account. The step-up is throttled per client IP and per account (the sign-in rate per minute, and 20 per hour) and locked out with the sign-in policy on a key of its own per account, which only session holders can reach. A wrong password also counts toward the sign-in lockout, but a lockout that others caused by guessing at the address does not block the owner's step-up.

Request:

```json
{
  "idToken": "<jwt>",
  "email": "new@company.com",
  "password": "new-secret",
  "currentPassword": "current-secret"
}
```

Response 200:

```json
{"localId":"uuid","email":"new@company.com"}
```

The new address is normalized (trimmed, lower case). A change of address or password ends every token, session, refresh family and pending code of the account; the client signs in again. With `iam.notifications.codeq` configured, the previous address receives an `identity.email_changed` event and a password change emits `identity.password_changed`. Accounts without a Tikti password (federated principals) keep the address their identity provider asserts: both changes answer 400.

| Status | Condition |
|--------|-----------|
| 403 `REAUTHENTICATION_REQUIRED` | `email` or `password` changes and `currentPassword` is missing. |
| 403 `REAUTHENTICATION_FAILED` | `currentPassword` is wrong. The idToken stays valid: ask for the password again. |
| 401 | The idToken is invalid or no longer current. |
| 429 | The step-up throttle refuses the attempt. |

### POST /v1/accounts/delete

Deletes the authenticated user. The idToken in the request identifies the user, and `currentPassword` confirms the deletion with the same step-up, statuses and throttle as `/v1/accounts/update`.

Request:

```json
{"idToken":"<jwt>","currentPassword":"current-secret"}
```

Response 200: `{"kind":"identitytoolkit#DeleteAccountResponse"}`.

### POST /v1/accounts/sendOobCode

Generates an out-of-band code for password reset or email sign-in. The `requestType` field binds the code to a consumption endpoint. The server persists this type alongside the code and rejects codes presented to the wrong endpoint.

| `requestType` | Consumed by |
|---|---|
| `PASSWORD_RESET` | `/v1/accounts/resetPassword` |
| `EMAIL_SIGNIN` | `/v1/accounts/signInWithOobCode` |

Request:

```json
{
  "requestType": "PASSWORD_RESET",
  "email": "user@company.com"
}
```

Response 200:

```json
{
  "kind": "identitytoolkit#GetOobConfirmationCodeResponse",
  "email": "user@company.com",
  "oobCode": "uuid"
}
```

The code expires after 15 minutes. The code is single-use: after consumption the server deletes it, and subsequent attempts fail with 401.

For `EMAIL_SIGNIN` the server returns 200 regardless of whether the email maps to an account. This prevents account enumeration. Clients must not treat a 200 as proof that an account exists.

Tikti does not currently dispatch email or enqueue a notification job. Returning
`oobCode` is a temporary compatibility contract for a trusted server-side
orchestrator that performs the real delivery. Successful code-bearing responses
set `Cache-Control: no-store`, `Pragma: no-cache`, and
`X-Tikti-OOB-Delivery: external-required`. The code must not be exposed to a
browser, URL, application log, trace, metric, or audit event.

### Social login (IAM-11)

Mounted with `iam.oidc.enabled`; see `docs/iam/11-social-login.md`.

| Route | Purpose |
|---|---|
| `GET /federation/{tid}/{provider}/login?returnTo&response=cookie\|code&code_challenge` | Sets the browser-binding cookie and redirects to the provider. `response=code` needs an absolute `returnTo` on `iam.oidc.allowedReturnOrigins` and an S256 `code_challenge`; invalid input answers `400`, a missing or disabled tenant `404`, a flood `429` |
| `GET /federation/{tid}/{provider}/callback` | Completes the login in the browser that started it. Sets the cookie, or redirects with `#login_code=…`, `#link_code=…&provider=…`, `#mfaPendingCredential=…` or `#mfaEnrollmentTicket=…` (always in the fragment). An `error` from the provider answers `401` without consuming the state |
| `POST /v1/accounts/federated/token` `{loginCode, codeVerifier}` | Redeems a 60 s single-use login code; the verifier is mandatory. Answers the session, or `{mfa:{code, mfaPendingCredential\|mfaEnrollmentTicket, methods}}` |
| `POST /v1/accounts/identities/link` `{idToken, password, tenantId, provider, returnTo}` | Starts linking: the password is re-entered, the e-mail must be verified and the caller a member of the tenant; `returnTo` must be on an allowed app origin; only `github`, `facebook` and consumer `google` identities can be linked |
| `POST /v1/accounts/identities/link/confirm` `{idToken, linkCode}` | Writes the link when the caller started it; `403` otherwise, `409` if the identity belongs to another account |
| `POST /v1/accounts/identities/list` `{idToken}` · `/unlink` `{idToken, tenantId, provider}` | Manages links |
| `GET /v1/admin/tenants/{tid}/identity-providers` · `GET\|PUT\|DELETE …/{provider}` | Admin; PUT `{preset, clientId, clientSecret, signup, allowedDomains, directoryTenant, issuer}`. Social presets default to `signup=existing` and refuse `open`; `domains` is Google Workspace (`hd`) only among them |

The IAM-08 routes (`/oidc/{tid}/…`, `/v1/admin/tenants/{tid}/oidc/idp`) keep
their contract; their logins are now bound to the browser as well, and a
login must start and finish in one browser on the `issuerBaseUrl` host.
Credentials are delivered only to `iam.oidc.allowedReturnOrigins`, which may
not include Tikti's own origin.

### Account recovery (IAM-10)

Mounted only with `iam.accountRecovery.enabled`; see
`docs/iam/10-account-recovery.md`.

| Route | Body | Answer |
|---|---|---|
| `POST /v1/accounts/password-reset/request` | `{email}` | `202 {}` always, in the same time, whether or not the account exists; the link is delivered as an event; `429` per e-mail or IP |
| `POST /v1/accounts/password-reset/confirm` | `{code, newPassword}` | `200 {}`; `400` with `reason` for a policy rejection (the code stays valid); `400` for an invalid code |
| `POST /v1/accounts/email-verification/request` | `{idToken}` | `202 {}`; `403` for federated principals |
| `POST /v1/accounts/email-verification/confirm` | `{code}` | `200 {}` |
| `POST /v1/accounts/email-verification/status` | `{idToken}` | `{email, verified, verifiedAt}` |
| `POST /v1/admin/tenants/{tid}/users/{userId}/password-reset` | — | `202`; requires `code-admin:identity:write` on `tid`; `404` for non-members; `429` after 3 per target or 60 per administrator per 15 min |

Only codes issued by these routes (`ACCOUNT_RECOVERY`) reset a password; a
`PASSWORD_RESET` code from `/v1/tenants/{tid}/oob/send` is refused. A completed
reset invalidates every token, refresh family, session and pending code of the
account, clears its lockout, removes linked identities (IAM-11) and publishes
`identity.password_changed`.

### POST /v1/accounts/signInWithOobCode

Authenticates a user with an out-of-band code generated by `/v1/tenants/{tenantId}/oob/send` using `requestType=EMAIL_SIGNIN`. This enables passwordless sign-in: a user follows a link containing the code and obtains an idToken without entering a password.

The code is one factor. With `iam.mfa.enabled`, an account with a second factor, or one that `requiredForAdmins` forces to enrol, gets the same continuation as a password sign-in (`401 MFA_REQUIRED` with `mfaPendingCredential`, or `403 MFA_ENROLLMENT_REQUIRED`) and no idToken; the session that completes it carries `amr` `email` instead of `pwd` (docs/iam/02-mfa.md). A single-factor e-mail session carries no `amr`, as before.

Request:

```json
{
  "email": "user@company.com",
  "oobCode": "uuid",
  "returnSecureToken": true
}
```

Response 200:

```json
{
  "idToken": "<jwt>",
  "email": "user@company.com",
  "localId": "uuid",
  "expiresIn": 3600
}
```

Error cases:

| Status | Condition |
|--------|-----------|
| 401 | Code is invalid, expired, consumed, bound to a different email, or has a mismatched `requestType`. |
| 400 | Request body is malformed. |

### POST /v1/tenants/{tenantId}/oob/send

Issues an OOB code for a member of the tenant. A code is a credential for the account, so a tenant administrator never receives one.

The route requires the service credential only in `X-API-Key` and a strict RS256 Bearer. A tenant-local caller needs `code-admin:identity:write` with signed `tid` exactly equal to `{tenantId}`; cross-tenant orchestration requires provenance-bound platform-admin authority. Query-string API keys, legacy HS256 tokens and role-only claims are rejected.

- **`EMAIL_SIGNIN` with `iam.emailSignIn.deliver`** (any caller): Tikti sends the sign-in link itself, through `iam.notifications.codeq`, to the account's own address (`identity.email_signin.requested`, code and address in the fragment of `iam.emailSignIn.signInUrl`). The lookup, the code and the message run in the background on a bounded queue of their own. Every response is `202 Accepted` with `X-Tikti-OOB-Delivery: tikti` and no `oobCode`, the same answer and cost for every address. Only an active password account with access to the tenant (canonical effective access, legacy membership or exact legacy company) and no pending forced password change gets a message. An orchestrator must not send its own e-mail for these responses. The sign-in page should ask the user to confirm before redeeming the code, so that mail scanners following the link do not spend it.
- **Volume:** delivered requests are limited to 120 per calling administrator and 600 per tenant every 15 minutes, and each tenant may hold at most 16 pending deliveries. Past those, or when the queue is full, the route answers `429` whatever the address: a link is never dropped silently.
- **Otherwise, a tenant-local caller** gets `403 OOB_DELIVERY_REQUIRED`, for `EMAIL_SIGNIN` and `PASSWORD_RESET` alike.
- **Otherwise, a provenance-bound platform operator** keeps the compatibility contract of the external orchestrator (for example a Cadence workflow): the response carries `oobCode` with `X-Tikti-OOB-Delivery: external-required` and no-cache headers, and the orchestrator delivers it through the Notifications Service. For `EMAIL_SIGNIN`, unknown, inactive or non-member addresses get the same 200 shape with a code that signs nobody in. A `PASSWORD_RESET` code from this route resets nothing (docs/iam/10-account-recovery.md). Migrating an orchestrator: prefer `iam.emailSignIn.deliver` to granting it platform-admin rights.

The server never creates a user record. The per-address throttle counts per tenant, so one tenant cannot spend another tenant's budget for the same account.

Request:

```json
{
  "requestType": "EMAIL_SIGNIN",
  "email": "user@company.com"
}
```

Response 200:

```json
{
  "kind": "tikti#SendOobResponse",
  "email": "user@company.com",
  "requestType": "EMAIL_SIGNIN",
  "expiresIn": 900,
  "oobCode": "uuid"
}
```

Error cases:

| Status | Condition |
|--------|-----------|
| 400 | `tenantId` or request body is invalid. |
| 403 `OOB_DELIVERY_REQUIRED` | A tenant-local caller, without `iam.emailSignIn.deliver` for `EMAIL_SIGNIN`. |
| 404 | Platform caller, `PASSWORD_RESET` and the user does not exist. |
| 429 | A throttle (per tenant and address, per caller, per tenant) refuses the request, or the delivery queue is full. |
| 500 | Server cannot persist the OOB code. |

### POST /v1/accounts/resetPassword

Resets a password using an out-of-band code. The code must have been issued with `requestType=PASSWORD_RESET`.

Request:

```json
{
  "oobCode": "uuid",
  "newPassword": "new-secret"
}
```

Response 200: empty JSON object.

## Administrative user lifecycle

Admin endpoints for user status and token revocation operate on arbitrary users, unlike `delete` which operates on the caller. These endpoints require an admin token.

### POST /v1/accounts/status

Sets user status. Valid values are `ACTIVE`, `INACTIVE`, and `SUSPENDED`. A suspended user cannot sign in and cannot exchange tokens.

Request:

```json
{
  "email": "user@company.com",
  "status": "SUSPENDED"
}
```

Response 200:

```json
{
  "localId": "uuid",
  "email": "user@company.com",
  "status": "SUSPENDED"
}
```

The server logs the actor, the tenant context when applicable, and the status transition.

### POST /v1/accounts/revoke

Revokes tokens for a user by incrementing the stored token version. Tokens carry a `ver` claim; the server rejects tokens whose `ver` does not match the stored version.

Request:

```json
{
  "email": "user@company.com",
  "scope": "global"
}
```

Response 200:

```json
{
  "localId": "uuid",
  "email": "user@company.com",
  "tokenVersion": 4,
  "revokedAt": "2026-01-28T12:00:00Z"
}
```

The implemented model has one `tokenVersion` on the global user record; it has
no independently versioned tenant session. Therefore `scope` may be omitted or
must be `global`, and `tenantId` must be omitted. `scope=tenant`, any non-global
scope, or any non-empty `tenantId` returns 400 before the version is incremented.
Global revocation updates one user record in O(1). Tenant-only revocation requires
a future versioned storage, token-claim, and validation contract.

## Token exchange

### POST /v1/accounts/token/exchange

Exchanges an identity token for an RS256 access token. codeQ workers use this endpoint to obtain tokens carrying scopes and event types.

Request:

```json
{
  "idToken": "<user-id-token>",
  "audience": "codeq-worker",
  "scopes": ["codeq:claim","codeq:heartbeat","codeq:result"],
  "eventTypes": ["render_video"],
  "ttlSeconds": 3600,
  "tenantId": "tenant-1"
}
```

The server verifies the `idToken` using HS256 or RS256 depending on configuration. The access-token subject is always copied from that authenticated identity; callers cannot override it. `tenantId` must have current effective access for the token subject. `audience` must be a registered client identifier. `scopes` must be a subset of the union of effective role permissions and client-allowed scopes. `eventTypes` are required for the audience `codeq-worker`. A name that begins with `cf-` is a reserved platform command (CFP-122) and is refused with 403.

Response 200:

```json
{
  "accessToken": "<rs256-jwt>",
  "tokenType": "Bearer",
  "expiresIn": 3600
}
```

Error cases:

| Status | Condition |
|--------|-----------|
| 401 | idToken is invalid. |
| 403 | Scopes exceed permissions or membership is missing. |
| 400 | Audience is unknown or request body is malformed. |

### POST /v1/workloads/token/exchange

Exchanges a projected Kubernetes ServiceAccount JWT for a tenant-bound RS256
provider token. The route authenticates the workload token itself and therefore
does not accept an API key fallback.

```json
{
  "subjectToken": "<projected-jwt>",
  "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
  "audience": "codeq-producer",
  "scopes": ["codeq:admin"],
  "tenantId": "payments"
}
```

Tikti validates the configured Kubernetes issuer, JWKS signature, audience,
expiry, namespace, ServiceAccount, subject, and a non-revoked explicit binding.
The response echoes the authorization metadata and is never cacheable. Binding
management requires `X-API-Key` and is documented in
`13_workload_identity.md`.

| Status | Condition |
|--------|-----------|
| 400 | Target audience, tenant, or request shape is invalid. |
| 401 | Projected JWT validation failed. |
| 403 | Binding is absent, revoked, cross-tenant, or scope-mismatched. |
| 503 | JWKS, binding storage, or signing is unavailable. |

### POST /v1/workloads/accounts/register

Production-edge alias: `POST /identity/v1/workloads/accounts/register`.

Creates or idempotently replays a password account and its one exact tenant
membership for a configured BFF workload. This endpoint never accepts an API
key or browser identity token. `Authorization` must contain exactly one Bearer
credential holding the caller's projected Kubernetes ServiceAccount JWT.

```json
{
  "email": "reader@example.com",
  "password": "a-long-user-password"
}
```

Tenant, role, audience, scopes and lifetime come exclusively from the
server-side workload client configuration. A new account returns `201`; a
safe replay with the same active account and matching password returns `200`.
Both responses carry `Cache-Control: no-store` and
`X-Tikti-Contract: workload-account-bff-v1`.

```json
{
  "localId": "<uuid>",
  "email": "reader@example.com",
  "tenantId": "bereia",
  "role": "bereia-user",
  "createdAt": "2026-08-25T12:00:00Z"
}
```

### POST /v1/workloads/accounts/session

Production-edge alias: `POST /identity/v1/workloads/accounts/session`.

Authenticates a password account only after authenticating and authorizing the
configured BFF workload. Tikti verifies the account's effective roles in the
exact tenant and exchanges the identity for only the scopes configured for
those roles. Without additional roles, the base-role contract is unchanged.

The request shape and workload Bearer credential are identical to registration.
The returned access token is for the BFF, not browser JavaScript; the BFF must
store it only in its bounded server-side/HttpOnly session contract.

```json
{
  "accessToken": "<rs256-jwt>",
  "tokenType": "Bearer",
  "localId": "<uuid>",
  "email": "reader@example.com",
  "expiresIn": 900
}
```

Both exact path forms use the same controller and authorization contract. The
account endpoints reject unknown JSON fields, multiple or malformed
Authorization headers, bodies above 8 KiB and projected tokens above 16 KiB.
Responses never expose storage or token-validation detail.

| Status | Condition |
|--------|-----------|
| 400 | Credentials or request shape is invalid. |
| 401 | Projected JWT or password authentication failed. |
| 403 | Workload subject or exact tenant membership is not authorized. |
| 409 | Registration conflicts with an existing account or membership. |
| 413 | Request body exceeds the bounded size. |
| 503 | Identity storage, membership write, or token issuance is unavailable. |

A client configured with `refreshTokens: true` also receives a rotating
refresh token bound to that client (docs/iam/05-refresh-tokens.md). Every
other client keeps the exact five-field response above.

```json
{
  "accessToken": "<rs256-jwt>",
  "tokenType": "Bearer",
  "localId": "<uuid>",
  "email": "reader@example.com",
  "expiresIn": 900,
  "refreshToken": "rtb_<family>.<secret>",
  "refreshExpiresIn": 604800
}
```

`refreshExpiresIn` counts seconds until the family's idle expiry, which slides
on every refresh up to the absolute lifetime. The BFF keeps the refresh token
only in its own HttpOnly cookie or server-side session and never logs it.

### POST /v1/workloads/accounts/session/refresh

Production-edge alias: `POST /identity/v1/workloads/accounts/session/refresh`.

Renews a session without the password. Only a client configured with
`refreshTokens: true` may call it, with the same projected-token Bearer as the
other broker endpoints. The body holds exactly the refresh token:

```json
{ "refreshToken": "rtb_<family>.<secret>" }
```

Tikti rotates the token (the presented one stops working), re-validates the
user (active, same token version, no forced password change, live session),
re-reads the user's effective tenant roles and exchanges a new idToken for
the client's audience, scopes and lifetime. The rotation is stored only after
the access token exists, so a failed exchange never consumes the token the BFF
still holds. The response has the shape of an opted-in session.

A family is bound to the client that started it: another broker client, or
the public `/v1/accounts/token/refresh`, cannot rotate it.

| Status | `error` | Condition |
|--------|---------|-----------|
| 400 | `invalid account request` | Request shape or refresh token is invalid. |
| 401 | `invalid_grant` | The refresh token is unknown, expired, revoked, reused or bound elsewhere. |
| 401 | `authentication failed` | The projected JWT failed. |
| 403 | `refresh_not_enabled` | The client did not opt into refresh tokens. |
| 403 | `access_denied` | The user no longer holds a tenant role; the family is revoked. |
| 409 | `concurrent_refresh` | The family is alive but moved on: a parallel rotation within 10 seconds that the replica cannot answer with the stored successor, or a repeat of the previous token overtaken by a later rotation. Retry with the newest token. |
| 413 | `request too large` | Request body exceeds the bounded size. |
| 503 | `workload account service unavailable` | Storage or token issuance is unavailable. The token is usually not consumed; when the rotation was stored before the failure, presenting the same token again within 60 seconds recovers the successor, so retry promptly. |

A BFF must end the browser session only on the coded `401`/`403` answers,
never on another answer with the same status.

Within 60 seconds of a rotation, presenting the previous token again returns
the same successor with fresh credentials (a lost response is recoverable).
Presenting any older token, or the previous one later, is reuse: Tikti
revokes the whole family and its session (OAuth 2.0 Security BCP §4.14).

### POST /v1/workloads/accounts/session/revoke

Production-edge alias: `POST /identity/v1/workloads/accounts/session/revoke`.

Ends the client's family on logout. The body is the same as refresh. Like
RFC 7009, a token that is unknown, expired, already revoked or bound to
another client is accepted without effect; the response is `204` either way.

| Status | Condition |
|--------|-----------|
| 204 | The family is gone, or never belonged to this client. |
| 400 | Request shape is invalid. |
| 401 | Projected JWT validation failed. |
| 503 | Refresh storage is unavailable. |

## JWKS

### GET /.well-known/jwks.json

Returns the RS256 public keys used to verify access tokens.

Response 200:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "tikti-2026-01",
      "use": "sig",
      "alg": "RS256",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

The response includes all active public keys. The server sets cache headers so that relying parties do not fetch the key set on every request.

## SAML 2.0 federation endpoints

Tikti acts as a SAML 2.0 Service Provider. The SAML endpoints live outside the `/v1/` prefix because they follow the SAML HTTP binding specifications rather than the JSON API conventions used by the identity endpoints. These endpoints handle browser redirects and form posts; only `/saml/metadata` and `/saml/discover` return machine-readable responses directly.

### Tenant IdP administration

`GET`, `PUT`, and `DELETE /v1/admin/tenants/:tenantId/saml/idp` are the
server-to-server management surface used by Code Admin API. They require a
non-empty `X-API-Key` header plus a strict RS256 Bearer for the configured
issuer and Code Admin audience; query-string credentials and legacy HS256
tokens are not accepted. Tenant-local GET accepts `code-admin:identity:read`
or `code-admin:identity:write`, PUT/DELETE require
`code-admin:identity:write`, and signed `tid` must exactly match the path.
Cross-tenant access requires provenance-bound platform-admin authority.

`PUT` accepts exactly one of `metadataUrl` or `metadataXml` plus an
`attributeMap`. URL ingestion requires public HTTPS, rejects redirects and
private network destinations, and limits the response to 1 MiB. Tikti parses
and validates the entire document before replacing the tenant's current
record. Responses contain certificate counts but never certificate bodies or
inline XML. `DELETE` removes the tenant record and returns 204.

### GET /saml/metadata

Returns the SP EntityDescriptor as XML. No authentication is required.

The document contains the entity ID (`{issuerBaseUrl}/saml`), the Assertion Consumer Service URL (`{issuerBaseUrl}/saml/acs`), the Single Logout URL (`{issuerBaseUrl}/saml/slo`), and the SP signing certificate.

Response content-type: `application/samlmetadata+xml`.

Response 200: XML EntityDescriptor conforming to SAML 2.0 Metadata (OASIS saml-metadata-2.0-os).

Error cases:

| Status | Condition |
|--------|-----------|
| 500 | SP signing certificate cannot be loaded. |

### GET /saml/login/:tid

Initiates SP-initiated SSO for the tenant identified by `:tid`. The server loads the tenant IdP metadata from Redis at key `saml:idp:{tid}`, builds an AuthnRequest signed with RSA-SHA256 using HTTP-Redirect binding, stores the request ID in Redis at key `saml:req:{id}` with a 300-second TTL, and returns a 302 redirect to the IdP SSO URL.

Query parameters:

| Parameter | Required | Description |
|-----------|----------|-------------|
| `RelayState` | No | URL to redirect the browser to after authentication completes. |

Response 302 with the following query parameters appended to the IdP SSO URL:

| Parameter | Value |
|-----------|-------|
| `SAMLRequest` | Deflated, base64-encoded AuthnRequest XML. |
| `RelayState` | Passed through from the request, or a server default. |
| `SigAlg` | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` |
| `Signature` | RSA-SHA256 signature over the query string. |

Error cases:

| Status | Condition |
|--------|-----------|
| 404 | No IdP metadata exists in Redis for the given tenant. |
| 500 | AuthnRequest signing fails. |

### POST /saml/acs

Assertion Consumer Service. Receives the SAML Response via HTTP-POST binding. The browser submits this request as a form post generated by the IdP.

Form parameters:

| Parameter | Description |
|-----------|-------------|
| `SAMLResponse` | Base64-encoded SAML Response XML. |
| `RelayState` | URL passed through from the login request. |

The server validates the assertion in 10 steps, in order:

1. InResponseTo matches a request ID stored in Redis (`saml:req:{id}`).
2. Destination matches the ACS URL (`{issuerBaseUrl}/saml/acs`).
3. Status code is `urn:oasis:names:tc:SAML:2.0:status:Success`.
4. Response XML signature is verified against the IdP signing certificate.
5. If the assertion is encrypted, the server decrypts it with the SP private key.
6. Assertion XML signature is verified against the IdP signing certificate.
7. Issuer matches the IdP entity ID stored for the tenant.
8. Audience restriction includes the SP entity ID.
9. Time bounds (NotBefore, NotOnOrAfter) are checked with a 120-second clock skew tolerance.
10. SubjectConfirmationData is validated (Recipient, NotOnOrAfter, InResponseTo).

On success the server:

- Deletes the request ID from Redis (`saml:req:{id}`).
- Records the assertion ID for replay protection (`saml:seen:{AssertionID}`, TTL 3600 seconds).
- Provisions the user via JIT if the user does not yet exist in the tenant.
- Stores the session index in Redis for Single Logout.
- Issues an HS256 idToken with the `amr` claim set to `saml`.
- Returns 302 to the RelayState URL with the idToken in a `Set-Cookie` header.

Error cases:

| Status | Condition |
|--------|-----------|
| 400 | `SAMLResponse` is missing or cannot be decoded. |
| 401 | Any of the 10 validation steps fails. |
| 403 | Assertion ID has been seen before (replay). |
| 500 | idToken signing fails. |

### GET /saml/logout/:tid

Initiates SP-initiated Single Logout for the tenant identified by `:tid`. The server builds a LogoutRequest signed with RSA-SHA256 and redirects the browser to the IdP SLO URL.

Response 302 to the IdP SLO URL with a signed LogoutRequest in query parameters.

Error cases:

| Status | Condition |
|--------|-----------|
| 404 | No IdP metadata exists for the given tenant. |
| 500 | LogoutRequest signing fails. |

### GET|POST /saml/slo

Handles IdP-initiated logout. GET receives a LogoutRequest from the IdP. POST receives a LogoutResponse after an SP-initiated logout round-trip. In both cases the server validates the signature, clears the session index from Redis, and returns a response to the IdP.

For GET (LogoutRequest): the server parses the request, terminates the session, and responds with a signed LogoutResponse via redirect.

For POST (LogoutResponse): the server validates the response status and clears local session state.

Error cases:

| Status | Condition |
|--------|-----------|
| 400 | SLO message cannot be parsed. |
| 401 | Signature validation fails. |

### GET /saml/discover

Email-domain discovery. Given an email address, returns the tenant ID whose IdP is configured for that email domain. Login hint flows use this endpoint to route users to the correct IdP without requiring them to select a tenant.

Query parameters:

| Parameter | Required | Description |
|-----------|----------|-------------|
| `email` | Yes | Email address to look up. |

Response 200:

```json
{
  "tenantId": "tenant-1",
  "idpEntityId": "https://idp.example.com/saml"
}
```

Error cases:

| Status | Condition |
|--------|-----------|
| 400 | `email` parameter is missing or malformed. |
| 404 | No tenant is configured for the email domain. |

## Tenant management (admin)

These endpoints support explicit-target multi-tenant operations. They require
the API key in `X-API-Key` and an RS256 access token with the documented scope,
role, and issuance provenance.

### PUT /v1/admin/identity/tenants/{tenantId}

Creates a tenant without overwrite. `tenantId` and `slug` must be identical
1–63 byte canonical DNS labels (lowercase ASCII letters, digits, or internal
hyphens, beginning and ending alphanumeric). `name` is trimmed to 1–128 Unicode
characters; the 4096-byte JSON body accepts exactly one `name` and one `slug`.

Request:

```json
{
  "name": "Code Company",
  "slug": "codecompany"
}
```

Creation returns `201`; an identical replay returns `200` with the stored
`createdAt` and current status. Different metadata returns `409` without any
overwrite.

Response:

```json
{
  "id": "tenant-1",
  "name": "Code Company",
  "slug": "codecompany",
  "status": "ACTIVE",
  "createdAt": "2026-01-28T12:00:00Z"
}
```

```http
PUT /v1/admin/identity/tenants/bereia
X-API-Key: API_KEY
Authorization: Bearer PLATFORM_ADMIN_ACCESS_TOKEN
Content-Type: application/json

{"name":"Bereia","slug":"bereia"}
```

Malformed, duplicate, case-variant, unknown, or invalid fields
return `400`; over 4096 bytes returns `413`; missing or non-JSON `Content-Type`
returns `415`.

The access token must be RS256-signed and contain a non-empty subject, the
`code-admin:tenants:admin` scope, the persisted `ADMIN` role, and
`tikti_platform_privilege=platform-admin`. The service API key is accepted only
in the `X-API-Key` header.

### GET /v1/admin/identity/tenants/{tenantId}

Returns tenant metadata. Requires ADMIN or TENANT_ADMIN for the tenant.

Tenant lifecycle additions:

- `DELETE /v1/admin/identity/tenants/{tenantId}` requires current, provenance-bound
  platform administration and the private service credential. It accepts no
  body/query, returns 204 idempotently, and refuses MASTER. The retained registry
  document becomes DISABLED with an internal retirement timestamp. Current token
  validation, new sessions and discovery deny it; its ID remains reserved.
  No runtime resource or user data is deleted. Installation bootstrap skips
  legacy account-broker setup only on exact proof of a retirement tombstone;
  missing or unreadable tenant state still fails closed.
- `GET /v1/admin/identity/tenants/{tenantId}/creator-access` returns only the exact
  target, current subject and PLATFORM/MEMBERSHIP mode. A federated MASTER
  platform administrator reuses existing token-exchange authority rather than
  receiving a foreign SAML membership. All other SAML isolation remains intact.

These routes are additive. Promote Tikti before the API consumer; an older
issuer cannot satisfy creator/removal proof. Rollback retains tombstones and
DISABLED status, never resurrects IDs or removes runtime data. An older inventory
may show the disabled entry; its authority still fails closed.

### GET /v1/admin/identity/tenant-inventory

Lists the tenant directory for global administrators. The response contains
tenant identity, slug, lifecycle status, and creation time without credentials
or authentication secrets.

All Identity V2 reads accept the API key only in `X-API-Key`; a `key` query
parameter is rejected even when the correct header is present. The inventory
projects `local-tenant` as the unique `MASTER` named `Code Foundry`, first in
the result, followed by alphabetically ordered `WORKLOAD` tenants.

Query parameters:

- `pageSize`: optional, from 1 to 200; defaults to 50.
- `pageToken`: optional opaque cursor returned by the previous page.

Response 200:

```json
{
  "tenants": [
    {
      "id": "tenant-1",
      "name": "Code Company",
      "slug": "codecompany",
      "status": "ACTIVE",
      "createdAt": "2026-01-28T12:00:00Z"
    }
  ],
  "nextPageToken": ""
}
```

## Identity directory and access contract (internal admin)

Canonical administration lives under `/v1/admin/identity`. User and group
collections are bounded to 200 items per page and use opaque query-bound
cursors. Directory responses never contain password material, token versions,
or external federation subjects. Workload administrators may search only the
identities already authorized in their signed tenant; an exact normalized email
is the sole exception used to resolve an external user before granting access.

Direct and group assignments use
`/v1/admin/identity/tenants/{tenantId}/access-assignments/...`. PUT is
idempotent; changes and deletes compare the quoted monotonic `ETag` supplied in
`If-Match`. Effective access is the sorted union of direct and active-group
roles with explicit `DIRECT` or `GROUP` provenance. The old membership HTTP
routes are removed.

At startup Tikti indexes legacy users and projects legacy memberships into
direct assignments before accepting traffic. The migration is bounded and
restart-safe: an incomplete run resumes, while its completion marker freezes
legacy input so edits and revocations in V2 are never overwritten or
resurrected. `identityGroupsV1` gates group mutations only and defaults off;
disabling it is a data-preserving rollback.

## Client management (admin)

### POST /v1/admin/tenants/{tenantId}/clients

Creates a client for token exchange. The response includes the generated client secret. The secret is returned once; subsequent reads do not expose it.

Request:

```json
{
  "clientId": "codeq-worker",
  "type": "SERVICE",
  "allowedGrantTypes": ["token_exchange"],
  "defaultScopes": ["codeq:claim","codeq:result"]
}
```

## Role management (admin)
`PUT /v1/admin/tenants/{tenantId}/roles/{roleName}` creates an immutable tenant role from the exact body `{"permissions":[...]}`; it requires `X-API-Key` plus an RS256 bearer with provenance-bound `code-admin:tenants:admin`, or `code-admin:identity:write` with matching `tid`, and accepts 1–500 unique scope strings of 1–128 characters (`[A-Za-z0-9._:/*-]`). Create returns 201, an identical replay 200, and a conflicting definition 409.

`GET /v1/admin/tenants/{tenantId}/roles/{roleName}` and `GET /v1/admin/tenants/{tenantId}/roles` require `X-API-Key` in the header and a strict RS256 bearer with a non-empty `sub`. Provenance-bound `code-admin:tenants:admin` may read any target tenant; otherwise the bearer needs `code-admin:identity:read` or `code-admin:identity:write` and an exact matching `tid`. Tenant IDs use the 1–63 character lowercase DNS-label grammar and role names use the published 1–128 character role grammar. Exact lookup returns 200 or `404 {"error":"role not found"}`; list returns at most 500 roles in a 200 JSON array sorted by role name. Both reads fail closed with 500 when a stored Redis value is empty or malformed, its hash field differs from the embedded role name, or tenant ownership, permission count, or permission grammar violate the immutable role contract. Read audit records contain only bounded actor, target tenant, role, request ID, and outcome metadata, never permissions, credentials, or the API key. Query-string API keys are rejected.

## Identity V2 cutover

The removed `/v1/tenants`, `/v1/tenants/{tenantId}/users`,
`/v1/tenants/{tenantId}/roles`, and `/v1/tenants/{tenantId}/clients` admin
aliases are intentionally not retained. Consumers must use the canonical
explicit-target endpoints above. This cutover changes only the HTTP surface;
stored identities, memberships, roles, clients, and SAML configuration are not
deleted.

## Administrative account deletion

`DELETE /v1/admin/identity/directory/users/{userId}` is distinct from tenant
assignment deletion and legacy credential-authenticated self-deletion. It
requires a current provenance-bound platform administrator and the private
service API key. Self-deletion is denied. No body/query is allowed, and an exact
quoted positive `If-Match` is mandatory (`*`, weak/list/zero/missing values are
400). `DirectoryUser.version` is the additive public `Revision + 1` projection
in user/list/access responses. Exact UID reads include federated users without
linking email ownership; the existing global collection remains index-bound.

The operation returns 204 for deleted/already absent, 412 when the present user's
version changed, 403 for insufficient/self/current-changed authority, 401 for
invalid key/bearer, and 500 for invariant/storage/retry failure. Deletion cleans
owned identity access atomically, preserving other subjects, tenant/group
resources, workload data and audit. The external SAML account remains. The exact
OpenAPI operation and schema are in `docs/openapi/identity-user-deletion.yaml`.

Sign-in/password-reset OOB credentials now bind immutable UID and tokenVersion.
Their public wire format and 900-second lifetime are unchanged. Unbound codes
issued before this release are rejected; request a new code. Email reuse cannot
redirect an old credential to a replacement account. See ADR 0009 (credential guards), ADR 0010 and the
administrative-user-deletion runbook for rollout and binary rollback limits.
