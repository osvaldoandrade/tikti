# 06 codeQ Integration

This document specifies the Tikti requirements that enable codeQ producer and worker authentication. The integration is deterministic, auditable, and compatible with existing codeQ flows that rely on token lookup.

## Authentication method independence

SAML-authenticated users who hold membership in a codeQ-enabled tenant can exchange their idToken for a worker token in the same way as password-authenticated users. The `amr: saml` claim in the idToken does not affect the token exchange or the worker authorization path. The token exchange endpoint validates the idToken, verifies tenant membership, and checks scope entitlements without inspecting the authentication method. This means the entire codeQ integration described below works identically for both authentication methods.

## Producer authentication flow

A codeQ producer authenticates using an idToken obtained from Tikti sign-in (password or SAML). codeQ does not verify the idToken signature directly; it calls Tikti's lookup endpoint. The lookup response must include role information so that codeQ can determine whether admin routes are allowed.

The lookup call uses the API key, and the idToken is supplied in the request body. If the response does not include `role`, codeQ cannot grant admin access.

Request:

```http
POST /v1/accounts/lookup
X-API-Key: API_KEY
Content-Type: application/json

{"idToken":"<idToken>"}
```

Response:

```json
{
  "users": [
    {
      "localId": "uuid",
      "email": "admin@codecompany.com.br",
      "role": "ADMIN",
      "tenantId": "tenant-1",
      "status": "ACTIVE"
    }
  ]
}
```

If the idToken is invalid, Tikti returns 401 and codeQ rejects the request. If the user is suspended, Tikti returns 403 or includes a status that codeQ uses to deny access.

## Worker authentication flow

Workers require RS256 tokens. These tokens are not produced by sign-in. They are produced by a token exchange endpoint that validates a user identity and issues a scoped access token with a specific `aud` and allowed event types.

### Token exchange contract

The token exchange endpoint is used by CLI or automation to obtain a worker token. The caller passes an idToken and specifies the desired `aud`, scope set, and event types. The server validates that the idToken is valid, that the user belongs to the requested tenant, and that requested scopes are a subset of permissions granted to the user and to the client.

Request:

```json
{
  "idToken": "<user-id-token>",
  "audience": "codeq-worker",
  "scopes": ["codeq:claim","codeq:heartbeat","codeq:abandon","codeq:nack","codeq:result","codeq:subscribe"],
  "eventTypes": ["render_video","generate_master"],
  "ttlSeconds": 3600,
  "tenantId": "tenant-1"
}
```

The resulting access-token subject is the authenticated idToken subject and is not caller-selectable.

Response:

```json
{
  "accessToken": "<rs256-jwt>",
  "tokenType": "Bearer",
  "expiresIn": 3600
}
```

### Required claims

The worker token includes the following claims: `iss` set to the Tikti issuer base URL (for example, `https://api.storifly.ai`), `aud` set to `codeq-worker`, `sub` set to the worker id, `tid` set to the tenant id, `scope` as a space-delimited string, `eventTypes` as an array of event type strings, and standard temporal claims `iat`, `exp`, `jti`.

### Validation in codeQ

codeQ validates worker tokens by fetching JWKS and selecting the key by `kid`, verifying the RS256 signature, validating that `iss` equals the configured `WORKER_ISSUER`, validating that `aud` equals the configured `WORKER_AUDIENCE`, validating `exp` and `iat` with clock skew tolerance, validating required `scope` per endpoint, and validating event type membership when claiming tasks. Any validation failure results in 401 or 403.

The codeQ configuration values are:

- `WORKER_ISSUER=https://api.storifly.ai`
- `WORKER_AUDIENCE=codeq-worker`
- `WORKER_JWKS_URL=https://api.storifly.ai/.well-known/jwks.json`

## JWKS requirements

codeQ caches JWKS but must refresh on `kid` miss. Tikti publishes JWKS at a stable path and includes all active public keys. Key rotation must be non-disruptive (see token spec).

## Example: issuing a worker token

The following example illustrates a CLI workflow:

```bash
# 1) User logs in
curl -sS -X POST "https://api.storifly.ai/v1/accounts/signInWithPassword" \
  -H "X-API-Key: API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@codecompany.com.br","password":"mypassword2"}'

# 2) Exchange idToken for worker token
curl -sS -X POST "https://api.storifly.ai/v1/accounts/token/exchange" \
  -H "X-API-Key: API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"idToken":"<idToken>","audience":"codeq-worker","scopes":["codeq:claim"],"eventTypes":["render_video"],"ttlSeconds":3600,"tenantId":"tenant-1"}'
```

## Failure modes

The integration treats token exchange as an authorization boundary. Failure modes are: invalid idToken returns 401; missing tenant membership returns 403; scope requested outside role permissions returns 403; unknown `aud` returns 400; disallowed event types returns 403. These errors are deterministic and are logged with `tenantId` and `sub`.

## OOB email delivery

With `iam.notifications.codeq.enabled` and `iam.accountRecovery.enabled`
(docs/iam/10-account-recovery.md), Tikti publishes identity notification
events (password reset, password changed, e-mail verification) as codeQ tasks:
`POST /v1/codeq/tasks` with a producer token Tikti mints for itself (`aud`
`codeq-producer`, `tid` = the configured queue tenant, no `codeq:publish` or
binding claim) and `idempotencyKey` = the event id. A notification worker
claims the configured command and sends the e-mail. The one-time code appears
only in the fragment of the event `actionUrl`.

Every worker of the queue tenant can read those codes, so the queue tenant must
be dedicated to identity notifications (the mail worker is its only worker);
Tikti refuses the MASTER tenant. The endpoint must be https, or plain http only
to loopback or an in-cluster `*.svc` name. Reset codes have their own type
(`ACCOUNT_RECOVERY`): a `PASSWORD_RESET` code returned by the orchestrator route
below can never reset a password through the recovery routes.

Self-service changes through `/v1/accounts/update` also publish, when the
notifier is configured: `identity.password_changed` to the account and
`identity.email_changed` to the previous address (no link).

With `iam.emailSignIn.deliver` (and `iam.emailSignIn.signInUrl`), e-mail
sign-in codes from `/v1/tenants/{tenantId}/oob/send` are delivered the same
way, as `identity.email_signin.requested` events to the account's own address,
and the route answers `202` without `oobCode`. The lookup, the code and the
publication run in the background on a bounded queue of their own (four
workers, 256 jobs, at most 16 pending per tenant). When the queue or the
tenant's share is full the route answers `429`, whatever the address. The
"was this you?" warnings (`identity.email_changed`, `identity.password_changed`)
use a separate queue, so sign-in traffic cannot delay them; a dropped warning
is logged by type only.

Without delivery, tenant administrators receive no code (`403
OOB_DELIVERY_REQUIRED`). Only a trusted server-side workflow with
provenance-bound platform-admin authority keeps the previous contract: it calls
`POST /v1/tenants/{tenantId}/oob/send` with the API key in `X-API-Key` and a
strict RS256 Bearer, observes `X-Tikti-OOB-Delivery: external-required`, and
then calls the Notifications Service with the returned code. The code-bearing response is
`no-store` compatibility behavior and must never traverse a browser or logs.
