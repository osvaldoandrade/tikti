# IAM-08 — OIDC federation (inbound), discovery and token introspection

Status: Implemented (flags `iam.oidc.enabled` and `iam.introspection.enabled`,
both default **off**)
Extended by: IAM-11 (`11-social-login.md`) — several providers per tenant, social presets, account linking. IAM-11 also binds every IAM-08 login to the browser that started it (`__Host-tikti_fed`) and hardens `returnTo`.
Related: `docs/12_saml_federation_hld.md` (OIDC was "v2 roadmap"), IAM-00, IAM-04

## 1. Problem

1. SAML is the only inbound federation. Many customers' IdPs (Google
   Workspace, Entra ID, Okta) are configured with OIDC first, and some
   (consumer-grade Google Workspace tiers) only offer OIDC.
2. Resource servers can verify Tikti tokens offline with the JWKS, but they
   cannot learn about **revocation** (suspension, tokenVersion, session or
   tenant revocation, revoked partner keys) before expiry.
3. Tikti publishes no OIDC discovery document for its own issuer, so standard
   libraries cannot auto-configure.

## 2. Goals

* **Inbound OIDC per tenant**: Authorization Code + PKCE (S256), `state` and
  `nonce` single-use, ID token verified (RS256 signature via the IdP JWKS,
  `iss`, `aud`, `exp`/`iat` with skew, `nonce`, `email_verified`, allowed
  e-mail domains). The user becomes the same kind of tenant-local federated
  principal SAML creates (subject namespaced `oidc|<issuer>|<sub>`), and the
  session is delivered exactly like SAML (HttpOnly cookie + redirect).
* **Discovery**: `GET /.well-known/openid-configuration`.
* **Introspection (RFC 7662)**: `POST /v1/oauth2/introspect`.

Non-goals: Tikti as a full OIDC provider (authorization endpoint for third
parties), userinfo, dynamic client registration, ES256/EdDSA IdP keys (v2).

## 3. Inbound OIDC

```
GET  /oidc/{tenantId}/login?returnTo=/dashboard
  → 302 {authorization_endpoint}?response_type=code&client_id&redirect_uri
         &scope=openid email profile&state&nonce&code_challenge(S256)
GET  /oidc/{tenantId}/callback?code&state
  → state consumed (single use, 10 min, bound to tenant)
  → token request (client_secret_post) → id_token verified
  → UpsertFromSAML(tenant, "oidc|iss|sub", email, …) → idToken (amr=["fed","oidc"])
  → Set-Cookie {cookieName}=idToken (HttpOnly, Secure, SameSite=Lax) ; 302 returnTo
```

Per-tenant IdP configuration (admin API, identity:write):

```
PUT    /v1/admin/tenants/{tid}/oidc/idp  {issuer, clientId, clientSecret,
                                           allowedDomains[], scopes[]}
GET    /v1/admin/tenants/{tid}/oidc/idp  (secret never returned)
DELETE /v1/admin/tenants/{tid}/oidc/idp
```

* The client secret is sealed with AES-256-GCM (`iam.oidc.encryptionKey`), the
  tenant id as associated data.
* Discovery and JWKS are fetched with an **SSRF-safe client**: HTTPS only,
  every resolved address must be public (no loopback, private, link-local,
  CGNAT, multicast), redirects refused, 1 MiB body cap, 5 s timeout.
  Metadata is cached for 1 h; an unknown `kid` triggers at most one JWKS
  refresh per minute.
* `returnTo` must be a relative path (`/…`, not `//…`) or an origin listed in
  `iam.oidc.allowedReturnOrigins`.

## 4. Discovery document

```json
{"issuer": "<issuerBaseUrl>",
 "jwks_uri": "<issuerBaseUrl>/v1/.well-known/jwks.json",
 "token_endpoint": "<issuerBaseUrl>/v1/oauth2/token",          // when apiKeys enabled
 "introspection_endpoint": "<issuerBaseUrl>/v1/oauth2/introspect", // when enabled
 "grant_types_supported": ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
 "token_endpoint_auth_methods_supported": ["client_secret_basic","client_secret_post"],
 "id_token_signing_alg_values_supported": ["RS256"],
 "subject_types_supported": ["public"],
 "response_types_supported": ["code"],
 "claims_supported": ["sub","tid","scope","sid","amr","email","roles"]}
```

## 5. Introspection

* Caller authentication: a registered **tenant client** (resource server)
  with HTTP Basic or form `client_id=<clientId>@<tenantId>` and its client
  secret (bcrypt verifier already stored by the client registry).
* A resource server may only introspect tokens whose `aud` is its own client
  id; anything else is reported `{"active": false}` (RFC 7662 §4 — prevents
  token scanning).
* User tokens go through `ValidateAccessToken` (status, tokenVersion, `sid`,
  `tver`, current authority). Partner tokens (`sub=apikey:…`) are verified by
  signature and the partner key must still be usable.
* Response: `{"active": true, "sub", "aud", "tid", "scope", "client_id",
  "token_type": "access_token", "exp", "iat", "iss", "sid"}` or
  `{"active": false}`; `Cache-Control: no-store`. Rate limited per client.

## 6. Architecture

```
internal/iam/oidc/          inbound federation
  domain.go  safehttp.go  provider.go (metadata, JWKS, id_token verify)
  store.go (IdP configs + login state)  service.go  http.go
internal/iam/introspect/    discovery + RFC 7662
  service.go  http.go
```

Ports keep both packages independent of `services`: `PrincipalProvisioner`,
`SessionIssuer`, `ClientAuthenticator`, `TokenValidator`, `PartnerKeyStatus`.

## 7. Configuration

```yaml
iam:
  oidc:
    enabled: false
    encryptionKeyFile: /etc/tikti/oidc.key
    cookieName: tikti_idt
    cookieDomain: ""
    allowedReturnOrigins: []
    clockSkewSeconds: 120
  introspection:
    enabled: false
```

## 8. Test plan

* SSRF client rejects loopback/private targets and redirects.
* Provider: discovery + JWKS from a fake IdP; id_token verification matrix
  (bad signature, wrong aud/iss, expired, nonce mismatch, unverified e-mail,
  domain not allowed, unknown kid refresh).
* Flow: login redirect carries PKCE S256/state/nonce; callback with replayed
  or foreign-tenant state fails; success provisions the principal, sets the
  cookie and redirects; open-redirect `returnTo` rejected.
* Introspection: client authentication, audience restriction, revoked user
  token inactive, revoked partner key inactive, discovery document.
