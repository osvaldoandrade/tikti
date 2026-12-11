# IAM-11 — Social login: multiple providers, presets, signup policy and account linking

Status: Implemented (extends `iam.oidc.enabled`, default **off**)
Related: IAM-08 (inbound OIDC), IAM-10 (e-mail verification), IAM-02 (MFA), IAM-05 (refresh)

## 1. Problem

IAM-08 federates **one** OIDC IdP per tenant. That covers corporate SSO
(Entra ID, Okta), but not "Sign in with Google / Facebook / GitHub":

* a tenant needs several providers side by side;
* Facebook and GitHub are not OpenID Connect. They are OAuth2 plus a
  profile API;
* consumer apps need open signup;
* an existing password account must be able to add a social login **without**
  the takeover risk of silently merging on e-mail;
* SPAs and mobile apps need the session as tokens, not only as a cookie.

## 2. Goals

1. **Providers per tenant**, keyed by a `providerId` (`^[a-z][a-z0-9-]{1,31}$`):
   * routes `GET /federation/{tid}/{provider}/login` and `…/callback`;
   * admin routes `GET /v1/admin/tenants/{tid}/identity-providers` and
     `GET|PUT|DELETE …/identity-providers/{provider}`;
   * the IAM-08 configuration is provider `default`. Its routes
     (`/oidc/{tid}/login|callback`, `/v1/admin/tenants/{tid}/oidc/idp`) are
     unchanged.
2. **Presets** pin every endpoint, so an administrator supplies only
   `clientId` and `clientSecret`. No endpoint ever comes from request input.

   | preset | protocol | identity |
   |---|---|---|
   | `google` | OIDC, issuer `https://accounts.google.com` | `sub`, `email`, `email_verified` |
   | `microsoft` | OIDC, issuer `https://login.microsoftonline.com/{directoryTenant}/v2.0` | as OIDC; `directoryTenant` must be a GUID or a verified domain (`common`/`organizations`/`consumers` are rejected: their issuer varies) |
   | `facebook` | OAuth2 + Graph `GET /me?fields=id,name,email` | `id`; Graph only returns confirmed e-mails, so a returned e-mail counts as verified |
   | `github` | OAuth2 + `GET /user`, `GET /user/emails` | `id`; the primary e-mail with `verified: true` |
   | `oidc` | OIDC, administrator-supplied issuer (IAM-08 behaviour) | as OIDC |

   Apple ("Sign in with Apple") needs `form_post` and a JWT client secret. It
   is deferred.
3. **Signup policy** per provider (`signup`):
   * `open`: any verified e-mail;
   * `domains`: e-mails in `allowedDomains`, which must be non-empty. This is
     the IAM-08 default when domains are set;
   * `existing`: only identities that already exist (provisioned by SCIM,
     or linked).

   A verified e-mail is always required.
4. **Account linking**: an identity is never attached to an existing account
   because the e-mail matches. Linking is explicit and authenticated:
   * `POST /v1/accounts/identities/link {idToken, tenantId, provider, returnTo}`
     returns `{authorizationUrl}`. The caller must be an active **password**
     account whose current e-mail is **verified** (IAM-10).
   * The callback binds `(tenant, provider, subject) → userId` when the
     subject is not already linked or provisioned elsewhere. It then
     redirects to `returnTo?linked={provider}`.
   * `POST /v1/accounts/identities/list {idToken}` and
     `POST /v1/accounts/identities/unlink {idToken, tenantId, provider}`.
   * A later login with a linked identity signs in **that** account:
     * `amr = ["fed", provider]`;
     * the session gets a refresh token (IAM-05) and a sid (IAM-04);
     * MFA still applies (§2.6).
5. **Session delivery** is chosen at login (`response=cookie|code`):
   * `cookie` (default) keeps the IAM-08 HttpOnly cookie and redirects.
   * `code` redirects to `returnTo?login_code=…`. The code is single use,
     lives 60 s, and is optionally bound to an app PKCE `code_challenge`
     given at login. The app exchanges it with
     `POST /v1/accounts/federated/token {loginCode, codeVerifier}` →
     `{idToken, refreshToken?, expiresIn}`. Only linked password accounts
     receive refresh tokens, because federated principals keep IAM-08
     semantics.
6. **MFA**: when the linked account is enrolled in MFA, or MFA is required
   (IAM-02), the callback never issues a session. It redirects to
   `returnTo#mfaPendingCredential=…&methods=…`, and the app finalizes with
   `POST /v1/accounts/mfa/finalize`. Social login can therefore never bypass a
   second factor.
7. **Audit**: `federation.login`, `federation.link`, `federation.unlink` and
   `federation.denied` (with a reason), all with the tenant.

## 3. Storage

```
iam:oidc:v1:idp:{tid}                 provider "default" (IAM-08 key, unchanged)
iam:oidc:v1:idp:{tid}:{provider}      other providers
iam:oidc:v1:idps:{tid}                SET of provider ids
iam:oidc:v1:link:{tid}:{provider}:{h(subject)}  userId
iam:oidc:v1:links:{userId}            SET of "{tid}|{provider}|{subject}"
iam:oidc:v1:code:{h(code)}            login code (60 s)
```

## 4. Architecture

```
internal/iam/oidc/
  domain.go          IdPConfig (+providerId, preset, signup), Identity, LoginState (+link, response)
  presets.go         pinned provider endpoints
  oauth2_profile.go  OAuth2 code exchange + Facebook/GitHub profile adapters
  provider.go        OIDC discovery/JWKS/id_token (IAM-08)
  service.go         login, callback, linking, login codes
  store.go           Redis adapter
  http.go            delivery
internal/app/iam.go  composition: provisioner, sessions, MFA gate, verification port
```

## 5. Tests

* **Unit:**
  * presets and provider id validation;
  * the OAuth2 profile adapters against fake Graph and GitHub servers
    (unverified GitHub e-mail refused);
  * signup policies;
  * a link is refused for an unverified e-mail, a non-password account or a
    subject already linked;
  * login codes are single use and enforce PKCE.
* **App (HTTP):**
  * TLS fake Google (OIDC) and fake GitHub (OAuth2): open signup, domain
    denial, the link round trip, a login as the linked password account with a
    refresh token, and the MFA redirect for an enrolled account;
  * the `response=code` exchange.
* **e2e:** admin configuration of each preset on the real binary, the
  legacy routes, the link preconditions and the error paths. The SSRF guard
  blocks local IdPs in the binary, so the happy path runs in the HTTP test.
