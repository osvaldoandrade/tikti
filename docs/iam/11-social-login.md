# IAM-11 — Social login: multiple providers, presets, signup policy and account linking

Status: Implemented (extends `iam.oidc.enabled`, default **off**)
Related: IAM-08 (inbound OIDC), IAM-10 (e-mail verification, account recovery), IAM-02 (MFA), IAM-05 (refresh)

## 1. Problem

IAM-08 federates **one** OIDC IdP per tenant. That covers corporate SSO
(Entra ID, Okta), but not "Sign in with Google / Facebook / GitHub":

* a tenant needs several providers side by side;
* Facebook and GitHub are not OpenID Connect. They are OAuth2 plus a
  profile API;
* an existing password account must be able to add a social login **without**
  the takeover risk of silently merging on e-mail;
* SPAs and mobile apps need the session as tokens, not only as a cookie.

Tikti is multi-tenant and B2B: each customer company is a tenant. A tenant's
providers authenticate that company's people. Tenant isolation is the first
invariant: nothing a tenant configures may authenticate anyone into another
tenant.

## 2. Goals

1. **Providers per tenant**, keyed by a `providerId` (`^[a-z][a-z0-9-]{1,31}$`):
   * routes `GET /federation/{tid}/{provider}/login` and `…/callback`;
   * admin routes `GET /v1/admin/tenants/{tid}/identity-providers` and
     `GET|PUT|DELETE …/identity-providers/{provider}`;
   * the IAM-08 configuration is provider `default`. It is reachable only
     through its own routes (`/oidc/{tid}/login|callback`,
     `/v1/admin/tenants/{tid}/oidc/idp`), which keep their contract: a generic
     OIDC IdP, no `preset`, `signup` or `directoryTenant`, the original audit
     actions. `/federation/{tid}/default/…` and
     `/v1/admin/tenants/{tid}/identity-providers/default` answer 404.
   * a non-canonical `{tid}` answers 404 before any lookup.
2. **Presets** pin every endpoint, so an administrator supplies only
   `clientId` and `clientSecret`. No endpoint ever comes from request input.

   | preset | protocol | identity | e-mail trust |
   |---|---|---|---|
   | `google` | OIDC, issuer `https://accounts.google.com` (also accepted without scheme, as Google documents) | `sub` | `email_verified`; `hd` names a Workspace domain |
   | `microsoft` | OIDC, issuer `https://login.microsoftonline.com/{GUID}/v2.0` | `oid` (`sub` is pairwise per app) | asserted by the pinned directory (§2.2.1) |
   | `facebook` | OAuth2 + Graph `GET /me?fields=id,name,email&appsecret_proof=…` (version pinned, currently v25.0) | `id` (app-scoped) | never verified: Graph does not attest it |
   | `github` | OAuth2 + `GET /user`, `GET /user/emails` | `id` | the primary e-mail with `verified: true` |
   | `oidc` | OIDC, administrator-supplied issuer (IAM-08 behaviour) | `sub` | `email_verified` |

   ### 2.2.1 Microsoft

   `directoryTenant` is the directory's GUID or one of its verified domains.
   A domain is resolved at configuration time through its discovery
   document, which names the directory's GUID issuer; the GUID is stored in
   lower case. `common`, `organizations` and `consumers` are refused: their
   issuer varies; the personal-account (MSA) directory
   `9188040d-6c67-4c5b-b112-36a304b66dad` is refused too: anyone can create
   an identity there. Entra emits no `email_verified`. An `email` counts as
   verified when the token's `tid` is the configured directory (which the
   tenant's own administrators control) and the optional claim `xms_edov` is
   not `false`. `preferred_username` and `upn` are never used.

   The generic `oidc` preset (and the IAM-08 provider) refuses consumer
   issuers (`https://accounts.google.com`, the MSA directory): they need
   their preset's rules. The consumer presets accept no extra scopes, so
   "Sign in with …" never asks for more than identity.

   Apple ("Sign in with Apple") needs `form_post` and a JWT client secret. It
   is deferred.
3. **Signup policy** per provider (`signup`):
   * `existing` (the default for `google`, `github`, `facebook`): only
     identities that are linked (§2.4) or were provisioned before;
   * `domains`: e-mails in `allowedDomains`, which must be non-empty. For
     `google` the gate is the Workspace `hd` claim, never the address: a
     consumer Google account can carry a verified corporate address long
     after its owner left. Refused for `github` and `facebook`, whose
     addresses prove nothing about employment;
   * `open`: any identity the provider vouches for. Only for `microsoft` and
     `oidc`, whose directory is the tenant's own; refused for the consumer
     presets, because every signup becomes a `COMPANY_EMPLOYEE` of the tenant
     (open consumer signup needs a role without tenant scopes: backlog).
     `open` together with `allowedDomains` is refused.

   Provisioning a tenant-local principal requires an e-mail the provider
   vouches for (see the table). Records stored before these rules are read
   strictly: `open` with domains reads as `domains`; GitHub, Facebook and
   consumer issuers never pass a domain gate; consumer platforms never sign
   up with `open`.
4. **Account linking**: an identity is never attached to an existing account
   because the e-mail matches. Linking is explicit, re-authenticated and
   confirmed:
   * Only identities that no tenant administers can be linked: `github`,
     `facebook`, and `google` accounts without `hd`. A tenant-controlled IdP
     (`oidc`, `microsoft`, Google Workspace) could otherwise sign in to a
     global account and, through it, reach the account's other tenants.
   * `POST /v1/accounts/identities/link {idToken, password, tenantId, provider, returnTo}`
     → `{authorizationUrl}`. The caller is an active **password** account
     that re-enters its password (the sign-in rate limits and lockout apply,
     plus 10 link starts per account per window), whose current e-mail is
     **verified** (IAM-10) and which is a **member** of the tenant.
     `returnTo` must be on an allowed app origin.
   * The provider callback does not write the link. It redirects to
     `returnTo#link_code=…&provider=…` (single use, 5 min).
   * `POST /v1/accounts/identities/link/confirm {idToken, linkCode}` writes
     `(tenant, subject) → userId` only when the caller is the account that
     started the link, the provider still exists and is linkable, and the
     tenant is active. A link started by one account and completed in
     another person's browser (either direction) is never written.
   * One identity links to at most one account per tenant, whichever provider
     id authenticated it. An identity already provisioned as its own tenant
     principal cannot be linked.
   * The user is notified: `identity.federation_linked` (IAM-10 publisher).
   * `POST /v1/accounts/identities/list {idToken}` and
     `POST /v1/accounts/identities/unlink {idToken, tenantId, provider}`.
   * Links are removed when the provider is removed or switched to another
     IdP (preset, issuer, or Facebook app, whose ids are app-scoped), when
     the account is recovered (IAM-10 password reset, before the new password
     exists), and when the account is found deleted at sign-in. Unlinking
     stops future sign-ins; sessions already issued end with "sign out
     everywhere".
   * A later login with a linked identity signs in **that** account if it is
     still active and a member of the tenant, the provider is linkable, the
     identity is not organization-managed (an `hd` appearing drops the link)
     and the link still exists when the session is issued:
     * `amr = ["fed", preset]`;
     * the session gets a refresh token (IAM-05) and a sid (IAM-04);
     * MFA still applies (§2.6).
5. **Session delivery** is chosen at login (`response=cookie|code`):
   * `cookie` (default) keeps the IAM-08 HttpOnly cookie and redirects.
   * `code` requires an absolute `returnTo` on `iam.oidc.allowedReturnOrigins`
     and the app's PKCE `code_challenge` (S256). It redirects to
     `returnTo#login_code=…`. The code is single use, lives 60 s and is
     redeemed with `POST /v1/accounts/federated/token {loginCode, codeVerifier}`
     → `{idToken, expiresIn, refreshToken?, refreshExpiresIn?}`, or
     `{mfa: {code, mfaPendingCredential | mfaEnrollmentTicket, methods}}` when
     a second factor must complete first (so the MFA continuation is bound
     to the app's verifier too). Only linked password accounts receive
     refresh tokens; federated principals keep IAM-08 semantics.
   * Credentials always travel in the URL **fragment**, never in the query,
     so they stay out of server logs and `Referer` headers; callbacks send
     `Referrer-Policy: no-referrer`.
   * Credentials are delivered only to an allowed app origin, never to a
     path of Tikti's own origin: browsers carry a fragment across redirects
     that have none, and Tikti has routes that redirect to tenant-configured
     IdPs. `allowedReturnOrigins` may not include Tikti's own origin, and
     Tikti's redirects to providers end with an empty fragment. A cookie-mode
     login to a Tikti path that needs MFA answers 401 instead.
6. **MFA**: when the linked account is enrolled in MFA, or MFA is required
   (IAM-02), the callback never issues a session. In cookie mode it redirects
   to the app at `returnTo#mfaPendingCredential=…&methods=…&code=MFA_REQUIRED`,
   finalized with `POST /v1/accounts/mfa/finalize`, or to
   `returnTo#mfaEnrollmentTicket=…&code=MFA_ENROLLMENT_REQUIRED` for an
   administrator who must enrol; in code mode the continuation is inside the
   login code (§2.5). The challenge records the federated first
   factor, so the session's `amr` is `["fed", preset, "mfa", …]`, never
   `pwd`.
7. **Browser binding**: every login sets (or renews) `__Host-tikti_fed`
   (Secure, HttpOnly, SameSite=Lax, 10 min) and binds its state to it. A
   callback that arrives without that cookie (login CSRF: a victim's browser
   opening the attacker's callback URL) is refused. A login must therefore
   start and finish in the same browser, on the `issuerBaseUrl` host. Link
   flows are bound by their confirmation step instead (§2.4).
8. **`returnTo`**: a same-origin path or an absolute URL on an allowed
   origin, at most 2 KiB. Bytes outside printable ASCII, backslashes and
   fragments are refused (browsers strip tab and newline, so
   `/\t/evil.example` would leave the origin; hash-routed apps need a
   path-routed callback page); the redirect uses the re-serialized URL.
9. **Tenant and abuse guards**: a missing or disabled tenant federates
   nobody (404). Login and callback are rate limited per tenant and client
   IP; code redemption and the identity routes per client IP (IPv6 per /64,
   300 per 5 min).
10. **Audit**: `federation.login`, `federation.link`, `federation.unlink`,
    `federation.links_revoked` and `federation.denied` (with a reason), all
    with the tenant. The IAM-08 provider keeps `oidc.login`.

## 3. Storage

```
iam:oidc:v1:idp:{tid}                       provider "default" (IAM-08 key, unchanged)
iam:oidc:v1:idp:{tid}:{provider}            other providers
iam:oidc:v1:idps:{tid}                      SET of provider ids
iam:oidc:v1:link:{tid}:{h(subject)}         HASH {userId, provider, subject} (written by a Lua script)
iam:oidc:v1:links:{userId}                  SET of "{tid}|{provider}|{subject}"
iam:oidc:v1:plinks:{tid}:{provider}         SET of "{userId}|{h(subject)}" (removed atomically with its links)
iam:oidc:v1:pending:{h(linkCode)}           pending link (5 min)
iam:oidc:v1:code:{h(loginCode)}             sealed login code (60 s)
```

Client secrets and login codes are sealed with AES-GCM under separate keys
derived from `iam.oidc.encryptionKey`.

## 4. Architecture

```
internal/iam/oidc/
  domain.go          IdPConfig (+providerId, preset, signup), Identity, LoginState (+binding, link, response), PendingLink
  presets.go         pinned provider endpoints; social and linkable presets
  oauth2_profile.go  OAuth2 code exchange + Facebook/GitHub profile adapters
  provider.go        OIDC discovery/JWKS/id_token (IAM-08), issuer discovery for Entra domains
  service.go         login, callback, linking, login codes, guards
  store.go           Redis adapter
  http.go            delivery, browser binding
internal/iam/mfa/    BeginSignInAfter records the first factor in the challenge
internal/services/   PasswordReauthenticator (step-up before linking)
internal/app/        composition: provisioner, sessions, MFA gate, membership, verification, tenant status, link revocation on recovery
```

## 5. Tests

* **Unit, against fakes that reproduce each provider's contract:**
  * Google: `hd` gate, `email_verified=false`, the scheme-less issuer;
  * Microsoft: discovery by domain → GUID issuer, no `email_verified`,
    `xms_edov=false`, a token of another directory;
  * GitHub: a bad code answered with 200 and an error body, a private
    e-mail, an unverified primary e-mail;
  * Facebook: a bad code answered with 400, a profile without e-mail;
  * login codes: PKCE mandatory, wrong or missing verifier burns the code,
    expiry, sixteen concurrent redeems with exactly one success;
  * link: password step-up, verification, membership, tenant-controlled
    IdPs and Workspace identities refused, confirmation by the starting
    account only (both CSRF directions), single use, expiry, one identity
    per account per tenant;
  * linked login: MFA with the federated first factor, membership removal,
    suspended and deleted accounts, disabled tenants;
  * browser binding, cross-tenant and cross-provider state;
  * provider switch, removal and account recovery revoke links;
  * rate limits; nothing secret in the audit trail;
  * IAM-08: legacy behaviour, open-redirect matrix (tab, CR/LF, `//`, `\`,
    userinfo, look-alike hosts, non-ASCII), the default provider's contract.
* **App (HTTP, real user service, MFA and recovery):** admin authorization,
  a Workspace login delivered as a PKCE-bound code, an IdP error that does
  not consume the state, open redirects refused, a consumer account refused
  by `domains`, the confirmed link round trip with a second account's
  confirmation refused, cookie and MFA logins with their `amr`, forced
  enrolment through the ticket, a former member refused, a password reset
  revoking links, a disabled tenant.
* **e2e** on the real binary: admin configuration, presets and policies,
  the link preconditions, the error paths. The SSRF guard blocks local IdPs
  in the binary, so happy paths against real providers are validated
  manually with Google, GitHub and Microsoft Entra test apps.
