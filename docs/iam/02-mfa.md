# IAM-02 — Multi-factor authentication (TOTP, WebAuthn/passkeys, recovery codes)

Status: Implemented (feature flag `iam.mfa.enabled`, default **off**)
Related: IAM-01 (amr claims), IAM-03 (audit)

## 1. Problem

Password sign-in (`/v1/accounts/signIn`, `/v1/accounts/signInWithPassword`) is
single-factor. Password administrators are authorities for platform paths
(`tenant_scoped_token.go`, `managed_logs_platform_read.go`), so one phished or
stuffed password yields administrative access. SAML users inherit MFA from
their IdP; password users have no second factor at all.

## 2. Goals / non-goals

Goals

1. Users enrol a TOTP authenticator (RFC 6238) and receive one-time recovery
   codes.
2. After a correct password, enrolled users must present a second factor
   before any idToken is issued.
3. Policy `requiredForAdmins`: password `ADMIN` users who are not enrolled are
   forced through enrolment at their next sign-in (no lock-out, no idToken
   without MFA).
4. **WebAuthn / passkeys** (phishing-resistant, W3C WebAuthn Level 3) as a
   second factor next to TOTP: users register one or more authenticators
   (security keys, platform passkeys) and answer an assertion at sign-in.
5. Issued idTokens carry RFC 8176 `amr` (`pwd`, `otp`, `mfa`), which the
   existing exchange already propagates to access tokens.

Non-goals (this PR)

* SMS/e-mail OTP as a second factor (phishable and SIM-swappable;
  intentionally excluded).
* MFA for SAML (the IdP owns SAML MFA).

An OOB e-mail sign-in code is a first factor: `signInWithOobCode` applies the
same gate as a password sign-in, and the session that completes the challenge
carries `email` in place of `pwd` in its `amr` (`["email","mfa","otp"]` after
TOTP). `AuthenticationMethodListsAfter(["email"])` returns those lists: the
code-admin CLI accepts them with session binding, as it accepts single-factor
e-mail sessions, while `AuthenticationMethodLists` stays password-only.

## 3. Flows

### 3.1 Sign-in with MFA

```
POST /v1/accounts/signIn {email,password}
  password ok, user enrolled →
  401 {"code":"MFA_REQUIRED","mfaPendingCredential":"<opaque>","methods":["totp","recovery_code"]}

POST /v1/accounts/mfa/finalize {mfaPendingCredential, method, code}
  → 200 SignInResp (idToken amr=["mfa","otp","pwd"])
```

### 3.2 Forced enrolment (policy)

```
POST /v1/accounts/signIn  (ADMIN, password ok, not enrolled, requiredForAdmins)
  → 403 {"code":"MFA_ENROLLMENT_REQUIRED","mfaEnrollmentTicket":"<opaque>"}
POST /v1/accounts/mfa/totp/enroll   {mfaEnrollmentTicket}
POST /v1/accounts/mfa/totp/activate {mfaEnrollmentTicket, code}
  → 200 {recoveryCodes:[…], session: SignInResp}
```

### 3.3 Self-service (signed-in user, `idToken`)

| Route | Purpose |
|---|---|
| `POST /v1/accounts/mfa/status` | enrolment state |
| `POST /v1/accounts/mfa/totp/enroll` | start enrolment (secret + `otpauth://` URI) |
| `POST /v1/accounts/mfa/totp/activate` | confirm with first code → recovery codes |
| `POST /v1/accounts/mfa/recovery-codes/regenerate` | requires a current TOTP code |
| `POST /v1/accounts/mfa/disable` | requires a current TOTP or recovery code; refused for admins under `requiredForAdmins` |

Administrative reset (lost device): `POST /v1/admin/identity/users/{userId}/mfa/reset`
(installation API key + current admin bearer + platform provenance). The reset
also bumps the user's `tokenVersion`, ending every session.

### 3.4 WebAuthn ceremonies (IAM-02b)

```
POST /v1/accounts/mfa/webauthn/register/begin   {idToken | mfaEnrollmentTicket}
  → {registrationId, options: PublicKeyCredentialCreationOptions}
POST /v1/accounts/mfa/webauthn/register/finish  {idToken | mfaEnrollmentTicket,
       registrationId, name, credential: <navigator.credentials.create() JSON>}
  → {recoveryCodes? (first factor only), session? (ticket flow)}
POST /v1/accounts/mfa/webauthn/assert/begin     {mfaPendingCredential}
  → {options: PublicKeyCredentialRequestOptions}
POST /v1/accounts/mfa/finalize {mfaPendingCredential, method:"webauthn",
       credential: <navigator.credentials.get() JSON>}
  → SignInResp (amr = ["hwk","mfa","pwd"])
POST /v1/accounts/mfa/webauthn/remove {idToken, credentialId, method, code}
```

* **RP-ID/origin contract** (the Console agreement): `iam.mfa.webauthn.rpId`
  (registrable domain, e.g. `example.com`) and the exact `origins` allowed
  (`https://console.example.com`; `http://localhost` only for development).
  Assertions from any other origin or RP-ID hash are rejected by the library.
* Ceremony `SessionData` (challenge, user handle, allowed credentials, user
  verification) is kept **server-side** in Redis for 5 minutes and consumed
  once; registration sessions are bound to the user, assertion sessions to
  the MFA challenge.
* User verification is `preferred`; resident keys `preferred` (passkeys).
* Attestation `none` (privacy; no enterprise attestation policy in v1).
* Each user gets a random 64-byte WebAuthn user handle; credential IDs are
  unique per user; at most 10 credentials.
* **Clone detection**: a non-zero sign counter that does not increase fails
  the assertion and is audited (`mfa.webauthn.clone_warning`).
* Removing a credential requires a current TOTP or recovery code; removing
  the last factor of an admin under `requiredForAdmins` is refused.

## 4. Domain model

```
Enrollment (per user)
  UserID
  TOTP          { SecretCiphertext, Activated bool, LastStep int64 }
  RecoveryCodes []Hash            // HMAC-SHA256(pepper, code), single use
  WebAuthnHandle []byte           // random 64-byte user handle
  WebAuthn      []{Name, CreatedAt, LastUsedAt, Credential (public key,
                   sign count, transports, flags)}
  UpdatedAt

Challenge (Redis, TTL 5 min, single use)
  ID (256-bit, opaque) · Purpose (signin|enroll) · UserID · TokenVersion
  Attempts (max 5)
```

Rules

* TOTP: SHA-1, 6 digits, 30 s step, ±1 step skew. A step ≤ `LastStep` is a
  replay and is rejected (per-user, persisted atomically).
* Secrets are encrypted at rest with AES-256-GCM using
  `iam.mfa.encryptionKey(File)`; the user id is the AEAD associated data, so a
  ciphertext copied to another user does not decrypt.
* Recovery codes: 10 × 10 base32 characters, shown once, stored as
  HMAC-SHA256 with the same key material (domain-separated).
* A challenge is bound to the user's `tokenVersion`: a revocation between the
  two steps invalidates it.
* Five wrong codes burn the challenge; per-user throttling uses the existing
  `AuthenticationAttemptLimiter`.

## 5. Architecture

```
internal/iam/mfa/
  domain.go        Enrollment, Challenge, errors (pure)
  totp.go          RFC 6238/4226 implementation (pure)
  cipher.go        AES-GCM secret sealing, recovery-code hashing (pure)
  ports.go         Store, ChallengeStore, SessionIssuer, UserDirectory, Clock
  service.go       use cases: BeginSignIn (services.MFAGate), Finalize,
                   Enroll, Activate, Disable, Regenerate, Reset, Status
  redis_store.go   Store + ChallengeStore adapters (CAS on LastStep)
  http.go          Gin delivery
pkg/domain/mfa.go   MFAChallengeError (crosses the services boundary)
```

`services.UserService` gains two narrow seams:

* `services.WithMFAGate(gate)` — `SignIn` consults the gate after password
  verification and returns `*domain.MFAChallengeError` instead of a token.
* `IssueMFASession(ctx, userID, tokenVersion, amr)` — re-validates the
  user (active, no forced password change, same `tokenVersion`) and issues the
  idToken. The MFA package depends on this through its `SessionIssuer` port.

## 6. Configuration

```yaml
iam:
  mfa:
    enabled: false
    issuer: "Tikti"                 # label in authenticator apps
    encryptionKeyFile: /etc/tikti/mfa.key   # ≥ 32 bytes (or encryptionKey)
    requiredForAdmins: false
    challengeTTLSeconds: 300        # 60..600
    webauthn:
      enabled: false
      rpId: example.com
      rpDisplayName: Tikti
      origins: ["https://console.example.com"]
```

## 7. Test plan

* TOTP: RFC 6238 Appendix B vectors (SHA-1), skew window, replay rejection.
* Cipher: round-trip, tamper detection, user-binding (AAD).
* Service: sign-in gate decisions (not enrolled / enrolled / forced),
  finalize success, wrong code burns after 5 attempts, challenge single use,
  tokenVersion change invalidates challenge, recovery code single use,
  disable rules, admin reset.
* HTTP: full password → MFA_REQUIRED → finalize flow, forced enrolment flow,
  response shapes, `no-store`.
* WebAuthn with a software ES256 authenticator: registration, assertion,
  wrong origin, replayed/foreign ceremony session, sign-count regression,
  credential removal, WebAuthn-only enrolment counts as MFA.
