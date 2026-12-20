# IAM roadmap specifications

Each feature ships behind its own default-off flag under `iam:` in the server
configuration, as an isolated package under `internal/iam/<feature>` that
follows the same layering:

* `domain.go` — entities, value objects and sentinel errors (no I/O).
* `ports.go` — narrow interfaces owned by the use-case layer.
* `service.go` — use cases; depend only on ports.
* adapters (`redis_*.go`, signers, …) and delivery (`http.go`).
* composition happens only in `internal/app/iam.go`.

| # | Spec | Flag |
|---|---|---|
| 00 | [Partner API keys / client_credentials](00-partner-api-keys.md) | `iam.apiKeys.enabled` |
| 01 | [Signing key rotation (RS256 keyring, HS256, installation API keys)](01-signing-key-rotation.md) | `iam.keyRotation.enabled` |
| 02 | [Multi-factor authentication (TOTP + recovery codes)](02-mfa.md) | `iam.mfa.enabled` |
| 03 | [Unified, tamper-evident audit trail](03-audit-trail.md) | `iam.audit.enabled` |
| 04 | [Session registry and tenant-scoped revocation](04-sessions.md) | `iam.sessions.enabled` |
| 05 | [Refresh tokens with rotation and reuse detection](05-refresh-tokens.md) | `iam.refreshTokens.enabled` |
| 06 | [Credential hardening: lockout and password policy](06-credential-hardening.md) | `iam.credentials.enabled` |
| 07 | [SCIM 2.0 provisioning and deprovisioning](07-scim.md) | `iam.scim.enabled` |
| 08 | [OIDC federation, discovery and introspection](08-oidc.md) | `iam.oidc.enabled`, `iam.introspection.enabled` |
| 09 | [Just-in-time privileged access and access reviews](09-access-reviews-jit.md) | `iam.jit.enabled`, `iam.accessReviews.enabled` |
| 10 | [Account recovery: password reset and e-mail verification](10-account-recovery.md) | `iam.accountRecovery.enabled`, `iam.notifications.codeq.enabled`, `iam.emailSignIn.deliver` |
| 11 | [Social login: providers, presets, signup policy, account linking](11-social-login.md) | `iam.oidc.enabled` |
