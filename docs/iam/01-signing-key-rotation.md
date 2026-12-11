# IAM-01 — Signing key rotation (RS256 keyring, HS256 secrets, installation API keys)

Status: Implemented (feature flag `iam.keyRotation.enabled`, default **off**)
Related: `docs/03_tokens_and_keys.md`, IAM-00

## 1. Problem

Tikti holds exactly one of each long-lived secret:

| Secret | Used for | Today |
|---|---|---|
| `jwksPrivateKey` / `jwksKeyId` | RS256 access tokens (users, workloads, storage STS, partners) | JWKS publishes one key; verifiers use that key only |
| `jwtSecret` | HS256 idTokens (browser / SAML sessions) | single secret, no `kid` |
| `apiKey` | installation API key (`X-API-Key`) | single value |

Replacing any of them is a flag day: every outstanding token or client
breaks at the same instant, so in practice keys are never rotated — and a
leaked key cannot be retired without an outage.

## 2. Goals / non-goals

Goals

1. Overlapping rotation for all three secrets with **no** coordinated restart
   of downstream services.
2. Verification selects the key by `kid`, never by trial-and-error across
   asymmetric keys.
3. JWKS publishes *next* keys before they sign (so caches warm up) and
   *previous* keys until every token they signed has expired.
4. Every extra key has an optional hard `notAfter` after which it is neither
   published nor accepted, so a forgotten entry cannot live forever.

Non-goals

* Automatic, time-driven key generation or KMS/HSM integration (keys stay in
  configuration/secret files; v2 can add a `KeySource` port backed by KMS).
* Changing which key signs: the active key stays `jwksPrivateKey`. Rotation
  is a configuration change, which keeps every signing path untouched.

## 3. Rotation procedure (RS256)

```
T0  generate:  tikti keys generate --kid tikti-2027-01  > new.pem
T1  publish:   add {kid: tikti-2027-01, privateKeyFile: new.pem} to
               iam.keyRotation.additionalVerificationKeys      → deploy
               (JWKS now serves both keys; resource servers refresh caches)
T2  activate:  wait ≥ max JWKS cache TTL (default 300 s), then swap:
               jwksPrivateKey/jwksKeyId := new key,
               old key moves to additionalVerificationKeys with
               notAfter = now + max access-token TTL (24 h)    → deploy
T3  retire:    after notAfter the old key disappears automatically; remove
               the entry at the next routine deploy.
```

HS256 and the installation API key follow the same shape with
`previousJwtSecrets` and `previousApiKeys`.

## 4. Domain model

```
Keyring
  active      RSAKey{KID, *rsa.PrivateKey}          // signs, published
  extra       []RSAKey{KID, *rsa.PublicKey, NotAfter} // published + accepted
  hmac        []HMACSecret{KID, Secret, NotAfter}   // [0] = active
  apiKeys     []APIKey{Value, NotAfter}             // [0] = active
  now         Clock
```

Behavior

* `VerifyRS256(token, iss, aud)` — header `alg` must be RS256; `kid` selects
  the key (missing `kid` ⇒ active key, preserving legacy tokens); unknown or
  expired `kid` ⇒ invalid. Issuer/audience/expiry rules are identical to
  `utils.ValidateRS256`.
* `ParseHS256(token)` — `kid` selects the secret; a token without `kid` is
  tried against the active secret and then the live previous secrets (bounded,
  at most 4).
* `JWKS()` — active + live extra keys, active first.
* `AcceptedAPIKeys()` — active + live previous keys.
* Duplicate `kid`s, RSA < 2048 bits, or HMAC secrets < 32 bytes are rejected at
  start-up.

## 5. Architecture

```
internal/iam/keyring/
  keyring.go      Keyring aggregate + verification (pure; jwt + crypto only)
  config.go       FromConfig(*config.Config) — adapter from YAML settings
  keyring_test.go
```

Integration points (dependency inversion through narrow interfaces):

* `services.WithKeyring(k)` — `UserService` uses the keyring for
  `ValidateAccessToken`, `JWKS`, idToken verification, and stamps
  `kid` on newly issued idTokens when `jwtSecretKeyId` is set.
* `controllers` strict admin fallback verifies through the same keyring.
* `utils.RequiredAPIKeyHeaderSet(func() []string)` — every
  installation-key–protected route uses the accepted set.
* `tikti keys generate` — CLI helper that prints a fresh 3072-bit PKCS#8 key.

## 6. Configuration

```yaml
iam:
  keyRotation:
    enabled: false
    jwtSecretKeyId: hs-2027-01          # optional kid stamped on idTokens
    additionalVerificationKeys:
      - kid: tikti-2026-01
        privateKeyFile: /etc/tikti/keys/old.pem   # or publicKeyPem / privateKeyPem
        notAfter: 2027-01-02T00:00:00Z
    previousJwtSecrets:
      - kid: hs-2026-01                 # optional
        secretFile: /etc/tikti/keys/old-hs
        notAfter: 2027-01-01T12:00:00Z
    previousApiKeys:
      - valueFile: /etc/tikti/keys/old-api-key
        notAfter: 2027-01-08T00:00:00Z
```

Bounds: ≤ 4 additional RSA keys, ≤ 4 previous HS256 secrets, ≤ 4 previous API
keys; `notAfter` (when present) must be in the future at start-up.

## 7. Security considerations

* Selecting by `kid` avoids an oracle over multiple keys and keeps verification
  O(1).
* Only the active key's private part is kept in memory for signing; extra RSA
  entries keep only the public key even when configured with a private PEM.
* `notAfter` is evaluated on every request, not only at start-up.
* Previous HS256 secrets still enforce the per-user `tokenVersion`, so a forced
  logout remains effective during the overlap.

## 8. Test plan

* Keyring: kid selection, legacy token without kid, unknown kid, expired extra
  key, alg confusion (HS256 token presented as RS256 and vice versa), JWKS
  contents/order, HS256 previous secret acceptance and expiry, API-key set
  expiry, config validation (duplicates, weak keys, past `notAfter`).
* UserService: access token signed by a published *next* key validates; idToken
  signed with a previous secret validates until `notAfter`.
* HTTP: previous installation API key accepted until `notAfter`, then 401.
