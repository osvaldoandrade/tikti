# IAM-05 — Refresh tokens with rotation and reuse detection

Status: Implemented (feature flag `iam.refreshTokens.enabled`, default **off**)
Related: IAM-04 (sessions), IAM-02 (amr), IAM-03 (audit)

## 1. Problem

Tikti has no refresh mechanism: a client re-authenticates (password, OOB,
MFA) every hour or holds long-lived access tokens (up to 24 h through the
exchange). Long-lived bearer tokens widen the blast radius of a leak, and
frequent interactive re-authentication pushes clients to cache passwords.

## 2. Goals

1. Interactive sign-ins (password, OOB, MFA finalize) return an opaque
   **refresh token** next to the idToken.
2. `POST /v1/accounts/token/refresh` rotates it: every use returns a new
   refresh token and invalidates the presented one.
3. **Reuse detection** (OAuth 2.0 Security BCP §4.14): presenting an already
   rotated token revokes the whole family and its session.
4. Refresh re-validates the user (active, no forced password change, same
   `tokenVersion`) and, with IAM-04, the session (`sid` reused and extended —
   one device, one session).
5. Shorter credentials: optional `idTokenTTLSeconds` and
   `accessTokenMaxTTLSeconds` clamps once refresh exists.

Non-goals: refresh for SAML browser sessions (the IdP session governs them);
refresh for partner keys (they mint tokens directly, IAM-00).

## 3. Token and family

Wire format `rt_<familyId>.<secret>` (familyId 128-bit, secret 256-bit,
base64url). Only `SHA-256(secret)` is stored.

```
Family {ID, UserID, SessionID, AMR, TokenVersion, CreatedAt,
        AbsoluteExpiry (≤ 30 d), IdleExpiry (≤ 7 d, slides on use),
        Generation, CurrentHash, PreviousHash, RotatedAt, Revision}
iam:refresh:v1:f:{familyId}   JSON, TTL = AbsoluteExpiry
iam:refresh:v1:u:{userId}     SET of family ids (revoke-all)
```

Rotation is a compare-and-swap on `Revision` (Lua): two concurrent refreshes
cannot both win.

## 4. Decision table for `refresh(token)`

| Condition | Result |
|---|---|
| malformed / unknown family / expired (absolute or idle) | `401 invalid_grant` |
| hash == CurrentHash | rotate, issue idToken (+ new refresh token) |
| hash == PreviousHash and `now - RotatedAt ≤ 10 s` | `409` concurrent refresh, family kept |
| any other mismatch | **reuse** → revoke family (+ its session), audit `refresh.reuse_detected`, `401` |
| user inactive / tokenVersion changed / session revoked | revoke family, `401` |

## 5. Architecture

```
internal/iam/refresh/
  domain.go   token.go (format/hash, pure)   ports.go
  service.go  (Issue, Refresh, Revoke, RevokeUser)
  redis_store.go   http.go
internal/services:
  RefreshTokenIssuer port + WithRefreshTokens  → attaches refreshToken to
    SignIn / SignInWithOobCode / IssueMFASession responses
  IssueRefreshedSession(ctx, userID, tokenVersion, amr, sid) — re-validates
    and re-issues the idToken on the same session
  SessionRegistry.Extend(ctx, userID, sid, expiresAt)
  WithTokenLifetimes(idTTL, accessMaxTTL)
```

## 6. API

| Method | Path | Body |
|---|---|---|
| POST | `/v1/accounts/token/refresh` | `{refreshToken}` → `{idToken, refreshToken, expiresIn, refreshExpiresIn, localId, email}` |
| POST | `/v1/accounts/token/revoke` | `{refreshToken}` → always `200` (RFC 7009 semantics) |

Responses are `Cache-Control: no-store`.

## 7. Configuration

```yaml
iam:
  refreshTokens:
    enabled: false
    absoluteLifetimeHours: 720   # 1..2160
    idleTimeoutHours: 168        # 1..absolute
    idTokenTTLSeconds: 0         # 0 = keep 3600; 300..3600
    accessTokenMaxTTLSeconds: 0  # 0 = keep exchange limits; 300..86400
```

## 8. Test plan

* Token format round-trip and rejection of malformed tokens.
* Rotation chain; reuse of a rotated token revokes the family; concurrent
  grace returns conflict without revocation; idle and absolute expiry;
  tokenVersion bump and session revocation end the family; logout.
* HTTP end-to-end with the real `userService`: password sign-in returns a
  refresh token, refresh keeps the same `sid`, replay revokes.
