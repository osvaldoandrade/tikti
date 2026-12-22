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

Wire format `rt_<familyId>.<secret>`, or `rtb_<familyId>.<secret>` for a bound
family (§7a) (familyId 128-bit, secret 256-bit,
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
  service.go  (Issue, Refresh, Revoke, RevokeUser; IssueBoundFamily,
               RefreshBound, RevokeBound for bound families)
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

## 7a. Bound families (workload account broker)

`Family.Binding` names the one in-process caller allowed to rotate or revoke
a family. Interactive sign-ins leave it empty. The workload account broker
starts families bound to one client (`SignInReq.RefreshBinding`, set only in
process) and rotates them with `RefreshBound`, whose `Mint` callback
exchanges the new idToken before the rotation is stored. The public endpoint
answers `401 invalid_grant` for a bound family and does not revoke it. A
broker client opts in with `workloadAccountBFF.clients[].refreshTokens`; that
alone builds the refresh service (with the lifetimes above) without enabling
interactive refresh tokens. See ADR-0005 (2026-12-19 amendment).

The store's compare-and-swap runs through direct `EVAL`, as the other
Kvrocks scripts do, because Kvrocks 2.7 answers EVALSHA cache misses with
`ERR NOSCRIPT` and go-redis v8 does not fall back.

With `WithSuccessorKeys` (always set by the application, derived from the
JWT secrets), a bound family's successor is `HMAC(key, family, generation,
replaced secret)`. Presenting the previous token within 60 s returns that same
successor (`refresh.replay` audit event) without changing the family; a
parallel rotation that loses the compare-and-swap returns it as well. Only the
server can derive successors, so an old token never reveals a later one.
Interactive families keep random successors and the 10 s `409` grace.

Bound tokens use the `rtb_` prefix and bound families their own key space
(`iam:refresh:v1:b:<id>`); a token whose prefix does not match its family is
an invalid grant. The public revoke endpoint ignores bound tokens. A repeat of
the previous token re-reads the family after the exchange: a revocation meanwhile
is an invalid grant, a later rotation a `409`. Successor keys come from the
active jwtSecret and from each previous secret the key rotation still accepts
(read on every refresh, so a secret stops counting at its `notAfter`), and a
retry served by a replica on the other secret recovers; a family whose current
secret a retired or unknown key derived ends at its next use. Rotate the
jwtSecret in two phases (ADR-0005) so no replica meets a key it does not know.

## 8. Test plan

* Token format round-trip and rejection of malformed tokens.
* Rotation chain; reuse of a rotated token revokes the family; concurrent
  grace returns conflict without revocation; idle and absolute expiry;
  tokenVersion bump and session revocation end the family; logout.
* HTTP end-to-end with the real `userService`: password sign-in returns a
  refresh token, refresh keeps the same `sid`, replay revokes.
