# IAM-06 — Credential hardening: progressive lockout and password policy

Status: Implemented (feature flag `iam.credentials.enabled`, default **off**)
Related: `internal/services/authentication_rate_limit.go`, IAM-03 (audit)

## 1. Problem

* Throttling is a fixed window per IP and per e-mail (`login: 5/min`). An
  attacker who respects the window can still try ~7 200 passwords per account
  per day, and a password spray (one password across many accounts from one
  address) never trips the per-account bucket.
* The only password rule is length 12..72 (`validDirectoryPassword`): no
  blocklist, no context check, no reuse prevention, no breach screening.

## 2. Goals

1. **Progressive lockout** per account: after `threshold` consecutive failures
   the account is locked for `base · 2^(n-threshold)` seconds (capped), reset by
   a successful sign-in. Unknown e-mails are counted identically, so lockout
   never becomes an enumeration oracle.
2. **Spray detection** per source IP: more than `distinctAccounts` different
   accounts failing from one address within `window` blocks that address for
   the window.
3. **Password policy** (NIST SP 800-63B §5.1.1.2) on every password-setting
   path (self-service update, OOB reset, temporary-password rotation,
   directory user creation):
   * length (min configurable ≥ 12, max 72 bytes — bcrypt);
   * blocklist (embedded common passwords + optional file);
   * context: must not contain the e-mail local part or the service name;
   * low-entropy patterns (< 5 distinct characters);
   * history: must not equal the current or the last `historySize` passwords;
   * optional breach screening via k-anonymity range queries (only the first
     5 hex characters of the SHA-1 leave the process), fail-open by default.
4. Every lock, spray block and policy rejection is audited (no secrets).
5. **Transparent rehash** (`passwordPolicy.rehashToArgon2id`): after a
   successful password sign-in a bcrypt verifier is replaced by Argon2id
   (PHC, m=64 MiB, t=3, p=4 — the lower bound already accepted by
   `utils.ValidatePasswordHash`). The write goes through the directory
   revision CAS, so a concurrent suspension or password change wins and the
   rehash is simply skipped; `tokenVersion` is untouched (no logout).
   Accounts with `passwordChangeRequired` are never rehashed because the
   temporary-password rotation requires bcrypt cost-10 verifiers.

Non-goals

* Composition rules (symbols/upper case), which 800-63B advises against.

## 3. Architecture

```
internal/iam/credential/
  errors.go     ErrLocked, PolicyError{Reason}
  lockout.go    Guard (services.CredentialGuard) + Redis counters
  policy.go     Policy (services.PasswordPolicy): rules pipeline (OCP: each
                rule is a func(ctx, candidate) error)
  blocklist.go  embedded list + loader
  breach.go     BreachChecker port + k-anonymity HTTP adapter
  history.go    HistoryStore port + Redis adapter (bcrypt verifiers only)
internal/services
  CredentialGuard port  → SignIn (check before verify, record after)
  PasswordPolicy port   → UpdateUser, ResetPassword (userService) and
                          CreateUser, ChangeTemporaryPassword (directory)
```

Policy errors wrap `domain.ErrInvalidArgument`, so every existing controller
keeps answering `400`; the body carries `reason` (e.g. `breached`,
`reused`, `blocklisted`).

Redis layout (e-mails and IPs are SHA-256 hashed):

```
iam:cred:v1:fail:{h(email)}      INT consecutive failures (TTL 24 h)
iam:cred:v1:lock:{h(email)}      lock marker (TTL = lock duration)
iam:cred:v1:spray:{h(ip)}        SET of h(email) (TTL = window)
iam:cred:v1:ipblock:{h(ip)}      block marker (TTL = window)
iam:cred:v1:history:{userId}     LIST of previous bcrypt hashes (≤ historySize)
```

## 4. Configuration

```yaml
iam:
  credentials:
    enabled: false
    lockout:
      threshold: 5            # 3..20
      baseSeconds: 60         # 1..3600
      maxSeconds: 3600        # base..86400
      sprayDistinctAccounts: 20   # 5..1000
      sprayWindowSeconds: 600     # 60..86400
    passwordPolicy:
      minLength: 12           # 12..64
      historySize: 5          # 0..24
      blocklistFile: ""       # optional newline-separated extra entries
      rehashToArgon2id: false   # 64 MiB per upgraded sign-in
      breachCheck:
        enabled: false
        rangeUrl: https://api.pwnedpasswords.com/range/
        timeoutMs: 1500
        failClosed: false
```

## 5. Test plan

* Lockout: threshold, exponential growth and cap, reset on success, unknown
  e-mail parity, spray block, IP isolation.
* Policy: each rule, history (current + previous), breach adapter against a
  fake range server (only the 5-char prefix is sent; padding entries with
  count 0 ignored), fail-open vs fail-closed.
* Integration: password sign-in locks after N failures (`429`) even with the
  right password; self-service update rejects a breached/reused password and
  records history.
