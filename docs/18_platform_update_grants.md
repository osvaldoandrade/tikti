# Platform update grants (CFP-121, ADR-0031 §1)

Tikti stores the explicit grants that let `cf update` change an installation's
platform components. The API reads them live: at admission, before it signs
each stage, and on every license change. The normative decision is platform
ADR-0031 §1 and its revision 8 (Phase 2 contract decisions). This chapter
documents what Tikti implements through Phase 2a.

**Status.** The domain, the store, the service, the configuration, the
routes and their wire contract exist. Grant writes and revocations are
audited in the hash-chained trail (docs/iam/03) and require recent
authentication (docs/iam/02, 04). Everything sits behind
`platformUpdateGrants.enabled`, which defaults to false: disabled, no route is
mounted, no service is wired and nothing is written; `internal/app` has a test
for this. The CLI bearer that `cf update` needs is bound to its Console
session behind a separate flag, `codeAdminCLISessionBinding`, also false by
default; it also binds a native bearer to the tenant its login was approved
for and closes Tikti's administrative routes to CLI bearers
([Native CLI bearers](#native-cli-bearers)). What remains is in
[Later phases](#later-phases).

## Routes

Registered only while `platformUpdateGrants.enabled` is true. The wire
format is `docs/openapi/platform-update-grants.yaml`; a test keeps its paths
equal to the mounted routes.

| Route | Caller | Authentication |
|---|---|---|
| `POST /v1/internal/platform-update-grants` | the API, for a grantor's delegated grant | service key |
| `POST /v1/internal/platform-update-grants/revoke` | the API, for a role holder's revocation | service key |
| `POST /v1/internal/platform-update-grants/revoke-retired` | the API's retire path | service key |
| `POST /v1/internal/platform-update-grants/lookup` | the API, at admission and at each stage | service key |
| `POST /v1/internal/platform-update-grants/bootstrap` | the installation's bootstrap workload | projected ServiceAccount token |

- **Service key.** The API reaches Tikti as on every internal call, with the
  installation service key in `X-API-Key` (the keyring's accepted keys when
  key rotation is on). The user's authority travels in the body, as the
  session the API verified; Tikti re-proves it from its own records.
- **Never a browser session.** These routes refuse, with 400 and before the
  key is read, any request that carries a `Cookie`, an `Origin` or an
  `Authorization` header. A user bearer is therefore never a credential here.
  `OPTIONS` on every path answers 404 before the browser CORS middleware.
- **Bootstrap** accepts only `Authorization: Bearer <projected token>`, still
  refusing a `Cookie` or an `Origin`. Tikti verifies the token with the
  workload identity verifier and passes the verified identity as an
  `installation-workload` caller; the service matches it against
  `bootstrapWorkload` (see Invariants, "Bootstrap"). The service key is not a
  credential on this route. The request names only `principal`, `role` and
  `scope`: the basis, grantor and session are fixed.
- **The delegated grant** always has the `delegated` basis; `attach` waits for
  Phase 2b (tenant attach). Its answer carries the WORKLOAD_ADMIN
  notification for the API to deliver.
- **Refusals** carry a stable `code` and no message text:
  `PlatformUpdateGrantInvalid` (400), `PlatformUpdateGrantUnauthorized` (401),
  `PlatformUpdateGrantDenied` and `PlatformUpdateStepUpRequired` (403),
  `PlatformUpdateGrantNotFound` (404), `PlatformUpdateGrantExists` and
  `PlatformUpdateGrantLastHolder` (409), `PlatformUpdateGrantTooLarge` (413),
  `PlatformUpdateGrantUnsupportedMediaType` (415),
  `PlatformUpdateGrantsUnavailable` (503).
- **Startup.** Enabled, Tikti refuses to start unless the configuration
  validates, the IAM audit chain and session registry exist, and
  `bootstrapWorkload.clusterRef` names a trusted workload identity provider.
  The service takes the chain as its trail, the JSON log line as a mirror when
  `iam.audit.logSink` is on, the session registry, the user records, and the
  workload-account check over `workloadAccountBFF.clients` and the identity
  directory.

## Roles and scopes

| Role | Scope | First grant | Later grants |
|---|---|---|---|
| `MASTER_ADMIN` | this installation's ID (`installationId`) | `bootstrap`, by `@installation-bootstrap` on the call of the installation's workload identity (`bootstrapWorkload`), only while no MASTER_ADMIN exists | `delegated`, by a current MASTER_ADMIN of the same installation |
| `WORKLOAD_ADMIN`, a tenant's cluster | the Cluster UID (canonical lowercase UUID) | `attach`: the attaching principal grants itself, once, only while the cluster has no WORKLOAD_ADMIN | `delegated`, by a current WORKLOAD_ADMIN of that cluster |
| `WORKLOAD_ADMIN`, an installation cluster | the Cluster UID | none | `delegated`, by a current MASTER_ADMIN of the installation |
| `LICENSE_ADMIN` | `licenseInstallationId`, only when it equals `installationId` (Code) | `bootstrap`, as for MASTER_ADMIN | `delegated`, by a current LICENSE_ADMIN |

## Invariants (enforced in `pkg/domain/platform_update_grant.go`)

- **Explicit only.** The lookup and every entitlement check read only grant
  records. No tenant role, membership, group or `platform-admin` implies a
  grant, and no role implies another: MASTER_ADMIN implies neither
  LICENSE_ADMIN nor WORKLOAD_ADMIN.
- **Not through `platform-admin`.** Tikti marks platform-admin authority
  with two token values: the `tikti_platform_privilege` claim and the
  `code-admin:tenants:admin` scope (with role `ADMIN`). A grant request whose
  session carries either marker, the claim with any value, is refused for
  every role, even when the grantor holds the entitling grant. A tenant's
  cluster is administered only from a session in that tenant, by its
  WORKLOAD_ADMINs; MASTER_ADMIN does not reach it.
- **Not through JIT elevation or tenant roles.** JIT elevation (docs/iam/09)
  adds a tenant role to a direct access assignment and writes only
  `iam:jit:v1:*` and identity-directory keys. A tenant role may even be named
  `MASTER_ADMIN`; it confers nothing. An elevation that yields platform-admin
  authority (a password ADMIN elevated on the MASTER tenant) reaches the token
  only as the two markers above, so it cannot grant. It cannot satisfy a
  lookup either: the lookup reads only grant records. The ADMIN-role bootstrap
  fix (`0f9f484`) changes which scopes the ADMIN role stores, not these
  markers. Consumers must never read token `roles` for these roles.
- **No rewritten-tenant session.** Tikti does not rewrite tenants; the API
  does, on its platform-admin tenant-target path. The API passes the session
  it accepted:

  | Field | Source |
  |---|---|
  | `principalTenantId` | the token's `principal_tid` |
  | `sessionTenantId` | the token's `tid` |
  | `tenantRewritten` | true when the API substituted the tenant |
  | `platformPrivilege` | the token's `tikti_platform_privilege`, verbatim, or empty |
  | `scopes` | the token's `scope`, split on spaces, verbatim |
  | `authentication` | the token's `sid` and `ver` (see [Recent authentication](#recent-authentication)); its `sessionTenantId` and `tenantVersion` may repeat `tid` and `tver` and must not contradict them |
  | `tenantVersion` | the token's `tver`, or absent (read as 0, as in docs/iam/04) |

  The session counts as rewritten, and the grant is refused, when
  `tenantRewritten` is true, either tenant is empty, or they differ. It is
  also refused when `authentication` names another tenant or `tver` than the
  session: which one the API verified would be ambiguous.
- **The grantor's tenant.** `principalTenantId` must be the grantor's current
  home tenant (`companyId`), and `tenantVersion` its current `tver` for
  `sessionTenantId`. A tenant-scoped revocation since the token was issued
  requires a new sign-in (step-up).
- **The grantee** (ADR-0031 §1), read from its current user record, for every
  basis including bootstrap:
  - it exists and is `ACTIVE`;
  - it is a human principal: a user record whose subject is not a machine
    subject (`system:serviceaccount:…`, `apikey:…`), whose `authSource` is
    password or SAML, and which is not a workload account (it carries no
    provisioning marker and does not hold a configured workload-account
    broker's registration role in the broker's tenant);
  - it has no persisted platform-admin authority: its role is
    `COMPANY_ADMIN` or `COMPANY_EMPLOYEE`, never `ADMIN` or an unknown value;
  - for an installation-scope role (MASTER_ADMIN, LICENSE_ADMIN, or
    WORKLOAD_ADMIN on one of the installation's own clusters), its
    `companyId` is the configured operator tenant (`operatorTenantId`);
  - for a tenant's cluster, its `companyId` is the cluster owner's tenant ID.

  A missing record is a refusal; a user-store or role-read failure, or a
  service built without the workload-account check, is unavailable. These
  refusals are checked before recent authentication, so step-up is never
  offered for a grant that would be refused.
- **Installation-scope roles belong to the operator tenant** (ADR-0031 §1).
  MASTER_ADMIN, LICENSE_ADMIN and WORKLOAD_ADMIN on the installation's own
  clusters are held only by users whose home tenant is `operatorTenantId`.
  This is checked at bootstrap, at grant time (grantee and delegating
  grantor) and at every lookup. On Code's shared MASTER it keeps a customer's
  user from holding MASTER authority. Without `operatorTenantId` nobody holds
  an installation-scope role, and a change of `operatorTenantId` leaves the
  grants of the former operator tenant's users without effect. The retired
  `default` tenant is never an operator tenant.
- **Delegating grantors** (ADR-0031 §1) pass the grantee rules at the moment
  they delegate, for the role they delegate from: a MASTER_ADMIN or
  LICENSE_ADMIN grantor (including a MASTER_ADMIN granting WORKLOAD_ADMIN on
  an installation cluster) must be an eligible holder of that installation
  role, a tenant cluster's WORKLOAD_ADMIN an eligible holder in the cluster's
  tenant. An `ADMIN`, a workload account, an inactive user or a user outside
  the tenant does not delegate, even while its entitling grant is stored.
  For `attach` the grantor is the grantee.
- **Workload accounts.** The workload account BFF stores a provisioning
  marker (`provisionedBy: workload-account-bff`) on the users it creates, and
  the check reads it first; any marker value counts. Accounts created before
  the marker existed are still recognized by the fallback: holding a
  configured broker's registration role in the broker's tenant. The
  [ProvisionedBy backfill](#provisionedby-backfill) marks them before the
  feature is enabled, so losing the role later does not make them human. The
  enabled service does not start without the backfill's verified record, and
  every workload-account check fails closed while that record is absent,
  malformed or invalidated.
- **Bootstrap** is callable only by the installation's workload identity,
  never by a user session (ADR-0031 §1). The service has two entry points
  with an explicit caller type: `Grant`, for a user's verified session,
  refuses the `bootstrap` basis; `Bootstrap` takes a
  `PlatformUpdateGrantCaller` of kind `installation-workload` whose verified
  projected-token identity must be exactly `bootstrapWorkload` (cluster ref,
  namespace, ServiceAccount and subject), pinned to the configured
  ServiceAccount UID (`serviceAccountUid`), so a deleted and recreated
  ServiceAccount of the same name does not inherit it. The token must be
  bound: the verifier reported a ServiceAccount UID, a well-formed Pod UID
  (the workload object UID grammar) and an expiry, and that expiry is still
  after the service's clock at the call.
  A caller of kind `user-session`, any other workload, a legacy or expired
  token, or an
  installation without `bootstrapWorkload` is refused. A bootstrap request
  still carries no session and only the reserved grantor
  `@installation-bootstrap`, which is outside the principal grammar, names an
  installation role, and is written only while the scope is vacant.
- **Tenant identity.** A WORKLOAD_ADMIN grant records the cluster owner
  (installation ID, owner `type`, tenant ID and UID, attaching principal), in
  the Cluster CRD's `spec.owner` grammars: `tenantId` matches
  `^[a-z][a-z0-9-]{1,62}$`, `tenantUid` is a canonical lowercase UUID, and
  `installationId` (here and in the policy) is the bootstrap bundle's
  `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`. An owner outside them is malformed. A
  delegated grant must name the same owner as its grantor's record, so a
  recreated tenant (new UID) or a changed owner invalidates delegation.
- **The API must send the live Tenant UID.** Tikti cannot verify on its own
  that a tenant was recreated: it compares the `tenantUid` the API sends in
  `cluster` (a grant request's `req.Cluster` and every WORKLOAD_ADMIN lookup)
  with the one the grant recorded. The API must therefore read the Tenant
  object's current UID at the time of the call and send it, never a cached,
  recorded or Cluster-copied value; otherwise a grant on a deleted tenant
  would carry over to a recreated tenant of the same name.
- **Records.** A stored record that does not decode strictly, disagrees with
  its key, or no longer validates under the current policy is never
  authority.

## Storage

Additive Redis keys; no existing key is read or written, so there is no
migration:

```text
platformUpdateGrants:v1                       HASH  <role>/<scope>/<principal> -> grant JSON
platformUpdateGrants:v1:scope:<role>/<scope>  SET   principals holding <role> on <scope>
platformUpdateGrants:v1:id                    HASH  <grant ID> -> <role>/<scope>/<principal>
platformUpdateGrants:v1:provisionedByBackfill STRING the verified ProvisionedBy backfill record (JSON)
```

A grant record has `id` (`pug_<uuid>`), `principal`, `role`, `scope`,
`basis` (`bootstrap`, `attach` or `delegated`), `grantor`, `grantedAt` (UTC)
and, for WORKLOAD_ADMIN, `cluster`. One Lua script writes a grant
atomically, and only when all of these hold:
- the grant is absent;
- the scope is vacant, when the basis requires it;
- the grantor's entitling record is byte-identical to the one the service
  validated;
- the scope holds fewer than 64 holders;
- no grant has the same ID.

The same script writes the record, the scope membership and the ID index.
Grants are never overwritten. They are removed only by revocation (below),
whose script removes all three together. An ID index entry without its
record, or naming a record with another ID, is never a grant. Phase 1 wrote no
grant in any installation (no route and no wiring existed), so no record lacks
its ID entry.

## Audit

Every grant write is recorded in the IAM hash-chained trail (docs/iam/03).
The service takes the trail itself (`PlatformUpdateGrantAuditTrail`: a sink
that can verify its chain, `*audit.RedisChainSink` in production), plus
optional mirrors such as the JSON log line when `iam.audit.logSink` is on.
`audit.Discard`, `audit.LogSink` and `audit.Tee` are not a trail and cannot be
passed as one; a service without a trail, or with a nil chain, refuses every
write. Mirrors are written only after the chain accepted the event, best
effort; they never refuse a write. `enabled: true` already requires
`iam.audit.enabled`, the only configuration that builds the chain.

| Action | Outcome | When |
|---|---|---|
| `platform_update_grant.intent` | `success` | after authorization, the grantor and grantee checks, recent authentication and the grantor's grant check pass, **before** the store write |
| `platform_update_grant.create` | `success`, `denied` or `error` | after the write, and for every refusal |
| `platform_update_grant.revoke.intent` | `success` | after every revocation check passes, **before** the store removes the grant |
| `platform_update_grant.revoke` | `success`, `denied` or `error` | after the removal, and for every refusal |

- **Fail closed.** If an intent (grant or revocation) cannot be appended (chain contention after
  16 tries, a corrupt head, Redis unavailable), the grant is not written and
  the service answers unavailable. No grant can exist without a chained record
  that precedes it. The `create` outcome is best effort: when it is missing
  after an intent, the store, not the trail, says whether the write happened.
- **Why fail closed, though the HTTP middleware does not.** The trail's
  middleware favours availability for ordinary administrative traffic, but
  the chain's `Record` is synchronous and returns its error, so a feature can
  refuse. Platform update
  grants are rare, privileged writes; refusing one while the trail is down
  costs a retry, while an unaudited grant would be standing authority over
  production updates. A service built without a sink refuses every write.
- **Content.** `actor` is the grantor (or `@installation-bootstrap`),
  `target` the grantee, `details` the `grant` ID, `role`, `scope` and `basis`,
  `reason` the refusal class (`denied`, `step_up_required`, `exists`,
  `not_found`, `last_holder`, `invalid_argument`, `invariant`,
  `unavailable`). For a revocation, `actor` is the revoker (or
  `@cluster-retire` for the API's retire path), `target` the grant's
  principal, and `details` the grant ID, `role`, `scope` and `basis`. A request value that did not
  validate is written as `invalid`. The session ID and token values are never
  written.
- **Streams.** A WORKLOAD_ADMIN grant on a tenant's cluster is also copied to
  that tenant's stream, so its identity administrators read it with
  `GET /v1/admin/tenants/{tid}/audit-events`. Installation-scoped grants are in
  the global chain only, read by platform operators.

## Revocation

ADR-0031 revision 8, Phase 2a: grants can be revoked, revocation is part of
the delete path, and its revokers are named. A grant is revoked by its ID.

**Who may revoke** (ADR-0031 §1: who may grant a grant may revoke it):

| Grant | Revoker | Last holder |
|---|---|---|
| `MASTER_ADMIN` | a current MASTER_ADMIN of the installation | kept |
| `LICENSE_ADMIN` | a current LICENSE_ADMIN | kept |
| `WORKLOAD_ADMIN`, an installation cluster | a current MASTER_ADMIN of the installation | may be revoked |
| `WORKLOAD_ADMIN`, a tenant's cluster | a current WORKLOAD_ADMIN of that cluster, whose grant recorded the same owner, from a session in that tenant | kept |
| `WORKLOAD_ADMIN`, any cluster the API retired | the API's retire path (`@cluster-retire`) | may be revoked |

- **A role holder** revokes through the same checks as a delegated grant
  write, applied to the revoker: a direct session in the scope's tenant, not
  rewritten and without either platform-admin marker; the grantee rules for
  the role it revokes from; recent authentication and a current `tver`; and
  an entitling grant that is still present, valid and byte-identical when the
  store removes the target. A WORKLOAD_ADMIN revocation carries the
  cluster's current owner, which must equal the owner the grant recorded.
  A holder may revoke its own grant.
- **The last holder is kept** where a vacant scope would reopen a first grant:
  a holder never removes the last MASTER_ADMIN or LICENSE_ADMIN (bootstrap is
  written only while the scope is vacant) or the last WORKLOAD_ADMIN of a
  tenant's cluster (attach is too). The answer is `last_holder`.
- **The retire path** is a machine principal. It carries no session and may
  revoke only a WORKLOAD_ADMIN grant whose scope is the retired cluster's UID,
  including the last one. It never reaches MASTER_ADMIN, LICENSE_ADMIN or
  another cluster's grant. The API calls it for every grant a retired cluster
  holds; how the API enumerates them is part of Phase 2b's retire design.
- **Atomic.** One Lua script removes the record, its ID and its scope
  membership, only while the ID still names the record, the record is
  byte-identical to the one validated, the revoker's record is unchanged and,
  when required, another holder remains.
- **Audited, fail closed.** `platform_update_grant.revoke.intent` precedes the
  removal; if it cannot be appended, nothing is removed.
- **Effect.** A revoked grant never answers granted: the lookup reads the
  record, which no longer exists. An operation already admitted loses its
  grant at its next stage re-check. A revoked principal can be granted again
  only by a new delegated grant, with a new ID.

## Recent authentication

ADR-0031 §1 requires recent authentication for apply, rollback and license
changes. CFP-121 also requires it for every grant write except bootstrap.

**What proves it.** Server-side state only:

| Condition | Source |
|---|---|
| the session exists, is live and belongs to the principal | session registry (`sid`) |
| `now - authenticatedAt <= maxAge` (default 15 min, 60 s..1 h; 30 s skew) | the session's `authenticatedAt` (never its `createdAt`) |
| `amr` contains `mfa`, unless `allowSingleFactor` | the session's `amr` |
| the bearer's `ver` equals the user's current token version | user record |
| the user is `ACTIVE` | user record |
| the bearer's `tver` for its `tid` equals the user's current tenant version | session registry |

- **Why not `iat` or `auth_time`.** Tokens carry no `auth_time`, and a refresh
  (docs/iam/05) re-signs the idToken with a new `iat` under the same session.
- **Why not the session's `createdAt`.** A refresh family without a session
  (issued before the registry was enabled) starts a new session on every
  refresh, with a new `createdAt` and the family's original `amr`, possibly
  `mfa`. The registry therefore records `authenticatedAt`: the sign-in time
  for a sign-in, and the family's `createdAt` (its original sign-in) for a
  session a refresh starts. A refresh that extends a session moves neither.
  A refresh therefore never renews the window. A record written without the
  field, before it existed or by an older replica during a rolling update, is
  never recent: the registry reports no `authenticatedAt` and the proof asks
  for step-up. Its `createdAt` is used for display only.
- **Why `ver`.** A global revocation, an MFA reset or a suspension bumps the
  user's token version but leaves session records in place; comparing `ver`
  closes that gap.
- **Step-up.** There is no in-session step-up ceremony: the principal signs in
  again with password and a second factor (TOTP, recovery code or WebAuthn),
  which starts a new session with a fresh `authenticatedAt` and `amr`
  `["mfa",...]`, and the caller retries with the new bearer.
- **Federated sessions.** SAML (`amr ["saml"]`) and OIDC
  (`["fed","oidc"]`) sessions never satisfy the MFA requirement in Phase 1.

**Grant writes.** The grantor's session carries `authentication`, and its
`tid` and `tver` are the session's `sessionTenantId` and `tenantVersion`. A failure
the principal can cure by signing in again is `ErrPlatformUpdateStepUpRequired`;
an inactive user is denied; a registry or user-store failure, or a service
built without the proof, is unavailable.

**Apply, rollback and license changes** use the lookup with
`purpose: admission` and `authentication` (below). The API sends them when it
accepts an apply or a rollback and on every license change; Tikti refuses an
admission without `authentication`. Stage re-checks of an accepted operation
use `purpose: recheck` and omit `authentication`, so a long apply is not cut
off by the window.

**Rollback.** Revert the commit. The keys are unused by every other path;
deleting them removes only these grants.

## Native CLI bearers

ADR-0031 revision 10 (H1), revision 11 condition 10 and revision 12
conditions 15-16. `cf update apply` runs in the Code Foundry CLI, so an
admission must be provable from a CLI bearer. Everything here sits behind
`codeAdminCLISessionBinding` (top-level Tikti configuration, false by
default; it requires `codeAdminCLIEnabled` and `iam.sessions.enabled`). With
it off, the CLI login and these routes behave exactly as before.

**The CLI bearer carries the session.** With the flag on, the CLI login
(docs/adr/0013, "Session binding") admits only a Console source token that
carries `sid`, and `tver` for its `tid`; both CLI bearers keep them. A
session revocation, a `tver` bump or a token-version bump refuses the CLI
bearer on its next validation, because `ValidateAccessToken` runs the
session checks before the CLI checks. The CLI bearer also accepts exactly
the MFA method lists Tikti writes (`["hwk","mfa","pwd"]`,
`["mfa","otp","pwd"]`, `["mfa","pwd"]`), so an MFA-fresh Console session
can be carried to the CLI. The recent-authentication proof is unchanged: it
reads the session registry, never the bearer's `amr`.

**Three allow tables, deny by default.**

| Table | Lives in | Decides |
|---|---|---|
| Routes a native CLI bearer may call at all | the API (CFP-121 S5) | every API route; unlisted routes refuse a bearer with `native_client_id` |
| Recent-authentication actions a native bearer may prove | Tikti (`platformUpdateNativeClientAllowTable`) | grant write, grant revocation, lookup |
| Tikti administrative routes a CLI bearer may reach through the API | Tikti (`nativeCLIAdminRoutes`) | every route behind `RequireCurrentAdminToken`; see "Tikti's administrative routes" below |

Why the API route table lives in the API: the CLI bearer's audience is the
API; only the API receives it from the CLI and only the API knows its
routes. Tikti never receives a user bearer on these grant routes (they
refuse `Authorization`); it receives the session the API verified. So Tikti
cannot route-gate the bearer there, but it can, and does, refuse to prove
recent authentication for a native client it has not listed, or for a
native bearer outside the tenant its login was approved for, whatever the
API's table says. Where the API forwards the bearer itself (Tikti's
administrative routes), Tikti keeps its own table.

Tikti's table today:

| Action | Native clients accepted |
|---|---|
| lookup (`admission`, or `recheck` with `authentication`) | `code-admin` (the Code Foundry CLI) |
| grant write | none |
| grant revocation | none |

Grant writes and revocations stay Console-only. Tikti has no distribution
or enrollment route yet (ADR-0031 revision 9 Phase 2b); when one is added,
it gets its own row, absent by default.

**The wire.** `authentication.nativeClientId` is the bearer's
`native_client_id` claim as the API verified it, or the empty string for a
Console bearer. With the flag on:
- it is required on every presented `authentication`; a missing value is
  ambiguous and refused (`PlatformUpdateGrantInvalid`; a lookup answers
  `granted: false`);
- a client the table does not list for the action is refused once the
  request is well formed, before the grantor, grantee and
  recent-authentication checks (`PlatformUpdateGrantDenied`, audited with
  reason `denied`;
  a lookup answers `granted: false` and never `stepUpRequired`);
- a listed client goes through every other check, including the
  recent-authentication proof, unchanged.

With the flag off the field is not part of the contract: a request that
carries it gets exactly the answer an unknown field got before (400 with
the same body), and the service is not called.

**The approved target.** `authentication.nativeTargetTenantId` is the
bearer's `native_cli_target_tid` claim as the API verified it: the tenant
the CLI login was approved for. With the flag on:
- it is required whenever `nativeClientId` names a native client; missing
  or empty is ambiguous and refused (`PlatformUpdateGrantInvalid`; a lookup
  answers `granted: false`);
- a Console bearer (`nativeClientId` `""`) omits it or sends `""`; a Console
  bearer that names a target is contradictory and refused the same way;
- for a listed native client it must equal the bearer's `tid`
  (`sessionTenantId` in a lookup, the session's `sessionTenantId` in a grant
  or revocation); otherwise the request is refused
  (`PlatformUpdateGrantDenied`; a lookup answers `granted: false` and never
  `stepUpRequired`).

With the flag off it is refused as an unknown field, like `nativeClientId`.

Why (CFP-121 S3 security review, High). A CLI login approved for tenant T,
by a principal whose home tenant is H, issues two bearers: the workload
bearer (`tid` T, `principal_tid` H) and an identity bearer for H (`tid` H,
`principal_tid` H, the home Console session's `sid` and `tver`, and
`native_cli_target_tid` T). Only T's CLI enrollment is checked at login.
The identity bearer's `tid` equals its `principal_tid`, so it does not read
as rewritten, and its session tenant is the principal's home tenant, so the
lookup's home-tenant check passed. A Code Company operator who belonged to
any CLI-enrolled tenant could therefore be admitted as MASTER_ADMIN through
the CLI although the operator tenant was never enrolled. With the target
bound to the session tenant, an admission in H needs a CLI login approved
for H, and that login needs H's own enrollment
(`codeAdminCLIAllowedTenants`).

The choice: Tikti keeps issuing the cross-tenant identity bearer and refuses
it for platform-update admission, rather than refusing to issue it when H is
not enrolled. The identity bearer is what the CLI's `cf identity list` reads
the directory with after a cross-tenant login; not issuing it would break
the CLI for every principal whose home tenant is not enrolled (the
`local-tenant` canary shape), and would still admit the bearer once H is
enrolled, although the user consented to a login for T, not for H. The
refusal sits where the authority is proven (Tikti's own lookup), covers
both cases, and changes nothing with the flag off.

**Tikti's administrative routes.** With the flag on, `RequireCurrentAdminToken`
refuses a Code Foundry CLI bearer (any of `native_cli_target_tid`,
`native_client_id: code-admin` or `native_policy: code-foundry-console-v1`)
with 403 unless the route is listed (`nativeCLIAdminRoutes`, deny by
default). The only listed route is `GET /v1/admin/identity/directory/users`,
which the API proxies for the CLI's `cf identity list` with the identity
bearer; it is a read. No Tikti write, tenant, session, client, role,
SAML/OIDC, audit or AI-identity route is listed. A route that reads its
bearer without `RequireCurrentAdminToken` (the signature-only fallback of
the tenant-administration guards) refuses a CLI bearer, and so does the
object-storage browser's own validator. A test proves every listed route is
mounted. With the flag off nothing changes.

**What stays refused.**
- A rewritten-tenant session. A CLI login for a target other than the home
  tenant issues a workload bearer whose `tid` differs from `principal_tid`;
  a grant write or revocation from it is rewritten, and an admission lookup
  refuses a `sessionTenantId` other than the principal's home tenant.
- The cross-tenant identity bearer: its `native_cli_target_tid` differs
  from its `tid` (above).
- Session self-service (`/v1/accounts/sessions/*`) with anything but an ID
  token.
- A CLI refresh token: the CLI login issues none.

**What the API must do (S5)** before this flag is turned on, in the same
promotion (revision 12, condition 15):
- keep its own deny-by-default route table for native CLI bearers;
- take `sid`, `ver`, `tid`, `tver`, `native_client_id` and
  `native_cli_target_tid` from verified claims only, and forward
  `native_client_id` (or `""`) as `authentication.nativeClientId` and
  `native_cli_target_tid` as `authentication.nativeTargetTenantId` (omitted
  for a Console bearer) on every grant write, revocation and authenticated
  lookup;
- never forward to the grants client a bearer whose `native_cli_target_tid`
  differs from its `tid` (refuse the request before the lookup), and never
  forward a bearer that carries a native marker without
  `native_cli_target_tid`;
- count a missing `principal_tid`, or one that differs from `tid`, as
  rewritten.

**Rollback.** Turn the flag off. The API must stop sending
`nativeClientId` and `nativeTargetTenantId` first, or every authenticated
call answers 400. Turning it off also stops CLI admission (ADR-0031
revision 12 records the CLI-token change as one-way for that reason) and
lifts the administrative-route refusal.

## Lookup contract `platform-update-grants.tikti/v1`

The wire format is `docs/openapi/platform-update-grants.yaml`.
- **Purpose** (ADR-0031 revision 8, Phase 2a). Every lookup carries
  `purpose`, with no default:
  - `admission`: the API accepts an apply, a rollback or a license change.
    `authentication` is required; an admission lookup without it answers
    `granted: false`, without `stepUpRequired`, even for a valid grant.
  - `recheck`: the API re-checks an accepted operation before a stage.
    `authentication` may be omitted; when present it is proven as for
    admission.

  A missing or unknown `purpose` answers `granted: false`.
- **Input:** `version`, `purpose`, `principal`, `role`, `scope`; `cluster`, required
  for WORKLOAD_ADMIN and forbidden otherwise; and optionally `authentication`
  (`sessionId`, `tokenVersion`, `sessionTenantId` and `tenantVersion`: the
  bearer's `sid`, `ver`, `tid` and `tver`; and, only while
  `codeAdminCLISessionBinding` is on, `nativeClientId` and
  `nativeTargetTenantId`, see [Native CLI bearers](#native-cli-bearers)). In a lookup, `sessionTenantId` is
  required with `authentication` and must be the tenant the role belongs to:
  the principal's home tenant (`companyId`), which "Live principal" binds to
  the operator tenant or to the cluster's tenant. `tenantVersion` is absent
  when the token has no `tver` (read as 0).
- **Live owner.** `cluster` is the cluster's current owner as the API reads it
  from the Cluster's `spec.owner` (cluster UID, `type`, installation ID and, for
  a tenant's cluster, tenant ID, tenant UID and attaching principal). It must
  equal the owner snapshot recorded on the grant, field for field. A recreated
  tenant (new UID), a re-attached cluster or a changed owner `type` leaves the
  grant without effect, provided the API sends the live Tenant UID (see
  Invariants, "The API must send the live Tenant UID").
- **Live principal.** Every lookup, with or without `authentication`, reads the
  principal's user record and re-applies the grant-time grantee rules
  (Invariants, "The grantee") through the same code path, so the two cannot
  diverge (ADR-0031 §1: platform-admin authority can neither grant nor hold).
  The principal must exist, be `ACTIVE` and human (not a machine subject, a
  non-password/SAML `authSource` or a workload account), hold the role
  `COMPANY_ADMIN` or `COMPANY_EMPLOYEE` (never `ADMIN`, empty or unknown) and
  have the right `companyId`: the operator tenant for an installation-scope
  role, the tenant ID the grant recorded for WORKLOAD_ADMIN on a tenant's
  cluster. A holder later promoted to platform-admin, moved out of the
  operator tenant or to another tenant, or whose role is emptied is not
  granted. So is a
  principal whose record or workload-account check cannot be read, or a
  service built without that check.
- **Output:** `version` and `granted`, plus `grantId` and `grantor` when it is
  granted, and `authenticatedAt` when the request carried authentication.
- With `authentication`, `granted` also requires
  [recent authentication](#recent-authentication), including the same `tver`
  rule as a grant write: the bearer's `tver` for `sessionTenantId` must equal
  the principal's current tenant version. If the grant is valid and only that
  proof fails, the answer is `granted: false` with `stepUpRequired: true`. `stepUpRequired` is never set without a valid grant,
  nor when the proof failed for another reason (inactive user, unavailable
  registry, proof not configured). The field is additive and the route is
  first served in Phase 2a, so the version stays `v1`.
- **The admitted grant** (CFP-121 Phase 3 follow-up). A `recheck` may carry
  `grantId`, the grant ID its admission answered and the API recorded
  (`spec.plan.stages[].admission.grantId`). It is then granted only if that
  exact grant is still the active grant of (`principal`, `role`, `scope`) and
  passes every check above (live owner, live principal, and with
  `authentication` the role's tenant and the proof). A grant revoked and
  granted again under a new ID, or the ID of any other grant, answers
  `granted: false`. `grantId` on an `admission`, or outside the store's ID
  grammar, answers `granted: false`. Every refusal of a request that named a
  grant carries `reason`, from a closed list:
  | `reason` | When |
  |---|---|
  | `PlatformUpdateGrantNotActive` | no grant of the key, or the grant in force has another ID |
  | `PlatformUpdateGrantMismatch` | the grant is in force but the owner sent differs from the owner it recorded (another tenant, a recreated tenant, a re-attached cluster, another owner type), or the session is not in the role's tenant |
  | `PlatformUpdateStepUpRequired` | as `stepUpRequired: true` |
  | `PlatformUpdateGrantDenied` | the principal is no longer an eligible grantee, the record is not authority, the scope is outside the policy, or the authentication was refused |
  | `PlatformUpdateGrantInvalid` | a malformed request |
  | `PlatformUpdateGrantsUnavailable` | a store, user-store or deadline failure; the caller may retry |

  A request without `grantId` is answered exactly as before and never carries
  `reason`. Both fields are additive and served only while
  `platformUpdateGrants.enabled` is true, so the version stays `v1`. Order:
  Tikti first; an API that sends `grantId` to a Tikti without the field gets
  400 (unknown field), which is "not granted", fail closed.

The lookup fails closed. Every one of these answers `granted: false`, with no
ID or grantor:
- an unknown version, purpose, role or scope;
- `purpose: admission` without `authentication`;
- a scope outside the policy;
- a WORKLOAD_ADMIN lookup without `cluster`, or with an owner that differs
  from the grant's; any other role with `cluster`;
- a principal that is no longer an eligible grantee (see "Live principal"),
  or a user store or workload-account check error;
- a missing or invalid record;
- a store error;
- a 2-second timeout;
- a cancelled caller;
- a panic;
- with `authentication`: a missing or malformed `sessionTenantId`, a
  `sessionTenantId` other than the principal's home tenant (no
  `stepUpRequired`), an unreadable tenant version, or any failure of the proof (with
  `stepUpRequired` only as described above).

The caller must also treat any non-200 answer, or a body it cannot decode, as
"not granted".

## Notification event

`tikti.platform-update-grant.created.v1` is built for every WORKLOAD_ADMIN
grant. Its fields:
- `grantId`, `clusterUid`, `role`, `principal`, `grantor`, `basis` and
  `grantedAt`;
- `recipients`: the cluster's WORKLOAD_ADMINs read atomically with the write,
  including the new grantee, sorted, de-duplicated and at most 64.

The delegated grant route returns it; the API delivers it.

## ProvisionedBy backfill

Every workload account must carry the marker before
`platformUpdateGrants.enabled` is first set. Without it, an account that
predates the marker is a workload account only while it still holds its
broker's registration role; if the role is removed or the broker
configuration changes, it would read as a human grantee.

**Choice: an explicit, idempotent admin task**, not a startup check. A
startup check alone could never pass on an installation whose workload
accounts all predate the marker, and a backfill at server startup would write
user records from every replica. The task runs once, serves no traffic and
exits:

```sh
tikti -f /etc/tikti/tikti.yaml -backfill-platform-update-provisioned-by
```

- It scans every password user of the identity directory (`users_v2`, where
  the BFF creates accounts) and applies the grant service's own
  classification. An unmarked user that holds a configured broker's
  registration role in the broker's tenant
  (`workloadAccountBFF.clients`, read even while the BFF is disabled) gets
  `provisionedBy: workload-account-bff-backfill`.
- The write changes only `provisionedBy` and bumps `revision`, under
  `WATCH`, keeping every other stored field byte for byte. The bump makes a
  directory writer holding an older copy fail with a version conflict instead
  of erasing the marker. A user already marked is never rewritten.
- A verification pass scans again and fails if any unmarked user is still
  classified as a workload account.
- Any store or role-read error stops the run with a non-zero exit; it never
  guesses. A second run marks nothing.
- The output is counts and the IDs of the users it marked; never an e-mail
  address or a credential.
- Only after a passing verification it stores the **backfill record** at
  `platformUpdateGrants:v1:provisionedByBackfill`: `schemaVersion` (1),
  `generation`, `verifiedAt` (UTC), `marked` (accounts this run marked),
  `verified` (users carrying a marker in the verification pass) and `scanned`.
  The write succeeds only if the stored record's `generation` is still the
  one the run read when it started, so an invalidation written during the run
  is never overwritten; the run then fails and is simply run again.

**The record is enforced.**
- With `platformUpdateGrants.enabled: true`, Tikti refuses to start without
  the record, or with one it cannot read or that does not decode strictly
  under schema version 1. The error is
  `platformUpdateGrants.enabled requires a verified provisionedBy backfill record`,
  and the log line names the task to run. With the flag off, startup is
  unchanged.
- The workload account BFF creates every new account with
  `provisionedBy: workload-account-bff`, so new accounts keep the record
  valid.
- Every workload-account check of the grant service (grantee, delegating
  grantor, revoking holder, bootstrap and every lookup) reads the record
  first and fails closed (`ErrPlatformUpdateProvisionedByUnverified`; a grant
  write answers unavailable, a lookup not granted) unless it is present and
  not invalidated.
- If such a check finds an **unmarked** user that the fallback classifies as
  a workload account, the verification no longer holds: the service writes
  `invalidatedAt` and `invalidatedFor` (that user's ID; the first cause is
  kept) into the record, logs
  `platform update grants: failing closed: unmarked workload account user=<id> ...`,
  and from then on every check, on every replica, fails closed.
- **Recovery:** run the task again. It marks the account, verifies, and
  stores a fresh record with the next `generation`; grants resume without a
  restart. An invalidated record does not stop Tikti from starting, so the
  rest of the identity service stays available while grants fail closed.
- A malformed record also blocks the task (it never overwrites what it
  cannot read). Inspect the key, delete it deliberately, and re-run the task.
- Revocation by the retire path (`revoke-retired`, a machine call) does not
  read the record, so retiring a cluster still removes its grants.

**Rollout order.** Deploy this release with the flag off; run the task; then
enable the feature. The startup check enforces the order. **Residual:** a pre-marker workload account that has
already lost its broker role cannot be told from a human by any stored fact,
by this task or by the fallback. It must also pass every other grantee rule
(active, the operator or cluster tenant, no platform-admin role) and still
needs an explicit grant from a holder.

**Rollback.** The marker and the record are additive and read only by this
feature; leaving them in place is harmless.

## Configuration

```yaml
platformUpdateGrants:
  enabled: false                 # mounts the grant routes
  installationId: code           # the only MASTER_ADMIN scope
  licenseInstallationId: code    # Code's installation; LICENSE_ADMIN exists only where it equals installationId
  operatorTenantId: codecompany  # the only home tenant of MASTER_ADMIN, LICENSE_ADMIN and installation-cluster WORKLOAD_ADMIN
  freshAuthentication:
    maxAgeSeconds: 900           # 60..3600
    allowSingleFactor: false     # true drops the MFA requirement
  bootstrapWorkload:             # the only caller of the bootstrap grants
    clusterRef: code-master      # the trusted workload-identity provider's clusterRef
    namespace: code-foundry
    serviceAccount: platform-bootstrap
    serviceAccountUid: 9d2f0c1e-0000-4000-8000-00000000000a  # the ServiceAccount object's UID
```

Identifiers, the window, `operatorTenantId` (never the retired `default`
tenant) and `bootstrapWorkload` (all four fields) are validated at startup even
while the feature is disabled. `enabled: true` requires `installationId`,
`operatorTenantId`, `bootstrapWorkload`, `iam.audit.enabled`,
`iam.sessions.enabled` and, unless `allowSingleFactor` is true,
`iam.mfa.enabled`; at startup `bootstrapWorkload.clusterRef` must also name a
trusted workload identity provider, and the
[ProvisionedBy backfill](#provisionedby-backfill) record must exist.

## Access reviews

The access-review mechanism (docs/iam/09) is not generic enough to carry
these grants, so they are not a reviewable entitlement yet:
- a review snapshots one tenant's identity-directory assignments through a
  single `AssignmentCatalog` per service; installation-scoped grants
  (MASTER_ADMIN, LICENSE_ADMIN, installation clusters) have no tenant;
- reviewers need `code-admin:identity:write` on the tenant (or platform
  provenance), and completing a review removes assignments. That would let a
  tenant identity administrator, or platform-admin authority, revoke a grant,
  which ADR-0031 §1 reserves to the dedicated endpoints and the role holders.

## Later phases

- The API client: forward `tikti_platform_privilege`, `scope`, `sid`, `ver`,
  `tid` and `tver` verbatim, and, with `codeAdminCLISessionBinding`,
  `native_client_id` as `authentication.nativeClientId` and
  `native_cli_target_tid` as `authentication.nativeTargetTenantId`; send the cluster's current `spec.owner`, with the
  live Tenant object's UID, on every grant and WORKLOAD_ADMIN lookup; send
  `authentication` on apply, rollback and license changes; map
  `stepUpRequired` to a step-up prompt in the CLI and Console.
- Platform update grants as a reviewable entitlement: a review catalog over
  grant records, reviewed by the role's holders (WORKLOAD_ADMINs for a
  tenant's cluster, MASTER_ADMINs or LICENSE_ADMINs for installation scopes),
  revoking through the dedicated revocation path.
- MFA evidence for federated sessions (SAML `AuthnContext`, OIDC `amr`/`acr`
  from a trusted IdP), if the owner wants federated operators to update.
- Notification delivery (the grant route returns the event; the API delivers
  it).
- Phase 2b (ADR-0031 revision 9): tenant attach and its `attach` route, and
  how the retire path enumerates a retired cluster's grant IDs.
