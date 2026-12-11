# Platform update grants (CFP-121, ADR-0031 §1)

Tikti stores the explicit grants that let `cf update` change an installation's
platform components. The API reads them live: at admission, before it signs
each stage, and on every license change. The normative decision is platform
ADR-0031 §1. This chapter documents what Tikti implements in Phase 1.

**Phase 1 status.** The domain, the store, the service, the configuration and
the lookup wire contract exist. No route is registered, even with
`platformUpdateGrants.enabled: true`; `internal/app` has a test for this.
Phase 2 adds the routes, the API client and the delivery of notifications.

## Roles and scopes

| Role | Scope | First grant | Later grants |
|---|---|---|---|
| `MASTER_ADMIN` | this installation's ID (`installationId`) | `bootstrap`, by `@installation-bootstrap`, only while no MASTER_ADMIN exists | `delegated`, by a current MASTER_ADMIN of the same installation |
| `WORKLOAD_ADMIN`, a tenant's cluster | the Cluster UID (canonical lowercase UUID) | `attach`: the attaching principal grants itself, once, only while the cluster has no WORKLOAD_ADMIN | `delegated`, by a current WORKLOAD_ADMIN of that cluster |
| `WORKLOAD_ADMIN`, an installation cluster | the Cluster UID | none | `delegated`, by a current MASTER_ADMIN of the installation |
| `LICENSE_ADMIN` | `licenseInstallationId`, only when it equals `installationId` (Code) | `bootstrap`, as for MASTER_ADMIN | `delegated`, by a current LICENSE_ADMIN |

## Invariants (enforced in `pkg/domain/platform_update_grant.go`)

- **Explicit only.** The lookup and every entitlement check read only grant
  records. No tenant role, membership, group or `platform-admin` implies a
  grant, and no role implies another: MASTER_ADMIN implies neither
  LICENSE_ADMIN nor WORKLOAD_ADMIN.
- **Not through `platform-admin`.** A grant request whose session carries any
  `tikti_platform_privilege` is refused, for every role. A tenant's cluster is
  administered only from a session in that tenant, by its WORKLOAD_ADMINs;
  MASTER_ADMIN does not reach it.
- **No rewritten-tenant session.** Tikti does not rewrite tenants; the API
  does, on its platform-admin tenant-target path. The API passes the session
  it accepted:

  | Field | Source |
  |---|---|
  | `principalTenantId` | the token's `principal_tid` |
  | `sessionTenantId` | the token's `tid` |
  | `tenantRewritten` | true when the API substituted the tenant |
  | `platformPrivilege` | the token's `tikti_platform_privilege`, or empty |

  The session counts as rewritten, and the grant is refused, when
  `tenantRewritten` is true, either tenant is empty, or they differ.
- **Bootstrap** carries no session and only the reserved grantor
  `@installation-bootstrap`, which is outside the principal grammar.
- **Tenant identity.** A WORKLOAD_ADMIN grant records the cluster owner
  (installation ID, owner kind, tenant ID and UID, attaching principal). A
  delegated grant must name the same owner as its grantor's record, so a
  recreated tenant (new UID) or a changed owner invalidates delegation.
- **Records.** A stored record that does not decode strictly, disagrees with
  its key, or no longer validates under the current policy is never
  authority.

## Storage

Additive Redis keys; no existing key is read or written, so there is no
migration:

```text
platformUpdateGrants:v1                       HASH  <role>/<scope>/<principal> -> grant JSON
platformUpdateGrants:v1:scope:<role>/<scope>  SET   principals holding <role> on <scope>
```

A grant record has `id` (`pug_<uuid>`), `principal`, `role`, `scope`,
`basis` (`bootstrap`, `attach` or `delegated`), `grantor`, `grantedAt` (UTC)
and, for WORKLOAD_ADMIN, `cluster`. One Lua script writes a grant
atomically, and only when all of these hold:
- the grant is absent;
- the scope is vacant, when the basis requires it;
- the grantor's entitling record is byte-identical to the one the service
  validated;
- the scope holds fewer than 64 holders.

Grants are never overwritten. Revocation is not in Phase 1.

**Rollback.** Revert the commit. The keys are unused by every other path;
deleting them removes only these grants.

## Lookup contract `platform-update-grants.tikti/v1`

The wire format is `docs/openapi/platform-update-grants.yaml`.
- **Input:** `version`, `principal`, `role`, `scope`.
- **Output:** `version` and `granted`, plus `grantId` and `grantor` when it is
  granted.

The lookup fails closed. Every one of these answers `granted: false`, with no
ID or grantor:
- an unknown version, role or scope;
- a scope outside the policy;
- a missing or invalid record;
- a store error;
- a 2-second timeout;
- a cancelled caller;
- a panic.

The caller must also treat any non-200 answer, or a body it cannot decode, as
"not granted".

## Notification event (type only)

`tikti.platform-update-grant.created.v1` is built for every WORKLOAD_ADMIN
grant. Its fields:
- `grantId`, `clusterUid`, `role`, `principal`, `grantor`, `basis` and
  `grantedAt`;
- `recipients`: the cluster's WORKLOAD_ADMINs read atomically with the write,
  including the new grantee, sorted, de-duplicated and at most 64.

Delivery is Phase 2.

## Configuration

```yaml
platformUpdateGrants:
  enabled: false                 # reserved for the Phase 2 routes
  installationId: code           # the only MASTER_ADMIN scope
  licenseInstallationId: code    # Code's installation; LICENSE_ADMIN exists only where it equals installationId
```

Identifiers are validated at startup even while the feature is disabled.
`enabled: true` requires `installationId`.
