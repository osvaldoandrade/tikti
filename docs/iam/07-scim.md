# IAM-07 — SCIM 2.0 provisioning and deprovisioning

Status: Implemented (feature flag `iam.scim.enabled`, default **off**)
Related: `docs/12_saml_federation_hld.md` (SCIM deferred to v2), IAM-04

## 1. Problem

SAML users are created just-in-time at first login and are never removed:
when an employee leaves, the IdP stops authenticating them but their Tikti
principal, roles and any live session remain until expiry. Enterprise
customers expect the IdP (Okta, Entra ID, Google) to push joiners, movers and
leavers through SCIM 2.0 (RFC 7643/7644).

## 2. Goals

1. Per-tenant SCIM 2.0 service provider at `/scim/v2/{tenantId}` with
   `Users` and `Groups` (create, read, list with `eq` filters and paging,
   replace, patch, delete) plus discovery (`ServiceProviderConfig`,
   `ResourceTypes`, `Schemas`).
2. SCIM users are **the same principals** SAML JIT creates
   (`UpsertFromSAML(tenant, userName, email, …)`): `userName` must equal the
   SAML NameID, so a pushed user and their next SAML login converge on one
   identity.
3. **Deprovisioning**: `active=false` or `DELETE` suspends the principal and
   bumps `tokenVersion` (every idToken/access token/refresh family dies);
   suspended users cannot sign in through SAML. `active=true` re-enables.
4. **Groups → roles**: a user's tenant role is derived from the display names
   of the SCIM groups they belong to, using exactly the SAML role semantics
   (`tenantScopedSAMLRole`).
5. Authentication with a per-tenant **SCIM bearer token** issued by a tenant
   administrator, shown once, stored as SHA-256, rotatable and revocable.

Non-goals: bulk operations, sorting, complex filters (`and/or`, `co`, `sw`),
ETags, enterprise extension attributes, and provisioning of password users.

## 3. Resource mapping

| SCIM | Tikti |
|---|---|
| `User.id` | user id (`localId`) |
| `User.userName` | SAML external subject (NameID) |
| `User.emails[primary].value` (or `userName` if it is an e-mail) | `email` |
| `User.active` | `status` ACTIVE / SUSPENDED |
| `User.externalId`, `name`, `displayName` | stored in the SCIM record |
| `Group.displayName` | tenant role name for members |
| `Group.members[].value` | user ids |

## 4. Architecture

```
internal/iam/scim/
  domain.go       resources, schemas, SCIM errors (pure)
  filter.go       `attr eq "value"` parser (pure)
  ports.go        Store, Directory, TokenStore
  service.go      use cases (Users, Groups, role recomputation)
  redis_store.go  SCIM records + group membership + tokens
  http.go         RFC 7644 delivery (application/scim+json, error schema)
internal/app/iam.go  Directory adapter over the user repository
```

Redis layout:

```
iam:scim:v1:token:{tid}            SHA-256 of the bearer secret
iam:scim:v1:user:{tid}:{id}        SCIM user record (JSON)
iam:scim:v1:users:{tid}            SET of user ids
iam:scim:v1:username:{tid}:{name}  id (uniqueness, filter)
iam:scim:v1:group:{tid}:{gid}      SCIM group record (JSON, members)
iam:scim:v1:groups:{tid}           SET of group ids
```

## 5. API

| Method | Path |
|---|---|
| POST | `/v1/admin/tenants/{tid}/scim/token` (X-API-Key + admin bearer + identity:write) → `{token}` once |
| DELETE | `/v1/admin/tenants/{tid}/scim/token` (same) |
| GET | `/scim/v2/{tid}/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` |
| POST/GET | `/scim/v2/{tid}/Users` (`filter=userName eq "x"`, `startIndex`, `count`) |
| GET/PUT/PATCH/DELETE | `/scim/v2/{tid}/Users/{id}` |
| POST/GET | `/scim/v2/{tid}/Groups` (`filter=displayName eq "x"`) |
| GET/PUT/PATCH/DELETE | `/scim/v2/{tid}/Groups/{id}` |

PATCH supports `add`/`replace`/`remove` for `active`, `displayName`,
`name.*`, `emails`, `externalId` (Users) and `displayName`, `members`
(Groups), with and without `path` — the subset emitted by Entra ID and Okta.

## 6. Security

* The bearer token is tenant-bound: `scim_<tid>.<secret>`; the path tenant must
  match and the hash must match (constant time). Every failure is `401`.
* SCIM never creates password users and never grants platform roles: the SAML
  role mapper already confines roles to tenant scope.
* All mutations are visible in the audit trail (`scim.*` events).

## 7. Configuration

```yaml
iam:
  scim:
    enabled: false
    maxPageSize: 200   # 1..1000
```

## 8. Test plan

* Filter parser; PATCH operation matrix (Entra/Okta shapes).
* Service: create → SAML principal exists; duplicate userName → 409;
  deactivate → suspended + tokenVersion bumped; reactivate; delete →
  suspended and 404 afterwards; group membership → role recomputation;
  member removal on user delete.
* HTTP: token issuance/rotation/revocation, wrong tenant / wrong token → 401,
  SCIM error schema and content type, list paging.
