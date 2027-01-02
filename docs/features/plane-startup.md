# User staged Plane startup

Set `PLANE_STARTUP_MODE=staged` only for the TEST migration. The image
starts without a database or background consumers. `GET /api/v1/health/`
reports process liveness with `ready: false`. Version reporting remains
available. Readiness and directory, membership writes and account operations return
HTTP 503 with no-store until their Plane contracts are available.
No permission, identity or verification result is inferred from a failed call.
Keep the setting absent on existing deployments.

Track the [Plane migration](https://github.com/hyperme-sh/plane/issues/28).

## Host ban checks

The staged process serves `bans` and [tenant status](#host-tenant-status) at
`POST /api/v1/internal/host-authority`. The caller presents the existing
`HOST_IDENTITY_OWNER_TOKEN_FILE` credential and one tenant header. For bans, User
sends the bounded subject lists to the [Plane predicate](https://github.com/hyperme-sh/plane/pull/66)
at the HTTPS origin in `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` with a
separate `PLANE_USER_BANS_TOKEN`. Missing data, errors or mismatched replies
do not authorize admission. User makes no local database lookup.

Keep this token unset until Plane is authoritative for bans, including
the TEST registration group. The staged process still cannot provide
host membership. The full process retains its existing ban reads and writes.

### TEST Host registration

For the [borrowed lab host](https://github.com/FyberLabs/infra/issues/5378),
Plane calls `POST /api/v1/internal/host-authority/bans` in the staged User
process. This requires `HYPERMESH_DEPLOYMENT_TIER=test`,
`KEYCLOAK_ISSUER=https://auth.test.hyperme.sh/realms/controlplane`,
`USER_SCOPED_AUTHORITY_REQUIRED=1` and two distinct 64-character lowercase
hexadecimal credentials. Plane authenticates with `HOST_IDENTITY_OWNER_TOKEN`.
User calls Plane's active-ban predicate with `PLANE_USER_BANS_TOKEN`.

The v1 request binds the operator tenant and subject to the registration
inventory, including the member ID, one to sixteen groups and no devices.
Only this staged call may use the exact TEST Compose origin
`http://plane:8000`. All other predicate calls still require HTTPS.
A missing or malformed decision stops registration. The route grants
no membership, enrollment or tenant administration.

## Staged operator writes

POST `/api/v1/operator/bans` and `/api/v1/operator/bans/{ban_id}/lift`
forward the original tenant session over private HTTPS to
[Plane](https://github.com/hyperme-sh/plane/pull/70) with a dedicated
`PLANE_USER_BAN_WRITE_TOKEN`. Keep it separate from lookup and host credentials.
Plane verifies the session, tenant and current network grant, checks user bans
for both actor IDs, and commits each change with its audit row. The staged
adapter never retries a write. Reconcile an uncertain outcome before retrying.

Create returns 201 and lift returns 200. Email requests return 503 before
any change because staged mail and mail audit are unavailable. Listing and
history still require the full service. Keep both tokens unset until the
authority data, grants and private HTTPS path are ready. The
[TEST spec](https://github.com/hyperme-sh/spanopticon/pull/254) remains draft.

## Marketplace Host reads in full User

With the TEST issuer, full User answers Auth’s `host-setup` and `host-scope`
identity requests through Plane’s [marketplace membership check](https://github.com/hyperme-sh/plane/issues/100).
The caller uses `AUTH_IDENTITY_OWNER_TOKEN`. User sends `PLANE_USER_HOST_SETUP_TOKEN`
to Plane. Only the marketplace tenant is supported for these TEST requests.
Setup returns the user ID. Scope also returns the bound organization ID.
A missing grant returns null and a failed lookup returns 503. Neither path
queries the local database. Non-TEST deployments keep their existing handlers.

## Signed TEST startup reads in full User

For the fixed TEST owner with a signed `startup-v1` session, full User
uses the [Plane startup scope](https://github.com/hyperme-sh/plane/pull/291)
on every identity-context and organization read or admin check. A missing
grant denies access. User verifies the signed organization and mapping
before returning the identity or role decision. These checks grant no
purchase permission. Key issuance and billing use their own handlers.

## TEST startup owner and renter keys

For the [startup consumer scenario](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md),
the staged process accepts only the v2 owner in tenant
`5554b4d4-13c6-56d8-82b5-8502cb6fa20f`. Set `KEYCLOAK_ISSUER` to
`https://auth.test.hyperme.sh/realms/controlplane`, enable
`STARTUP_IDENTITY_ENABLED=1` and mount the same private mapping as Auth and
[Plane](https://github.com/hyperme-sh/plane/pull/91) at
`STARTUP_IDENTITY_CONFIG_FILE`. Set `HYPERMESH_PLANE_URL` or
`PLANE_SERVICE_URL` to the private HTTPS origin or `http://plane:8000`
inside TEST Compose.

With that exact TEST issuer, full User mounts the same four startup handlers
as staged User. Reconciliation and scope use Plane's organization grants.
A missing Plane credential or unavailable Plane service returns 503. A TEST
mapping cannot select local reconciliation if the issuer is missing or differs.
Direct reconciliation and broker binding also check the mapping and runtime
issuer before opening a local scope. Either TEST issuer routes ownership to
Plane, so these database helpers cannot create a second grant.
Full User retains its own key authority routes. This change leaves the full
TEST rollout disabled while other fixture and authority paths still use local data.

Each POST under `/api/v1/internal/startup/` takes the mapping SHA-256 in
`mapping_sha256`. User checks the document before calling the corresponding
Plane operation under `/api/v1/hypermesh/internal/user/startup/` with
`PLANE_USER_STARTUP_TOKEN` and the isolated tenant header.

| Operation | Bearer credential | Additional request fields |
| --- | --- | --- |
| `reconcile` | `USER_STARTUP_TOKEN` | None |
| `status` | `USER_STARTUP_READ_TOKEN` or `USER_STARTUP_TOKEN` | None |
| `bind` | `AUTH_IDENTITY_OWNER_TOKEN` | `subject` |
| `scope` | `USER_STARTUP_READ_TOKEN` | `subject`, `tenant_id`, `organization_id` |

Use distinct credentials. Each startup token supports a `_FILE` setting
that takes precedence over its environment value. The mapping and these
mounts must be single-link files owned by the runtime account with mode
0400 or 0600. Auth can bind only the declared broker UUID. A mismatched
person, subject, organization or mapping cannot authorize a session.

Plane sends its separate `API_KEYS_AUTHORITY_TOKEN_FILE` credential
(64 lowercase hexadecimal characters in a private file) and `X-Tenant-ID`
to `POST /api/v1/internal/key-authority`. For the fixed TEST owner,
full and staged User both read the current organization
membership from Plane on each request. Only the declared owner's
`startup-v1` organization selection can read the inventory for the selected organization.
Mint, use and management require a current admin membership in the
declared hyperme.sh organization and the existing ended TEST lease.
A missing or incorrect TEST issuer cannot fall back to a local startup grant
for this tenant. Full User refuses these TEST requests if the production
authority generation is configured. Prepare that lease before issuing the key. User strips the private lease
field from Auth scope responses and refuses purchase-enabled memberships. No network,
service or deployment key permissions are available here. The staged
process still reports partial readiness.

For the separate Gateway control TEST tenant, both modes require the fixed
`gateway-control-v1` subject, organization and current member grant. This
allows inventory reads and renter key mint and use only. Management,
admin rights, purchase permission and a startup lease are refused.

With `USER_SCOPED_AUTHORITY_REQUIRED=1` and Auth tenant-session verification
configured, `POST /api/v1/authority/identity-context` verifies the signed
hyperme.sh organization session and rechecks current membership through
Plane for lease history. It returns person and tenant identity only.
`POST /api/v1/authority/check` supports organization read and admin checks
only within the signed organization. Billing context remains unavailable.

## Existing TEST Host grants

For the TEST issuer, Auth may request only the existing marketplace Host
grant through the staged identity enrollment route. The session lookup
rechecks the subject independently. Both call the [Plane membership
contract](https://github.com/hyperme-sh/plane/pull/101) with a fresh request
ID and a distinct service credential. Missing authority fails closed.
The operator creates accounts and binds organizations. Neither request
changes membership, approves registration or enrolls a device.

The [TEST spec](https://github.com/hyperme-sh/spanopticon/pull/283) checks
the existing owner, an unknown subject and the same owner again after grant
confirmation. The caller uses the Auth identity credential. Only User and
Plane share `PLANE_USER_HOST_SETUP_TOKEN`. See the
[startup architecture](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md).

## Private ACL group membership

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
both User modes serve `POST /api/v1/internal/acl/group-membership`.
ACL supplies `ACL_MEMBERSHIP_LOOKUP_TOKEN` and one canonical `X-Tenant-ID`
matching the body. User forwards the verified subject, tenant UUID and group
UUID to [Plane #102](https://github.com/hyperme-sh/plane/pull/102) with
a separate `PLANE_USER_MEMBERSHIP_TOKEN` over HTTPS using `HYPERMESH_PLANE_URL`
or `PLANE_SERVICE_URL`. Only an explicit boolean is a decision. Plane errors
return 503. No membership result is cached.

Deploy only where Plane has the authoritative directory and current membership
writes. An independent directory would make grants and revocations stale.
This change does not switch directory writes or enable ACL traffic.

## Administrator group changes

In full User, POST and DELETE on `/api/v1/users/{user_id}/groups/{group_id}`
still require live administrator authorization. User sends one change to
[Plane #104](https://github.com/hyperme-sh/plane/pull/104) with a dedicated
`PLANE_USER_MEMBERSHIP_WRITE_TOKEN` and the verified tenant. Plane commits
the membership and event together. Duplicate adds return 409 and missing
targets return 404. On ambiguous failure, check current state before retrying.
There is no automatic retry or local fallback.

Keep staged writes disabled. Before full rollout, verify the authoritative
directory, the Plane User event relay and the write credential. The existing
directory reads, operator edits and enrollment still depend on local storage.
Do not split grants and revocations between independent directories.

The staged app binds the shared identity settings before serving scoped
requests. The identity-context endpoint verifies the Auth tenant session
using the existing exchange settings and checks current membership through
Plane. A rejected session cannot authorize a lease read. This path needs no
User database connection or extra credential.

## Synthetic TEST renter ban lookup

For the scheduled startup checkout-principal read, staged User accepts
`POST /api/v1/internal/host-authority/startup-bans` only for the declared
startup tenant and person with no group or device subjects. It requires
startup identity enabled and the same TEST issuer and separate service
credentials as the registration reader. It queries Plane's active-ban
operation and returns the bound decision with caching disabled. A missing
decision fails closed. The registration endpoint retains its original scope.
This check does not enroll a device or initiate payment.

## TEST Host membership probe

Only an unchanged existing membership returns success. The loopback probe
exits with 20 for a valid empty lookup, 21 for denied service authorization,
22 for another HTTP failure, 23 for a nonempty negative control, 24 for
unexpected confirmation, 25 for changed membership and 26 for transport
failure. Other failures return 1. No failure prints response data. An empty
lookup stops before confirmation and never grants membership.

## Host tenant status

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
both staged and full User workers resolve `tenant-active` through
[Plane](https://github.com/hyperme-sh/plane/pull/195) over HTTPS using
`PLANE_USER_HOST_TENANT_TOKEN`. User supplies the configured scope mode
and verifies the echoed tenant, request ID and mode. Scoped reads require
an active tenant on an enabled network. Unscoped reads preserve null for
an unknown tenant. A failed or mismatched response returns 503 without a
local database fallback. The private HTTP exception for the TEST registration
ban check does not apply to tenant status. An HTTP-only Plane origin returns
503. Tenant status grants no membership or host access.
See the [full worker integration scenario](https://github.com/hyperme-sh/spanopticon/pull/337).

## Schema provisioning

Plane owns migrations under [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md).
The standalone User authority, API-key and startup schema commands exit with
an error before reading credentials. Infra's legacy identity bootstrap still
calls the Python installers directly while that path moves to Plane.

Plane migration 0078 provisions wallet command outcomes. User no longer
ships the wallet schema installer. Existing full workers still use local
wallet transactions and require the existing table and its retained results.

[Plane migration 0053](https://github.com/hyperme-sh/plane/blob/main/products/hypermesh/src/hypermesh_service/migrations/0053.sql)
owns the identity baseline and scope tables. User no longer includes the
standalone baseline command or scope installer. The older schema with
service-specific event tables remains a test fixture only. This change
does not move live outbox writes or alter existing databases.

The [TEST topology planner](../test-fixture-topology.md) compares manifests
offline. User no longer accepts a database URL file to adopt a tenant or
apply or reverse a topology change. Other fixture commands still use the
shared tenant and network scope helper.

## Retired TEST fixture commands

The User package no longer provisions the second host, Visor desktop member,
Flags run member, or s3r.ch forum host and renter through standalone database
commands. The [first-login fixture](../first-login-test-fixture.md) is
also confined to regression tests. This does not change deployed identities
or grants.

The canonical User seed, Portal Switch and [registration ban](../test-registration-ban-fixture.md)
builders now live only under `tests/historical_fixtures`. Resetting TEST does
not run them. Plane supplies the startup memberships and normal membership
changes go through its [membership API](https://github.com/hyperme-sh/docs/blob/main/architecture/organization-memberships.md).
Existing rows are untouched. The retired registration identity cannot receive
host authority from a historical User grant.

## Rebuilding TEST fixtures

The broker command remains available while [#250](https://github.com/hyperme-sh/user-service/issues/250)
is open. After the canonical TEST generation, tenant and
provider identities exist, the broker command can recreate its bindings.
Normal startup does not run them.

- `python -m user_service.startup_github_fixture --input DECLARATION` provisions
  the GitHub broker member with `USER_TEST_GITHUB_MEMBER_ENABLED=1`.
  For the synthetic member resolved by Auth's `/startup/identity/synthetic-member`
  route, append `--synthetic` and set `USER_TEST_NIGHTLY_MEMBER_ENABLED=1`.
  Both modes read `USER_FIXTURE_DATABASE_URL` and require a declaration with
  `activation` and `broker` matching the installed generation and provider.

## Account closure

The Plane startup path now mounts the same account and operator closure
routes as the full service. The private authority verifies the original
caller and handles mutations. Guard queries require the existing reader
credential. Existing enablement settings still apply. Full-service SQL
connections use driver defaults and retain the PgBouncer statement settings.
