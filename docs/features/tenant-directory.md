# Tenant user list

Full User serves `GET /api/v1/users` through
[Plane tenant-users](https://github.com/hyperme-sh/plane/pull/229).
User verifies the caller and tenant first. Scoped deployments also check
current tenant administrator authority. Set `HYPERMESH_PLANE_URL` or
`PLANE_SERVICE_URL` to the HTTPS origin and share a dedicated
`PLANE_USER_TENANT_DIRECTORY_TOKEN` only with Plane.

Search matches email, first name or last name. Results include inactive
users and exclude deleted users. A zero limit returns the count alone
with an empty items list. User rejects mismatched pages, deleted or
foreign rows and duplicate IDs. Unavailable or invalid Plane replies
return 503 without falling back to SQL.

Staged User does not serve this route. Authorization and other writes still
use the existing database in full User. Keep full deployment off until
those paths use the same authoritative directory as the list.

## Role assignment and removal

Full User checks live administrator authority before sending either role
change to [Plane tenant-role](https://github.com/hyperme-sh/plane/pull/232)
with the separate `PLANE_USER_TENANT_ROLE_TOKEN`. The public PATCH routes
return 202 with the updated user, 404 for a missing user or role and 409
for duplicate assignment or a removal that no longer matches. User checks
the tenant, user, requested role, operation and resulting role. An invalid
reply returns 503. A write may have committed before a response failed.
Read the current user list before retrying. There is no local write fallback.

## Identity context

For `POST /api/v1/authority/identity-context`, User checks the verified
tenant, actor, bans and network authority. It releases the local session
before checking the subject's active profile through
[Plane tenant-profiles](https://github.com/hyperme-sh/plane/pull/252).
A current network administrator needs no tenant profile. For other actors
a missing profile returns 403 and a directory failure returns 503.
The returned user ID remains the platform identity.

## Self profile

Full User resolves `GET /api/v1/me/profile` through
[Plane tenant-profile](https://github.com/hyperme-sh/plane/pull/241)
with the same directory read credential. User verifies the matched tenant
and retains scoped identity and ban checks before calling Plane. It passes
only the tenant and verified subject. An absent active binding returns
404, a confirmed unavailable tenant returns 403, and an invalid or mismatched response
returns 503. User never provisions a profile or falls back to local SQL.
Staged User does not serve this route.

## Tenant discovery

Full User checks the nightly scope, actor status and network grants before
looking up profiles for `GET /api/v1/authority/contexts`. A network grant
admits its tenant directly. For other eligible tenants User asks Plane for
active profile flags in one [tenant-profiles](https://github.com/hyperme-sh/plane/pull/252)
request after releasing the database connection. More than 128 candidate
profiles returns 503 before sending the request.
A missing profile omits that tenant. A directory outage returns 503 instead
of a partial list. The response contains only tenant and network metadata.

## Auth session membership

When scoped authority is disabled, the private Auth command
`POST /api/v1/internal/identity/session-member` resolves the exact subject
through Plane’s `tenant-profile` and checks `active-ban` for the returned
user ID with `PLANE_USER_BANS_TOKEN`. A confirmed unavailable tenant, missing profile
or current user ban yields no grant. A transport failure or malformed reply
returns 503. The command never opens a local database session in this mode.
The scoped path still requires the existing tenant-switch authorization.

Only Plane’s explicit `Directory tenant unavailable` denial indicates an
absent or inactive tenant. Other profile 403 responses return 503. A rejected
service credential logs the setting name `PLANE_USER_TENANT_DIRECTORY_TOKEN`
without the value or response body.

## Login tenant activity

User asks Plane's private `host-tenant` operation with `scoped=true` and
`PLANE_USER_HOST_TENANT_TOKEN` before opening the login profile transaction.
Only the configured login tenant is checked. Multi-tenant context discovery
keeps its existing local checks.
Plane verifies the active tenant and enabled network in a single snapshot.
User requires the same tenant, request ID and scope with a boolean decision.
An inactive result denies access. A failed or malformed reply returns 503.
This decision alone grants no membership or administrator rights.

Login requires a UUID in `USER_LOGIN_TENANT_ID`, `USER_SCOPED_AUTHORITY_REQUIRED=1`,
and nonblank `KEYCLOAK_ISSUER` and `USER_LOGIN_CLIENT_ID`. Configuration
errors return 503 and log the setting name without its value. A token with
a different issuer or client returns 403.
