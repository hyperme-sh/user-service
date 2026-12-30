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

Staged User does not serve this route. Authorization and writes still
use the existing database in full User. Keep full deployment off until
those paths use the same authoritative directory as the list.
