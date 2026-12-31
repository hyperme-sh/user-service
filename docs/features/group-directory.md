# Group directory

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
full User serves `GET /api/v1/groups/{group_id}/members` and
`GET /api/v1/users/{user_id}/groups` using the private
[Plane directory](https://github.com/hyperme-sh/plane/pull/107). User retains
tenant and caller authorization. The roster accepts pagination. User assignments return all groups.

Set `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` and the dedicated
`PLANE_USER_GROUP_DIRECTORY_TOKEN`. Neither the boolean check nor membership
write token grants directory access. A missing target returns 404. Plane
errors, inconsistent pages or replies over 8 MiB return 503 without SQL
fallback. The existing public page model limits a user to 500 returned groups.

For scoped user assignments, User checks current identity and bans before
looking up the verified subject through [Plane tenant-profile](https://github.com/hyperme-sh/plane/pull/241)
with `PLANE_USER_TENANT_DIRECTORY_TOKEN`. Only a matching active tenant
profile grants self-access. A different or absent profile requires current
tenant administrator authority. A failed profile read stops the request.

Staged mode does not expose these routes. Keep full rollout off until Plane
has the authoritative directory. Account lookup, operator edits, legacy portal
controls and enrollment still use local storage.

Full User also serves group detail and paginated search through
[Plane group-detail and group-search](https://github.com/hyperme-sh/plane/pull/123)
with the same credential. User verifies the returned tenant, requested group
or search parameters, page size and unique group IDs. Missing detail returns
404. A failed search or inconsistent reply returns 503 without a local retry.
The existing live role check still uses local persistence.

After checking live administrator authority, full User sends group creation
to [Plane](https://github.com/hyperme-sh/plane/pull/126) using
`PLANE_USER_GROUP_CREATE_TOKEN`. It returns 201 only for a new group ID
with the requested tenant, role, name and description. A missing or foreign
role returns 404 and a duplicate name returns 409. User never retries a failed
write locally. Operator assignment by name still uses the local repository.
