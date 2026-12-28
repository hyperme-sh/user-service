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

Staged mode does not expose these routes. Keep full rollout off until Plane
has the authoritative directory. Account lookup, operator edits, legacy portal
controls and enrollment still use local storage.

Full User also serves group detail and paginated search through
[Plane group-detail and group-search](https://github.com/hyperme-sh/plane/pull/123)
with the same credential. User verifies the returned tenant, requested group
or search parameters, page size and unique group IDs. Missing detail returns
404. A failed search or inconsistent reply returns 503 without a local retry.
Group creation and the existing live role check still use local persistence.
