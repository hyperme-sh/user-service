# Organization directory

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
full User reads tenant-wide organization pages, support directory results
and organization detail through [Plane](https://github.com/hyperme-sh/plane/pull/128).
Configure `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` and
`PLANE_USER_ORG_DIRECTORY_TOKEN`. Invalid scope or page data and transport
failures return 503. Missing detail returns 404.

User retains authorization. The nightly binding requests only the declared
organization and treats a missing match as an empty page. Non-admin members
still use the restricted membership query. Organization creation and identity
provider links remain local. Keep full rollout disabled pending those writes.
