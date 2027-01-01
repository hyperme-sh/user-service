# Organization directory

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
full User reads tenant-wide organization pages, support directory results
and organization detail through [Plane](https://github.com/hyperme-sh/plane/pull/128).
Configure `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` and
`PLANE_USER_ORG_DIRECTORY_TOKEN`. Invalid scope or page data and transport
failures return 503. Missing detail returns 404.

User retains authorization. The nightly binding requests only the declared
organization and treats a missing match as an empty page. For non-admin members
and native discovery, Plane restricts results to the verified subject’s active
memberships via [member-organizations](https://github.com/hyperme-sh/plane/pull/248).
Without an active profile native discovery returns 403 and scoped listing
returns an empty page. Keep staged routing unchanged.

Organization creation uses `PLANE_USER_ORG_CREATE_TOKEN`. The existing
administrator checks and TEST fixture provisioning restriction run before
the [Plane write](https://github.com/hyperme-sh/plane/pull/132).
A duplicate legal name returns 409.

User still normalizes each provider key and checks proof of control before
linking. Link and unlink use `PLANE_USER_IDP_WRITE_TOKEN`. Sign-in matching
and listing use `PLANE_USER_IDP_READ_TOKEN`. User rejects replies for another
tenant, organization or provider key. A duplicate link returns 409 and
a missing match returns 404. Storage failures return 503 without a SQL retry.

For scoped organization reads, administration and lease purchases, User
checks local authority first. Plane must then confirm the organization
belongs to the tenant. A missing organization denies the grant and a
directory failure returns 503. A network administrator still needs explicit
purchase permission. Detail reads reuse the verified row.

## Membership authority

[Plane membership operations](https://github.com/hyperme-sh/plane/pull/272)
serve scoped membership, billing selection and member administration.
User validates the returned tenant, organization, subject and operation.
Membership changes use the existing `PLANE_USER_MEMBERSHIP_WRITE_TOKEN`.
Reads use the organization directory credential. User still checks actor
status, bans and selected scope. The isolated registration fixture retains
its separate setup checks. Full User remains outside staged TEST.

See the [shared contract](https://github.com/hyperme-sh/docs/blob/main/architecture/organization-memberships.md).

Plane migration 0088 must run with legacy User writers stopped before
switching existing grants. See the [migration prerequisites](https://github.com/hyperme-sh/plane/blob/main/docs/features/organization-memberships.md).
The legacy startup /scope endpoint reads only its own reconciled binding
and enabled startup membership. Ordinary administration and billing never
fall back to those rows.
