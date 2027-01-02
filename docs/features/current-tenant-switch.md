# TEST tenant selection

Auth posts its verified user and target tenant to
`/api/v1/internal/identity/tenant-switch-current` using the existing identity
owner bearer. User requires the TEST issuer, a canonical subject and the
marketplace tenant. It sends only the subject, tenant and fresh request UUID
to [Plane](https://github.com/hyperme-sh/plane/blob/main/docs/features/current-tenant-switch.md)
with the dedicated `PLANE_USER_TENANT_SWITCH_TOKEN`.

Only the current Plane grant supplies roles, groups and permissions. User
returns a null decision for nonmembers. A malformed or unavailable decision
returns 503. No lookup is cached and login never provisions membership.
Payment checks UUID budget creation and readback after Auth issues the session.

Full User uses the same operation when the issuer is TEST and the target
is the marketplace. This decision runs before opening the local identity
transaction. Other targets and non-TEST issuers retain their existing tenant
policy. A marketplace profile or network administrator role alone no longer
produces a grant here. Plane requires active organization membership.
The separate `tenant-switch` operation is unchanged.

## Historical tenant policies

Plane owns schema changes under [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md).
User no longer accepts a database URL file to inspect or rewrite historical
identity policies. Tenant-switch tests still exercise both the fresh schema
and the repaired historical schema with restricted PostgreSQL roles.
