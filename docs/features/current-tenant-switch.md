# Staged TEST tenant selection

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
