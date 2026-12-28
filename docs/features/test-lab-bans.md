# TEST managed Host ban decisions

[Startup consumers](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md)
and the [Plane registration contract](https://github.com/hyperme-sh/plane/blob/main/docs/features/host-setup.md)
use the TEST marketplace owner. Staged User accepts a dedicated
`POST /api/v1/internal/host-authority/lab-bans` from the registration caller
with this exact subject, no groups and one device. Plane checks Host group
membership separately. User forwards the bound request to the existing
Plane active-ban predicate and returns only the scoped decision.
