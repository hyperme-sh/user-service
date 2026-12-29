# Operator directory edits

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
the operator membership and role routes retain the support check. User
forwards the authenticated tenant JWT in `X-Operator-Session` so Plane can verify the actor and tenant independently. User sends the
target, edit and reason to [Plane](https://github.com/hyperme-sh/plane/pull/137)
using `PLANE_USER_OPERATOR_EDIT_TOKEN`. Plane requires a live network admin,
writes the audit record with the change and publishes membership changes
through its outbox. An unavailable reference remains a public 404. A response
for a different edit or tenant fails with 503. User does not retry writes.

GET `/api/v1/operator/audit` requires support access. User
forwards the signed session to [Plane](https://github.com/hyperme-sh/plane/pull/139)
with `PLANE_USER_OPERATOR_AUDIT_TOKEN`. It rejects wrong-tenant rows and
mismatched pagination metadata. No local audit fallback is available.
Other operator writes and portal controls still use local storage. Staged
routing remains unchanged.

With scoped authority enabled, User verifies the signed session and tenant.
[Plane edits](https://github.com/hyperme-sh/plane/pull/137) and
[Plane audit reads](https://github.com/hyperme-sh/plane/pull/139) each
check active identities, the current network grant and tenant bans in the
transaction. These routes no longer query User Postgres for authority.
Legacy mode additionally requires console and support permissions in User.
Other operator routes retain their existing authorization path.

GET `/api/v1/operator/bans` reads [Plane history](https://github.com/hyperme-sh/plane/pull/148)
with the signed session and `PLANE_USER_BAN_HISTORY_TOKEN`. User combines
ordered pages and verifies tenant, subject filters and progress before
returning active and lifted records. A failed page stops the request
without returning partial history. This applies to the full service only.

GET `/api/v1/operator/directory/users` uses
[Plane search](https://github.com/hyperme-sh/plane/pull/156) with the
operator session and `PLANE_USER_OPERATOR_DIRECTORY_TOKEN`. User checks
the returned tenant, page, public fields and active ban for each subject.
Lookup diagnostics remain local. Plane failures never produce an empty
success response. The staged runtime is unchanged.

GET `/api/v1/operator/directory/organizations` sends the signed tenant
session to [Plane](https://github.com/hyperme-sh/plane/pull/164) with
`PLANE_USER_OPERATOR_DIRECTORY_TOKEN`. User retains legacy support checks,
validates the returned tenant and query, and returns up to 100 organizations.
Ordinary organization search keeps its own credential and authorization.

In scoped mode, the operator session, plugin list and plugin detail routes
ask [Plane](https://github.com/hyperme-sh/plane/pull/174) to verify the
current network grant on each request. User checks the returned tenant and
subject against the signed session before exposing console capabilities.
Legacy mode keeps its console check. Metadata responses cannot be cached.
No write accepts this read result as authorization.

With scoped authority enabled, GET `/api/v1/operator/networks/catalog`
checks the current network grant through Plane before probing any catalog
hop. A denied or mismatched response stops all probes. The unscoped route
continues to require support permission.

POST `/api/v1/operator/users/{user_id}/model-preference/clear` forwards the
reason and signed session to [Plane](https://github.com/hyperme-sh/plane/pull/186)
using the directory edit token. User verifies the returned tenant, user and
null model name. An unknown or deleted user returns 404. User sends one
request and never clears preferences or writes audit rows locally.

POST `/api/v1/operator/mail/password-reset` checks the recipient through
[Plane](https://github.com/hyperme-sh/plane/pull/194) using the directory read
credential. The separate reset authority still verifies the binding and
requests the provider email. User records confirmed requests through the
Plane edit credential. If that audit fails, User returns 503 with an
unconfirmed audit message and keeps the quota reservation. Check the
provider outcome before retrying. The quota remains process-local.

POST `/api/v1/operator/users/{user_id}/soft-delete` sends one signed edit
to [Plane](https://github.com/hyperme-sh/plane/pull/188). User verifies the
tenant, user, timestamp and ban status before returning the result. Plane
owns deactivation and audit. A soft delete neither creates nor lifts a ban.

POST `/api/v1/operator/suspend` records temporary device and contract
actions through [Plane](https://github.com/hyperme-sh/plane/pull/191).
The route does not execute the action or change bans. The returned
`ban_rows` counts all ban records for the authenticated tenant, including
lifted bans. Previously this counted only the worker's local records.
