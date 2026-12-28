# Operator directory edits

For [HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md),
the operator membership and role routes retain the support check. User
forwards the authenticated tenant JWT in `X-Operator-Session` so Plane can verify the actor and tenant independently. User sends the
target, edit and reason to [Plane](https://github.com/hyperme-sh/plane/pull/137)
using `PLANE_USER_OPERATOR_EDIT_TOKEN`. Plane requires a live network admin,
writes the audit record with the change and publishes membership changes
through its outbox. An unavailable reference remains a public 404. A response
for a different edit or tenant fails with 503. User does not retry writes.

GET `/api/v1/operator/audit` retains the console and support checks. User
forwards the signed session to [Plane](https://github.com/hyperme-sh/plane/pull/139)
with `PLANE_USER_OPERATOR_AUDIT_TOKEN`. It rejects wrong-tenant rows and
mismatched pagination metadata. No local audit fallback is available.
Other operator writes and portal controls still use local storage. Staged
routing remains unchanged.
