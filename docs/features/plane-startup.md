# User staged Plane startup

Set `PLANE_STARTUP_MODE=staged` only for the TEST migration. The image
starts without a database or background consumers. `GET /api/v1/health/`
reports process liveness with `ready: false`. Version reporting remains
available. Readiness and directory, membership and account operations return
HTTP 503 with no-store until their Plane contracts are available.
No permission, identity or verification result is inferred from a failed call.
Keep the setting absent on existing deployments.

Track the [Plane migration](https://github.com/hyperme-sh/plane/issues/28).

## Host ban checks

The staged process serves only the `bans` operation at
`POST /api/v1/internal/host-authority`. The caller presents the existing
`HOST_IDENTITY_OWNER_TOKEN_FILE` credential and one tenant header. User
sends the bounded subject lists to the [Plane predicate](https://github.com/hyperme-sh/plane/pull/66)
at the HTTPS origin in `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` with a
separate `PLANE_USER_BANS_TOKEN`. Missing data, errors or mismatched replies
do not authorize admission. User makes no local database lookup.

Keep this token unset until Plane is authoritative for bans, including
the TEST registration group. The staged process still cannot provide
membership or tenant-active facts. The full process retains its existing
read path alongside its legacy writes.

## Staged operator writes

POST `/api/v1/operator/bans` and `/api/v1/operator/bans/{ban_id}/lift`
forward the original tenant session over private HTTPS to
[Plane](https://github.com/hyperme-sh/plane/pull/70) with a dedicated
`PLANE_USER_BAN_WRITE_TOKEN`. Keep it separate from lookup and host credentials.
Plane verifies the session, tenant and current network grant, checks user bans
for both actor IDs, and commits each change with its audit row. The staged
adapter never retries a write. Reconcile an uncertain outcome before retrying.

Create returns 201 and lift returns 200. Email requests return 503 before
any change because staged mail and mail audit are unavailable. Listing and
history still require the full service. Keep both tokens unset until the
authority data, grants and private HTTPS path are ready. The
[TEST spec](https://github.com/hyperme-sh/spanopticon/pull/254) remains draft.
