# Operator peers

[HM-041](https://github.com/hyperme-sh/docs/blob/main/planning/roadmap.md)
moves full User peer persistence to [Plane](https://github.com/hyperme-sh/plane/pull/178).
GET `/api/v1/operator/peers` reads ordered tenant records using
`PLANE_USER_PEER_READ_TOKEN`. POST checks operator authority before the
health request and sends its result once with `PLANE_USER_PEER_WRITE_TOKEN`.
Plane verifies the session again and commits the peer and audit together.
Reconcile uncertain outcomes through GET before retrying. Staged routes
are unchanged.

For a missing credential or invalid Plane origin, User logs the setting
name without its value. The caller receives the existing 503 response.
