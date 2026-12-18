# Private account-status reader

The default-off process exposes only the authenticated account check and
`/internal/ready`. Keep it private over TLS. Configure the Plane HTTPS origin
with `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL` and supply the read-only
`PLANE_USER_STATUS_TOKEN`. Preserve the inbound guard credential and the
separate API-key status authority. The reader has no database credentials.

Plane must hold complete closure and retirement records and receive ongoing
writes before enabling `ACCOUNT_STATUS_READER_ENABLED=true`. Startup and
readiness ask Plane to verify visibility. A failed read cannot authorize a
person. An empty, unpopulated schema cannot establish account status.
The closure worker and other User routes are unchanged.
