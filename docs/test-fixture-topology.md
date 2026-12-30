# Offline TEST fixture topology

The User planner compares two manifest files without contacting PostgreSQL.

```sh
python -m user_service.fixture_topology plan --previous PREDECESSOR --desired DESIRED
```

It accepts the declared s3r.ch addition to the active and isolation tenants,
or the startup-nightly addition after s3r.ch. All other manifest fields must
remain unchanged. The output identifies the generation, both manifest digests
and the proposed addition. It does not establish deployed state.

User no longer ships the standalone tenant adoption command or the topology
apply and rollback operations. Historical transaction and rollback tests use
disposable databases. See [Plane startup](features/plane-startup.md).
