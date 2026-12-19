# Permanent TEST registration ban fixture

User owns the `plane-registration-ban` fixture for [Infra #4261](https://github.com/FyberLabs/infra/issues/4261).
The fixture uses a dedicated IdP subject, tenant member, organization, and
single-member host group in the canonical active hyperme.sh TEST tenant.
The User owner installs an active group ban and its operator audit record in the
same transaction as those bindings. The fixture has no billing, admin or
ordinary tenant-session grant. The positive host fixture keeps its shared group
and existing organization.

The exact identity and IDs are declared in `user_service.registration_ban_fixture`.
The owner provisioning job supplies an `activation` object with `purpose`,
`tenant_id`, `manifest_sha256` and `subjects_sha256`, and an `observation`
object with the canonical TEST provider's `issuer`, `subject`, `email`
and boolean `enabled` readback. Credentials stay in the existing TEST fixture
credential store. The declaration contains no credentials.

The qualified User TEST runtime includes
`python -m user_service.registration_ban_fixture --input DECLARATION --database-url-file OWNER_URL`.
The owner job uses the existing nonprivileged TEST User schema-owner credential.
The command and the serving runtime both require
`USER_TEST_REGISTRATION_BAN_FIXTURE_ENABLED=1`, canonical scoped authority,
the canonical TEST issuer, and the installed TEST generation and manifest.
The command verifies the installed subject inventory digest before writing.
Successful provisioning returns the tenant, subject, tenant member, organization,
group and ban IDs. A retry verifies the same binding and original active ban.
A lifted ban or changed binding prevents setup and requires owner attention.

After merge, the existing User main build publishes the qualified
`ghcr.io/hyperme-sh/user-service/runtime:latest` image. The owner adopts that
runtime through the normal TEST convergence before activating credentials and
installing the fixture. The immutable build revision and digest identify the
artifact used by the owner job. Keep fixture credentials disabled if reverting
to a runtime that predates this contract.

Plane owns the host-organization binding. Its
[owner schema](https://github.com/hyperme-sh/plane/blob/3b1fc67b44042c1214ff8de9f1af499370081540/products/hypermesh/src/hypermesh_service/migrations/0001.sql#L1-L15)
stores the organization ID under a uniqueness constraint and validates foreign
identity references over HTTP. After User provisions the organization, resolve
the tenant and subject through Plane's existing authenticated host-organization
resolver. Require a repeat resolution to return the exact User organization ID.
This adopts the dedicated binding before the first scheduled attempt.

The scheduled consumer uses Auth's existing native device login and
tenant-bound, non-refreshable host setup session with the fixture credential.
Plane reads the fixture membership and the active group ban through User's
existing authenticated `POST /api/v1/internal/host-authority` HTTPS contract.
The consumer can proceed when the User response binds the request and tenant,
the member response lists exactly the installed group, and the ban query for
that member and group returns `banned: true`. No operator credential or ban
write is needed on a scheduled run.

The scheduled registration must require HTTP 403 with
`Host registration is blocked by an active ban`. Keep the request schema-valid
and intrinsically unwritable by using class `darwin-arm64-lab` with the existing
synthetic hardware report whose profile is `synthetic-bind-fixture`.
On the [Plane #396 registration path](https://github.com/hyperme-sh/plane/blob/3b1fc67b44042c1214ff8de9f1af499370081540/products/hypermesh/src/hypermesh_service/host_registration.py#L276-L294)
the owner read runs before hardware validation, which runs before the insert.
If the owner check unexpectedly allows the attempt, the incompatible report
still refuses registration. Treat that response as a failed scheduled check.
