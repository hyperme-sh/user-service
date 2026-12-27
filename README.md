# User service

User service is the Hypermesh control-plane HTTP API for tenant users, groups, organizations, and operator accounts. The installable service is `user-service` 0.1.0 under `core/user-service`. It also publishes `operator-ban-store` 0.1.0, a read-only ban contract other control-plane processes call inside their own database transaction.

## Why

Hosts and renters are people in a tenant, and those people have to stay consistent across the portal, Hypermesh leases, and operator support. A ban, a closed account, or a removed administrator that exists only in one process will be wrong on the next request. This service is the directory and the operator console for that directory: who belongs to the tenant, which groups and organizations they are in, and whether support has banned or closed the account. Hypermesh keeps leases, devices, and host certification; it asks this service who the person is and whether that person may still act.

## How it works

The public process is a FastAPI application, `user_service.app:app`, started with `python -m user_service.main`. It listens on `HOST` and `PORT` (defaults `0.0.0.0` and `8000`). Each request opens one PostgreSQL session and sets `app.current_tenant_id` from `X-Tenant-ID` so row-level security applies. Authenticated routes also require a Keycloak access token whose tenant claim equals that header.

The public API is mounted at `/api/v1`:

| Area | Routes | Who calls them |
| --- | --- | --- |
| Directory | `/users`, `/groups`, `/organizations`, membership and role assignment | Portal and tenant administrators |
| Portal gates | `GET /me/portal-controls` | Portal, including `can_checkout`, `can_see_leases`, and `can_see_host_status` |
| Operator console | `/operator/bans`, `/operator/directory/users`, `/operator/audit`, password reset, soft-delete | Operators with console and support authority |
| Account closure requests | `/me/account-closure-request`, `/operator/account-closure-requests` | The signed-in person or an operator |
| Lifecycle reader | `/internal/account-lifecycle/check`, `/permit`, `/scope`, `/grant-scope`, `/financial-scope`, `/denials` | Control-plane guards, with `X-Account-Lifecycle-Token` |

ACL checks a pending network recovery cancel through `POST /api/v1/authority/check`.
It forwards the caller's bearer token and sends `action: "network.recovery.cancel"`,
a `request_id`, and the `network` and `cancel_subject` from the verified signed
cancel. User compares the signed subject to the authenticated subject and reads
the current network-admin assignment, network status, and identity status.
ACL admits the cancel only when User returns `allowed: true` for this request.

Creating a user publishes `user.created.v1`. Adding or removing a group member publishes `group.member.added.v1` or `group.member.removed.v1`. The process also consumes `payment.succeeded.v1` on the Postgres event table (or Azure Service Bus when `AZURE_SERVICE_BUS_CONNECTION_STRING` is set), in consumer group `user-service-controlplane-events`. A succeeded Stripe invoice can attach the tenant's paid plan. A USDC payment does not: those payments settle Hypermesh leases and marketplace listings.

Operator bans are rows in `operator_bans`, scoped to the tenant. `operator-ban-store` exposes only booleans: async `active_ban` for users, groups, and devices, and `subject_banned_sync` for one subject on a connection the caller already holds. The package does not commit, change roles, migrate, or write bans. Database errors propagate so the caller can reject the request.

Account closure, password reset, and the lifecycle reader split into a public process and private processes. The public app forwards closure commands to `ACCOUNT_CLOSURE_AUTHORITY_URL` and refuses to start if a worker database URL or a Keycloak writer secret is present in its environment. The private worker and the private ASGI apps hold those credentials. Enforcement stays off until `ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED=true` and the public database role passes its startup privilege checks.

`GET /api/v1/health/` returns `{"status":"Ok"}`. `GET /version` reports the service name, git SHA, and build time baked into an image. The process does not apply schema migrations on startup.

User validates and canonicalizes wallet addresses when it reads or replays an
existing wallet command. The identity router can serve enrollment, membership
and host setup when the Auth package omits its retired payout-wallet module.

## Practical use

Runtime dependencies pin private `hyperme-sh/*` packages to version tags in `core/user-service/pyproject.toml` and `uv.lock` (`v0.23.0` for `controlplane-api`, `v0.2.5` for `auth-service`, `v0.1.2` for `controlplane-core` and `controlplane-events`, and matching tags for the other control plane libraries and `spanopticon-models`), plus FastAPI `>=0.135.0`, HTTPX `>=0.28.1`, Pydantic `>=2.12.0`, PyJWT `>=2.10.1`, SQLAlchemy `>=2.0.43`, Uvicorn `>=0.37.0`, and Starlette `>=0.48.0`. Install Python 3.13 or newer and uv 0.11.26. The service image builds and runs on Alpine
with the frozen dependency lock. Image qualification checks the installed
PostgreSQL driver, system CA store, owner imports and the absence of the former
Streamlit and analytics dependencies.

Apply the `platform` and `events` migration chains from `controlplane-db` to a PostgreSQL database, then start the API from a checkout:

```sh
uv sync --project core/user-service --frozen --python 3.13
export DATABASE_URL='postgresql+asyncpg://controlplane:controlplane@127.0.0.1:5432/controlplane'
export KEYCLOAK_ISSUER='http://127.0.0.1:8081/realms/controlplane'
export KEYCLOAK_JWKS_URL='http://127.0.0.1:8081/realms/controlplane/protocol/openid-connect/certs'
export SERVICE_NAME=user-service
export HOST=127.0.0.1
export PORT=8000
uv run --project core/user-service --frozen python -m user_service.main
```

```sh
curl -sS "http://127.0.0.1:8000/api/v1/health/"
curl -sS "http://127.0.0.1:8000/version"
curl -sS "http://127.0.0.1:8000/api/v1/users" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "X-Tenant-ID: $TENANT_ID"
```

Anonymous calls to `/api/v1/users` are rejected. Optional `USER_SERVICE_CORS_ORIGINS` enables browser CORS. Interactive API docs are served at `/docs`.

Build the image from the repository root. The runtime user is uid 65532 and the command is `python -m user_service.main`. Public dependencies need no GitHub token. A private fork can pass a short-lived read token as the BuildKit secret `dependency_read_token`; that secret is not copied into a layer.

The container has its own loopback interface. `DATABASE_URL` and `KEYCLOAK_JWKS_URL` are opened from inside the container, so they use an address that routes to the host, such as `host.docker.internal` with `--add-host host.docker.internal:host-gateway`. `KEYCLOAK_ISSUER` is the access token `iss` value. When Keycloak minted tokens as `http://127.0.0.1:8081/realms/controlplane`, keep that issuer string while `KEYCLOAK_JWKS_URL` uses `host.docker.internal`. `HOST=0.0.0.0` lets the published port 8000 reach the process. Postgres and Keycloak must listen on the host ports those names reach.

```sh
docker build -f core/user-service/Dockerfile -t user-service:local .
docker run --rm -p 8000:8000 \
  --add-host host.docker.internal:host-gateway \
  -e HOST=0.0.0.0 \
  -e PORT=8000 \
  -e DATABASE_URL='postgresql+asyncpg://controlplane:controlplane@host.docker.internal:5432/controlplane' \
  -e KEYCLOAK_ISSUER='http://127.0.0.1:8081/realms/controlplane' \
  -e KEYCLOAK_JWKS_URL='http://host.docker.internal:8081/realms/controlplane/protocol/openid-connect/certs' \
  -e SERVICE_NAME=user-service \
  user-service:local
```

On Linux, `--network host` puts the container in the host network namespace, so the `127.0.0.1` database and JWKS URLs from the checkout example reach those servers. In that mode the process binds `PORT` on the host directly.

Install the ban contract on its own. Its only runtime dependency is SQLAlchemy `>=2.0.43`.

```sh
uv sync --project core/user-service/contracts --frozen --python 3.13
```

```python
from operator_ban_store import active_ban, subject_banned_sync

banned = await active_ban(session, tenant_id, users=[user_id], groups=[group_id])
# subject_banned_sync(connection, tenant_id, "user", user_id)
```

Operator password reset is two processes. The public route `POST /api/v1/operator/mail/password-reset` needs console and support authority, an active user in the current tenant, a bound Keycloak subject, and a matching email. It returns `sent`, `kind`, `user_id`, and `detail`. It does not return a token or an action URL. The public process sets `PASSWORD_RESET_AUTHORITY_URL`, `PASSWORD_RESET_OPERATIONS_TOKEN`, and an optional `PASSWORD_RESET_AUTHORITY_CA`. The private authority sets the same `PASSWORD_RESET_OPERATIONS_TOKEN`. The public client sends that variable as `X-Password-Reset-Token`. The private app reads `PASSWORD_RESET_OPERATIONS_TOKEN` in `operations_secret()` at startup and on each request; a missing variable raises `PasswordResetUnavailable` before the app serves traffic. Run the private app separately:

```sh
uv run --project core/user-service --frozen \
  python -m uvicorn user_service.password_reset_authority:create_app --factory --host 127.0.0.1 --port 8444
```

That process needs `PASSWORD_RESET_OPERATIONS_TOKEN`, a distinct `PLANE_USER_RESET_TOKEN`, the Plane HTTPS origin in `HYPERMESH_PLANE_URL` or `PLANE_SERVICE_URL`, `PASSWORD_RESET_KEYCLOAK_URL`, `PASSWORD_RESET_KEYCLOAK_REALM`, `PASSWORD_RESET_KEYCLOAK_CLIENT_ID=operator-password-reset`, and `PASSWORD_RESET_KEYCLOAK_CLIENT_SECRET`. Plane verifies the active tenant and account before the private process requests a password action. Keycloak sends an `UPDATE_PASSWORD` action with a 600-second lifespan. The public app rejects startup if `PLANE_USER_RESET_TOKEN` or `PASSWORD_RESET_KEYCLOAK_CLIENT_SECRET` is set in its environment.

The closure worker is off unless both `ACCOUNT_CLOSURE_WORKER_ENABLED=true` and `ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED=true`. It uses `ACCOUNT_CLOSURE_WORKER_DATABASE_URL`, not the public `DATABASE_URL`.

```sh
uv run --project core/user-service --frozen \
  python -m user_service.closure_worker --max-jobs 10
uv run --project core/user-service --frozen \
  python -m user_service.closure_daemon --max-jobs 10 --poll-seconds 30
```

`user_service.closure_authority:app` is the private HTTPS API the public process forwards to. Example environment files are `core/user-service/examples/account-closure.public.env.example` and `core/user-service/examples/account-closure.private.env.example`. To print a private database role plan without connecting:

```sh
python core/user-service/scripts/prepare_closure_database_role.py \
  --role account_closure --database controlplane
```

The command prints a transaction. Apply it with your own database tooling. Personal erasure can also call a verification endpoint when `ACCOUNT_CLOSURE_VERIFICATION_ENABLED=true` together with `ACCOUNT_CLOSURE_VERIFICATION_URL` and `ACCOUNT_CLOSURE_VERIFICATION_TOKEN`.

## How Hypermesh uses it

Hypermesh (`hypermesh-service`) is the lease, device, and host-registration service. It stores leases and host hardware. This service stores the people and the operator decisions about those people.

**Renters and hosts.** A human lease is created with a tenant-session JWT. Hypermesh sets `renter_user_id` from the token subject and requires `can_checkout`. A `purpose=service` exchange JWT may create a lease only when that key is bound to a user. Host registration (`POST /api/v1/hypermesh/host-registrations`, clients `hypermesh-host-setup` or `hypermesh-native`) requires an active tenant membership, membership in the `host` group, and a `host_organization_bindings` row for the Keycloak subject. The portal reads the same person's gates from `GET /api/v1/me/portal-controls`, including `can_see_leases` and `can_see_host_status`.

**Bans on the host path.** `hypermesh-service` depends on `operator-ban-store` from this repository and calls `active_ban` in the host-registration transaction, passing the member id, the subject when it is a UUID, and the caller's host-group ids. A committed ban responds with HTTP 403, `Host registration is blocked by an active ban`. The check uses the caller's session and tenant, so an uncommitted ban is invisible and a committed lift is visible to the next transaction. Other control-plane services use the same boolean. Device bans are a distinct `operator_bans.subject_kind`; host registration asks about users and groups.

**Account still open.** With closure enforcement enabled, shared token validation calls this service:

`POST /api/v1/internal/account-lifecycle/check`

with header `X-Account-Lifecycle-Token` and body `{"subject","tenant_id"}`. A closing lifecycle row or a retirement marker returns `{"blocked": true}`, and the caller rejects the token. Hypermesh's close-owner handler then calls `POST /api/v1/internal/account-lifecycle/scope` and uses the returned `renter_ids` to find that person's leases. `GET /api/v1/internal/account-lifecycle/denials` is the tenant snapshot of retired subjects, key fingerprints, and lease ids.

**Closure traffic toward Hypermesh.** The private worker calls `ACCOUNT_CLOSURE_HYPERMESH_URL` with `X-Account-Lifecycle-Token` and `X-Tenant-ID`:

| Call | What Hypermesh does |
| --- | --- |
| `POST /api/v1/hypermesh/internal/account-lifecycle/close-owner` | Revokes tickets on the renter's leases, pauses devices that are selling, denies pending and approved host registrations, and records model-owner closure. Lease rows and host peers remain. |
| `GET /api/v1/hypermesh/internal/account-lifecycle/gateway-roster` | Returns every gateway id in the tenant. |
| `POST /api/v1/hypermesh/internal/account-lifecycle/purge-models` | Erases model metadata after the scope receipt allows it. |

For each gateway the worker then calls `POST /api/v1/internal/account-lifecycle/deny-principal`, `deny-grants`, `owner-inventory`, and `close-owner` on that gateway's `ACCOUNT_CLOSURE_GATEWAY_<UUID>_URL`. `deny-grants` carries the lease ids and API-key fingerprints from the Hypermesh receipt. Later personal erasure calls `purge-owner` on those gateways and `purge-models` on Hypermesh. In PostgreSQL the worker invokes `hypermesh_erase_personal_host_associations`, `hypermesh_erase_personal_runtime`, and `hypermesh_erase_personal_device_reviewers` for the closed subject.

`GET /api/v1/operator/networks/catalog` reports `hypermesh_url` from settings (default `http://127.0.0.1:8010`) alongside health of the turn, oracles, and payments-access hops.

## Develop and test

Package checks need Python 3.13, uv 0.11.26, and a running Docker daemon. From the repository root, `bash scripts/check-package.sh` locks, installs, and runs the suite from source, from the built wheel, and from a wheel rebuilt from the sdist. Tests start disposable PostgreSQL and Keycloak containers. `bash scripts/check-package.sh --fixtures` runs the same native consumers from the verified wheels under `core/user-service/tests_artifacts/dependencies` and does not need GitHub credentials. `bash scripts/check-container.sh` builds the image and exercises health, version, and authentication against a disposable database named by `TEST_DATABASE_URL`.

The ban contract has its own suite. Point it at a disposable server that may create and drop databases:

```sh
cd core/user-service/contracts
TEST_DATABASE_URL='postgresql+psycopg://USER:PASSWORD@127.0.0.1:5432/postgres' \
  bash scripts/check-package.sh
```

Operator-ban behavior, the closure worker, and the private role plan are described in [core/user-service/README.md](core/user-service/README.md). The contract package is described in [core/user-service/contracts/README.md](core/user-service/contracts/README.md). `integration/source-runtime` checks closure Compose overlays against a Spanopticon runtime snapshot in `CLOSURE_RUNTIME_ROOT`; those manifests are not in this repository. Spanopticon deployment notes are in [hyperme-sh/spanopticon](https://github.com/hyperme-sh/spanopticon).

## Release and versioning

`user-service` and `operator-ban-store` are version **0.2.6**. `release-policy.json` records the authorized package versions. Service releases are container images with channel or version tags, as described in [docs/releasing.md](docs/releasing.md). Automatic package prereleases are not published. A stable `vMAJOR.MINOR.PATCH` release, when used, is a separate tag and an accepted baseline. Admission steps are in [docs/release-policy.md](docs/release-policy.md).

## License

First-party service and operator-ban contract code are [Apache-2.0](LICENSE). Both distributions carry SPDX metadata and the license text. Bundled dependencies keep their own licenses.


## Private host-setup authority

The authenticated identity command `POST /api/v1/internal/identity/host-setup`
accepts only a verified opaque subject and target tenant UUID from auth-service.
It reads current active host membership under the tenant GUC and durable user
bans in the user owner's transaction. It returns null when denied or only the
member UUID when allowed; it never returns portal roles or permissions. Direct
host roles and legacy host groups are supported, without email or platform-admin
fallback. Reader-role PostgreSQL/HTTP regressions cover the authorization and ban
boundaries. This endpoint does not activate account closure or deploy a consumer.


The separate `session-member` identity command checks current active tenant and
user membership plus durable user bans for already verified browser-session
facts. Unlike host setup it requires no host role, returns only the member UUID
or null, and never grants portal/host authority. Browser credentials, session
binding and MFA evidence stay in auth and are not sent to the user owner. Both
commands accept only the opaque subject and target tenant from the authenticated
auth-service caller.

The additive `tenant-switch-current` command lets Auth require the current authority during rolling adoption; the existing command also receives the ban check. Tenant switching applies durable user bans in the destination tenant within the owner transaction, including platform overrides and legacy email-bound memberships. Auth must consume that decision without a process-local ban cache.


### Historical identity RLS reconciliation

The immutable historical public schema can cast the empty platform scope to UUID.
Use `python -m user_service.reconcile_identity_rls --database-url-file PRIVATE_FILE
--receipt RECEIPT.json` to inspect the exact four-table/sixteen-policy inventory.
After reviewing that receipt, add `--apply` to repair known predicates atomically.
The tool refuses unknown policy inventories, roles, commands or definitions;
replay is idempotent. It preserves platform/tenant read and write boundaries,
RLS flags and all data. Run it with the database policy owner, outside application
startup. Receipt files contain policy digests, never row contents or credentials.
This does not install historical migrations in runtime wheels or reconcile a live
database automatically. Qualify the exact selected database and runtime separately.


### Canonical network and organization authority

See [docs/scoped-authority.md](docs/scoped-authority.md). The authority_* graph is
now the single provisioning and runtime authority model. Auth's organization and
network scope response contracts are retained through scope_adapter, backed by
that same current graph. The earlier identity_scope_* prototype HTTP routes and
authorizers are retired; do not install or seed their schema in this generation.
Its immutable migration and digest inspector remain only for provenance.
Startup refuses a competing seeded prototype generation, a missing canonical
mode, or mismatched Auth/canonical generation configuration.

## API-key owner schema

`python -m user_service.api_key_schema --database-url-file FILE` explicitly adds
key scope bindings, tenant retirement fences and a bounded exact-subject inventory
function to the existing nonprivileged User owner schema. It verifies the frozen
baseline and existing authority contract, serializes with other owner migrations,
and records its own immutable DDL identity. Replay verifies that identity; it does
not alter the baseline, seed accounts or grant runtime permissions. Application
startup never runs this migration. Infra owns deployment and permanent service
role grants after qualification.

Key bindings enforce key/tenant and organization/tenant references under forced
RLS. The private inventory returns only IDs, tenants, purposes and fingerprints;
it uses each tenant's ordinary RLS context and restores the caller context. It
has no PUBLIC execute grant and never returns secret hashes. API authorization
and the original closure-permit guard remain the service owner's responsibility.

The dedicated `/api/v1/internal/key-authority` receiver checks the live authority
seal and current identity/membership in a read-only transaction. Its purpose
credential authorizes no directory writes. Organization keys currently require
empty explicit scope lists; their purpose selects renter, IR or service access.
A network administrator's service key can carry a nonempty set of distinct
scopes. The key authority checks every requested scope against that network and
tenant's allowed scopes. An unknown or unauthorized scope denies the request.

### Existing self profile

`GET /api/v1/me/profile` returns the authenticated subject's existing tenant
profile using `UserResponse`. The verified tenant must match `X-Tenant-ID`.
The lookup uses the durable subject binding, never email or an issuer UUID as a
profile ID. Missing, deleted or inactive profiles return 404; inactive tenants
and revoked canonical identities are refused. Signed scope generation and current
bans are rechecked under scoped authority. Responses are `Cache-Control: no-store`.
This read does not provision a profile, assign a role or change fixture data.
Network administrators without a tenant profile receive 404.

### s3r.ch tenant storage keys

An active s3r.ch network administrator can mint, manage and use service keys with
any authorized combination of object, named record, media, replay consumption,
and Oracles attestation scopes. The canonical s3r.ch TEST tenant also has
explicit vault, ACL, and additional media scopes. For example, its forum service
credential can request `acl:statements:read`, `acl:statements:write` and
`storage:replays:consume` together.

Every decision checks the current tenant/network mapping, active administrator
grant and authority configuration generation. Losing the grant denies subsequent
key use. Organization, renter and IR keys cannot acquire network service-key
scopes.

This policy installs no credentials and enables no media consumer. It supplies
the owner contract needed by `FyberLabs/s3r.ch#300` and
`hyperme-sh/controlplane-core#36`.

## Directory event transactions

User creation and membership add/remove insert into this owner's `service_outbox`
using the same request session as the directory change. No publisher transport is
selected from Service Bus configuration. The existing authenticated HTTP relay
owns delivery. Current owner baseline SQL already provisions the outbox.

Event IDs derive from tenant, operation and business row ID. Membership removals
lock and use that membership's ID, so a later re-add is a distinct operation.
Repeated publication of the same operation is deduplicated; a changed payload
under the same ID is refused. The request commits only a successful response;
error responses roll back. Injected test observations are released after commit.

Unit contracts check session use, deterministic retries and insertion failures.
The existing Infra `user-consumers` nightly adapter owns thirteen installed SQL
cases for commit, rollback, refusal, replay, re-add and cross-tenant isolation.
Fixture setup, readiness and teardown are checked into Infra; those cases are
not run manually. No new package version, release or production action is added.

`USER_NIGHTLY_RUN_CONFIG` enables independent owner `user` admission solely for
`GET /api/v1/authority/contexts`, using the shared identity configuration and
separate owner/controller keys. The controller command endpoint is
`POST /api/v1/user/internal/nightly-run`. The native subject must match, visible
tenants are restricted to the declared fixture tenant, and actual current
membership checks still apply. The native database transaction returns before
completion is acknowledged. Other User paths do not gain browser mutation
permission. Missing configuration leaves the adapter off and original-run tokens
are refused without admission, including direct Auth introspection consumers.

Standalone wheel consumers use the qualified graph bundled in the source archive:
`bash core/user-service/scripts/install-qualified.sh /path/to/venv/bin/python /path/to/user_service.whl`
from a repository checkout (or `scripts/install-qualified.sh` from the package
archive). It verifies private wheel digests and resolves the application with
explicit audited dependency overrides. CI uses this same external-wheel installer.

## Inactive User canary

`user_service.canary.Binding` declares one synthetic subject, member, two distinct
tenants, wallet and original command ID. It is disabled by default. `probe` checks
active-account status and exact membership/refusal before issuing a durable
wallet-binding command. An existing different wallet refuses the probe. Repeated
commands and later restart/rollback observations must preserve the original
committed result; retain that result privately. No profile or role provisioning,
financial operation, deployment activation or cleanup is performed by the probe.

The HTTP client uses separate identity/reader credentials, bounded responses and
an overall deadline, refusing redirects and remote cleartext. Scheduled fixtures
and reader-version comparisons belong to Infra's `user-consumers` lane. Installing
this package does not enable a canary or production billing.

## Container image selection

CI qualifies the current build. Historical registry image reviews have been retired.

Container builds and CI select images by version or channel tag. CI checks
Dockerfiles, Compose files, and workflow image declarations for digest selectors.
A resolved digest may be recorded as provenance.

See [staged Plane startup](docs/features/plane-startup.md) for TEST availability and limitations.

The publisher reuses an existing Git version on retry and fills missing registry
copies from the checked local archive. Both latest aliases use that archive.
First-party digest differences do not block publication. Registry
read and write failures still fail the job.
