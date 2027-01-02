"""Staged User routes against a disposable Plane HTTP boundary."""
import json
import os
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4, uuid5

from controlplane_identity import startup
from fastapi.testclient import TestClient
import httpx
import pytest

from user_service.plane_startup import create_app
from user_service import plane_startup_owner as owner

BASE = "/api/v1/internal/"
START = BASE + "startup/"
KEY = BASE + "key-authority"
SECRET = "a" * 64
SESSION_SECRET = "unit-test-organization-session-secret-12345"


def bearer(token):
    return {"Authorization": "Bearer " + token}


@pytest.fixture
def staged(monkeypatch, tmp_path):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE"):
        monkeypatch.delenv(name, raising=False)
    config = json.loads(Path(__file__).with_name("fixtures").joinpath("startup-identity.json").read_text())
    subject = owner.PERSON
    binding = config["binding"]
    del binding["entra"]
    binding.update(version=2, keycloak_admin={"realm": "controlplane", "enabled": False},
                   oidc=dict(issuer=startup.TEST_UPSTREAM, broker=startup.TEST_BROKER,
                             subject="96259cb6-a67f-5d78-83ec-8f1cabc0eb44", broker_subject=subject))
    config["owner"].update(tenant_id=owner.TENANT, network_id="hyperme.sh",
                           profile={"email": startup.TEST_OPERATOR_EMAIL},
                           broker=dict(issuer=startup.TEST_ISSUER, audience="controlplane-frontend"))
    for slug, org in binding["organizations"].items():
        org["organization_id"] = str(uuid5(UUID(owner.TENANT), "startup-nightly-organization:" + slug))
        org["tenant_id"] = owner.TENANT
    config["binding_sha256"] = startup.binding_fingerprint(binding)
    digest = startup.fingerprint(config)
    for name, value in {"STARTUP_IDENTITY_CONFIG_FILE": json.dumps(config), owner.KEYS: SECRET,
                        owner.READER + "_FILE": "reader\n"}.items():
        path = tmp_path / name
        path.write_text(value)
        path.chmod(0o600)
        monkeypatch.setenv(name, str(path))
    for name, value in {owner.WRITER: "writer", owner.BINDER: "binder", owner.PLANE: "plane",
                        "KEYCLOAK_ISSUER": startup.TEST_ISSUER, "STARTUP_IDENTITY_ENABLED": "1",
                        "HYPERMESH_PLANE_URL": "http://plane:8000"}.items():
        monkeypatch.setenv(name, value)
    calls, replies = [], []

    def plane(request):
        assert request.headers["authorization"] == "Bearer plane"
        assert request.headers["x-tenant-id"] == json.loads(request.content).get("tenant_id", owner.TENANT)
        assert request.method == "POST"
        assert str(request.url).startswith("http://plane:8000/api/v1/hypermesh/internal/user/startup/")
        calls.append((request.url.path.split("/")[-1], json.loads(request.content)))
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(plane), **kw))
    orgs = [dict(slug=slug, id=o["organization_id"], tenant_id=owner.TENANT, roles=o["roles"])
            for slug, o in sorted(binding["organizations"].items())]
    command = dict(mapping_sha256=digest)
    bind = dict(command, subject=subject)
    scope = dict(bind, tenant_id=owner.TENANT, organization_id=str(owner.ORGANIZATION))
    person = dict(command, schema_version=1, status="reconciled", broker_subject=None, person_id=subject,
                  organizations=orgs, tenant_id=owner.TENANT, network_id="hyperme.sh")
    grant = dict(subject=subject, tenant_id=owner.TENANT, organization_id=str(owner.ORGANIZATION), user_id=subject,
                 network_id="hyperme.sh", role="admin", can_purchase=False, generation="startup-v1",
                 manifest_sha256=digest)
    query = dict(version=1, request_id=str(uuid4()), subject=subject, tenant_id=owner.TENANT,
                 organization_id=str(owner.ORGANIZATION), network_id="hyperme.sh", scope_kind="organization",
                 generation="startup-v1", manifest_sha256=digest, operation="mint", purpose="renter", scopes=[])
    # Other suites import the full app at collection time. Reproduce a fresh
    # staged process and exercise the actual identity settings proxy.
    from controlplane_api import config as api_config
    from controlplane_identity import configuration

    monkeypatch.setenv("API_KEY_EXCHANGE_JWT_SECRET", SESSION_SECRET)
    monkeypatch.delenv("API_KEY_EXCHANGE_JWT_SECRET_PREVIOUS", raising=False)
    monkeypatch.setattr(api_config, "settings", api_config.Settings(_env_file=None))
    monkeypatch.setattr(configuration, "_configured", None)
    with TestClient(create_app()) as client:
        yield SimpleNamespace(client=client, calls=calls, replies=replies, person=person, scope=scope,
                              grant=grant, query=query, command=command, bind=bind)


@pytest.mark.parametrize("configured_test", [True, False])
async def test_direct_startup_cannot_write_local_test_grants(staged, monkeypatch, configured_test):
    from user_service.startup_identity import StartupConflict, bind_broker, reconcile

    if configured_test:
        config = startup.load(Path(os.environ["STARTUP_IDENTITY_CONFIG_FILE"]))
        monkeypatch.delenv("KEYCLOAK_ISSUER")
    else:
        config = json.loads(Path(__file__).with_name("fixtures").joinpath("startup-identity.json").read_text())
    with pytest.raises(StartupConflict, match="TEST startup requires Plane"):
        await reconcile(None, config)
    with pytest.raises(StartupConflict, match="TEST startup requires Plane"):
        await bind_broker(None, config, owner.PERSON)


def test_owner_replay_and_bound_scope(staged):
    check_owner_commands(staged, staged.client)


def test_full_test_owner_uses_plane_without_local_database(staged, monkeypatch):
    from sqlalchemy.ext.asyncio import async_sessionmaker
    from user_service.app import create_app as full_app

    app = full_app()
    # Middleware can create a session, but any local SQL would fail without a bind.
    app.state.session_maker = async_sessionmaker()
    client = TestClient(app)
    check_owner_commands(staged, client)
    staged.replies.append(httpx.Response(503))
    response = client.post(START + "reconcile", headers=bearer("writer"), json=staged.command)
    assert response.status_code == 503
    monkeypatch.delenv(owner.PLANE)
    count = len(staged.calls)
    response = client.post(START + "reconcile", headers=bearer("writer"), json=staged.command)
    assert response.status_code == 503 and len(staged.calls) == count


def test_test_mapping_cannot_use_local_owner_when_issuer_missing(staged, monkeypatch):
    from user_service.app import create_app as full_app
    from sqlalchemy.ext.asyncio import async_sessionmaker

    monkeypatch.delenv("KEYCLOAK_ISSUER")
    app = full_app()
    app.state.session_maker = async_sessionmaker()
    response = TestClient(app).post(START + "reconcile", headers=bearer("writer"), json=staged.command)
    assert response.status_code == 503
    assert not staged.calls


def check_owner_commands(s, client):
    subject = s.bind["subject"]
    bound = dict(s.command, status="bound", person_id=subject, broker_subject=subject)
    for operation, caller, command, reply in [
        ("reconcile", "writer", s.command, s.person), ("reconcile", "writer", s.command, s.person),
        ("bind", "binder", s.bind, bound),
        ("status", "reader", s.command, dict(s.person, broker_subject=subject)),
        ("scope", "reader", s.scope, s.grant),
    ]:
        s.replies.append(httpx.Response(200, json=dict(reply, startup_lease_id=None) if operation == "scope" else reply))
        result = client.post(START + operation, headers=bearer(caller), json=command)
        assert result.status_code == 200, result.text
        assert result.json() == reply and result.headers["cache-control"] == "no-store"
        assert s.calls[-1] == (operation, command)


def test_credentials_and_tenant_are_isolated(staged, monkeypatch):
    s = staged
    for operation, caller, command in [("reconcile", "reader", s.command), ("bind", "writer", s.bind),
                                       ("status", "binder", s.command), ("scope", SECRET, s.scope)]:
        assert s.client.post(START + operation, headers=bearer(caller), json=command).status_code == 401
    headers = [("authorization", "Bearer reader")] * 2
    assert s.client.post(START + "status", headers=headers, json=s.command).status_code == 401
    assert s.client.post(START + "bind", headers=bearer("binder"),
                         json=dict(s.bind, subject=str(uuid4()))).status_code == 409
    for name in ("tenant_id", "subject", "organization_id"):
        reply = s.client.post(START + "scope", headers=bearer("reader"), json={**s.scope, name: str(uuid4())})
        assert reply.status_code == 200 and reply.json() is None
    for name, value in [(owner.PLANE, "reader"), ("KEYCLOAK_ISSUER", "https://auth.hyperme.sh/realms/controlplane"),
                        ("HYPERMESH_PLANE_URL", "http://other:8000"), ("STARTUP_IDENTITY_ENABLED", "0")]:
        with monkeypatch.context() as patch:
            patch.setenv(name, value)
            assert s.client.post(START + "status", headers=bearer("reader"), json=s.command).status_code == 503
    assert s.calls == []


def test_upstream_disagreement_never_returns_private_data(staged):
    s = staged
    for response in [httpx.Response(200, json=dict(s.person, person_id=str(uuid4()))),
                     httpx.Response(200, json=dict(s.person, organizations=[])),
                     httpx.Response(200, content=b'{"private":1,"private":2}'),
                     httpx.Response(307, headers={"Location": "https://other.invalid"}),
                     httpx.Response(500, text="private")]:
        s.replies.append(response)
        result = s.client.post(START + "status", headers=bearer("reader"), json=s.command)
        assert result.status_code == 503 and "private" not in result.text


@pytest.mark.parametrize("full", [False, True], ids=["staged", "full"])
def test_key_authority_reads_current_scope_each_time(staged, full):
    s = staged
    client = full_user_client() if full else s.client
    headers = {**bearer(SECRET), "X-Tenant-ID": owner.TENANT}
    assert client.get(KEY + "/capabilities", headers=bearer(SECRET)).json() == {"api_key_authority_version": 1}
    for operation, lease, allowed in [("mint", owner.LEASE, True), ("use", None, False),
                                      ("use", owner.LEASE, True), ("manage", owner.LEASE, True),
                                      ("manage", None, False), ("read", None, True)]:
        query = dict(s.query, operation=operation, purpose=None if operation == "read" else "renter")
        s.replies.append(httpx.Response(200, json=dict(s.grant, startup_lease_id=lease)))
        response = client.post(KEY, headers=headers, json=query)
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        body = response.json()
        observed = body.pop("observed_at")
        assert observed
        assert body == dict(query, allowed=allowed, org_admin=True)
        assert s.calls[-1] == ("scope", s.scope)
    s.replies.append(httpx.Response(200, json=dict(s.grant, role="member", startup_lease_id=owner.LEASE)))
    denied = client.post(KEY, headers=headers, json=s.query).json()
    assert denied["allowed"] is False and denied["org_admin"] is False
    for wrong in [dict(s.grant, user_id=str(uuid4())), dict(s.grant, can_purchase=True),
                  dict(s.grant, startup_lease_id=str(uuid4())),
                  dict(s.grant, manifest_sha256="0" * 64)]:
        s.replies.append(httpx.Response(200, json={"startup_lease_id": None, **wrong}))
        assert client.post(KEY, headers=headers, json=s.query).status_code == 503
    s.replies.append(httpx.Response(200, content="null"))
    assert client.post(KEY, headers=headers, json=s.query).status_code == 403


def full_user_client():
    from sqlalchemy.ext.asyncio import async_sessionmaker
    from user_service.app import create_app as full_app

    app = full_app()
    app.state.session_maker = async_sessionmaker()
    return TestClient(app)


def test_full_user_startup_key_refusals(staged, monkeypatch):
    client = full_user_client()
    headers = {**bearer(SECRET), "X-Tenant-ID": owner.TENANT}
    for change in (dict(purpose="service"), dict(subject=str(uuid4())), dict(scopes=["admin"])):
        assert client.post(KEY, headers=headers, json=dict(staged.query, **change)).status_code == 403
    with monkeypatch.context() as mixed:
        mixed.setenv("API_KEYS_AUTHORITY_GENERATION", "production-v1")
        assert client.post(KEY, headers=headers, json=staged.query).status_code == 503
    monkeypatch.delenv("KEYCLOAK_ISSUER")
    assert client.post(KEY, headers=headers, json=staged.query).status_code == 503
    monkeypatch.setenv("KEYCLOAK_ISSUER", "https://other.invalid")
    assert client.post(KEY, headers=headers, json=staged.query).status_code == 503
    assert not staged.calls


def test_key_refusals_do_not_query_plane(staged):
    s = staged
    headers = {**bearer(SECRET), "X-Tenant-ID": owner.TENANT}
    assert s.client.post(KEY, headers=bearer(SECRET), json=s.query).status_code == 403
    assert s.client.post(KEY, headers=bearer("reader"), json=s.query).status_code == 401
    for change in (dict(purpose="service"), dict(subject=str(uuid4())), dict(scopes=["admin"]),
                   dict(manifest_sha256="0" * 64), dict(generation="legacy"), dict(organization_id=str(uuid4()))):
        assert s.client.post(KEY, headers=headers, json=dict(s.query, **change)).status_code == 403
    assert s.calls == []


def test_checked_organization_session_is_identity_only(staged, monkeypatch):
    import time
    import jwt
    from controlplane_identity.security import tenant_session_jwt as session

    s = staged
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    context = "/api/v1/authority/identity-context"
    check = "/api/v1/authority/check"
    body = dict(version=1, request_id=str(uuid4()), tenant_id=owner.TENANT)
    claims = dict(sub=owner.PERSON, tenant_id=owner.TENANT, iss=session.ISSUER, spanopticon_auth="tenant_session",
                  exp=int(time.time()) + 300, azp="controlplane-frontend", purpose="organization", scope_version=1,
                  scope_kind="organization", organization_id=str(owner.ORGANIZATION), network_id="hyperme.sh",
                  scope_generation="startup-v1", scope_manifest_sha256=s.command["mapping_sha256"])

    def headers(**changes):
        signed = jwt.encode(dict(claims, **changes), SESSION_SECRET, algorithm=session.ALG)
        return {**bearer(signed), "X-Tenant-ID": owner.TENANT}

    for change in (dict(sub=str(uuid4())), dict(organization_id=str(uuid4())), dict(smoke_session=True),
                   dict(scope_generation="other"), dict(scope_manifest_sha256="0" * 64), dict(exp=1)):
        assert s.client.post(context, json=body, headers=headers(**change)).status_code == 403
    target = dict(body, action="organization.admin", organization_id=str(owner.ORGANIZATION))
    assert s.client.post(check, headers=headers(), json=dict(target, organization_id=str(uuid4()))).status_code == 403
    assert s.calls == []
    s.replies.extend([httpx.Response(200, json=dict(s.grant, startup_lease_id=owner.LEASE)) for _ in range(2)])
    reply = s.client.post(context, json=body, headers=headers())
    assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store"
    result = reply.json()
    observed = result.pop("observed_at")
    assert observed and result == dict(body, subject=owner.PERSON, user_id=owner.PERSON)
    assert s.client.post(check, json=target, headers=headers()).json()["allowed"] is True
    assert s.client.post("/api/v1/authority/billing-context", json=body, headers=headers()).status_code == 503
    s.replies.append(httpx.Response(200, content="null"))
    assert s.client.post(context, json=body, headers=headers()).status_code == 403


def test_full_user_signed_startup_reads(staged, monkeypatch):
    import time
    import jwt
    from controlplane_identity.security import tenant_session_jwt as session
    from sqlalchemy.ext.asyncio import async_sessionmaker
    from user_service.app import create_app as full_app

    s = staged
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    app = full_app()
    app.state.session_maker = async_sessionmaker()
    client = TestClient(app)
    claims = dict(sub=owner.PERSON, tenant_id=owner.TENANT, iss=session.ISSUER, spanopticon_auth="tenant_session",
                  exp=int(time.time()) + 300, azp="controlplane-frontend", purpose="organization", scope_version=1,
                  scope_kind="organization", organization_id=str(owner.ORGANIZATION), network_id="hyperme.sh",
                  scope_generation="startup-v1", scope_manifest_sha256=s.command["mapping_sha256"])
    headers = {**bearer(jwt.encode(claims, SESSION_SECRET, algorithm=session.ALG)), "X-Tenant-ID": owner.TENANT}
    body = dict(version=1, request_id=str(uuid4()), tenant_id=owner.TENANT)
    target = dict(body, action="organization.admin", organization_id=str(owner.ORGANIZATION))
    context = "/api/v1/authority/identity-context"
    check = "/api/v1/authority/check"
    assert client.post(check, headers=headers, json=dict(target, action="lease.purchase")).status_code == 403
    assert client.post(check, headers=headers, json=dict(target, organization_id=str(uuid4()))).status_code == 403
    assert not s.calls
    s.replies.append(httpx.Response(200, json=dict(s.grant, startup_lease_id=None)))
    reply = client.post(context, headers=headers, json=body)
    assert reply.status_code == 200 and reply.json()["user_id"] == owner.PERSON
    for role, allowed in (("admin", True), ("member", False)):
        s.replies.append(httpx.Response(200, json=dict(s.grant, role=role, startup_lease_id=None)))
        reply = client.post(check, headers=headers, json=target)
        assert reply.status_code == 200 and reply.json()["allowed"] is allowed
    for path, payload in ((context, body), (check, target)):
        s.replies.append(httpx.Response(200, content="null"))
        assert client.post(path, headers=headers, json=payload).status_code == 403


@pytest.mark.parametrize("full", [False, True], ids=["staged", "full"])
def test_control_key_is_current_member_only(staged, full):
    s = staged
    if full:
        s.client = full_user_client()
    selection = dict(subject=owner.CONTROL_PERSON, tenant_id=owner.CONTROL, organization_id=str(owner.CONTROL_ORG))
    query = dict(s.query, **selection, generation=owner.CONTROL_GENERATION)
    headers = {**bearer(SECRET), "X-Tenant-ID": owner.CONTROL}
    grant = dict(s.grant, **selection, role="member", generation=owner.CONTROL_GENERATION,
                 user_id=owner.CONTROL_PERSON, startup_lease_id=None)
    for change in (dict(subject=owner.PERSON), dict(organization_id=str(owner.ORGANIZATION)),
                   dict(generation="startup-v1"), dict(scopes=["admin"]), dict(purpose="service")):
        assert s.client.post(KEY, headers=headers, json=dict(query, **change)).status_code == 403
    assert not s.calls
    for operation in ("mint", "use", "read", "manage"):
        s.replies.append(httpx.Response(200, json=grant))
        body = dict(query, operation=operation, purpose=None if operation == "read" else "renter")
        result = s.client.post(KEY, headers=headers, json=body).json()
        assert result["allowed"] == (operation != "manage")
        assert result["org_admin"] is False
    for change in (dict(role="admin"), dict(can_purchase=True), dict(startup_lease_id=owner.LEASE)):
        s.replies.append(httpx.Response(200, json=dict(grant, **change)))
        assert s.client.post(KEY, headers=headers, json=query).status_code == 503
    s.replies.append(httpx.Response(200, content="null"))
    assert s.client.post(KEY, headers=headers, json=query).status_code == 403


def test_production_authority_binds_snapshot(staged, monkeypatch):
    monkeypatch.setenv("KEYCLOAK_ISSUER", "https://issuer.example/realms/controlplane")
    monkeypatch.setenv("API_KEYS_AUTHORITY_GENERATION", "production-v1")
    monkeypatch.setenv("API_KEYS_AUTHORITY_MANIFEST_SHA256", staged.query["manifest_sha256"])
    headers = {**bearer(SECRET), "X-Tenant-ID": owner.TENANT}
    query = dict(staged.query, generation="production-v1")
    flags = dict(admin=True, readable=True, purchase=False)

    async def snapshot(body, caller, **kwargs):
        assert kwargs["operation"] == "key-owner"
        assert kwargs["token_env_var"] == "PLANE_USER_ORG_DIRECTORY_TOKEN"
        return {**body, **flags}

    monkeypatch.setattr(owner.plane_key_owner, "plane_post", snapshot)
    assert staged.client.post(KEY, headers=headers, json=staged.query).status_code == 403
    assert staged.client.post(KEY, headers=headers, json=query).json()["allowed"] is False
    flags["purchase"] = True
    assert staged.client.post(KEY, headers=headers, json=query).json()["allowed"] is True
    flags["request_id"] = str(uuid4())
    assert staged.client.post(KEY, headers=headers, json=query).status_code == 503
