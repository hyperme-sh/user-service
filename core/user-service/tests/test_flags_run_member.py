from contextlib import nullcontext
import json
from unittest.mock import Mock
from uuid import uuid4

import pytest

from user_service import flags_run_member as member

ACTIVATION = {"manifest_sha256": "a" * 64, "subjects_sha256": "b" * 64}
RUN = "123-2-flags-portal-browser"
OBSERVATION = {"issuer": member.ISSUER, "run": RUN, "subject": str(uuid4()),
               "username": f"ci-{RUN}@test.hyperme.sh", "state": "prepared-disabled"}


@pytest.mark.parametrize("change", [
    {"username": "member@test.hyperme.sh"},
    {"run": "123-1-flags-portal-browser"},
    {"run": "123-2-flags-s3rch-browser"},
    {"run": "123-2-flags-hypermesh-browser-isolation",
     "username": "ci-123-2-flags-hypermesh-browser-isolation@test.hyperme.sh"},
    {"tenant": "caller-selected"},
    {"subject": "e71587d4-eb2a-50c6-b1e1-bf3674dadc40"},
    {"issuer": "https://auth.hyperme.sh/realms/controlplane"},
    {"state": "enabled"},
])
def test_rejects_seeded_or_foreign_identity(change):
    with pytest.raises(ValueError):
        member.validate(ACTIVATION, OBSERVATION | change)


@pytest.mark.parametrize("withdraw", [False, True])
@pytest.mark.parametrize("isolation", [False, True])
def test_scopes_write_to_ordinary_membership_and_exact_run_profiles(monkeypatch, withdraw, isolation):
    run = RUN + "-isolation" if isolation else RUN
    observation = OBSERVATION | {"run": run, "username": f"ci-{run}@test.hyperme.sh"}
    tenant = member.ISOLATION_TENANT if isolation else member.TENANT
    organization = member.ISOLATION_ORGANIZATION if isolation else member.ORGANIZATION
    db = Mock()
    engine = Mock(begin=Mock(return_value=nullcontext(db)))
    subject = member.validate(ACTIVATION, observation)
    profile = member.identifier(member.GENERATION, "member", tenant, subject)
    install = Mock(side_effect=[subject, profile])
    monkeypatch.setattr(member, "require_test_owner", Mock())
    monkeypatch.setattr(member, "scope", Mock())
    monkeypatch.setattr(member, "install_person", install)
    db.scalar.return_value = False
    writes = []

    def execute(query, params=None):
        statement = str(query)
        result = Mock()
        result.one.return_value = (member.GENERATION, "a" * 64, "b" * 64)
        result.all.return_value = []
        if "FROM organization_memberships" in statement and withdraw:
            result.all.return_value = [(organization, "member", False, True)]
        if statement.lstrip().startswith(("INSERT", "DELETE", "UPDATE")):
            writes.append((statement, params))
        return result

    db.execute.side_effect = execute
    result = member.reconcile(engine, ACTIVATION, observation | {
        "state": "retired" if withdraw else "prepared-disabled",
    })
    assert result["run"] == run
    assert result["state"] == ("withdrawn" if withdraw else "member")
    assert writes[0][1]["organization"] == organization
    assert writes[0][1]["tenant"] == tenant
    if withdraw:
        install.assert_not_called()
        assert {params["profile"] for _, params in writes[1:]} == {subject, profile}
        assert all("is_active=false" in query and "last_name=:label" in query for query, _ in writes[1:])
    else:
        assert install.call_count == 2
        assert len(writes) == 1
        assert "'member',false,true" in writes[0][0]


def test_portal_scope_plan_only_adds_the_empty_tenant_and_organization():
    from user_service import fixture_topology as topology
    before = dict(schema_version=1, environment="test", generation="test-reset-v1",
                  tenants=[dict(key="active", id=str(member.TENANT), network=member.NETWORK, active=True),
                           dict(key="isolation", active=False), topology.ADDITION],
                  organizations=[], accounts=[])
    tenant, organization = topology.portal_flags_addition(before)
    after = before | dict(tenants=[*before["tenants"], tenant], organizations=[organization])
    encode = lambda value: json.dumps(value).encode()
    plan = topology.plan(encode(before), encode(after))
    assert plan["addition"]["id"] == str(member.ISOLATION_TENANT)
    assert plan["organization"]["id"] == str(member.ISOLATION_ORGANIZATION)
    with pytest.raises(ValueError):
        topology.plan(encode(before), encode(after | {"accounts": [{"key": "seeded"}]}))
    with pytest.raises(ValueError):
        topology.plan(encode(before), encode(after | {"organizations": []}))


def test_portal_flags_workload_authority_is_exact_and_test_only(monkeypatch):
    from user_service import key_authority as keys
    body = keys.Query(request_id=uuid4(), subject=keys.PORTAL_FLAGS_WORKLOAD, tenant_id=keys.PORTAL_FLAGS_TENANT,
                      network_id="hyperme.sh", scope_kind="network", generation="test-reset-v1",
                      manifest_sha256="a"*64, operation="mint", purpose="service",
                      scopes=["storage:experiments:portal:cache:read"])
    assert not keys.portal_flags_workload_allowed(body)
    monkeypatch.setenv("USER_TEST_PORTAL_FLAGS_KEY_AUTHORITY", "1")
    assert keys.portal_flags_workload_allowed(body)
    for change in ({"subject": str(uuid4())}, {"tenant_id": keys.PORTAL_TEST_TENANT},
                   {"scopes": [*body.scopes, "storage:records:read"]}, {"operation": "read"},
                   {"generation": "production-v1"}, {"purpose": "renter"}):
        assert not keys.portal_flags_workload_allowed(body.model_copy(update=change))
