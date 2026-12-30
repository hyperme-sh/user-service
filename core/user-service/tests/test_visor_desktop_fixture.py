"""Offline contracts for the exact desktop renter transition plan."""
import copy
import hashlib
import json
from pathlib import Path
import uuid

import pytest
from sqlalchemy import event, text

import historical_tenant_topology
from user_service import fixture_topology
from historical_fixtures import visor_desktop_fixture as owner

from historical_fixtures.visor_desktop_fixture import GENERATION, ISSUER, RENTER, plan


def inputs(member=RENTER):
    before = json.loads((Path(__file__).parent / "data/canonical-test-fixtures.json").read_bytes())
    old_raw = json.dumps(before).encode()
    subjects = {
        "issuer": ISSUER,
        "generation": GENERATION,
        "manifest_sha256": hashlib.sha256(old_raw).hexdigest(),
        "subjects": [{"account_key": a["key"], **{key: a[key] for key in ("id", "email", "enabled")}}
                     for a in before["accounts"]],
    }
    after = copy.deepcopy(before)
    after["accounts"].append(copy.deepcopy(member))
    return old_raw, subjects, after


def plan_inputs(old_raw, subjects, after, *, override=None, member=RENTER):
    new_raw = json.dumps(after).encode()
    next_bindings = {
        **subjects,
        "manifest_sha256": hashlib.sha256(new_raw).hexdigest(),
        "subjects": [*subjects["subjects"], {"account_key": member["key"],
                     "id": member["id"], "email": member["email"], "enabled": True}],
    }
    if override is not None:
        next_bindings["subjects"][-1]["id"] = override
    return old_raw, new_raw, json.dumps(subjects).encode(), json.dumps(next_bindings).encode()


def compile_plan(*args, **kwargs):
    return plan(*plan_inputs(*args, **kwargs))


def test_exact_desktop_renter_addition():
    result = compile_plan(*inputs())
    assert str(result["subject"]) == RENTER["id"]
    assert result["profile"] != result["subject"]


def test_rejects_foreign_provider_binding_and_existing_fixture_changes():
    old_raw, subjects, after = inputs()
    with pytest.raises(ValueError):
        compile_plan(old_raw, subjects, after, override=after["accounts"][0]["id"])
    after["accounts"][0]["email"] = "changed@test.hyperme.sh"
    with pytest.raises(ValueError):
        compile_plan(old_raw, subjects, after)


@pytest.mark.parametrize("sell_state", ["selling", "n/a"])
def test_desktop_plan_preserves_the_installed_host_state(sell_state):
    previous, subjects, after = inputs()
    before = json.loads(previous)
    before["hosts"][0]["sell_state"] = sell_state
    after["hosts"][0]["sell_state"] = sell_state
    previous = json.dumps(before).encode()
    subjects["manifest_sha256"] = fixture_topology.sha(previous)

    assert compile_plan(previous, subjects, after)["old_hash"] == fixture_topology.sha(previous)
    with pytest.raises(ValueError, match="fresh paused enrollment"):
        owner.validate(before, subjects, generation=GENERATION, issuer=ISSUER)
    after["hosts"][0]["sell_state"] = "paused"
    with pytest.raises(ValueError, match="exact declared member addition"):
        compile_plan(previous, subjects, after)


def test_desktop_plan_rejects_a_substitute_startup_tenant():
    previous, subjects, after = inputs()
    before = json.loads(previous)
    active = next(t for t in before["tenants"] if t["key"] == "active")
    wrong_startup = fixture_topology.startup_nightly_tenant(active) | {"id": str(uuid.uuid4())}
    for manifest in (before, after):
        manifest["tenants"].extend([fixture_topology.ADDITION, wrong_startup])
    previous = json.dumps(before).encode()
    subjects["manifest_sha256"] = fixture_topology.sha(previous)
    with pytest.raises(ValueError, match="Retained startup TEST tenant differs"):
        compile_plan(previous, subjects, after)


def interrupt_before_membership(connection, cursor, statement, parameters, context, executemany):
    if statement.startswith("INSERT INTO organization_memberships"):
        raise RuntimeError("interrupted before membership was written")


@pytest.mark.parametrize("member", [RENTER, owner.PORTAL_MEMBER, owner.FLAGS_MEMBER])
def test_additive_owner_transaction_and_retry(empty_authority_owner, monkeypatch, member):
    from test_fixture_bootstrap import bootstrap

    engine = empty_authority_owner
    before, after, old_bindings, new_bindings = plan_inputs(*inputs(member), member=member)
    fixture = member["key"]
    bootstrap(engine, data=before, bindings=old_bindings)
    # Disposable PostgreSQL uses a generated database, schema and role.
    monkeypatch.setattr(owner, "require_owner", lambda db: None)
    tenant = str(plan(before, after, old_bindings, new_bindings, fixture=fixture)["tenant"])

    def snapshot():
        with engine.begin() as db:
            users = text("SELECT id, keycloak_sub FROM users WHERE tenant_id IS NULL")
            platform = db.execute(users).all()
            db.execute(text("SELECT set_config('app.current_tenant_id',:tenant,true)"),
                       {"tenant": tenant})
            profiles = db.execute(text("""
                SELECT id, keycloak_sub FROM users WHERE tenant_id=CAST(:tenant AS uuid)
            """), {"tenant": tenant}).all()
        return {*platform, *profiles}

    users_before = snapshot()

    event.listen(engine, "before_cursor_execute", interrupt_before_membership)
    try:
        with pytest.raises(RuntimeError, match="interrupted before membership"):
            owner.apply(engine, before, after, old_bindings, new_bindings, fixture=fixture)
    finally:
        event.remove(engine, "before_cursor_execute", interrupt_before_membership)
    assert snapshot() == users_before

    applied = owner.apply(engine, before, after, old_bindings, new_bindings, fixture=fixture)
    assert applied["changed"] is True
    assert owner.apply(engine, before, after, old_bindings, new_bindings, fixture=fixture) == {**applied, "changed": False}
    users_after = snapshot()
    assert {row for row in users_after if row.keycloak_sub != member["id"]} == users_before
    assert len(users_after) == len(users_before) + 2


def test_portal_member_refuses_billing_and_mismatched_provider_subject():
    member = owner.PORTAL_MEMBER
    before, subjects, after = inputs(member)
    options = {"fixture": member["key"]}
    with pytest.raises(ValueError):
        plan(*plan_inputs(before, subjects, after, member=member, override=RENTER["id"]), **options)
    after["accounts"][-1]["can_purchase_leases"] = True
    with pytest.raises(ValueError):
        plan(*plan_inputs(before, subjects, after, member=member), **options)


@pytest.mark.parametrize("change", [
    {"host_owner": True},
    {"can_purchase_leases": True},
    {"grants": [{"scope": "organization", "target": "primary", "role": "admin"}]},
    {"grants": [{"scope": "organization", "target": "other", "role": "member"}]},
])
def test_flags_plan_refuses_expanded_or_foreign_scope(change):
    member = owner.FLAGS_MEMBER
    before, subjects, after = inputs(member)
    after["accounts"][-1].update(change)
    with pytest.raises(ValueError):
        plan(*plan_inputs(before, subjects, after, member=member), fixture=member["key"])


def test_flags_plan_refuses_primary_member_as_provider_subject():
    member = owner.FLAGS_MEMBER
    before, subjects, after = inputs(member)
    primary = next(row["id"] for row in json.loads(before)["accounts"] if row["key"] == "primary-member")
    with pytest.raises(ValueError, match="Provider identity binding differs"):
        plan(*plan_inputs(before, subjects, after, member=member, override=primary), fixture=member["key"])


@pytest.mark.parametrize("portal_first", [False, True])
def test_desktop_renter_preserves_portal_and_startup_topology(empty_authority_owner, monkeypatch, portal_first):
    from test_fixture_bootstrap import bootstrap

    engine = empty_authority_owner
    member = owner.PORTAL_MEMBER
    original, subjects, _ = inputs(member)
    before = json.loads(original)
    s3rch = json.dumps({**before, "tenants": [*before["tenants"], fixture_topology.ADDITION]}).encode()
    topology = json.loads(s3rch)
    active = next(tenant for tenant in topology["tenants"] if tenant["key"] == "active")
    startup = fixture_topology.startup_nightly_tenant(active)
    if not portal_first:
        topology["tenants"].append(startup)
    installed = json.dumps(topology).encode()
    after = {**topology, "accounts": [*topology["accounts"], member]}
    arguments = plan_inputs(installed, subjects, after, member=member)
    old_bindings = arguments[2]
    bootstrap(engine, data=original, bindings=old_bindings)
    historical_tenant_topology.transition(engine, original, s3rch, operation_id=str(uuid.uuid4()), source_sha="b" * 40)
    if not portal_first:
        historical_tenant_topology.transition(engine, s3rch, installed, operation_id=str(uuid.uuid4()), source_sha="b" * 40)

    monkeypatch.setattr(owner, "require_owner", lambda db: None)
    with pytest.raises(ValueError, match="Sealed TEST topology predecessors required"):
        owner.apply(engine, *arguments, fixture=member["key"])
    if not portal_first:
        with pytest.raises(ValueError, match="Applied TEST topology journal entry required"):
            owner.apply(engine, *arguments, fixture=member["key"],
                        topology_predecessors=(original, s3rch + b"\n"))
    options = {"fixture": member["key"], "topology_predecessors": (original,) if portal_first else (original, s3rch)}
    changed = copy.deepcopy(after)
    changed["accounts"][0]["grants"] = []
    with pytest.raises(ValueError):
        owner.apply(engine, *plan_inputs(installed, subjects, changed, member=member), **options)
    with engine.begin() as db:
        assert db.execute(text("SELECT manifest_sha256, subjects_sha256 FROM authority_fixture_generation")).one() == (
            hashlib.sha256(installed).hexdigest(), hashlib.sha256(old_bindings).hexdigest())
    applied = owner.apply(engine, *arguments, **options)
    assert applied["changed"] is True
    assert applied["subject"] == member["id"]
    assert applied["subjects_sha256"] == hashlib.sha256(arguments[3]).hexdigest()
    assert owner.apply(engine, *arguments, **options) == {**applied, "changed": False}
    portal_roster, portal_bindings = arguments[1], arguments[3]
    roster = json.loads(portal_roster)
    renter_lineage = ()
    if portal_first:
        roster["tenants"].append(startup)
        roster_raw = json.dumps(roster).encode()
        historical_tenant_topology.transition(engine, portal_roster, roster_raw,
                                    operation_id=str(uuid.uuid4()), source_sha="b" * 40)
        renter_lineage = (portal_roster,)
    else:
        roster_raw = portal_roster

    renter_manifest = {**roster, "accounts": [*roster["accounts"], RENTER]}
    renter_arguments = plan_inputs(roster_raw, json.loads(portal_bindings), renter_manifest)
    renter_options = {"topology_predecessors": renter_lineage}
    renter_plan = plan(*renter_arguments, **renter_options)
    assert renter_plan["old_subject_hash"] == applied["subjects_sha256"]

    expanded_grant = copy.deepcopy(renter_manifest)
    expanded_grant["accounts"][-1]["grants"][0]["role"] = "admin"
    with pytest.raises(ValueError, match="exact declared member addition"):
        owner.apply(engine, *plan_inputs(roster_raw, json.loads(portal_bindings), expanded_grant), **renter_options)
    with pytest.raises(ValueError, match="Unexpected installed TEST fixture binding"):
        owner.apply(engine, *renter_arguments[:2], portal_bindings + b"\n", renter_arguments[3], **renter_options)
    if portal_first:
        with pytest.raises(ValueError, match="predecessors required"):
            owner.apply(engine, *renter_arguments)
        with pytest.raises(ValueError, match="predecessors differ"):
            owner.apply(engine, *renter_arguments, topology_predecessors=(portal_roster + b"\n",))

    with engine.begin() as db:
        protected = historical_tenant_topology.protected(db, roster)
    event.listen(engine, "before_cursor_execute", interrupt_before_membership)
    try:
        with pytest.raises(RuntimeError, match="interrupted before membership"):
            owner.apply(engine, *renter_arguments, **renter_options)
    finally:
        event.remove(engine, "before_cursor_execute", interrupt_before_membership)
    with engine.begin() as db:
        assert historical_tenant_topology.protected(db, roster) == protected
        assert db.execute(text("SELECT manifest_sha256, subjects_sha256 FROM authority_fixture_generation")).one() == (
            fixture_topology.sha(roster_raw), fixture_topology.sha(portal_bindings))

    renter = owner.apply(engine, *renter_arguments, **renter_options)
    assert renter["changed"] is True
    assert renter["subject"] == RENTER["id"]
    assert owner.apply(engine, *renter_arguments, **renter_options) == {**renter, "changed": False}

    flags = owner.FLAGS_MEMBER
    roster_with_renter = json.loads(renter_arguments[1])
    with engine.begin() as db:
        fixture_topology.scope(db, renter_plan["tenant"])
        primary_id = next(row["id"] for row in roster_with_renter["accounts"] if row["key"] == "primary-member")
        primary_query = text("""
            SELECT u.id,u.email,u.keycloak_sub,u.is_active,u.role_id,
                   m.organization_id,m.role,m.can_purchase_leases,m.enabled
            FROM users u JOIN organization_memberships m ON m.user_id=u.id AND m.tenant_id=u.tenant_id
            WHERE u.keycloak_sub=:subject
        """)
        primary_before = db.execute(primary_query, {"subject": primary_id}).one()
    flags_arguments = plan_inputs(
        renter_arguments[1], json.loads(renter_arguments[3]),
        {**roster_with_renter, "accounts": [*roster_with_renter["accounts"], flags]},
        member=flags,
    )
    flags_options = {"fixture": flags["key"]}
    installed_flags = owner.apply(engine, *flags_arguments, **flags_options)
    assert installed_flags["changed"] is True
    assert installed_flags["subject"] == "589022c5-9c62-53de-a720-af81c2310704"
    assert installed_flags["predecessor_sha256"] == renter["successor_sha256"]
    assert owner.apply(engine, *flags_arguments, **flags_options) == {**installed_flags, "changed": False}
    with engine.begin() as db:
        historical_tenant_topology.topology(db, roster)
        fixture_topology.scope(db, renter_plan["tenant"])
        assert db.execute(primary_query, {"subject": primary_id}).one() == primary_before
        for user, can_purchase in ((applied["user_id"], False), (renter["user_id"], True),
                                   (installed_flags["user_id"], False)):
            assert db.execute(text("""
                SELECT organization_id, role, can_purchase_leases, enabled
                FROM organization_memberships WHERE user_id=:user
            """), {"user": uuid.UUID(user)}).one() == (renter_plan["org"], "member", can_purchase, True)
        other = next(row["id"] for row in roster["organizations"] if row["key"] == "other")
        db.execute(text("""
            INSERT INTO organization_memberships (tenant_id,organization_id,user_id,role,can_purchase_leases,enabled)
            VALUES (:tenant,:org,:user,'member',false,true)
        """), {"tenant": renter_plan["tenant"], "org": uuid.UUID(other),
               "user": uuid.UUID(installed_flags["user_id"])})
    with pytest.raises(ValueError, match="Unexpected scope for the Flags TEST member"):
        owner.apply(engine, *flags_arguments, **flags_options)
