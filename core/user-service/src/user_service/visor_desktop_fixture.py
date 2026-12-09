"""Add an explicitly declared member to the canonical TEST User owner."""
import argparse
import hashlib
import json
from pathlib import Path
import uuid

from sqlalchemy import create_engine, text

from user_service.fixture_bootstrap import S3RCH_TEST_TENANT, identifier, validate
from user_service.fixture_topology import plan as plan_topology
from user_service.fixture_topology import startup_nightly_tenant
from user_service.second_host_fixture import AFTER as SECOND_HOST_AFTER, BEFORE as SECOND_HOST_BEFORE

ISSUER = "https://auth.test.hyperme.sh/realms/controlplane"
GENERATION = "test-reset-v1"
RENTER = {
    "key": "visor-desktop-renter",
    "id": "d613a331-4a01-4b83-9a3f-658a6a8c24eb",
    "email": "visor-desktop-renter@test.hyperme.sh",
    "enabled": True,
    "grants": [{"scope": "organization", "target": "primary", "role": "member"}],
    "can_purchase_leases": True,
    "host_owner": False,
    "password_secret": "test-fixture-visor-desktop-renter-password",
    "tenant_context": "active",
}


PORTAL_MEMBER = {
    **RENTER,
    "key": "portal-device-transfer-member",
    "id": "c92fc0dd-c922-5c71-88da-bd91b38d14a4",
    "email": "portal-device-transfer-member@test.hyperme.sh",
    "password_secret": "test-fixture-portal-device-transfer-member-password",
    "can_purchase_leases": False,
}
FLAGS_MEMBER = {
    **PORTAL_MEMBER,
    "key": "flags-browser-member",
    "id": "589022c5-9c62-53de-a720-af81c2310704",
    "email": "flags-browser-member@test.hyperme.sh",
    "password_secret": "test-fixture-flags-browser-member-password",
}
FLAGS_TENANT = "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"
FLAGS_ORG = "6e5ea9b8-0a17-56a2-8b33-ef4797ca2b04"
FIXTURES = {row["key"]: row for row in (RENTER, PORTAL_MEMBER, FLAGS_MEMBER)}


def topology_steps(previous, predecessors, binding_digest):
    """Resolve the retained provider manifest to the exact installed manifest."""
    if not predecessors:
        if binding_digest != hashlib.sha256(previous).hexdigest():
            raise ValueError("Sealed TEST topology predecessors required")
        return ()
    if len(predecessors) > 3:
        raise ValueError("Unsupported TEST topology predecessor sequence")
    manifests = (*predecessors, previous)
    digests = [hashlib.sha256(raw).hexdigest() for raw in manifests]
    if digests[0] != binding_digest or len(set(digests)) != len(digests):
        raise ValueError("Provider manifest and topology predecessors differ")
    steps = []
    for index, (prior, current) in enumerate(zip(manifests, manifests[1:])):
        # This permanent host addition is identified by its two immutable
        # digests and has no tenant transition row.
        if tuple(digests[index:index + 2]) != (SECOND_HOST_BEFORE, SECOND_HOST_AFTER):
            steps.append(plan_topology(prior, current))
    return tuple(steps)


def owner_scope(manifest, *, allow_startup):
    # Bootstrap accepts the initial tenant pair and s3r.ch. The only extra
    # tenant here is checked against the same declaration as the owner journal.
    startup = [tenant for tenant in manifest["tenants"] if tenant["key"] == "startup-nightly"]
    if not startup or not allow_startup:
        return manifest
    tenants = {tenant["key"]: tenant for tenant in manifest["tenants"]}
    if (len(tenants) != len(manifest["tenants"]) or tenants.get("s3rch") != S3RCH_TEST_TENANT
            or "active" not in tenants or startup[0].get("active") is not True
            or startup != [startup_nightly_tenant(tenants["active"])]
            or startup[0]["id"] in {tenant["id"] for key, tenant in tenants.items() if key != "startup-nightly"}):
        raise ValueError("Retained startup TEST tenant differs")
    return {**manifest, "tenants": [tenant for tenant in manifest["tenants"] if tenant["key"] != "startup-nightly"]}


def plan(previous, desired, previous_bindings, desired_bindings, *, fixture=RENTER["key"],
         topology_predecessors=()):
    member = FIXTURES.get(fixture)
    if member is None:
        raise ValueError("Exact TEST fixture required")
    before, after, old_subjects, new_subjects = map(
        json.loads, (previous, desired, previous_bindings, desired_bindings)
    )
    steps = topology_steps(previous, topology_predecessors, old_subjects.get("manifest_sha256"))
    retained_roster = fixture in (RENTER["key"], FLAGS_MEMBER["key"])
    allow_startup = retained_roster or bool(steps and steps[-1]["addition"]["key"] == "startup-nightly")
    validation = dict(generation=GENERATION, issuer=ISSUER, retained_host_state=retained_roster)
    validate(owner_scope(before, allow_startup=allow_startup), old_subjects, **validation)
    _, tenants, orgs, _, _ = validate(owner_scope(after, allow_startup=allow_startup), new_subjects, **validation)
    old_hash, new_hash, old_subject_hash, new_subject_hash = (
        hashlib.sha256(raw).hexdigest()
        for raw in (previous, desired, previous_bindings, desired_bindings)
    )
    binding = {"account_key": member["key"], "id": member["id"],
               "email": member["email"], "enabled": True}
    expected_manifest = {**before, "accounts": [*before["accounts"], member]}
    expected_bindings = {**old_subjects, "manifest_sha256": new_hash, "subjects": [*old_subjects["subjects"], binding]}
    if (json.dumps(after, sort_keys=True) != json.dumps(expected_manifest, sort_keys=True)
            or json.dumps(new_subjects, sort_keys=True) != json.dumps(expected_bindings, sort_keys=True)
            or orgs["primary"]["tenant"] != "active" or tenants["active"]["active"] is not True):
        raise ValueError("Only the exact declared member addition is supported")
    if fixture == FLAGS_MEMBER["key"] and (
        tenants["active"]["id"], tenants["active"]["network"], orgs["primary"]["id"]
    ) != (FLAGS_TENANT, "hyperme.sh", FLAGS_ORG):
        raise ValueError("Canonical Flags TEST tenant and organization required")
    tenant = uuid.UUID(tenants["active"]["id"])
    subject = uuid.UUID(member["id"])
    profile = identifier(GENERATION, "member", tenant, subject)
    return dict(generation=GENERATION, old_hash=old_hash, new_hash=new_hash,
                old_subject_hash=old_subject_hash, new_subject_hash=new_subject_hash, topology_steps=steps,
                tenant=tenant, network=tenants["active"]["network"], org=uuid.UUID(orgs["primary"]["id"]),
                subject=subject, subject_text=str(subject), profile=profile, email=member["email"], key=member["key"],
                can_purchase_leases=member["can_purchase_leases"],
                role=identifier(GENERATION, "role", tenant, "user"),
                group=identifier(GENERATION, "group", tenant, "renter"),
                membership=identifier(GENERATION, "group-member", tenant, profile, "renter"))


def require_owner(db):
    authorized = db.scalar(text("""
        SELECT current_database()='controlplane_test_v1' AND current_schema()='user_owner'
          AND current_user='reset_v1_user_migrator' AND n.nspowner=r.oid
          AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
        FROM pg_roles r JOIN pg_namespace n ON n.nspname=current_schema()
        WHERE r.rolname=current_user
    """))
    if authorized is not True:
        raise ValueError("Canonical TEST User schema owner required")


def verify_topology_journal(db, steps, subjects_sha256):
    if steps and db.scalar(text("SELECT to_regclass('authority_fixture_transitions')")) is None:
        raise ValueError("Applied TEST topology journal required")
    for step in steps:
        row = db.execute(text("""
            SELECT operation_id, source_sha, receipt FROM authority_fixture_transitions
            WHERE predecessor_sha256=:predecessor_sha256 AND successor_sha256=:successor_sha256
              AND state='applied' FOR SHARE
        """), step).mappings().one_or_none()
        if row is None:
            raise ValueError("Applied TEST topology journal entry required")
        expected = {**step, "state": "applied", "operation_id": str(row["operation_id"]),
                    "source_sha": row["source_sha"], "subjects_sha256": subjects_sha256}
        if any(row["receipt"].get(key) != value for key, value in expected.items()):
            raise ValueError("Applied TEST topology journal differs")


def apply(engine, previous, desired, previous_bindings, desired_bindings, *, fixture=RENTER["key"],
          topology_predecessors=()):
    args = plan(previous, desired, previous_bindings, desired_bindings,
                fixture=fixture, topology_predecessors=topology_predecessors)
    before = (args["old_hash"], args["old_subject_hash"])
    after = (args["new_hash"], args["new_subject_hash"])
    with engine.begin() as db:
        db.execute(text("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"))
        require_owner(db)
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(),0))"))
        installed = tuple(db.execute(text("""
            SELECT manifest_sha256, subjects_sha256 FROM authority_fixture_generation
            WHERE generation=:generation FOR UPDATE
        """), args).one())
        if installed not in (before, after):
            raise ValueError("Unexpected installed TEST fixture binding")
        verify_topology_journal(db, args["topology_steps"], before[1])
        db.execute(text("SELECT set_config('app.current_network_id',:network,true), "
                        "set_config('app.current_tenant_id','',true)"), args)
        if installed == before:
            db.execute(text("""
                INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active)
                VALUES(:subject,NULL,:subject_text,:email,:key,'Fixture','unspecified',true)
            """), args)
            db.execute(text("INSERT INTO authority_fixture_accounts VALUES(:subject,:key,:network,:tenant)"), args)
        db.execute(text("""
            SELECT a.user_id FROM authority_fixture_accounts a JOIN users u ON u.id=a.user_id
            WHERE a.user_id=:subject AND a.account_key=:key AND a.network_id=:network
              AND a.tenant_context=:tenant AND u.tenant_id IS NULL AND u.keycloak_sub=:subject_text
              AND u.email=:email AND u.is_active
        """), args).scalar_one()
        if fixture == FLAGS_MEMBER["key"] and not db.scalar(text("""
            SELECT EXISTS (
                SELECT 1 FROM users WHERE id=:subject AND tenant_id IS NULL
                  AND deleted_at IS NULL AND role_id IS NULL AND password IS NULL
            ) AND NOT EXISTS (
                SELECT 1 FROM authority_network_admins WHERE user_id=:subject
            )
        """), args):
            raise ValueError("Unexpected authority for the Flags TEST identity")
        db.execute(text("SELECT set_config('app.current_tenant_id',CAST(:tenant AS text),true), "
                        "set_config('app.current_network_id','',true)"), args)
        if args["can_purchase_leases"]:
            db.execute(text("SELECT id FROM groups WHERE id=:group AND tenant_id=:tenant AND name='renter'"), args).scalar_one()
        if installed == before:
            db.execute(text("""
                INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active,role_id)
                VALUES(:profile,:tenant,:subject_text,:email,:key,'Fixture','unspecified',true,:role)
            """), args)
            db.execute(text("INSERT INTO organization_memberships VALUES(:tenant,:org,:profile,'member',:can_purchase_leases,true)"), args)
            if args["can_purchase_leases"]:
                db.execute(text("INSERT INTO user_group_memberships(id,tenant_id,user_id,group_id) "
                                "VALUES(:membership,:tenant,:profile,:group)"), args)
            db.execute(text("""
                UPDATE authority_fixture_generation SET manifest_sha256=:new_hash, subjects_sha256=:new_subject_hash
                WHERE generation=:generation
            """), args)
        db.execute(text("""
            SELECT u.id FROM users u JOIN organization_memberships m
              ON m.user_id=u.id AND m.tenant_id=u.tenant_id
            WHERE u.id=:profile AND u.tenant_id=:tenant AND u.keycloak_sub=:subject_text AND u.email=:email
              AND u.role_id=:role AND u.is_active AND m.organization_id=:org
              AND m.enabled AND m.can_purchase_leases=:can_purchase_leases AND m.role='member'
        """), args).scalar_one()
        groups = db.execute(text("""
            SELECT id, group_id FROM user_group_memberships
            WHERE tenant_id=:tenant AND user_id=:profile
              AND (NOT :can_purchase_leases OR id=:membership)
        """), args).all()
        expected_groups = [(args["membership"], args["group"])] if args["can_purchase_leases"] else []
        if groups != expected_groups:
            raise ValueError("Unexpected TEST fixture groups")
        if fixture == FLAGS_MEMBER["key"]:
            verify_flags_scope(db, args)
    return dict(generation=GENERATION, subject=str(args["subject"]), user_id=str(args["profile"]),
                predecessor_sha256=before[0], successor_sha256=after[0], subjects_sha256=after[1],
                changed=installed == before)


def verify_flags_scope(db, args):
    db.execute(text("SELECT set_config('app.current_network_id',:network,true)"), args)
    if not db.scalar(text("""
        SELECT EXISTS (
            SELECT 1 FROM tenants t
            JOIN authority_tenants a ON a.tenant_id=t.id
            JOIN authority_networks n ON n.id=a.network_id
            JOIN roles r ON r.tenant_id=t.id AND r.id=:role
            JOIN users u ON u.tenant_id=t.id AND u.id=:profile
            WHERE t.id=:tenant AND t.is_active AND n.id=:network AND n.enabled
              AND r.name='user' AND r.permissions='[]'::jsonb
              AND u.deleted_at IS NULL AND u.password IS NULL
        ) AND NOT EXISTS (
            SELECT 1 FROM authority_host_owners WHERE tenant_id=:tenant AND user_id=:profile
        ) AND NOT EXISTS (
            SELECT 1 FROM organization_memberships
            WHERE tenant_id=:tenant AND user_id=:profile AND organization_id<>:org
        ) AND NOT EXISTS (
            SELECT 1 FROM operator_bans WHERE tenant_id=:tenant AND subject_kind='user'
              AND subject_id IN (:subject,:profile) AND lifted_at IS NULL
        )
    """), args):
        raise ValueError("Unexpected scope for the Flags TEST member")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("previous", "desired", "previous-bindings", "desired-bindings", "database-url-file"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--fixture", choices=FIXTURES, default=RENTER["key"])
    parser.add_argument("--topology-predecessor", action="append", type=Path, default=[],
                        help="Original provider and intermediate manifests in chronological order")
    options = parser.parse_args()
    engine = create_engine(options.database_url_file.read_text().strip())
    try:
        print(json.dumps(apply(engine, options.previous.read_bytes(), options.desired.read_bytes(),
                               options.previous_bindings.read_bytes(), options.desired_bindings.read_bytes(),
                               fixture=options.fixture,
                               topology_predecessors=[path.read_bytes() for path in options.topology_predecessor])))
    finally:
        engine.dispose()
