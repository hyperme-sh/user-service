"""The User-owned permanent group ban for the canonical TEST registration probe."""

import argparse
import json
import os
from pathlib import Path
import re
from uuid import UUID

from sqlalchemy import create_engine, text

from user_service.fixture_bootstrap import identifier
from user_service.fixture_topology import scope as seed_scope
from user_service.startup_github_fixture import (
    GENERATION,
    ISSUER,
    install_person,
    require_test_owner,
)

PURPOSE = "plane-registration-ban"
FLAG = "USER_TEST_REGISTRATION_BAN_FIXTURE_ENABLED"
NETWORK = "hyperme.sh"
TENANT = UUID("8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d")
SUBJECT = str(identifier(GENERATION, PURPOSE, TENANT, "subject"))
EMAIL = "plane-registration-ban@test.hyperme.sh"
MEMBER = identifier(GENERATION, "member", TENANT, SUBJECT)
ORG = identifier(GENERATION, PURPOSE, TENANT, "organization")
GROUP = identifier(GENERATION, "group", TENANT, PURPOSE)
HOST_ROLE = identifier(GENERATION, "role", TENANT, "host")
MEMBERSHIP = identifier(GENERATION, "group-member", TENANT, MEMBER, PURPOSE)
BAN = identifier(GENERATION, PURPOSE, TENANT, "ban")
AUDIT = identifier(GENERATION, PURPOSE, TENANT, "audit")
REASON = "Permanent TEST Plane registration denial"

BINDINGS = dict(
    purpose=PURPOSE, tenant=TENANT, network=NETWORK, subject=SUBJECT,
    person=UUID(SUBJECT), email=EMAIL, issuer=ISSUER, member=MEMBER,
    org=ORG, group=GROUP, host_role=HOST_ROLE, membership=MEMBERSHIP,
    ban=BAN, audit=AUDIT, reason=REASON, generation=GENERATION,
)

# The seed and serving check use the same owner bindings. In particular the
# membership must be exclusive in both directions, and the original ban must
# still be active. An altered fixture cannot become ordinary host authority.
PERSON = text("""
    SELECT EXISTS (
        SELECT 1
        FROM authority_fixture_accounts f
        JOIN users p ON p.id=f.user_id AND p.tenant_id IS NULL
        WHERE f.account_key=:purpose AND f.user_id=:person
          AND f.tenant_context=:tenant AND f.network_id=:network
          AND p.keycloak_sub=:subject AND p.email=:email AND p.sso_provider_id=:issuer
          AND p.is_active AND p.deleted_at IS NULL AND p.role_id IS NULL AND p.password IS NULL
          AND NOT EXISTS (SELECT 1 FROM authority_network_admins x WHERE x.user_id=:person)
          AND EXISTS (SELECT 1 FROM authority_fixture_generation
                      WHERE generation=:generation AND manifest_sha256=:manifest)
    )
""")

CURRENT = text("""
    SELECT EXISTS (
        SELECT 1
        FROM users u
        JOIN authority_tenants t ON t.tenant_id=u.tenant_id AND t.network_id=:network
        JOIN authority_networks n ON n.id=t.network_id AND n.enabled
        JOIN tenants tenant ON tenant.id=t.tenant_id AND tenant.is_active
        JOIN authority_host_owners h ON h.tenant_id=u.tenant_id AND h.user_id=u.id
        JOIN organization_memberships o ON o.tenant_id=h.tenant_id
             AND o.organization_id=h.organization_id AND o.user_id=h.user_id
        JOIN user_group_memberships m ON m.tenant_id=u.tenant_id AND m.user_id=u.id
        JOIN groups g ON g.tenant_id=m.tenant_id AND g.id=m.group_id
        JOIN roles r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
        JOIN operator_bans b ON b.tenant_id=g.tenant_id AND b.subject_id=g.id
        WHERE u.id=:member AND u.tenant_id=:tenant
          AND u.keycloak_sub=:subject AND u.email=:email AND u.sso_provider_id=:issuer
          AND u.is_active AND u.deleted_at IS NULL AND u.role_id IS NULL AND u.password IS NULL
          AND h.organization_id=:org AND o.enabled AND o.role='member' AND NOT o.can_purchase_leases
          AND m.id=:membership AND g.id=:group AND g.name=:purpose
          AND r.id=:host_role AND r.name='host' AND r.permissions='[]'::jsonb
          AND b.id=:ban AND b.subject_kind='group' AND b.lifted_at IS NULL
          AND b.reason=:reason AND b.created_by=:purpose
          AND NOT EXISTS (SELECT 1 FROM user_group_memberships x WHERE x.tenant_id=:tenant
                          AND (x.group_id=:group OR x.user_id=:member) AND x.id<>:membership)
          AND NOT EXISTS (SELECT 1 FROM organization_memberships x WHERE x.tenant_id=:tenant
                          AND (x.user_id=:member OR x.organization_id=:org)
                          AND (x.user_id<>:member OR x.organization_id<>:org))
    )
""")


def configured_manifest():
    manifest = os.environ.get("USER_TEST_FIXTURE_SHA256", "")
    if (
        os.environ.get(FLAG) == "1"
        and os.environ.get("USER_SCOPED_AUTHORITY_REQUIRED") == "1"
        and os.environ.get("USER_TEST_FIXTURE_GENERATION") == GENERATION
        and os.environ.get("KEYCLOAK_ISSUER") == ISSUER
        and re.fullmatch(r"[0-9a-f]{64}", manifest)
    ):
        return manifest
    return None


async def permits_setup(session, tenant, grant):
    """Called only for the reserved subject after the standard User host check."""
    from user_service.scoped_authority import scope

    manifest = configured_manifest()
    if (not manifest or tenant != TENANT
            or grant["user_id"] != MEMBER or grant["organization_id"] != ORG):
        return False
    params = BINDINGS | {"manifest": manifest}
    async with scope(session, network=NETWORK):
        if await session.scalar(PERSON, params) is not True:
            return False
    async with scope(session, TENANT, NETWORK):
        return await session.scalar(CURRENT, params) is True


def provision(engine, activation, observed):
    manifest = configured_manifest()
    if (
        not manifest
        or set(activation) != {"purpose", "tenant_id", "manifest_sha256", "subjects_sha256"}
        or (activation["purpose"], activation["tenant_id"], activation["manifest_sha256"])
           != (PURPOSE, str(TENANT), manifest)
        or not re.fullmatch(r"[0-9a-f]{64}", activation["subjects_sha256"])
        or observed != {"issuer": ISSUER, "subject": SUBJECT, "email": EMAIL, "enabled": True}
        or observed["enabled"] is not True
    ):
        raise ValueError("Exact canonical TEST registration fixture declaration required")
    params = BINDINGS | {"manifest": manifest}
    with engine.begin() as db:
        db.execute(text("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"))
        require_test_owner(db)
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(),0))"))
        seed_scope(db)
        seal = db.execute(text("""
            SELECT generation,manifest_sha256,subjects_sha256 FROM authority_fixture_generation FOR SHARE
        """)).one()
        if tuple(seal) != (GENERATION, manifest, activation["subjects_sha256"]):
            raise ValueError("Installed TEST User generation differs")
        seed_scope(db, TENANT, NETWORK)
        if not db.scalar(text("""
            SELECT EXISTS (SELECT 1 FROM organizations WHERE id=:org AND tenant_id=:tenant)
        """), params):
            _install(db, params)
        seed_scope(db, network=NETWORK)
        current_person = db.scalar(PERSON, params)
        seed_scope(db, TENANT, NETWORK)
        if current_person is not True or db.scalar(CURRENT, params) is not True:
            raise ValueError("Installed TEST registration fixture differs")
    return {
        "purpose": PURPOSE, "generation": GENERATION, "manifest_sha256": manifest,
        "tenant_id": str(TENANT), "subject": SUBJECT, "user_id": str(MEMBER),
        "organization_id": str(ORG), "group_id": str(GROUP), "ban_id": str(BAN),
    }


def _install(db, params):
    for tenant, user in ((None, UUID(SUBJECT)), (TENANT, MEMBER)):
        if install_person(db, tenant, user, SUBJECT, EMAIL, create=False) is not None:
            raise ValueError("Reserved TEST registration identity already exists")
        install_person(db, tenant, user, SUBJECT, EMAIL, fixture_name="Registration Ban")
    seed_scope(db, network=NETWORK)
    db.execute(text("""
        INSERT INTO authority_fixture_accounts (user_id,account_key,network_id,tenant_context)
        VALUES (:person,:purpose,:network,:tenant)
    """), params)
    seed_scope(db, TENANT, NETWORK)
    db.execute(text("""
        INSERT INTO organizations (id,tenant_id,legal_name)
        VALUES (:org,:tenant,'Plane registration ban TEST fixture')
    """), params)
    db.execute(text("""
        INSERT INTO organization_memberships (tenant_id,organization_id,user_id,role,can_purchase_leases,enabled)
        VALUES (:tenant,:org,:member,'member',false,true)
    """), params)
    db.execute(text("""
        INSERT INTO authority_host_owners (tenant_id,organization_id,user_id) VALUES (:tenant,:org,:member)
    """), params)
    db.execute(text("""
        INSERT INTO groups (id,tenant_id,name,role_id) VALUES (:group,:tenant,:purpose,:host_role)
    """), params)
    db.execute(text("""
        INSERT INTO user_group_memberships (id,tenant_id,user_id,group_id)
        VALUES (:membership,:tenant,:member,:group)
    """), params)
    db.execute(text("""
        INSERT INTO operator_bans (id,tenant_id,subject_kind,subject_id,reason,created_by,created_at)
        VALUES (:ban,:tenant,'group',:group,:reason,:purpose,now())
    """), params)
    db.execute(text("""
        INSERT INTO operator_audit (id,tenant_id,actor,action,target_kind,target_id,reason,created_at)
        VALUES (:audit,:tenant,:purpose,'ban','group',CAST(:group AS text),:reason,now())
    """), params)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--database-url-file", type=Path, required=True)
    args = parser.parse_args()
    try:
        value = json.loads(args.input.read_bytes())
        engine = create_engine(args.database_url_file.read_text().strip())
        try:
            print(json.dumps(provision(engine, value["activation"], value["observation"])))
        finally:
            engine.dispose()
    except Exception:
        raise SystemExit("User-owned TEST registration ban fixture provisioning refused") from None


if __name__ == "__main__":
    main()
