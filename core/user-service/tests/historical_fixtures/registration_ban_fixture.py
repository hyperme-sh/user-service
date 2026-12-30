"""Prepare the registration ban in disposable test databases."""
import re
from uuid import UUID

from sqlalchemy import text

from user_service.fixture_topology import scope as seed_scope
from user_service.registration_ban_fixture import (
    BAN, BINDINGS, CURRENT, EMAIL, GENERATION, GROUP, ISSUER, MEMBER, NETWORK,
    ORG, PERSON, PURPOSE, SUBJECT, TENANT, configured_manifest,
)
from user_service.startup_github_fixture import install_person, require_test_owner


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
