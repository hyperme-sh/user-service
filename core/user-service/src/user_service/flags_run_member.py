"""Provision or withdraw the ordinary membership for one CI-owned TEST identity."""

import json
import os
import re
import sys
from uuid import UUID, uuid5

from sqlalchemy import create_engine, text

from user_service.fixture_bootstrap import identifier
from user_service.fixture_topology import scope
from user_service.startup_github_fixture import GENERATION, ISSUER, install_person, require_test_owner

NETWORK = "hyperme.sh"
TENANT = UUID("8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d")
ORGANIZATION = UUID("6e5ea9b8-0a17-56a2-8b33-ef4797ca2b04")
ISOLATION_TENANT = uuid5(TENANT, "portal-flags-isolation")
ISOLATION_ORGANIZATION = uuid5(ISOLATION_TENANT, "portal-flags-isolation-org")
RUN = re.compile(
    r"[1-9][0-9]{0,19}-[1-9][0-9]{0,19}-flags-(?:hypermesh-browser|portal-browser(?:-isolation)?)"
)


def validate(activation, observation):
    if (not isinstance(activation, dict) or set(activation) != {"manifest_sha256", "subjects_sha256"}
            or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
                   for value in activation.values())):
        raise ValueError("Exact installed TEST User generation required")
    if not isinstance(observation, dict) or set(observation) != {
        "issuer", "run", "subject", "username", "state",
    }:
        raise ValueError("Exact run-owned provider observation required")
    run = observation["run"]
    if (not isinstance(run, str) or RUN.fullmatch(run) is None
            or observation["issuer"] != ISSUER
            or observation["username"] != f"ci-{run}@test.hyperme.sh"
            or observation["state"] not in ("prepared-disabled", "retired")):
        raise ValueError("Exact run-owned TEST identity required")
    subject = UUID(observation["subject"])
    if str(subject) != observation["subject"] or subject.version != 4:
        raise ValueError("Fresh native Keycloak subject required")
    return subject


def reconcile(engine, activation, observation):
    subject = validate(activation, observation)
    isolation = observation["run"].endswith("-flags-portal-browser-isolation")
    tenant_id = ISOLATION_TENANT if isolation else TENANT
    organization_id = ISOLATION_ORGANIZATION if isolation else ORGANIZATION
    profile = identifier(GENERATION, "member", tenant_id, subject)
    username = observation["username"]
    label = "Flags CI " + observation["run"]
    create = observation["state"] == "prepared-disabled"
    params = {"tenant": tenant_id, "organization": organization_id, "network": NETWORK,
              "person": subject, "member": profile, "subject": str(subject),
              "username": username, "issuer": ISSUER, "label": label}

    with engine.begin() as db:
        db.execute(text("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"))
        require_test_owner(db)
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:subject, 0))"), params)
        scope(db)
        installed = db.execute(text("""
            SELECT generation,manifest_sha256,subjects_sha256
              FROM authority_fixture_generation FOR SHARE
        """)).one()
        if tuple(installed) != (GENERATION, activation["manifest_sha256"], activation["subjects_sha256"]):
            raise ValueError("Installed TEST User generation differs")

        for tenant, expected in ((None, subject), (tenant_id, profile)):
            scope(db, tenant)
            existing = db.execute(text("""
                SELECT id,keycloak_sub,email,first_name,last_name,role_id,password,sso_provider_id,deleted_at,is_active
                  FROM users
                 WHERE tenant_id IS NOT DISTINCT FROM CAST(:target AS uuid)
                   AND (id=:profile OR keycloak_sub=:subject OR lower(email)=:username)
                 FOR UPDATE
            """), params | {"target": tenant, "profile": expected}).all()
            if existing and (len(existing) != 1 or tuple(existing[0]) != (
                    expected, str(subject), username, "TEST", label, None, None, ISSUER, None,
                    True if create else existing[0].is_active)):
                raise ValueError("Foreign or modified Flags profile")
            if create and not existing:
                actual = install_person(db, tenant, expected, subject, username, fixture_name=label)
                if actual != expected:
                    raise ValueError("Unexpected Flags profile identity")

        scope(db, tenant_id, NETWORK)
        db.execute(text("""
            SELECT o.id FROM organizations o
              JOIN tenants t ON t.id=o.tenant_id
              JOIN authority_tenants a ON a.tenant_id=t.id
              JOIN authority_networks n ON n.id=a.network_id
             WHERE o.id=:organization AND t.id=:tenant AND t.is_active AND n.id=:network AND n.enabled
             FOR SHARE OF o,t,a,n
        """), params).scalar_one()
        if db.scalar(text("""
            SELECT EXISTS(SELECT 1 FROM authority_network_admins WHERE network_id=:network AND user_id=:person)
                OR EXISTS(SELECT 1 FROM authority_host_owners WHERE tenant_id=:tenant AND user_id=:member)
                OR EXISTS(SELECT 1 FROM user_group_memberships WHERE tenant_id=:tenant AND user_id=:member)
                OR EXISTS(SELECT 1 FROM operator_bans WHERE tenant_id=:tenant AND subject_kind='user'
                           AND subject_id IN (:person,:member) AND lifted_at IS NULL)
        """), params):
            raise ValueError("Conflicting Flags authority")
        grants = db.execute(text("""
            SELECT organization_id,role,can_purchase_leases,enabled FROM organization_memberships
             WHERE tenant_id=:tenant AND user_id=:member FOR UPDATE
        """), params).all()
        if grants and grants != [(organization_id, "member", False, True)]:
            raise ValueError("Foreign Flags membership")
        if create and not grants:
            db.execute(text("""
                INSERT INTO organization_memberships(tenant_id,organization_id,user_id,role,can_purchase_leases,enabled)
                VALUES(:tenant,:organization,:member,'member',false,true)
            """), params)
        if not create:
            db.execute(text("""
                DELETE FROM organization_memberships
                 WHERE tenant_id=:tenant AND organization_id=:organization AND user_id=:member
                   AND role='member' AND NOT can_purchase_leases
            """), params)
            for tenant, expected in ((tenant_id, profile), (None, subject)):
                scope(db, tenant)
                db.execute(text("""
                    UPDATE users SET is_active=false
                     WHERE id=:profile AND keycloak_sub=:subject AND email=:username AND last_name=:label
                """), params | {"profile": expected})
    return {"run": observation["run"], "subject": str(subject), "member": str(profile),
            "state": "member" if create else "withdrawn"}


def main():
    if os.environ.get("USER_TEST_FLAGS_RUN_MEMBER_ENABLED") != "1":
        raise ValueError("Explicit TEST Flags membership configuration required")
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096:
        raise ValueError("Bounded Flags workload input required")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or set(payload) != {"activation", "observation"}:
        raise ValueError("Exact TEST workload input required")
    engine = create_engine(os.environ["USER_FIXTURE_DATABASE_URL"])
    try:
        print(json.dumps(reconcile(engine, payload["activation"], payload["observation"])))
    finally:
        engine.dispose()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("User-owned TEST Flags membership refused") from None
