"""Historical broker provisioning for disposable test databases."""
import re
import uuid

from sqlalchemy import text

from user_service.fixture_bootstrap import identifier
from user_service.fixture_topology import scope
from user_service.startup_github_fixture import GENERATION, ISSUER, install_person, require_test_owner


def declaration(activation, observation, *, synthetic=False):
    expected = "startup-nightly" if synthetic else "github"
    if synthetic:
        upstream = uuid.UUID(observation["upstream_subject"])
        identity_matches = (str(upstream) == observation["upstream_subject"]
                            and observation["subject"] != observation["upstream_subject"]
                            and observation["email"] == "brokered-startup-nightly-linked-member@startup-nightly.invalid")
    else:
        identity_matches = (re.fullmatch(r"[a-z0-9][a-z0-9-]{0,38}@github\.com", observation["email"])
                            and re.fullmatch(r"[1-9][0-9]*", observation["upstream_subject"]))
    if (set(activation) != {"manifest_sha256", "subjects_sha256", "tenant_id"}
            or any(not re.fullmatch(r"[a-f0-9]{64}", activation[key])
                   for key in ("manifest_sha256", "subjects_sha256"))
            or set(observation) != {"issuer", "provider", "subject", "email", "upstream_subject", "enabled"}
            or observation["issuer"] != ISSUER or observation["provider"] != expected
            or observation["enabled"] is not True or not identity_matches):
        raise ValueError("Exact staged TEST " + ("synthetic" if synthetic else "GitHub") + " observation required")
    subject = uuid.UUID(observation["subject"])
    tenant = uuid.UUID(activation["tenant_id"])
    if str(subject) != observation["subject"] or str(tenant) != activation["tenant_id"]:
        raise ValueError("Canonical broker and tenant IDs required")
    return subject, tenant


def provision(engine, activation, observation, *, synthetic=False):
    subject, tenant = declaration(activation, observation, synthetic=synthetic)
    profile = identifier(GENERATION, "member", tenant, subject)
    with engine.begin() as db:
        require_test_owner(db)
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:subject,0))"),
            {"subject": str(subject)},
        )
        scope(db)
        seal = db.execute(text("""
            SELECT generation,manifest_sha256,subjects_sha256
              FROM authority_fixture_generation FOR SHARE
        """)).one()
        if tuple(seal) != (GENERATION, activation["manifest_sha256"], activation["subjects_sha256"]):
            raise ValueError("Installed TEST User generation differs")
        scope(db, tenant, "hyperme.sh")
        if not db.scalar(text("""
            SELECT EXISTS(
                SELECT 1 FROM tenants t
                  JOIN authority_tenants a ON a.tenant_id=t.id
                  JOIN authority_networks n ON n.id=a.network_id
                 WHERE t.id=:tenant AND t.is_active AND n.id='hyperme.sh' AND n.enabled
            )
        """), {"tenant": tenant}):
            raise ValueError("Declared TEST tenant is unavailable")
        scope(db, network="hyperme.sh")
        if db.scalar(text("""
            SELECT EXISTS(
                SELECT 1 FROM authority_network_admins a
                  JOIN users u ON u.id=a.user_id
                 WHERE a.network_id='hyperme.sh' AND u.keycloak_sub=:subject
            )
        """), {"subject": str(subject)}):
            raise ValueError("GitHub member has conflicting network authority")
        person = install_person(db, None, subject, subject, observation["email"])
        member = install_person(db, tenant, profile, subject, observation["email"])
        if db.scalar(text("""
            SELECT EXISTS(SELECT 1 FROM organization_memberships WHERE tenant_id=:tenant AND user_id=:member)
                OR EXISTS(SELECT 1 FROM user_group_memberships WHERE tenant_id=:tenant AND user_id=:member)
                OR EXISTS(SELECT 1 FROM operator_bans WHERE tenant_id=:tenant AND subject_kind='user'
                           AND subject_id IN (:person,:member) AND lifted_at IS NULL)
        """), {"tenant": tenant, "person": person, "member": member}):
            raise ValueError("GitHub member has conflicting grants or an active ban")
        return {"person_id": str(person), "member_id": str(member), "status": "provisioned"}
