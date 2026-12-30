"""Shared TEST owner checks and person installation for Portal Switch."""
from sqlalchemy import text

from user_service.fixture_topology import scope


ISSUER = "https://auth.test.hyperme.sh/realms/controlplane"
GENERATION = "test-reset-v1"


def require_test_owner(db):
    flags = db.execute(text("""
        SELECT r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication,
               n.nspowner=r.oid,current_database()
          FROM pg_roles r JOIN pg_namespace n ON n.nspname=current_schema()
         WHERE r.rolname=current_user AND n.nspname='user_owner'
    """)).one_or_none()
    if flags is None or any(flags[:5]) or flags[5:] != (True, "controlplane_test_v1"):
        raise ValueError("Nonprivileged TEST User schema owner required")


def install_person(db, tenant, user, subject, email, *, fixture_name="GitHub", create=True):
    scope(db, tenant)
    params = {"tenant": tenant, "user": user, "subject": str(subject), "email": email,
              "issuer": ISSUER, "fixture_name": fixture_name}
    rows = db.execute(text("""
        SELECT id,keycloak_sub,email,is_active,deleted_at,role_id,password,sso_provider_id
          FROM users
         WHERE tenant_id IS NOT DISTINCT FROM CAST(:tenant AS uuid)
           AND (id=:user OR keycloak_sub=:subject OR lower(email)=:email)
         FOR UPDATE
    """), params).all()
    if rows:
        if len(rows) != 1:
            raise ValueError(f"Conflicting TEST {fixture_name} profile")
        row = rows[0]
        if (row.keycloak_sub != str(subject) or row.email.lower() != email or not row.is_active
                or row.deleted_at or row.role_id or row.password or row.sso_provider_id != ISSUER):
            raise ValueError(f"Existing TEST {fixture_name} profile differs")
        return row.id
    if not create:
        return None
    return db.scalar(text("""
        INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active,sso_provider_id)
        VALUES(:user,:tenant,:subject,:email,'TEST',:fixture_name,'unspecified',true,:issuer)
        RETURNING id
    """), params)


if __name__ == "__main__":
    raise SystemExit("Standalone TEST broker provisioning is retired.")
