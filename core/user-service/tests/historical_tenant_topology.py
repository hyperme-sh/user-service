"""Exercise historical TEST tenant transitions in disposable databases."""
from importlib.resources import files
import json
import re
import uuid

from sqlalchemy import inspect, text

from historical_fixtures.fixture_bootstrap import insert_tenant
from user_service.fixture_topology import ADDITION, plan, scope, sha


def _install(db, generation, before, after, tenant, *, addition=ADDITION):
    db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(),0))"))
    installed = db.execute(text("""
        SELECT manifest_sha256 FROM authority_fixture_generation
        WHERE generation=:generation FOR UPDATE
    """), {"generation": generation}).scalar_one()
    if installed not in (before, after):
        raise ValueError("Installed generation differs from both manifests")
    network = addition["network"]
    db.execute(text("""
        SELECT set_config('app.current_network_id',:network,true),
               set_config('app.current_tenant_id',:tenant,true)
    """), {"tenant": str(tenant), "network": network})
    if db.scalar(text("SELECT id FROM authority_networks WHERE id=:network"), {"network": network}) != network:
        raise ValueError("Configured TEST network missing")
    if installed == before:
        insert_tenant(db, generation, addition, tenant)
        db.execute(text("""
            UPDATE authority_fixture_generation SET manifest_sha256=:after
            WHERE generation=:generation AND manifest_sha256=:before
        """), {"after": after, "before": before, "generation": generation})
    observed = db.execute(text("""
        SELECT t.name,t.is_active,a.network_id FROM tenants t
        JOIN authority_tenants a ON a.tenant_id=t.id WHERE t.id=:tenant
    """), {"tenant": tenant}).one()
    if tuple(observed) != (addition["name"], addition["active"], network):
        raise ValueError("Installed TEST tenant binding differs")


def topology(db, manifest):
    expected = manifest["tenants"]
    actual = db.execute(text("SELECT id::text,name,is_active FROM tenants ORDER BY id FOR SHARE")).all()
    if actual != sorted([(t["id"],t["name"],t["active"]) for t in expected]):
        raise ValueError("Unexpected live tenant topology")
    for tenant in expected:
        scope(db, tenant["id"])
        rows = db.execute(text("SELECT tenant_id::text,network_id FROM authority_tenants FOR SHARE")).all()
        if rows != [(tenant["id"],tenant["network"])]:
            raise ValueError("Live tenant network binding differs")


def protected(db, manifest):
    """Observe unchanged identity/grant rows under each explicit RLS scope."""
    values = []
    for network in manifest["networks"]:
        scope(db, network=network["id"])
        for table in ("authority_networks", "authority_network_admins", "authority_fixture_accounts", "users"):
            rows = db.execute(text(f"SELECT row_to_json(t)::text FROM {table} t FOR SHARE")).scalars().all()
            values.extend((network["id"],table,json.dumps(json.loads(r),sort_keys=True)) for r in rows)
    for tenant in manifest["tenants"]:
        scope(db, tenant["id"])
        for table in ("users", "roles", "groups", "organizations", "organization_memberships", "user_group_memberships", "authority_host_owners"):
            rows = db.execute(text(f"SELECT row_to_json(t)::text FROM {table} t FOR SHARE")).scalars().all()
            values.extend((tenant["id"],table,json.dumps(json.loads(r),sort_keys=True)) for r in rows)
    return sha(json.dumps(sorted(values),separators=(",",":")).encode())


def inserted_metadata(db, tenant):
    """All columns, including defaults/timestamps; rollback cannot erase edits."""
    scope(db, tenant)
    result = {}
    for table, key in (("tenants", "id"), ("authority_tenants", "tenant_id"),
                       ("roles", "tenant_id"), ("groups", "tenant_id"), ("service_tenants", "tenant_id")):
        rows = db.execute(text(f"SELECT row_to_json(t)::text FROM {table} t WHERE {key}=:id"),
                          {"id": tenant}).scalars().all()
        result[table] = sorted((json.loads(row) for row in rows), key=lambda row: json.dumps(row, sort_keys=True))
    return sha(json.dumps(result,sort_keys=True,separators=(",", ":")).encode())


def transition(engine, previous, desired, *, operation_id, source_sha, action="apply"):
    proposal = plan(previous, desired)
    tenant = uuid.UUID(proposal["addition"]["id"])
    operation_id = str(uuid.UUID(operation_id))
    if re.fullmatch("[a-f0-9]{40}", source_sha) is None or action not in ("apply", "rollback"):
        raise ValueError("Exact owner source and supported action required")
    before, after = json.loads(previous), json.loads(desired)
    with engine.begin() as db:
        db.execute(text("SET TRANSACTION ISOLATION LEVEL "+("READ COMMITTED" if action=="rollback" else "SERIALIZABLE")))
        db.execute(text("SET LOCAL TIME ZONE 'UTC'"))
        flags = db.execute(text("""SELECT r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication,
            n.nspowner=r.oid AS owns_schema,n.nspname FROM pg_roles r JOIN pg_namespace n ON n.nspname=current_schema()
            WHERE r.rolname=current_user""")).mappings().one()
        if (any(flags[k] for k in ("rolsuper","rolbypassrls","rolcreaterole","rolcreatedb","rolreplication"))
                or not flags["owns_schema"] or flags["nspname"] == "public"):
            raise ValueError("Nonprivileged User schema owner required")
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(current_schema(),0))"))
        schema_sha = sha(files("user_service").joinpath("authority_schema.sql").read_bytes())
        if db.execute(text("SELECT revision,sha256 FROM owner_authority_version")).all() != [("0002_authority",schema_sha)]:
            raise ValueError("Exact owner authority schema required")
        scope(db)
        generation = db.execute(text("SELECT generation,manifest_sha256,subjects_sha256,source_sha FROM authority_fixture_generation FOR UPDATE")).mappings().all()
        if len(generation) != 1 or generation[0]["generation"] != proposal["generation"]:
            raise ValueError("Exact existing fixture generation required")
        generation = generation[0]
        db.execute(text("""CREATE TABLE IF NOT EXISTS authority_fixture_transitions(
            operation_id uuid PRIMARY KEY, predecessor_sha256 text NOT NULL, successor_sha256 text NOT NULL,
            source_sha text NOT NULL, state text NOT NULL CHECK(state IN ('applied','rolled-back')), receipt jsonb NOT NULL)"""))
        journal = db.execute(text("SELECT * FROM authority_fixture_transitions WHERE operation_id=:id FOR UPDATE"),{"id":operation_id}).mappings().one_or_none()
        if journal and any(journal[k] != v for k,v in {"predecessor_sha256":proposal["predecessor_sha256"],"successor_sha256":proposal["successor_sha256"],"source_sha":source_sha}.items()):
            raise ValueError("Operation identity conflicts with retained journal")
        if journal and ((action == "apply" and journal["state"] == "applied") or (action == "rollback" and journal["state"] == "rolled-back")):
            expected = after if action == "apply" else before
            if generation["manifest_sha256"] != sha(desired if action == "apply" else previous):
                raise ValueError("Generation changed after transition")
            topology(db, expected)
            return journal["receipt"]
        if action == "rollback" and journal is None and generation["manifest_sha256"] == sha(previous):
            topology(db, before)
            return {**proposal,"operation_id":operation_id,"source_sha":source_sha,"state":"not-applied","runtime_accepted":False}
        if action == "apply":
            if journal or generation["manifest_sha256"] != proposal["predecessor_sha256"]:
                raise ValueError("Expected predecessor generation; no reseed or repair")
            topology(db, before)
            fingerprint = protected(db, before)
            if db.scalar(text("SELECT EXISTS(SELECT 1 FROM service_tenants WHERE tenant_id=:id)"),{"id":tenant}):
                raise ValueError("Undeclared tenant already has owner state")
            _install(db, proposal["generation"], sha(previous), sha(desired), tenant, addition=proposal["addition"])
            topology(db, after)
            if protected(db, before) != fingerprint:
                raise ValueError("Existing identities or grants changed")
            receipt = {**proposal,"operation_id":operation_id,"source_sha":source_sha,
                       "predecessor_source_sha":generation["source_sha"],"subjects_sha256":generation["subjects_sha256"],
                       "protected_sha256":fingerprint,"inserted_metadata_sha256":inserted_metadata(db, tenant),"state":"applied","runtime_accepted":False}
            db.execute(text("INSERT INTO authority_fixture_transitions VALUES(:id,:before,:after,:source,'applied',CAST(:receipt AS jsonb))"),
                       {"id":operation_id,"before":sha(previous),"after":sha(desired),"source":source_sha,"receipt":json.dumps(receipt)})
            target_sha, target_source = sha(desired), generation["source_sha"]
        else:
            if not journal or journal["state"] != "applied" or generation["manifest_sha256"] != sha(desired) or generation["source_sha"] != journal["receipt"]["predecessor_source_sha"]:
                raise ValueError("Exact applied transition required for rollback")
            topology(db, after)
            scope(db, tenant)
            # Refuse once any owner table has tenant data. Never erase new business
            # state to make a rollback succeed, including tables added later.
            inspector = inspect(db)
            quote = db.dialect.identifier_preparer.quote
            tables = sorted(table for table in inspector.get_table_names(schema=flags["nspname"])
                            if "tenant_id" in {c["name"] for c in inspector.get_columns(table,schema=flags["nspname"])} or table=="tenants")
            # Lock every writer first. READ COMMITTED gives the following checks
            # snapshots taken after those locks, including writers we waited for.
            for table in tables:
                db.execute(text(f"LOCK TABLE {quote(table)} IN SHARE ROW EXCLUSIVE MODE"))
            for table in tables:
                if table in ("tenants", "authority_tenants", "roles", "groups", "service_tenants"):continue
                if db.scalar(text(f"SELECT EXISTS(SELECT 1 FROM {quote(table)} WHERE tenant_id=:id)"),{"id":tenant}):
                    raise ValueError("New tenant is in use; rollback refused: "+table)
            if inserted_metadata(db, tenant) != journal["receipt"].get("inserted_metadata_sha256"):
                raise ValueError("New tenant metadata changed; rollback refused")
            db.execute(text("DELETE FROM groups WHERE tenant_id=:id"),{"id":tenant})
            db.execute(text("DELETE FROM roles WHERE tenant_id=:id"),{"id":tenant})
            db.execute(text("DELETE FROM authority_tenants WHERE tenant_id=:id"),{"id":tenant})
            db.execute(text("DELETE FROM service_tenants WHERE tenant_id=:id"),{"id":tenant})
            db.execute(text("DELETE FROM tenants WHERE id=:id"),{"id":tenant})
            topology(db, before)
            receipt = {**journal["receipt"],"state":"rolled-back"}
            db.execute(text("UPDATE authority_fixture_transitions SET state='rolled-back',receipt=CAST(:receipt AS jsonb) WHERE operation_id=:id"),{"id":operation_id,"receipt":json.dumps(receipt)})
            target_sha, target_source = sha(previous), receipt["predecessor_source_sha"]
        db.execute(text("UPDATE authority_fixture_generation SET manifest_sha256=:manifest,source_sha=:source WHERE generation=:generation"),
                   {"manifest":target_sha,"source":target_source,"generation":proposal["generation"]})
        return receipt
