"""Offline TEST tenant planning and shared fixture scope selection."""
import argparse
import hashlib
import json
from pathlib import Path
import uuid

from sqlalchemy import text

from user_service.fixture_bootstrap import S3RCH_TEST_TENANT as ADDITION


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def startup_nightly_tenant(serving):
    if serving["active"] is not True or serving["network"] != "hyperme.sh":
        raise ValueError("Established TEST owner topology differs")
    return {
        "key": "startup-nightly", "network": "hyperme.sh", "name": "Startup Nightly TEST", "active": True,
        "id": str(uuid.uuid5(uuid.UUID(serving["id"]), "startup-nightly-tenant")),
    }


def plan(previous, desired):
    before, after = json.loads(previous), json.loads(desired)
    if (before.get("schema_version") != 1 or before.get("environment") != "test"
            or before.get("generation") != "test-reset-v1"
            or {k: v for k, v in before.items() if k != "tenants"} != {k: v for k, v in after.items() if k != "tenants"}):
        raise ValueError("Only a declared additive TEST topology is supported")
    tenants = {tenant["key"]: tenant for tenant in before["tenants"]}
    if len(tenants) == len(before["tenants"]) == 2 and set(tenants) == {"active", "isolation"}:
        addition = ADDITION
    elif len(tenants) == len(before["tenants"]) == 3 and set(tenants) == {"active", "isolation", "s3rch"}:
        if tenants["s3rch"] != ADDITION:
            raise ValueError("Established TEST owner topology differs")
        addition = startup_nightly_tenant(tenants["active"])
    else:
        raise ValueError("Unsupported predecessor TEST topology")
    if (addition["id"] in {tenant["id"] for tenant in tenants.values()}
            or sorted(after["tenants"], key=lambda row: row["key"])
            != sorted([*before["tenants"], addition], key=lambda row: row["key"])):
        raise ValueError("Only the exact declared TEST tenant addition is supported")
    return {"generation": before["generation"], "predecessor_sha256": sha(previous),
            "successor_sha256": sha(desired), "addition": addition}


def scope(db, tenant=None, network=None):
    db.execute(text("SELECT set_config('app.current_tenant_id',:tenant,true),set_config('app.current_network_id',:network,true)"),
               {"tenant": str(tenant) if tenant else "", "network": network or ""})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan",))
    parser.add_argument("--previous", type=Path, required=True)
    parser.add_argument("--desired", type=Path, required=True)
    args = parser.parse_args()
    result = plan(args.previous.read_bytes(), args.desired.read_bytes())
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("TEST topology plan refused") from None
