"""Fixed TEST-only loopback check for an operator-managed Host membership."""
import http.client
import json
import os
from uuid import UUID, uuid4

from user_service.plane_host_setup import TENANT, TEST_ISSUER, unique_fields

OWNER = "b5c6ec59-ffbd-5516-b65d-90fa3c14a7e1"
PRIMARY = "6e5ea9b8-0a17-56a2-8b33-ef4797ca2b04"


def post(operation, body):
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=7)
    try:
        conn.request("POST", "/api/v1/internal/identity/" + operation, json.dumps(body), {
            "Authorization": "Bearer " + os.environ["AUTH_IDENTITY_OWNER_TOKEN"],
            "Content-Type": "application/json",
        })
        reply = conn.getresponse()
        data = reply.read(1025)
        if reply.status != 200 or reply.getheader("Cache-Control") != "no-store" or len(data) > 1024:
            raise ValueError()
        return json.loads(data, object_pairs_hook=unique_fields)
    finally:
        conn.close()


def check(send):
    if os.environ.get("PLANE_STARTUP_MODE") != "staged" or os.environ.get("KEYCLOAK_ISSUER") != TEST_ISSUER:
        raise ValueError()
    query = dict(tenant_id=TENANT, subject=OWNER)
    before = send("host-setup", query)
    if not isinstance(before, dict) or set(before) != {"user_id"} or not UUID(before["user_id"]).int:
        raise ValueError()
    if send("host-setup", dict(query, subject=str(uuid4()))) is not None:
        raise ValueError()
    summary = send("enroll", dict(tenant_id=TENANT, user=dict(sub=OWNER), requested=["host"]))
    host = dict(organization_id=PRIMARY, group="host", device_enrolled=False)
    if summary != dict(granted=["host"], refused=[], host=host, device_enrolled=False):
        raise ValueError()
    if send("host-setup", query) != before:
        raise ValueError()


if __name__ == "__main__":
    try:
        check(post)
    except Exception:
        raise SystemExit("Host membership check unavailable") from None
    print("existing-host-confirmed")
