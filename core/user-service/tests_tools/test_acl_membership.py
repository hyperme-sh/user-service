import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from user_service import acl_membership

PATH = "/api/v1/internal/acl/group-membership"


class AclMembershipTests(unittest.TestCase):
    def setUp(self):
        app = FastAPI()
        app.include_router(acl_membership.router, prefix="/api/v1")
        self.client = self.enterContext(TestClient(app))
        self.body = dict(tenant_id=str(uuid4()), group_id=str(uuid4()), subject="verified-user")
        self.headers = {"Authorization": "Bearer owner-only", "X-Tenant-ID": self.body["tenant_id"]}
        self.env = self.enterContext(patch.dict("os.environ", {
            "ACL_MEMBERSHIP_LOOKUP_TOKEN": "owner-only",
            "PLANE_USER_MEMBERSHIP_TOKEN": "membership-only",
            "PLANE_SERVICE_URL": "https://plane.invalid",
        }, clear=True))
        self.replies = []
        original = httpx.AsyncClient
        self.enterContext(patch.object(httpx, "AsyncClient", lambda **kw: original(
            transport=httpx.MockTransport(self.plane), **kw
        )))

    def plane(self, request):
        self.assertEqual(request.method, "POST")
        self.assertEqual(str(request.url), "https://plane.invalid/api/v1/hypermesh/internal/user/group-membership")
        self.assertEqual(request.headers["Authorization"], "Bearer membership-only")
        self.assertEqual(request.headers["X-Tenant-ID"], self.body["tenant_id"])
        self.assertEqual(json.loads(request.content), self.body)
        return self.replies.pop(0)

    def test_reject_before_plane(self):
        for key, value, status in (("Authorization", "Bearer other", 401), ("X-Tenant-ID", str(uuid4()), 403)):
            response = self.client.post(PATH, headers={**self.headers, key: value}, json=self.body)
            self.assertEqual(response.status_code, status)
        self.assertEqual(self.client.post(PATH, headers=self.headers, json=dict(self.body, subject=" ")).status_code, 422)
        for key, value in (("PLANE_USER_MEMBERSHIP_TOKEN", "owner-only"),
                           ("PLANE_USER_MEMBERSHIP_TOKEN", ""), ("ACL_MEMBERSHIP_LOOKUP_TOKEN", ""),
                           ("HYPERMESH_PLANE_URL", "http://plane.invalid")):
            with patch.dict(self.env, {key: value}):
                self.assertEqual(self.client.post(PATH, headers=self.headers, json=self.body).status_code, 503)

    def test_fresh_decisions(self):
        for member in (True, False):
            self.replies.append(httpx.Response(200, json={"member": member}))
            response = self.client.post(PATH, headers=self.headers, json=self.body)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(response.json(), {"member": member})

    def test_unavailable_is_never_a_decision(self):
        for reply in (httpx.Response(503), httpx.Response(307), httpx.Response(200, json={"member": 1}),
                      httpx.Response(200, content=b'{"member":false,"member":true}'),
                      httpx.Response(200, json={"member": True, "other": False})):
            self.replies.append(reply)
            self.assertEqual(self.client.post(PATH, headers=self.headers, json=self.body).status_code, 503)
