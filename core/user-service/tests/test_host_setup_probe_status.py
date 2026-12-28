from unittest.mock import Mock

import pytest

from user_service import host_setup_probe as probe


@pytest.mark.parametrize(("status", "body", "expected"), [
    (200, b"null", 20), (401, b"private", 21), (403, b"private", 21),
    (503, b"private", 22), (200, b"malformed", 1),
])
def test_loopback_failure_is_status_only(monkeypatch, capsys, status, body, expected):
    monkeypatch.setenv("PLANE_STARTUP_MODE", "staged")
    monkeypatch.setenv("KEYCLOAK_ISSUER", probe.TEST_ISSUER)
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", "unit")
    connection = Mock()
    reply = connection.return_value.getresponse.return_value
    reply.status = status
    reply.getheader.return_value = "no-store"
    reply.read.return_value = body
    monkeypatch.setattr(probe.http.client, "HTTPConnection", connection)
    assert probe.main() == expected
    connection.return_value.request.assert_called_once()
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("code", [23, 24, 25, 26])
def test_other_failures_stay_blocking(monkeypatch, capsys, code):
    monkeypatch.setenv("PLANE_STARTUP_MODE", "staged")
    monkeypatch.setenv("KEYCLOAK_ISSUER", probe.TEST_ISSUER)
    member = {"user_id": probe.OWNER}
    host = dict(organization_id=probe.PRIMARY, group="host", device_enrolled=False)
    summary = dict(granted=["host"], refused=[], host=host, device_enrolled=False)
    results = {23: [member, member], 24: [member, None, {}],
               25: [member, None, summary, None], 26: [TimeoutError("private")]}
    monkeypatch.setattr(probe, "post", Mock(side_effect=results[code]))
    assert probe.main() == code
    assert capsys.readouterr() == ("", "")
