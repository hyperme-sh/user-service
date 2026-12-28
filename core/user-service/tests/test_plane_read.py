from fastapi import HTTPException
import pytest

from user_service.plane_read import plane_post


@pytest.mark.asyncio
@pytest.mark.parametrize(("primary", "fallback", "token", "expected"), [
    ("https://plane.invalid", "", None, "PLANE_USER_PEER_READ_TOKEN"),
    ("https://plane.invalid", "", "  ", "PLANE_USER_PEER_READ_TOKEN"),
    ("", " ", "private-token", "HYPERMESH_PLANE_URL or PLANE_SERVICE_URL"),
    ("https://private-url@plane.invalid", "", "private-token", "HYPERMESH_PLANE_URL"),
    ("", "https://plane.invalid:private-url", "private-token", "PLANE_SERVICE_URL"),
])
async def test_configuration_logs_only_setting_names(monkeypatch, caplog, primary, fallback, token, expected):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", primary)
    monkeypatch.setenv("PLANE_SERVICE_URL", fallback)
    setting = "PLANE_USER_PEER_READ_TOKEN"
    if token is None:
        monkeypatch.delenv(setting, raising=False)
    else:
        monkeypatch.setenv(setting, token)
    with pytest.raises(HTTPException) as error:
        await plane_post({}, "private-caller", operation="operator/peers/list",
                         token_env_var=setting, unavailable="Operator peers unavailable")
    assert error.value.status_code == 503
    assert error.value.detail == "Operator peers unavailable"
    assert error.value.headers == {"Cache-Control": "no-store"}
    assert expected in caplog.text
    assert "private-" not in caplog.text
