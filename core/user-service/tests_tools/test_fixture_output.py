"""The shipped User package cannot seed TEST organization grants."""
from importlib.util import find_spec

from user_service import fixture_bootstrap, registration_ban_fixture


def test_retired_membership_commands():
    assert find_spec("user_service.portal_switch_fixture") is None
    for module in (fixture_bootstrap, registration_ban_fixture):
        assert not hasattr(module, "main")
        assert not hasattr(module, "seed")
        assert not hasattr(module, "provision")
