# Retired registration ban fixture

User no longer provisions a registration probe or gives it a host setup
exception. The reserved subject stays ineligible even if old records remain.
The disposable [regression tests](../core/user-service/tests/test_registration_ban_fixture.py)
check that the original group ban remains effective and that users outside
the group are unaffected. See [TEST startup](features/plane-startup.md).
