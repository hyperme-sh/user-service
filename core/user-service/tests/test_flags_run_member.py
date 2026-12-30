from contextlib import nullcontext
from unittest.mock import Mock
from uuid import uuid4

import pytest

from historical_fixtures import flags_run_member as member

ACTIVATION = {"manifest_sha256": "a" * 64, "subjects_sha256": "b" * 64}
RUN = "123-2-flags-portal-browser"
OBSERVATION = {"issuer": member.ISSUER, "run": RUN, "subject": str(uuid4()),
               "username": f"ci-{RUN}@test.hyperme.sh", "state": "prepared-disabled"}


@pytest.mark.parametrize("change", [
    {"username": "member@test.hyperme.sh"},
    {"run": "123-1-flags-portal-browser"},
    {"run": "123-2-flags-s3rch-browser"},
    {"subject": "e71587d4-eb2a-50c6-b1e1-bf3674dadc40"},
    {"issuer": "https://auth.hyperme.sh/realms/controlplane"},
    {"state": "enabled"},
])
def test_rejects_seeded_or_foreign_identity(change):
    with pytest.raises(ValueError):
        member.validate(ACTIVATION, OBSERVATION | change)


@pytest.mark.parametrize("withdraw", [False, True])
def test_scopes_write_to_ordinary_membership_and_exact_run_profiles(monkeypatch, withdraw):
    db = Mock()
    engine = Mock(begin=Mock(return_value=nullcontext(db)))
    subject = member.validate(ACTIVATION, OBSERVATION)
    profile = member.identifier(member.GENERATION, "member", member.TENANT, subject)
    install = Mock(side_effect=[subject, profile])
    monkeypatch.setattr(member, "require_test_owner", Mock())
    monkeypatch.setattr(member, "scope", Mock())
    monkeypatch.setattr(member, "install_person", install)
    db.scalar.return_value = False
    writes = []

    def execute(query, params=None):
        statement = str(query)
        result = Mock()
        result.one.return_value = (member.GENERATION, "a" * 64, "b" * 64)
        result.all.return_value = []
        if "FROM organization_memberships" in statement and withdraw:
            result.all.return_value = [(member.ORGANIZATION, "member", False, True)]
        if statement.lstrip().startswith(("INSERT", "DELETE", "UPDATE")):
            writes.append((statement, params))
        return result

    db.execute.side_effect = execute
    result = member.reconcile(engine, ACTIVATION, OBSERVATION | {
        "state": "retired" if withdraw else "prepared-disabled",
    })
    assert result["run"] == RUN
    assert result["state"] == ("withdrawn" if withdraw else "member")
    assert writes[0][1]["organization"] == member.ORGANIZATION
    if withdraw:
        install.assert_not_called()
        assert {params["profile"] for _, params in writes[1:]} == {subject, profile}
        assert all("is_active=false" in query and "last_name=:label" in query for query, _ in writes[1:])
    else:
        assert install.call_count == 2
        assert len(writes) == 1
        assert "'member',false,true" in writes[0][0]
