"""Pure unit policy tests."""

from itertools import combinations, permutations

import pytest

from user_service.network_key_policy import deployment_service_key_allowed, network_service_key_allowed


@pytest.mark.parametrize("family", ["objects", "records"])
def test_every_storage_family_subset_is_order_independent(family):
    scopes = tuple(f"storage:{family}:{operation}" for operation in ("read", "write", "delete"))
    for size in range(1, len(scopes) + 1):
        for subset in combinations(scopes, size):
            for ordering in permutations(subset):
                assert network_service_key_allowed("s3r.ch", "service", list(ordering))


@pytest.mark.parametrize("scopes", [
    ["storage:objects:read", "storage:records:delete"],
    ["storage:records:read", "oracles:attest"],
    ["storage:replays:consume", "storage:objects:read"],
    ["storage:media:write"],
])
def test_base_network_scopes_can_be_combined(scopes):
    assert network_service_key_allowed("s3r.ch", "service", scopes)


@pytest.mark.parametrize("scopes", [
    ["acl:statements:read"],
    ["acl:statements:write"],
    ["acl:statements:read", "acl:statements:write", "storage:replays:consume"],
    ["acl:contacts:read", "acl:contacts:write"],
    ["acl:media:write", "storage:media:write"],
    ["acl:vault:statements:read", "storage:vault:read", "storage:vault:write"],
    ["storage:media:observe", "storage:allocations:issue", "storage:media:retire"],
    ["storage:media:payload:read", "storage:media:payload:write"],
])
def test_restricted_scopes_compose_only_for_an_authorized_s3rch_tenant(scopes):
    for requested in (scopes, scopes[::-1]):
        assert network_service_key_allowed("s3r.ch", "service", requested, canonical_s3rch_test=True)
        assert not network_service_key_allowed("s3r.ch", "service", requested, canonical_portal_test=True)


@pytest.mark.parametrize("scopes", [
    ["storage:allocations:issue"],
    ["storage:media:retire"],
    ["storage:media:payload:read"],
    ["storage:media:payload:write", "storage:allocations:issue", "storage:media:retire"],
])
def test_portal_can_compose_its_authorized_scopes(scopes):
    assert network_service_key_allowed("hyperme.sh", "service", scopes, canonical_portal_test=True)
    assert not network_service_key_allowed("hyperme.sh", "service", scopes, canonical_s3rch_test=True)


@pytest.mark.parametrize("scopes", [
    [],
    ["storage:objects:read", "storage:objects:read"],
    ["acl:statements:read", "acl:statements:read", "storage:replays:consume"],
    ["storage:objects:read", "storage:settings:write"],
    ["storage:*"],
    ["storage:objects:READ"],
    ["storage:objects:read "],
    ["storage:replays:read"],
    ["storage:replays:*"],
    ["storage:vault:delete"],
    ["acl:vault:statements:write"],
])
def test_empty_duplicate_and_unknown_scopes_are_denied(scopes):
    assert not network_service_key_allowed("s3r.ch", "service", scopes, canonical_s3rch_test=True)


@pytest.mark.parametrize("network,purpose,scopes", [
    ("hyperme.sh", "service", ["storage:objects:read"]),
    ("hyperme.sh", "service", ["storage:media:retire", "storage:media:observe"]),
    ("hyperme.sh", "service", ["storage:media:retire", "oracles:attest"]),
    ("hyperme.sh", "service", ["acl:statements:read", "acl:statements:write"]),
    ("s3r.ch.attacker", "service", ["storage:objects:read"]),
    ("s3r.ch", "renter", ["storage:objects:read"]),
    ("s3r.ch", "ir", ["storage:objects:read"]),
    ("s3r.ch", None, ["storage:objects:read"]),
])
def test_scopes_cannot_cross_network_or_key_purpose(network, purpose, scopes):
    assert not network_service_key_allowed(
        network, purpose, scopes, canonical_s3rch_test=True, canonical_portal_test=True,
    )


def test_signup_scope_is_exclusive_to_the_canonical_test_statement_broker():
    profile = [
        "acl:statements:read", "acl:statements:write",
        "acl:statements:test-signup", "storage:replays:consume",
    ]
    assert network_service_key_allowed("s3r.ch", "service", profile, canonical_s3rch_test=True)
    assert not network_service_key_allowed("s3r.ch", "service", profile)
    assert not network_service_key_allowed("s3r.ch", "other", profile, canonical_s3rch_test=True)
    assert not network_service_key_allowed("hyperme.sh", "service", profile, canonical_portal_test=True)
    for scopes in (profile[1:], profile[:-1], profile + ["storage:media:read"], [profile[2]]):
        assert not network_service_key_allowed("s3r.ch", "service", scopes, canonical_s3rch_test=True)


def test_owner_chain_scope_requires_the_exact_test_broker_and_owner_permission():
    scopes = [
        "acl:statements:read", "acl:statements:write", "acl:statements:test-signup",
        "storage:replays:consume", "acl:statements:resolve-owner-chain",
    ]
    context = dict(canonical_s3rch_test=True, allow_test_owner_chain=True)
    assert network_service_key_allowed("s3r.ch", "service", scopes, **context)
    assert not network_service_key_allowed("s3r.ch", "service", scopes, canonical_s3rch_test=True)
    assert not network_service_key_allowed("s3r.ch", "service", scopes, allow_test_owner_chain=True)
    assert not network_service_key_allowed("hyperme.sh", "service", scopes, **context)
    assert not network_service_key_allowed("s3r.ch", "renter", scopes, **context)
    assert not network_service_key_allowed("s3r.ch", "service", scopes[1:], **context)
    assert not network_service_key_allowed("s3r.ch", "service", scopes + ["storage:objects:read"], **context)


def test_only_canonical_test_can_issue_the_complete_roster_broker():
    profile = [
        "acl:statements:read", "acl:statements:write",
        "acl:statements:test-signup", "storage:replays:consume",
        "acl:delegations:read", "acl:delegations:write",
        "storage:records:read", "storage:records:write", "storage:records:delete",
    ]
    assert network_service_key_allowed("s3r.ch", "service", profile, canonical_s3rch_test=True)
    assert network_service_key_allowed("s3r.ch", "service", profile[::-1], canonical_s3rch_test=True)
    assert not network_service_key_allowed("s3r.ch", "service", profile)
    assert not network_service_key_allowed("s3r.ch", "renter", profile, canonical_s3rch_test=True)
    assert not network_service_key_allowed("hyperme.sh", "service", profile, canonical_portal_test=True)
    for index in range(len(profile)):
        incomplete = profile[:index] + profile[index + 1:]
        assert not network_service_key_allowed("s3r.ch", "service", incomplete, canonical_s3rch_test=True)
    for additional in ("storage:objects:read", "acl:delegations:read"):
        assert not network_service_key_allowed(
            "s3r.ch", "service", profile + [additional], canonical_s3rch_test=True,
        )

def test_deployment_roster_preserves_the_test_signup_boundary():
    roster = [
        "acl:statements:read", "acl:statements:write", "storage:replays:consume",
        "acl:delegations:read", "acl:delegations:write",
        "storage:records:read", "storage:records:write", "storage:records:delete",
    ]
    assert deployment_service_key_allowed("s3r.ch", "service", roster, "squad-roster")
    assert not deployment_service_key_allowed(
        "s3r.ch", "service", roster + ["acl:statements:test-signup"], "squad-roster",
    )
