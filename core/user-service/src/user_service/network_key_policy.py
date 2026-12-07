"""Explicit service-key scopes for a currently authorized network owner."""

from uuid import UUID


# Matches the production Spanopticon catalog in FyberLabs/infra.
S3RCH_PRODUCTION_TENANT = UUID("ab07a33b-a618-4db5-bb4a-a35475459fc0")
S3RCH_SITE_OPERATION = "s3rch-site"
S3RCH_SITE_SCOPES = frozenset({"oracles:attest", "payments:access", "turn:allocate"})


def s3rch_site_key_allowed(tenant, network, purpose, scopes, operation, deployment_operation):
    """Allow the fixed profile only through workload mint and ordinary use or revoke."""
    return (
        tenant == S3RCH_PRODUCTION_TENANT
        and network == "s3r.ch"
        and purpose == "service"
        and len(scopes) == len(S3RCH_SITE_SCOPES)
        and frozenset(scopes) == S3RCH_SITE_SCOPES
        and (
            (operation == "mint" and deployment_operation == S3RCH_SITE_OPERATION)
            or (operation in {"use", "manage"} and deployment_operation is None)
        )
    )

_S3RCH_SCOPES = frozenset({
    "oracles:attest",
    "storage:media:read",
    "storage:media:write",
    "storage:replays:consume",
    *(f"storage:{family}:{operation}"
      for family in ("objects", "records")
      for operation in ("read", "write", "delete")),
})

_PORTAL_TEST_SCOPES = frozenset({
    "storage:allocations:issue",
    "storage:media:retire",
    "storage:media:payload:read",
    "storage:media:payload:write",
})

_S3RCH_TEST_SCOPES = _PORTAL_TEST_SCOPES | {
    "acl:contacts:read",
    "acl:contacts:write",
    "acl:media:read",
    "acl:media:write",
    "acl:statements:read",
    "acl:statements:write",
    "acl:vault:statements:read",
    "storage:media:observe",
    "storage:vault:read",
    "storage:vault:write",
}


_S3RCH_TEST_SIGNUP_SCOPE = "acl:statements:test-signup"
_S3RCH_TEST_OWNER_CHAIN_SCOPE = "acl:statements:resolve-owner-chain"
_S3RCH_TEST_SIGNUP_BROKER = frozenset({
    _S3RCH_TEST_SIGNUP_SCOPE,
    "acl:statements:read",
    "acl:statements:write",
    "storage:replays:consume",
})
_S3RCH_TEST_ROSTER_BROKER = _S3RCH_TEST_SIGNUP_BROKER | {
    "acl:delegations:read",
    "acl:delegations:write",
    "storage:records:read",
    "storage:records:write",
    "storage:records:delete",
}


def network_service_key_allowed(
    network: str, purpose: str | None, scopes: list[str], *, canonical_s3rch_test: bool = False,
    canonical_portal_test: bool = False, allow_test_owner_chain: bool = False,
) -> bool:
    """Authorize each requested scope after the current network-owner checks."""
    requested = frozenset(scopes)
    if purpose != "service" or not requested or len(requested) != len(scopes):
        return False

    if _S3RCH_TEST_OWNER_CHAIN_SCOPE in requested:
        return (
            network == "s3r.ch"
            and canonical_s3rch_test
            and allow_test_owner_chain
            and requested - {_S3RCH_TEST_OWNER_CHAIN_SCOPE}
            in (_S3RCH_TEST_SIGNUP_BROKER, _S3RCH_TEST_ROSTER_BROKER)
        )

    if _S3RCH_TEST_SIGNUP_SCOPE in requested:
        return (
            network == "s3r.ch"
            and canonical_s3rch_test
            and requested in (_S3RCH_TEST_SIGNUP_BROKER, _S3RCH_TEST_ROSTER_BROKER)
        )

    if network == "s3r.ch":
        allowed = _S3RCH_SCOPES
        if canonical_s3rch_test:
            allowed |= _S3RCH_TEST_SCOPES
        return requested <= allowed

    return network == "hyperme.sh" and canonical_portal_test and requested <= _PORTAL_TEST_SCOPES


_DEPLOYMENT_SCOPES = {
    "contacts": frozenset({"acl:contacts:read", "acl:contacts:write"}),
    "squad-roster": frozenset({
        "acl:statements:read", "acl:statements:write", "storage:replays:consume",
        "acl:delegations:read", "acl:delegations:write",
        "storage:records:read", "storage:records:write", "storage:records:delete",
    }),
}


def deployment_service_key_allowed(network, purpose, scopes, operation):
    """Check the fixed workload operation after the normal network-admin check."""
    expected = _DEPLOYMENT_SCOPES.get(operation)
    return (network == "s3r.ch" and purpose == "service" and expected is not None
            and len(scopes) == len(expected) and frozenset(scopes) == expected)
