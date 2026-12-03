"""Explicit service-key scopes for a currently authorized network owner."""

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
_S3RCH_TEST_SIGNUP_BROKER = frozenset({
    _S3RCH_TEST_SIGNUP_SCOPE,
    "acl:statements:read",
    "acl:statements:write",
    "storage:replays:consume",
})


def network_service_key_allowed(
    network: str, purpose: str | None, scopes: list[str], *, canonical_s3rch_test: bool = False,
    canonical_portal_test: bool = False,
) -> bool:
    """Authorize each requested scope after the current network-owner checks."""
    requested = frozenset(scopes)
    if purpose != "service" or not requested or len(requested) != len(scopes):
        return False

    if _S3RCH_TEST_SIGNUP_SCOPE in requested:
        return network == "s3r.ch" and canonical_s3rch_test and requested == _S3RCH_TEST_SIGNUP_BROKER

    if network == "s3r.ch":
        allowed = _S3RCH_SCOPES
        if canonical_s3rch_test:
            allowed |= _S3RCH_TEST_SCOPES
        return requested <= allowed

    return network == "hyperme.sh" and canonical_portal_test and requested <= _PORTAL_TEST_SCOPES
