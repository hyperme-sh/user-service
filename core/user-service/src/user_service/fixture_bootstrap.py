"""Stable identifiers shared by historical TEST identities and tenant planning."""
import uuid

NAMESPACE = uuid.UUID("55462e7c-b03c-494c-aaba-e5e0f7b46097")


S3RCH_TEST_TENANT = {
    "key": "s3rch",
    "id": "afee9b29-1706-5590-bbbf-e58df8945ac0",
    "network": "s3r.ch",
    "name": "s3r.ch TEST",
    "active": True,
}


def identifier(generation, *parts):
    return uuid.uuid5(NAMESPACE, ":".join([generation, *map(str, parts)]))
