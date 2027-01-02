"""The retired registration probe must never receive ordinary user access."""
from uuid import UUID

from user_service.fixture_bootstrap import identifier

SUBJECT = str(identifier("test-reset-v1", "plane-registration-ban", UUID("8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"), "subject"))
