"""Bind one recovered SIWE address onto the identified Keycloak person."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from controlplane_db.models import UserWalletBinding
from eth_utils import is_hex_address, to_checksum_address
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

class WalletBindingError(ValueError):
    """User rejected the address or its ownership."""


def normalize_wallet_address(value: str) -> str:
    if not is_hex_address(value):
        raise WalletBindingError("wallet address is not a hex address")
    return to_checksum_address(value)


@dataclass(frozen=True, slots=True)
class WalletBinding:
    keycloak_sub: str
    email: str | None
    wallet_address: str
    bound_at: datetime


async def upsert_wallet_binding(
    session: AsyncSession,
    *,
    keycloak_sub: str,
    email: str | None,
    wallet_address: str,
) -> WalletBinding:
    addr = normalize_wallet_address(wallet_address)
    taken = await session.execute(
        select(UserWalletBinding).where(UserWalletBinding.wallet_address == addr)
    )
    existing_addr = taken.scalar_one_or_none()
    if existing_addr is not None and existing_addr.keycloak_sub != keycloak_sub:
        raise WalletBindingError("wallet is already bound to another person")

    found = await session.execute(
        select(UserWalletBinding).where(UserWalletBinding.keycloak_sub == keycloak_sub)
    )
    row = found.scalar_one_or_none()
    now = datetime.now(UTC)
    if row is None:
        row = UserWalletBinding(
            id=uuid.uuid4(),
            keycloak_sub=keycloak_sub,
            email=email,
            wallet_address=addr,
            bound_at=now,
        )
        session.add(row)
    else:
        row.wallet_address = addr
        row.email = email
        row.bound_at = now
    await session.flush()
    await session.refresh(row)
    return WalletBinding(
        keycloak_sub=row.keycloak_sub,
        email=row.email,
        wallet_address=row.wallet_address,
        bound_at=row.bound_at,
    )


async def get_wallet_binding(
    session: AsyncSession, keycloak_sub: str
) -> WalletBinding | None:
    found = await session.execute(
        select(UserWalletBinding).where(UserWalletBinding.keycloak_sub == keycloak_sub)
    )
    row = found.scalar_one_or_none()
    if row is None:
        return None
    return WalletBinding(
        keycloak_sub=row.keycloak_sub,
        email=row.email,
        wallet_address=row.wallet_address,
        bound_at=row.bound_at,
    )
