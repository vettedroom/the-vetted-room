"""Shared invite-code generation helpers.

Admin and Genesis Node Portal create codes with exactly the same alphabet,
prefix and uniqueness guarantees. Keeping this in one module prevents the
two issuance paths from silently diverging (e.g. a weaker node-only alphabet).
"""

from __future__ import annotations

import secrets

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.invite_code import InviteCode

ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
DEFAULT_PREFIX = "INVITE-"
MAX_UNIQUE_ATTEMPTS = 20_000


def build_invite_code() -> str:
    left = "".join(secrets.choice(ALPHABET) for _ in range(4))
    right = "".join(secrets.choice(ALPHABET) for _ in range(4))
    return f"{DEFAULT_PREFIX}-{left}-{right}"


async def unique_codes(db: AsyncSession, count: int) -> list[str]:
    """Read existing codes and de-duplicate in memory; callers retry on unique violation."""
    existing = set((await db.execute(select(InviteCode.code))).scalars().all())
    codes: list[str] = []
    for _ in range(MAX_UNIQUE_ATTEMPTS):
        if len(codes) >= count:
            break
        code = build_invite_code()
        if code in existing:
            continue
        existing.add(code)
        codes.append(code)
    if len(codes) < count:
        raise RuntimeError("invite_code_space_exhausted")
    return codes


__all__ = ["ALPHABET", "DEFAULT_PREFIX", "MAX_UNIQUE_ATTEMPTS", "build_invite_code", "unique_codes"]
