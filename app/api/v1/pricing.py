"""Public pricing ladder status (no auth, aggregate-only).

Used by /pricing to show the Founding Member progress counter and to switch
the advertised price once the first 100 members have paid. This endpoint
never returns product ids, emails, member identities or revenue.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.payments.pricing import public_pricing_status

router = APIRouter(prefix="/pricing", tags=["pricing"])


@router.get("/status")
async def pricing_status(db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    return await public_pricing_status(db)


__all__ = ["router"]
