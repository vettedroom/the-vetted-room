#!/usr/bin/env python
"""Close approved Paddle refunds that the webhook did not deliver.

Why this exists: our locked Live notification destination subscribes to
``adjustment.created``, but Paddle approves most live refunds later via
``adjustment.updated``. This sweep reads Paddle's authoritative adjustments
API and revokes credentials for every approved refund. It is a safety net;
the webhook handler already closes refunds immediately when it sees approval.

Usage:
    python3 scripts/reconcile_refunds.py                 # dry-run, no writes
    python3 scripts/reconcile_refunds.py --apply         # actually revoke
    python3 scripts/reconcile_refunds.py --apply --limit 500

No secrets are printed. Uses the server-side Paddle API key from settings.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from app.db.session import AsyncSessionLocal  # noqa: E402
from app.models.payment import PaymentEvent, PaymentOrder  # noqa: E402
from app.payments.paddle_client import (  # noqa: E402
    PaddleGatewayError,
    is_paddle_configured,
    list_refund_adjustments,
)
from app.payments.refund_closure import apply_refund_to_order  # noqa: E402


async def run(*, apply: bool, limit: int) -> int:
    if not is_paddle_configured():
        print("ERROR: Paddle is not configured (api key or price id missing).")
        return 2

    async with AsyncSessionLocal() as db:
        orders = (
            await db.execute(
                select(PaymentOrder)
                .where(PaymentOrder.status == "paid")
                .order_by(PaymentOrder.created_at.desc())
                .limit(limit)
            )
        ).scalars().all()
        by_txn = {row.stripe_session_id: row for row in orders}
        if not by_txn:
            print("No paid orders to check.")
            return 0

        try:
            adjustments = await list_refund_adjustments(list(by_txn))
        except PaddleGatewayError as exc:
            print(f"ERROR: Paddle adjustment lookup failed ({exc.code}).", file=sys.stderr)
            return 1

        applied = 0
        skipped = 0
        for adjustment in adjustments:
            event_id = f"reconcile:refund:{adjustment['id']}"[:128]
            seen = await db.execute(
                select(PaymentEvent.event_id).where(PaymentEvent.event_id == event_id)
            )
            if seen.scalar_one_or_none() is not None:
                skipped += 1
                continue
            order = by_txn.get(adjustment["transaction_id"])
            if order is None:
                skipped += 1
                continue
            if not apply:
                print(
                    "[dry-run] approved refund %s -> order %s; credentials would be revoked"
                    % (adjustment["id"], order.stripe_session_id)
                )
                applied += 1
                continue
            await apply_refund_to_order(db, order)
            db.add(
                PaymentEvent(
                    event_id=event_id,
                    event_type="adjustment.refund_reconciled",
                    stripe_session_id=adjustment["transaction_id"][:128],
                )
            )
            applied += 1

        if apply:
            await db.commit()

    mode = "APPLIED" if apply else "DRY-RUN"
    print(
        "paddle refund reconciliation %s | checked=%s approved=%s skipped=%s"
        % (mode, len(by_txn), applied, skipped)
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="write changes (default: dry-run)")
    parser.add_argument("--limit", type=int, default=200, help="max paid orders to check")
    args = parser.parse_args(argv)
    return asyncio.run(run(apply=args.apply, limit=args.limit))


if __name__ == "__main__":
    raise SystemExit(main())
