"""Founding Member (gold) + Genesis Trust Node (black-gold) badges.

The directory payload stays non-financial: two booleans, no amounts,
no accounts, no wealth ranking. The badges are honours, never tiers.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from app.api.v1.members import list_members
from app.core.config import settings as app_settings

ROOT = Path(__file__).resolve().parents[1]


def _configure(monkeypatch):
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "pdt_founding_299")
    monkeypatch.setattr(app_settings, "PADDLE_PRICE_ID", "")


def drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


def _db(rows, founding_holders=()):
    gate = MagicMock()
    gate.one.return_value = (0, 1)  # verified viewer -> directory unlocked
    member_rows = MagicMock()
    member_rows.all.return_value = rows
    founding = MagicMock()
    founding.scalars.return_value.all.return_value = list(founding_holders)
    db = MagicMock()
    db.execute = AsyncMock(side_effect=[gate, member_rows, founding])
    return db


def test_directory_reports_both_honour_flags_without_financial_fields(monkeypatch) -> None:
    _configure(monkeypatch)
    node_id, plain_id = uuid4(), uuid4()
    body = drive(
        list_members(
            db=_db(
                [
                    (node_id, "A9", "node bio", True),
                    (plain_id, "A8", "plain bio", False),
                ],
                founding_holders=(node_id,),
            ),
            viewer_id=uuid4(),
        )
    )
    node, plain = body["members"]
    assert node == {
        "id": str(node_id),
        "tier": "A9",
        "short_bio": "node bio",
        "founding_member": True,
        "is_genesis_node": True,
    }
    assert plain["founding_member"] is False
    assert plain["is_genesis_node"] is False
    blob = json.dumps(body)
    for leak in ("amount", "balance", "account", "email", "revenue"):
        assert leak not in blob


def test_dashboard_renders_both_badges_and_node_portal() -> None:
    html = (ROOT / "app/static/dashboard.html").read_text(encoding="utf-8")
    for marker in (
        "genesisBadgeSvg",
        "Genesis Trust Node",
        'id="genesisBadge"',
        'id="foundingBadge"',
        'id="nodeTab"',
        "/api/v1/node/invites",
        "/api/v1/node/connections/pending",
        "m.is_genesis_node",
        "m.founding_member",
        "data-node-approve",
        "data-node-close",
    ):
        assert marker in html, marker


def test_badges_are_not_tier_credentials() -> None:
    members = (ROOT / "app/api/v1/members.py").read_text(encoding="utf-8")
    assert "PaymentOrder.status" in members
    assert "is_genesis_node" in members
    assert "degree" not in members
    assert "amount_total" not in members
