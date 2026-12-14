"""Primus 会话绑定的共享常量与辅助函数。

放在中性模块，避免 verify_callback 与 v1/primus 互相 import 形成循环依赖。
"""

from __future__ import annotations

from uuid import UUID

NONCE_PREFIX = "primus:nonce:"
ADDITION_KEYS = ("vr_session_id", "vr_user_id", "vr_nonce")


def nonce_key(nonce: str) -> str:
    return NONCE_PREFIX + nonce


def expected_addition(session_id: UUID, user_id: UUID, nonce: str) -> dict[str, str]:
    return {
        "vr_session_id": str(session_id),
        "vr_user_id": str(user_id),
        "vr_nonce": nonce,
    }


__all__ = ["ADDITION_KEYS", "NONCE_PREFIX", "expected_addition", "nonce_key"]
