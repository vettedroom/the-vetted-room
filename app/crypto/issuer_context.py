"""发行人密钥与状态列表的进程级单例（阶段 5）。

configure_status_list 现在是「幂等且非破坏性」的：uri/size 未变时只刷新
签名密钥，不清空已分配的索引与撤销位。因此即便 lru_cache 被清空后重新
初始化，也不会再把位图抹掉（历史上这是重启后撤销记录丢失的隐患之一）。

真正的位图来源是数据库：进程启动时由 main.lifespan 调用
hydrate_status_list() 还原。本模块只负责装好签名密钥与位图骨架。
"""

from __future__ import annotations

from functools import lru_cache

from cryptography.fernet import Fernet
from openvc.keys import P256SigningKey

from app.core.config import settings
from app.crypto.credential_issuer import build_issuer_did
from app.crypto.status_list import configure_status_list


def _fernet() -> Fernet:
    return Fernet(settings.KEK.encode("ascii"))


@lru_cache(maxsize=1)
def get_issuer_context() -> tuple[P256SigningKey, str]:
    """返回 (issuer signing key, issuer did:jwk)，首次调用时初始化状态列表。"""
    # did:jwk 的 verification method id 固定为 did#0，故 kid 必须为 "0"，
    # 否则 DidJwkResolver.key_by_kid() 找不到公钥（阶段 4 已验证此约束）。
    if settings.ISSUER_PRIVATE_KEY_ENC:
        pem = _fernet().decrypt(settings.ISSUER_PRIVATE_KEY_ENC.encode("ascii"))
        signing_key = P256SigningKey.from_pem(pem, kid="0")
    else:
        # 开发环境 convenience：未配置加密私钥时即时生成（进程内稳定，重启更换）。
        signing_key = P256SigningKey.generate("0")

    issuer_did = build_issuer_did(signing_key)
    configure_status_list(
        signing_key=signing_key,
        issuer=issuer_did,
        uri=settings.STATUS_LIST_URI,
        size=settings.STATUS_LIST_SIZE,
    )
    return signing_key, issuer_did
