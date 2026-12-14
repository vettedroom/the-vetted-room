"""PrimusLabs zkTLS attestation 本地验签（安全关键，零外部 REST 依赖）。

实现与官方 @primuslabs/zktls-js-sdk@0.3.15 的 dist/utils.js / sign() 等价：

- encodeRequest  = keccak256(solidityPack(string,string,string,string))
- encodeResponse = keccak256(solidityPack(bytes,string,string,string) 逐项累积)
- encodeAttestation = keccak256(solidityPack(
      address, bytes32, bytes32, string, string, uint64, string))
- 节点签名：对 encodeAttestation 的 hash 直接 ECDSA 恢复地址（无 EIP-191 前缀）
- appSecret 签名：keccak256(sign_params 字符串) -> 以十六进制字符串形式做
      EIP-191 signMessage -> r||s||v(27/28)

隐私纪律：本模块只在内存中处理 attestation，不落库、不打印。
只有派生的 proof_hash 与固定 tier 会进入后续签发流程。
"""

from __future__ import annotations

import json
import operator
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Callable

from eth_keys import keys
from eth_utils import decode_hex, keccak, to_canonical_address

from app.core.config import settings

# secp256k1 曲线阶，用于 low-s 归一化（ethers 的签名约定）
_SECPK1N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

_COMPARE: dict[str, Callable[[Decimal, Decimal], bool]] = {
    ">=": operator.ge,
    ">": operator.gt,
    "<=": operator.le,
    "<": operator.lt,
    "==": operator.eq,
    "=": operator.eq,
}


@dataclass(frozen=True)
class PrimusVerificationResult:
    ok: bool
    reason: str
    proof_hash: str | None = None
    tier: str | None = None


# ---------------------------------------------------------------------------
# solidityPack 等价原语
# ---------------------------------------------------------------------------


def _pad_bytes32(value: bytes | str) -> bytes:
    raw = decode_hex(value) if isinstance(value, str) else value
    if len(raw) > 32:
        raise ValueError("bytes32 overflow")
    return raw.rjust(32, b"\x00")


def encode_request(request: dict[str, Any]) -> bytes:
    """keccak256(url || header || method || body)，string 按 UTF-8 原样拼接。"""
    parts = (
        str(request.get("url") or ""),
        str(request.get("header") or ""),
        str(request.get("method") or ""),
        str(request.get("body") or ""),
    )
    return keccak(b"".join(p.encode("utf-8") for p in parts))


def encode_response(resolves: list[dict[str, Any]]) -> bytes:
    """bytes 起始 0x，逐项拼接 keyName || parseType || parsePath 后 keccak。"""
    encoded = b""
    for item in resolves:
        if not isinstance(item, dict):
            raise ValueError("response resolve must be object")
        encoded += str(item.get("keyName") or "").encode("utf-8")
        encoded += str(item.get("parseType") or "").encode("utf-8")
        encoded += str(item.get("parsePath") or "").encode("utf-8")
    return keccak(encoded)


def encode_attestation(attestation: dict[str, Any]) -> bytes:
    """返回 attestation 的 keccak256 hash（32 bytes）。"""
    packed = b"".join(
        (
            to_canonical_address(str(attestation["recipient"])),
            _pad_bytes32(encode_request(_require_dict(attestation.get("request")))),
            _pad_bytes32(encode_response(_require_list(attestation.get("reponseResolve")))),
            str(attestation.get("data") or "").encode("utf-8"),
            str(attestation.get("attConditions") or "").encode("utf-8"),
            int(attestation["timestamp"]).to_bytes(8, "big"),
            str(attestation.get("additionParams") or "").encode("utf-8"),
        )
    )
    return keccak(packed)


def _require_dict(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value


def _require_list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError("expected array")
    return value


def keccak_hex(data: bytes) -> str:
    return "0x" + keccak(data).hex()


# ---------------------------------------------------------------------------
# ECDSA：节点签名恢复 + appSecret 请求签名
# ---------------------------------------------------------------------------


def recover_address(message_hash: bytes, signature: str) -> str:
    """从 65 字节 r||s||v 签名恢复 EVM 校验和地址。"""
    raw = decode_hex(signature)
    if len(raw) != 65:
        raise ValueError("signature must be 65 bytes")
    v = raw[64] - 27 if raw[64] >= 27 else raw[64]
    if v not in (0, 1):
        raise ValueError("invalid signature v")
    sig = keys.Signature(signature_bytes=raw[:64] + bytes([v]))
    return sig.recover_public_key_from_msg_hash(message_hash).to_checksum_address()


def compute_app_message_hash(sign_params: str) -> bytes:
    """等价 ethers.Wallet.signMessage(keccak256(sign_params))。

    注意 ethers 对字符串参数走 UTF-8 bytes；传进去的 messageHash 是
    "0x" + 64 hex 的**字符串**，因此 EIP-191 前缀里的长度是 66。
    """
    message_hash_str = keccak_hex(sign_params.encode("utf-8"))
    prefixed = "\u0019Ethereum Signed Message:\n" + str(len(message_hash_str))
    return keccak(prefixed.encode("utf-8") + message_hash_str.encode("utf-8"))


def sign_request(app_secret: str, sign_params: str) -> str:
    """用 appSecret 对 attestation request 签名，返回 0x + r||s||v(27/28)。"""
    private_key = keys.PrivateKey(decode_hex(app_secret))
    signature = private_key.sign_msg_hash(compute_app_message_hash(sign_params))
    r, s, v = signature.r, signature.s, signature.v
    if s > _SECPK1N // 2:  # ethers / EIP-2 low-s 归一化
        s = _SECPK1N - s
        v = 1 - v
    return "0x" + f"{r:064x}{s:064x}{27 + v:02x}"


def verify_app_signature(app_id_address: str, sign_params: str, signature: str) -> bool:
    """便于自检：appId 即签名地址（Primus Developer Hub 的约定）。"""
    try:
        recovered = recover_address(compute_app_message_hash(sign_params), signature)
    except (ValueError, TypeError):
        return False
    return recovered.lower() == app_id_address.lower()


# ---------------------------------------------------------------------------
# 业务结论判定
# ---------------------------------------------------------------------------


def _to_decimal(value: Any) -> Decimal:
    """把阈值字段转成 Decimal；支持 1,234.5 / ¥100 / 1000万 / 1.2亿。"""
    if isinstance(value, bool):
        raise ValueError("bool is not a number")
    if isinstance(value, (int, float, Decimal)):
        return Decimal(str(value))
    if not isinstance(value, str):
        raise ValueError("unsupported numeric value")
    text = value.strip().replace(",", "").replace("，", "")
    for mark in ("¥", "￥", "$", "USD", "CNY", "RMB", "元"):
        text = text.replace(mark, "")
    text = text.strip()
    multiplier = Decimal(1)
    if text.endswith("亿"):
        multiplier = Decimal(100_000_000)
        text = text[:-1].strip()
    elif text.endswith("万"):
        multiplier = Decimal(10_000)
        text = text[:-1].strip()
    return Decimal(text) * multiplier


def _get_path(data: dict[str, Any], path: str) -> Any:
    node: Any = data
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(path)
        node = node[part]
    return node


def check_threshold(data_raw: Any) -> bool:
    """按配置的字段/阈值判定是否满足 A8；配置缺失时 fail-closed。"""
    field = settings.PRIMUS_REQUIRED_FIELD.strip()
    threshold_raw = settings.PRIMUS_THRESHOLD_VALUE.strip()
    op = _COMPARE.get(settings.PRIMUS_THRESHOLD_OP.strip())
    if not field or not threshold_raw or op is None:
        return False
    try:
        data = json.loads(data_raw) if isinstance(data_raw, str) else data_raw
        actual = _to_decimal(_get_path(_require_dict(data), field))
        threshold = _to_decimal(threshold_raw)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError, InvalidOperation):
        return False
    return op(actual, threshold)


# ---------------------------------------------------------------------------
# 完整验签
# ---------------------------------------------------------------------------


def verify_attestation(
    attestation: dict[str, Any],
    *,
    expected_addition: dict[str, str],
    now_s: float | None = None,
) -> PrimusVerificationResult:
    """校验 attestation 结构、业务绑定、时效、节点签名与资产阈值。

    expected_addition 必须包含 vr_session_id / vr_user_id / vr_nonce，
    与 /api/v1/primus/challenge 生成、/api/v1/primus/sign 校验的值一致。
    """
    whitelist_raw = settings.PRIMUS_ATTESTOR_ADDRESSES
    whitelist = {a.strip().lower() for a in whitelist_raw.split(",") if a.strip()}
    if not whitelist:
        return PrimusVerificationResult(False, "primus_not_configured")

    if not isinstance(attestation, dict):
        return PrimusVerificationResult(False, "invalid_attestation")

    try:
        att_hash = encode_attestation(attestation)
    except (KeyError, ValueError, TypeError, OverflowError):
        return PrimusVerificationResult(False, "invalid_attestation")

    # 业务绑定：additionParams 是 attestation 签名覆盖的字段，前端无法事后篡改。
    try:
        addition = json.loads(str(attestation.get("additionParams") or ""))
    except (json.JSONDecodeError, TypeError):
        return PrimusVerificationResult(False, "primus_binding_mismatch")
    if not isinstance(addition, dict):
        return PrimusVerificationResult(False, "primus_binding_mismatch")
    if any(str(addition.get(k) or "") != str(v) for k, v in expected_addition.items()):
        return PrimusVerificationResult(False, "primus_binding_mismatch")

    # 时效：timestamp 同时兼容毫秒与秒。
    try:
        ts = int(attestation["timestamp"])
    except (KeyError, ValueError, TypeError):
        return PrimusVerificationResult(False, "invalid_attestation")
    if ts > 10_000_000_000:  # 毫秒
        ts = ts // 1000
    current = int(now_s if now_s is not None else time.time())
    max_age = max(1, settings.PRIMUS_ATTESTATION_MAX_AGE_S)
    if ts < current - max_age or ts > current + max_age:
        return PrimusVerificationResult(False, "primus_stale_proof")

    # 节点签名：任一签名恢复地址命中白名单即可。
    signatures = attestation.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return PrimusVerificationResult(False, "primus_invalid_signature")
    matched = False
    for signature in signatures:
        try:
            recovered = recover_address(att_hash, str(signature))
        except (ValueError, TypeError):
            continue
        if recovered.lower() in whitelist:
            matched = True
            break
    if not matched:
        return PrimusVerificationResult(False, "primus_invalid_signature")

    # 业务结论由服务端判定，绝不信任前端传入的 tier。
    if not check_threshold(attestation.get("data")):
        return PrimusVerificationResult(False, "primus_threshold_not_met")

    return PrimusVerificationResult(
        ok=True,
        reason="verified",
        proof_hash=keccak_hex(att_hash),
        tier="A8",
    )


__all__ = [
    "PrimusVerificationResult",
    "check_threshold",
    "compute_app_message_hash",
    "encode_attestation",
    "encode_request",
    "encode_response",
    "keccak_hex",
    "recover_address",
    "sign_request",
    "verify_app_signature",
    "verify_attestation",
]
