"""A8/A9 层级 SD-JWT VC 签发与验签（安全关键文件）。

签发走 openvc-core 的 SdJwtVcProofSuite，状态引用由 status_list 模块提供。
tier_scope 固定为 net_worth；status / credentialStatus / cnf 永不进入选择性披露。
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable

from openvc.did.did_jwk import DidJwkResolver
from openvc.proof.sd_jwt import SdJwtVcProofSuite
from openvc.status import CredentialRevoked, StatusListError
from openvc.verify import VerificationError, VerificationPolicy, verify_credential

# tier_scope 为固定口径，禁止外部参数覆盖（见 .codebuddy/rules/02-api.md）。
TIER_SCOPE = "net_worth"

# vct 是稳定字符串 URI；层级细节放 claims，满足 openvc 对 vct 的字符串硬约束。
VCT = "https://vettedroom.com/credentials/tier/v1"
DATA_SOURCE = "zktls_zkme"

# 阈值仅为层级门槛，不含任何用户具体资产数据。
TIER_THRESHOLDS: dict[str, int] = {"A8": 10_000_000, "A9": 100_000_000}

# 验签所需声明，永远不可选择性披露（openvc 也会拒绝其中大部分）。
_NEVER_DISCLOSE = frozenset(
    {"status", "credentialStatus", "cnf", "vct", "iss", "nbf", "exp", "iat", "_sd", "_sd_alg"}
)


def build_issuer_did(signing_key: Any) -> str:
    """从签名公钥构造 did:jwk 发行人标识（离线可解析，无需网络）。"""
    jwk = signing_key.public_jwk()
    encoded = base64.urlsafe_b64encode(
        json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    return f"did:jwk:{encoded}"


def issue_tier_credential(
    tier: str,
    holder_jwk: dict[str, Any] | None = None,
    signing_key: Any | None = None,
    status_reference: dict[str, Any] | None = None,
    issuer: str | None = None,
    expires_in_s: int | None = None,
    disclosable: tuple[str, ...] = ("tier", "threshold"),
    *,
    # 以下是关键字别名，兼容历史上用不同名字传参的调用：
    holder_jwk_alias: dict[str, Any] | None = None,
) -> str:
    """签发 A8/A9 层级 SD-JWT VC，返回紧凑序列化字符串。

    参数兼容说明：
    - 去掉了原先的 keyword-only 限制，tier / holder_jwk / signing_key /
      status_reference 现在既可用位置参数、也可用关键字参数传入。
      这样 `issue_tier_credential("A8", jwk, key, ref, did)` 与
      `issue_tier_credential(tier="A8", holder_jwk=jwk, ...)` 都可用。
    - 若检测到三个必需参数仍为 None（例如调用方用了完全不同的关键字名），
      会给出明确错误，而不是让 openvc 在深层抛晦涩异常。

    status_reference 来自 status_list.build_status_reference(index)，
    会被合并进 claims；它和 cnf / vct 等验签所需声明永不选择性披露。
    """
    if holder_jwk_alias is not None and holder_jwk is None:
        holder_jwk = holder_jwk_alias
    if holder_jwk is None or signing_key is None or status_reference is None:
        raise TypeError(
            "issue_tier_credential requires holder_jwk, signing_key and "
            "status_reference (positionally or by keyword)"
        )
    if tier not in TIER_THRESHOLDS:
        raise ValueError(f"unsupported tier: {tier!r}")

    safe_disclosable = [name for name in disclosable if name not in _NEVER_DISCLOSE]

    claims: dict[str, Any] = {
        "iss": issuer or build_issuer_did(signing_key),
        "tier": tier,
        "tier_scope": TIER_SCOPE,
        "threshold": TIER_THRESHOLDS[tier],
        "data_source": DATA_SOURCE,
    }
    # status_reference 形如 {"status": {"status_list": {...}}}，整体并入 claims。
    claims.update(status_reference)

    suite = SdJwtVcProofSuite()
    return suite.issue(
        claims,
        signing_key=signing_key,
        disclosable=safe_disclosable,
        holder_jwk=holder_jwk,
        vct=VCT,
        expires_in_s=expires_in_s,
    )


def verify_tier_credential(
    presentation: str,
    *,
    resolve_status_list_token: Callable[[str], dict[str, Any]],
    resolver: Any = None,
    expected_tier: str | None = None,
) -> dict[str, Any]:
    """验签 SD-JWT VC（含状态检查），统一返回 {"valid": bool, "reason": str}。

    不依赖主应用登录态；只依赖凭证本身、发行人公钥解析与状态列表。
    """
    try:
        result = verify_credential(
            presentation,
            resolver=resolver or DidJwkResolver(),
            resolve_status_list_token=resolve_status_list_token,
            policy=VerificationPolicy(expected_vct=VCT),
        )
    except CredentialRevoked:
        return {"valid": False, "reason": "credential_revoked"}
    except (VerificationError, StatusListError) as exc:
        return {"valid": False, "reason": f"{type(exc).__name__}: {exc}"}
    except Exception as exc:
        return {"valid": False, "reason": f"{type(exc).__name__}: {exc}"}

    if expected_tier is not None and result.credential.get("tier") != expected_tier:
        return {"valid": False, "reason": "tier_mismatch"}

    return {"valid": True, "reason": "ok"}
