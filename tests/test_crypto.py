"""阶段 4 密码学闭环测试：签发 -> 验签成功 -> 撤销 -> 验签失败。

只使用 openvc-core 真实 API，不 mock 密码学逻辑。
"""

from __future__ import annotations

import base64
import json

import pytest
from openvc.keys import P256SigningKey

from app.crypto.credential_issuer import (
    DATA_SOURCE,
    TIER_SCOPE,
    VCT,
    build_issuer_did,
    issue_tier_credential,
    verify_tier_credential,
)
from app.crypto.status_list import (
    allocate_status_index,
    build_status_reference,
    configure_status_list,
    make_status_resolver,
    revoke_status_index,
    reset_status_list,
)

_STATUS_URI = "https://vettedroom.com/status/1"


def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _issuer_payload(presentation: str) -> dict:
    """解析 issuer JWT 的 payload（SD-JWT 第一段）。"""
    issuer_jwt = presentation.split("~", 1)[0]
    payload = issuer_jwt.split(".")[1]
    return json.loads(_b64url_decode(payload))


def _disclosure_dict(presentation: str) -> dict[str, object]:
    """解析所有 disclosure，返回 {claim 名: 值}。"""
    parts = presentation.split("~")[1:-1]  # 去掉 issuer-jwt 与末尾空串
    values: dict[str, object] = {}
    for part in parts:
        if not part or "#" in part:  # KB-JWT 形如 <...>#<...>，本测试无 KB-JWT
            continue
        arr = json.loads(_b64url_decode(part))
        if isinstance(arr, list) and len(arr) == 3:
            values[str(arr[1])] = arr[2]
    return values


def _disclosure_names(presentation: str) -> set[str]:
    """解析所有 disclosure，返回被选择性披露的 claim 名集合。"""
    return set(_disclosure_dict(presentation))


@pytest.fixture
def crypto_env():
    """每个用例独立初始化内存状态列表与一对密钥。"""
    reset_status_list()
    issuer_key = P256SigningKey.generate("0")
    holder_key = P256SigningKey.generate("holder-0")
    issuer_did = build_issuer_did(issuer_key)
    configure_status_list(
        signing_key=issuer_key,
        issuer=issuer_did,
        uri=_STATUS_URI,
        size=128,
    )
    return {
        "issuer_key": issuer_key,
        "holder_key": holder_key,
        "issuer_did": issuer_did,
    }


def _issue_a8(env, credential_id: str) -> tuple[str, int]:
    index = allocate_status_index(credential_id)
    status_reference = build_status_reference(index)
    presentation = issue_tier_credential(
        tier="A8",
        holder_jwk=env["holder_key"].public_jwk(),
        signing_key=env["issuer_key"],
        status_reference=status_reference,
        issuer=env["issuer_did"],
    )
    return presentation, index


def test_issue_verify_revoke_closed_loop(crypto_env):
    """核心闭环：签发 -> 验签有效 -> 撤销 -> 验签失败（捕获异常）。"""
    presentation, index = _issue_a8(crypto_env, "cred-A8-loop")

    # 结构：紧凑 SD-JWT 恒以 ~ 结尾，且带 disclosure。
    assert presentation.endswith("~")
    assert len(presentation.split("~")) > 2

    # 明文 claims：vct 字符串 URI、tier_scope 固定、数据源、status 引用、cnf 都不可披露。
    payload = _issuer_payload(presentation)
    assert payload["vct"] == VCT
    assert payload["tier_scope"] == TIER_SCOPE
    assert payload["data_source"] == DATA_SOURCE
    assert payload["iss"] == crypto_env["issuer_did"]
    assert "cnf" in payload  # holder_jwk 绑定
    assert payload["status"]["status_list"]["uri"] == _STATUS_URI
    assert payload["status"]["status_list"]["idx"] == index

    # 可披露 claims：tier / threshold 在 disclosure 中，值正确。
    disclosed = _disclosure_dict(presentation)
    assert disclosed["tier"] == "A8"
    assert disclosed["threshold"] == 10_000_000

    # 选择性披露：tier/threshold 可披露，但 status/cnf/vct 绝不在 disclosures 中。
    names = _disclosure_names(presentation)
    assert names
    assert {"tier", "threshold"}.issubset(names)
    assert names.isdisjoint({"status", "credentialStatus", "cnf", "vct", "iss"})

    # 撤销前验签有效。
    resolver = make_status_resolver()
    ok = verify_tier_credential(
        presentation,
        resolve_status_list_token=resolver,
        expected_tier="A8",
    )
    assert ok == {"valid": True, "reason": "ok"}

    # 撤销后验签失败，原因被归一化为 credential_revoked。
    revoke_status_index(index)
    bad = verify_tier_credential(
        presentation,
        resolve_status_list_token=resolver,
        expected_tier="A8",
    )
    assert bad["valid"] is False
    assert bad["reason"] == "credential_revoked"


def test_invalid_tier_rejected(crypto_env):
    """非法 tier 必须 fail-closed。"""
    from app.crypto.credential_issuer import issue_tier_credential as issue

    with pytest.raises(ValueError):
        issue(
            tier="A7",
            holder_jwk=crypto_env["holder_key"].public_jwk(),
            signing_key=crypto_env["issuer_key"],
            status_reference=build_status_reference(allocate_status_index("bad-tier")),
            issuer=crypto_env["issuer_did"],
        )


def test_scope_is_fixed_net_worth(crypto_env):
    """tier_scope 硬编码为 net_worth，不受外部 claims 影响。"""
    index = allocate_status_index("cred-scope")
    presentation = issue_tier_credential(
        tier="A9",
        holder_jwk=crypto_env["holder_key"].public_jwk(),
        signing_key=crypto_env["issuer_key"],
        status_reference=build_status_reference(index),
        issuer=crypto_env["issuer_did"],
    )
    payload = _issuer_payload(presentation)
    assert payload["tier_scope"] == "net_worth"
    disclosed = _disclosure_dict(presentation)
    assert disclosed["threshold"] == 100_000_000


def test_revoking_one_index_does_not_affect_another(crypto_env):
    """撤销一个凭证不应影响同一列表中的其他凭证。"""
    pres_a, idx_a = _issue_a8(crypto_env, "cred-A")
    pres_b, idx_b = _issue_a8(crypto_env, "cred-B")
    assert idx_a != idx_b

    resolver = make_status_resolver()
    revoke_status_index(idx_a)

    result_a = verify_tier_credential(pres_a, resolve_status_list_token=resolver)
    result_b = verify_tier_credential(pres_b, resolve_status_list_token=resolver)

    assert result_a["valid"] is False
    assert result_a["reason"] == "credential_revoked"
    assert result_b == {"valid": True, "reason": "ok"}
