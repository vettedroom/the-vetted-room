"""PrimusLabs 本地验签器单元测试。

用测试私钥自签 attestation，覆盖：验签通过、篡改、时效、绑定、阈值、
appSecret 签名与官方 Python 示例向量的一致性。
"""

from __future__ import annotations

import json
import time

from eth_keys import keys
from eth_utils import decode_hex

from app.core.config import settings
from app.crypto.primus_verifier import (
    encode_attestation,
    recover_address,
    sign_request,
    verify_app_signature,
    verify_attestation,
)

_KEY = keys.PrivateKey(decode_hex("0x" + "11" * 32))
_ADDRESS = _KEY.public_key.to_checksum_address()
_ADDITION = {
    "vr_session_id": "session-1",
    "vr_user_id": "user-1",
    "vr_nonce": "nonce-abcdefgh",
}


def configure(monkeypatch, *, field="net_worth", op=">=", value="10000000"):
    monkeypatch.setattr(settings, "PRIMUS_ATTESTOR_ADDRESSES", _ADDRESS)
    monkeypatch.setattr(settings, "PRIMUS_REQUIRED_FIELD", field)
    monkeypatch.setattr(settings, "PRIMUS_THRESHOLD_OP", op)
    monkeypatch.setattr(settings, "PRIMUS_THRESHOLD_VALUE", value)
    monkeypatch.setattr(settings, "PRIMUS_ATTESTATION_MAX_AGE_S", 600)


def make_attestation(*, data='{"net_worth":"1200万"}', timestamp=None, addition=None):
    att = {
        "recipient": "0x0000000000000000000000000000000000000000",
        "request": {
            "url": "https://bank.example/assets",
            "header": "{}",
            "method": "GET",
            "body": "",
        },
        "reponseResolve": [
            {"keyName": "balance", "parseType": "string", "parsePath": "$.balance"}
        ],
        "data": data,
        "attConditions": "[]",
        "timestamp": timestamp if timestamp is not None else int(time.time() * 1000),
        "additionParams": json.dumps(addition or _ADDITION, separators=(",", ":")),
        "attestors": [],
        "signatures": [],
    }
    digest = encode_attestation(att)
    sig = _KEY.sign_msg_hash(digest).to_bytes()
    att["signatures"] = ["0x" + sig.hex()]
    return att


def test_verify_attestation_accepts_valid_proof(monkeypatch):
    configure(monkeypatch)
    result = verify_attestation(make_attestation(), expected_addition=_ADDITION)
    assert result.ok is True
    assert result.tier == "A8"
    assert result.proof_hash.startswith("0x")
    assert len(result.proof_hash) == 66


def test_tampered_data_invalidates_signature(monkeypatch):
    configure(monkeypatch)
    att = make_attestation()
    att["data"] = '{"net_worth":"9900万"}'
    result = verify_attestation(att, expected_addition=_ADDITION)
    assert result.ok is False
    assert result.reason == "primus_invalid_signature"


def test_threshold_not_met_with_valid_signature(monkeypatch):
    configure(monkeypatch)
    att = make_attestation(data='{"net_worth":"900万"}')
    result = verify_attestation(att, expected_addition=_ADDITION)
    assert result.ok is False
    assert result.reason == "primus_threshold_not_met"


def test_stale_timestamp_rejected(monkeypatch):
    configure(monkeypatch)
    att = make_attestation(timestamp=int(time.time() * 1000) - 3600_000)
    result = verify_attestation(att, expected_addition=_ADDITION)
    assert result.reason == "primus_stale_proof"


def test_binding_mismatch_rejected(monkeypatch):
    configure(monkeypatch)
    att = make_attestation(addition={**_ADDITION, "vr_nonce": "another-nonce"})
    result = verify_attestation(att, expected_addition=_ADDITION)
    assert result.reason == "primus_binding_mismatch"


def test_missing_whitelist_fails_closed(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setattr(settings, "PRIMUS_ATTESTOR_ADDRESSES", "")
    result = verify_attestation(make_attestation(), expected_addition=_ADDITION)
    assert result.reason == "primus_not_configured"


def test_sign_request_matches_official_vector():
    """官方 Python demo 的 appId / appSecret / sign_params 向量。"""
    app_id = "0x811169961c2949e8c91e7840c5452cc4deb1942c"
    secret = "0x7e1ed873b1dae173efaf9b00b79cd6567a828cb3385ddc2d173ec161c23a3496"
    sign_params = (
        '{"appId":"0x811169961c2949e8c91e7840c5452cc4deb1942c",'
        '"attTemplateID":"2e3160ae-8b1e-45e3-8c59-426366278b9d",'
        '"userAddress":"0xB12a1f7035FdCBB4cC5Fa102C01346BD45439Adf",'
        '"timestamp":1752730452083,'
        '"attMode":{"algorithmType":"proxytls","resultType":"plain"}}'
    )
    signature = sign_request(secret, sign_params)
    assert signature.startswith("0x") and len(signature) == 132
    assert verify_app_signature(app_id, sign_params, signature) is True


def test_recover_address_accepts_eip191_v():
    att = make_attestation()
    digest = encode_attestation(att)
    sig = bytes.fromhex(att["signatures"][0][2:])
    mutated = "0x" + sig[:64].hex() + f"{sig[64] + 27:02x}"
    assert recover_address(digest, mutated).lower() == _ADDRESS.lower()
