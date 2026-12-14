"""zkTLS 回调请求体校验测试（同步用例，不依赖 asyncio）。"""

from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.verify_callback import CallbackPayload, _error


def _valid_body() -> dict:
    return {
        "session_id": str(uuid4()),
        "tier_conclusion": "A8",
    }


def test_valid_payload_without_proof_hash():
    payload = CallbackPayload.model_validate(_valid_body())
    assert payload.tier_conclusion == "A8"
    assert payload.proof_hash is None


def test_valid_payload_with_proof_hash():
    body = _valid_body()
    body["proof_hash"] = "0x" + "ab" * 32
    payload = CallbackPayload.model_validate(body)
    assert payload.proof_hash == body["proof_hash"]


def test_extra_field_is_forbidden():
    """终极隐私纪律：任何多余字段必须被框架层拒绝。"""
    body = _valid_body()
    body["evil_field"] = "should-never-be-persisted"
    with pytest.raises(ValidationError) as exc:
        CallbackPayload.model_validate(body)
    assert "extra_forbidden" in str(exc.value)


@pytest.mark.parametrize("bad_tier", ["A7", "a8", "A10", 8])
def test_invalid_tier_rejected(bad_tier):
    body = _valid_body()
    body["tier_conclusion"] = bad_tier
    with pytest.raises(ValidationError):
        CallbackPayload.model_validate(body)


def test_invalid_session_id_rejected():
    body = _valid_body()
    body["session_id"] = "not-a-uuid"
    with pytest.raises(ValidationError):
        CallbackPayload.model_validate(body)


def test_missing_session_id_rejected():
    body = _valid_body()
    del body["session_id"]
    with pytest.raises(ValidationError):
        CallbackPayload.model_validate(body)


def test_empty_proof_hash_rejected():
    body = _valid_body()
    body["proof_hash"] = "   "
    with pytest.raises(ValidationError):
        CallbackPayload.model_validate(body)


def test_error_response_shape():
    response = _error(400, "invalid_payload")
    assert response.status_code == 400
    assert response.body == b'{"error":"invalid_payload"}'
