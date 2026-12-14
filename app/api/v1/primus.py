"""PrimusLabs zkTLS 资产验证：挑战 / 服务端签名。

安全约定：
- appSecret 只在本模块的服务端签名接口使用，绝不下发前端；
- nonce 一次性写入缓存（memory / Redis 共用 getdel 语义），回调时原子消费；
- additionParams 绑定 session_id / user_id / nonce，前端无法事后替换；
- 不接收、不存储任何账户或资产明细。
"""

from __future__ import annotations

import json
import secrets
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import get_current_user_id
from app.core.config import mock_channel_enabled, mock_force_allowed, settings
from app.crypto.primus_binding import ADDITION_KEYS, expected_addition, nonce_key
from app.crypto.primus_verifier import sign_request
from app.db.redis_client import get_redis
from app.db.session import get_db
from app.models import VerificationSession

router = APIRouter(prefix="/primus", tags=["primus"])

class PrimusConfigResponse(BaseModel):
    enabled: bool
    # mock_enabled = ENABLE_MOCK_DEMO or ALLOW_MOCK：任一打开即可签发 Mock 凭证。
    mock_enabled: bool
    # 演示后门（?force=1）是否仍开放；正式上线把 ALLOW_MOCK 改 false 后为 false。
    force_allowed: bool
    app_id: str
    template_id: str
    user_address: str
    platform: str
    env: str
    att_mode: str
    result_type: str
    sdk_url: str
    allow_remote_sdk: bool
    # 前端统一读取的驼峰别名；与 allow_remote_sdk 同值，避免两份配置漂移。
    remoteSdk: bool
    page_core_sdk_url: str
    page_core_assets_url: str
    max_age_s: int
    threshold_configured: bool


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    platform: str | None = Field(default=None, max_length=16)


class ChallengeResponse(BaseModel):
    session_id: str
    nonce: str
    app_id: str
    template_id: str
    user_address: str
    platform: str
    att_mode: str
    result_type: str
    sdk_url: str
    page_core: dict[str, Any] | None
    expires_in: int


class SignRequest(BaseModel):
    """sign_params 必须是 SDK request.toJsonString() 的原始字符串。"""

    model_config = ConfigDict(extra="forbid")

    session_id: UUID
    nonce: str = Field(min_length=8, max_length=128)
    sign_params: str = Field(min_length=2, max_length=16384)
    sdk: Literal["extension", "page-core"] = "extension"


class SignResponse(BaseModel):
    signed_request: str
    expires_in: int


def _ensure_enabled() -> None:
    if not settings.PRIMUS_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="primus_disabled"
        )


def _ensure_configured() -> None:
    """缺任一生产凭据即 fail-closed，避免用占位符跑出假通过。"""
    missing = [
        name
        for name, value in (
            ("PRIMUS_APP_ID", settings.PRIMUS_APP_ID),
            ("PRIMUS_APP_SECRET", settings.PRIMUS_APP_SECRET),
            ("PRIMUS_TEMPLATE_ID", settings.PRIMUS_TEMPLATE_ID),
            ("PRIMUS_REQUIRED_FIELD", settings.PRIMUS_REQUIRED_FIELD),
            ("PRIMUS_THRESHOLD_VALUE", settings.PRIMUS_THRESHOLD_VALUE),
            ("PRIMUS_ATTESTOR_ADDRESSES", settings.PRIMUS_ATTESTOR_ADDRESSES),
        )
        if not value or not value.strip()
    ]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="primus_not_configured",
        )


def _canonical(value: Any) -> str:
    """结构等价比较：忽略 key 顺序，但不忽略任何字段值。"""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def page_core_config() -> dict[str, Any] | None:
    """返回服务端下发的 Page Core 请求模板；未配置目标 URL 时返回 None。

    前端禁止自行填写资产接口 URL / 解析路径，全部由这里生成并在 /sign 复核，
    避免用户替换成任意数据源骗过阈值判定。
    """
    url = settings.PRIMUS_PAGE_CORE_URL.strip()
    required_field = settings.PRIMUS_REQUIRED_FIELD.strip()
    if not url or not required_field:
        return None
    try:
        header = json.loads(settings.PRIMUS_PAGE_CORE_HEADERS_JSON or "{}")
    except json.JSONDecodeError:
        return None
    if not isinstance(header, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in header.items()
    ):
        return None
    key_name = settings.PRIMUS_PAGE_CORE_KEY_NAME.strip() or required_field.split(".")[-1]
    parse_path = settings.PRIMUS_PAGE_CORE_PARSE_PATH.strip() or "$." + required_field
    method = settings.PRIMUS_PAGE_CORE_METHOD.strip().upper() or "GET"
    return {
        "sdk_url": settings.PRIMUS_PAGE_CORE_SDK_URL,
        "assets_url": settings.PRIMUS_PAGE_CORE_ASSETS_URL,
        "request": {
            "url": url,
            "method": method,
            "header": header,
            "body": settings.PRIMUS_PAGE_CORE_BODY,
        },
        "responseResolves": [{"keyName": key_name, "parsePath": parse_path}],
    }


def resolve_platform(hint: str | None, user_agent: str | None) -> str:
    """auto 模式按 UA 判断；显式配置优先。"""
    configured = settings.PRIMUS_PLATFORM.strip().lower()
    if configured in ("pc", "ios", "android"):
        return configured
    candidate = (hint or "").strip().lower()
    if candidate in ("pc", "ios", "android"):
        return candidate
    ua = (user_agent or "").lower()
    # OpenHarmony / HarmonyOS 的 UA 不含 "android"，漏判会把它当成 pc，
    # 进而走「需要浏览器扩展」的 PC 链路，手机上必然挂。服务端白名单只有
    # pc/ios/android 三个值，鸿蒙归入 android（都是无扩展的移动端形态）。
    if any(token in ua for token in ("android", "openharmony", "harmonyos", "arkweb")):
        return "android"
    if any(token in ua for token in ("iphone", "ipad", "ipod", "cpu ios")):
        return "ios"
    return "pc"


@router.get("/config", response_model=PrimusConfigResponse)
async def primus_config(
    _: UUID = Depends(get_current_user_id),
) -> PrimusConfigResponse:
    """前端据此决定走真实链路还是 Mock，并获取非敏感 SDK 参数。"""
    return PrimusConfigResponse(
        enabled=settings.PRIMUS_ENABLED,
        mock_enabled=mock_channel_enabled(),
        force_allowed=mock_force_allowed(),
        app_id=settings.PRIMUS_APP_ID,
        template_id=settings.PRIMUS_TEMPLATE_ID,
        user_address=settings.PRIMUS_USER_ADDRESS,
        platform=resolve_platform(None, None),
        env=settings.PRIMUS_ENV,
        att_mode=settings.PRIMUS_ATTEST_MODE,
        result_type=settings.PRIMUS_RESULT_TYPE,
        sdk_url=settings.PRIMUS_SDK_URL,
        allow_remote_sdk=settings.PRIMUS_ALLOW_REMOTE_SDK,
        remoteSdk=settings.PRIMUS_ALLOW_REMOTE_SDK,
        page_core_sdk_url=settings.PRIMUS_PAGE_CORE_SDK_URL,
        page_core_assets_url=settings.PRIMUS_PAGE_CORE_ASSETS_URL,
        max_age_s=settings.PRIMUS_ATTESTATION_MAX_AGE_S,
        threshold_configured=bool(
            settings.PRIMUS_REQUIRED_FIELD.strip()
            and settings.PRIMUS_THRESHOLD_VALUE.strip()
        ),
    )


@router.post("/challenge", response_model=ChallengeResponse)
async def primus_challenge(
    body: ChallengeRequest,
    user_id: UUID = Depends(get_current_user_id),
    redis: Any = Depends(get_redis),
    db: AsyncSession = Depends(get_db),
) -> ChallengeResponse:
    """创建一次性 A8 验证会话 + nonce；不接触任何资产数据。"""
    _ensure_enabled()
    _ensure_configured()

    platform = resolve_platform(body.platform, None)
    session_id = uuid4()
    nonce = secrets.token_urlsafe(24)
    ttl = max(60, settings.PRIMUS_NONCE_TTL_S)

    async with db.begin():
        db.add(
            VerificationSession(
                id=session_id,
                user_id=user_id,
                target_tier="A8",
                data_source="zktls_primus",
                zkme_account=settings.PRIMUS_USER_ADDRESS,  # 非资产占位，仅满足 NOT NULL
                result="pending",
            )
        )
        await db.flush()

    await redis.set(
        nonce_key(nonce),
        json.dumps(
            {
                "user_id": str(user_id),
                "session_id": str(session_id),
                "nonce": nonce,
                "platform": platform,
            },
            separators=(",", ":"),
        ),
        ex=ttl,
    )

    return ChallengeResponse(
        session_id=str(session_id),
        nonce=nonce,
        app_id=settings.PRIMUS_APP_ID,
        template_id=settings.PRIMUS_TEMPLATE_ID,
        user_address=settings.PRIMUS_USER_ADDRESS,
        platform=platform,
        att_mode=settings.PRIMUS_ATTEST_MODE,
        result_type=settings.PRIMUS_RESULT_TYPE,
        sdk_url=settings.PRIMUS_SDK_URL,
        page_core=page_core_config(),
        expires_in=ttl,
    )


@router.post("/sign", response_model=SignResponse)
async def primus_sign(
    body: SignRequest,
    user_agent: str | None = Header(default=None, alias="User-Agent"),
    user_id: UUID = Depends(get_current_user_id),
    redis: Any = Depends(get_redis),
) -> SignResponse:
    """服务端用 appSecret 对 SDK 原始 sign_params 签名。

    只签前端原样传来的字符串，避免 JSON 重排导致 ethers 端验签失败。
    """
    _ensure_enabled()
    _ensure_configured()

    raw = await redis.get(nonce_key(body.nonce))
    if raw is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="primus_nonce_invalid")
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        claim = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="primus_nonce_invalid"
        )
    if (
        str(claim.get("user_id")) != str(user_id)
        or str(claim.get("session_id")) != str(body.session_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="primus_session_mismatch"
        )

    try:
        att_request = json.loads(body.sign_params)
    except (json.JSONDecodeError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_payload"
        )
    if not isinstance(att_request, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="invalid_payload"
        )

    if str(att_request.get("appId") or "") != settings.PRIMUS_APP_ID:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="primus_app_mismatch")
    if (
        str(att_request.get("userAddress") or "").lower()
        != settings.PRIMUS_USER_ADDRESS.strip().lower()
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="primus_address_mismatch"
        )

    if body.sdk == "extension":
        if str(att_request.get("attTemplateID") or "") != settings.PRIMUS_TEMPLATE_ID:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="primus_template_mismatch"
            )
    else:
        # Page Core 无模板 ID，必须逐字匹配服务端下发的 request / responseResolves，
        # 防止前端替换成任意资产接口后仍拿到我们签名的请求。
        expected_page = page_core_config()
        if expected_page is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="primus_page_core_not_configured",
            )
        if _canonical(att_request.get("request")) != _canonical(expected_page["request"]):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="primus_page_core_mismatch"
            )
        if _canonical(att_request.get("responseResolves")) != _canonical(
            expected_page["responseResolves"]
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="primus_page_core_mismatch"
            )
        att_mode = att_request.get("attMode")
        if not isinstance(att_mode, dict) or att_mode.get("algorithmType") not in (
            "proxytls",
            "mpctls",
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="primus_page_core_mismatch"
            )

    try:
        addition = json.loads(str(att_request.get("additionParams") or ""))
    except (json.JSONDecodeError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="primus_binding_mismatch"
        )
    expected = expected_addition(body.session_id, user_id, body.nonce)
    if not isinstance(addition, dict) or set(addition) != set(ADDITION_KEYS):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="primus_binding_mismatch"
        )
    if any(str(addition.get(k) or "") != v for k, v in expected.items()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="primus_binding_mismatch"
        )

    # platform 只允许服务端白名单值，防止前端指示 SDK 走非预期路径。
    platform = resolve_platform(str(claim.get("platform") or ""), user_agent)
    if platform != claim.get("platform"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="primus_platform_mismatch"
        )

    signature = sign_request(settings.PRIMUS_APP_SECRET, body.sign_params)
    signed_request = json.dumps(
        {"attRequest": att_request, "appSignature": signature},
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return SignResponse(
        signed_request=signed_request,
        expires_in=max(60, settings.PRIMUS_NONCE_TTL_S),
    )


__all__ = ["router", "page_core_config", "resolve_platform"]
