"""应用配置：使用 pydantic-settings 从 .env 读取环境变量。

支持两套底座，代码零改动切换：
- 本地开发：DATABASE_URL=sqlite+aiosqlite:///./vettedroom.db + CACHE_BACKEND=memory
- 云端生产：DATABASE_URL=postgresql+asyncpg://... + CACHE_BACKEND=redis

依赖判定只看这两个字段，不看主机名，避免硬编码环境判断。
"""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# 项目根目录（app/core/config.py -> app/core -> app -> root）
ROOT = Path(__file__).resolve().parents[2]


def sync_database_url(url: str) -> str:
    """把异步驱动 URL 转成同步驱动 URL，供同步建表 / 种子脚本使用。

    postgresql+asyncpg://...  -> postgresql+psycopg2://...
    sqlite+aiosqlite:///./x   -> sqlite:////absolute/x（相对路径固定到项目根）
    """
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql+psycopg2://" + url[len("postgresql+asyncpg://") :]
    prefix = "sqlite+aiosqlite:///"
    if url.startswith(prefix):
        raw = url[len(prefix) :]
        if raw and not Path(raw).is_absolute():
            raw = (ROOT / raw).resolve().as_posix()
        return f"sqlite:///{raw}"
    return url


def is_postgres(url: str) -> bool:
    """连接串是否指向 PostgreSQL（asyncpg / psycopg2 两种前缀均识别）。"""
    lowered = url.lower()
    return lowered.startswith("postgresql+asyncpg://") or lowered.startswith(
        "postgresql+psycopg2://"
    )


class Settings(BaseSettings):
    # 支持 SQLite（本地）与 PostgreSQL（云端）。默认值仍是本地 SQLite，
    # 保证无 .env 时本地测试可跑；生产由 .env 覆盖为 postgresql+asyncpg://...
    DATABASE_URL: str = "sqlite+aiosqlite:///./vettedroom.db"

    # 缓存后端：memory = 进程内字典（本地）；redis = redis.asyncio（云端多进程共享）。
    # Passkey challenge、enrollment token、Bearer session 全部走这里。
    CACHE_BACKEND: str = "memory"
    # Redis 连接串：CACHE_BACKEND=redis 时生效。
    REDIS_URL: str = "redis://127.0.0.1:6379/0"
    # 默认值为本地开发环境假密码，生产环境必须通过环境变量覆盖
    ZKME_APP_ID: str = "local_dev_app_id"
    # 默认值为本地开发环境假密码，生产环境必须通过环境变量覆盖
    ZKME_PROGRAM_NO: str = "local_dev_program_no"

    # 阶段 5：WebAuthn / Passkey 与应用侧 holder 密钥
    WEBAUTHN_RP_ID: str = "localhost"
    WEBAUTHN_RP_NAME: str = "Vetted Room"
    WEBAUTHN_ORIGIN: str = "http://localhost:8001"
    # openvc 要求 KB-JWT 的 audience 与 nonce 同时非空；此值也是 audience 默认值
    WEBAUTHN_AUDIENCE: str = "http://localhost:8001"
    # Fernet 主密钥（base64，32 字节）。生产必须覆盖；为空时相关接口 fail-closed。
    KEK: str = ""
    # Fernet 加密的发行人 P-256 私钥 PEM。为空时 issuer_context 会即时生成（仅开发环境）。
    ISSUER_PRIVATE_KEY_ENC: str = ""
    STATUS_LIST_URI: str = "https://vettedroom.com/status/1"
    # 状态列表位图容量（位）。65536 位 = 8KB 位图，够 6.5 万张凭证。
    # 只能调大不能调小：调小会让已发放的越界索引全部失效。
    STATUS_LIST_SIZE: int = 65536
    CREDENTIAL_EXPIRES_IN_S: int = 31536000
    CHALLENGE_TTL_S: int = 60

    # ---------------- 运行环境（演示后门的硬闸门）----------------
    # production / prod / live = 生产：强制关闭一切 Mock 后门。
    # staging / development / test = 非生产：才允许 ALLOW_MOCK / ENABLE_MOCK_DEMO 生效。
    # is_production() 读 ENVIRONMENT 或 PADDLE_ENVIRONMENT，任一命中即生效。
    # Paddle API Key 没有 test/live 前缀，不能靠密钥推断环境：切 Live 时必须
    # 显式把这两个变量都写成 production，不要指望自动失效。
    ENVIRONMENT: str = ""

    # 阶段 6：注册后一次性 Passkey 绑定凭据 + Bearer session
    ENROLLMENT_TTL_S: int = 600  # enrollment_token 有效期 10 分钟
    SESSION_TTL_S: int = 1800  # 登录态有效期 30 分钟

    # Admin 运营后台：独立 Bearer Token，不与会员 Session 混用。
    # 生产必须通过 .env 覆盖；为空时所有 /api/v1/admin/* 返回 503 fail-closed。
    ADMIN_TOKEN: str = ""
    # 私信审计默认关闭；开启后管理员可读取会员私信文本，请按合规要求使用。
    ADMIN_AUDIT_ENABLED: bool = False

    # ---------------- PrimusLabs 真实资产验证 ----------------
    # 默认关闭：本地/测试继续走 /api/v1/demo/issue-a8 Mock 链路。
    # 生产在 Developer Hub 拿到凭据后，仅在 .env 中把 PRIMUS_ENABLED 改为 true。
    PRIMUS_ENABLED: bool = False
    # Mock 演示接口总开关：false 时 /api/v1/demo/issue-a8 返回 404（生产默认）。
    # 本地离线演示把 .env 改成 true 即可，不依赖 PRIMUS_ENABLED。
    ENABLE_MOCK_DEMO: bool = False
    # 演示后门总开关：仅当为 true 时，?force=1 才能在 ENABLE_MOCK_DEMO=false
    # 的情况下仍签发 Mock 凭证。正式上线前把这一项改 false（或删掉），
    # 前端按钮会自动隐藏，接口直接 404 —— 一键关闭演示通道。
    ALLOW_MOCK: bool = False
    # 以下为占位符，生产必须替换；appSecret 只在服务端使用，绝不下发前端。
    PRIMUS_APP_ID: str = ""
    PRIMUS_APP_SECRET: str = ""
    PRIMUS_TEMPLATE_ID: str = ""
    # 逗号分隔的 EVM 地址白名单（Primus  attestors / PADO 节点签名地址）。
    # 为空 + PRIMUS_ENABLED=true 时验签 fail-closed。
    PRIMUS_ATTESTOR_ADDRESSES: str = ""
    PRIMUS_ENV: str = "production"
    PRIMUS_ATTEST_MODE: str = "proxytls"  # proxytls | mpctls
    PRIMUS_RESULT_TYPE: str = "plain"
    # auto = 前端按 UA 判断；pc = 桌面扩展；ios/android = 移动端 SDK 路径。
    PRIMUS_PLATFORM: str = "auto"
    PRIMUS_ATTESTATION_MAX_AGE_S: int = 600
    PRIMUS_NONCE_TTL_S: int = 600
    # 资产阈值结论配置：从 attestation.data（JSON 字符串）中取字段并与阈值比较。
    PRIMUS_REQUIRED_FIELD: str = ""
    PRIMUS_THRESHOLD_OP: str = ">="
    PRIMUS_THRESHOLD_VALUE: str = ""
    # 预留：目前仅支持 local（Python 本地恢复地址验签）。
    PRIMUS_VERIFY_MODE: str = "local"
    PRIMUS_VERIFY_API_URL: str = ""
    PRIMUS_VERIFY_API_TOKEN: str = ""
    # SDK 需要一个 userAddress；默认零地址（不绑定任何链上身份、不泄漏资产）。
    PRIMUS_USER_ADDRESS: str = "0x0000000000000000000000000000000000000000"
    # 前端 ESM 动态 import 地址：默认本地自托管 bundle，无海外 CDN 依赖。
    PRIMUS_SDK_URL: str = "/static/vendor/primus-zktls.bundle.js"
    # 应急联调开关：允许从 esm.sh / unpkg / jsdelivr 加载 SDK；生产保持 false。
    PRIMUS_ALLOW_REMOTE_SDK: bool = False
    # 移动端 Page Core SDK（免浏览器扩展）：同样全量本地自托管。
    # 算法 wasm/worker 必须通过 primus_zk.js + client_plugin.js 两个经典脚本初始化，
    # 且需要 SharedArrayBuffer（页面响应头 COOP/COEP 由 main.py 中间件注入）。
    PRIMUS_PAGE_CORE_SDK_URL: str = "/static/vendor/primus-page-core.bundle.js"
    PRIMUS_PAGE_CORE_ASSETS_URL: str = "/static/vendor/page-core/"
    # Page Core 的请求参数必须从服务端下发，禁止前端自由填写目标 URL。
    PRIMUS_PAGE_CORE_URL: str = ""
    PRIMUS_PAGE_CORE_METHOD: str = "GET"
    PRIMUS_PAGE_CORE_HEADERS_JSON: str = "{}"
    PRIMUS_PAGE_CORE_BODY: str = ""
    # 从资产接口响应中揭示的字段；缺省从 PRIMUS_REQUIRED_FIELD 推导。
    PRIMUS_PAGE_CORE_PARSE_PATH: str = ""
    PRIMUS_PAGE_CORE_KEY_NAME: str = ""

    # ---------------- Stripe 支付（框架，填入 Key 即启用） ----------------
    # 全部留空 = 支付关闭：/billing/config 返回 enabled=false，checkout 返回 503，
    # 不会有任何外联请求。生产填入 sk_live_... 后立即生效，无需改代码。
    STRIPE_SECRET_KEY: str = ""
    # Webhook 签名密钥（whsec_...），Stripe Dashboard → Developers → Webhooks。
    STRIPE_WEBHOOK_SECRET: str = ""
    # 唯一允许售卖的 Price ID（防前端传任意价格篡改金额）。
    STRIPE_PRICE_ID: str = ""
    # payment = 一次性付款；subscription = 订阅制会员费。
    STRIPE_CHECKOUT_MODE: str = "subscription"
    STRIPE_SUCCESS_URL: str = "https://thevettedroom.com/billing?status=success"
    STRIPE_CANCEL_URL: str = "https://thevettedroom.com/billing?status=cancelled"
    STRIPE_API_BASE: str = "https://api.stripe.com"
    # 签名时间戳容差，防重放（Stripe 官方建议 300 秒）。
    STRIPE_WEBHOOK_TOLERANCE_S: int = 300
    # 生产必须 false：禁止误用 sk_test_ 测试密钥收真钱。
    STRIPE_ALLOW_TEST_KEYS: bool = False
    # 财务记录有法定保存期，注销用户时默认脱敏保留（user_id 置空）而非物理删除。
    STRIPE_KEEP_FINANCIAL_RECORDS: bool = True

    # ---------------- Creem 支付（当前启用；上方 Stripe 段保留为 legacy） ----------------
    # creem_test_ 前缀自动走 https://test-api.creem.io，正式密钥走 https://api.creem.io。
    CREEM_API_KEY: str = ""
    # 唯一允许售卖的 Product ID（防前端传任意商品或价格篡改金额）。
    CREEM_PRODUCT_ID: str = ""
    # 由 scripts/register_creem_webhook.py 调 Creem API 注册后自动写回 .env，勿手填。
    CREEM_WEBHOOK_SECRET: str = ""
    CREEM_WEBHOOK_ID: str = ""
    # 支付完成后跳转回会员中心（老板指定的 Return URL）。
    CREEM_SUCCESS_URL: str = "https://thevettedroom.com/dashboard"
    CREEM_WEBHOOK_URL: str = "https://thevettedroom.com/api/v1/billing/webhook"
    CREEM_WEBHOOK_EVENTS: str = "checkout.completed,refund.created"
    # 留空 = 按 API Key 前缀自动选择 test / live 网关。
    CREEM_API_BASE: str = ""
    # 联调兜底：secret 为空时是否放行未签名事件。仅 test key 生效，且放行后
    # 只登记事件、绝不记账/发凭证（防止伪造付款）。生产必须保持 false。
    CREEM_ALLOW_UNSIGNED_WEBHOOKS: bool = False
    # 演示开关：空 = 关闭（默认）；"A8"/"A9" = 支付成功自动发放该层级凭证。
    # 仅 creem_test_ 测试密钥下允许启用；live key 下强制失效，避免「付费买 A8」上线。
    CREEM_GRANT_TIER_ON_PAYMENT: str = ""

    # ---------------- Paddle Billing（当前支付通道）----------------
    # Paddle 的 API Key **没有**可区分 sandbox / live 的前缀，环境必须显式声明。
    # 留空 / sandbox = 沙箱（fail-safe）；production/prod/live = 正式环境。
    PADDLE_ENVIRONMENT: str = "sandbox"
    # Paddle > Developer Tools > Authentication 生成的 server API key。
    PADDLE_API_KEY: str = ""
    # 唯一允许售卖的 **Founding（$299）** Price ID（pri_...）。
    # 接口不接受任何前端定价参数；满 100 人后服务端改选 STANDARD 价格。
    PADDLE_PRICE_ID: str = ""
    # 满 FOUNDING_MEMBER_LIMIT 后售卖的 Standard（$999）Price ID（pri_...）。
    # 留空 = 到点 fail-closed（503 pricing_not_configured），绝不静默按旧价收款。
    PADDLE_STANDARD_PRICE_ID: str = ""
    # 由 scripts/register_paddle_webhook.py 调 POST /notification-settings 注册后
    # 自动写回 .env（字段 endpoint_secret_key，只在创建时返回一次）。
    PADDLE_WEBHOOK_SECRET: str = ""
    PADDLE_NOTIFICATION_SETTING_ID: str = ""
    PADDLE_WEBHOOK_URL: str = "https://thevettedroom.com/api/v1/billing/webhook"
    PADDLE_WEBHOOK_EVENTS: str = (
        "transaction.completed,transaction.paid,transaction.payment_failed,"
        "transaction.canceled,adjustment.created,adjustment.updated"
    )
    # 留空 = 按 PADDLE_ENVIRONMENT 自动选 https://sandbox-api.paddle.com / api.paddle.com。
    PADDLE_API_BASE: str = ""
    # Paddle-Signature 的 ts 容差（秒）。官方 SDK 默认 5 秒；时钟不同步请先 NTP，
    # 不要盲目调大，否则削弱重放防护。设为 -1 可关闭（仅限本地调试）。
    PADDLE_WEBHOOK_TOLERANCE_S: int = 5
    # 前端 Paddle.js 的 client-side token（可公开，但绝不是 API Key）。
    # Paddle 的 checkout.url 只是「已批准域名 + ?_ptxn=txn_...」支付链接，
    # 页面上必须跑 Paddle.js 才会真的弹出收银台；裸跳转只会落回那个页面。
    # 格式：^(test|live)_[A-Za-z0-9]{27}$，sandbox 用 test_，Live 用 live_。
    PADDLE_CLIENT_SIDE_TOKEN: str = ""
    # overlay = 默认；Paddle.Checkout.open({transactionId, settings:{displayMode:"overlay"}})
    # redirect = 遗留兼容（只跳支付链接，不会弹收银台，仅排障时用）。
    PADDLE_CHECKOUT_MODE: str = "overlay"  # overlay | redirect
    PADDLE_SUCCESS_URL: str = "https://thevettedroom.com/dashboard"

    # ---------------- Dodo Payments（并行测试通道，独立于 Paddle Live）----------------
    # Dodo 的 API Key 带环境前缀：dodo_test_ 只能打 test 主机，dodo_live_ 只能打
    # live 主机；客户端会做交叉校验，避免拿到不透明的 401。
    # 本地急停开关，默认开。真正的启用判据是「3 个参数齐全」
    # (API Key + Product ID + Webhook Secret)，见 is_dodo_configured()。
    # 只需设 false 即可在不删密钥的情况下立刻关闭整条通道。
    DODO_ENABLED: bool = True
    # test_mode / live_mode（SDK 命名），也接受 test / live / production。
    # 未知值一律按 test 处理（fail-safe）。
    DODO_ENVIRONMENT: str = "test_mode"
    # Developer -> API Keys。测试环境为 dodo_test_ 前缀。
    DODO_API_KEY: str = ""
    # Products 里的 **Founding（$299）** Product ID（pdt_...）。
    # 唯一允许售卖的 Founding 商品；前端无法篡改金额。
    DODO_PRODUCT_ID: str = ""
    # 满 FOUNDING_MEMBER_LIMIT 后售卖的 Standard（$999）Product ID（pdt_...）。
    # 留空 = 到点 fail-closed（503 pricing_not_configured）。
    DODO_STANDARD_PRODUCT_ID: str = ""
    # Developer -> Webhooks -> 端点 Overview 里的 signing secret（whsec_...）。
    # 每个端点独立密钥；务必复制当前启用端点的那一个。
    DODO_WEBHOOK_SECRET: str = ""
    # 在 Dodo 后台 Add Endpoint 时填的接收地址。
    DODO_WEBHOOK_URL: str = "https://thevettedroom.com/api/v1/dodo/webhook"
    # 官方事件目录中的一次性付款 / 退款 / 争议事件。
    DODO_WEBHOOK_EVENTS: str = (
        "payment.succeeded,payment.failed,payment.processing,"
        "payment.cancelled,refund.succeeded,refund.failed,"
        "dispute.opened,dispute.lost"
    )
    # 留空 = 按 DODO_ENVIRONMENT 自动选 test / live 网关。
    DODO_API_BASE: str = ""
    # Standard Webhooks 允许 5 分钟时间差（防重放）。设为 -1 可关闭，仅本地调试。
    DODO_WEBHOOK_TOLERANCE_S: int = 300
    # Dodo 的 checkout_url 是真正的托管收银台，付款后由 Dodo 带回此地址。
    DODO_RETURN_URL: str = "https://thevettedroom.com/dashboard"

    # ---------------- 主收银台路由 / 名册门禁 ----------------
    # auto | paddle | dodo。
    # auto（默认）：只有 Dodo 的 4 个 **Live** 凭据全部齐备且一致时，
    # /billing 的主结账按钮才切到 Dodo；否则保持 Paddle Live。
    # 这是刻意 fail-closed：补丁部署时若服务器仍注入 dodo_test_ 测试 Key，
    # 绝不能把真实客户导向 Dodo 测试主机（那样一分钱真钱都收不到）。
    # 显式 paddle 是一键回滚；显式 dodo 在没有 Live 凭据时同样被拒绝。
    CHECKOUT_PROVIDER: str = "auto"
    # 名册访问 = 已付费 OR 已验证（默认）。设 true 变成严格付费墙，
    # 连「已验证但未付费」的内测/邀请码会员也会被挡在门外。
    DIRECTORY_STRICT_PAID_ONLY: bool = False
    # 定价阶梯：前 N 个 **实际付款** 的用户按 Founding（$299）计价。
    # 计数口径是 payment_orders 中 status='paid' 的 distinct user_id，
    # 不用 pending 订单，避免「建了收银台未付款」占用名额。
    FOUNDING_MEMBER_LIMIT: int = 100

    # ---------------- 防刷与限流 ----------------
    RATE_LIMIT_ENABLED: bool = True
    # 仅在确认 nginx 会覆盖 X-Forwarded-For 时开启；直连暴露时开启会被伪造 IP 绕过。
    RATE_LIMIT_TRUST_PROXY: bool = False
    RATE_LIMIT_TRUSTED_PROXY_DEPTH: int = 1
    # 单个请求体上限（1 MB），挡住慢速大 body 灌入。
    RATE_LIMIT_MAX_BODY_BYTES: int = 1_048_576
    # 单个请求处理上限（秒），超时返回 504，防止慢请求占满连接池。
    RATE_LIMIT_REQUEST_TIMEOUT_S: float = 30.0

    # ---------------- 监控告警 ----------------
    # 留空 = 不外推。支持 generic JSON / slack / wecom 三种格式。
    ALERT_WEBHOOK_URL: str = ""
    ALERT_WEBHOOK_FORMAT: str = "generic"  # generic | slack | wecom
    ALERT_MIN_LEVEL: str = "ERROR"
    # 相同异常在窗口内只推一次，避免故障期间告警风暴。
    ALERT_DEDUP_WINDOW_S: int = 300
    # 可选邮件通道（标准库 smtplib，无新增依赖）；全部留空即关闭。
    ALERT_SMTP_HOST: str = ""
    ALERT_SMTP_PORT: int = 587
    ALERT_SMTP_USER: str = ""
    ALERT_SMTP_PASSWORD: str = ""
    ALERT_SMTP_USE_TLS: bool = True
    ALERT_EMAIL_FROM: str = ""
    ALERT_EMAIL_TO: str = ""

    # ---------------- 合规与数据擦除 ----------------
    DATA_ERASURE_ENABLED: bool = True
    # 接口必须带 confirm=ERASE，避免误删。
    DATA_ERASURE_REQUIRE_CONFIRM: bool = True
    # GDPR 同意记录版本：升级文案后改版本号即可让所有用户重新选择。
    COOKIE_CONSENT_VERSION: int = 1

    model_config = SettingsConfigDict(
        env_file=str(ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()

_PRODUCTION_NAMES = frozenset({"production", "prod", "live"})


def is_production() -> bool:
    """是否生产环境。双判据，任一命中即为生产（fail-closed）。

    1. ``ENVIRONMENT`` 显式写成 production / prod / live；
    2. ``PADDLE_ENVIRONMENT`` 显式写成 production / prod / live。

    与 Creem 不同，Paddle 的 API Key **没有** ``creem_test_`` / ``creem_live_``
    这种可推断环境的前缀。切换到 Paddle 并清掉 Creem 变量之后，若仍依赖密钥
    前缀，这道硬闸门就会静默失效。因此两个来源都必须显式声明；任何一个写
    成 production，Mock 后门立即全关。
    """
    if (settings.ENVIRONMENT or "").strip().lower() in _PRODUCTION_NAMES:
        return True
    return (settings.PADDLE_ENVIRONMENT or "").strip().lower() in _PRODUCTION_NAMES


def mock_channel_enabled() -> bool:
    """Mock 演示通道是否整体可用：仅非生产 + 至少一个开关打开。"""
    if is_production():
        return False
    return bool(settings.ENABLE_MOCK_DEMO or settings.ALLOW_MOCK)


def mock_force_allowed() -> bool:
    """?force=1 后门是否可用：仅非生产 + ALLOW_MOCK=true。"""
    if is_production():
        return False
    return bool(settings.ALLOW_MOCK)


def plain_mock_issue_allowed() -> bool:
    """不带 force 的 /demo/issue-a8：仅非生产 + ENABLE_MOCK_DEMO=true。"""
    if is_production():
        return False
    return bool(settings.ENABLE_MOCK_DEMO)
