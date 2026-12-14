---
description: API 契约与处理约束
alwaysApply: true
enabled: true
---

# API_CONTRACT

## POST /api/v1/verify/callback

### 请求体（只允许以下字段）
- session_id: string, required
- tier_conclusion: string, required, enum ["A8","A9"]
- proof_hash: string, optional

### 处理约束（红线）
- 处理函数中禁止出现 logger.info(request.body) / print(request.json()) / 任何形式的全量 payload 日志
- 禁止将请求体中除上述三个字段外的任何字段写入数据库
- 禁止在响应中回显请求体的其他字段

### 处理约束（阶段 5 追加）
- 更新 verification_sessions 后必须立即调用 issue_tier_credential 签发 SD-JWT VC，并写入 credentials 表；签发失败必须整体回滚，不产生"已通过但无凭证"状态。
- holder_jwk 取自 users.holder_public_jwk（Passkey 注册时生成的应用侧 ES256 公钥），禁止由回调入参提供。

### 响应
- 200: {"status": "success", "credential_id": "..."}
- 400: {"error": "invalid_payload"}
- 404: {"error": "session_not_found"}
- 422: {"error": "holder_key_not_configured"}
- 500: {"error": "credential_issuance_failed"}

## POST /api/v1/credential/present/verify（阶段 5）

### 请求体（只允许以下字段）
- sd_jwt: string, required（末尾带 ~ 的 SD-JWT 紧凑串）
- challenge: string, required（一次性，来自 Redis，TTL 60 秒）
- challenge_signature: string, required（KB-JWT，holder 用 cnf 私钥对 challenge 签名）

### 处理约束（红线）
- challenge 必须 Redis GETDEL 原子消费，禁止重复可用（防重放）；拿不到立即返回 invalid_challenge。
- 调用 openvc 原生 verify_credential，policy 必须设 nonce=challenge 且 require_key_binding=True。
- scope 只能返回硬编码 "net_worth"，禁止信任凭证内声明；响应禁止回显 sd_jwt / 金额 / 账户。
- 不依赖主应用登录态。

### 响应
- 200 有效: {"valid": true, "tier": "A8", "scope": "net_worth", "expires_at": "..."}
- 200 无效: {"valid": false, "reason": "..."}
- 400: {"valid": false, "reason": "invalid_payload" | "invalid_challenge" | "malformed_presentation"}

## openvc-core SD-JWT VC 签发参数约束
suite.issue() 的签名包含 claims、signing_key、disclosable、holder_jwk、vct。
status / credentialStatus / cnf 不能放入 disclosable 列表，openvc 的安全策略会拒绝选择性披露这些字段。
vct 必须是字符串 URI（openvc 强制 str，固定为 https://vettedroom.com/credentials/tier/v1），不允许传 dict；
tier 与 tier_scope 必须作为顶层 claims 声明（不在 vct 内），tier_scope 硬编码为 "net_worth"，不允许被外部参数覆盖。

## 验签页面
验签页面不依赖主应用登录态，只依赖凭证本身和状态列表做独立验证。

## 登录态（阶段 6）
- 采用 Redis 白名单 Bearer token（`Authorization: Bearer <token>`），不手写 JWT。
- 签发点：`POST /api/v1/auth/passkey/enroll` 与 `POST /api/v1/auth/passkey/authenticate`。
- TTL 30 分钟；Redis key 存 token 的 sha256，不存明文。
- 需要登录态的接口：`/api/v1/members`、`/api/v1/connection/*`。凭证验签接口不需要。

## POST /api/v1/user/register（阶段 6 变更）
响应新增两个字段（原有 user_id / email 不变）：
- enrollment_token: string（一次性 Passkey 绑定凭据）
- enrollment_expires_in: int（秒，默认 600）

enrollment_token 与用户创建**同事务**签发：Redis 写失败则整体回滚，不产生"有用户但无法绑定 Passkey"的状态。

## Passkey 接口（阶段 6）
- `POST /api/v1/auth/passkey/enroll/options`：body `{enrollment_token}`；只读校验 token，返回 `{status, options, expires_in}` 并把 challenge 存 Redis（TTL 60s）。
- `POST /api/v1/auth/passkey/enroll`：body `{enrollment_token, credential, holder_public_jwk}`；返回 `{status, user_id, session_token, expires_in}`。
  - WebAuthn 先验、token 后消费（验签失败不消耗 token，允许重试）；
  - token 与 challenge 必须指向同一用户，否则 400 `enrollment_token_mismatch`；
  - `holder_public_jwk` 必须为 EC/P-256 且**不得包含 `d`**，否则 400。
- `POST /api/v1/auth/passkey/authenticate/options`：body `{email}`；不做用户枚举，未知邮箱同样返回结构合法的空 allow_credentials。
- `POST /api/v1/auth/passkey/authenticate`：body `{credential}`；成功后签发 session，并写入 `vp:challenge:*` 供出示验签。

## 会员目录（阶段 6）
`GET /api/v1/members`（需登录态）→ `{"members":[{"id","tier","short_bio"}]}`
- tier 实时取自该用户**最新一张未过期** credentials 记录，不冗余到 users；
- 无有效凭证的用户不出现在目录；
- 严禁返回金额、账户、邮箱等字段，不按财富排序。

## 连接接口（阶段 6，全部需登录态）
- `POST /api/v1/connection/request`：body `{target_id}`；201；禁止自我请求（400 `cannot_request_self`）；同对用户并存 pending 返回 409 `request_already_pending`。
- `GET /api/v1/connection/requests?direction=incoming|outgoing`：incoming 返回我收到的 pending；outgoing 返回我发起的（含最终状态）。
- `GET /api/v1/connection/requests/{id}`：仅当事双方可见，非当事方 404。
- `POST /api/v1/connection/requests/{id}/approve`：仅 target，且只能处理 pending。
- `POST /api/v1/connection/requests/{id}/decline`：仅 target；**库内写 closed，响应也只返回 closed，禁止出现 declined**。

## POST /api/v1/credential/present/challenge（阶段 6）
无 body，无需登录态 → `{"challenge": "...", "expires_in": 60}`，供验签页面发起一次性挑战。

## 连接
POST /api/v1/connection/requests/{id}/decline 之后，请求方查询该请求状态时返回 status: "closed"，不要返回 "declined"。
