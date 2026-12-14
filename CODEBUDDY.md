# The Vetted Room — 项目记忆

## 产品是什么
面向高资产人群的验证制私人网络。用户完成 zkTLS 资产阈值验证后，获得可被第三方验签的 SD-JWT VC 层级凭证（A8/A9），凭证只证明层级，不暴露具体资产。

## MVP 闭环（唯一要跑通的路径）
邀请码注册 → zkTLS 验证 A8/A9 阈值 → openvc-core 签发 SD-JWT VC → 用户出示（WebAuthn 挑战-响应）→ 第三方验签 → 请求-批准制连接 → 极简轮询消息。

## 技术栈
Python 3.12 + FastAPI + SQLAlchemy + PostgreSQL + Redis
openvc-core（SD-JWT VC 签发/验签 + Bitstring Status List）
zkMe zkOBS API（zkTLS 阈值证明）
WebAuthn / Passkey（持有者密钥绑定与出示）

## 明确不做（第一版）
不做公开注册 / 不做社交 feed / 不做实时聊天 / 不做多资产聚合 / 不做财富排行榜。

## 安全关键文件（改动必须先给 diff，不允许自主修改逻辑）
app/crypto/credential_issuer.py
app/crypto/status_list.py
app/auth/webauthn_verify.py
app/api/verify_callback.py

## 约束速查（完整版见 .codebuddy/rules/）
- zkTLS 回调只存 session_id / tier_conclusion / proof_hash，禁止全量 payload 进日志或数据库。
- tier_scope 必须为 "net_worth"（净资产口径），不是 "total_assets"。
- 验签页面不依赖主应用登录态。
- 连接被拒绝时，请求方看到 "closed"，看不到 "declined"。
