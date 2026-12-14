---
description: 数据模型与存储禁令
alwaysApply: true
enabled: true
---

# DATA_MODEL

## verification_sessions

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| id | UUID | PK | |
| user_id | UUID | FK → users.id | |
| target_tier | VARCHAR(10) | CHECK IN ('A8','A9') | |
| data_source | TEXT | CHECK IN ('zktls_zkme') | 第一版只允许 zkMe |
| zkme_account | TEXT | | 传给 zkMe 的 account 字段，与 SDK 初始化时一致 |
| result | TEXT | CHECK IN ('pending','passed','failed') | |
| proof_hash | TEXT | NULLABLE | zkMe 返回的证明引用，如有 |
| concluded_at | TIMESTAMPTZ | NULLABLE | |

## 回调字段落库映射
- 回调请求体中的 `tier_conclusion`（enum `["A8","A9"]`）落库时映射到 `verification_sessions.target_tier`，不单独新增 `tier_conclusion` 列。

## zkMe 响应字段映射
zkMe 查询接口（POST https://agw.zk.me/zkseradmin/openapi/queryKycInfoByAddressForPoa）的请求体字段：mchNo、apiKey、programNo、account、chainId。
响应字段：poaiStatus、poaiCompletedTimeUnix、ssiAddress、zkmeId。
你的系统只做一件事：读取 `poaiStatus` 并将 `poaiStatus == "PoAI Passed"` 映射为 `result = "passed"`，其余状态映射为 `"failed"` 或 `"pending"`。绝对禁止存储 `poaiStatus` 原始字符串，必须且只能存储映射后的 `result` 枚举值（passed/failed/pending）。

## users

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| id | UUID | PK | |
| email | VARCHAR(255) | UNIQUE, NOT NULL | 基础身份信息 |
| display_name | VARCHAR(100) | NULL | 基础身份信息 |
| password_placeholder | VARCHAR(255) | NOT NULL | 阶段2临时明文占位字段，禁止用于真实鉴权；后续重构为哈希 |
| invite_code_id | UUID | FK → invite_codes.id, NOT NULL | 注册所用邀请码 |
| passkey_credential_id | BYTEA | NULL | WebAuthn 凭证 ID（raw bytes） |
| passkey_public_key | BYTEA | NULL | WebAuthn 公钥（COSE 编码） |
| passkey_sign_count | INTEGER | NOT NULL, DEFAULT 0 | 防克隆计数器 |
| holder_public_jwk | TEXT | NULL | 前端生成的 ES256 公钥 JWK；用于凭证 cnf |
| holder_private_key_enc | TEXT | NULL | 阶段 5 遗留字段；阶段 6 起私钥不出浏览器，该列不再写入 |
| short_bio | VARCHAR(200) | NULL | 会员目录展示用简介，不含任何资产信息 |
| created_at | TIMESTAMPTZ | NOT NULL | |
| updated_at | TIMESTAMPTZ | NOT NULL | |

## connections

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| id | UUID | PK | |
| requester_id | UUID | FK → users.id, NOT NULL | 发起方 |
| target_id | UUID | FK → users.id, NOT NULL | 被请求方 |
| status | VARCHAR(16) | NOT NULL, DEFAULT 'pending', CHECK IN ('pending','approved','closed') | **禁止出现 declined** |
| created_at | TIMESTAMPTZ | NOT NULL | |
| resolved_at | TIMESTAMPTZ | NULL | 处理时间 |

约束与索引：`CHECK (requester_id <> target_id)`；`INDEX (target_id, status)`；`INDEX (requester_id, status)`。
红线：decline 一律写 `closed`，库内不存在"被拒绝"这一可枚举状态。

## invite_codes

| 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|
| id | UUID | PK | |
| code | VARCHAR(64) | UNIQUE, NOT NULL | 邀请码字符串 |
| inviter_id | UUID | NOT NULL | 邀请人 ID；不设 FK（邀请人可能是种子数据） |
| max_uses | INTEGER | NOT NULL, DEFAULT 1 | 最大使用次数 |
| used_count | INTEGER | NOT NULL, DEFAULT 0 | 已使用次数 |
| is_active | BOOLEAN | NOT NULL, DEFAULT true | 是否启用 |
| expires_at | TIMESTAMPTZ | NULL | 过期时间；NULL 表示永不过期 |
| created_at | TIMESTAMPTZ | NOT NULL | |

## 禁止存储（红线）
- 任何原始银行/券商/账户明细字段
- 除为了计算 `result` 而必须在内存中临时读取的字段外，禁止以任何形式（包括数据库、日志）持久化 zkMe 响应中的任何原始字段。
- 任何形式的请求体全量 JSON
- 原始 TLS 流量、用户银行凭证
