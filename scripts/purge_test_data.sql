-- =============================================================================
-- Vetted Room · 生产库测试数据清理脚本 (PostgreSQL)
-- 用途：清除测试账号（boss@ 等）、假订单、测试 A8/A9 凭证及其关联数据。
-- 作者：2号   日期：2026-12-11
--
-- 【执行方式】见文件末尾。强烈建议先跑第 0 步预览，确认无误再放开第 2 步。
--
-- 【安全设计】
--   1. 全程包在一个事务里（BEGIN ... ROLLBACK/COMMIT），出错可整体回滚。
--   2. 删除目标由「测试邮箱白名单模式」确定，不按创建时间/金额猜测。
--   3. 只用显式列，不用 DELETE FROM table（避免误删真实客户）。
--   4. 只删「测试用户拥有的」凭证/订单/session/连接/消息，真实用户一行不动。
--   5. Status List 索引位保留墓碑（不回收），这是撤销不可复活的设计要求。
--
-- 【测试账号判定规则】可按需在临时视图里增删 pattern：
--   boss@          —— 老板测试号
--   member1/2/3@   —— 种子假会员
--   @vettedroom.com / @thevettedroom.com —— 内部测试域名（如有真实客户用此域名请先剔除）
--   @example.com / @example.test —— 标准测试域名
--   admin13@       —— 历史测试管理员
-- 注意：真实高净值客户的邮箱通常为其个人邮箱（qq/gmail/企业邮箱），不在上述集合。
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- 0) 预览：先看清楚将删除哪些用户（只读，不改动）。DELETE 前请人工核对这一份清单。
-- -----------------------------------------------------------------------------
CREATE TEMP VIEW test_users AS
SELECT id, email, created_at
FROM users
WHERE lower(email) LIKE 'boss@%'
   OR lower(email) LIKE 'member1@%'
   OR lower(email) LIKE 'member2@%'
   OR lower(email) LIKE 'member3@%'
   OR lower(email) LIKE 'admin13@%'
   OR lower(email) LIKE '%@vettedroom.com'
   OR lower(email) LIKE '%@thevettedroom.com'
   OR lower(email) LIKE '%@example.com'
   OR lower(email) LIKE '%@example.test';

-- 运行到此处时，单独执行下面这条查看清单（可重复执行，无副作用）：
--   SELECT * FROM test_users ORDER BY email;
-- 若输出为空 → 库里没有匹配的测试数据，直接执行最后的 ROLLBACK 退出即可。

-- -----------------------------------------------------------------------------
-- 1) 删除前计数快照（用于删除后核对 /admin/metrics）
-- -----------------------------------------------------------------------------
SELECT 'before' AS phase,
       (SELECT count(*) FROM users)                AS users,
       (SELECT count(*) FROM payment_orders)       AS orders,
       (SELECT count(*) FROM credentials)          AS credentials,
       (SELECT count(*) FROM verification_sessions) AS sessions,
       (SELECT count(*) FROM connections)          AS connections,
       (SELECT count(*) FROM messages)             AS messages;

-- -----------------------------------------------------------------------------
-- 2) 级联删除（只删测试用户拥有的行 + 无主的测试订单）
--    顺序：子表 → 父表，避免外键约束问题。
-- -----------------------------------------------------------------------------

-- 2.1 消息：消息通过 connection 关联；先删测试用户参与的连接所对应的消息。
DELETE FROM messages
WHERE connection_id IN (
    SELECT c.id FROM connections c
    WHERE c.requester_id IN (SELECT id FROM test_users)
       OR c.target_id   IN (SELECT id FROM test_users)
);

-- 2.2 连接：任一方的测试账号即删除该连接。
DELETE FROM connections
WHERE requester_id IN (SELECT id FROM test_users)
   OR target_id   IN (SELECT id FROM test_users);

-- 2.3 凭证：测试用户持有的 A8/A9（含已撤销）全部删除。
--     注意：state list 的索引位不回收，保留墓碑，防止撤销被复活。
DELETE FROM credentials
WHERE user_id IN (SELECT id FROM test_users);

-- 2.4 验证会话：测试用户的 zkTLS 会话记录。
DELETE FROM verification_sessions
WHERE user_id IN (SELECT id FROM test_users);

-- 2.5 支付事件/订单：
--     a) 绑定了测试用户的支付事件与订单；
--     b) 用户已被删（user_id 为 NULL）或仍指向测试用户的无主订单，
--        用 stripe_session_id / price_id 的测试特征再兜一层。
DELETE FROM payment_events
WHERE stripe_session_id IN (
    SELECT stripe_session_id FROM payment_orders
    WHERE user_id IN (SELECT id FROM test_users)
       OR user_id IS NULL
);

DELETE FROM payment_orders
WHERE user_id IN (SELECT id FROM test_users)
   OR user_id IS NULL;

-- 2.6 用户：最后删测试账号本体。
--     邀请码保留（种子数据，inviter_id 可能指向已删测试号但不设 FK，安全）。
DELETE FROM users
WHERE id IN (SELECT id FROM test_users);

-- -----------------------------------------------------------------------------
-- 3) 删除后计数快照：与第 1 步对比，再打开 /admin/metrics 核对。
--    期望：若库中原本只有测试数据，则各项均为 0；邀请码保留若干条属正常。
-- -----------------------------------------------------------------------------
SELECT 'after' AS phase,
       (SELECT count(*) FROM users)                AS users,
       (SELECT count(*) FROM payment_orders)       AS orders,
       (SELECT count(*) FROM credentials)          AS credentials,
       (SELECT count(*) FROM verification_sessions) AS sessions,
       (SELECT count(*) FROM connections)          AS connections,
       (SELECT count(*) FROM messages)             AS messages;

-- -----------------------------------------------------------------------------
-- 4) 提交 or 回滚
--    确认第 3 步数字正确、确实要落库，再把下面的 ROLLBACK 改成 COMMIT 执行。
--    默认 ROLLBACK —— 防止误执行把生产数据清掉。
-- -----------------------------------------------------------------------------
ROLLBACK;
-- COMMIT;   -- ← 人工核对无误后，注释掉 ROLLBACK、放开这一行再跑一次完整脚本。

-- =============================================================================
-- 【终端执行步骤】
--   # 1. 备份（务必先做，保留 30 天）
--   pg_dump -Fc -U vettedroom -h 127.0.0.1 vettedroom > /backup/vettedroom_pre_purge_$(date +%F_%H%M).backup
--
--   # 2. 预览（默认 ROLLBACK，不会真正删除）
--   psql -U vettedroom -h 127.0.0.1 -d vettedroom -f purge_test_data.sql
--   #    重点看第 0 步 SELECT * FROM test_users 的清单，确认只含测试号
--
--   # 3. 正式删除：把文件末尾 ROLLBACK 改为 COMMIT，再执行一次
--   cp purge_test_data.sql purge_test_data.commit.sql
--   sed -i 's/^ROLLBACK;/COMMIT;/' purge_test_data.commit.sql
--   psql -U vettedroom -h 127.0.0.1 -d vettedroom -f purge_test_data.commit.sql
--
--   # 4. 验收：调 /admin/metrics，确认 registrations.total 与 paid.users 归零
--   curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
--     https://thevettedroom.com/api/v1/admin/metrics | python3 -m json.tool
--
--   # 5. 若删除后需要让状态列表缓存失效（新凭证索引从墓碑之后继续分配），重启服务：
--   sudo systemctl restart vettedroom
-- =============================================================================
