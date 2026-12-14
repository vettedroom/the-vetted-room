---
description: 验收清单，每次代码改动后必须逐项检查
alwaysApply: true
enabled: true
---

# ACCEPTANCE_CHECKLIST

## 隐私红线
- [ ] zkTLS 回调后，搜索应用日志，不出现测试用的 account 值（如 "TEST_ACCOUNT_123"）
- [ ] zkTLS 回调后，verification_sessions 表中除 session_id / tier_conclusion / proof_hash 外无其他 zkMe 字段
- [ ] 验签响应中不包含具体金额、账户号、数据源原始明细

## 凭证正确性
- [ ] 签发的 SD-JWT VC 可被 openvc 的 verify 通过
- [ ] vct 声明中 tier_scope 为 "net_worth"
- [ ] status / credentialStatus / cnf 不在 disclosures 中
- [ ] 撤销后立即验签，返回 valid: false

## 出示与挑战
- [ ] 同一 challenge 使用两次，第二次失败
- [ ] 静态截图（不含持有者私钥签名）验签失败
- [ ] 过期凭证验签失败

## 连接
- [ ] 请求方发起连接 → 目标方 decline → 请求方查询，返回 "closed" 而非 "declined"
- [ ] 未批准的连接无法读取消息
- [ ] 会员目录接口不返回具体资产金额字段
