---
description: 项目全局上下文与产品约束
alwaysApply: true
enabled: true
---

# PROJECT_CONTEXT — The Vetted Room

## 产品定位
验证制圈层准入 + 最高默认隐私 + 线下与受控场景价值交付。对外不说“炫富”，对内不做“晒资产”。核心交付：一个别人伪造不了、但用户不用暴露具体资产的身份信号。

## 层级体系
- A8 = 净资产 ≥ 1000 万人民币
- A9 = 净资产 ≥ 1 亿人民币
- 口径固定为 net_worth（总资产扣除全部负债）
- 凭证的 vct 为字符串 URI；tier 与 tier_scope 作为顶层 claims 区分（tier_scope 固定 net_worth）

## 验证数据源（第一版）
zkMe zkOBS API，zkTLS 路径，只做阈值证明。原始资产数据不进入 Vetted Room 服务端。

## 连接原则
- 请求-批准制，不做公开消息入口
- 会员目录只显示 tier + short_bio，不显示资产数据、不排序财富
- 连接关系不可被外部枚举
- 拒绝不对请求方暴露

## 隐私纪律（不可妥协）
- 服务端不存储、不日志化、不回显任何原始资产数据
- 临时材料校验后即时销毁
- 凭证不携带具体金额、账户信息、数据源原始明细
