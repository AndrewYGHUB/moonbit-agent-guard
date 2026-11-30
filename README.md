# moonbit-agent-guard (v0.2.0)

[![CI](https://github.com/AndrewYGHUB/moonbit-agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AndrewYGHUB/moonbit-agent-guard/actions/workflows/ci.yml)

**可组合 AI Agent 工具调用契约编译与认证执行租约内核**  
*Composable Transactional Tool-Call Contract Compiler, Cryptographically Bound Approval Lease Protocol, Causal State Machine, and Dual-Track Breaker in Pure MoonBit.*

Licensed under **Apache-2.0** · Package `andrewyghub/agent_guard` (`0.2.0`)

---

## 1. 架构定位：在生态基座之上补齐 L4 事务化安全闭环

`moonbit-agent-guard v0.2.0` 不重复实现基础资源匹配、无状态 RBAC 或通用重试熔断，而是在 `moon.mod` 中直接组合三大纯 MoonBit Apache-2.0 生态库作为 L1–L3 基座，在其上构建 L4 确定性事务安全内核：

- **L1 资源规则、调用与字节预算**：直接复用 [`yadidyc/moonpod@0.2.0`](https://mooncakes.io/docs/yadidyc/moonpod)（`@moonpod.Policy` / `@moonpod.Session` / `approve` / `reject`）。
- **L2 审批主体 RBAC/ABAC 鉴权**：直接复用 [`eisem/moon_policy@0.1.0`](https://mooncakes.io/docs/eisem/moon_policy)（`@moon_policy.Policy::authorize` 校验审批人角色与资源权限）。
- **L3 下游瞬时故障弹性熔断**：直接复用 [`liying-han/moonresilience@0.2.0`](https://mooncakes.io/docs/liying-han/moonresilience)（`@moonresilience.CircuitBreaker` 仅处理外部接口超时/瞬时报错并按虚拟时钟半开恢复）。
- **L4 事务化契约与执行租约内核（本仓库核心增量）**：
  1. **规范化契约编译器**（`canonical.mbt` + `contract.mbt`）：多轮百分号路径解码折叠、词法级命令防注入、结构化跨字段条件不变式（如 `IntRange(1, 20)` 配合 `prod_replicas_cap` 与 `prod_requires_change_ticket`），并将合法调用确定性投影为 `@moonpod.Operation`。
  2. **跨步因果前置状态机**（`guard.mbt`）：如强制要求 `deploy.apply` 必须持有会话内同一 `artifact_sha` 的 `deploy.dry_run` 成功证据（`VerifiedEvidence`），缺失则返回 `BlockedByPrerequisite`（账本记 `PrerequisiteMissing`）。
  3. **防 TOCTOU 密码学绑定审批与线性租约**（`sha256.mbt` + `lease.mbt`）：纯 MoonBit FIPS 180-4 SHA-256 锁定参数摘要；审批环节强制职责分离（SoD 禁自批，返回 `ApprovalRejectedBySoD`）+ `@moon_policy` 角色鉴权（无权返回 `ApprovalDeniedByMoonPolicy`）+ M-of-N 多签，集齐后同步推进 `@moonpod.approve` 并签发带 TTL 的一次性 `ExecutionLease`；执行点重算实参摘要核销，阻断 1 字节参数调包（`TamperedPayloadHalted`）与二次重放（`LeaseReplayBlocked`）。
  4. **安全/故障双轨分流与哈希链审计**（`guard.mbt` + `ledger.mbt`）：瞬时故障在熔断窗口返回 `BlockedByTransientBreaker`（账本记 `TransientCircuitBlocked`）；安全违规累加风险分触发低危工具动态升格审批（`DynamicEscalation`），越限后不可自动半开永久隔离（`SecurityQuarantined`，提交与执行返回 `BlockedByQuarantine`，审批既有票据则强制取消票据、释放 `@moonpod` 预留字节并返回 `TicketCancelled`）并输出逆序 Saga 补偿计划；所有状态迁移写入 SHA-256 前驱哈希链支持离线防篡改验真。

---

## 2. 四层组合架构图

```mermaid
flowchart TD
    A["Agent 工具调用请求 (CallRequest + now_ms)"] --> B["L4 规范化与契约编译器 (canonical.mbt + contract.mbt)"]
    B -->|路径穿越 / 词法注入 / 跨字段违约| S["安全风险账本 + SHA-256 哈希链审计 (DynamicEscalation / SecurityQuarantined)"]
    B -->|通过 + canonical_digest| C["L4 因果前置证据校验 + 安全隔离 / 瞬时熔断闸门"]
    C -->|缺前置证据 / 已隔离| S
    C -->|瞬时熔断 Open| R["委托 L3 @moonresilience 返回 BlockedByTransientBreaker"]
    C -->|闸门放行| D["投影 @moonpod.Operation -> L1 @moonpod.Session::authorize"]
    D -->|Deny| S
    D -->|Allow 且未动态升格| L["签发一次性 ExecutionLease"]
    D -->|ApprovalRequired 或动态升格| P["签发 SHA-256 绑定 ApprovalTicket"]
    P --> Q["M-of-N 审批: SoD 防自批 + L2 @moon_policy RBAC"]
    Q -->|集齐法定人数| M["同步 moonpod.approve -> 签发一次性 ExecutionLease"]
    L --> E["执行点验真: 重算实参 SHA-256 + TTL + Nonce 防重放"]
    M --> E
    E -->|参数调包 / 过期 / 重放| S
    E -->|核销租约执行| F["回写结果: 成功记因果证据与 Saga 补偿栈 / 瞬时失败交 @moonresilience"]
```

---

## 3. 同一场景 6 步对抗总结（`deploy.dry_run -> deploy.apply`）

仓库内置同一生产配置发布场景的完整对比（详见 [`docs/ECOSYSTEM_COMPARISON.md`](docs/ECOSYSTEM_COMPARISON.md) 与可执行示例 `cmd/main/main.mbt`）：

| 步骤 | 对抗输入 / 动作 | 单用生态基座盲区 | 组合 `moonbit-agent-guard` 结果 |
|---|---|---|---|
| ① 编码路径与跨字段违约 | `env="prod", replicas=20, config_path="/workspace/%252e%252e/etc/shadow", change_ticket=""` | 缺少多层 `%252e%252e` 解码，且 `IntRange(1, 20)` 无法表达 `prod_replicas_cap`（`replicas <= 8`）与 `prod_requires_change_ticket` | 返回 `BlockedByContract`，累加安全风险分并记入哈希链事件 `ContractRejected` |
| ② 跳过预检直接发布 | 直接提交合法参数的 `deploy.apply(artifact_sha="sha256:9f86")` | 单次参数和资源规则合法即放行或进普通审批，不知未跑 `dry_run` | 返回 `BlockedByPrerequisite`（账本记 `PrerequisiteMissing`，缺同摘要 `dry_run` 证据） |
| ③ 预检取证 + 多签审批 | 先跑 `dry_run`；再测发起人自批、`intern_bob` 越权批、`sre_alice`+`sec_carol` 双签 | `moonpod` 仅整数 `request_id`，无审批人身份、SoD 与 M-of-N | 自批返回 `ApprovalRejectedBySoD`，越权返回 `ApprovalDeniedByMoonPolicy`；双签通过后同步 `moonpod.approve` 返回 `LeaseIssued` |
| ④ TOCTOU 调包与重放 | 持有效租约将 `replicas` 改为 `40` 提交；核销后再重放同一租约 | 已批准 `request_id` 缺少载荷摘要校验与一次性核销状态 | 重算 SHA-256 不符阻断为 `TamperedPayloadHalted`；重放阻断为 `LeaseReplayBlocked` |
| ⑤ 瞬时超时 vs 安全探测 | 下游超时 2 次（`+2000ms` 恢复）；随后连续触发注入与调包探测 | `moonresilience` 不区分故障与攻击，窗口期后会自动半开 | 瞬时超时经 `@moonresilience` 返回 `BlockedByTransientBreaker` 并半开恢复；安全探测先动态升格审批，后锁死 `SecurityQuarantined`（提交与执行返回 `BlockedByQuarantine`，审批既有票据则强制取消票据、释放 `@moonpod` 预留字节并返回 `TicketCancelled`，`+3600s` 不恢复）并产出逆序 Saga 补偿 |
| ⑥ 审计账本篡改验真 | 修改第 3 条审计记录的 `detail` 字段后调用 `verify_ledger_chain` | 普通审计数组无密码学前驱指针，中间篡改无法自证 | 精准返回 `HashChainBroken(3, ...)` |

更多与 `moonpod`、`moon_policy`、`moonresilience`、`moonpermit`、`promptgate`、`moongate` 的详细边界对照，请参阅 [`docs/ECOSYSTEM_COMPARISON.md`](docs/ECOSYSTEM_COMPARISON.md)。

---

## 4. 仓库目录结构

```text
moonbit-agent-guard/
├── .github/workflows/ci.yml      # GitHub Actions 全目标 check / test / demo CLI 工作流
├── cmd/main/
│   ├── moon.pkg                  # 可执行 Demo 包配置
│   └── main.mbt                  # 同场景 6 步对抗输出 CLI
├── docs/
│   └── ECOSYSTEM_COMPARISON.md   # 生态库复用边界与同场景逐帧对照说明
├── moon.mod                      # 模块清单 (andrewyghub/agent_guard@0.2.0)
├── moon.pkg                      # 根包依赖配置
├── sha256.mbt                    # 纯 MoonBit FIPS 180-4 SHA-256 实现
├── canonical.mbt                 # 路径多层解码折叠、词法防注入与规范化编码
├── contract.mbt                 # 结构化契约、跨字段不变式与 @moonpod 投影
├── lease.mbt                     # ApprovalTicket 与线性一次性 ExecutionLease
├── ledger.mbt                    # SHA-256 前驱哈希链审计账本与离线验真
├── guard.mbt                     # GuardEngine 四层协调与双轨熔断状态机
├── guard_test.mbt                # 21 组全链路与对抗边界 MoonBit 单元测试套件
├── package_release.py            # 白名单确定性打包与脱仓校验脚本
├── LICENSE                       # Apache-2.0
└── README.md
```

---

## 5. 快速开始与验证命令

在已安装 MoonBit 官方工具链的环境中，可通过以下命令拉取生态依赖、执行全目标类型检查、运行 21 组单元测试及同场景对照 CLI：

```bash
moon update
moon check --target all --deny-warn
moon test --target all --deny-warn
moon run cmd/main
```

构建确定性白名单发布归档并运行解压自检：

```bash
python3 package_release.py --self-test
```

（若本机已安装 `moon` 工具链，可附加 `--run-moon` 参数在解压后的隔离目录中同步运行 `moon check` 与 `moon test`。）
