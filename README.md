# moonbit-agent-guard (v0.3.0)

[![CI](https://github.com/AndrewYGHUB/moonbit-agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AndrewYGHUB/moonbit-agent-guard/actions/workflows/ci.yml)

**可组合 AI Agent 工具调用契约编译、两阶段线性能力门控与真实反馈取证内核**  
*Composable Transactional AI Agent Tool-Call Contract Compiler, Capability-Mediated Two-Phase Execution Permit Kernel, Feedback-Verified Causal Proof Engine, and Dual-Track Fault/Security Breaker in Pure MoonBit.*

Licensed under **Apache-2.0** · Package `andrewyghub/agent_guard` (`0.3.0`)

---

## 1. 架构定位：在生态基座之上补齐 L4 两阶段能力门控闭环

`moonbit-agent-guard v0.3.0` 不重复实现基础资源匹配、无状态 RBAC 或通用重试熔断，而是在 `moon.mod` 中直接组合三大纯 MoonBit Apache-2.0 生态库作为 L1–L3 基座，在其上构建 L4 确定性两阶段事务安全内核：

- **L1 资源规则、调用与字节预算**：直接复用 [`yadidyc/moonpod@0.2.0`](https://mooncakes.io/docs/yadidyc/moonpod)（`@moonpod.Policy` / `@moonpod.Session` / `authorize` / `approve` / `reject`）。
- **L2 审批主体 RBAC/ABAC 鉴权**：直接复用 [`eisem/moon_policy@0.1.0`](https://mooncakes.io/docs/eisem/moon_policy)（`@moon_policy.Policy::authorize` 校验审批人角色与资源权限）。
- **L3 下游瞬时故障弹性熔断**：直接复用 [`liying-han/moonresilience@0.2.0`](https://mooncakes.io/docs/liying-han/moonresilience)（`@moonresilience.CircuitBreaker` 仅处理外部接口超时/瞬时报错并按虚拟时钟半开恢复）。
- **L4 两阶段能力门控与真实反馈取证内核（本仓库核心增量）**：
  1. **规范化前后置契约编译器**（`canonical.mbt` + `contract.mbt`）：前置执行多轮百分号路径解码折叠、词法级命令防注入与跨字段条件不变式（如 `IntRange(1, 20)` 配合 `prod_replicas_cap` 与 `prod_requires_change_ticket`），确定性投影为 `@moonpod.Operation`；同时在 `ToolContract` 中新增 `output_rules`、`postconditions : Array[PostconditionCheck]`（`OutputFieldMatchesInput`、`OutputFieldEquals`、`OutputIntWithinInputCap`）与 `evidence_mint : EvidenceMintSpec?`，由 `verify_postconditions` 校验真实工具观测载荷。
  2. **真实反馈驱动的不可伪造因果证明引擎**（`guard.mbt`）：`VerifiedEvidence` 改为包外不可构造的封装 `pub struct`（仅暴露 `proof_id()`、`tool_name()`、`anchor()`、`input_digest()`、`output_digest()`、`recorded_at_ms()` 只读方法）。仅当真实执行返回 `ToolFeedback::Observed` 且通过 `verify_postconditions` 后置验真后，内核才从真实观测字段提取锚点并绑定输入/输出双 SHA-256 动态铸造 `VerifiedEvidence`（记 `EvidenceMinted`）；后置违约返回 `CommitPostconditionFailed`（记 `PostconditionRejected`）并拒发证明，缺失有效证明的高危操作（如 `deploy.apply`）始终被拦截为 `BlockedByPrerequisite`（记 `PrerequisiteMissing`）。
  3. **两阶段线性能力门控与防 TOCTOU 密码学审批协议**（`sha256.mbt` + `lease.mbt` + `guard.mbt`）：
     - **审批与租约绑定**：强制职责分离（SoD 禁自批返回 `ApprovalRejectedBySoD`）+ `@moon_policy` 角色鉴权（无权返回 `ApprovalDeniedByMoonPolicy`）+ M-of-N 多签，集齐后同步推进 `@moonpod.approve` 并签发绑定规范化参数 SHA-256 的一次性 `ExecutionLease`。
     - **Phase A（无结果前置门控 `authorize_execution`）**：在真实工具调用发生前，核验隔离态、租约未消费状态、TTL 及规范化实参 SHA-256（阻断 `TamperedPayloadHalted` / `LeaseExpired` / `LeaseReplayBlocked` / `LeaseNotFound` / `BlockedByQuarantine`），原子核销租约并写入内核权威 `PermitSlot` 后签发包内封装的单次 `ExecutionPermit`（含只读 `VerifiedInvocation`）。
     - **托管闭环与分步宿主桥接**：同步宿主直接调用 `execute_guarded` 或一站式 `run_tool_call`，仅当 Phase A 返回 `AuthorizePermitted(permit)` 时才向真实 `executor : (VerifiedInvocation) -> ToolFeedback` 传入防御性复制的参数，拦截或挂起期间 `executor` 触发次数严格为 `0`；异步或跨语言 FFI 宿主可分步调用 `authorize_execution` 与 `commit_execution`。
     - **Phase B（后置验真与反馈结算 `commit_execution`）**：核销权威 `PermitSlot` Nonce 与 TTL（阻断 `CommitPermitReplayBlocked` / `CommitPermitExpired` / `CommitInvalidPermit` / `CommitBlockedByQuarantine`），对真实 `ToolFeedback` 执行后置验真、状态迁移与证明铸造。
  4. **双轨熔断隔离、逆序 Saga 补偿与 22 变体哈希链审计**（`guard.mbt` + `ledger.mbt`）：`ToolFeedback::TransientError` 驱动 `@moonresilience` 按虚拟时钟半开恢复（窗口期返回 `BlockedByTransientBreaker`）；前置违约、后置违约与 `ToolFeedback::SecurityFault` 累加风险分，触发低危工具动态升格审批（`DynamicEscalation`），越限后不可自动半开永久锁死 `SecurityQuarantined`（提交与 Phase A/B 执行全面阻断，审批既有票据取消返 `TicketCancelled` 并释放 `@moonpod` 预留字节）；所有阶段严格保持 `@moonresilience` 半开占槽与 `@moonpod` 配额守恒；`plan_compensations` 仅对成功提交的可逆动作按 LIFO 逆序输出补偿计划；22 个 `LedgerEventKind` 变体全部写入 SHA-256 前驱哈希链支持 `verify_audit_integrity` 离线篡改定位。

---

## 2. 四层组合与两阶段闭环架构图

```mermaid
flowchart TD
    A["Agent 工具调用请求 (caller_id, tool_name, params, now_ms)"] --> B["submit_call: 隔离检查 + 规范化契约编译 + 因果前置证明核查"]
    B -->|违约 / 缺真实前置证明 / 已隔离| X1["执行前硬拦截 (executor 0 次调用) + 风险计分 + 哈希链落账"]
    B -->|契约与前置通过| C["L3 @moonresilience::breaker_before_call + L1 @moonpod::authorize"]
    C -->|Breaker Open / Moonpod Deny| X1
    C -->|ApprovalRequired 或动态升格| D["签发 SHA-256 绑定 ApprovalTicket -> SoD + L2 @moon_policy M-of-N 多签"]
    D -->|拒绝 / 过期 / 会话隔离取消| X1
    D -->|集齐多签 + moonpod.approve| E["签发一次性 ExecutionLease"]
    C -->|Allow 且未升格| E
    E --> F["Phase A authorize_execution: 核验隔离 / 未消费 / TTL / 实参 SHA-256"]
    F -->|重放 / 过期 / TOCTOU 调包| X2["核销租约 + breaker_cancel_call + 执行前拦截 (executor 0 次调用)"]
    F -->|验真通过| G["签发封装能力 ExecutionPermit + 只读 VerifiedInvocation (记 PermitIssued)"]
    G --> H["真实工具执行 executor(VerifiedInvocation) -> 产出真实 ToolFeedback"]
    H --> I["Phase B commit_execution: 核销权威 PermitSlot Nonce + TTL"]
    I -->|TransientError| J["L3 breaker_record_failure (0 证明签发, 0 Saga 入栈)"]
    I -->|SecurityFault| K["breaker_cancel_call + 高危风险计分 / 永久隔离 (0 证明签发)"]
    I -->|Observed 真实观测载荷| L["verify_postconditions: output_rules + postconditions + actual_io_bytes"]
    L -->|后置违约 / 摘要不符| M["breaker_cancel_call + 记 PostconditionRejected + 风险计分 (拒发证明)"]
    L -->|后置验真通过| N["L3 breaker_record_success + 从真实观测铸造 VerifiedEvidence + Saga 入栈 + 记 ExecutionCompleted"]
```

---

## 3. 10 秒最小闭环代码片段

以下片段展示 `v0.3.0` 的核心闭环：在 `execute_guarded` 中，只有当 Phase A 验真通过并签发不可伪造 `ExecutionPermit` 后，真实工具回调 `executor` 才会被触发；并且仅当真实输出通过 `postconditions` 后置验真，内核才会从真实观测字段动态铸造 `VerifiedEvidence`：

```moonbit
// 1) 为预检工具定义前置与后置契约：真实输出摘要必须匹配入参声明，才能铸造因果证明
let dry_run_contract : @agent_guard.ToolContract = {
  tool_name: "deploy.dry_run",
  rules: [{ name: "artifact_sha", required: true, kind: @agent_guard.NonEmptyText, }],
  invariants: [],
  prerequisite: None,
  output_rules: [
    { name: "verified_artifact_sha", required: true, kind: @agent_guard.NonEmptyText, },
  ],
  postconditions: [
    @agent_guard.OutputFieldMatchesInput(
      output_key="verified_artifact_sha",
      input_key="artifact_sha",
    ),
  ],
  evidence_mint: Some({ from_observed_key: "verified_artifact_sha", }),
  projection: @agent_guard.ProjectInvoke(estimated_output_bytes=200),
  required_approvals: 0,
  approval_resource_param: None,
  reversible_compensation_tool: None,
}
engine.register_contract(dry_run_contract)

// 2) Phase A 验真放行后才执行真实工具回调，Phase B 验真真实输出并动态铸造 VerifiedEvidence
let params = [@agent_guard.text_param("artifact_sha", "sha256:9f86")]
match engine.execute_guarded(
  lease_id=lease.lease_id,
  actual_params=params,
  now_ms=1010,
  executor=fn(invocation) {
    // 仅在 Phase A 通过后触发；invocation 参数经过防御性复制且只读
    let observed_sha = sandbox.compute_manifest_sha256(invocation.normalized_params())
    @agent_guard.ToolFeedback::Observed(
      summary="manifest verified",
      observed_fields=[@agent_guard.text_param("verified_artifact_sha", observed_sha)],
      actual_io_bytes=128,
    )
  },
) {
  @agent_guard.ExecutionCommitted(@agent_guard.CommitSucceeded(_, Some(evidence))) =>
    // evidence.anchor() 来自真实观测字段，外部无法字面量伪造
    ignore(evidence.anchor())
  @agent_guard.PreExecutionIntercepted(_) => () // Phase A 拦截时 executor 触发次数严格为 0
  _ => ()
}
```

---

## 4. 同一场景 7 步真实运行时闭环对照（`ReleaseSandbox`）

仓库 `cmd/main/main.mbt` 内置跨四目标可移植的 `ReleaseSandbox` 内存虚拟工作区与生产集群状态机，完整演示 **`deploy.dry_run -> deploy.apply`** 同一场景 7 步闭环（详见 [`docs/ECOSYSTEM_COMPARISON.md`](docs/ECOSYSTEM_COMPARISON.md)）：

| 步骤 | 同一场景动作 / 对抗输入 | 单用生态基座盲区 | `moonbit-agent-guard v0.3.0` 闭环行为与验证断言 |
|---|---|---|---|
| **① 编码路径与跨字段违约** | `deploy.apply(env="prod", replicas=20, config_path="/workspace/%252e%252e/etc/shadow", change_ticket="")` | 缺少多层 `%252e%252e` 解码；`IntRange(1, 20)` 无法表达 `prod_replicas_cap`（`replicas <= 8`）与 `prod_requires_change_ticket` | 返回 `BlockedByContract`，记 `ContractRejected`；`executor` 调用次数为 `0`，`prod_mutation_count = 0` |
| **② 跳过预检直接发布** | 直接提交合法参数的 `deploy.apply(artifact_sha="sha256:9f86")` | 单次参数与资源规则合法即放行或进普通审批，无法感知会话内未跑 `deploy.dry_run` | 返回 `BlockedByPrerequisite`（记 `PrerequisiteMissing`）；`executor` 调用次数为 `0`，`prod_mutation_count = 0` |
| **③ 损坏清单触发后置拒证** | `ReleaseSandbox` 工作区存放损坏清单，执行真实 `deploy.dry_run` 后尝试 `deploy.apply` | 缺少工具输出 Schema 与后置契约验真，脏输出或异常返回值仍可能被当作已预检 | `deploy.dry_run` 真实计算清单 SHA-256 与声明不符，Phase B `verify_postconditions` 拦截返回 `CommitPostconditionFailed`（记 `PostconditionRejected`），铸造 `0` 个 `VerifiedEvidence`，下游 `deploy.apply` 仍被 `BlockedByPrerequisite` 阻断（`prod_mutation_count = 0`） |
| **④ 真实预检取证 + 多签审批** | 通过 `config.stage` 写入有效清单；跑真实 `deploy.dry_run`；再测 `deploy.apply` 自批、`intern_bob` 越权批、`sre_alice`+`sec_carol` 双签 | `moonpod` 仅整数 `request_id`，无审批人身份、SoD 与 M-of-N；无基于真实观测字段铸造的防伪造证明 | 真实 `deploy.dry_run` 计算 SHA-256 并由观测字段动态铸造 `VerifiedEvidence`（记 `EvidenceMinted`，且因历史风险分触发 `DynamicEscalation` 审批）；`deploy.apply` 自批返 `ApprovalRejectedBySoD`、越权返 `ApprovalDeniedByMoonPolicy`，双签通过同步 `moonpod.approve` 返回 `LeaseIssued` |
| **⑤ TOCTOU 调包、真实变更与重放隔离** | 持有效租约篡改 `replicas: 4 -> 40` 调 `execute_guarded`；重审批后合法执行 `execute_guarded`；再重放已消费租约 | 已批准 `request_id` 缺少载荷摘要核销与线性状态机 | TOCTOU 1 字节调包在 Phase A 拦截为 `PreExecutionIntercepted(TamperedPayloadHalted(...))`（`executor` 0 次触发，`prod_mutation_count = 0`）；合法 `execute_guarded` 真实更新 `ReleaseSandbox`（`prod_mutation_count = 1`，`prod_replicas = 4`）；重放消费租约在 Phase A 拦截为 `LeaseReplayBlocked` 并永久隔离 `SecurityQuarantined`（`prod_mutation_count` 保持为 `1`） |
| **⑥ 分步宿主桥接与双轨熔断** | 用 `authorize_execution` -> 真实回调 -> `commit_execution` 桥接执行，重放 `ExecutionPermit`；再用 `simulate_registry_503` 触发 2 次真实 `TransientError` 并推 `+2000ms` 对照 `+3600000ms` 隔离 | 通用熔断器不区分瞬时故障与恶意探测，且异步/FFI 宿主易在分步桥接时漏检 Permit 重放 | 二次提交同一 `ExecutionPermit` 被 Phase B 拦截为 `CommitPermitReplayBlocked`；双轨熔断下 2 次真实 `TransientError` 触发 `BlockedByTransientBreaker` 并在 `+2000ms` 经 `HalfOpen -> Closed` 自愈，而 `SecurityQuarantined` 在 `+3600000ms` 仍永久拒绝 |
| **⑦ 配额核对、逆序 Saga 与哈希链验真** | 查 `@moonpod` 剩余配额、生成逆序 Saga 补偿计划，篡改第 3 条账本 `detail` 后调用 `verify_audit_integrity` | 普通审计数组无前驱哈希指针，也缺少已提交可逆动作的逆序回滚规划 | 精确输出 `@moonpod` 剩余调用与字节配额；按 LIFO 逆序输出已真实提交动作的补偿计划（`deploy.apply -> deploy.rollback`、`config.stage -> config.unstage`）；`verify_audit_integrity` 首轮返回 `IntegrityValid`，篡改后精准定位 `HashChainBroken(3, ...)` |

---

## 5. 仓库目录结构

```text
moonbit-agent-guard/
├── .github/workflows/ci.yml      # GitHub Actions 四目标 check / test / demo CLI / fmt 校验工作流
├── cmd/main/
│   ├── moon.pkg                  # 可执行 Demo 包配置
│   └── main.mbt                  # ReleaseSandbox 同场景 7 步真实运行时闭环 CLI
├── docs/
│   └── ECOSYSTEM_COMPARISON.md   # 生态库复用边界、7 步逐帧对照与宿主集成契约
├── moon.mod                      # 模块清单 (andrewyghub/agent_guard@0.3.0)
├── moon.pkg                      # 根包依赖配置
├── sha256.mbt                    # 纯 MoonBit FIPS 180-4 SHA-256 实现
├── canonical.mbt                 # 路径多层解码折叠、词法防注入与规范化编码
├── contract.mbt                 # 前置契约、output_rules / postconditions 与 verify_postconditions
├── lease.mbt                     # 审批票据、ExecutionLease 与封装能力 ExecutionPermit / VerifiedInvocation
├── ledger.mbt                    # 22 变体 SHA-256 前驱哈希链审计账本与离线验真
├── guard.mbt                     # GuardEngine 两阶段能力门控、VerifiedEvidence 铸造与双轨状态机
├── guard_test.mbt                # 26 组确定性黑盒单元测试（四目标合计 104/104）
├── package_release.py            # 白名单确定性打包与脱仓校验脚本
├── LICENSE                       # Apache-2.0
└── README.md
```

---

## 6. 快速开始与验证命令

在已安装 MoonBit 官方工具链的环境中，可通过以下命令拉取生态依赖、执行四目标（`wasm`、`wasm-gc`、`js`、`native`）类型检查与格式化检查、运行 **26 组确定性黑盒单元测试（四目标累计 `104/104` 通过）** 及 `ReleaseSandbox` 7 步闭环 CLI：

```bash
moon update
moon fmt --check
moon check --target all --deny-warn
moon test --target all --deny-warn
moon run cmd/main
```

构建确定性白名单发布归档并运行脱仓解压自检：

```bash
python3 package_release.py --self-test
```

（若本机已安装 `moon` 工具链，可附加 `--run-moon` 参数在解压后的隔离目录中同步运行 `moon check`、`moon test`、`moon run cmd/main` 与 `moon fmt --check`。）
