# MoonBit Agent Guardrails Ecosystem Comparison (`v0.3.0`)

本文档面向开源生态用户与评审者，客观说明 `andrewyghub/agent_guard`（`moonbit-agent-guard v0.3.0`）与 Mooncakes 现有 AI Agent 安全及策略库之间的**真实依赖复用关系、正交职责边界**，并通过**同一个具体调用场景（`AI Agent 生产配置发布：deploy.dry_run -> deploy.apply`）**逐帧实证两阶段能力门控与真实反馈取证闭环带来的增量能力。

---

## 1. 与 MoonBit 现有生态库的关系矩阵

`moonbit-agent-guard v0.3.0` 不重复造轮子：在 `moon.mod` 中直接 `import` 三个互补的 Apache-2.0 纯 MoonBit 生态库承担 L1–L3 基础设施职责，自身专注 L4「前后置规范化契约编译、真实反馈驱动的因果证明引擎、两阶段封装能力门控（`ExecutionPermit`）与防 TOCTOU 线性租约、双轨熔断隔离与哈希链审计」。

| 生态库（mooncakes.io） | 自身核心定位 | 与 `moonbit-agent-guard` 的关系 | 单独使用时的结构性盲区（组合后的增量） |
|---|---|---|---|
| `yadidyc/moonpod@0.2.0` | 传输无关资源策略（读写目录根、受保护路径、命令前缀、网络/通用资源规则）、调用与字节预算、基础 `ApprovalRequired(Int)` | **L1 直接依赖复用**（`moon.mod` + `moon.pkg` 引入，由 `guard.mbt` 投影 `@moonpod.Operation` 并驱动 `Session::authorize/approve/reject`） | 无结构化参数值域、跨字段条件不变式与工具输出后置校验；未对路径做多层 `%252e%252e` 解码折叠；`ApprovalRequired(Int)` 仅绑定整数 `id`，不绑定参数摘要与单次 `ExecutionPermit`（存在 TOCTOU 调包与重放窗口）；无跨步因果前置证明；审计列表无哈希链与 Saga 回滚。 |
| `eisem/moon_policy@0.1.0` | 无状态 RBAC/ABAC 策略评估引擎（角色权限、角色继承 `role_parents`、主题/资源属性条件与规则 trace） | **L2 直接依赖复用**（`moon.mod` + `moon.pkg` 引入，审批阶段构造 `@moon_policy.Request` 校验审批人角色与资源权限） | 纯无状态单次布尔评估，不维护挂起/恢复审批状态机、不支持 M-of-N 多签计数、不强制申请人与审批人职责分离（SoD），也不签发或核销一次性 `ExecutionLease` / `ExecutionPermit`。 |
| `liying-han/moonresilience@0.2.0` | 通用弹性原语（`CircuitBreaker` Closed/Open/HalfOpen 状态机、退避重试、令牌桶限流与显式虚拟时钟） | **L3 直接依赖复用**（`moon.mod` + `moon.pkg` 引入，由 `commit_execution` 对 `ToolFeedback::TransientError` 驱动 `breaker_record_failure`，对通过后置验真的 `Observed` 驱动 `breaker_record_success`，并在拦截分支严格配对 `breaker_cancel_call`） | 不区分下游网络超时（`TransientError`）与恶意注入/调包/后置契约违约；按设计在时间窗口到达后自动进入 `HalfOpen` 试探恢复，若直接用于安全拦截会导致攻击者在冷却窗口后自动恢复调用权限。 |
| `doffice/moonpermit@0.1.1` | 计划期最小权限能力编译与子委托不扩权证明（`child <= parent`） | **正交互补（上游计划期）**（不重复实现其权限代数；其核心能力定位在上游规划期最小授权） | 聚焦规划期静态能力边界，不负责运行期结构化参数规范化、工具真实输出后置验真、M-of-N 审批票据绑定及执行前线性许可防重放。 |
| `zyyaa125/promptgate@0.1.0` | 三元组 `(tool, action, resource)` 通配符门禁与基础调用计数 | **明确不复用（不重叠替代）**（相关资源前缀与调用配额职责已由功能更完整的 `yadidyc/moonpod` 承担） | 仅做通配符字符串匹配与简单计数，`AskUser` 缺少密码学绑定状态机，也缺少前后置参数契约编译与双轨熔断隔离。 |
| `zhangbowen2006/moongate@0.7.1` | 面向 Node/MCP 进程的零改造代理网关，提供环境变量敏感值归一化血缘追踪与密钥替身 | **明确不重叠（不同架构层级）**（协议代理网关层 vs 可嵌入任意宿主的纯 MoonBit 库内核） | 其文档明确定位为单机单用户代理，审批台不包含多主体身份鉴权；本项目编译为 `wasm`/`wasm-gc`/`js`/`native` 库，聚焦强类型契约、两阶段能力许可与可验证哈希账本。 |

---

## 2. 同一具体调用场景的 7 步逐帧对照证明

为避免抽象比较，本节与仓库可执行入口 `cmd/main/main.mbt`（内置虚拟工作区与集群状态后端 `ReleaseSandbox`）及 `guard_test.mbt`（**26 组确定性黑盒单元测试，四目标 `104/104`**）采用**完全相同的生产运维场景**——**`AI Agent 生产配置发布：deploy.dry_run -> deploy.apply`**，按 7 个连续运行时步骤对比「仅用生态策略库」与「组合 `moonbit-agent-guard v0.3.0`」的行为差异。

| 闭环步骤 | 同一场景调用输入 / 沙箱状态 | 单用生态基座的结果与结构性盲区 | 组合 `moonbit-agent-guard v0.3.0` 后的确定性状态转移与输出 | 组合涌现的新增核心能力 |
|---|---|---|---|---|
| **① 编码路径与跨字段违约** | `deploy.apply(env="prod", replicas=20, config_path="/workspace/%252e%252e/etc/shadow", change_ticket="")` | `moonpod` 无法解析 `%252e%252e` 双层编码路径；在 `IntRange(1, 20)` 放行下也无法表达「`env == "prod"` 时 `replicas <= 8`（`prod_replicas_cap`）与 `change_ticket` 必非空（`prod_requires_change_ticket`）」 | L4 规范化编译器递归解码折叠路径后检出越界至 `/etc/shadow`，并命中 `prod_requires_change_ticket` 与 `prod_replicas_cap` 违约；`submit_call` 返回 `BlockedByContract`，记 `ContractRejected`，`executor` 调用次数为 `0`，`prod_mutation_count = 0`。 | 规范化契约编译器（防编码穿越/词法注入）+ 跨字段条件不变式 |
| **② 跳过预检直接发布** | 直接提交合法参数的 `deploy.apply(env="prod", replicas=4, config_path="/workspace/releases/pay-v2.yaml", change_ticket="CHG-1130", artifact_sha="sha256:9f86")` | 单次参数和 `moonpod` 资源规则均满足，若未自建跨步状态机，会直接放行或进入普通人工审批，无法察觉尚未执行 `deploy.dry_run` | 跨步因果状态机检出缺少锚定 `artifact_sha="sha256:9f86"` 的 `VerifiedEvidence`，在审批前确定性拦截返回 `BlockedByPrerequisite`（记 `PrerequisiteMissing`），`executor` 调用次数为 `0`，`prod_mutation_count = 0`。 | 跨步因果前置证据状态机（Evidence-Anchored Precondition） |
| **③ 损坏清单触发后置拒证并继续阻断下游** | `ReleaseSandbox` 工作区存在损坏清单；执行真实 `deploy.dry_run` 后尝试调用 `deploy.apply` | 即使接通真实工具执行器，生态基座缺少输出 Schema 与 `postconditions` 验真，损坏清单产生的错误摘要仍可能被误当作预检成功 | 真实 `deploy.dry_run` 在 Phase A 获 `ExecutionPermit` 后执行并计算实际 SHA-256 与申报 `artifact_sha` 不匹配；Phase B `commit_execution` 调用 `verify_postconditions` 拦截返回 `CommitPostconditionFailed`（记 `PostconditionRejected`），铸造 `0` 个 `VerifiedEvidence`，后续 `deploy.apply` 继续被 `BlockedByPrerequisite` 硬拦截（`prod_mutation_count = 0`）。 | 真实反馈后置契约验真（`verify_postconditions`）+ 因果证明熔断拒发 |
| **④ 有效清单真实取证 + 多签 RBAC 审批** | 通过 `config.stage` 写入有效清单；执行真实 `deploy.dry_run`；随后提交 `deploy.apply` 并依次测自批、`intern_bob` 越权批、`sre_alice` + `sec_carol` 双签 | `moonpod` 仅生成整型 `request_id`，无审批人身份、SoD 与 2-of-2 多签；`@moon_policy` 无挂起票据状态；外部可伪造证明结构体 | 真实 `deploy.dry_run` 计算清单 SHA-256 并从真实 `ToolFeedback::Observed` 动态铸造包外不可伪造的 `VerifiedEvidence`（记 `EvidenceMinted`，且因历史风险分触发 `DynamicEscalation` 审批）；`deploy.apply` 经 `ApprovalRejectedBySoD`、`ApprovalDeniedByMoonPolicy` 与双签校验后同步推进 `moonpod.approve` 返回 `LeaseIssued`。 | 真实输出铸造不可伪造 `VerifiedEvidence` + SoD + `@moon_policy` 多签联动 |
| **⑤ TOCTOU 调包前置零触发、合法受控发布与重放隔离** | 持有效租约将 `replicas` 从 `4` 改为 `40` 调用 `execute_guarded`；重新审批后合法执行 `execute_guarded`；再重放同一已消费租约 | `moonpod` 中 `request_id` 已处于批准态，缺乏在工具执行前核验实参 SHA-256 与单次能力核销的控制流隔离 | Phase A 重算实参 SHA-256 与 `lease.payload_digest` 不符，在 `executor` 触发前即拦截返回 `PreExecutionIntercepted(TamperedPayloadHalted(...))`（`executor` 0 次触发，`prod_mutation_count = 0`）；重新审批后合法 `execute_guarded` 真实更新 `ReleaseSandbox`（`prod_mutation_count = 1`，`prod_replicas = 4`）；重放租约在 Phase A 拦截为 `LeaseReplayBlocked` 并永久锁定 `SecurityQuarantined`（`prod_mutation_count` 保持为 `1`）。 | 两阶段物理控制流隔离（`ExecutionPermit`）+ 防 TOCTOU 与防重放 |
| **⑥ 分步宿主桥接与瞬时/安全双轨熔断** | 使用 `authorize_execution` -> 真实宿主回调 -> `commit_execution` 分步桥接并二次提交同一 `ExecutionPermit`；通过 `ReleaseSandbox` `simulate_registry_503` 触发 2 次真实 `TransientError` 并推 `+2000ms` 观察自愈，对照 `+3600000ms` 安全隔离状态 | 若将瞬时 503 与安全违约混同喂给 `@moonresilience`，不仅故障/攻击语义混淆，且冷却期后安全拦截会半开解禁；分步宿主若无权威 `PermitSlot` Nonce 核销易遭 Permit 重放 | 二次提交同一 `ExecutionPermit` 被 Phase B 拦截返回 `CommitPermitReplayBlocked`；2 次真实 `TransientError` 推动 `@moonresilience` 返回 `BlockedByTransientBreaker` 并在 `+2000ms` 按 `HalfOpen -> Closed` 自愈；而 `SecurityQuarantined` 在推进 `+3600000ms` 后仍返回 `BlockedByQuarantine`（既不半开也不泄漏 `@moonresilience` 占槽或 `@moonpod` 字节配额）。 | 分步 FFI 桥接单次 Permit 核销 + 故障/安全双轨熔断与跨生态状态守恒 |
| **⑦ 配额核对、逆序 Saga 与哈希链防篡改验真** | 核对 `@moonpod` 剩余配额，生成逆序 Saga 补偿计划，篡改第 3 条账本的 `detail` 字段后调用 `verify_audit_integrity` | 普通内存审计数组无密码学前驱指针，外部篡改中间记录无法自证；亦缺少仅面向成功提交可逆动作的逆序回滚列表 | 精确核对 `@moonpod` 剩余调用与字节配额；`plan_compensations` 仅针对实际提交成功的可逆步骤按 LIFO 逆序输出补偿方案（`deploy.apply -> deploy.rollback`、`config.stage -> config.unstage`）；`verify_audit_integrity` 首轮返回 `IntegrityValid`，篡改后精准检出 `HashChainBroken(3, ...)`。 | 仅面向真实已提交动作的逆序 Saga 补偿 + 22 变体 SHA-256 哈希链审计 |

---

## 3. 能力边界与宿主集成契约

为保持工程透明度，`moonbit-agent-guard v0.3.0` 明确声明以下边界与宿主接入契约：

1. **纯逻辑无 I/O 内核**：核心库不直接执行文件读写、进程派生或网络请求，也不替代操作系统级沙箱（如 seccomp / 容器隔离）、TLS 传输加密或凭据保管库。
2. **两阶段宿主集成契约（同步托管 vs 异步 / 跨语言 FFI 分步桥接）**：
   - **同步 MoonBit 宿主（推荐默认路径）**：直接调用高阶闭环接口 `GuardEngine::execute_guarded`（针对已获批租约）或 `GuardEngine::run_tool_call`（一站式提交、鉴权与执行）。内核仅在 Phase A 验真放行后才调用传入的 `executor : (VerifiedInvocation) -> ToolFeedback` 回调，并在收到真实输出后自动完成 Phase B `commit_execution` 结算，从控制流上保证前置拦截时工具回调零触发。
   - **异步 / 跨语言 FFI 宿主（分步桥接协议）**：当真实工具运行在异步事件循环或外部宿主机进程中时，宿主必须严格按顺序执行：`GuardEngine::authorize_execution(lease_id~, actual_params~, now_ms~)`（Phase A 无结果前置门控，返回 `AuthorizePermitted(permit)`）-> 通过 `permit.invocation()` 读取经规范化且防御性复制的参数并在外部执行真实工具 -> `GuardEngine::commit_execution(permit~, feedback~, now_ms~)`（Phase B 核销单次 `ExecutionPermit`、执行 `verify_postconditions` 并按需铸造 `VerifiedEvidence`）。
   - **包内封装防伪造保障**：`ExecutionPermit`、`VerifiedInvocation` 与 `VerifiedEvidence` 均声明为带私有字段的封装 `pub struct`（构造器仅在 `andrewyghub/agent_guard` 包内可见），外部宿主代码或黑盒测试无法字面量构造伪造凭据或就地篡改内部参数切片；即使分步协议中的同一 `ExecutionPermit` 被多次回传给 `commit_execution`，内核权威 `PermitSlot` Nonce 机制也会确定性阻断为 `CommitPermitReplayBlocked`。
   - 若宿主代码完全绕过 `GuardEngine` 直接调用底层操作系统接口，纯逻辑库无法进行物理拦截。
3. **确定性虚拟时钟**：所有超时判定（`ApprovalTicket` 过期、`ExecutionLease` 与 `ExecutionPermit` 共用的 `expires_at_ms` TTL 边界、`@moonresilience` 冷却窗口）均使用显式传入的 `now_ms : Int32` 参数，宿主需提供单调可信的时间戳。
