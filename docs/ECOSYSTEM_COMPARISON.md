# MoonBit Agent Guardrails Ecosystem Comparison (`v0.2.0`)

本文档面向开源生态用户与评审者，客观说明 `andrewyghub/agent_guard`（`moonbit-agent-guard v0.2.0`）与 Mooncakes 现有 AI Agent 安全及策略库之间的**真实依赖复用关系、正交职责边界**，并通过**同一个具体调用场景（`AI Agent 生产配置发布：deploy.dry_run -> deploy.apply`）**逐帧实证组合后产生的确定性增量能力。

---

## 1. 与 MoonBit 现有生态库的关系矩阵

`moonbit-agent-guard v0.2.0` 不重复造轮子：在 `moon.mod` 中直接 `import` 三个互补的 Apache-2.0 纯 MoonBit 生态库承担 L1–L3 基础设施职责，自身专注 L4「规范化契约编译、跨步因果状态机、防 TOCTOU 密码学执行租约、安全风险双轨隔离与哈希链审计」。

| 生态库（mooncakes.io） | 自身核心定位 | 与 `moonbit-agent-guard` 的关系 | 单独使用时的结构性盲区（组合后的增量） |
|---|---|---|---|
| `yadidyc/moonpod@0.2.0` | 传输无关资源策略（读写目录根、受保护路径、命令前缀、网络/通用资源规则）、调用与字节预算、基础 `ApprovalRequired(Int)` | **L1 直接依赖复用**（`moon.mod` + `moon.pkg` 引入，由 `guard.mbt` 投影 `@moonpod.Operation` 并驱动 `Session::authorize/approve/reject`） | 无结构化参数值域与跨字段条件不变式；未对路径做多层 `%252e%252e` 解码折叠；`ApprovalRequired(Int)` 仅绑定整数 `id`，不绑定参数摘要（存在 TOCTOU 调包窗口）；无跨步因果前置证明；审计列表无哈希链与 Saga 回滚。 |
| `eisem/moon_policy@0.1.0` | 无状态 RBAC/ABAC 策略评估引擎（角色权限、角色继承 `role_parents`、主题/资源属性条件与规则 trace） | **L2 直接依赖复用**（`moon.mod` + `moon.pkg` 引入，审批阶段构造 `@moon_policy.Request` 校验审批人角色与资源权限） | 纯无状态单次布尔评估，不维护挂起/恢复审批状态机、不支持 M-of-N 多签计数、不强制申请人与审批人职责分离（SoD），也不签发或核销一次性执行租约。 |
| `liying-han/moonresilience@0.2.0` | 通用弹性原语（`CircuitBreaker` Closed/Open/HalfOpen 状态机、退避重试、令牌桶限流与显式虚拟时钟） | **L3 直接依赖复用**（`moon.mod` + `moon.pkg` 引入，工具执行报错 `TransientFailure` 时驱动 `breaker_before_call` / `breaker_record_failure` / `breaker_record_success`） | 不区分下游网络超时与恶意注入/调包探测；按设计在时间窗口到达后自动进入 `HalfOpen` 试探恢复，若直接用于安全拦截会导致攻击者在冷却窗口后自动恢复调用权限。 |
| `doffice/moonpermit@0.1.1` | 计划期最小权限能力编译与子委托不扩权证明（`child <= parent`） | **正交互补（上游计划期）**（不重复实现其权限代数；其核心能力定位在上游规划期最小授权） | 聚焦规划期静态能力边界，不负责运行期结构化参数规范化、多步因果证据、M-of-N 审批票据绑定及执行点防重放。 |
| `zyyaa125/promptgate@0.1.0` | 三元组 `(tool, action, resource)` 通配符门禁与基础调用计数 | **明确不复用（不重叠替代）**（相关资源前缀与调用配额职责已由功能更完整的 `yadidyc/moonpod` 承担） | 仅做通配符字符串匹配与简单计数，`AskUser` 缺少密码学绑定状态机，也缺少参数契约编译与双轨熔断隔离。 |
| `zhangbowen2006/moongate@0.7.1` | 面向 Node/MCP 进程的零改造代理网关，提供环境变量敏感值归一化血缘追踪与密钥替身 | **明确不重叠（不同架构层级）**（协议代理网关层 vs 可嵌入任意宿主的纯 MoonBit 库内核） | 其文档明确定位为单机单用户代理，审批台不包含多主体身份鉴权；本项目编译为 `wasm`/`wasm-gc`/`js`/`native` 库，聚焦强类型契约、多签 RBAC 线性租约与可验证哈希账本。 |

---

## 2. 同一具体调用场景的 6 步逐帧对照证明

为避免抽象比较，本节与仓库可执行入口 `cmd/main/main.mbt` 及 `guard_test.mbt`（21 组黑盒对抗单元测试）采用**完全相同的生产运维场景**——**`AI Agent 生产配置发布：deploy.dry_run -> deploy.apply`**，按 6 个连续对抗步骤对比「仅用生态策略库」与「组合 `moonbit-agent-guard v0.2.0`」的行为差异。

| 对抗步骤 | 同一场景调用输入载荷 | 单用生态基座的结果与结构性盲区 | 组合 `moonbit-agent-guard` 后的确定性状态转移与输出 | 组合涌现的新增核心能力 |
|---|---|---|---|---|
| **① 编码路径与跨字段违约** | `deploy.apply(env="prod", replicas=20, config_path="/workspace/%252e%252e/etc/shadow", change_ticket="")` | `moonpod` 通过 `ResourceAccess("deploy.apply", "write", "prod")` 与路径前缀判断，无法解析 `%252e%252e` 双层编码路径、在 `IntRange(1, 20)` 放行下也无法表达「`env == "prod"` 时 `replicas <= 8`（`prod_replicas_cap`）与 `change_ticket` 必非空（`prod_requires_change_ticket`）」的跨字段不变式。 | L4 规范化编译器对 `config_path` 执行递归百分号解码与路径段折叠后识别出越界至 `/etc/shadow`，同时命中跨字段不变式 `prod_requires_change_ticket` 与 `prod_replicas_cap`（`replicas=20 > 8`）违约；`submit_call` 确定性返回 `BlockedByContract`，累加安全风险分并以哈希链事件 `ContractRejected` 落账。 | 规范化契约编译器（防编码穿越/词法注入）+ 跨字段条件不变式 |
| **② 跳过预检直接发布** | `deploy.apply(env="prod", replicas=4, config_path="/workspace/releases/pay-v2.yaml", change_ticket="CHG-1130", artifact_sha="sha256:9f86")` | 单次参数格式和 `moonpod` 资源规则均满足，若未额外自建业务状态机，`moonpod` 会直接放行或进入普通人工审批，无法察觉会话内从未对 `sha256:9f86` 执行过 `deploy.dry_run`。 | 跨步因果状态机检出缺少锚定 `artifact_sha="sha256:9f86"` 的 `deploy.dry_run` 成功证明（`VerifiedEvidence`），在进入审批之前确定性阻断并返回 `BlockedByPrerequisite`（审计账本记为 `PrerequisiteMissing`）。 | 跨步因果前置证据状态机（Evidence-Anchored Precondition） |
| **③ 预检取证 + 多签 RBAC 审批** | 先执行 `deploy.dry_run(artifact_sha="sha256:9f86")` 注册证据；再提交合法 `deploy.apply` 触发 `@moonpod` 的 `ApprovalRequired(1)`；随后依次测试发起人自批、`intern_bob` 审批、`sre_alice` + `sec_carol` 双签 | `moonpod` 仅生成整型 `request_id = 1`，不约束审批人身份、不防自批、不支持 2-of-2 多签；`@moon_policy` 可判定角色权限，但本身无挂起票据和多签计数状态。 | 签发绑定规范化参数 SHA-256 的 `ApprovalTicket`：发起人自批被 SoD 拦截返回 `ApprovalRejectedBySoD`；`intern_bob` 被 `@moon_policy.authorize` 拒绝返回 `ApprovalDeniedByMoonPolicy`；`sre_alice` 与 `sec_carol` 双签通过后，内部同步推进 `moonpod.approve(1)` 并返回 `LeaseIssued(ExecutionLease)`。 | SHA-256 绑定审批票据 + SoD 职责分离 + `@moon_policy` 联动 M-of-N 多签协议 |
| **④ TOCTOU 参数调包与租约重放** | 持有步骤 ③ 签发的有效 `ExecutionLease`，执行前将实参 `replicas` 从 `4` 改为 `40` 调用 `execute_with_lease`；随后对合法执行并核销过的同一租约发起二次重放 | `moonpod` 内部记录的 `request_id = 1` 状态已为批准态，若宿主不自行固化规范化字节串摘要并维护一次性消费位图，无法发现实参被篡改或租约被重放。 | 执行点重新规范化实参并计算 SHA-256，与 `lease.payload_digest` 不符，立即阻断返回 `TamperedPayloadHalted`（记 `LeaseTamperHalted`）并扣减高额安全风险分；合法参数首次核销租约后，二次重放被确定性拦截返回 `LeaseReplayBlocked`。 | 线性一次性执行租约（Linear ExecutionLease）防 TOCTOU 与防重放 |
| **⑤ 瞬时超时 vs 安全违规双轨熔断** | 先模拟下游发布接口连续 2 次 `TransientFailure`（触发熔断后推进虚拟时钟 `+2000ms` 观察恢复）；随后在同一会话连续注入越权与调包探测 | 若直接把两类失败均喂给 `moonresilience.CircuitBreaker`，不仅会将网络故障与攻击探测混同，且冷却窗口结束后熔断器自动进入 `HalfOpen`，允许受攻击会话继续试探调用。 | 瞬时故障通道在熔断开启期返回 `BlockedByTransientBreaker`（记 `TransientCircuitBlocked`），委托 `@moonresilience` 在 `+2000ms` 后按 `Open -> HalfOpen -> Closed` 正常自愈；安全风险账本累加探测分后先触发 `DynamicEscalation`（将低危只读/预检工具动态升格为强制人工审批），突破隔离阈值后锁死 `SecurityQuarantined`（提交与执行返回 `BlockedByQuarantine`，审批既有票据则强制取消票据、释放 `@moonpod` 预留字节并返回 `TicketCancelled`，推进 `+3600s` 仍永久拒绝不半开），并自动产出已执行可逆动作的逆序 Saga 补偿计划。 | 故障/安全双轨熔断 + 动态风险审批升格 + 逆序 Saga 补偿规划 |
| **⑥ 审计账本防篡改验真** | 导出上述完整会话账本，人为修改第 3 条事件（`seq = 3`）的 `detail` 字段后调用离线验真 | `moonpod` 原生审计记录为内存结构列表，缺少密码学前驱指针，外部篡改中间记录内容后无法通过数据自身完成完整性验真。 | `verify_ledger_chain` 逐条重算 `sha256(prev_hash \|\| seq \|\| kind \|\| tool \|\| payload_digest \|\| detail)`，精确检出并返回 `HashChainBroken(3, ...)`。 | SHA-256 前驱哈希链不可篡改审计账本 |

---

## 3. 能力边界与宿主集成假设

为保持工程透明度，`moonbit-agent-guard` 明确声明以下边界，不越界承诺非本层解决的问题：

1. **纯逻辑无 I/O 内核**：核心库不直接执行文件读写、进程派生或网络请求，也不替代操作系统级沙箱（如 seccomp / 容器隔离）、TLS 传输加密或凭据保管库。
2. **宿主单入口契约假设**：防 TOCTOU 与租约防重放机制依赖宿主运行时将实际工具调用路由经过 `GuardEngine::submit_call` 与 `GuardEngine::execute_with_lease`；若宿主代码绕过守卫直接调用底层系统接口，纯逻辑层无法物理截获。
3. **确定性虚拟时钟**：所有超时判定（`ApprovalTicket` 过期、`ExecutionLease` TTL、`@moonresilience` 冷却窗口）均使用显式传入的 `now_ms : Int` 参数，宿主需提供单调可信的时间戳。
