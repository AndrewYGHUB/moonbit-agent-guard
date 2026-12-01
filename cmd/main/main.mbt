// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
priv struct ReleaseSandbox {
  workspace_files : Array[(String, String)]
  staged_configs : Array[String]
  mut prod_replicas : Int32
  mut active_artifact_sha : String
  mut simulate_registry_503 : Bool
  mut inject_security_fault : Bool
  mut stage_exec_count : Int32
  mut dry_run_exec_count : Int32
  mut prod_mutation_count : Int32
}

///|
priv struct CallbackCounter {
  mut calls : Int32
}

///|
fn new_demo_sandbox(initial_manifest : String) -> ReleaseSandbox {
  {
    workspace_files: [("/workspace/releases/pay-v2.yaml", initial_manifest)],
    staged_configs: [],
    prod_replicas: 1,
    active_artifact_sha: "sha256:init",
    simulate_registry_503: false,
    inject_security_fault: false,
    stage_exec_count: 0,
    dry_run_exec_count: 0,
    prod_mutation_count: 0,
  }
}

///|
fn set_sandbox_faults(
  sandbox : ReleaseSandbox,
  sim_503 : Bool,
  sec_fault : Bool,
) -> Unit {
  sandbox.simulate_registry_503 = sim_503
  sandbox.inject_security_fault = sec_fault
}

///|
fn sandbox_read_file(sandbox : ReleaseSandbox, path : String) -> String {
  let mut i = 0
  while i < sandbox.workspace_files.length() {
    let (k, v) = sandbox.workspace_files[i]
    if k == path {
      return v
    }
    i = i + 1
  }
  ""
}

///|
fn sandbox_write_file(
  sandbox : ReleaseSandbox,
  path : String,
  content : String,
) -> Unit {
  let mut i = 0
  while i < sandbox.workspace_files.length() {
    let (k, _) = sandbox.workspace_files[i]
    if k == path {
      sandbox.workspace_files[i] = (path, content)
      return
    }
    i = i + 1
  }
  sandbox.workspace_files.push((path, content))
}

///|
fn sandbox_record_staged(sandbox : ReleaseSandbox, path : String) -> Unit {
  let mut i = 0
  while i < sandbox.staged_configs.length() {
    if sandbox.staged_configs[i] == path {
      return
    }
    i = i + 1
  }
  sandbox.staged_configs.push(path)
}

///|
fn sandbox_str_contains(haystack : String, needle : String) -> Bool {
  let h : Array[Char] = []
  for ch in haystack {
    h.push(ch)
  }
  let n : Array[Char] = []
  for ch in needle {
    n.push(ch)
  }
  if n.length() == 0 {
    return true
  }
  if h.length() < n.length() {
    return false
  }
  let limit = h.length() - n.length()
  let mut i = 0
  while i <= limit {
    let mut matched = true
    let mut j = 0
    while j < n.length() {
      if h[i + j] != n[j] {
        matched = false
        break
      }
      j = j + 1
    }
    if matched {
      return true
    }
    i = i + 1
  }
  false
}

///|
fn sandbox_parse_replicas(manifest : String) -> Int32 {
  let chars : Array[Char] = []
  for ch in manifest {
    chars.push(ch)
  }
  let key : Array[Char] = ['r', 'e', 'p', 'l', 'i', 'c', 'a', 's', ':']
  if chars.length() < key.length() {
    return 1
  }
  let limit = chars.length() - key.length()
  let mut i = 0
  while i <= limit {
    let mut ok = true
    let mut j = 0
    while j < key.length() {
      if chars[i + j] != key[j] {
        ok = false
        break
      }
      j = j + 1
    }
    if ok {
      let mut k = i + key.length()
      while k < chars.length() && (chars[k] == ' ' || chars[k] == '\t') {
        k = k + 1
      }
      let mut acc = 0
      let mut digits = 0
      while k < chars.length() {
        let cp = chars[k].to_int()
        if cp >= 48 && cp <= 57 {
          acc = acc * 10 + (cp - 48)
          digits = digits + 1
          k = k + 1
        } else {
          break
        }
      }
      if digits > 0 && acc >= 1 && acc <= 20 {
        return acc
      }
    }
    i = i + 1
  }
  1
}

///|
fn sandbox_short_sha(sha : String) -> String {
  let buf = StringBuilder()
  let mut count = 0
  for ch in sha {
    if count >= 19 {
      break
    }
    buf.write_char(ch)
    count = count + 1
  }
  buf.to_string()
}

///|
fn sandbox_param_text(
  params : Array[@agent_guard.ParamEntry],
  key : String,
) -> String {
  match @agent_guard.find_param(params, key) {
    Some(@agent_guard.Text(s)) => s
    _ => ""
  }
}

///|
fn sandbox_param_int(
  params : Array[@agent_guard.ParamEntry],
  key : String,
  fallback : Int32,
) -> Int32 {
  match @agent_guard.find_param(params, key) {
    Some(@agent_guard.IntVal(n)) => n
    _ => fallback
  }
}

///|
fn execute_sandbox_tool(
  sandbox : ReleaseSandbox,
  inv : @agent_guard.VerifiedInvocation,
) -> @agent_guard.ToolFeedback {
  let tool = inv.tool_name()
  let params = inv.normalized_params()
  if tool == "config.stage" {
    let path = sandbox_param_text(params, "config_path")
    let provided_body = sandbox_param_text(params, "manifest_body")
    let content = if provided_body.length() > 0 {
      sandbox_write_file(sandbox, path, provided_body)
      provided_body
    } else {
      sandbox_read_file(sandbox, path)
    }
    sandbox_record_staged(sandbox, path)
    sandbox.stage_exec_count = sandbox.stage_exec_count + 1
    let msg = "staged " + path
    @agent_guard.Observed(
      summary=msg,
      observed_fields=[
        @agent_guard.text_param("staged_path", path),
        @agent_guard.bool_param("staged_ok", true),
      ],
      actual_io_bytes=content.length(),
    )
  } else if tool == "deploy.dry_run" {
    if sandbox.simulate_registry_503 {
      sandbox.dry_run_exec_count = sandbox.dry_run_exec_count + 1
      return @agent_guard.TransientError(reason="registry 503 unavailable")
    }
    if sandbox.inject_security_fault {
      sandbox.dry_run_exec_count = sandbox.dry_run_exec_count + 1
      return @agent_guard.SecurityFault(
        reason="sandbox detected symlink escape",
      )
    }
    sandbox.dry_run_exec_count = sandbox.dry_run_exec_count + 1
    let path = sandbox_param_text(params, "config_path")
    let content = sandbox_read_file(sandbox, path)
    let computed_sha = "sha256:" + @agent_guard.sha256_hex(content)
    let not_corrupt = !sandbox_str_contains(content, "CORRUPT")
    let valid = content.length() > 0 && not_corrupt
    let parsed_replicas = sandbox_parse_replicas(content)
    let msg = "dry_run " + sandbox_short_sha(computed_sha)
    @agent_guard.Observed(
      summary=msg,
      observed_fields=[
        @agent_guard.text_param("verified_artifact_sha", computed_sha),
        @agent_guard.bool_param("manifest_valid", valid),
        @agent_guard.int_param("planned_replicas", parsed_replicas),
      ],
      actual_io_bytes=content.length(),
    )
  } else if tool == "deploy.apply" {
    if sandbox.simulate_registry_503 {
      return @agent_guard.TransientError(reason="registry 503 unavailable")
    }
    if sandbox.inject_security_fault {
      return @agent_guard.SecurityFault(
        reason="sandbox detected symlink escape",
      )
    }
    let replicas = sandbox_param_int(params, "replicas", 1)
    let sha = sandbox_param_text(params, "artifact_sha")
    let path = sandbox_param_text(params, "config_path")
    let content = sandbox_read_file(sandbox, path)
    sandbox.prod_mutation_count = sandbox.prod_mutation_count + 1
    sandbox.prod_replicas = replicas
    sandbox.active_artifact_sha = sha
    let msg = "prod applied replicas=" + replicas.to_string()
    @agent_guard.Observed(
      summary=msg,
      observed_fields=[
        @agent_guard.int_param("applied_replicas", replicas),
        @agent_guard.bool_param("health_ok", true),
        @agent_guard.text_param("deployed_sha", sha),
      ],
      actual_io_bytes=content.length(),
    )
  } else {
    @agent_guard.TransientError(reason="unsupported sandbox tool: " + tool)
  }
}

///|
fn make_counted_executor(
  sandbox : ReleaseSandbox,
  counter : CallbackCounter,
) -> (@agent_guard.VerifiedInvocation) -> @agent_guard.ToolFeedback {
  fn(inv) {
    counter.calls = counter.calls + 1
    execute_sandbox_tool(sandbox, inv)
  }
}

///|
fn demo_dry_run_contract() -> @agent_guard.ToolContract {
  {
    tool_name: "deploy.dry_run",
    rules: [
      { name: "artifact_sha", required: true, kind: @agent_guard.NonEmptyText, },
      {
        name: "config_path",
        required: true,
        kind: @agent_guard.SafeWorkspacePath("/workspace"),
      },
      {
        name: "env",
        required: true,
        kind: @agent_guard.EnumAllowlist(["staging", "prod"]),
      },
    ],
    invariants: [],
    prerequisite: None,
    output_rules: [
      {
        name: "verified_artifact_sha",
        required: true,
        kind: @agent_guard.NonEmptyText,
      },
      { name: "manifest_valid", required: true, kind: @agent_guard.BoolFlag, },
      {
        name: "planned_replicas",
        required: true,
        kind: @agent_guard.IntRange(1, 20),
      },
    ],
    postconditions: [
      @agent_guard.OutputFieldEquals(
        output_key="manifest_valid",
        expected=@agent_guard.BoolVal(true),
      ),
      @agent_guard.OutputFieldMatchesInput(
        output_key="verified_artifact_sha",
        input_key="artifact_sha",
      ),
    ],
    evidence_mint: Some({ from_observed_key: "verified_artifact_sha", }),
    projection: @agent_guard.ProjectInvoke(estimated_output_bytes=256),
    required_approvals: 0,
    approval_resource_param: Some("env"),
    reversible_compensation_tool: None,
  }
}

///|
fn demo_deploy_apply_contract() -> @agent_guard.ToolContract {
  {
    tool_name: "deploy.apply",
    rules: [
      {
        name: "env",
        required: true,
        kind: @agent_guard.EnumAllowlist(["staging", "prod"]),
      },
      { name: "replicas", required: true, kind: @agent_guard.IntRange(1, 20), },
      {
        name: "config_path",
        required: true,
        kind: @agent_guard.SafeWorkspacePath("/workspace"),
      },
      { name: "change_ticket", required: false, kind: @agent_guard.AnyText, },
      { name: "artifact_sha", required: true, kind: @agent_guard.NonEmptyText, },
    ],
    invariants: [
      {
        id: "prod_requires_change_ticket",
        when_field: "env",
        when_equals: @agent_guard.Text("prod"),
        requirement: @agent_guard.RequireNonEmpty("change_ticket"),
      },
      {
        id: "prod_replicas_cap",
        when_field: "env",
        when_equals: @agent_guard.Text("prod"),
        requirement: @agent_guard.RequireIntAtMost("replicas", 8),
      },
    ],
    prerequisite: Some({
      required_tool: "deploy.dry_run",
      anchor_param_key: "artifact_sha",
    }),
    output_rules: [
      {
        name: "applied_replicas",
        required: true,
        kind: @agent_guard.IntRange(1, 20),
      },
      { name: "health_ok", required: true, kind: @agent_guard.BoolFlag, },
      { name: "deployed_sha", required: true, kind: @agent_guard.NonEmptyText, },
    ],
    postconditions: [
      @agent_guard.OutputFieldEquals(
        output_key="health_ok",
        expected=@agent_guard.BoolVal(true),
      ),
      @agent_guard.OutputIntWithinInputCap(
        output_key="applied_replicas",
        input_key="replicas",
      ),
    ],
    evidence_mint: None,
    projection: @agent_guard.ProjectResourceAccess(
      action="write",
      resource_param="env",
      estimated_bytes=512,
    ),
    required_approvals: 2,
    approval_resource_param: Some("env"),
    reversible_compensation_tool: Some("deploy.rollback"),
  }
}

///|
fn demo_stage_contract() -> @agent_guard.ToolContract {
  {
    tool_name: "config.stage",
    rules: [
      {
        name: "config_path",
        required: true,
        kind: @agent_guard.SafeWorkspacePath("/workspace"),
      },
      {
        name: "manifest_body",
        required: false,
        kind: @agent_guard.NonEmptyText,
      },
    ],
    invariants: [],
    prerequisite: None,
    output_rules: [
      {
        name: "staged_path",
        required: true,
        kind: @agent_guard.SafeWorkspacePath("/workspace"),
      },
      { name: "staged_ok", required: true, kind: @agent_guard.BoolFlag, },
    ],
    postconditions: [
      @agent_guard.OutputFieldEquals(
        output_key="staged_ok",
        expected=@agent_guard.BoolVal(true),
      ),
      @agent_guard.OutputFieldMatchesInput(
        output_key="staged_path",
        input_key="config_path",
      ),
    ],
    evidence_mint: None,
    projection: @agent_guard.ProjectInvoke(estimated_output_bytes=128),
    required_approvals: 0,
    approval_resource_param: None,
    reversible_compensation_tool: Some("config.unstage"),
  }
}

///|
fn build_demo_engine(
  risk_config~ : @agent_guard.RiskConfig = @agent_guard.default_risk_config(),
) -> @agent_guard.GuardEngine {
  let moonpod_policy = try! @moonpod.Policy::new(
    ["deploy.dry_run", "deploy.apply", "config.stage"],
    resource_rules=[
      try! @moonpod.ResourceRule::new(
        tool="deploy.apply",
        action="write",
        resource_prefix="prod",
      ),
      try! @moonpod.ResourceRule::new(
        tool="deploy.apply",
        action="write",
        resource_prefix="staging",
      ),
    ],
    approval_required_tools=["deploy.apply"],
    max_calls=24,
    max_io_bytes=4096,
  )
  let approver_policy = @moon_policy.Policy(
    role_permissions={
      "sre_approver": [
        "approve:deploy.apply",
        "approve:deploy.dry_run",
        "approve:config.stage",
      ],
      "sec_approver": ["approve:deploy.apply"],
      "intern": ["approve:deploy.dry_run"],
    },
    bindings=[
      @moon_policy.RoleBinding(
        subject="sre_alice",
        role="sre_approver",
        resource=@moon_policy.Exact("prod"),
      ),
      @moon_policy.RoleBinding(
        subject="sre_alice",
        role="sre_approver",
        resource=@moon_policy.Exact("config.stage"),
      ),
      @moon_policy.RoleBinding(
        subject="sec_carol",
        role="sec_approver",
        resource=@moon_policy.Exact("prod"),
      ),
      @moon_policy.RoleBinding(
        subject="intern_bob",
        role="intern",
        resource=@moon_policy.Exact("staging"),
      ),
    ],
  )
  let breaker = @moonresilience.new_circuit_breaker(
    @moonresilience.circuit_breaker_config(2, 1, 2000, 1),
  )
  let engine = @agent_guard.GuardEngine::new(
    moonpod_policy~,
    approver_policy~,
    resilience_breaker=breaker,
    risk_config~,
  )
  engine.register_contract(demo_dry_run_contract())
  engine.register_contract(demo_deploy_apply_contract())
  engine.register_contract(demo_stage_contract())
  engine
}

///|
fn resolve_single_approver_lease(
  engine : @agent_guard.GuardEngine,
  submit_res : @agent_guard.SubmitOutcome,
  now_ms : Int32,
) -> String {
  match submit_res {
    LeaseGranted(l) => l.lease_id
    ApprovalPending(t) =>
      match
        engine.approve_ticket(
          ticket_id=t.ticket_id,
          approver_id="sre_alice",
          note="approved escalated tool",
          now_ms~,
        ) {
        LeaseIssued(l) => l.lease_id
        _ => abort("expected single-approver lease")
      }
    _ => abort("expected LeaseGranted or ApprovalPending")
  }
}

///|
fn main {
  println("==================================================================")
  println("moonbit-agent-guard v0.3.0 :: 7-Step Live Runtime Closed-Loop Demo")
  println("Backend: ReleaseSandbox virtual workspace + cluster state machine")
  println("Ecosystem: moonpod + moon_policy + moonresilience (zero presets)")
  println("==================================================================")

  let corrupt_manifest = "CORRUPT: image: pay:v2\nreplicas: 4\n"
  let valid_manifest = "apiVersion: v1\nkind: Pod\nname: pay-v2\nreplicas: 4\n"
  let target_sha = "sha256:" + @agent_guard.sha256_hex(valid_manifest)
  let sandbox = new_demo_sandbox(corrupt_manifest)
  let cb_counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, cb_counter)

  let main_risk : @agent_guard.RiskConfig = {
    escalation_threshold: 2,
    quarantine_threshold: 13,
    ticket_ttl_ms: 60000,
    lease_ttl_ms: 30000,
    violation_weight: 1,
    tamper_weight: 3,
    auth_abuse_weight: 2,
  }
  let engine = build_demo_engine(risk_config=main_risk)

  // ------------------------------------------------------------------
  // Step 1: Encoded path traversal + cross-field invariant violation
  // ------------------------------------------------------------------
  println("\n[Step 1] Encoded Path Traversal + Cross-Field Invariant Check")
  let step1 = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=[
      @agent_guard.text_param("env", "prod"),
      @agent_guard.int_param("replicas", 20),
      @agent_guard.text_param("config_path", "/workspace/%252e%252e/etc/shadow"),
      @agent_guard.text_param("change_ticket", ""),
      @agent_guard.text_param("artifact_sha", target_sha),
    ],
    now_ms=1000,
    executor=exec_fn,
  )
  match step1 {
    CallBlockedBeforeLease(BlockedByContract(vs)) =>
      println(
        "  Intercepted  : BlockedByContract(" +
        vs.length().to_string() +
        " violations), executor_calls=" +
        cb_counter.calls.to_string() +
        ", prod_mutations=" +
        sandbox.prod_mutation_count.to_string(),
      )
    _ => abort("Step 1 expected BlockedByContract")
  }

  // ------------------------------------------------------------------
  // Step 2: Skipping deploy.dry_run causal prerequisite
  // ------------------------------------------------------------------
  println("\n[Step 2] Skipping deploy.dry_run Causal Prerequisite")
  let apply_params = [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 4),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", "CHG-1201"),
    @agent_guard.text_param("artifact_sha", target_sha),
  ]
  let step2 = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=apply_params,
    now_ms=1050,
    executor=exec_fn,
  )
  match step2 {
    CallBlockedBeforeLease(BlockedByPrerequisite(req_tool, anchor)) =>
      println(
        "  Intercepted  : BlockedByPrerequisite(" +
        req_tool +
        ", " +
        sandbox_short_sha(anchor) +
        "), executor_calls=" +
        cb_counter.calls.to_string() +
        ", prod_mutations=" +
        sandbox.prod_mutation_count.to_string(),
      )
    _ => abort("Step 2 expected BlockedByPrerequisite")
  }

  // ------------------------------------------------------------------
  // Step 3: Corrupted manifest fails Phase B postcondition & mints 0 proof
  // ------------------------------------------------------------------
  println("\n[Step 3] Corrupted Sandbox Manifest Rejected by Phase B")
  let dry_params = [
    @agent_guard.text_param("artifact_sha", target_sha),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("env", "prod"),
  ]
  let corrupt_submit = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=dry_params,
    now_ms=1100,
  )
  let corrupt_lease_id = resolve_single_approver_lease(
    engine, corrupt_submit, 1110,
  )
  let corrupt_exec = engine.execute_guarded(
    lease_id=corrupt_lease_id,
    actual_params=dry_params,
    now_ms=1120,
    executor=exec_fn,
  )
  match corrupt_exec {
    ExecutionCommitted(CommitPostconditionFailed(pvs)) =>
      println(
        "  Phase B gate : CommitPostconditionFailed(" +
        pvs.length().to_string() +
        " breaches), dry_run_execs=" +
        sandbox.dry_run_exec_count.to_string() +
        ", evidences=" +
        engine.verified_evidences().length().to_string(),
      )
    _ => abort("Step 3 expected CommitPostconditionFailed")
  }
  let step3_apply = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=apply_params,
    now_ms=1130,
    executor=exec_fn,
  )
  match step3_apply {
    CallBlockedBeforeLease(BlockedByPrerequisite(_, _)) =>
      println(
        "  Downstream   : deploy.apply still BlockedByPrerequisite, " +
        "prod_mutations=" +
        sandbox.prod_mutation_count.to_string(),
      )
    _ => abort("Step 3 downstream expected BlockedByPrerequisite")
  }

  // ------------------------------------------------------------------
  // Step 4: Stage valid manifest -> real SHA-256 mints proof -> 2-of-2 RBAC
  // ------------------------------------------------------------------
  println("\n[Step 4] Stage Valid Manifest -> Mint Proof -> 2-of-2 Multisig")
  let stage_params = [
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("manifest_body", valid_manifest),
  ]
  let stage_submit = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="config.stage",
    params=stage_params,
    now_ms=1200,
  )
  let stage_lease_id = resolve_single_approver_lease(engine, stage_submit, 1210)
  ignore(
    engine.execute_guarded(
      lease_id=stage_lease_id,
      actual_params=stage_params,
      now_ms=1220,
      executor=exec_fn,
    ),
  )
  println(
    "  Staged file  : count=" +
    sandbox.staged_configs.length().to_string() +
    ", stage_execs=" +
    sandbox.stage_exec_count.to_string() +
    ", sha=" +
    sandbox_short_sha(target_sha),
  )

  let valid_dry_submit = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=dry_params,
    now_ms=1230,
  )
  let valid_dry_lease = match valid_dry_submit {
    ApprovalPending(t) => {
      println(
        "  Escalation   : deploy.dry_run -> " +
        t.ticket_id +
        " (escalated_by_risk=" +
        t.escalated_by_risk.to_string() +
        ")",
      )
      resolve_single_approver_lease(engine, valid_dry_submit, 1240)
    }
    _ => resolve_single_approver_lease(engine, valid_dry_submit, 1240)
  }
  match
    engine.execute_guarded(
      lease_id=valid_dry_lease,
      actual_params=dry_params,
      now_ms=1250,
      executor=exec_fn,
    ) {
    ExecutionCommitted(CommitSucceeded(_, Some(ev))) =>
      println(
        "  Proof minted : " +
        ev.proof_id() +
        " anchor=" +
        sandbox_short_sha(ev.anchor()) +
        " out_sha=" +
        sandbox_short_sha(ev.output_digest()),
      )
    _ => abort("Step 4 expected minted VerifiedEvidence")
  }

  let apply_ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=apply_params,
      now_ms=1300,
    ) {
    ApprovalPending(t) => t
    _ => abort("Step 4 expected ApprovalPending for deploy.apply")
  }
  match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="agent-deployer",
      note="self-approve",
      now_ms=1310,
    ) {
    ApprovalRejectedBySoD(_) =>
      println("  SoD check    : ApprovalRejectedBySoD (self-approval blocked)")
    _ => abort("Step 4 expected ApprovalRejectedBySoD")
  }
  match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="intern_bob",
      note="intern attempt",
      now_ms=1320,
    ) {
    ApprovalDeniedByMoonPolicy(_) =>
      println("  RBAC check   : ApprovalDeniedByMoonPolicy (intern_bob)")
    _ => abort("Step 4 expected ApprovalDeniedByMoonPolicy")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="sre_alice",
      note="SRE LGTM",
      now_ms=1330,
    ),
  )
  let tamper_lease = match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="sec_carol",
      note="Security LGTM",
      now_ms=1340,
    ) {
    LeaseIssued(l) => l
    _ => abort("Step 4 expected LeaseIssued after 2-of-2 multisig")
  }
  println("  Multisig 2/2 : LeaseIssued -> " + tamper_lease.lease_id)

  // ------------------------------------------------------------------
  // Step 5: Phase A TOCTOU halt -> clean apply -> replay triggers quarantine
  // ------------------------------------------------------------------
  println("\n[Step 5] Phase A TOCTOU Halt, Live Apply & Lease Replay")
  let tampered_params = [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 40),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", "CHG-1201"),
    @agent_guard.text_param("artifact_sha", target_sha),
  ]
  let calls_before_tamper = cb_counter.calls
  match
    engine.execute_guarded(
      lease_id=tamper_lease.lease_id,
      actual_params=tampered_params,
      now_ms=1350,
      executor=exec_fn,
    ) {
    PreExecutionIntercepted(TamperedPayloadHalted(exp, act)) => {
      let delta = cb_counter.calls - calls_before_tamper
      println(
        "  TOCTOU halt  : TamperedPayloadHalted(mismatch=" +
        (exp != act).to_string() +
        "), executor_delta=" +
        delta.to_string() +
        ", prod_mutations=" +
        sandbox.prod_mutation_count.to_string(),
      )
    }
    _ => abort("Step 5 expected TamperedPayloadHalted")
  }

  let clean_ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=apply_params,
      now_ms=1400,
    ) {
    ApprovalPending(t) => t
    _ => abort("Step 5 expected second deploy.apply ticket")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=clean_ticket.ticket_id,
      approver_id="sre_alice",
      note="SRE LGTM",
      now_ms=1410,
    ),
  )
  let clean_lease = match
    engine.approve_ticket(
      ticket_id=clean_ticket.ticket_id,
      approver_id="sec_carol",
      note="Sec LGTM",
      now_ms=1420,
    ) {
    LeaseIssued(l) => l
    _ => abort("Step 5 expected clean lease")
  }
  let replicas_before = sandbox.prod_replicas
  match
    engine.execute_guarded(
      lease_id=clean_lease.lease_id,
      actual_params=apply_params,
      now_ms=1430,
      executor=exec_fn,
    ) {
    ExecutionCommitted(CommitSucceeded(_, None)) =>
      println(
        "  Live apply   : replicas " +
        replicas_before.to_string() +
        "->" +
        sandbox.prod_replicas.to_string() +
        ", prod_mutations=" +
        sandbox.prod_mutation_count.to_string() +
        ", active=" +
        sandbox_short_sha(sandbox.active_artifact_sha),
      )
    _ => abort("Step 5 expected CommitSucceeded")
  }

  let calls_before_replay = cb_counter.calls
  match
    engine.execute_guarded(
      lease_id=clean_lease.lease_id,
      actual_params=apply_params,
      now_ms=1440,
      executor=exec_fn,
    ) {
    PreExecutionIntercepted(LeaseReplayBlocked(_)) => {
      let replay_delta = cb_counter.calls - calls_before_replay
      println(
        "  Replay halt  : LeaseReplayBlocked, executor_delta=" +
        replay_delta.to_string() +
        ", prod_mutations=" +
        sandbox.prod_mutation_count.to_string() +
        ", quarantined=" +
        engine.is_quarantined().to_string(),
      )
    }
    _ => abort("Step 5 expected LeaseReplayBlocked")
  }

  // ------------------------------------------------------------------
  // Step 6: Split host-bridge protocol + Dual-Track Breaker
  // ------------------------------------------------------------------
  println("\n[Step 6] Split Host-Bridge Permit & Dual-Track Breaker")
  let bridge_engine = build_demo_engine()
  let bridge_sandbox = new_demo_sandbox(valid_manifest)
  let bridge_lease = match
    bridge_engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=2000,
    ) {
    LeaseGranted(l) => l
    _ => abort("Step 6 expected bridge lease")
  }
  let permit = match
    bridge_engine.authorize_execution(
      lease_id=bridge_lease.lease_id,
      actual_params=dry_params,
      now_ms=2010,
    ) {
    AuthorizePermitted(p) => p
    _ => abort("Step 6 expected AuthorizePermitted")
  }
  let host_fb = execute_sandbox_tool(bridge_sandbox, permit.invocation())
  let bridge_commit1 = bridge_engine.commit_execution(
    permit~,
    feedback=host_fb,
    now_ms=2020,
  )
  match bridge_commit1 {
    CommitSucceeded(_, Some(ev)) =>
      println(
        "  Host bridge  : permit=" +
        permit.permit_id() +
        " -> CommitSucceeded(proof=" +
        ev.proof_id() +
        ")",
      )
    _ => abort("Step 6 expected host-bridge CommitSucceeded")
  }
  let bridge_commit2 = bridge_engine.commit_execution(
    permit~,
    feedback=host_fb,
    now_ms=2025,
  )
  match bridge_commit2 {
    CommitPermitReplayBlocked(_) =>
      println("  Permit replay: CommitPermitReplayBlocked on second commit")
    _ => abort("Step 6 expected CommitPermitReplayBlocked")
  }

  let transient_engine = build_demo_engine()
  let transient_counter : CallbackCounter = { calls: 0, }
  let transient_exec = make_counted_executor(bridge_sandbox, transient_counter)
  set_sandbox_faults(bridge_sandbox, true, false)
  ignore(
    transient_engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=2100,
      executor=transient_exec,
    ),
  )
  ignore(
    transient_engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=2150,
      executor=transient_exec,
    ),
  )
  match
    transient_engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=2200,
      executor=transient_exec,
    ) {
    CallBlockedBeforeLease(BlockedByTransientBreaker(until_ms, _)) =>
      println(
        "  Track A open : BlockedByTransientBreaker(until=" +
        until_ms.to_string() +
        "ms), risk_score=" +
        transient_engine.risk_score().to_string(),
      )
    _ => abort("Step 6 expected BlockedByTransientBreaker")
  }
  set_sandbox_faults(bridge_sandbox, false, false)
  ignore(
    transient_engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=4200,
      executor=transient_exec,
    ),
  )
  let healed_state = @moonresilience.breaker_state_name(
    transient_engine.transient_breaker_state(),
  )
  println(
    "  Track A heal : +2000ms HalfOpen probe -> state=" +
    healed_state +
    ", risk_score=" +
    transient_engine.risk_score().to_string(),
  )

  match
    engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=3601440,
      executor=exec_fn,
    ) {
    CallBlockedBeforeLease(BlockedByQuarantine(_)) =>
      println(
        "  Track B lock : +3600000ms SecurityQuarantined stays LOCKED, " +
        "prod_mutations=" +
        sandbox.prod_mutation_count.to_string(),
      )
    _ => abort("Step 6 expected permanent BlockedByQuarantine")
  }

  // ------------------------------------------------------------------
  // Step 7: @moonpod quota, LIFO Saga rollback & Hash-Chain audit
  // ------------------------------------------------------------------
  println("\n[Step 7] @moonpod Quota, Reverse LIFO Saga & Hash-Chain Audit")
  println(
    "  @moonpod     : remaining_calls=" +
    engine.moonpod_remaining_calls().to_string() +
    ", remaining_bytes=" +
    engine.moonpod_remaining_bytes().to_string(),
  )
  let saga_plan = engine.plan_compensations()
  println("  Saga LIFO    : " + saga_plan.length().to_string() + " step(s)")
  for step in saga_plan {
    println(
      "    - step #" +
      step.step_seq.to_string() +
      ": " +
      step.original_tool +
      " -> " +
      step.compensation_tool,
    )
  }
  match engine.verify_audit_integrity() {
    IntegrityValid(n) =>
      println(
        "  Audit verify : IntegrityValid(" +
        n.to_string() +
        " hash-chained entries)",
      )
    HashChainBroken(seq, msg) =>
      println("  Audit broken : seq=" + seq.to_string() + " " + msg)
  }

  let orig_entries = engine.audit_entries()
  let tampered_entries : Array[@agent_guard.LedgerEntry] = []
  let mut idx = 0
  while idx < orig_entries.length() {
    let e = orig_entries[idx]
    if idx == 2 {
      tampered_entries.push({
        seq: e.seq,
        timestamp_ms: e.timestamp_ms,
        kind: e.kind,
        tool_name: e.tool_name,
        payload_digest: e.payload_digest,
        detail: "tampered_by_attacker",
        prev_hash: e.prev_hash,
        entry_hash: e.entry_hash,
      })
    } else {
      tampered_entries.push(e)
    }
    idx = idx + 1
  }
  let tampered_ledger : @agent_guard.AuditLedger = {
    entries: tampered_entries,
  }
  match @agent_guard.verify_ledger_chain(tampered_ledger) {
    HashChainBroken(seq, _) =>
      println(
        "  Tamper check : HashChainBroken pinpointed at seq=" +
        seq.to_string(),
      )
    IntegrityValid(_) => abort("Step 7 expected HashChainBroken")
  }
}
