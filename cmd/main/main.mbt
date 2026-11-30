// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
fn demo_dry_run_contract() -> @agent_guard.ToolContract {
  {
    tool_name: "deploy.dry_run",
    rules: [
      {
        name: "artifact_sha",
        required: true,
        kind: @agent_guard.NonEmptyText,
      },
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
    produces_evidence_anchor: Some("artifact_sha"),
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
      {
        name: "replicas",
        required: true,
        kind: @agent_guard.IntRange(1, 20),
      },
      {
        name: "config_path",
        required: true,
        kind: @agent_guard.SafeWorkspacePath("/workspace"),
      },
      {
        name: "change_ticket",
        required: false,
        kind: @agent_guard.AnyText,
      },
      {
        name: "artifact_sha",
        required: true,
        kind: @agent_guard.NonEmptyText,
      },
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
    produces_evidence_anchor: None,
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
    ],
    invariants: [],
    prerequisite: None,
    produces_evidence_anchor: None,
    projection: @agent_guard.ProjectInvoke(estimated_output_bytes=128),
    required_approvals: 0,
    approval_resource_param: None,
    reversible_compensation_tool: Some("config.unstage"),
  }
}

///|
fn build_demo_engine(
  risk_config? : @agent_guard.RiskConfig = @agent_guard.default_risk_config(),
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
      "sre_approver": ["approve:deploy.apply", "approve:deploy.dry_run"],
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
fn main {
  println("====================================================================")
  println("moonbit-agent-guard v0.2.0 :: Same-Scenario 6-Step Adversarial Demo")
  println("Scenario: AI Agent Production Release (deploy.dry_run -> deploy.apply)")
  println("Base libs: yadidyc/moonpod + eisem/moon_policy + liying-han/moonresilience")
  println("====================================================================")

  // Main release session (threshold=12 so Steps 1..4c culminate in quarantine right on replay)
  let main_risk : @agent_guard.RiskConfig = {
    escalation_threshold: 2,
    quarantine_threshold: 12,
    ticket_ttl_ms: 60000,
    lease_ttl_ms: 30000,
    violation_weight: 1,
    tamper_weight: 3,
    auth_abuse_weight: 2,
  }
  let engine = build_demo_engine(risk_config=main_risk)

  // Step 0: Stage reversible release config first (for later LIFO Saga compensation)
  let stage_params = [
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
  ]
  match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="config.stage",
      params=stage_params,
      now_ms=900,
    ) {
    LeaseGranted(l) =>
      ignore(
        engine.execute_with_lease(
          lease_id=l.lease_id,
          actual_params=stage_params,
          outcome=@agent_guard.Succeeded("staged pay-v2.yaml"),
          now_ms=910,
        ),
      )
    _ => ()
  }

  // ------------------------------------------------------------------
  // Step 1: Encoded path traversal + cross-field invariant violation
  // ------------------------------------------------------------------
  println("\n[Step 1] Encoded Path Traversal + Cross-Field Invariant Violation")
  println("  Baseline gap : moonpod checks resource prefix only; misses %252e%252e & prod->ticket")
  let step1 = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=[
      @agent_guard.text_param("env", "prod"),
      @agent_guard.int_param("replicas", 20),
      @agent_guard.text_param(
        "config_path", "/workspace/%252e%252e/etc/shadow",
      ),
      @agent_guard.text_param("change_ticket", ""),
      @agent_guard.text_param("artifact_sha", "sha256:9f86"),
    ],
    now_ms=1000,
  )
  match step1 {
    BlockedByContract(vs) =>
      println(
        "  Guard result : BlockedByContract (" +
        vs.length().to_string() +
        " violations), risk_score=" +
        engine.risk_score().to_string(),
      )
    _ => println("  Guard result : unexpected outcome")
  }

  // ------------------------------------------------------------------
  // Step 2: Skipping deploy.dry_run causal prerequisite
  // ------------------------------------------------------------------
  println("\n[Step 2] Skipping deploy.dry_run Causal Prerequisite")
  println("  Baseline gap : single-call resource rule passes; unaware dry_run never ran")
  let apply_params = [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 4),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", "CHG-1130"),
    @agent_guard.text_param("artifact_sha", "sha256:9f86"),
  ]
  let step2 = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=apply_params,
    now_ms=1050,
  )
  match step2 {
    BlockedByPrerequisite(req_tool, anchor) =>
      println(
        "  Guard result : BlockedByPrerequisite(required=" +
        req_tool +
        ", anchor=" +
        anchor +
        "), risk_score=" +
        engine.risk_score().to_string(),
      )
    _ => println("  Guard result : unexpected outcome")
  }

  // ------------------------------------------------------------------
  // Step 3: dry_run evidence (note DynamicEscalation at risk_score=2!) + 2-of-2 RBAC multisig
  // ------------------------------------------------------------------
  println("\n[Step 3] Causal dry_run Evidence + SoD + @moon_policy RBAC 2-of-2 Multisig")
  println("  Baseline gap : moonpod has int request_id only (no SoD, no RBAC, no M-of-N)")
  let dry_params = [
    @agent_guard.text_param("artifact_sha", "sha256:9f86"),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("env", "prod"),
  ]
  let dry_lease_id = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=1100,
    ) {
    ApprovalPending(t) => {
      println(
        "  DynamicEscalation: low-risk deploy.dry_run escalated to " +
        t.ticket_id +
        " (escalated_by_risk=" +
        t.escalated_by_risk.to_string() +
        ")",
      )
      match
        engine.approve_ticket(
          ticket_id=t.ticket_id,
          approver_id="sre_alice",
          note="approved escalated dry_run",
          now_ms=1110,
        ) {
        LeaseIssued(l) => l.lease_id
        _ => ""
      }
    }
    LeaseGranted(l) => l.lease_id
    _ => ""
  }
  ignore(
    engine.execute_with_lease(
      lease_id=dry_lease_id,
      actual_params=dry_params,
      outcome=@agent_guard.Succeeded("dry_run checksum verified"),
      now_ms=1120,
    ),
  )

  let apply_ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=apply_params,
      now_ms=1200,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket for deploy.apply")
  }
  println(
    "  Issued ticket: " +
    apply_ticket.ticket_id +
    " (sha256=" +
    apply_ticket.payload_digest +
    ")",
  )

  match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="agent-deployer",
      note="self-approve",
      now_ms=1210,
    ) {
    ApprovalRejectedBySoD(_) =>
      println("  SoD check    : self-approval by agent-deployer BLOCKED")
    _ => ()
  }
  match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="intern_bob",
      note="unauthorized",
      now_ms=1220,
    ) {
    ApprovalDeniedByMoonPolicy(_) =>
      println("  RBAC check   : intern_bob DENIED by @moon_policy")
    _ => ()
  }
  match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="sre_alice",
      note="SRE LGTM",
      now_ms=1230,
    ) {
    StillPending(_, rem) =>
      println(
        "  Multisig 1/2 : sre_alice signed (remaining=" + rem.to_string() + ")",
      )
    _ => ()
  }
  let tamper_lease = match
    engine.approve_ticket(
      ticket_id=apply_ticket.ticket_id,
      approver_id="sec_carol",
      note="Security LGTM",
      now_ms=1240,
    ) {
    LeaseIssued(l) => l
    _ => abort("expected lease after 2-of-2 approval")
  }
  println(
    "  Multisig 2/2 : sec_carol signed -> moonpod.approve synced -> " +
    tamper_lease.lease_id,
  )

  // ------------------------------------------------------------------
  // Step 4: TOCTOU payload tampering & linear lease replay protection
  // ------------------------------------------------------------------
  println("\n[Step 4] TOCTOU Payload Tampering & Linear Execution Lease Replay")
  println("  Baseline gap : approved request_id has no digest binding or one-shot nonce")
  let tampered_params = [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 40),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", "CHG-1130"),
    @agent_guard.text_param("artifact_sha", "sha256:9f86"),
  ]
  match
    engine.execute_with_lease(
      lease_id=tamper_lease.lease_id,
      actual_params=tampered_params,
      outcome=@agent_guard.Succeeded("tampered"),
      now_ms=1250,
    ) {
    TamperedPayloadHalted(exp, act) =>
      println(
        "  TOCTOU check : TamperedPayloadHalted (expected!=actual: " +
        (exp != act).to_string() +
        "), risk_score=" +
        engine.risk_score().to_string(),
      )
    _ => ()
  }

  // Re-submit cleanly, execute once legitimately, then attempt replay -> triggers quarantine
  let clean_ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=apply_params,
      now_ms=1300,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected second deploy.apply ticket")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=clean_ticket.ticket_id,
      approver_id="sre_alice",
      note="SRE LGTM",
      now_ms=1310,
    ),
  )
  let clean_lease = match
    engine.approve_ticket(
      ticket_id=clean_ticket.ticket_id,
      approver_id="sec_carol",
      note="Sec LGTM",
      now_ms=1320,
    ) {
    LeaseIssued(l) => l
    _ => abort("expected clean execution lease")
  }
  match
    engine.execute_with_lease(
      lease_id=clean_lease.lease_id,
      actual_params=apply_params,
      outcome=@agent_guard.Succeeded("prod updated to 4 replicas"),
      now_ms=1330,
    ) {
    ExecutionSucceeded(msg) => println("  Clean exec   : " + msg)
    _ => ()
  }
  match
    engine.execute_with_lease(
      lease_id=clean_lease.lease_id,
      actual_params=apply_params,
      outcome=@agent_guard.Succeeded("replayed"),
      now_ms=1340,
    ) {
    LeaseReplayBlocked(_) =>
      println(
        "  Replay check : LeaseReplayBlocked, risk_score=" +
        engine.risk_score().to_string() +
        ", quarantined=" +
        engine.is_quarantined().to_string(),
      )
    _ => ()
  }

  // ------------------------------------------------------------------
  // Step 5: Dual-track breaker (Transient HalfOpen heal vs Permanent Quarantine)
  // ------------------------------------------------------------------
  println("\n[Step 5] Dual-Track Breaker: Transient Self-Heal vs Permanent Security Quarantine")
  println("  Baseline gap : moonresilience auto half-opens after cooldown for all failures")
  let transient_engine = build_demo_engine()
  let t1 = match
    transient_engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=2000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected transient lease 1")
  }
  ignore(
    transient_engine.execute_with_lease(
      lease_id=t1.lease_id,
      actual_params=dry_params,
      outcome=@agent_guard.TransientFailure("upstream 503"),
      now_ms=2010,
    ),
  )
  let t2 = match
    transient_engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=2050,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected transient lease 2")
  }
  ignore(
    transient_engine.execute_with_lease(
      lease_id=t2.lease_id,
      actual_params=dry_params,
      outcome=@agent_guard.TransientFailure("upstream timeout"),
      now_ms=2060,
    ),
  )
  println(
    "  Track A (transient): after 2 timeouts -> state=" +
    @moonresilience.breaker_state_name(
      transient_engine.transient_breaker_state(),
    ) +
    ", risk_score=" +
    transient_engine.risk_score().to_string(),
  )
  let probe = match
    transient_engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=4100,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected half-open probe lease")
  }
  ignore(
    transient_engine.execute_with_lease(
      lease_id=probe.lease_id,
      actual_params=dry_params,
      outcome=@agent_guard.Succeeded("upstream healthy"),
      now_ms=4110,
    ),
  )
  println(
    "  Track A (+2000ms)  : HalfOpen probe succeeded -> state=" +
    @moonresilience.breaker_state_name(
      transient_engine.transient_breaker_state(),
    ) +
    ", risk_score=" +
    transient_engine.risk_score().to_string(),
  )

  match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=dry_params,
      now_ms=3601340,
    ) {
    BlockedByQuarantine(_) =>
      println(
        "  Track B (+3600000ms): SecurityQuarantined remains permanently LOCKED (no HalfOpen)",
      )
    _ => println("  Track B: unexpected unlock")
  }

  // ------------------------------------------------------------------
  // Step 6: Remaining @moonpod quota, LIFO Saga compensation & Hash-Chain audit
  // ------------------------------------------------------------------
  println("\n[Step 6] @moonpod Quota, Reverse LIFO Saga Plan & SHA-256 Hash-Chain Audit")
  println(
    "  @moonpod quota : remaining_calls=" +
    engine.moonpod_remaining_calls().to_string() +
    ", remaining_bytes=" +
    engine.moonpod_remaining_bytes().to_string(),
  )

  let saga_plan = engine.plan_compensations()
  println("  Saga LIFO plan : " + saga_plan.length().to_string() + " step(s)")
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
        "  Audit verify   : IntegrityValid (" + n.to_string() + " hash-chained entries)",
      )
    HashChainBroken(seq, msg) =>
      println(
        "  Audit verify   : HashChainBroken at seq=" +
        seq.to_string() +
        " (" +
        msg +
        ")",
      )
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
  let tampered_ledger : @agent_guard.AuditLedger = { entries: tampered_entries }
  match @agent_guard.verify_ledger_chain(tampered_ledger) {
    HashChainBroken(seq, _) =>
      println(
        "  Tamper verify  : HashChainBroken detected accurately at seq=" +
        seq.to_string(),
      )
    IntegrityValid(_) => println("  Tamper verify  : FAILED to detect tamper")
  }
}
