// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
fn test_dry_run_contract() -> @agent_guard.ToolContract {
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
    projection: @agent_guard.ProjectInvoke(estimated_output_bytes=200),
    required_approvals: 0,
    approval_resource_param: Some("env"),
    reversible_compensation_tool: None,
  }
}

///|
fn test_deploy_apply_contract() -> @agent_guard.ToolContract {
  {
    tool_name: "deploy.apply",
    rules: [
      {
        name: "env",
        required: true,
        kind: @agent_guard.EnumAllowlist(["staging", "prod", "dr-site"]),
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
      estimated_bytes=400,
    ),
    required_approvals: 2,
    approval_resource_param: Some("env"),
    reversible_compensation_tool: Some("deploy.rollback"),
  }
}

///|
fn test_stage_config_contract() -> @agent_guard.ToolContract {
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
    projection: @agent_guard.ProjectInvoke(estimated_output_bytes=100),
    required_approvals: 0,
    approval_resource_param: None,
    reversible_compensation_tool: Some("config.unstage"),
  }
}

///|
fn test_approver_policy() -> @moon_policy.Policy {
  @moon_policy.Policy(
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
}

///|
fn build_test_engine(
  max_calls? : Int = 20,
  max_io_bytes? : Int = 2000,
  failure_threshold? : Int = 2,
  success_threshold? : Int = 1,
  open_window_ms? : Int = 2000,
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
    max_calls~,
    max_io_bytes~,
  )
  let breaker = @moonresilience.new_circuit_breaker(
    @moonresilience.circuit_breaker_config(
      failure_threshold, success_threshold, open_window_ms, 1,
    ),
  )
  let engine = @agent_guard.GuardEngine::new(
    moonpod_policy~,
    approver_policy=test_approver_policy(),
    resilience_breaker=breaker,
  )
  engine.register_contract(test_dry_run_contract())
  engine.register_contract(test_deploy_apply_contract())
  engine.register_contract(test_stage_config_contract())
  engine
}

///|
fn valid_dry_run_params(sha : String) -> Array[@agent_guard.ParamEntry] {
  [
    @agent_guard.text_param("artifact_sha", sha),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("env", "prod"),
  ]
}

///|
fn valid_apply_params(
  sha : String,
  replicas : Int,
) -> Array[@agent_guard.ParamEntry] {
  [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", replicas),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", "CHG-1130"),
    @agent_guard.text_param("artifact_sha", sha),
  ]
}

///|
fn run_dry_run_evidence(
  engine : @agent_guard.GuardEngine,
  sha : String,
  now_ms : Int,
) -> Unit {
  let params = valid_dry_run_params(sha)
  let lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms~,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected direct lease for deploy.dry_run")
  }
  match
    engine.execute_with_lease(
      lease_id=lease.lease_id,
      actual_params=params,
      outcome=@agent_guard.Succeeded("dry_run verified"),
      now_ms=now_ms + 10,
    ) {
    ExecutionSucceeded(_) => ()
    _ => abort("expected dry_run execution to succeed")
  }
}

///|
test "1. FIPS 180-4 SHA-256 test vectors including block boundaries and UTF-8" {
  assert_eq(
    @agent_guard.sha256_hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    @agent_guard.sha256_hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  assert_eq(
    @agent_guard.sha256_hex(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    ),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )
  assert_eq(
    @agent_guard.sha256_hex(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ),
    "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
  )
  assert_eq(
    @agent_guard.sha256_hex("生产发布守卫"),
    "aa12768c7dd5f0ba787687f3840316f92aa3c8ce036d80912306c07d310f5c1f",
  )
}

///|
test "2. canonical payload determinism and length-prefixed anti-collision" {
  let p1 = @agent_guard.canonicalize_call("deploy.apply", [
    @agent_guard.int_param("replicas", 4),
    @agent_guard.text_param("env", "prod"),
    @agent_guard.bool_param("canary", true),
  ])
  let p2 = @agent_guard.canonicalize_call("deploy.apply", [
    @agent_guard.bool_param("canary", true),
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 4),
  ])
  assert_eq(p1.canonical_text, p2.canonical_text)
  assert_eq(p1.payload_digest, p2.payload_digest)

  let c1 = @agent_guard.canonicalize_call("tool.x", [
    @agent_guard.text_param("a", "1;1:b=str:1:2"),
  ])
  let c2 = @agent_guard.canonicalize_call("tool.x", [
    @agent_guard.text_param("a", "1"),
    @agent_guard.text_param("b", "2"),
  ])
  assert_true(c1.canonical_text != c2.canonical_text)
  assert_true(c1.payload_digest != c2.payload_digest)

  let typed_int = @agent_guard.canonicalize_call("tool.x", [
    @agent_guard.int_param("n", 42),
  ])
  let typed_str = @agent_guard.canonicalize_call("tool.x", [
    @agent_guard.text_param("n", "42"),
  ])
  assert_true(typed_int.payload_digest != typed_str.payload_digest)
}

///|
test "3. workspace path blocks multi-encoded traversal, backslash, NUL, prefix bypass and folds valid segments" {
  assert_true(
    @agent_guard.canonicalize_workspace_path(
      "/workspace/%252e%252e/etc/shadow", "/workspace",
    )
    is @agent_guard.UnsafePath(_),
  )
  assert_true(
    @agent_guard.canonicalize_workspace_path(
      "/workspace\\..\\etc\\passwd", "/workspace",
    )
    is @agent_guard.UnsafePath(_),
  )
  assert_true(
    @agent_guard.canonicalize_workspace_path(
      "/workspace/config%00.yaml", "/workspace",
    )
    is @agent_guard.UnsafePath("percent_encoded_control_or_nul"),
  )
  assert_true(
    @agent_guard.canonicalize_workspace_path(
      "/workspace_evil/config.yaml", "/workspace",
    )
    is @agent_guard.UnsafePath("outside_allowed_root"),
  )
  assert_eq(
    @agent_guard.canonicalize_workspace_path(
      "/workspace/releases/./v1/../pay-v2.yaml", "/workspace",
    ),
    @agent_guard.SafeCanonicalPath("/workspace/releases/pay-v2.yaml"),
  )
}

///|
test "4. lexical command injection blocks metachars, quotes, newlines, and option smuggling" {
  assert_eq(
    @agent_guard.detect_command_injection("pay-v2; rm -rf /"),
    Some("shell_metacharacter_detected"),
  )
  assert_eq(
    @agent_guard.detect_command_injection("pay-v2 | cat /etc/passwd"),
    Some("shell_metacharacter_detected"),
  )
  assert_eq(
    @agent_guard.detect_command_injection("pay-v2 'quoted'"),
    Some("quote_injection_detected"),
  )
  assert_eq(
    @agent_guard.detect_command_injection("pay-v2\nwhoami"),
    Some("newline_injection_detected"),
  )
  assert_eq(
    @agent_guard.detect_command_injection("pay-v2 --config=/etc/evil.yaml"),
    Some("option_smuggling_after_whitespace"),
  )
  assert_eq(
    @agent_guard.detect_command_injection("--config=/etc/evil.yaml"),
    Some("dangerous_option_smuggling"),
  )
  assert_eq(@agent_guard.detect_command_injection("pay-v2.yaml"), None)
}

///|
test "5. cross-field invariants block prod without ticket or excess replicas while allowing staging" {
  let contract = test_deploy_apply_contract()
  let (_, prod_violations) = @agent_guard.validate_contract(contract, [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 12),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", ""),
    @agent_guard.text_param("artifact_sha", "sha256:9f86"),
  ])
  assert_eq(prod_violations.length(), 2)
  assert_true(
    prod_violations[0]
    is @agent_guard.CrossFieldInvariantViolated("prod_requires_change_ticket", _),
  )
  assert_true(
    prod_violations[1]
    is @agent_guard.CrossFieldInvariantViolated("prod_replicas_cap", _),
  )

  let (staging_norm, staging_violations) = @agent_guard.validate_contract(
    contract,
    [
      @agent_guard.text_param("env", "staging"),
      @agent_guard.int_param("replicas", 12),
      @agent_guard.text_param("config_path", "/workspace/releases/./pay-v2.yaml"),
      @agent_guard.text_param("change_ticket", ""),
      @agent_guard.text_param("artifact_sha", "sha256:9f86"),
    ],
  )
  assert_eq(staging_violations.length(), 0)
  assert_eq(
    @agent_guard.find_param(staging_norm, "config_path"),
    Some(@agent_guard.Text("/workspace/releases/pay-v2.yaml")),
  )
}

///|
test "6. duplicate parameter keys are blocked deterministically" {
  let contract = test_deploy_apply_contract()
  let (_, violations) = @agent_guard.validate_contract(contract, [
    @agent_guard.text_param("env", "staging"),
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 2),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("artifact_sha", "sha256:9f86"),
  ])
  assert_eq(violations.length(), 1)
  assert_eq(violations[0], @agent_guard.DuplicateParameter("env"))
}

///|
test "7. composed moonpod resource policy denies unauthorized scope and deducts call and byte budgets" {
  let engine = build_test_engine(max_calls=5, max_io_bytes=1000)
  assert_eq(engine.moonpod_remaining_calls(), 5)
  assert_eq(engine.moonpod_remaining_bytes(), 1000)

  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  assert_eq(engine.moonpod_remaining_calls(), 4)
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let denied = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=[
      @agent_guard.text_param("env", "dr-site"),
      @agent_guard.int_param("replicas", 2),
      @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
      @agent_guard.text_param("change_ticket", "CHG-1130"),
      @agent_guard.text_param("artifact_sha", "sha256:9f86"),
    ],
    now_ms=1050,
  )
  assert_true(denied is @agent_guard.BlockedByMoonpod(_))
  assert_eq(engine.moonpod_remaining_calls(), 3)
  assert_eq(engine.moonpod_remaining_bytes(), 800)
}

///|
test "8. cross-step causal prerequisite requires matching dry_run artifact_sha evidence" {
  let engine = build_test_engine()
  let blocked_initial = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params("sha256:9f86", 4),
    now_ms=1000,
  )
  assert_eq(
    blocked_initial,
    @agent_guard.BlockedByPrerequisite("deploy.dry_run", "sha256:9f86"),
  )

  run_dry_run_evidence(engine, "sha256:other", 1100)
  let blocked_mismatch = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params("sha256:9f86", 4),
    now_ms=1200,
  )
  assert_eq(
    blocked_mismatch,
    @agent_guard.BlockedByPrerequisite("deploy.dry_run", "sha256:9f86"),
  )

  // Reset risk_score below escalation threshold via fresh engine to verify clean unlock
  let clean_engine = build_test_engine()
  run_dry_run_evidence(clean_engine, "sha256:9f86", 1000)
  let unlocked = clean_engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params("sha256:9f86", 4),
    now_ms=1100,
  )
  assert_true(unlocked is @agent_guard.ApprovalPending(_))
}

///|
test "9. separation of duties blocks self-approval and increments risk score" {
  let engine = build_test_engine()
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params("sha256:9f86", 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }
  assert_eq(engine.risk_score(), 0)
  let sod_res = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="agent-deployer",
    note="self-approve attempt",
    now_ms=1150,
  )
  assert_true(sod_res is @agent_guard.ApprovalRejectedBySoD(_))
  assert_eq(engine.risk_score(), 2)
}

///|
test "10. moon_policy RBAC gates approvers and enforces 2-of-2 distinct multisig quorum" {
  let engine = build_test_engine()
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params("sha256:9f86", 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }

  let denied = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="intern_bob",
    note="intern attempt",
    now_ms=1120,
  )
  assert_true(denied is @agent_guard.ApprovalDeniedByMoonPolicy(_))

  let first = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="sre_alice",
    note="SRE verified",
    now_ms=1130,
  )
  assert_true(first is @agent_guard.StillPending(_, 1))

  let dup = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="sre_alice",
    note="duplicate sign",
    now_ms=1140,
  )
  assert_true(dup is @agent_guard.ApprovalAlreadySigned(_))

  let second = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="sec_carol",
    note="Security verified",
    now_ms=1150,
  )
  assert_true(second is @agent_guard.LeaseIssued(_))
}

///|
test "11. expired ticket calls moonpod reject and releases reserved byte budget" {
  let engine = build_test_engine(max_io_bytes=1000)
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params("sha256:9f86", 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }
  assert_eq(engine.moonpod_remaining_bytes(), 400)

  let expired = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="sre_alice",
    note="too late",
    now_ms=61101,
  )
  assert_eq(expired, @agent_guard.TicketExpired(ticket.ticket_id))
  assert_eq(engine.moonpod_remaining_bytes(), 800)
}

///|
test "12. approver ticket rejection calls moonpod reject and releases reserved byte budget" {
  let engine = build_test_engine(max_io_bytes=1000)
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params("sha256:9f86", 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }
  assert_eq(engine.moonpod_remaining_bytes(), 400)

  let rejected = engine.reject_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="sre_alice",
    reason="change window frozen",
    now_ms=1200,
  )
  assert_true(rejected is @agent_guard.TicketCancelled(_))
  assert_eq(engine.moonpod_remaining_bytes(), 800)
}

///|
test "13. TOCTOU parameter tampering at execution point is halted via SHA-256 mismatch" {
  let engine = build_test_engine()
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params("sha256:9f86", 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sre_alice",
      note="ok",
      now_ms=1120,
    ),
  )
  let lease = match
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sec_carol",
      note="ok",
      now_ms=1130,
    ) {
    LeaseIssued(l) => l
    _ => abort("expected execution lease")
  }

  let tampered = engine.execute_with_lease(
    lease_id=lease.lease_id,
    actual_params=valid_apply_params("sha256:9f86", 40),
    outcome=@agent_guard.Succeeded("should not execute"),
    now_ms=1140,
  )
  match tampered {
    TamperedPayloadHalted(expected, actual) => assert_true(expected != actual)
    _ => abort("expected TamperedPayloadHalted")
  }
  assert_eq(engine.risk_score(), 3)
}

///|
test "14. linear one-time execution lease blocks second replay attempt" {
  let engine = build_test_engine()
  let params = valid_dry_run_params("sha256:9f86")
  let lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected lease")
  }
  let first = engine.execute_with_lease(
    lease_id=lease.lease_id,
    actual_params=params,
    outcome=@agent_guard.Succeeded("dry_run ok"),
    now_ms=1010,
  )
  assert_eq(first, @agent_guard.ExecutionSucceeded("dry_run ok"))

  let replay = engine.execute_with_lease(
    lease_id=lease.lease_id,
    actual_params=params,
    outcome=@agent_guard.Succeeded("replayed"),
    now_ms=1020,
  )
  match replay {
    LeaseReplayBlocked(_) => ()
    _ => abort("expected LeaseReplayBlocked")
  }
  assert_eq(engine.risk_score(), 3)
}

///|
test "15. execution lease TTL expiration blocks stale execution" {
  let engine = build_test_engine()
  let params = valid_dry_run_params("sha256:9f86")
  let lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected lease")
  }
  let expired = engine.execute_with_lease(
    lease_id=lease.lease_id,
    actual_params=params,
    outcome=@agent_guard.Succeeded("too late"),
    now_ms=31001,
  )
  assert_true(expired is @agent_guard.LeaseExpired(_))
  let second_attempt = engine.execute_with_lease(
    lease_id=lease.lease_id,
    actual_params=params,
    outcome=@agent_guard.Succeeded("still expired"),
    now_ms=31002,
  )
  match second_attempt {
    LeaseReplayBlocked(_) => ()
    _ => abort("expected consumed expired lease to return LeaseReplayBlocked")
  }
}

///|
test "16. transient failures open moonresilience circuit breaker and self-heal via HalfOpen without adding security risk" {
  let engine = build_test_engine(
    failure_threshold=2,
    success_threshold=1,
    open_window_ms=2000,
  )
  let params = valid_dry_run_params("sha256:9f86")

  let l1 = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected first lease")
  }
  let f1 = engine.execute_with_lease(
    lease_id=l1.lease_id,
    actual_params=params,
    outcome=@agent_guard.TransientFailure("upstream 503"),
    now_ms=1010,
  )
  assert_eq(f1, @agent_guard.ExecutionTransientFailed("upstream 503", false))
  assert_true(engine.transient_breaker_state() is @moonresilience.Closed)

  let l2 = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1100,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected second lease")
  }
  let f2 = engine.execute_with_lease(
    lease_id=l2.lease_id,
    actual_params=params,
    outcome=@agent_guard.TransientFailure("upstream timeout"),
    now_ms=1110,
  )
  assert_eq(f2, @agent_guard.ExecutionTransientFailed("upstream timeout", true))
  assert_true(engine.transient_breaker_state() is @moonresilience.Open)
  assert_eq(engine.risk_score(), 0)

  let rejected = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params~,
    now_ms=2000,
  )
  assert_true(rejected is @agent_guard.BlockedByTransientBreaker(3110, _))
  assert_eq(engine.risk_score(), 0)

  let probe_lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=3200,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected half-open probe lease")
  }
  assert_true(engine.transient_breaker_state() is @moonresilience.HalfOpen)

  let healed = engine.execute_with_lease(
    lease_id=probe_lease.lease_id,
    actual_params=params,
    outcome=@agent_guard.Succeeded("recovered"),
    now_ms=3210,
  )
  assert_eq(healed, @agent_guard.ExecutionSucceeded("recovered"))
  assert_true(engine.transient_breaker_state() is @moonresilience.Closed)
  assert_eq(engine.risk_score(), 0)
  assert_false(engine.is_quarantined())
}

///|
test "17. security probing risk triggers DynamicEscalation on low-risk auto-allowed tool" {
  let engine = build_test_engine()
  // Trigger two contract violations (risk_score = 2 >= escalation_threshold = 2)
  ignore(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", "sha256:9f86"),
        @agent_guard.text_param(
          "config_path", "/workspace/%252e%252e/etc/shadow",
        ),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1000,
    ),
  )
  ignore(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", "sha256:9f86"),
        @agent_guard.text_param("config_path", "/workspace_evil/p.yaml"),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1010,
    ),
  )
  assert_eq(engine.risk_score(), 2)
  assert_true(engine.is_escalated())
  assert_false(engine.is_quarantined())

  // deploy.dry_run is normally Allow in moonpod, but must now escalate to ApprovalPending
  let escalated = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=valid_dry_run_params("sha256:9f86"),
    now_ms=1020,
  )
  match escalated {
    ApprovalPending(ticket) => {
      assert_true(ticket.escalated_by_risk)
      assert_eq(ticket.moonpod_request_id, None)
      assert_eq(ticket.required_approvals, 1)
    }
    _ => abort("expected DynamicEscalation to return ApprovalPending")
  }
}

///|
test "18. breaching security threshold locks permanent SecurityQuarantined without half-open recovery" {
  let engine = build_test_engine()
  // 2 contract violations (+2) + 1 replay/tamper (+3) = 5 >= quarantine_threshold(5)
  let params = valid_dry_run_params("sha256:9f86")
  let lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected lease")
  }
  ignore(
    engine.execute_with_lease(
      lease_id=lease.lease_id,
      actual_params=params,
      outcome=@agent_guard.SecurityViolation("attempted sandbox escape"),
      now_ms=1010,
    ),
  )
  ignore(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", "sha256:9f86"),
        @agent_guard.text_param("config_path", "/etc/passwd"),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1020,
    ),
  )
  ignore(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", "sha256:9f86"),
        @agent_guard.text_param("config_path", "/etc/shadow"),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1030,
    ),
  )
  assert_true(engine.is_quarantined())
  assert_eq(engine.risk_score(), 5)

  // Advance virtual clock by +3,600,000 ms (1 hour): still permanently blocked!
  let after_hour = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params~,
    now_ms=3601030,
  )
  match after_hour {
    BlockedByQuarantine(_) => ()
    _ => abort("expected permanent BlockedByQuarantine after +3600000ms")
  }
  let exec_after_hour = engine.execute_with_lease(
    lease_id=lease.lease_id,
    actual_params=params,
    outcome=@agent_guard.Succeeded("blocked"),
    now_ms=3601040,
  )
  match exec_after_hour {
    BlockedByQuarantine(_) => ()
    _ => abort("expected execute_with_lease to remain BlockedByQuarantine")
  }
}

///|
test "19. plan_compensations outputs reverse LIFO Saga rollback actions" {
  let engine = build_test_engine()
  // Step 1: reversible config.stage
  let stage_params = [
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
  ]
  let stage_lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="config.stage",
      params=stage_params,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected config.stage lease")
  }
  ignore(
    engine.execute_with_lease(
      lease_id=stage_lease.lease_id,
      actual_params=stage_params,
      outcome=@agent_guard.Succeeded("staged"),
      now_ms=1010,
    ),
  )

  // Step 2: dry_run evidence + approved reversible deploy.apply
  run_dry_run_evidence(engine, "sha256:9f86", 1020)
  let apply_params = valid_apply_params("sha256:9f86", 4)
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=apply_params,
      now_ms=1050,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected deploy.apply ticket")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sre_alice",
      note="ok",
      now_ms=1060,
    ),
  )
  let apply_lease = match
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sec_carol",
      note="ok",
      now_ms=1070,
    ) {
    LeaseIssued(l) => l
    _ => abort("expected deploy.apply lease")
  }
  ignore(
    engine.execute_with_lease(
      lease_id=apply_lease.lease_id,
      actual_params=apply_params,
      outcome=@agent_guard.Succeeded("deployed"),
      now_ms=1080,
    ),
  )

  let plan = engine.plan_compensations()
  assert_eq(plan.length(), 2)
  assert_eq(plan[0].step_seq, 2)
  assert_eq(plan[0].original_tool, "deploy.apply")
  assert_eq(plan[0].compensation_tool, "deploy.rollback")
  assert_eq(plan[1].step_seq, 1)
  assert_eq(plan[1].original_tool, "config.stage")
  assert_eq(plan[1].compensation_tool, "config.unstage")
}

///|
test "20. SHA-256 hash-chain audit ledger verifies intact chain and pinpoints mid-chain tampering" {
  let engine = build_test_engine()
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  let apply_params = valid_apply_params("sha256:9f86", 4)
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=apply_params,
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected ticket")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sre_alice",
      note="ok",
      now_ms=1110,
    ),
  )
  ignore(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sec_carol",
      note="ok",
      now_ms=1120,
    ),
  )

  let entries = engine.audit_entries()
  assert_true(entries.length() >= 5)
  assert_eq(
    engine.verify_audit_integrity(),
    @agent_guard.IntegrityValid(entries.length()),
  )

  // Tamper entry #3 (index 2, seq == 3) detail field while leaving stored hashes unchanged
  let tampered_entries : Array[@agent_guard.LedgerEntry] = []
  let mut i = 0
  while i < entries.length() {
    let e = entries[i]
    if i == 2 {
      tampered_entries.push({
        seq: e.seq,
        timestamp_ms: e.timestamp_ms,
        kind: e.kind,
        tool_name: e.tool_name,
        payload_digest: e.payload_digest,
        detail: "tampered_audit_detail",
        prev_hash: e.prev_hash,
        entry_hash: e.entry_hash,
      })
    } else {
      tampered_entries.push(e)
    }
    i = i + 1
  }
  let tampered_ledger : @agent_guard.AuditLedger = { entries: tampered_entries }
  match @agent_guard.verify_ledger_chain(tampered_ledger) {
    HashChainBroken(seq, _) => assert_eq(seq, 3)
    _ => abort("expected HashChainBroken at seq 3")
  }
}

///|
test "21. approving pending ticket after SecurityQuarantined cancels ticket and releases moonpod bytes" {
  let engine = build_test_engine(max_io_bytes=1000)
  run_dry_run_evidence(engine, "sha256:9f86", 1000)
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params("sha256:9f86", 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }
  assert_eq(engine.moonpod_remaining_bytes(), 400)

  // Drive session into SecurityQuarantined while ticket stays Pending
  assert_true(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="agent-deployer",
      note="sod attempt",
      now_ms=1110,
    )
    is @agent_guard.ApprovalRejectedBySoD(_),
  )
  assert_true(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="intern_bob",
      note="unauthorized attempt",
      now_ms=1120,
    )
    is @agent_guard.ApprovalDeniedByMoonPolicy(_),
  )
  assert_true(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", "sha256:9f86"),
        @agent_guard.text_param("config_path", "/etc/passwd"),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1130,
    )
    is @agent_guard.BlockedByContract(_),
  )
  assert_true(engine.is_quarantined())
  assert_eq(ticket.status, @agent_guard.Pending)
  assert_eq(engine.moonpod_remaining_bytes(), 400)

  // Authorized approver attempts to approve pending ticket after quarantine
  let post_quarantine = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="sre_alice",
    note="post-quarantine approve",
    now_ms=1140,
  )
  match post_quarantine {
    TicketCancelled(msg) => assert_true(msg.has_prefix("session_quarantined:"))
    _ => abort("expected TicketCancelled on quarantined session")
  }
  assert_eq(ticket.status, @agent_guard.Rejected)
  assert_eq(engine.moonpod_remaining_bytes(), 800)
  assert_true(engine.verify_audit_integrity() is @agent_guard.IntegrityValid(_))
}
