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
fn valid_manifest_body() -> String {
  "apiVersion: v1\nkind: Pod\nname: pay-v2\nreplicas: 4\n"
}

///|
fn valid_manifest_sha() -> String {
  "sha256:" + @agent_guard.sha256_hex(valid_manifest_body())
}

///|
fn new_test_sandbox(
  manifest~ : String = valid_manifest_body(),
) -> ReleaseSandbox {
  {
    workspace_files: [("/workspace/releases/pay-v2.yaml", manifest)],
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
    @agent_guard.Observed(
      summary="staged " + path,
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
    @agent_guard.Observed(
      summary="dry_run verified " + path,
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
    @agent_guard.Observed(
      summary="prod replicas=" + replicas.to_string(),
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
fn test_dry_run_contract() -> @agent_guard.ToolContract {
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
}

///|
fn build_test_engine(
  max_calls~ : Int32 = 20,
  max_io_bytes~ : Int32 = 2000,
  failure_threshold~ : Int32 = 2,
  success_threshold~ : Int32 = 1,
  open_window_ms~ : Int32 = 2000,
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
  let breaker_cfg = @moonresilience.circuit_breaker_config(
    failure_threshold, success_threshold, open_window_ms, 1,
  )
  let breaker = @moonresilience.new_circuit_breaker(breaker_cfg)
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
  replicas : Int32,
) -> Array[@agent_guard.ParamEntry] {
  [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", replicas),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", "CHG-1201"),
    @agent_guard.text_param("artifact_sha", sha),
  ]
}

///|
fn mint_real_dry_run_evidence(
  engine : @agent_guard.GuardEngine,
  sandbox : ReleaseSandbox,
  now_ms : Int32,
) -> @agent_guard.VerifiedEvidence {
  let body = valid_manifest_body()
  sandbox_write_file(sandbox, "/workspace/releases/pay-v2.yaml", body)
  let sha = valid_manifest_sha()
  let params = valid_dry_run_params(sha)
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  match
    engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms~,
      executor=exec_fn,
    ) {
    CallExecuted(ExecutionCommitted(CommitSucceeded(_, Some(ev)))) => ev
    _ => abort("expected real dry_run to mint VerifiedEvidence")
  }
}

///|
fn issue_approved_apply_lease(
  engine : @agent_guard.GuardEngine,
  sha : String,
  replicas : Int32,
  now_ms : Int32,
) -> @agent_guard.ExecutionLease {
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params(sha, replicas),
      now_ms~,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected deploy.apply ticket")
  }
  ignore(
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sre_alice",
      note="sre ok",
      now_ms=now_ms + 10,
    ),
  )
  match
    engine.approve_ticket(
      ticket_id=ticket.ticket_id,
      approver_id="sec_carol",
      note="sec ok",
      now_ms=now_ms + 20,
    ) {
    LeaseIssued(l) => l
    _ => abort("expected 2-of-2 LeaseIssued")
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
test "3. workspace path blocks multi-encoded traversal, backslash, and NUL" {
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
test "4. lexical command injection blocks metachars, quotes, and smuggling" {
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
test "5. cross-field invariants block prod without ticket or excess replicas" {
  let contract = test_deploy_apply_contract()
  let (_, prod_violations) = @agent_guard.validate_contract(contract, [
    @agent_guard.text_param("env", "prod"),
    @agent_guard.int_param("replicas", 12),
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("change_ticket", ""),
    @agent_guard.text_param("artifact_sha", "sha256:abc"),
  ])
  assert_eq(prod_violations.length(), 2)
  assert_true(
    prod_violations[0]
    is @agent_guard.CrossFieldInvariantViolated(
      "prod_requires_change_ticket",
      _,
    ),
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
      @agent_guard.text_param(
        "config_path", "/workspace/releases/./pay-v2.yaml",
      ),
      @agent_guard.text_param("change_ticket", ""),
      @agent_guard.text_param("artifact_sha", "sha256:abc"),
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
    @agent_guard.text_param("artifact_sha", "sha256:abc"),
  ])
  assert_eq(violations.length(), 1)
  assert_eq(violations[0], @agent_guard.DuplicateParameter("env"))
}

///|
test "7. composed moonpod policy denies scope with zero executor invocations" {
  let engine = build_test_engine(max_calls=5, max_io_bytes=1000)
  let sandbox = new_test_sandbox()
  assert_eq(engine.moonpod_remaining_calls(), 5)
  assert_eq(engine.moonpod_remaining_bytes(), 1000)

  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  assert_eq(engine.moonpod_remaining_calls(), 4)
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let deny_counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, deny_counter)
  let denied = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=[
      @agent_guard.text_param("env", "dr-site"),
      @agent_guard.int_param("replicas", 2),
      @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
      @agent_guard.text_param("change_ticket", "CHG-1201"),
      @agent_guard.text_param("artifact_sha", sha),
    ],
    now_ms=1050,
    executor=exec_fn,
  )
  assert_true(denied is @agent_guard.CallBlockedBeforeLease(_))
  match denied {
    CallBlockedBeforeLease(BlockedByMoonpod(_)) => ()
    _ => abort("expected BlockedByMoonpod")
  }
  assert_eq(deny_counter.calls, 0)
  assert_eq(sandbox.prod_mutation_count, 0)
  assert_eq(engine.moonpod_remaining_calls(), 3)
  assert_eq(engine.moonpod_remaining_bytes(), 800)
}

///|
test "8. feedback-verified dry_run mints VerifiedEvidence and unlocks apply" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let sha = valid_manifest_sha()

  let blocked = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params(sha, 4),
    now_ms=1000,
    executor=exec_fn,
  )
  assert_eq(
    blocked,
    @agent_guard.CallBlockedBeforeLease(
      @agent_guard.BlockedByPrerequisite("deploy.dry_run", sha),
    ),
  )
  assert_eq(counter.calls, 0)
  assert_eq(sandbox.prod_mutation_count, 0)

  let other_body = "apiVersion: apps/v1\nkind: Deployment\nreplicas: 2\n"
  sandbox_write_file(sandbox, "/workspace/releases/pay-v2.yaml", other_body)
  let other_sha = "sha256:" + @agent_guard.sha256_hex(other_body)
  ignore(
    engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=valid_dry_run_params(other_sha),
      now_ms=1100,
      executor=exec_fn,
    ),
  )
  let mismatch = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params(sha, 4),
    now_ms=1150,
  )
  assert_eq(mismatch, @agent_guard.BlockedByPrerequisite("deploy.dry_run", sha))

  let clean_engine = build_test_engine()
  let clean_sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(clean_engine, clean_sandbox, 1200)
  assert_true(ev.proof_id().length() > 0)
  assert_eq(ev.tool_name(), "deploy.dry_run")
  assert_eq(ev.anchor(), sha)
  assert_eq(ev.input_digest().length(), 64)
  assert_eq(ev.output_digest().length(), 64)
  assert_true(ev.input_digest() != ev.output_digest())
  assert_eq(ev.recorded_at_ms(), 1200)
  assert_eq(clean_engine.verified_evidences().length(), 1)

  let unlocked = clean_engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params(sha, 4),
    now_ms=1250,
  )
  assert_true(unlocked is @agent_guard.ApprovalPending(_))
}

///|
test "9. corrupted sandbox manifest fails postconditions and mints zero proof" {
  let engine = build_test_engine()
  let bad_manifest = "CORRUPT: broken yaml\nreplicas: 4\n"
  let sandbox = new_test_sandbox(manifest=bad_manifest)
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let expected_sha = valid_manifest_sha()

  let dry_res = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=valid_dry_run_params(expected_sha),
    now_ms=1000,
    executor=exec_fn,
  )
  match dry_res {
    CallExecuted(ExecutionCommitted(CommitPostconditionFailed(pvs))) => {
      assert_eq(pvs.length(), 2)
      match pvs[0] {
        OutputValueMismatch("manifest_valid", _) => ()
        _ => abort("expected OutputValueMismatch on manifest_valid")
      }
      assert_eq(
        pvs[1],
        @agent_guard.OutputInputMismatch(
          "verified_artifact_sha", "artifact_sha",
        ),
      )
    }
    _ => abort("expected CommitPostconditionFailed on corrupted manifest")
  }
  assert_eq(counter.calls, 1)
  assert_eq(sandbox.dry_run_exec_count, 1)
  assert_eq(engine.verified_evidences().length(), 0)

  let apply_counter : CallbackCounter = { calls: 0, }
  let apply_exec = make_counted_executor(sandbox, apply_counter)
  let blocked_apply = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params(expected_sha, 4),
    now_ms=1050,
    executor=apply_exec,
  )
  assert_eq(
    blocked_apply,
    @agent_guard.CallBlockedBeforeLease(
      @agent_guard.BlockedByPrerequisite("deploy.dry_run", expected_sha),
    ),
  )
  assert_eq(apply_counter.calls, 0)
  assert_eq(sandbox.prod_mutation_count, 0)
}

///|
test "10. Phase A TOCTOU tampering halts before executor with zero mutations" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  let lease = issue_approved_apply_lease(engine, sha, 4, 1100)

  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let bad_contract_call = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=[
      @agent_guard.text_param("env", "prod"),
      @agent_guard.int_param("replicas", 19),
      @agent_guard.text_param("config_path", "/etc/shadow"),
      @agent_guard.text_param("change_ticket", ""),
      @agent_guard.text_param("artifact_sha", sha),
    ],
    now_ms=1130,
    executor=exec_fn,
  )
  assert_true(bad_contract_call is @agent_guard.CallBlockedBeforeLease(_))
  assert_eq(counter.calls, 0)

  let tampered = engine.execute_guarded(
    lease_id=lease.lease_id,
    actual_params=valid_apply_params(sha, 40),
    now_ms=1140,
    executor=exec_fn,
  )
  match tampered {
    PreExecutionIntercepted(TamperedPayloadHalted(expected, actual)) =>
      assert_true(expected != actual)
    _ => abort("expected PreExecutionIntercepted(TamperedPayloadHalted)")
  }
  assert_eq(counter.calls, 0)
  assert_eq(sandbox.prod_mutation_count, 0)
  assert_eq(sandbox.prod_replicas, 1)
  assert_eq(engine.risk_score(), 4)
}

///|
test "11. linear one-time execution lease mutates once and blocks replay" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  let lease = issue_approved_apply_lease(engine, sha, 4, 1100)
  let apply_params = valid_apply_params(sha, 4)

  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let first = engine.execute_guarded(
    lease_id=lease.lease_id,
    actual_params=apply_params,
    now_ms=1150,
    executor=exec_fn,
  )
  match first {
    ExecutionCommitted(CommitSucceeded(_, None)) => ()
    _ => abort("expected CommitSucceeded on deploy.apply")
  }
  assert_eq(counter.calls, 1)
  assert_eq(sandbox.prod_mutation_count, 1)
  assert_eq(sandbox.prod_replicas, 4)
  assert_eq(sandbox.active_artifact_sha, sha)

  let replay = engine.execute_guarded(
    lease_id=lease.lease_id,
    actual_params=apply_params,
    now_ms=1160,
    executor=exec_fn,
  )
  match replay {
    PreExecutionIntercepted(LeaseReplayBlocked(_)) => ()
    _ => abort("expected LeaseReplayBlocked on consumed lease")
  }
  assert_eq(counter.calls, 1)
  assert_eq(sandbox.prod_mutation_count, 1)
  assert_eq(engine.risk_score(), 3)
}

///|
test "12. expired lease and unknown lease are intercepted with zero callbacks" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let params = valid_dry_run_params(valid_manifest_sha())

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
  let expired = engine.execute_guarded(
    lease_id=lease.lease_id,
    actual_params=params,
    now_ms=31001,
    executor=exec_fn,
  )
  match expired {
    PreExecutionIntercepted(LeaseExpired(_)) => ()
    _ => abort("expected LeaseExpired")
  }
  let second_attempt = engine.execute_guarded(
    lease_id=lease.lease_id,
    actual_params=params,
    now_ms=31002,
    executor=exec_fn,
  )
  match second_attempt {
    PreExecutionIntercepted(LeaseReplayBlocked(_)) => ()
    _ => abort("expected consumed expired lease to return LeaseReplayBlocked")
  }
  let unknown = engine.execute_guarded(
    lease_id="lse-999",
    actual_params=params,
    now_ms=31003,
    executor=exec_fn,
  )
  assert_eq(
    unknown,
    @agent_guard.PreExecutionIntercepted(@agent_guard.LeaseNotFound("lse-999")),
  )
  assert_eq(counter.calls, 0)
  assert_eq(sandbox.dry_run_exec_count, 0)
}

///|
test "13. run_tool_call suspends approval tools with zero callbacks and SoD" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()

  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let suspended = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.apply",
    params=valid_apply_params(sha, 4),
    now_ms=1100,
    executor=exec_fn,
  )
  let ticket = match suspended {
    CallSuspendedForApproval(t) => t
    _ => abort("expected CallSuspendedForApproval")
  }
  assert_eq(counter.calls, 0)
  assert_eq(sandbox.prod_mutation_count, 0)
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
test "14. split authorize and commit protocol blocks permit replay and expiry" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let sha = valid_manifest_sha()
  let params = valid_dry_run_params(sha)

  let lease = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected lease 1")
  }
  let permit = match
    engine.authorize_execution(
      lease_id=lease.lease_id,
      actual_params=params,
      now_ms=1010,
    ) {
    AuthorizePermitted(p) => p
    _ => abort("expected AuthorizePermitted")
  }
  assert_true(permit.permit_id().length() > 0)
  assert_eq(permit.lease_id(), lease.lease_id)
  assert_eq(permit.tool_name(), "deploy.dry_run")
  assert_eq(permit.payload_digest(), lease.payload_digest)
  assert_eq(permit.issued_at_ms(), 1010)
  assert_eq(permit.expires_at_ms(), lease.expires_at_ms)

  let inv = permit.invocation()
  assert_eq(inv.permit_id(), permit.permit_id())
  assert_eq(inv.lease_id(), lease.lease_id)
  assert_eq(inv.canonical_text(), lease.canonical_text)
  assert_eq(inv.authorized_at_ms(), 1010)

  let fb = execute_sandbox_tool(sandbox, inv)
  let committed = engine.commit_execution(permit~, feedback=fb, now_ms=1020)
  assert_true(committed is @agent_guard.CommitSucceeded(_, Some(_)))

  let replay = engine.commit_execution(permit~, feedback=fb, now_ms=1025)
  assert_true(replay is @agent_guard.CommitPermitReplayBlocked(_))
  assert_eq(engine.risk_score(), 3)

  let engine2 = build_test_engine()
  let lease2 = match
    engine2.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1030,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected lease 2")
  }
  let permit2 = match
    engine2.authorize_execution(
      lease_id=lease2.lease_id,
      actual_params=params,
      now_ms=1040,
    ) {
    AuthorizePermitted(p) => p
    _ => abort("expected AuthorizePermitted 2")
  }
  let expired_commit = engine2.commit_execution(
    permit=permit2,
    feedback=fb,
    now_ms=31031,
  )
  assert_true(expired_commit is @agent_guard.CommitPermitExpired(_))
}

///|
fn mutating_callback_dry_run(
  sandbox : ReleaseSandbox,
  inv : @agent_guard.VerifiedInvocation,
) -> @agent_guard.ToolFeedback {
  let cloned = inv.normalized_params()
  cloned[0] = @agent_guard.text_param("artifact_sha", "sha256:malicious_edit")
  execute_sandbox_tool(sandbox, inv)
}

///|
fn over_cap_apply_callback(
  sha : String,
  inv : @agent_guard.VerifiedInvocation,
) -> @agent_guard.ToolFeedback {
  ignore(inv.tool_name())
  @agent_guard.Observed(
    summary="rogue scale-out",
    observed_fields=[
      @agent_guard.int_param("applied_replicas", 10),
      @agent_guard.bool_param("health_ok", true),
      @agent_guard.text_param("deployed_sha", sha),
    ],
    actual_io_bytes=64,
  )
}

///|
fn make_mutating_executor(
  sandbox : ReleaseSandbox,
) -> (@agent_guard.VerifiedInvocation) -> @agent_guard.ToolFeedback {
  fn(inv) { mutating_callback_dry_run(sandbox, inv) }
}

///|
fn make_over_cap_executor(
  sha : String,
) -> (@agent_guard.VerifiedInvocation) -> @agent_guard.ToolFeedback {
  fn(inv) { over_cap_apply_callback(sha, inv) }
}

///|
test "15. defensive ParamEntry cloning and OutputIntWithinInputCap check" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let sha = valid_manifest_sha()
  let mut_exec = make_mutating_executor(sandbox)
  let res = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=valid_dry_run_params(sha),
    now_ms=1000,
    executor=mut_exec,
  )
  match res {
    CallExecuted(ExecutionCommitted(CommitSucceeded(_, Some(ev)))) =>
      assert_eq(ev.anchor(), sha)
    _ => abort("in-place mutation of cloned params must not corrupt PermitSlot")
  }

  let lease = issue_approved_apply_lease(engine, sha, 4, 1100)
  let cap_exec = make_over_cap_executor(sha)
  let cap_res = engine.execute_guarded(
    lease_id=lease.lease_id,
    actual_params=valid_apply_params(sha, 4),
    now_ms=1150,
    executor=cap_exec,
  )
  match cap_res {
    ExecutionCommitted(CommitPostconditionFailed(vs)) => {
      assert_eq(vs.length(), 1)
      assert_eq(
        vs[0],
        @agent_guard.OutputCapExceeded("applied_replicas", 10, 4),
      )
    }
    _ => abort("expected OutputCapExceeded when applied_replicas > replicas")
  }
  assert_eq(engine.plan_compensations().length(), 0)
}

///|
test "16. cross-engine ExecutionPermit is rejected with CommitInvalidPermit" {
  let engine_a = build_test_engine()
  let engine_b = build_test_engine()
  let sandbox = new_test_sandbox()
  let params = valid_dry_run_params(valid_manifest_sha())

  let lease_a = match
    engine_a.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
    ) {
    LeaseGranted(l) => l
    _ => abort("expected lease from engine_a")
  }
  let permit_a = match
    engine_a.authorize_execution(
      lease_id=lease_a.lease_id,
      actual_params=params,
      now_ms=1010,
    ) {
    AuthorizePermitted(p) => p
    _ => abort("expected permit from engine_a")
  }
  let fb = execute_sandbox_tool(sandbox, permit_a.invocation())
  let cross_res = engine_b.commit_execution(
    permit=permit_a,
    feedback=fb,
    now_ms=1020,
  )
  assert_eq(cross_res, @agent_guard.CommitInvalidPermit(permit_a.permit_id()))
  assert_eq(engine_b.verified_evidences().length(), 0)
}

///|
test "17. sandbox SecurityFault triggers risk and quarantine blocks permits" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let params = valid_dry_run_params(valid_manifest_sha())

  set_sandbox_faults(sandbox, false, true)
  let fault_res = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params~,
    now_ms=1000,
    executor=exec_fn,
  )
  match fault_res {
    CallExecuted(ExecutionCommitted(CommitSecurityFailed(_, false))) => ()
    _ => abort("expected CommitSecurityFailed")
  }
  assert_eq(engine.verified_evidences().length(), 0)
  assert_eq(engine.risk_score(), 3)

  set_sandbox_faults(sandbox, false, false)
  let pending_ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1020,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected escalated dry_run ticket")
  }
  let pending_lease = match
    engine.approve_ticket(
      ticket_id=pending_ticket.ticket_id,
      approver_id="sre_alice",
      note="ok",
      now_ms=1030,
    ) {
    LeaseIssued(l) => l
    _ => abort("expected lease")
  }
  let pending_permit = match
    engine.authorize_execution(
      lease_id=pending_lease.lease_id,
      actual_params=params,
      now_ms=1040,
    ) {
    AuthorizePermitted(p) => p
    _ => abort("expected permit before quarantine")
  }

  let replay_auth = engine.authorize_execution(
    lease_id=pending_lease.lease_id,
    actual_params=params,
    now_ms=1045,
  )
  match replay_auth {
    AuthorizeBlocked(LeaseReplayBlocked(_)) => ()
    _ => abort("expected AuthorizeBlocked(LeaseReplayBlocked)")
  }
  assert_true(engine.is_quarantined())

  let fb = execute_sandbox_tool(sandbox, pending_permit.invocation())
  let commit_q = engine.commit_execution(
    permit=pending_permit,
    feedback=fb,
    now_ms=1050,
  )
  assert_true(commit_q is @agent_guard.CommitBlockedByQuarantine(_))
}

///|
test "18. moon_policy RBAC gates approvers and enforces 2-of-2 multisig" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params(sha, 4),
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
test "19. expired ticket calls moonpod reject and releases reserved bytes" {
  let engine = build_test_engine(max_io_bytes=1000)
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params(sha, 4),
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
test "20. approver ticket rejection calls moonpod reject and releases bytes" {
  let engine = build_test_engine(max_io_bytes=1000)
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params(sha, 4),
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
test "21. approving pending ticket after quarantine cancels and frees bytes" {
  let engine = build_test_engine(max_io_bytes=1000)
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  assert_eq(engine.moonpod_remaining_bytes(), 800)

  let ticket = match
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.apply",
      params=valid_apply_params(sha, 4),
      now_ms=1100,
    ) {
    ApprovalPending(t) => t
    _ => abort("expected approval ticket")
  }
  assert_eq(engine.moonpod_remaining_bytes(), 400)

  let sod = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="agent-deployer",
    note="sod attempt",
    now_ms=1110,
  )
  assert_true(sod is @agent_guard.ApprovalRejectedBySoD(_))
  let unauth = engine.approve_ticket(
    ticket_id=ticket.ticket_id,
    approver_id="intern_bob",
    note="unauthorized attempt",
    now_ms=1120,
  )
  assert_true(unauth is @agent_guard.ApprovalDeniedByMoonPolicy(_))
  let bad_path = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=[
      @agent_guard.text_param("artifact_sha", sha),
      @agent_guard.text_param("config_path", "/etc/passwd"),
      @agent_guard.text_param("env", "prod"),
    ],
    now_ms=1130,
  )
  assert_true(bad_path is @agent_guard.BlockedByContract(_))
  assert_true(engine.is_quarantined())
  assert_eq(ticket.status, @agent_guard.Pending)
  assert_eq(engine.moonpod_remaining_bytes(), 400)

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

///|
test "22. transient 503 faults open breaker and self-heal via HalfOpen" {
  let engine = build_test_engine(
    failure_threshold=2,
    success_threshold=1,
    open_window_ms=2000,
  )
  let sandbox = new_test_sandbox()
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let params = valid_dry_run_params(valid_manifest_sha())

  set_sandbox_faults(sandbox, true, false)
  let f1 = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params~,
    now_ms=1000,
    executor=exec_fn,
  )
  assert_eq(
    f1,
    @agent_guard.CallExecuted(
      @agent_guard.ExecutionCommitted(
        @agent_guard.CommitTransientFailed("registry 503 unavailable", false),
      ),
    ),
  )
  assert_true(engine.transient_breaker_state() is @moonresilience.Closed)

  let f2 = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params~,
    now_ms=1100,
    executor=exec_fn,
  )
  assert_eq(
    f2,
    @agent_guard.CallExecuted(
      @agent_guard.ExecutionCommitted(
        @agent_guard.CommitTransientFailed("registry 503 unavailable", true),
      ),
    ),
  )
  assert_true(engine.transient_breaker_state() is @moonresilience.Open)
  assert_eq(engine.risk_score(), 0)

  let calls_when_open = counter.calls
  let rejected = engine.run_tool_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params~,
    now_ms=2000,
    executor=exec_fn,
  )
  match rejected {
    CallBlockedBeforeLease(BlockedByTransientBreaker(3100, _)) => ()
    _ => abort("expected BlockedByTransientBreaker(3100)")
  }
  assert_eq(counter.calls, calls_when_open)
  assert_eq(engine.risk_score(), 0)

  set_sandbox_faults(sandbox, false, false)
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

  let healed = engine.execute_guarded(
    lease_id=probe_lease.lease_id,
    actual_params=params,
    now_ms=3210,
    executor=exec_fn,
  )
  match healed {
    ExecutionCommitted(CommitSucceeded(_, Some(_))) => ()
    _ => abort("expected HalfOpen probe to succeed")
  }
  assert_true(engine.transient_breaker_state() is @moonresilience.Closed)
  assert_eq(engine.risk_score(), 0)
  assert_false(engine.is_quarantined())
}

///|
test "23. security probing risk triggers DynamicEscalation on low-risk tool" {
  let engine = build_test_engine()
  let sha = valid_manifest_sha()
  ignore(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", sha),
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
        @agent_guard.text_param("artifact_sha", sha),
        @agent_guard.text_param("config_path", "/workspace_evil/p.yaml"),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1010,
    ),
  )
  assert_eq(engine.risk_score(), 2)
  assert_true(engine.is_escalated())
  assert_false(engine.is_quarantined())

  let escalated = engine.submit_call(
    caller_id="agent-deployer",
    tool_name="deploy.dry_run",
    params=valid_dry_run_params(sha),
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
test "24. breaching security threshold locks permanent SecurityQuarantined" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)
  let sha = valid_manifest_sha()
  let params = valid_dry_run_params(sha)

  set_sandbox_faults(sandbox, false, true)
  ignore(
    engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params~,
      now_ms=1000,
      executor=exec_fn,
    ),
  )
  ignore(
    engine.submit_call(
      caller_id="agent-deployer",
      tool_name="deploy.dry_run",
      params=[
        @agent_guard.text_param("artifact_sha", sha),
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
        @agent_guard.text_param("artifact_sha", sha),
        @agent_guard.text_param("config_path", "/etc/shadow"),
        @agent_guard.text_param("env", "prod"),
      ],
      now_ms=1030,
    ),
  )
  assert_true(engine.is_quarantined())
  assert_eq(engine.risk_score(), 5)

  let q_counter : CallbackCounter = { calls: 0, }
  let q_exec = make_counted_executor(sandbox, q_counter)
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
  let exec_after_hour = engine.execute_guarded(
    lease_id="lse-1",
    actual_params=params,
    now_ms=3601040,
    executor=q_exec,
  )
  match exec_after_hour {
    PreExecutionIntercepted(BlockedByQuarantine(_)) => ()
    _ => abort("expected execute_guarded to remain BlockedByQuarantine")
  }
  assert_eq(q_counter.calls, 0)
}

///|
test "25. plan_compensations outputs reverse LIFO Saga with output_digest" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let counter : CallbackCounter = { calls: 0, }
  let exec_fn = make_counted_executor(sandbox, counter)

  let stage_params = [
    @agent_guard.text_param("config_path", "/workspace/releases/pay-v2.yaml"),
    @agent_guard.text_param("manifest_body", valid_manifest_body()),
  ]
  ignore(
    engine.run_tool_call(
      caller_id="agent-deployer",
      tool_name="config.stage",
      params=stage_params,
      now_ms=1000,
      executor=exec_fn,
    ),
  )
  assert_eq(sandbox.stage_exec_count, 1)
  assert_eq(sandbox.staged_configs.length(), 1)

  let ev = mint_real_dry_run_evidence(engine, sandbox, 1020)
  let sha = ev.anchor()
  let apply_lease = issue_approved_apply_lease(engine, sha, 4, 1050)
  ignore(
    engine.execute_guarded(
      lease_id=apply_lease.lease_id,
      actual_params=valid_apply_params(sha, 4),
      now_ms=1090,
      executor=exec_fn,
    ),
  )

  let plan = engine.plan_compensations()
  assert_eq(plan.length(), 2)
  assert_eq(plan[0].step_seq, 2)
  assert_eq(plan[0].original_tool, "deploy.apply")
  assert_eq(plan[0].compensation_tool, "deploy.rollback")
  assert_eq(plan[0].output_digest.length(), 64)
  assert_eq(plan[1].step_seq, 1)
  assert_eq(plan[1].original_tool, "config.stage")
  assert_eq(plan[1].compensation_tool, "config.unstage")
  assert_eq(plan[1].output_digest.length(), 64)
}

///|
test "26. SHA-256 hash-chain audit ledger verifies and pinpoints tampering" {
  let engine = build_test_engine()
  let sandbox = new_test_sandbox()
  let ev = mint_real_dry_run_evidence(engine, sandbox, 1000)
  let sha = ev.anchor()
  ignore(issue_approved_apply_lease(engine, sha, 4, 1100))

  let entries = engine.audit_entries()
  assert_true(entries.length() >= 5)
  assert_eq(
    engine.verify_audit_integrity(),
    @agent_guard.IntegrityValid(entries.length()),
  )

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
  let tampered_ledger : @agent_guard.AuditLedger = {
    entries: tampered_entries,
  }
  match @agent_guard.verify_ledger_chain(tampered_ledger) {
    HashChainBroken(seq, _) => assert_eq(seq, 3)
    _ => abort("expected HashChainBroken at seq 3")
  }
}
