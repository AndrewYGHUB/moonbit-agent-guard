// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
/// Parameter constraint kinds enforced by deterministic tool contracts.
#derive(Debug, Eq)
pub(all) enum FieldKind {
  AnyText
  NonEmptyText
  IntRange(Int32, Int32)
  BoolFlag
  EnumAllowlist(Array[String])
  SafeWorkspacePath(String)
  SafeCommandArg
}

///|
/// Schema rule for an individual tool parameter.
#derive(Debug, Eq)
pub(all) struct FieldRule {
  name : String
  required : Bool
  kind : FieldKind
}

///|
/// Requirement enforced on a target field when a cross-field trigger matches.
#derive(Debug, Eq)
pub(all) enum CrossFieldRequirement {
  RequireNonEmpty(String)
  RequireIntAtMost(String, Int32)
  RequireIntAtLeast(String, Int32)
  RequireBool(String, Bool)
}

///|
/// Conditional cross-field invariant evaluated after per-field normalization.
#derive(Debug, Eq)
pub(all) struct CrossFieldInvariant {
  id : String
  when_field : String
  when_equals : ParamVal
  requirement : CrossFieldRequirement
}

///|
/// Causal precondition requiring prior verified evidence from another tool.
#derive(Debug, Eq)
pub(all) struct CausalPrerequisite {
  required_tool : String
  anchor_param_key : String
}

///|
/// Projection specification mapping a validated tool call onto `@moonpod.Operation`.
#derive(Debug, Eq)
pub(all) enum OperationProjection {
  ProjectReadFile(path_param~ : String, estimated_bytes~ : Int32)
  ProjectWriteFile(path_param~ : String, estimated_bytes~ : Int32)
  ProjectRunCommand(
    program~ : String,
    arg_params~ : Array[String],
    estimated_output_bytes~ : Int32,
  )
  ProjectResourceAccess(
    action~ : String,
    resource_param~ : String,
    estimated_bytes~ : Int32,
  )
  ProjectInvoke(estimated_output_bytes~ : Int32)
}

///|
/// Structured contract violation reasons reported during validation.
#derive(Debug, Eq)
pub(all) enum ContractViolation {
  DuplicateParameter(String)
  MissingRequiredField(String)
  TypeMismatch(String)
  EmptyFieldBlocked(String)
  IntOutOfRange(String, Int32, Int32, Int32)
  InvalidEnumValue(String, String)
  UnsafePathBlocked(String, String)
  CommandInjectionBlocked(String, String)
  CrossFieldInvariantViolated(String, String)
}

///|
/// Cross-check rule enforced between verified tool outputs and authorized inputs.
#derive(Debug, Eq)
pub(all) enum PostconditionCheck {
  OutputFieldMatchesInput(output_key~ : String, input_key~ : String)
  OutputFieldEquals(output_key~ : String, expected~ : ParamVal)
  OutputIntWithinInputCap(output_key~ : String, input_key~ : String)
}

///|
/// Rule specifying which verified output field anchors a newly minted causal proof.
#derive(Debug, Eq)
pub(all) struct EvidenceMintSpec {
  from_observed_key : String
}

///|
/// Structured violation reasons reported when real tool feedback breaches postconditions.
#derive(Debug, Eq)
pub(all) enum PostconditionViolation {
  NegativeOutputBytes(Int32)
  OutputSchemaViolated(ContractViolation)
  OutputInputMismatch(String, String)
  OutputValueMismatch(String, String)
  OutputCapExceeded(String, Int32, Int32)
  MissingEvidenceAnchorOutput(String)
}

///|
/// Complete deterministic tool contract specification (preconditions + postconditions).
#derive(Debug, Eq)
pub(all) struct ToolContract {
  tool_name : String
  rules : Array[FieldRule]
  invariants : Array[CrossFieldInvariant]
  prerequisite : CausalPrerequisite?
  output_rules : Array[FieldRule]
  postconditions : Array[PostconditionCheck]
  evidence_mint : EvidenceMintSpec?
  projection : OperationProjection
  required_approvals : Int32
  approval_resource_param : String?
  reversible_compensation_tool : String?
}

///|
/// Check whether `target` exists in a list of allowed strings.
fn contract_string_in_list(target : String, allowed : Array[String]) -> Bool {
  let mut i = 0
  while i < allowed.length() {
    if allowed[i] == target {
      return true
    }
    i = i + 1
  }
  false
}

///|
/// Check whether a string is empty or consists solely of ASCII whitespace.
fn contract_is_blank(s : String) -> Bool {
  for ch in s {
    if ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r' {
      return false
    }
  }
  true
}

///|
/// Replace the value of the parameter matching `key` in `params`.
fn contract_replace_param(
  params : Array[ParamEntry],
  key : String,
  new_value : ParamVal,
) -> Unit {
  let mut i = 0
  while i < params.length() {
    if params[i].key == key {
      params[i] = { key, value: new_value, }
      return
    }
    i = i + 1
  }
}

///|
/// Extract a parameter as string or return an empty string if absent.
fn contract_param_string_or_empty(
  params : Array[ParamEntry],
  key : String,
) -> String {
  match find_param(params, key) {
    Some(val) => param_as_string(val)
    None => ""
  }
}

///|
/// Format an optional parameter value with its type tag for diagnostic output.
fn contract_describe_param_opt(opt : ParamVal?) -> String {
  match opt {
    Some(Text(s)) => "str:" + s
    Some(IntVal(n)) => "int:" + n.to_string()
    Some(BoolVal(b)) => if b { "bool:true" } else { "bool:false" }
    None => "<missing>"
  }
}

///|
/// Deduplicate parameter keys and validate entries against `rules`, normalizing
/// any `SafeWorkspacePath` values in a fresh copy of the parameter array.
fn contract_validate_fields(
  rules : Array[FieldRule],
  params : Array[ParamEntry],
) -> (Array[ParamEntry], Array[ContractViolation]) {
  let normalized : Array[ParamEntry] = []
  let violations : Array[ContractViolation] = []
  let seen_keys : Array[String] = []
  let reported_dups : Array[String] = []

  let mut idx = 0
  while idx < params.length() {
    let entry = params[idx]
    if contract_string_in_list(entry.key, seen_keys) {
      if !contract_string_in_list(entry.key, reported_dups) {
        violations.push(DuplicateParameter(entry.key))
        reported_dups.push(entry.key)
      }
    } else {
      seen_keys.push(entry.key)
      normalized.push({ key: entry.key, value: entry.value, })
    }
    idx = idx + 1
  }

  let mut r = 0
  while r < rules.length() {
    let rule = rules[r]
    match find_param(normalized, rule.name) {
      None =>
        if rule.required {
          violations.push(MissingRequiredField(rule.name))
        }
      Some(val) =>
        match rule.kind {
          AnyText =>
            match val {
              Text(_) => ()
              _ => violations.push(TypeMismatch(rule.name))
            }
          NonEmptyText =>
            match val {
              Text(s) =>
                if contract_is_blank(s) {
                  violations.push(EmptyFieldBlocked(rule.name))
                }
              _ => violations.push(TypeMismatch(rule.name))
            }
          IntRange(min_v, max_v) =>
            match val {
              IntVal(n) =>
                if n < min_v || n > max_v {
                  violations.push(IntOutOfRange(rule.name, n, min_v, max_v))
                }
              _ => violations.push(TypeMismatch(rule.name))
            }
          BoolFlag =>
            match val {
              BoolVal(_) => ()
              _ => violations.push(TypeMismatch(rule.name))
            }
          EnumAllowlist(allowed) =>
            match val {
              Text(s) =>
                if !contract_string_in_list(s, allowed) {
                  violations.push(InvalidEnumValue(rule.name, s))
                }
              _ => violations.push(TypeMismatch(rule.name))
            }
          SafeWorkspacePath(root) =>
            match val {
              Text(raw_path) =>
                match canonicalize_workspace_path(raw_path, root) {
                  SafeCanonicalPath(norm_path) =>
                    contract_replace_param(
                      normalized,
                      rule.name,
                      Text(norm_path),
                    )
                  UnsafePath(reason) =>
                    violations.push(UnsafePathBlocked(rule.name, reason))
                }
              _ => violations.push(TypeMismatch(rule.name))
            }
          SafeCommandArg =>
            match val {
              Text(arg) =>
                match detect_command_injection(arg) {
                  None => ()
                  Some(reason) =>
                    violations.push(CommandInjectionBlocked(rule.name, reason))
                }
              _ => violations.push(TypeMismatch(rule.name))
            }
        }
    }
    r = r + 1
  }

  (normalized, violations)
}

///|
/// Validate tool arguments against `contract`, normalizing safe workspace paths
/// and evaluating duplicate keys, field rules, and cross-field invariants.
pub fn validate_contract(
  contract : ToolContract,
  params : Array[ParamEntry],
) -> (Array[ParamEntry], Array[ContractViolation]) {
  let (normalized, violations) = contract_validate_fields(
    contract.rules,
    params,
  )

  let mut inv_i = 0
  while inv_i < contract.invariants.length() {
    let inv = contract.invariants[inv_i]
    if find_param(normalized, inv.when_field) == Some(inv.when_equals) {
      match inv.requirement {
        RequireNonEmpty(field) =>
          match find_param(normalized, field) {
            Some(Text(s)) =>
              if contract_is_blank(s) {
                violations.push(
                  CrossFieldInvariantViolated(
                    inv.id,
                    field + "_must_be_non_empty",
                  ),
                )
              }
            None =>
              violations.push(
                CrossFieldInvariantViolated(
                  inv.id,
                  field + "_missing_for_non_empty",
                ),
              )
            _ =>
              violations.push(
                CrossFieldInvariantViolated(inv.id, field + "_must_be_text"),
              )
          }
        RequireIntAtMost(field, max_v) =>
          match find_param(normalized, field) {
            Some(IntVal(n)) =>
              if n > max_v {
                violations.push(
                  CrossFieldInvariantViolated(
                    inv.id,
                    field + "_exceeds_max_" + max_v.to_string(),
                  ),
                )
              }
            None =>
              violations.push(
                CrossFieldInvariantViolated(
                  inv.id,
                  field + "_missing_for_int_at_most",
                ),
              )
            _ =>
              violations.push(
                CrossFieldInvariantViolated(inv.id, field + "_must_be_int"),
              )
          }
        RequireIntAtLeast(field, min_v) =>
          match find_param(normalized, field) {
            Some(IntVal(n)) =>
              if n < min_v {
                violations.push(
                  CrossFieldInvariantViolated(
                    inv.id,
                    field + "_below_min_" + min_v.to_string(),
                  ),
                )
              }
            None =>
              violations.push(
                CrossFieldInvariantViolated(
                  inv.id,
                  field + "_missing_for_int_at_least",
                ),
              )
            _ =>
              violations.push(
                CrossFieldInvariantViolated(inv.id, field + "_must_be_int"),
              )
          }
        RequireBool(field, expected) =>
          match find_param(normalized, field) {
            Some(BoolVal(actual)) =>
              if actual != expected {
                let exp_text = if expected { "true" } else { "false" }
                violations.push(
                  CrossFieldInvariantViolated(
                    inv.id,
                    field + "_must_be_" + exp_text,
                  ),
                )
              }
            None =>
              violations.push(
                CrossFieldInvariantViolated(inv.id, field + "_missing_for_bool"),
              )
            _ =>
              violations.push(
                CrossFieldInvariantViolated(inv.id, field + "_must_be_bool"),
              )
          }
      }
    }
    inv_i = inv_i + 1
  }

  (normalized, violations)
}

///|
/// Validate observed tool feedback fields against `contract.output_rules`,
/// `contract.postconditions`, non-negative I/O byte bounds, and `evidence_mint`.
pub fn verify_postconditions(
  contract : ToolContract,
  normalized_inputs : Array[ParamEntry],
  observed_fields : Array[ParamEntry],
  actual_io_bytes : Int32,
) -> (Array[ParamEntry], Array[PostconditionViolation]) {
  let post_violations : Array[PostconditionViolation] = []
  if actual_io_bytes < 0 {
    post_violations.push(NegativeOutputBytes(actual_io_bytes))
  }

  let (normalized_outputs, schema_violations) = contract_validate_fields(
    contract.output_rules,
    observed_fields,
  )
  let mut sv_i = 0
  while sv_i < schema_violations.length() {
    post_violations.push(OutputSchemaViolated(schema_violations[sv_i]))
    sv_i = sv_i + 1
  }

  let mut pc_i = 0
  while pc_i < contract.postconditions.length() {
    match contract.postconditions[pc_i] {
      OutputFieldMatchesInput(output_key~, input_key~) => {
        let out_opt = find_param(normalized_outputs, output_key)
        let in_opt = find_param(normalized_inputs, input_key)
        match (out_opt, in_opt) {
          (Some(out_val), Some(in_val)) =>
            if out_val != in_val {
              post_violations.push(OutputInputMismatch(output_key, input_key))
            }
          _ =>
            post_violations.push(OutputInputMismatch(output_key, input_key))
        }
      }
      OutputFieldEquals(output_key~, expected~) => {
        let out_opt = find_param(normalized_outputs, output_key)
        match out_opt {
          Some(actual_val) =>
            if actual_val != expected {
              let detail = "expected " +
                contract_describe_param_opt(Some(expected)) +
                ", got " +
                contract_describe_param_opt(out_opt)
              post_violations.push(OutputValueMismatch(output_key, detail))
            }
          None => {
            let detail = "expected " +
              contract_describe_param_opt(Some(expected)) +
              ", got <missing>"
            post_violations.push(OutputValueMismatch(output_key, detail))
          }
        }
      }
      OutputIntWithinInputCap(output_key~, input_key~) => {
        let out_opt = find_param(normalized_outputs, output_key)
        let in_opt = find_param(normalized_inputs, input_key)
        match (out_opt, in_opt) {
          (Some(IntVal(actual_n)), Some(IntVal(cap_n))) =>
            if actual_n > cap_n {
              post_violations.push(
                OutputCapExceeded(output_key, actual_n, cap_n),
              )
            }
          _ =>
            post_violations.push(OutputInputMismatch(output_key, input_key))
        }
      }
    }
    pc_i = pc_i + 1
  }

  match contract.evidence_mint {
    Some(mint_spec) =>
      match find_param(normalized_outputs, mint_spec.from_observed_key) {
        Some(anchor_val) =>
          if contract_is_blank(param_as_string(anchor_val)) {
            post_violations.push(
              MissingEvidenceAnchorOutput(mint_spec.from_observed_key),
            )
          }
        None =>
          post_violations.push(
            MissingEvidenceAnchorOutput(mint_spec.from_observed_key),
          )
      }
    None => ()
  }

  (normalized_outputs, post_violations)
}

///|
/// Project a validated tool contract and normalized parameters into a `@moonpod.Operation`.
pub fn project_to_moonpod_operation(
  contract : ToolContract,
  normalized_params : Array[ParamEntry],
) -> @moonpod.Operation {
  match contract.projection {
    ProjectReadFile(path_param~, estimated_bytes~) =>
      @moonpod.ReadFile(
        path=contract_param_string_or_empty(normalized_params, path_param),
        estimated_bytes~,
      )
    ProjectWriteFile(path_param~, estimated_bytes~) =>
      @moonpod.WriteFile(
        path=contract_param_string_or_empty(normalized_params, path_param),
        bytes=estimated_bytes,
      )
    ProjectRunCommand(program~, arg_params~, estimated_output_bytes~) => {
      let args : Array[String] = []
      let mut i = 0
      while i < arg_params.length() {
        match find_param(normalized_params, arg_params[i]) {
          Some(val) => args.push(param_as_string(val))
          None => ()
        }
        i = i + 1
      }
      @moonpod.RunCommand(program~, arguments=args, estimated_output_bytes~)
    }
    ProjectResourceAccess(action~, resource_param~, estimated_bytes~) =>
      @moonpod.ResourceAccess(
        tool=contract.tool_name,
        action~,
        resource=contract_param_string_or_empty(
          normalized_params, resource_param,
        ),
        estimated_bytes~,
      )
    ProjectInvoke(estimated_output_bytes~) =>
      @moonpod.Invoke(tool=contract.tool_name, estimated_output_bytes~)
  }
}
