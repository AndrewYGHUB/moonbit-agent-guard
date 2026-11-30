// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
#derive(Debug, Eq)
pub(all) struct RiskConfig {
  escalation_threshold : Int32
  quarantine_threshold : Int32
  ticket_ttl_ms : Int32
  lease_ttl_ms : Int32
  violation_weight : Int32
  tamper_weight : Int32
  auth_abuse_weight : Int32
}

///|
pub fn default_risk_config() -> RiskConfig {
  {
    escalation_threshold: 2,
    quarantine_threshold: 5,
    ticket_ttl_ms: 60000,
    lease_ttl_ms: 30000,
    violation_weight: 1,
    tamper_weight: 3,
    auth_abuse_weight: 2,
  }
}

///|
#derive(Debug, Eq)
pub(all) struct VerifiedEvidence {
  tool_name : String
  anchor : String
  payload_digest : String
  recorded_at_ms : Int32
}

///|
#derive(Debug, Eq)
pub(all) struct CompensationAction {
  step_seq : Int32
  original_tool : String
  compensation_tool : String
  payload_digest : String
  reason : String
}

///|
#derive(Debug, Eq)
pub(all) enum ExecOutcome {
  Succeeded(String)
  TransientFailure(String)
  SecurityViolation(String)
}

///|
#derive(Debug, Eq)
pub(all) enum SubmitOutcome {
  LeaseGranted(ExecutionLease)
  ApprovalPending(ApprovalTicket)
  BlockedByContract(Array[ContractViolation])
  BlockedByPrerequisite(String, String)
  BlockedByMoonpod(String)
  BlockedByTransientBreaker(Int32, String)
  BlockedByQuarantine(String)
  UnknownTool(String)
}

///|
#derive(Debug, Eq)
pub(all) enum ApproveOutcome {
  StillPending(ApprovalTicket, Int32)
  LeaseIssued(ExecutionLease)
  ApprovalRejectedBySoD(String)
  ApprovalDeniedByMoonPolicy(String)
  ApprovalAlreadySigned(String)
  TicketNotFound(String)
  TicketNotPending(String)
  TicketExpired(String)
  MoonpodApprovalFailed(String)
  TicketCancelled(String)
}

///|
#derive(Debug, Eq)
pub(all) enum ExecuteOutcome {
  ExecutionSucceeded(String)
  ExecutionTransientFailed(String, Bool)
  ExecutionSecurityFailed(String, Bool)
  TamperedPayloadHalted(String, String)
  LeaseExpired(String)
  LeaseReplayBlocked(String)
  LeaseNotFound(String)
  BlockedByQuarantine(String)
}

///|
pub struct GuardEngine {
  moonpod_session : @moonpod.Session
  approver_policy : @moon_policy.Policy
  mut resilience_breaker : @moonresilience.CircuitBreaker
  risk_config : RiskConfig
  contracts : Array[ToolContract]
  evidences : Array[VerifiedEvidence]
  tickets : Array[ApprovalTicket]
  leases : Array[ExecutionLease]
  executed_reversibles : Array[CompensationAction]
  ledger : AuditLedger
  mut risk_score : Int32
  mut quarantined : Bool
  mut quarantine_reason : String
  mut next_ticket_seq : Int32
  mut next_lease_seq : Int32
}

///|
pub fn GuardEngine::new(
  moonpod_policy~ : @moonpod.Policy,
  approver_policy~ : @moon_policy.Policy,
  resilience_breaker~ : @moonresilience.CircuitBreaker,
  risk_config~ : RiskConfig = default_risk_config(),
) -> GuardEngine {
  {
    moonpod_session: @moonpod.Session::new(moonpod_policy),
    approver_policy,
    resilience_breaker,
    risk_config,
    contracts: [],
    evidences: [],
    tickets: [],
    leases: [],
    executed_reversibles: [],
    ledger: new_ledger(),
    risk_score: 0,
    quarantined: false,
    quarantine_reason: "",
    next_ticket_seq: 1,
    next_lease_seq: 1,
  }
}

///|
pub fn GuardEngine::register_contract(
  self : GuardEngine,
  contract : ToolContract,
) -> Unit {
  let mut i = 0
  while i < self.contracts.length() {
    if self.contracts[i].tool_name == contract.tool_name {
      self.contracts[i] = contract
      return
    }
    i = i + 1
  }
  self.contracts.push(contract)
}

///|
fn guard_find_contract(
  engine : GuardEngine,
  tool_name : String,
) -> ToolContract? {
  for contract in engine.contracts {
    if contract.tool_name == tool_name {
      return Some(contract)
    }
  }
  None
}

///|
fn guard_find_ticket(
  engine : GuardEngine,
  ticket_id : String,
) -> ApprovalTicket? {
  for ticket in engine.tickets {
    if ticket.ticket_id == ticket_id {
      return Some(ticket)
    }
  }
  None
}

///|
fn guard_find_lease(engine : GuardEngine, lease_id : String) -> ExecutionLease? {
  for lease in engine.leases {
    if lease.lease_id == lease_id {
      return Some(lease)
    }
  }
  None
}

///|
fn guard_has_evidence(
  engine : GuardEngine,
  required_tool : String,
  anchor : String,
) -> Bool {
  for ev in engine.evidences {
    if ev.tool_name == required_tool && ev.anchor == anchor {
      return true
    }
  }
  false
}

///|
fn guard_resolve_anchor(
  anchor_spec : String,
  params : Array[ParamEntry],
) -> String {
  match find_param(params, anchor_spec) {
    Some(val) => {
      let resolved = param_as_string(val)
      if resolved.length() > 0 {
        resolved
      } else {
        anchor_spec
      }
    }
    None => anchor_spec
  }
}

///|
fn guard_resolve_resource_scope(
  contract : ToolContract,
  params : Array[ParamEntry],
) -> String {
  match contract.approval_resource_param {
    Some(param_key) =>
      match find_param(params, param_key) {
        Some(val) => {
          let scope = param_as_string(val)
          if scope.length() > 0 {
            scope
          } else {
            contract.tool_name
          }
        }
        None => contract.tool_name
      }
    None => contract.tool_name
  }
}

///|
fn guard_add_risk(
  engine : GuardEngine,
  weight : Int32,
  reason : String,
  tool_name : String,
  payload_digest : String,
  now_ms : Int32,
) -> Unit {
  if weight <= 0 {
    return
  }
  engine.risk_score = engine.risk_score + weight
  if !engine.quarantined &&
    engine.risk_score >= engine.risk_config.quarantine_threshold {
    engine.quarantined = true
    engine.quarantine_reason = "security risk score " +
      engine.risk_score.to_string() +
      " reached quarantine threshold " +
      engine.risk_config.quarantine_threshold.to_string() +
      ": " +
      reason
    ignore(
      append_ledger_entry(
        engine.ledger,
        now_ms,
        LedgerEventKind::SecurityQuarantineEntered,
        tool_name,
        payload_digest,
        engine.quarantine_reason,
      ),
    )
  }
}

///|
fn guard_issue_ticket(
  engine : GuardEngine,
  caller_id : String,
  tool_name : String,
  resource_scope : String,
  payload_digest : String,
  canonical_text : String,
  moonpod_request_id : Int32?,
  required_approvals : Int32,
  escalated_by_risk : Bool,
  now_ms : Int32,
) -> ApprovalTicket {
  let ticket_id = "tkt-" + engine.next_ticket_seq.to_string()
  engine.next_ticket_seq = engine.next_ticket_seq + 1
  let effective_approvals = if required_approvals <= 0 {
    1
  } else {
    required_approvals
  }
  let ticket : ApprovalTicket = {
    ticket_id,
    caller_id,
    tool_name,
    resource_scope,
    payload_digest,
    canonical_text,
    moonpod_request_id,
    required_approvals: effective_approvals,
    approvals: [],
    created_at_ms: now_ms,
    expires_at_ms: now_ms + engine.risk_config.ticket_ttl_ms,
    escalated_by_risk,
    status: TicketStatus::Pending,
  }
  engine.tickets.push(ticket)
  ignore(
    append_ledger_entry(
      engine.ledger,
      now_ms,
      LedgerEventKind::TicketIssued,
      tool_name,
      payload_digest,
      "ticket=" +
      ticket_id +
      " caller=" +
      caller_id +
      " scope=" +
      resource_scope +
      " required_approvals=" +
      effective_approvals.to_string() +
      " escalated=" +
      escalated_by_risk.to_string(),
    ),
  )
  ticket
}

///|
fn guard_issue_lease(
  engine : GuardEngine,
  ticket_id : String?,
  caller_id : String,
  tool_name : String,
  payload_digest : String,
  canonical_text : String,
  now_ms : Int32,
  evidence_anchor : String?,
  compensation_tool : String?,
) -> ExecutionLease {
  let lease_id = "lse-" + engine.next_lease_seq.to_string()
  engine.next_lease_seq = engine.next_lease_seq + 1
  let lease : ExecutionLease = {
    lease_id,
    ticket_id,
    caller_id,
    tool_name,
    payload_digest,
    canonical_text,
    issued_at_ms: now_ms,
    expires_at_ms: now_ms + engine.risk_config.lease_ttl_ms,
    consumed: false,
    evidence_anchor,
    compensation_tool,
  }
  engine.leases.push(lease)
  let source_label = match ticket_id {
    Some(tid) => "ticket=" + tid
    None => "direct"
  }
  ignore(
    append_ledger_entry(
      engine.ledger,
      now_ms,
      LedgerEventKind::LeaseIssued,
      tool_name,
      payload_digest,
      "lease=" +
      lease_id +
      " caller=" +
      caller_id +
      " source=" +
      source_label +
      " expires_at_ms=" +
      lease.expires_at_ms.to_string(),
    ),
  )
  lease
}

///|
pub fn GuardEngine::submit_call(
  self : GuardEngine,
  caller_id~ : String,
  tool_name~ : String,
  params~ : Array[ParamEntry],
  now_ms~ : Int32,
) -> SubmitOutcome {
  if self.quarantined {
    return SubmitOutcome::BlockedByQuarantine(self.quarantine_reason)
  }
  let contract = match guard_find_contract(self, tool_name) {
    Some(c) => c
    None => return SubmitOutcome::UnknownTool(tool_name)
  }
  let (normalized_params, violations) = validate_contract(contract, params)
  if violations.length() > 0 {
    let raw_payload = canonicalize_call(tool_name, params)
    let detail = "contract rejected with " +
      violations.length().to_string() +
      " violation(s) for caller=" +
      caller_id
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::ContractRejected,
        tool_name,
        raw_payload.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.violation_weight,
      detail,
      tool_name,
      raw_payload.payload_digest,
      now_ms,
    )
    return SubmitOutcome::BlockedByContract(violations)
  }
  let canonical = canonicalize_call(tool_name, normalized_params)
  match contract.prerequisite {
    Some(prereq) => {
      let required_anchor = guard_resolve_anchor(
        prereq.anchor_param_key,
        normalized_params,
      )
      if !guard_has_evidence(self, prereq.required_tool, required_anchor) {
        let detail = "missing prerequisite tool=" +
          prereq.required_tool +
          " anchor=" +
          required_anchor
        ignore(
          append_ledger_entry(
            self.ledger,
            now_ms,
            LedgerEventKind::PrerequisiteMissing,
            tool_name,
            canonical.payload_digest,
            detail,
          ),
        )
        guard_add_risk(
          self,
          self.risk_config.violation_weight,
          detail,
          tool_name,
          canonical.payload_digest,
          now_ms,
        )
        return SubmitOutcome::BlockedByPrerequisite(
          prereq.required_tool,
          required_anchor,
        )
      }
    }
    None => ()
  }
  match @moonresilience.breaker_before_call(self.resilience_breaker, now_ms) {
    @moonresilience.BreakerRejected(current, open_until_ms, reason) => {
      self.resilience_breaker = current
      let detail = "transient breaker rejected: " +
        reason +
        " (open_until_ms=" +
        open_until_ms.to_string() +
        ")"
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::TransientCircuitBlocked,
          tool_name,
          canonical.payload_digest,
          detail,
        ),
      )
      return SubmitOutcome::BlockedByTransientBreaker(open_until_ms, reason)
    }
    @moonresilience.BreakerAllowed(next, _) => self.resilience_breaker = next
  }
  let op = project_to_moonpod_operation(contract, normalized_params)
  match self.moonpod_session.authorize(op) {
    @moonpod.Deny(reason) => {
      self.resilience_breaker = @moonresilience.breaker_cancel_call(
        self.resilience_breaker,
      )
      let summary = reason.summary()
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::MoonpodDenied,
          tool_name,
          canonical.payload_digest,
          "moonpod denied: " + summary,
        ),
      )
      guard_add_risk(
        self,
        self.risk_config.violation_weight,
        "moonpod denied: " + summary,
        tool_name,
        canonical.payload_digest,
        now_ms,
      )
      SubmitOutcome::BlockedByMoonpod(summary)
    }
    @moonpod.ApprovalRequired(req_id) => {
      let scope = guard_resolve_resource_scope(contract, normalized_params)
      let ticket = guard_issue_ticket(
        self,
        caller_id,
        tool_name,
        scope,
        canonical.payload_digest,
        canonical.canonical_text,
        Some(req_id),
        contract.required_approvals,
        false,
        now_ms,
      )
      SubmitOutcome::ApprovalPending(ticket)
    }
    @moonpod.Allow | @moonpod.ApprovalGranted(_) =>
      if self.risk_score >= self.risk_config.escalation_threshold {
        let scope = guard_resolve_resource_scope(contract, normalized_params)
        ignore(
          append_ledger_entry(
            self.ledger,
            now_ms,
            LedgerEventKind::DynamicEscalationTriggered,
            tool_name,
            canonical.payload_digest,
            "risk_score=" +
            self.risk_score.to_string() +
            " >= escalation_threshold=" +
            self.risk_config.escalation_threshold.to_string(),
          ),
        )
        let ticket = guard_issue_ticket(
          self,
          caller_id,
          tool_name,
          scope,
          canonical.payload_digest,
          canonical.canonical_text,
          None,
          contract.required_approvals,
          true,
          now_ms,
        )
        SubmitOutcome::ApprovalPending(ticket)
      } else {
        let lease = guard_issue_lease(
          self,
          None,
          caller_id,
          tool_name,
          canonical.payload_digest,
          canonical.canonical_text,
          now_ms,
          contract.produces_evidence_anchor,
          contract.reversible_compensation_tool,
        )
        SubmitOutcome::LeaseGranted(lease)
      }
    @moonpod.ApprovalCancelled(req_id) => {
      self.resilience_breaker = @moonresilience.breaker_cancel_call(
        self.resilience_breaker,
      )
      let summary = "moonpod approval cancelled for request_id=" +
        req_id.to_string()
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::MoonpodDenied,
          tool_name,
          canonical.payload_digest,
          summary,
        ),
      )
      SubmitOutcome::BlockedByMoonpod(summary)
    }
  }
}

///|
pub fn GuardEngine::approve_ticket(
  self : GuardEngine,
  ticket_id~ : String,
  approver_id~ : String,
  note~ : String,
  now_ms~ : Int32,
) -> ApproveOutcome {
  if self.quarantined {
    match guard_find_ticket(self, ticket_id) {
      Some(ticket) =>
        if ticket.status == TicketStatus::Pending {
          ticket.status = TicketStatus::Rejected
          match ticket.moonpod_request_id {
            Some(req_id) => ignore(self.moonpod_session.reject(req_id))
            None => ()
          }
          self.resilience_breaker = @moonresilience.breaker_cancel_call(
            self.resilience_breaker,
          )
          ignore(
            append_ledger_entry(
              self.ledger,
              now_ms,
              LedgerEventKind::TicketRejected,
              ticket.tool_name,
              ticket.payload_digest,
              "ticket=" +
              ticket.ticket_id +
              " cancelled due to session quarantine: " +
              self.quarantine_reason,
            ),
          )
        }
      None => ()
    }
    return ApproveOutcome::TicketCancelled(
      "session_quarantined:" + self.quarantine_reason,
    )
  }
  let ticket = match guard_find_ticket(self, ticket_id) {
    Some(t) => t
    None => return ApproveOutcome::TicketNotFound(ticket_id)
  }
  if ticket.status != TicketStatus::Pending {
    return ApproveOutcome::TicketNotPending(ticket_id)
  }
  if now_ms > ticket.expires_at_ms {
    ticket.status = TicketStatus::Expired
    match ticket.moonpod_request_id {
      Some(req_id) => ignore(self.moonpod_session.reject(req_id))
      None => ()
    }
    self.resilience_breaker = @moonresilience.breaker_cancel_call(
      self.resilience_breaker,
    )
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::TicketRejected,
        ticket.tool_name,
        ticket.payload_digest,
        "ticket=" +
        ticket.ticket_id +
        " expired at " +
        ticket.expires_at_ms.to_string(),
      ),
    )
    return ApproveOutcome::TicketExpired(ticket_id)
  }
  if approver_id == ticket.caller_id {
    let detail = "SoD violation: caller " +
      approver_id +
      " cannot self-approve ticket " +
      ticket.ticket_id
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::ApprovalDenied,
        ticket.tool_name,
        ticket.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.auth_abuse_weight,
      detail,
      ticket.tool_name,
      ticket.payload_digest,
      now_ms,
    )
    return ApproveOutcome::ApprovalRejectedBySoD(detail)
  }
  if ticket_has_approver(ticket, approver_id) {
    return ApproveOutcome::ApprovalAlreadySigned(
      "approver " + approver_id + " already signed ticket " + ticket.ticket_id,
    )
  }
  let req = @moon_policy.Request(
    subject=approver_id,
    action="approve:" + ticket.tool_name,
    resource=ticket.resource_scope,
  )
  let decision = self.approver_policy.authorize(req)
  if !decision.allowed {
    let detail = "moon_policy denied approver=" +
      approver_id +
      " action=approve:" +
      ticket.tool_name +
      " resource=" +
      ticket.resource_scope
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::ApprovalDenied,
        ticket.tool_name,
        ticket.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.auth_abuse_weight,
      detail,
      ticket.tool_name,
      ticket.payload_digest,
      now_ms,
    )
    return ApproveOutcome::ApprovalDeniedByMoonPolicy(detail)
  }
  let sig : ApprovalSignature = { approver_id, note, signed_at_ms: now_ms, }
  ticket.approvals.push(sig)
  ignore(
    append_ledger_entry(
      self.ledger,
      now_ms,
      LedgerEventKind::ApprovalRecorded,
      ticket.tool_name,
      ticket.payload_digest,
      "approver=" +
      approver_id +
      " signed " +
      ticket.ticket_id +
      " (" +
      ticket.approvals.length().to_string() +
      "/" +
      ticket.required_approvals.to_string() +
      ") note=" +
      note,
    ),
  )
  let remaining = ticket.required_approvals - ticket.approvals.length()
  if remaining > 0 {
    return ApproveOutcome::StillPending(ticket, remaining)
  }
  match ticket.moonpod_request_id {
    Some(req_id) => {
      let mp_decision = self.moonpod_session.approve(req_id)
      if !mp_decision.is_allowed() {
        ticket.status = TicketStatus::Rejected
        self.resilience_breaker = @moonresilience.breaker_cancel_call(
          self.resilience_breaker,
        )
        let detail = "moonpod approve failed for request_id=" +
          req_id.to_string() +
          ": " +
          mp_decision.summary()
        ignore(
          append_ledger_entry(
            self.ledger,
            now_ms,
            LedgerEventKind::MoonpodDenied,
            ticket.tool_name,
            ticket.payload_digest,
            detail,
          ),
        )
        return ApproveOutcome::MoonpodApprovalFailed(detail)
      }
    }
    None => ()
  }
  ticket.status = TicketStatus::Approved
  let (evidence_anchor, compensation_tool) = match
    guard_find_contract(self, ticket.tool_name) {
    Some(c) => (c.produces_evidence_anchor, c.reversible_compensation_tool)
    None => (None, None)
  }
  let lease = guard_issue_lease(
    self,
    Some(ticket.ticket_id),
    ticket.caller_id,
    ticket.tool_name,
    ticket.payload_digest,
    ticket.canonical_text,
    now_ms,
    evidence_anchor,
    compensation_tool,
  )
  ApproveOutcome::LeaseIssued(lease)
}

///|
pub fn GuardEngine::reject_ticket(
  self : GuardEngine,
  ticket_id~ : String,
  approver_id~ : String,
  reason~ : String,
  now_ms~ : Int32,
) -> ApproveOutcome {
  let ticket = match guard_find_ticket(self, ticket_id) {
    Some(t) => t
    None => return ApproveOutcome::TicketNotFound(ticket_id)
  }
  if ticket.status != TicketStatus::Pending {
    return ApproveOutcome::TicketNotPending(ticket_id)
  }
  if now_ms > ticket.expires_at_ms {
    ticket.status = TicketStatus::Expired
    match ticket.moonpod_request_id {
      Some(req_id) => ignore(self.moonpod_session.reject(req_id))
      None => ()
    }
    self.resilience_breaker = @moonresilience.breaker_cancel_call(
      self.resilience_breaker,
    )
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::TicketRejected,
        ticket.tool_name,
        ticket.payload_digest,
        "ticket=" +
        ticket.ticket_id +
        " expired at " +
        ticket.expires_at_ms.to_string(),
      ),
    )
    return ApproveOutcome::TicketExpired(ticket_id)
  }
  let req = @moon_policy.Request(
    subject=approver_id,
    action="approve:" + ticket.tool_name,
    resource=ticket.resource_scope,
  )
  let decision = self.approver_policy.authorize(req)
  if !decision.allowed {
    let detail = "moon_policy denied rejection by approver=" +
      approver_id +
      " on ticket " +
      ticket.ticket_id
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::ApprovalDenied,
        ticket.tool_name,
        ticket.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.auth_abuse_weight,
      detail,
      ticket.tool_name,
      ticket.payload_digest,
      now_ms,
    )
    return ApproveOutcome::ApprovalDeniedByMoonPolicy(detail)
  }
  ticket.status = TicketStatus::Rejected
  match ticket.moonpod_request_id {
    Some(req_id) => ignore(self.moonpod_session.reject(req_id))
    None => ()
  }
  self.resilience_breaker = @moonresilience.breaker_cancel_call(
    self.resilience_breaker,
  )
  let detail = "ticket=" +
    ticket.ticket_id +
    " rejected by " +
    approver_id +
    ": " +
    reason
  ignore(
    append_ledger_entry(
      self.ledger,
      now_ms,
      LedgerEventKind::TicketRejected,
      ticket.tool_name,
      ticket.payload_digest,
      detail,
    ),
  )
  ApproveOutcome::TicketCancelled(detail)
}

///|
pub fn GuardEngine::execute_with_lease(
  self : GuardEngine,
  lease_id~ : String,
  actual_params~ : Array[ParamEntry],
  outcome~ : ExecOutcome,
  now_ms~ : Int32,
) -> ExecuteOutcome {
  if self.quarantined {
    return ExecuteOutcome::BlockedByQuarantine(self.quarantine_reason)
  }
  let lease = match guard_find_lease(self, lease_id) {
    Some(l) => l
    None => return ExecuteOutcome::LeaseNotFound(lease_id)
  }
  if lease.consumed {
    let detail = "replay attempt on consumed lease " + lease.lease_id
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::LeaseReplayBlocked,
        lease.tool_name,
        lease.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.tamper_weight,
      detail,
      lease.tool_name,
      lease.payload_digest,
      now_ms,
    )
    return ExecuteOutcome::LeaseReplayBlocked(detail)
  }
  if now_ms > lease.expires_at_ms {
    lease.consumed = true
    self.resilience_breaker = @moonresilience.breaker_cancel_call(
      self.resilience_breaker,
    )
    let detail = "lease " +
      lease.lease_id +
      " expired at " +
      lease.expires_at_ms.to_string() +
      " (now=" +
      now_ms.to_string() +
      ")"
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::LeaseExpiredBlocked,
        lease.tool_name,
        lease.payload_digest,
        detail,
      ),
    )
    return ExecuteOutcome::LeaseExpired(detail)
  }
  let normalized_actual = match guard_find_contract(self, lease.tool_name) {
    Some(contract) => {
      let (norm, violations) = validate_contract(contract, actual_params)
      if violations.length() == 0 {
        norm
      } else {
        actual_params
      }
    }
    None => actual_params
  }
  let actual_payload = canonicalize_call(lease.tool_name, normalized_actual)
  if actual_payload.payload_digest != lease.payload_digest {
    lease.consumed = true
    self.resilience_breaker = @moonresilience.breaker_cancel_call(
      self.resilience_breaker,
    )
    let detail = "TOCTOU payload mismatch on lease " +
      lease.lease_id +
      ": expected=" +
      lease.payload_digest +
      " actual=" +
      actual_payload.payload_digest
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::LeaseTamperHalted,
        lease.tool_name,
        actual_payload.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.tamper_weight,
      detail,
      lease.tool_name,
      actual_payload.payload_digest,
      now_ms,
    )
    return ExecuteOutcome::TamperedPayloadHalted(
      lease.payload_digest,
      actual_payload.payload_digest,
    )
  }
  lease.consumed = true
  match outcome {
    ExecOutcome::Succeeded(summary) => {
      self.resilience_breaker = @moonresilience.breaker_record_success(
        self.resilience_breaker,
        now_ms,
      )
      match lease.evidence_anchor {
        Some(anchor_spec) => {
          let resolved_anchor = guard_resolve_anchor(
            anchor_spec, normalized_actual,
          )
          let ev : VerifiedEvidence = {
            tool_name: lease.tool_name,
            anchor: resolved_anchor,
            payload_digest: lease.payload_digest,
            recorded_at_ms: now_ms,
          }
          self.evidences.push(ev)
        }
        None => ()
      }
      match lease.compensation_tool {
        Some(comp_tool) => {
          let step_seq = self.executed_reversibles.length() + 1
          let action : CompensationAction = {
            step_seq,
            original_tool: lease.tool_name,
            compensation_tool: comp_tool,
            payload_digest: lease.payload_digest,
            reason: "compensate step #" +
            step_seq.to_string() +
            " (" +
            lease.tool_name +
            ")",
          }
          self.executed_reversibles.push(action)
        }
        None => ()
      }
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::ExecutionCompleted,
          lease.tool_name,
          lease.payload_digest,
          "lease=" + lease.lease_id + " succeeded: " + summary,
        ),
      )
      ExecuteOutcome::ExecutionSucceeded(summary)
    }
    ExecOutcome::TransientFailure(err) => {
      self.resilience_breaker = @moonresilience.breaker_record_failure(
        self.resilience_breaker,
        now_ms,
      )
      let breaker_opened = self.resilience_breaker.state is @moonresilience.Open
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::TransientFaultRecorded,
          lease.tool_name,
          lease.payload_digest,
          "lease=" +
          lease.lease_id +
          " transient failure: " +
          err +
          " (breaker_open=" +
          breaker_opened.to_string() +
          ")",
        ),
      )
      ExecuteOutcome::ExecutionTransientFailed(err, breaker_opened)
    }
    ExecOutcome::SecurityViolation(err) => {
      self.resilience_breaker = @moonresilience.breaker_cancel_call(
        self.resilience_breaker,
      )
      let detail = "lease=" + lease.lease_id + " security violation: " + err
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::LeaseTamperHalted,
          lease.tool_name,
          lease.payload_digest,
          detail,
        ),
      )
      guard_add_risk(
        self,
        self.risk_config.tamper_weight,
        detail,
        lease.tool_name,
        lease.payload_digest,
        now_ms,
      )
      ExecuteOutcome::ExecutionSecurityFailed(err, self.quarantined)
    }
  }
}

///|
pub fn GuardEngine::plan_compensations(
  self : GuardEngine,
) -> Array[CompensationAction] {
  let plan : Array[CompensationAction] = []
  let mut i = self.executed_reversibles.length()
  while i > 0 {
    i = i - 1
    plan.push(self.executed_reversibles[i])
  }
  if plan.length() > 0 {
    let ts = if self.ledger.entries.length() == 0 {
      0
    } else {
      self.ledger.entries[self.ledger.entries.length() - 1].timestamp_ms
    }
    ignore(
      append_ledger_entry(
        self.ledger,
        ts,
        LedgerEventKind::CompensationPlanned,
        "saga.compensation",
        plan[0].payload_digest,
        "planned " + plan.length().to_string() + " reverse compensation step(s)",
      ),
    )
  }
  plan
}

///|
pub fn GuardEngine::verify_audit_integrity(
  self : GuardEngine,
) -> LedgerVerifyResult {
  verify_ledger_chain(self.ledger)
}

///|
pub fn GuardEngine::is_quarantined(self : GuardEngine) -> Bool {
  self.quarantined
}

///|
pub fn GuardEngine::is_escalated(self : GuardEngine) -> Bool {
  self.risk_score >= self.risk_config.escalation_threshold
}

///|
pub fn GuardEngine::risk_score(self : GuardEngine) -> Int32 {
  self.risk_score
}

///|
pub fn GuardEngine::audit_entries(self : GuardEngine) -> Array[LedgerEntry] {
  self.ledger.entries
}

///|
pub fn GuardEngine::moonpod_remaining_calls(self : GuardEngine) -> Int32 {
  self.moonpod_session.remaining_calls()
}

///|
pub fn GuardEngine::moonpod_remaining_bytes(self : GuardEngine) -> Int32 {
  self.moonpod_session.remaining_bytes()
}

///|
pub fn GuardEngine::transient_breaker_state(
  self : GuardEngine,
) -> @moonresilience.BreakerState {
  self.resilience_breaker.state
}
