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
/// Unforgeable causal proof minted solely from postcondition-verified tool feedback.
#derive(Debug, Eq)
pub struct VerifiedEvidence {
  proof_id : String
  tool_name : String
  anchor : String
  input_digest : String
  output_digest : String
  recorded_at_ms : Int32
}

///|
pub fn VerifiedEvidence::proof_id(self : VerifiedEvidence) -> String {
  self.proof_id
}

///|
pub fn VerifiedEvidence::tool_name(self : VerifiedEvidence) -> String {
  self.tool_name
}

///|
pub fn VerifiedEvidence::anchor(self : VerifiedEvidence) -> String {
  self.anchor
}

///|
pub fn VerifiedEvidence::input_digest(self : VerifiedEvidence) -> String {
  self.input_digest
}

///|
pub fn VerifiedEvidence::output_digest(self : VerifiedEvidence) -> String {
  self.output_digest
}

///|
pub fn VerifiedEvidence::recorded_at_ms(self : VerifiedEvidence) -> Int32 {
  self.recorded_at_ms
}

///|
#derive(Debug, Eq)
pub(all) struct CompensationAction {
  step_seq : Int32
  original_tool : String
  compensation_tool : String
  payload_digest : String
  output_digest : String
  reason : String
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
pub(all) enum ToolFeedback {
  Observed(
    summary~ : String,
    observed_fields~ : Array[ParamEntry],
    actual_io_bytes~ : Int32,
  )
  TransientError(reason~ : String)
  SecurityFault(reason~ : String)
}

///|
#derive(Debug, Eq)
pub(all) enum PreExecBlockReason {
  TamperedPayloadHalted(String, String)
  LeaseExpired(String)
  LeaseReplayBlocked(String)
  LeaseNotFound(String)
  BlockedByQuarantine(String)
}

///|
#derive(Debug, Eq)
pub(all) enum AuthorizeOutcome {
  AuthorizePermitted(ExecutionPermit)
  AuthorizeBlocked(PreExecBlockReason)
}

///|
#derive(Debug, Eq)
pub(all) enum CommitOutcome {
  CommitSucceeded(String, VerifiedEvidence?)
  CommitPostconditionFailed(Array[PostconditionViolation])
  CommitTransientFailed(String, Bool)
  CommitSecurityFailed(String, Bool)
  CommitPermitExpired(String)
  CommitPermitReplayBlocked(String)
  CommitInvalidPermit(String)
  CommitBlockedByQuarantine(String)
}

///|
#derive(Debug, Eq)
pub(all) enum GuardedExecOutcome {
  PreExecutionIntercepted(PreExecBlockReason)
  ExecutionCommitted(CommitOutcome)
}

///|
#derive(Debug, Eq)
pub(all) enum RunCallOutcome {
  CallBlockedBeforeLease(SubmitOutcome)
  CallSuspendedForApproval(ApprovalTicket)
  CallExecuted(GuardedExecOutcome)
}

///|
/// Authoritative kernel-only record backing an issued one-shot `ExecutionPermit`.
pub struct PermitSlot {
  permit_id : String
  permit_nonce : String
  lease_id : String
  tool_name : String
  normalized_params : Array[ParamEntry]
  payload_digest : String
  expires_at_ms : Int32
  compensation_tool : String?
  mut committed : Bool
}

///|
priv struct GuardInstanceCounter {
  mut next_id : Int32
}

///|
let guard_instance_counter : GuardInstanceCounter = { next_id: 1, }

///|
fn guard_alloc_instance_id() -> Int32 {
  let id = guard_instance_counter.next_id
  guard_instance_counter.next_id = id + 1
  id
}

///|
pub struct GuardEngine {
  instance_id : Int32
  moonpod_session : @moonpod.Session
  approver_policy : @moon_policy.Policy
  mut resilience_breaker : @moonresilience.CircuitBreaker
  risk_config : RiskConfig
  contracts : Array[ToolContract]
  evidences : Array[VerifiedEvidence]
  tickets : Array[ApprovalTicket]
  leases : Array[ExecutionLease]
  permit_slots : Array[PermitSlot]
  executed_reversibles : Array[CompensationAction]
  ledger : AuditLedger
  mut risk_score : Int32
  mut quarantined : Bool
  mut quarantine_reason : String
  mut next_ticket_seq : Int32
  mut next_lease_seq : Int32
  mut next_permit_seq : Int32
  mut next_proof_seq : Int32
}

///|
pub fn GuardEngine::new(
  moonpod_policy~ : @moonpod.Policy,
  approver_policy~ : @moon_policy.Policy,
  resilience_breaker~ : @moonresilience.CircuitBreaker,
  risk_config~ : RiskConfig = default_risk_config(),
) -> GuardEngine {
  {
    instance_id: guard_alloc_instance_id(),
    moonpod_session: @moonpod.Session::new(moonpod_policy),
    approver_policy,
    resilience_breaker,
    risk_config,
    contracts: [],
    evidences: [],
    tickets: [],
    leases: [],
    permit_slots: [],
    executed_reversibles: [],
    ledger: new_ledger(),
    risk_score: 0,
    quarantined: false,
    quarantine_reason: "",
    next_ticket_seq: 1,
    next_lease_seq: 1,
    next_permit_seq: 1,
    next_proof_seq: 1,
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
fn guard_find_permit_slot(
  engine : GuardEngine,
  permit : ExecutionPermit,
) -> PermitSlot? {
  let nonce = permit_secret_nonce(permit)
  for slot in engine.permit_slots {
    if slot.permit_id == permit.permit_id && slot.permit_nonce == nonce {
      return Some(slot)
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
fn guard_cancel_pending_ticket_on_quarantine(
  engine : GuardEngine,
  ticket_id : String,
  now_ms : Int32,
) -> ApproveOutcome {
  match guard_find_ticket(engine, ticket_id) {
    Some(ticket) =>
      if ticket.status == TicketStatus::Pending {
        ticket.status = TicketStatus::Rejected
        match ticket.moonpod_request_id {
          Some(req_id) => ignore(engine.moonpod_session.reject(req_id))
          None => ()
        }
        engine.resilience_breaker = @moonresilience.breaker_cancel_call(
          engine.resilience_breaker,
        )
        ignore(
          append_ledger_entry(
            engine.ledger,
            now_ms,
            LedgerEventKind::TicketRejected,
            ticket.tool_name,
            ticket.payload_digest,
            "ticket=" +
            ticket.ticket_id +
            " cancelled due to session quarantine: " +
            engine.quarantine_reason,
          ),
        )
      }
    None => ()
  }
  ApproveOutcome::TicketCancelled(
    "session_quarantined:" + engine.quarantine_reason,
  )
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
    return guard_cancel_pending_ticket_on_quarantine(self, ticket_id, now_ms)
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
  let compensation_tool = match guard_find_contract(self, ticket.tool_name) {
    Some(c) => c.reversible_compensation_tool
    None => None
  }
  let lease = guard_issue_lease(
    self,
    Some(ticket.ticket_id),
    ticket.caller_id,
    ticket.tool_name,
    ticket.payload_digest,
    ticket.canonical_text,
    now_ms,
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
  if self.quarantined {
    return guard_cancel_pending_ticket_on_quarantine(self, ticket_id, now_ms)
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
/// Phase A: verify unconsumed lease, TTL, and SHA-256 TOCTOU parity without
/// accepting any execution outcome, then mint a single-use `ExecutionPermit`.
pub fn GuardEngine::authorize_execution(
  self : GuardEngine,
  lease_id~ : String,
  actual_params~ : Array[ParamEntry],
  now_ms~ : Int32,
) -> AuthorizeOutcome {
  if self.quarantined {
    match guard_find_lease(self, lease_id) {
      Some(lease) =>
        if !lease.consumed {
          lease.consumed = true
          self.resilience_breaker = @moonresilience.breaker_cancel_call(
            self.resilience_breaker,
          )
        }
      None => ()
    }
    return AuthorizeOutcome::AuthorizeBlocked(
      PreExecBlockReason::BlockedByQuarantine(self.quarantine_reason),
    )
  }
  let lease = match guard_find_lease(self, lease_id) {
    Some(l) => l
    None =>
      return AuthorizeOutcome::AuthorizeBlocked(
        PreExecBlockReason::LeaseNotFound(lease_id),
      )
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
    return AuthorizeOutcome::AuthorizeBlocked(
      PreExecBlockReason::LeaseReplayBlocked(detail),
    )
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
    return AuthorizeOutcome::AuthorizeBlocked(
      PreExecBlockReason::LeaseExpired(detail),
    )
  }
  let mut has_contract_violation = false
  let normalized_actual = match guard_find_contract(self, lease.tool_name) {
    Some(contract) => {
      let (norm, violations) = validate_contract(contract, actual_params)
      if violations.length() == 0 {
        norm
      } else {
        has_contract_violation = true
        clone_param_entries(actual_params)
      }
    }
    None => {
      has_contract_violation = true
      clone_param_entries(actual_params)
    }
  }
  let actual_payload = canonicalize_call(lease.tool_name, normalized_actual)
  if has_contract_violation ||
    actual_payload.payload_digest != lease.payload_digest {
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
    return AuthorizeOutcome::AuthorizeBlocked(
      PreExecBlockReason::TamperedPayloadHalted(
        lease.payload_digest,
        actual_payload.payload_digest,
      ),
    )
  }
  lease.consumed = true
  let permit_id = "pmt-" + self.next_permit_seq.to_string()
  self.next_permit_seq = self.next_permit_seq + 1
  let permit_nonce = sha256_hex(
    "instance=" +
    self.instance_id.to_string() +
    "|permit=" +
    permit_id +
    "|lease=" +
    lease.lease_id +
    "|tool=" +
    lease.tool_name +
    "|digest=" +
    lease.payload_digest +
    "|now=" +
    now_ms.to_string() +
    "|seq=" +
    self.ledger.entries.length().to_string(),
  )
  let slot : PermitSlot = {
    permit_id,
    permit_nonce,
    lease_id: lease.lease_id,
    tool_name: lease.tool_name,
    normalized_params: clone_param_entries(actual_payload.entries),
    payload_digest: actual_payload.payload_digest,
    expires_at_ms: lease.expires_at_ms,
    compensation_tool: lease.compensation_tool,
    committed: false,
  }
  self.permit_slots.push(slot)
  ignore(
    append_ledger_entry(
      self.ledger,
      now_ms,
      LedgerEventKind::PermitIssued,
      lease.tool_name,
      lease.payload_digest,
      "permit=" +
      permit_id +
      " lease=" +
      lease.lease_id +
      " expires_at_ms=" +
      lease.expires_at_ms.to_string(),
    ),
  )
  let permit = new_execution_permit(
    permit_id~,
    permit_nonce~,
    lease_id=lease.lease_id,
    tool_name=lease.tool_name,
    normalized_params=actual_payload.entries,
    canonical_text=actual_payload.canonical_text,
    payload_digest=actual_payload.payload_digest,
    issued_at_ms=now_ms,
    expires_at_ms=lease.expires_at_ms,
  )
  AuthorizeOutcome::AuthorizePermitted(permit)
}

///|
/// Phase B: consume an authoritative `PermitSlot`, verify real `ToolFeedback`
/// postconditions, and mint unforgeable `VerifiedEvidence` on clean completion.
pub fn GuardEngine::commit_execution(
  self : GuardEngine,
  permit~ : ExecutionPermit,
  feedback~ : ToolFeedback,
  now_ms~ : Int32,
) -> CommitOutcome {
  if self.quarantined {
    match guard_find_permit_slot(self, permit) {
      Some(slot) =>
        if !slot.committed {
          slot.committed = true
          self.resilience_breaker = @moonresilience.breaker_cancel_call(
            self.resilience_breaker,
          )
        }
      None => ()
    }
    return CommitOutcome::CommitBlockedByQuarantine(self.quarantine_reason)
  }
  let slot = match guard_find_permit_slot(self, permit) {
    Some(s) => s
    None => return CommitOutcome::CommitInvalidPermit(permit.permit_id)
  }
  if slot.committed {
    let detail = "replay attempt on committed permit " + slot.permit_id
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::PermitReplayBlocked,
        slot.tool_name,
        slot.payload_digest,
        detail,
      ),
    )
    guard_add_risk(
      self,
      self.risk_config.tamper_weight,
      detail,
      slot.tool_name,
      slot.payload_digest,
      now_ms,
    )
    return CommitOutcome::CommitPermitReplayBlocked(detail)
  }
  if now_ms > slot.expires_at_ms {
    slot.committed = true
    self.resilience_breaker = @moonresilience.breaker_cancel_call(
      self.resilience_breaker,
    )
    let detail = "permit " +
      slot.permit_id +
      " expired at " +
      slot.expires_at_ms.to_string() +
      " (now=" +
      now_ms.to_string() +
      ")"
    ignore(
      append_ledger_entry(
        self.ledger,
        now_ms,
        LedgerEventKind::PermitExpiredBlocked,
        slot.tool_name,
        slot.payload_digest,
        detail,
      ),
    )
    return CommitOutcome::CommitPermitExpired(detail)
  }
  slot.committed = true
  match feedback {
    ToolFeedback::TransientError(reason~) => {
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
          slot.tool_name,
          slot.payload_digest,
          "permit=" +
          slot.permit_id +
          " lease=" +
          slot.lease_id +
          " transient failure: " +
          reason +
          " (breaker_open=" +
          breaker_opened.to_string() +
          ")",
        ),
      )
      CommitOutcome::CommitTransientFailed(reason, breaker_opened)
    }
    ToolFeedback::SecurityFault(reason~) => {
      self.resilience_breaker = @moonresilience.breaker_cancel_call(
        self.resilience_breaker,
      )
      let detail = "permit=" +
        slot.permit_id +
        " lease=" +
        slot.lease_id +
        " security fault: " +
        reason
      ignore(
        append_ledger_entry(
          self.ledger,
          now_ms,
          LedgerEventKind::LeaseTamperHalted,
          slot.tool_name,
          slot.payload_digest,
          detail,
        ),
      )
      guard_add_risk(
        self,
        self.risk_config.tamper_weight,
        detail,
        slot.tool_name,
        slot.payload_digest,
        now_ms,
      )
      CommitOutcome::CommitSecurityFailed(reason, self.quarantined)
    }
    ToolFeedback::Observed(summary~, observed_fields~, actual_io_bytes~) => {
      let contract = match guard_find_contract(self, slot.tool_name) {
        Some(c) => c
        None => {
          self.resilience_breaker = @moonresilience.breaker_cancel_call(
            self.resilience_breaker,
          )
          return CommitOutcome::CommitInvalidPermit(slot.permit_id)
        }
      }
      let (normalized_outputs, post_violations) = verify_postconditions(
        contract,
        slot.normalized_params,
        observed_fields,
        actual_io_bytes,
      )
      if post_violations.length() > 0 {
        self.resilience_breaker = @moonresilience.breaker_cancel_call(
          self.resilience_breaker,
        )
        let raw_out = canonicalize_call(slot.tool_name, observed_fields)
        let detail = "permit=" +
          slot.permit_id +
          " postcondition rejected with " +
          post_violations.length().to_string() +
          " violation(s); raw_output_digest=" +
          raw_out.payload_digest
        ignore(
          append_ledger_entry(
            self.ledger,
            now_ms,
            LedgerEventKind::PostconditionRejected,
            slot.tool_name,
            slot.payload_digest,
            detail,
          ),
        )
        guard_add_risk(
          self,
          self.risk_config.violation_weight,
          detail,
          slot.tool_name,
          slot.payload_digest,
          now_ms,
        )
        return CommitOutcome::CommitPostconditionFailed(post_violations)
      }
      self.resilience_breaker = @moonresilience.breaker_record_success(
        self.resilience_breaker,
        now_ms,
      )
      let output_canonical = canonicalize_call(
        slot.tool_name,
        normalized_outputs,
      )
      let output_digest = sha256_hex(
        "output|" +
        output_canonical.canonical_text +
        "io_bytes=" +
        actual_io_bytes.to_string() +
        "|summary_len=" +
        summary.length().to_string() +
        ":" +
        summary,
      )
      let minted_evidence : VerifiedEvidence? = match contract.evidence_mint {
        Some(mint_spec) => {
          let anchor_val = match
            find_param(normalized_outputs, mint_spec.from_observed_key) {
            Some(v) => param_as_string(v)
            None => ""
          }
          let proof_id = "prf-" + self.next_proof_seq.to_string()
          self.next_proof_seq = self.next_proof_seq + 1
          let ev : VerifiedEvidence = {
            proof_id,
            tool_name: slot.tool_name,
            anchor: anchor_val,
            input_digest: slot.payload_digest,
            output_digest,
            recorded_at_ms: now_ms,
          }
          self.evidences.push(ev)
          ignore(
            append_ledger_entry(
              self.ledger,
              now_ms,
              LedgerEventKind::EvidenceMinted,
              slot.tool_name,
              slot.payload_digest,
              "proof=" +
              proof_id +
              " anchor=" +
              anchor_val +
              " output_digest=" +
              output_digest,
            ),
          )
          Some(ev)
        }
        None => None
      }
      match slot.compensation_tool {
        Some(comp_tool) => {
          let step_seq = self.executed_reversibles.length() + 1
          let action : CompensationAction = {
            step_seq,
            original_tool: slot.tool_name,
            compensation_tool: comp_tool,
            payload_digest: slot.payload_digest,
            output_digest,
            reason: "compensate step #" +
            step_seq.to_string() +
            " (" +
            slot.tool_name +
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
          slot.tool_name,
          slot.payload_digest,
          "permit=" +
          slot.permit_id +
          " lease=" +
          slot.lease_id +
          " succeeded: " +
          summary +
          " (output_digest=" +
          output_digest +
          ")",
        ),
      )
      CommitOutcome::CommitSucceeded(summary, minted_evidence)
    }
  }
}

///|
/// Managed two-phase execution loop: invokes `executor` if and only if Phase A
/// mints a valid `ExecutionPermit`, then commits its real `ToolFeedback`.
pub fn GuardEngine::execute_guarded(
  self : GuardEngine,
  lease_id~ : String,
  actual_params~ : Array[ParamEntry],
  now_ms~ : Int32,
  executor~ : (VerifiedInvocation) -> ToolFeedback,
) -> GuardedExecOutcome {
  match self.authorize_execution(lease_id~, actual_params~, now_ms~) {
    AuthorizeOutcome::AuthorizeBlocked(reason) =>
      GuardedExecOutcome::PreExecutionIntercepted(reason)
    AuthorizeOutcome::AuthorizePermitted(permit) => {
      let feedback = executor(permit.invocation())
      let committed = self.commit_execution(permit~, feedback~, now_ms~)
      GuardedExecOutcome::ExecutionCommitted(committed)
    }
  }
}

///|
/// End-to-end helper for direct tool calls: suspends on approval requirement,
/// blocks pre-lease violations with zero `executor` calls, or runs guarded.
pub fn GuardEngine::run_tool_call(
  self : GuardEngine,
  caller_id~ : String,
  tool_name~ : String,
  params~ : Array[ParamEntry],
  now_ms~ : Int32,
  executor~ : (VerifiedInvocation) -> ToolFeedback,
) -> RunCallOutcome {
  let cloned_params = clone_param_entries(params)
  match
    self.submit_call(caller_id~, tool_name~, params=cloned_params, now_ms~) {
    SubmitOutcome::LeaseGranted(lease) => {
      let exec_res = self.execute_guarded(
        lease_id=lease.lease_id,
        actual_params=cloned_params,
        now_ms~,
        executor~,
      )
      RunCallOutcome::CallExecuted(exec_res)
    }
    SubmitOutcome::ApprovalPending(ticket) =>
      RunCallOutcome::CallSuspendedForApproval(ticket)
    other => RunCallOutcome::CallBlockedBeforeLease(other)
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
pub fn GuardEngine::verified_evidences(
  self : GuardEngine,
) -> Array[VerifiedEvidence] {
  let copy : Array[VerifiedEvidence] = []
  let mut i = 0
  while i < self.evidences.length() {
    copy.push(self.evidences[i])
    i = i + 1
  }
  copy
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
  let copy : Array[LedgerEntry] = []
  let mut i = 0
  while i < self.ledger.entries.length() {
    copy.push(self.ledger.entries[i])
    i = i + 1
  }
  copy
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
