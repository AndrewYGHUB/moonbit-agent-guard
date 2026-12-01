// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
/// Return a defensive shallow copy of `entries` to isolate kernel state from
/// external in-place array mutations.
pub fn clone_param_entries(entries : Array[ParamEntry]) -> Array[ParamEntry] {
  let cloned : Array[ParamEntry] = []
  let mut i = 0
  while i < entries.length() {
    let item = entries[i]
    cloned.push({ key: item.key, value: item.value, })
    i = i + 1
  }
  cloned
}

///|
#derive(Debug, Eq)
pub(all) struct ApprovalSignature {
  approver_id : String
  note : String
  signed_at_ms : Int32
}

///|
#derive(Debug, Eq)
pub(all) enum TicketStatus {
  Pending
  Approved
  Rejected
  Expired
}

///|
#derive(Debug, Eq)
pub(all) struct ApprovalTicket {
  ticket_id : String
  caller_id : String
  tool_name : String
  resource_scope : String
  payload_digest : String
  canonical_text : String
  moonpod_request_id : Int32?
  required_approvals : Int32
  approvals : Array[ApprovalSignature]
  created_at_ms : Int32
  expires_at_ms : Int32
  escalated_by_risk : Bool
  mut status : TicketStatus
}

///|
#derive(Debug, Eq)
pub(all) struct ExecutionLease {
  lease_id : String
  ticket_id : String?
  caller_id : String
  tool_name : String
  payload_digest : String
  canonical_text : String
  issued_at_ms : Int32
  expires_at_ms : Int32
  mut consumed : Bool
  compensation_tool : String?
}

///|
/// Encapsulated read-only view of a Phase-A verified tool call passed to an executor.
#derive(Debug, Eq)
pub struct VerifiedInvocation {
  permit_id : String
  lease_id : String
  tool_name : String
  normalized_params : Array[ParamEntry]
  canonical_text : String
  payload_digest : String
  authorized_at_ms : Int32
}

///|
fn new_verified_invocation(
  permit_id~ : String,
  lease_id~ : String,
  tool_name~ : String,
  normalized_params~ : Array[ParamEntry],
  canonical_text~ : String,
  payload_digest~ : String,
  authorized_at_ms~ : Int32,
) -> VerifiedInvocation {
  {
    permit_id,
    lease_id,
    tool_name,
    normalized_params: clone_param_entries(normalized_params),
    canonical_text,
    payload_digest,
    authorized_at_ms,
  }
}

///|
pub fn VerifiedInvocation::permit_id(self : VerifiedInvocation) -> String {
  self.permit_id
}

///|
pub fn VerifiedInvocation::lease_id(self : VerifiedInvocation) -> String {
  self.lease_id
}

///|
pub fn VerifiedInvocation::tool_name(self : VerifiedInvocation) -> String {
  self.tool_name
}

///|
pub fn VerifiedInvocation::normalized_params(
  self : VerifiedInvocation,
) -> Array[ParamEntry] {
  clone_param_entries(self.normalized_params)
}

///|
pub fn VerifiedInvocation::canonical_text(self : VerifiedInvocation) -> String {
  self.canonical_text
}

///|
pub fn VerifiedInvocation::payload_digest(self : VerifiedInvocation) -> String {
  self.payload_digest
}

///|
pub fn VerifiedInvocation::authorized_at_ms(self : VerifiedInvocation) -> Int32 {
  self.authorized_at_ms
}

///|
/// Unforgeable single-use Phase-A capability token required by `commit_execution`.
#derive(Debug, Eq)
pub struct ExecutionPermit {
  permit_id : String
  permit_nonce : String
  lease_id : String
  tool_name : String
  normalized_params : Array[ParamEntry]
  canonical_text : String
  payload_digest : String
  issued_at_ms : Int32
  expires_at_ms : Int32
}

///|
fn new_execution_permit(
  permit_id~ : String,
  permit_nonce~ : String,
  lease_id~ : String,
  tool_name~ : String,
  normalized_params~ : Array[ParamEntry],
  canonical_text~ : String,
  payload_digest~ : String,
  issued_at_ms~ : Int32,
  expires_at_ms~ : Int32,
) -> ExecutionPermit {
  {
    permit_id,
    permit_nonce,
    lease_id,
    tool_name,
    normalized_params: clone_param_entries(normalized_params),
    canonical_text,
    payload_digest,
    issued_at_ms,
    expires_at_ms,
  }
}

///|
fn permit_secret_nonce(permit : ExecutionPermit) -> String {
  permit.permit_nonce
}

///|
pub fn ExecutionPermit::permit_id(self : ExecutionPermit) -> String {
  self.permit_id
}

///|
pub fn ExecutionPermit::lease_id(self : ExecutionPermit) -> String {
  self.lease_id
}

///|
pub fn ExecutionPermit::tool_name(self : ExecutionPermit) -> String {
  self.tool_name
}

///|
pub fn ExecutionPermit::payload_digest(self : ExecutionPermit) -> String {
  self.payload_digest
}

///|
pub fn ExecutionPermit::issued_at_ms(self : ExecutionPermit) -> Int32 {
  self.issued_at_ms
}

///|
pub fn ExecutionPermit::expires_at_ms(self : ExecutionPermit) -> Int32 {
  self.expires_at_ms
}

///|
pub fn ExecutionPermit::invocation(
  self : ExecutionPermit,
) -> VerifiedInvocation {
  new_verified_invocation(
    permit_id=self.permit_id,
    lease_id=self.lease_id,
    tool_name=self.tool_name,
    normalized_params=self.normalized_params,
    canonical_text=self.canonical_text,
    payload_digest=self.payload_digest,
    authorized_at_ms=self.issued_at_ms,
  )
}

///|
pub fn ticket_has_approver(
  ticket : ApprovalTicket,
  approver_id : String,
) -> Bool {
  for sig in ticket.approvals {
    if sig.approver_id == approver_id {
      return true
    }
  }
  false
}
