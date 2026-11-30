// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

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
  evidence_anchor : String?
  compensation_tool : String?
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
