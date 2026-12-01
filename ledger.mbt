// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
#derive(Debug, Eq)
pub(all) enum LedgerEventKind {
  ContractRejected
  PrerequisiteMissing
  TransientCircuitBlocked
  MoonpodDenied
  DynamicEscalationTriggered
  TicketIssued
  ApprovalDenied
  ApprovalRecorded
  TicketRejected
  LeaseIssued
  PermitIssued
  LeaseTamperHalted
  LeaseExpiredBlocked
  LeaseReplayBlocked
  PermitExpiredBlocked
  PermitReplayBlocked
  PostconditionRejected
  EvidenceMinted
  ExecutionCompleted
  TransientFaultRecorded
  SecurityQuarantineEntered
  CompensationPlanned
}

///|
#derive(Debug, Eq)
pub(all) struct LedgerEntry {
  seq : Int32
  timestamp_ms : Int32
  kind : LedgerEventKind
  tool_name : String
  payload_digest : String
  detail : String
  prev_hash : String
  entry_hash : String
}

///|
#derive(Debug, Eq)
pub(all) struct AuditLedger {
  entries : Array[LedgerEntry]
}

///|
#derive(Debug, Eq)
pub(all) enum LedgerVerifyResult {
  IntegrityValid(Int32)
  HashChainBroken(Int32, String)
}

///|
fn ledger_genesis_hash() -> String {
  "0000000000000000000000000000000000000000000000000000000000000000"
}

///|
fn ledger_event_kind_name(kind : LedgerEventKind) -> String {
  match kind {
    ContractRejected => "ContractRejected"
    PrerequisiteMissing => "PrerequisiteMissing"
    TransientCircuitBlocked => "TransientCircuitBlocked"
    MoonpodDenied => "MoonpodDenied"
    DynamicEscalationTriggered => "DynamicEscalationTriggered"
    TicketIssued => "TicketIssued"
    ApprovalDenied => "ApprovalDenied"
    ApprovalRecorded => "ApprovalRecorded"
    TicketRejected => "TicketRejected"
    LeaseIssued => "LeaseIssued"
    PermitIssued => "PermitIssued"
    LeaseTamperHalted => "LeaseTamperHalted"
    LeaseExpiredBlocked => "LeaseExpiredBlocked"
    LeaseReplayBlocked => "LeaseReplayBlocked"
    PermitExpiredBlocked => "PermitExpiredBlocked"
    PermitReplayBlocked => "PermitReplayBlocked"
    PostconditionRejected => "PostconditionRejected"
    EvidenceMinted => "EvidenceMinted"
    ExecutionCompleted => "ExecutionCompleted"
    TransientFaultRecorded => "TransientFaultRecorded"
    SecurityQuarantineEntered => "SecurityQuarantineEntered"
    CompensationPlanned => "CompensationPlanned"
  }
}

///|
pub fn new_ledger() -> AuditLedger {
  { entries: [], }
}

///|
pub fn compute_ledger_entry_hash(
  seq : Int32,
  timestamp_ms : Int32,
  kind : LedgerEventKind,
  tool_name : String,
  payload_digest : String,
  detail : String,
  prev_hash : String,
) -> String {
  let kind_name = ledger_event_kind_name(kind)
  let preimage = "prev=" +
    prev_hash +
    "|seq=" +
    seq.to_string() +
    "|ts=" +
    timestamp_ms.to_string() +
    "|kind=" +
    kind_name +
    "|tool_len=" +
    tool_name.length().to_string() +
    ":" +
    tool_name +
    "|digest=" +
    payload_digest +
    "|detail_len=" +
    detail.length().to_string() +
    ":" +
    detail
  sha256_hex(preimage)
}

///|
pub fn append_ledger_entry(
  ledger : AuditLedger,
  timestamp_ms : Int32,
  kind : LedgerEventKind,
  tool_name : String,
  payload_digest : String,
  detail : String,
) -> LedgerEntry {
  let seq = ledger.entries.length() + 1
  let prev_hash = if ledger.entries.length() == 0 {
    ledger_genesis_hash()
  } else {
    ledger.entries[ledger.entries.length() - 1].entry_hash
  }
  let entry_hash = compute_ledger_entry_hash(
    seq, timestamp_ms, kind, tool_name, payload_digest, detail, prev_hash,
  )
  let entry : LedgerEntry = {
    seq,
    timestamp_ms,
    kind,
    tool_name,
    payload_digest,
    detail,
    prev_hash,
    entry_hash,
  }
  ledger.entries.push(entry)
  entry
}

///|
pub fn verify_ledger_chain(ledger : AuditLedger) -> LedgerVerifyResult {
  let mut expected_prev = ledger_genesis_hash()
  let mut expected_seq = 1
  for entry in ledger.entries {
    if entry.seq != expected_seq {
      return HashChainBroken(
        entry.seq,
        "sequence mismatch: expected " +
        expected_seq.to_string() +
        ", got " +
        entry.seq.to_string(),
      )
    }
    if entry.prev_hash != expected_prev {
      return HashChainBroken(
        entry.seq,
        "previous hash link broken at seq " + entry.seq.to_string(),
      )
    }
    let recomputed = compute_ledger_entry_hash(
      entry.seq,
      entry.timestamp_ms,
      entry.kind,
      entry.tool_name,
      entry.payload_digest,
      entry.detail,
      entry.prev_hash,
    )
    if entry.entry_hash != recomputed {
      return HashChainBroken(
        entry.seq,
        "entry hash mismatch at seq " + entry.seq.to_string(),
      )
    }
    expected_prev = entry.entry_hash
    expected_seq = expected_seq + 1
  }
  IntegrityValid(ledger.entries.length())
}
