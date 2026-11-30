// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
/// Typed parameter value supplied to an AI Agent tool invocation.
#derive(Debug, Eq)
pub(all) enum ParamVal {
  Text(String)
  IntVal(Int32)
  BoolVal(Bool)
}

///|
/// Key-value parameter entry in a tool invocation payload.
#derive(Debug, Eq)
pub(all) struct ParamEntry {
  key : String
  value : ParamVal
}

///|
/// Canonicalized and cryptographically digested representation of a tool call.
#derive(Debug, Eq)
pub(all) struct CanonicalPayload {
  tool_name : String
  entries : Array[ParamEntry]
  canonical_text : String
  payload_digest : String
}

///|
/// Outcome of canonicalizing and confining a filesystem path to an allowed root.
#derive(Debug, Eq)
pub(all) enum PathCheckResult {
  SafeCanonicalPath(String)
  UnsafePath(String)
}

///|
/// Internal single-round result for URL percent-decoding.
priv enum CanonDecodeStep {
  CanonDecoded(String, Bool)
  CanonDecodeError(String)
}

///|
/// Construct a text parameter entry.
pub fn text_param(key : String, val : String) -> ParamEntry {
  { key, value: Text(val), }
}

///|
/// Construct an integer parameter entry.
pub fn int_param(key : String, val : Int32) -> ParamEntry {
  { key, value: IntVal(val), }
}

///|
/// Construct a boolean parameter entry.
pub fn bool_param(key : String, val : Bool) -> ParamEntry {
  { key, value: BoolVal(val), }
}

///|
/// Find the first parameter value matching `key`, or `None` if absent.
pub fn find_param(params : Array[ParamEntry], key : String) -> ParamVal? {
  let mut i = 0
  while i < params.length() {
    if params[i].key == key {
      return Some(params[i].value)
    }
    i = i + 1
  }
  None
}

///|
/// Render a typed parameter value into its canonical string representation.
pub fn param_as_string(val : ParamVal) -> String {
  match val {
    Text(s) => s
    IntVal(n) => n.to_string()
    BoolVal(b) => if b { "true" } else { "false" }
  }
}

///|
/// Collect all Unicode scalar characters of a string into an array.
fn canon_chars(s : String) -> Array[Char] {
  let chars : Array[Char] = []
  for ch in s {
    chars.push(ch)
  }
  chars
}

///|
/// Check whether `s` contains ASCII control characters (cp < 32 or cp == 127) or NUL.
fn canon_has_control_or_nul(s : String) -> Bool {
  for ch in s {
    let cp = ch.to_int()
    if cp < 32 || cp == 127 {
      return true
    }
  }
  false
}

///|
/// Convert an ASCII hexadecimal character to 0..15, or -1 if not hexadecimal.
fn canon_hex_value(ch : Char) -> Int32 {
  let cp = ch.to_int()
  if cp >= 48 && cp <= 57 {
    cp - 48
  } else if cp >= 65 && cp <= 70 {
    cp - 55
  } else if cp >= 97 && cp <= 102 {
    cp - 87
  } else {
    -1
  }
}

///|
/// Parse a `%XX` hex triplet starting at `idx`, returning 0..255 or -1 if not a valid triplet.
fn canon_parse_pct_byte(chars : Array[Char], idx : Int32) -> Int32 {
  if idx + 2 < chars.length() && chars[idx] == '%' {
    let hi = canon_hex_value(chars[idx + 1])
    let lo = canon_hex_value(chars[idx + 2])
    if hi >= 0 && lo >= 0 {
      return hi * 16 + lo
    }
  }
  -1
}

///|
/// Perform one round of strict `%XX` URL percent-decoding, rejecting encoded NUL,
/// ASCII control characters, and malformed or overlong UTF-8 percent sequences.
fn canon_percent_decode_once(s : String) -> CanonDecodeStep {
  let chars = canon_chars(s)
  let buf = StringBuilder()
  let mut changed = false
  let mut i = 0
  while i < chars.length() {
    let b0 = canon_parse_pct_byte(chars, i)
    if b0 >= 0 {
      if b0 < 32 || b0 == 127 {
        return CanonDecodeError("percent_encoded_control_or_nul")
      } else if b0 < 128 {
        match b0.to_char() {
          Some(decoded_ch) => {
            buf.write_char(decoded_ch)
            changed = true
            i = i + 3
          }
          None => return CanonDecodeError("invalid_percent_encoding")
        }
      } else if b0 >= 0xC2 && b0 <= 0xDF {
        let b1 = canon_parse_pct_byte(chars, i + 3)
        if b1 < 0 || (b1 & 0xC0) != 0x80 {
          return CanonDecodeError("invalid_percent_utf8")
        }
        let cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
        match cp.to_char() {
          Some(decoded_ch) => {
            buf.write_char(decoded_ch)
            changed = true
            i = i + 6
          }
          None => return CanonDecodeError("invalid_percent_utf8")
        }
      } else if b0 >= 0xE0 && b0 <= 0xEF {
        let b1 = canon_parse_pct_byte(chars, i + 3)
        let b2 = canon_parse_pct_byte(chars, i + 6)
        if b1 < 0 ||
          b2 < 0 ||
          (b1 & 0xC0) != 0x80 ||
          (b2 & 0xC0) != 0x80 ||
          (b0 == 0xE0 && b1 < 0xA0) ||
          (b0 == 0xED && b1 >= 0xA0) {
          return CanonDecodeError("invalid_percent_utf8")
        }
        let cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
        match cp.to_char() {
          Some(decoded_ch) => {
            buf.write_char(decoded_ch)
            changed = true
            i = i + 9
          }
          None => return CanonDecodeError("invalid_percent_utf8")
        }
      } else if b0 >= 0xF0 && b0 <= 0xF4 {
        let b1 = canon_parse_pct_byte(chars, i + 3)
        let b2 = canon_parse_pct_byte(chars, i + 6)
        let b3 = canon_parse_pct_byte(chars, i + 9)
        if b1 < 0 ||
          b2 < 0 ||
          b3 < 0 ||
          (b1 & 0xC0) != 0x80 ||
          (b2 & 0xC0) != 0x80 ||
          (b3 & 0xC0) != 0x80 ||
          (b0 == 0xF0 && b1 < 0x90) ||
          (b0 == 0xF4 && b1 >= 0x90) {
          return CanonDecodeError("invalid_percent_utf8")
        }
        let cp = ((b0 & 0x07) << 18) |
          ((b1 & 0x3F) << 12) |
          ((b2 & 0x3F) << 6) |
          (b3 & 0x3F)
        match cp.to_char() {
          Some(decoded_ch) => {
            buf.write_char(decoded_ch)
            changed = true
            i = i + 12
          }
          None => return CanonDecodeError("invalid_percent_utf8")
        }
      } else {
        return CanonDecodeError("invalid_percent_utf8")
      }
    } else {
      buf.write_char(chars[i])
      i = i + 1
    }
  }
  CanonDecoded(buf.to_string(), changed)
}

///|
/// Fold backslashes to forward slashes and split a path into raw segments.
fn canon_split_path_segments(path : String) -> Array[String] {
  let segs : Array[String] = []
  let mut cur = StringBuilder()
  for ch in path {
    let norm_ch = if ch == '\\' { '/' } else { ch }
    if norm_ch == '/' {
      segs.push(cur.to_string())
      cur = StringBuilder()
    } else {
      cur.write_char(norm_ch)
    }
  }
  segs.push(cur.to_string())
  segs
}

///|
/// Normalize an allowed root path into clean segments, rejecting empty or escaping roots.
fn canon_normalize_root(allowed_root : String) -> Array[String]? {
  if allowed_root.length() == 0 || canon_has_control_or_nul(allowed_root) {
    return None
  }
  let raw_segs = canon_split_path_segments(allowed_root)
  let clean : Array[String] = []
  let mut i = 0
  while i < raw_segs.length() {
    let seg = raw_segs[i]
    if seg == ".." {
      return None
    } else if seg.length() > 0 && seg != "." {
      clean.push(seg)
    }
    i = i + 1
  }
  Some(clean)
}

///|
/// Check whether `segments` starts with every segment of `prefix_segments`.
fn canon_segments_has_prefix(
  segments : Array[String],
  prefix_segments : Array[String],
) -> Bool {
  if segments.length() < prefix_segments.length() {
    return false
  }
  let mut i = 0
  while i < prefix_segments.length() {
    if segments[i] != prefix_segments[i] {
      return false
    }
    i = i + 1
  }
  true
}

///|
/// Join normalized path segments with a leading `/`.
fn canon_join_segments(segments : Array[String]) -> String {
  if segments.length() == 0 {
    return "/"
  }
  let buf = StringBuilder()
  let mut i = 0
  while i < segments.length() {
    buf.write_char('/')
    buf.write_string(segments[i])
    i = i + 1
  }
  buf.to_string()
}

///|
/// Check whether string `s` begins with exact character sequence `prefix`.
fn canon_has_prefix(s : String, prefix : String) -> Bool {
  let s_chars = canon_chars(s)
  let p_chars = canon_chars(prefix)
  if s_chars.length() < p_chars.length() {
    return false
  }
  let mut i = 0
  while i < p_chars.length() {
    if s_chars[i] != p_chars[i] {
      return false
    }
    i = i + 1
  }
  true
}

///|
/// Compare two strings in deterministic Unicode code-point lexicographic order.
fn canon_str_compare(a : String, b : String) -> Int32 {
  let a_chars = canon_chars(a)
  let b_chars = canon_chars(b)
  let min_len = if a_chars.length() < b_chars.length() {
    a_chars.length()
  } else {
    b_chars.length()
  }
  let mut i = 0
  while i < min_len {
    let ac = a_chars[i].to_int()
    let bc = b_chars[i].to_int()
    if ac < bc {
      return -1
    } else if ac > bc {
      return 1
    }
    i = i + 1
  }
  if a_chars.length() < b_chars.length() {
    -1
  } else if a_chars.length() > b_chars.length() {
    1
  } else {
    0
  }
}

///|
/// Split a command argument by ASCII spaces into non-empty tokens.
fn canon_split_whitespace(input : String) -> Array[String] {
  let tokens : Array[String] = []
  let mut cur = StringBuilder()
  let mut has_chars = false
  for ch in input {
    if ch == ' ' {
      if has_chars {
        tokens.push(cur.to_string())
        cur = StringBuilder()
        has_chars = false
      }
    } else {
      cur.write_char(ch)
      has_chars = true
    }
  }
  if has_chars {
    tokens.push(cur.to_string())
  }
  tokens
}

///|
/// Canonicalize a candidate filesystem path and verify it stays strictly within
/// `allowed_root` after multi-round URL decoding, backslash folding, and dot-segment resolution.
pub fn canonicalize_workspace_path(
  raw_path : String,
  allowed_root : String,
) -> PathCheckResult {
  if raw_path.length() == 0 {
    return UnsafePath("empty_path")
  }
  if canon_has_control_or_nul(raw_path) {
    return UnsafePath("control_or_nul_character")
  }
  let root_segs = match canon_normalize_root(allowed_root) {
    Some(segs) => segs
    None => return UnsafePath("invalid_allowed_root")
  }

  let mut decoded = raw_path
  let mut round = 0
  let mut converged = false
  while round < 4 {
    match canon_percent_decode_once(decoded) {
      CanonDecodeError(reason) => return UnsafePath(reason)
      CanonDecoded(next_str, changed) => {
        decoded = next_str
        if canon_has_control_or_nul(decoded) {
          return UnsafePath("control_or_nul_character")
        }
        if !changed {
          converged = true
          break
        }
      }
    }
    round = round + 1
  }
  if !converged {
    return UnsafePath("excessive_percent_encoding")
  }

  let raw_segs = canon_split_path_segments(decoded)
  let stack : Array[String] = []
  let mut i = 0
  while i < raw_segs.length() {
    let seg = raw_segs[i]
    if seg == ".." {
      if stack.length() == 0 {
        return UnsafePath("path_traversal_escape")
      }
      ignore(stack.pop())
      if root_segs.length() > 0 && !canon_segments_has_prefix(stack, root_segs) {
        return UnsafePath("path_traversal_escape")
      }
    } else if seg.length() > 0 && seg != "." {
      stack.push(seg)
    }
    i = i + 1
  }

  let normalized = canon_join_segments(stack)
  let norm_root = canon_join_segments(root_segs)
  if norm_root == "/" ||
    normalized == norm_root ||
    canon_has_prefix(normalized, norm_root + "/") {
    SafeCanonicalPath(normalized)
  } else {
    UnsafePath("outside_allowed_root")
  }
}

///|
/// Detect command injection payloads including NUL/control characters, newlines,
/// shell metacharacters, quotes, and whitespace-based option smuggling.
pub fn detect_command_injection(input : String) -> String? {
  let mut prev_space = false
  for ch in input {
    let cp = ch.to_int()
    if cp == 0 {
      return Some("nul_byte_detected")
    }
    if ch == '\n' || ch == '\r' {
      return Some("newline_injection_detected")
    }
    if cp < 32 || cp == 127 {
      return Some("control_character_detected")
    }
    if ch == ';' ||
      ch == '|' ||
      ch == '&' ||
      ch == '$' ||
      ch == '`' ||
      ch == '>' ||
      ch == '<' ||
      ch == '(' ||
      ch == ')' ||
      ch == '{' ||
      ch == '}' {
      return Some("shell_metacharacter_detected")
    }
    if ch == '\'' || ch == '"' {
      return Some("quote_injection_detected")
    }
    if prev_space && ch == '-' {
      return Some("option_smuggling_after_whitespace")
    }
    prev_space = ch == ' '
  }

  let tokens = canon_split_whitespace(input)
  let mut i = 0
  while i < tokens.length() {
    let tok = tokens[i]
    if i > 0 && canon_has_prefix(tok, "-") {
      return Some("option_smuggling_after_whitespace")
    }
    if tok == "--config" ||
      canon_has_prefix(tok, "--config=") ||
      tok == "--exec" ||
      canon_has_prefix(tok, "--exec=") ||
      canon_has_prefix(tok, "-e") ||
      canon_has_prefix(tok, "-c") {
      return Some("dangerous_option_smuggling")
    }
    i = i + 1
  }
  None
}

///|
/// Deterministically sort parameters by key, encode a length-prefixed unambiguous
/// canonical representation, and compute its SHA-256 payload digest.
pub fn canonicalize_call(
  tool_name : String,
  params : Array[ParamEntry],
) -> CanonicalPayload {
  let sorted : Array[ParamEntry] = []
  let mut idx = 0
  while idx < params.length() {
    sorted.push(params[idx])
    idx = idx + 1
  }

  let mut i = 1
  while i < sorted.length() {
    let current = sorted[i]
    let mut j = i - 1
    while j >= 0 && canon_str_compare(sorted[j].key, current.key) > 0 {
      sorted[j + 1] = sorted[j]
      j = j - 1
    }
    sorted[j + 1] = current
    i = i + 1
  }

  let buf = StringBuilder()
  buf.write_string("tool=")
  buf.write_string(tool_name.length().to_string())
  buf.write_char(':')
  buf.write_string(tool_name)
  buf.write_char(';')

  let mut k = 0
  while k < sorted.length() {
    let entry = sorted[k]
    let (type_tag, val_str) = match entry.value {
      Text(s) => ("str", s)
      IntVal(n) => ("int", n.to_string())
      BoolVal(b) => ("bool", if b { "true" } else { "false" })
    }
    buf.write_string(entry.key.length().to_string())
    buf.write_char(':')
    buf.write_string(entry.key)
    buf.write_char('=')
    buf.write_string(type_tag)
    buf.write_char(':')
    buf.write_string(val_str.length().to_string())
    buf.write_char(':')
    buf.write_string(val_str)
    buf.write_char(';')
    k = k + 1
  }

  let canonical_text = buf.to_string()
  let payload_digest = sha256_hex(canonical_text)
  { tool_name, entries: sorted, canonical_text, payload_digest, }
}
