// Copyright 2026 AndrewYGHUB / moonbit-agent-guard contributors
// Licensed under the Apache License, Version 2.0.

///|
/// Standard FIPS 180-4 SHA-256 round constants (first 32 bits of fractional
/// parts of the cube roots of the first 64 primes).
let sha256_k : Array[UInt32] = [
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
  0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
  0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
  0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
  0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
  0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
  0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
  0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
  0xc67178f2U,
]

///|
/// Right-rotate a 32-bit unsigned word by `n` bits (1 <= n <= 31).
fn sha256_rotr(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
/// Encode a MoonBit string into standard UTF-8 byte values represented as UInt.
fn sha256_utf8_bytes(input : String) -> Array[UInt32] {
  let bytes : Array[UInt32] = []
  for ch in input {
    let cp = ch.to_int()
    if cp <= 0x7F {
      bytes.push(cp.reinterpret_as_uint())
    } else if cp <= 0x7FF {
      bytes.push((0xC0 | (cp >> 6)).reinterpret_as_uint())
      bytes.push((0x80 | (cp & 0x3F)).reinterpret_as_uint())
    } else if cp <= 0xFFFF {
      bytes.push((0xE0 | (cp >> 12)).reinterpret_as_uint())
      bytes.push((0x80 | ((cp >> 6) & 0x3F)).reinterpret_as_uint())
      bytes.push((0x80 | (cp & 0x3F)).reinterpret_as_uint())
    } else {
      bytes.push((0xF0 | (cp >> 18)).reinterpret_as_uint())
      bytes.push((0x80 | ((cp >> 12) & 0x3F)).reinterpret_as_uint())
      bytes.push((0x80 | ((cp >> 6) & 0x3F)).reinterpret_as_uint())
      bytes.push((0x80 | (cp & 0x3F)).reinterpret_as_uint())
    }
  }
  bytes
}

///|
/// Convert a 4-bit unsigned nibble (0..15) into its lowercase hexadecimal char.
fn sha256_hex_nibble(nibble : UInt32) -> Char {
  match nibble & 0x0FU {
    0U => '0'
    1U => '1'
    2U => '2'
    3U => '3'
    4U => '4'
    5U => '5'
    6U => '6'
    7U => '7'
    8U => '8'
    9U => '9'
    10U => 'a'
    11U => 'b'
    12U => 'c'
    13U => 'd'
    14U => 'e'
    15U => 'f'
    _ => '0'
  }
}

///|
/// Append a 32-bit unsigned word as 8 lowercase hexadecimal characters.
fn sha256_write_word_hex(buf : StringBuilder, word : UInt32) -> Unit {
  buf.write_char(sha256_hex_nibble(word >> 28))
  buf.write_char(sha256_hex_nibble(word >> 24))
  buf.write_char(sha256_hex_nibble(word >> 20))
  buf.write_char(sha256_hex_nibble(word >> 16))
  buf.write_char(sha256_hex_nibble(word >> 12))
  buf.write_char(sha256_hex_nibble(word >> 8))
  buf.write_char(sha256_hex_nibble(word >> 4))
  buf.write_char(sha256_hex_nibble(word))
}

///|
/// Compute the standard FIPS 180-4 SHA-256 digest of a UTF-8 encoded string,
/// returning a 64-character lowercase hexadecimal string.
pub fn sha256_hex(input : String) -> String {
  let bytes = sha256_utf8_bytes(input)
  let msg_len = bytes.length().reinterpret_as_uint()
  let bit_len_hi = msg_len >> 29
  let bit_len_lo = msg_len << 3

  // FIPS 180-4 message padding: 0x80, zero bytes to 56 mod 64, 64-bit big-endian bit length.
  bytes.push(0x80U)
  while bytes.length() % 64 != 56 {
    bytes.push(0U)
  }
  bytes.push((bit_len_hi >> 24) & 0xFFU)
  bytes.push((bit_len_hi >> 16) & 0xFFU)
  bytes.push((bit_len_hi >> 8) & 0xFFU)
  bytes.push(bit_len_hi & 0xFFU)
  bytes.push((bit_len_lo >> 24) & 0xFFU)
  bytes.push((bit_len_lo >> 16) & 0xFFU)
  bytes.push((bit_len_lo >> 8) & 0xFFU)
  bytes.push(bit_len_lo & 0xFFU)

  // Initial hash state H0..H7.
  let mut h0 = 0x6a09e667U
  let mut h1 = 0xbb67ae85U
  let mut h2 = 0x3c6ef372U
  let mut h3 = 0xa54ff53aU
  let mut h4 = 0x510e527fU
  let mut h5 = 0x9b05688cU
  let mut h6 = 0x1f83d9abU
  let mut h7 = 0x5be0cd19U

  let w : Array[UInt32] = Array::make(64, 0U)
  let mut offset = 0
  while offset < bytes.length() {
    let mut t = 0
    while t < 16 {
      let idx = offset + t * 4
      w[t] = (bytes[idx] << 24) |
        (bytes[idx + 1] << 16) |
        (bytes[idx + 2] << 8) |
        bytes[idx + 3]
      t = t + 1
    }
    while t < 64 {
      let s0 = sha256_rotr(w[t - 15], 7) ^
        sha256_rotr(w[t - 15], 18) ^
        (w[t - 15] >> 3)
      let s1 = sha256_rotr(w[t - 2], 17) ^
        sha256_rotr(w[t - 2], 19) ^
        (w[t - 2] >> 10)
      w[t] = w[t - 16] + s0 + w[t - 7] + s1
      t = t + 1
    }

    let mut a = h0
    let mut b = h1
    let mut c = h2
    let mut d = h3
    let mut e = h4
    let mut f = h5
    let mut g = h6
    let mut h = h7

    let mut round = 0
    while round < 64 {
      let s1 = sha256_rotr(e, 6) ^ sha256_rotr(e, 11) ^ sha256_rotr(e, 25)
      let ch = (e & f) ^ ((e ^ 0xFFFFFFFFU) & g)
      let temp1 = h + s1 + ch + sha256_k[round] + w[round]
      let s0 = sha256_rotr(a, 2) ^ sha256_rotr(a, 13) ^ sha256_rotr(a, 22)
      let maj = (a & b) ^ (a & c) ^ (b & c)
      let temp2 = s0 + maj

      h = g
      g = f
      f = e
      e = d + temp1
      d = c
      c = b
      b = a
      a = temp1 + temp2
      round = round + 1
    }

    h0 = h0 + a
    h1 = h1 + b
    h2 = h2 + c
    h3 = h3 + d
    h4 = h4 + e
    h5 = h5 + f
    h6 = h6 + g
    h7 = h7 + h
    offset = offset + 64
  }

  let out = StringBuilder()
  sha256_write_word_hex(out, h0)
  sha256_write_word_hex(out, h1)
  sha256_write_word_hex(out, h2)
  sha256_write_word_hex(out, h3)
  sha256_write_word_hex(out, h4)
  sha256_write_word_hex(out, h5)
  sha256_write_word_hex(out, h6)
  sha256_write_word_hex(out, h7)
  out.to_string()
}
