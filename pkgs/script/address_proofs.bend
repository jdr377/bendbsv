import Base
import ./address.bend as Address
import ./templates.bend as Templates
import ../crypto/hd.bend as Hd
import ../protocols/hd.bend as Profile

# Local structural proof helpers for BRC-16 Base58Check addresses
# (bsv-av1e.30). These prove the byte-layout components the address codec
# is built from; the quantified encode/decode and script round-trips are
# proposed as LAWS.bend laws in
# conformance/core-wave-6/D/proposed_laws.bend (integrator-owned) and are
# exercised at full width by the compiled fixtures there.

# HD's digit encoder ignores a leading zero byte: radix_step into the
# empty accumulator with carry 0 is the identity. The address encoder
# layers one '1' per leading zero byte on top of exactly this fact.
def encode_digits_leading_zero(+bs: +List<U32>) ->
  {Hd.base58_encode_digits(Con{0, bs}, Nil{}) == Hd.base58_encode_digits(bs, Nil{}) : String}:
  {==}

def ones_string_succ(n: Nat) ->
  {Address.ones_string(1n+n) == SCon{Chr{49}, Address.ones_string(n)} : String}:
  {==}

def zero_bytes_succ(n: Nat) ->
  {Address.zero_bytes(1n+n) == Con{0, Address.zero_bytes(n)} : +List<U32>}:
  {==}

# The checked payload body is version byte followed by the 20 hash bytes,
# for every 20-byte hash split into its bytes (checksum is appended after
# this prefix and is unreachable from the first 21 positions).
def payload_body_slice(+v: U32, +h0: U32, +h1: U32, +h2: U32, +h3: U32, +h4: U32, +h5: U32, +h6: U32, +h7: U32, +h8: U32, +h9: U32, +h10: U32, +h11: U32, +h12: U32, +h13: U32, +h14: U32, +h15: U32, +h16: U32, +h17: U32, +h18: U32, +h19: U32) ->
  {Profile.take_first(Profile.drop_first(Address.append2([v], [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19]), 1n), 20n) == [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19] : +List<U32>}:
  {==}

def payload_version_byte(+v: U32, +h0: U32, +h1: U32, +h2: U32, +h3: U32, +h4: U32, +h5: U32, +h6: U32, +h7: U32, +h8: U32, +h9: U32, +h10: U32, +h11: U32, +h12: U32, +h13: U32, +h14: U32, +h15: U32, +h16: U32, +h17: U32, +h18: U32, +h19: U32) ->
  {Profile.take_first(Address.append2([v], [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19]), 1n) == [v] : +List<U32>}:
  {==}

# The canonical P2PKH lock bytes carry the hash verbatim at offset 3.
def lock_hash_slice(+h0: U32, +h1: U32, +h2: U32, +h3: U32, +h4: U32, +h5: U32, +h6: U32, +h7: U32, +h8: U32, +h9: U32, +h10: U32, +h11: U32, +h12: U32, +h13: U32, +h14: U32, +h15: U32, +h16: U32, +h17: U32, +h18: U32, +h19: U32) ->
  {Profile.take_first(Profile.drop_first(Templates.p2pkh_lock_bytes(Templates.P2pkhLock{Templates.Hash160{[h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19]}}), 3n), 20n) == [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19] : +List<U32>}:
  {==}
