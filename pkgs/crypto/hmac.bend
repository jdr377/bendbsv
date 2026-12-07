import Base
import ../primitives/hash.bend as Hash

# ==============================================================================
# HMAC-SHA256 over exact bytes (bsv-plan-hmac)
# Reference: RFC 2104 / RFC 4231. Built on the existing whole-message SHA-256
# (pkgs/primitives/hash.bend). No unary-Nat magnitudes; every index/count is
# a Nat count. No hash byte is converted to a scalar value.
#
# Key normalization (RFC 2104 §2): keys longer than the 64-byte block are
# replaced by their SHA-256 digest; the normalized key is then padded with
# zero bytes to the block size. Inner/outer pads are 0x36 / 0x5c applied
# byte-wise. Inner and outer hashes are computed independently and in the
# documented order (inner first, outer over inner).
#
# The whole-message SHA-256 API is used deliberately: HMAC re-processes the
# 64-byte pad block twice per call anyway, so an incremental state API would
# save only the ipad expansion, at the cost of a second stateful API to
# verify. Evidence: RFC 4231 vectors via the compiled fixture probe.
# ==============================================================================

# Pad a (short) normalized key with zero bytes to the 64-byte block size.
def pad_block(+k: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, k)
  List.append(&2, U32, k, Hash.zeros(Nat.sub(64n, L), Nil{}))

# Normalize the key to exactly 64 bytes.
def key_block.go(long: Bool, +key: +List<U32>) -> +List<U32>:
  match long:
    case True{}:
      pad_block(Hash.sha256(key))
    case False{}:
      pad_block(key)

def key_block(+key: +List<U32>) -> +List<U32>:
  +L = List.length(&2, U32, key)
  key_block.go(Nat.is_lt(64n, L), key)

# Byte-wise XOR of each byte of the block with a single pad byte.
def xor_block(bs: +List<U32>, +pad: U32) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +h <> t:
      U32.xor(h, pad) <> xor_block(t, pad)

# HMAC-SHA256(key, msg) == SHA256((K' xor 0x5c) ++ SHA256((K' xor 0x36) ++ msg))
def hmac_sha256(+key: +List<U32>, +msg: +List<U32>) -> +List<U32>:
  +kb = key_block(key)
  +inner = Hash.sha256(List.append(&2, U32, xor_block(kb, 54), msg))
  Hash.sha256(List.append(&2, U32, xor_block(kb, 92), inner))
