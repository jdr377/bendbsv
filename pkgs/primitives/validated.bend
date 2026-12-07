import Base
import ./bytes.bend as Bytes

# ==============================================================================
# Validated byte boundaries: checked Byte, checked Hash, neutral U256 word
# bead bsv-plan-validated-bytes.
#
# Design (per the bead):
#   * Checked constructors for byte lists (0..255), 32-byte hashes and
#     NEUTRAL 256-bit words. "Neutral" means the word is only 32 bytes of
#     storage: it is not a field element, not a scalar, and no conversion in
#     this module interprets the bits as a number (nothing here calls Nat.pow
#     / Nat.mul on word magnitudes).
#   * Field and scalar wrappers (Fe256, future scalars) remain DISTINCT
#     clients of the neutral representation: they build on these boundaries,
#     but nothing in this module knows they exist.
#   * Validation happens once, at public boundaries (make_*). Existing raw
#     List<U32> helpers in bytes.bend stay byte-for-byte compatible.
#   * All length/shape checks are structural over the list or bounded by a
#     32n/33n count; nothing enumerates numeric domains.
# Reference TS (wire expectations): ReferenceRepos/ts-stack hex.ts.
# ==============================================================================

type Byte is Data:
  Byte{value: U32}

type Hash is Data:
  Hash{bytes: +List<U32>}

# Neutral 256-bit word. `bytes` is the little-endian storage order: index 0
# is the least significant byte (wire txid/satoshi style).
type U256 is Data:
  U256{bytes: +List<U32>}

# --------------------------------------------------------------------------
# Checked Byte
# --------------------------------------------------------------------------

def make_byte_go(ok: Bool, v: U32) -> Maybe<Byte>:
  match ok:
    case True{}:
      Some{Byte{v}}
    case False{}:
      None{}

def make_byte(+v: U32) -> Maybe<Byte>:
  make_byte_go(U32.is_lt(v, 256), v)

def byte_value(b: Byte) -> U32:
  match b:
    case Byte{+v}:
      v

# --------------------------------------------------------------------------
# Shared structural shape checks (counts stay tiny: 32n/33n)
# --------------------------------------------------------------------------

def bytes_ok.go(xs: +List<U32>, valid: Bool) -> Bool:
  match xs valid:
    case _ False{}:
      False{}
    case Nil{} True{}:
      True{}
    case h <> t True{}:
      bytes_ok.go(t, U32.is_lt(h, 256))

def bytes_ok(xs: +List<U32>) -> Bool:
  bytes_ok.go(xs, True{})

# Count directly into a word. A remaining successor at the maximum would
# wrap, so refuse before incrementing.
def nat_to_u32_count(n: Nat, +acc: U32, full: Bool) -> Maybe<U32>:
  match n full:
    case 0n _:
      Some{acc}
    case 1n+_ True{}:
      None{}
    case 1n+p False{}:
      +next = (acc + 1 : U32)
      nat_to_u32_count(p, next, U32.is_eq(next, 4294967295))

def nat_to_u32_checked_go(n: Nat, +acc: U32) -> Maybe<U32>:
  nat_to_u32_count(n, acc, U32.is_eq(acc, 4294967295))

def nat_to_u32_checked(n: Nat) -> Maybe<U32>:
  nat_to_u32_checked_go(n, 0)

def count_at_least(n: Nat, +xs: +List<U32>) -> Bool:
  match n:
    case 0n:
      True{}
    case 1n+p:
      match xs:
        case Nil{}:
          False{}
        case _ <> t:
          count_at_least(p, t)

def drop_n(n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case _ <> t:
          drop_n(p, t)

def rest_is_nil(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _:
      False{}

def exactly_32(+xs: +List<U32>) -> Bool:
  count_at_least(32n, xs) && rest_is_nil(drop_n(32n, xs))

# --------------------------------------------------------------------------
# Checked 32-byte Hash (byte lists validated once at this boundary)
# --------------------------------------------------------------------------

def valid_hash(+xs: +List<U32>, ok: Bool) -> Maybe<Hash>:
  match ok:
    case True{}:
      Some{Hash{xs}}
    case False{}:
      None{}

def make_hash(+xs: +List<U32>) -> Maybe<Hash>:
  valid_hash(xs, exactly_32(xs) && bytes_ok(xs))

def hash_bytes(h: Hash) -> +List<U32>:
  match h:
    case Hash{+bytes}:
      bytes

# --------------------------------------------------------------------------
# Neutral checked 256-bit word (LE storage; BE via explicit reversal)
# --------------------------------------------------------------------------

def valid_u256(+xs: +List<U32>, ok: Bool) -> Maybe<U256>:
  match ok:
    case True{}:
      Some{U256{xs}}
    case False{}:
      None{}

def make_u256(+xs: +List<U32>) -> Maybe<U256>:
  valid_u256(xs, exactly_32(xs) && bytes_ok(xs))

def word_from_be_go(w: Maybe<U256>) -> Maybe<U256>:
  match w:
    case Some{w}:
      match w:
        case U256{+le}:
          Some{U256{Bytes.reverse(le)}}
    case None{}:
      None{}

# Parse big-endian bytes (most significant first) into the LE-storage word.
def word_from_be(xs: +List<U32>) -> Maybe<U256>:
  word_from_be_go(make_u256(xs))

# Parse little-endian bytes (least significant first) into the word.
def word_from_le(xs: +List<U32>) -> Maybe<U256>:
  make_u256(xs)

# Little-endian (storage-order) view.
def word_le_bytes(w: U256) -> +List<U32>:
  match w:
    case U256{+bytes}:
      bytes

# Big-endian wire view.
def word_be_bytes(w: U256) -> +List<U32>:
  match w:
    case U256{+bytes}:
      Bytes.reverse(bytes)

# --------------------------------------------------------------------------
# Roundtrip probes through the public boundaries (for the closed laws)
# --------------------------------------------------------------------------

def be_of_le_go(w: Maybe<U256>) -> Maybe<+List<U32>>:
  match w:
    case Some{w}:
      Some{word_be_bytes(w)}
    case None{}:
      None{}

def le_of_be_go(w: Maybe<U256>) -> Maybe<+List<U32>>:
  match w:
    case Some{w}:
      Some{word_le_bytes(w)}
    case None{}:
      None{}

def be_of_le(xs: +List<U32>) -> Maybe<+List<U32>>:
  be_of_le_go(word_from_le(xs))

def le_of_be(xs: +List<U32>) -> Maybe<+List<U32>>:
  le_of_be_go(word_from_be(xs))
