import Base
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ./spv.bend as Spv

# ==============================================================================
# Pure PoW Header-Chain, Cumulative Work & Competing-Fork Reorg Engine
# (bsv-net-header-chain)
#
# Normative sources (AGENTS.md §3.1):
#   * BRC-9 (ReferenceRepos/BRCs/transactions/0009.md, steps 2–3): add unknown
#     headers to the header chain and ensure SPV proofs link to the chain with
#     the most proof-of-work.
#   * BRC-67 (ReferenceRepos/BRCs/transactions/0067.md): SPV inclusion against
#     validated block headers.
#   * Bitcoin consensus PoW/chainwork math (supporting mathematics):
#       - 80-byte header linkage (`prev_block == hash256(parent)`),
#       - compact `nBits` target expansion and `header_id <= target` (reusing
#         `Spv.compact_target` and `Spv.pow_header_id`),
#       - exact 256-bit block work `GetBlockProof = floor((~target) / (target + 1)) + 1`,
#       - strict most-work fork choice (`candidate_work > current_work` triggers
#         reorg to shared common ancestor; equal or lesser work keeps current).
#
# Pure library guarantees:
#   * Zero IO, zero peer/network/clock assumptions.
#   * Fixed-width binary arithmetic only (`U32`, `U64`, 4x`U64` `U256`).
#     Unary `Nat` is used solely as a 32-step bit-iteration counter in binary
#     division, never for heights, targets, work, or hashes.
# ==============================================================================

# ------------------------------------------------------------------------------
# Exact 256-bit unsigned integer (four little-endian U64 limbs: w0 = bits 0..63)
# ------------------------------------------------------------------------------

type U256 is Data:
  U256{w0: U64.U64, w1: U64.U64, w2: U64.U64, w3: U64.U64}

type HeaderChainError is Data:
  InvalidTip{}
  InvalidHeight{}
  WorkOverflow{}
  WorkUnderflow{}
  EmptyHeaders{}
  SpvError{error: Spv.SpvError}

type ChainTip is Data:
  ChainTip{height: U64.U64, header_id: +List<U32>, cumulative_work: U256}

type BatchResult is Data:
  BatchExtended{tip: ChainTip, added_count: U64.U64, batch_work: U256}

type StepOk is Data:
  StepOk{tip: ChainTip, work: U256}

type Split8 is Data:
  Split8{chunk: +List<U32>, rest: +List<U32>}

type ForkDecision is Data:
  KeepCurrent{current_tip: ChainTip, candidate_tip: ChainTip}
  ReorgTo{common_ancestor_height: U64.U64, detached_count: U64.U64, new_tip: ChainTip}

# LOCAL POLICY (not a BRC-67 requirement): caller-selected minimum
# confirmations compared against a SUPPLIED, already-established tip.
# No universal confirmation count is inferred from BRC-67. The verdict
# attests nothing about canonical membership or chain trust: callers must
# establish membership/height ordering first (same-root/anchor checks in
# the spv/header lanes, linkage extension from an established ancestor,
# or an adopted most-work fork decision) before trusting it. Never apply
# it to a detached candidate/fork tip as if that tip were canonical.
type ConfirmationVerdict is Data:
  Confirmed{depth: U64.U64}
  InsufficientConfirmations{depth: U64.U64, required: U64.U64}
  FutureHeight{subject_height: U64.U64, tip_height: U64.U64}

# ------------------------------------------------------------------------------
# U256 constructors, comparisons, bitwise, checked add/sub
# ------------------------------------------------------------------------------

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def u64_one() -> U64.U64:
  U64.U64{1, 0}

def u256_zero() -> U256:
  U256{u64_zero(), u64_zero(), u64_zero(), u64_zero()}

def u256_one() -> U256:
  U256{u64_one(), u64_zero(), u64_zero(), u64_zero()}

def is_zero_u256(x: U256) -> Bool:
  match x:
    case U256{w0, w1, w2, w3}:
      U64.is_zero(w0) && U64.is_zero(w1) && U64.is_zero(w2) && U64.is_zero(w3)

def is_nonzero_u256(x: U256) -> Bool:
  Bool.not(is_zero_u256(x))

def cmp_chain(hi: Cmp, lo: Cmp) -> Cmp:
  match hi:
    case EQ{}:
      lo
    case c:
      c

def cmp_u256(a: U256, b: U256) -> Cmp:
  match a b:
    case U256{a0, a1, a2, a3} U256{b0, b1, b2, b3}:
      cmp_chain(U64.cmp_u64(a3, b3),
        cmp_chain(U64.cmp_u64(a2, b2),
          cmp_chain(U64.cmp_u64(a1, b1), U64.cmp_u64(a0, b0))))

def cmp_is_eq(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def cmp_is_gt(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def cmp_is_ge(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

def eq_u256(a: U256, b: U256) -> Bool:
  cmp_is_eq(cmp_u256(a, b))

def gt_u256(a: U256, b: U256) -> Bool:
  cmp_is_gt(cmp_u256(a, b))

def ge_u256(a: U256, b: U256) -> Bool:
  cmp_is_ge(cmp_u256(a, b))

def not_u64(x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{lo, hi}:
      U64.U64{U32.xor(lo, 4294967295), U32.xor(hi, 4294967295)}

def not_u256(x: U256) -> U256:
  match x:
    case U256{w0, w1, w2, w3}:
      U256{not_u64(w0), not_u64(w1), not_u64(w2), not_u64(w3)}

def u64_adc.cin2(ov1: Bool, p2: (U64.U64 & Bool)) -> (U64.U64 & Bool):
  match p2:
    case (s2, ov2):
      (s2, (ov1 || ov2 : Bool))

def u64_adc.cin(s1: U64.U64, ov1: Bool, c: Bool) -> (U64.U64 & Bool):
  match c:
    case False{}:
      (s1, ov1)
    case True{}:
      u64_adc.cin2(ov1, U64.add_with_flags(s1, u64_one()))

def u64_adc.go(p1: (U64.U64 & Bool), c: Bool) -> (U64.U64 & Bool):
  match p1:
    case (s1, ov1):
      u64_adc.cin(s1, ov1, c)

def u64_adc(a: U64.U64, b: U64.U64, c: Bool) -> (U64.U64 & Bool):
  u64_adc.go(U64.add_with_flags(a, b), c)

def add_u256.w3(s0: U64.U64, s1: U64.U64, s2: U64.U64, p3: (U64.U64 & Bool)) -> (U256 & Bool):
  match p3:
    case (s3, c3):
      (U256{s0, s1, s2, s3}, c3)

def add_u256.w2(s0: U64.U64, s1: U64.U64, a3: U64.U64, b3: U64.U64, p2: (U64.U64 & Bool)) -> (U256 & Bool):
  match p2:
    case (s2, c2):
      add_u256.w3(s0, s1, s2, u64_adc(a3, b3, c2))

def add_u256.w1(s0: U64.U64, a2: U64.U64, a3: U64.U64, b2: U64.U64, b3: U64.U64, p1: (U64.U64 & Bool)) -> (U256 & Bool):
  match p1:
    case (s1, c1):
      add_u256.w2(s0, s1, a3, b3, u64_adc(a2, b2, c1))

def add_u256.w0(a1: U64.U64, a2: U64.U64, a3: U64.U64, b1: U64.U64, b2: U64.U64, b3: U64.U64, p0: (U64.U64 & Bool)) -> (U256 & Bool):
  match p0:
    case (s0, c0):
      add_u256.w1(s0, a2, a3, b2, b3, u64_adc(a1, b1, c0))

def add_u256_with_flags(a: U256, b: U256) -> (U256 & Bool):
  match a b:
    case U256{a0, a1, a2, a3} U256{b0, b1, b2, b3}:
      add_u256.w0(a1, a2, a3, b1, b2, b3, U64.add_with_flags(a0, b0))

def add_u256.finish(p: (U256 & Bool)) -> Result<&2, &2, HeaderChainError, U256>:
  match p:
    case (s, carry):
      match carry:
        case True{}:
          Fail{WorkOverflow{}}
        case False{}:
          Done{s}

def add_u256(a: U256, b: U256) -> Result<&2, &2, HeaderChainError, U256>:
  add_u256.finish(add_u256_with_flags(a, b))

def u64_sbb.bin2(b1: Bool, p2: (U64.U64 & Bool)) -> (U64.U64 & Bool):
  match p2:
    case (d2, b2):
      (d2, (b1 || b2 : Bool))

def u64_sbb.bin(d1: U64.U64, b1: Bool, bor: Bool) -> (U64.U64 & Bool):
  match bor:
    case False{}:
      (d1, b1)
    case True{}:
      u64_sbb.bin2(b1, U64.sub_with_flags(d1, u64_one()))

def u64_sbb.go(p1: (U64.U64 & Bool), bor: Bool) -> (U64.U64 & Bool):
  match p1:
    case (d1, b1):
      u64_sbb.bin(d1, b1, bor)

def u64_sbb(a: U64.U64, b: U64.U64, bor: Bool) -> (U64.U64 & Bool):
  u64_sbb.go(U64.sub_with_flags(a, b), bor)

def sub_u256.w3(d0: U64.U64, d1: U64.U64, d2: U64.U64, p3: (U64.U64 & Bool)) -> (U256 & Bool):
  match p3:
    case (d3, r3):
      (U256{d0, d1, d2, d3}, r3)

def sub_u256.w2(d0: U64.U64, d1: U64.U64, a3: U64.U64, b3: U64.U64, p2: (U64.U64 & Bool)) -> (U256 & Bool):
  match p2:
    case (d2, r2):
      sub_u256.w3(d0, d1, d2, u64_sbb(a3, b3, r2))

def sub_u256.w1(d0: U64.U64, a2: U64.U64, a3: U64.U64, b2: U64.U64, b3: U64.U64, p1: (U64.U64 & Bool)) -> (U256 & Bool):
  match p1:
    case (d1, r1):
      sub_u256.w2(d0, d1, a3, b3, u64_sbb(a2, b2, r1))

def sub_u256.w0(a1: U64.U64, a2: U64.U64, a3: U64.U64, b1: U64.U64, b2: U64.U64, b3: U64.U64, p0: (U64.U64 & Bool)) -> (U256 & Bool):
  match p0:
    case (d0, r0):
      sub_u256.w1(d0, a2, a3, b2, b3, u64_sbb(a1, b1, r0))

def sub_u256_with_flags(a: U256, b: U256) -> (U256 & Bool):
  match a b:
    case U256{a0, a1, a2, a3} U256{b0, b1, b2, b3}:
      sub_u256.w0(a1, a2, a3, b1, b2, b3, U64.sub_with_flags(a0, b0))

def sub_u256.finish(p: (U256 & Bool)) -> Result<&2, &2, HeaderChainError, U256>:
  match p:
    case (d, bor):
      match bor:
        case True{}:
          Fail{WorkUnderflow{}}
        case False{}:
          Done{d}

def sub_u256(a: U256, b: U256) -> Result<&2, &2, HeaderChainError, U256>:
  sub_u256.finish(sub_u256_with_flags(a, b))

def fst_u256(p: (U256 & Bool)) -> U256:
  match p:
    case (v, _):
      v

# ------------------------------------------------------------------------------
# U256 32-byte little-endian & big-endian codecs (exact bijection on 32 bytes)
# ------------------------------------------------------------------------------

def u256_to_le_bytes(x: U256) -> +List<U32>:
  match x:
    case U256{w0, w1, w2, w3}:
      List.append(&2, U32, U64.to_le_bytes(w0),
        List.append(&2, U32, U64.to_le_bytes(w1),
          List.append(&2, U32, U64.to_le_bytes(w2), U64.to_le_bytes(w3))))

def u256_to_be_bytes(x: U256) -> +List<U32>:
  match x:
    case U256{w0, w1, w2, w3}:
      List.append(&2, U32, U64.to_be_bytes(w3),
        List.append(&2, U32, U64.to_be_bytes(w2),
          List.append(&2, U32, U64.to_be_bytes(w1), U64.to_be_bytes(w0))))

def split8(xs: +List<U32>) -> Maybe<Split8>:
  match xs:
    case Con{b0, Con{b1, Con{b2, Con{b3, Con{b4, Con{b5, Con{b6, Con{b7, rest}}}}}}}}:
      Some{Split8{[b0, b1, b2, b3, b4, b5, b6, b7], rest}}
    case _:
      None{}

def u256_from_le_bytes.w3(w0: U64.U64, w1: U64.U64, w2: U64.U64, m3: Maybe<U64.U64>) -> Maybe<U256>:
  match m3:
    case None{}:
      None{}
    case Some{w3}:
      Some{U256{w0, w1, w2, w3}}

def u256_from_le_bytes.w2(w0: U64.U64, w1: U64.U64, m2: Maybe<U64.U64>, r3: +List<U32>) -> Maybe<U256>:
  match m2:
    case None{}:
      None{}
    case Some{w2}:
      u256_from_le_bytes.w3(w0, w1, w2, U64.from_le_bytes(r3))

def u256_from_le_bytes.s2(w0: U64.U64, w1: U64.U64, s: Maybe<Split8>) -> Maybe<U256>:
  match s:
    case None{}:
      None{}
    case Some{Split8{c2, r3}}:
      u256_from_le_bytes.w2(w0, w1, U64.from_le_bytes(c2), r3)

def u256_from_le_bytes.w1(w0: U64.U64, m1: Maybe<U64.U64>, r2: +List<U32>) -> Maybe<U256>:
  match m1:
    case None{}:
      None{}
    case Some{w1}:
      u256_from_le_bytes.s2(w0, w1, split8(r2))

def u256_from_le_bytes.s1(w0: U64.U64, s: Maybe<Split8>) -> Maybe<U256>:
  match s:
    case None{}:
      None{}
    case Some{Split8{c1, r2}}:
      u256_from_le_bytes.w1(w0, U64.from_le_bytes(c1), r2)

def u256_from_le_bytes.w0(m0: Maybe<U64.U64>, r1: +List<U32>) -> Maybe<U256>:
  match m0:
    case None{}:
      None{}
    case Some{w0}:
      u256_from_le_bytes.s1(w0, split8(r1))

def u256_from_le_bytes.s0(s: Maybe<Split8>) -> Maybe<U256>:
  match s:
    case None{}:
      None{}
    case Some{Split8{c0, r1}}:
      u256_from_le_bytes.w0(U64.from_le_bytes(c0), r1)

def u256_from_le_bytes(bs: +List<U32>) -> Maybe<U256>:
  u256_from_le_bytes.s0(split8(bs))

def u256_from_be_bytes.w0(w3: U64.U64, w2: U64.U64, w1: U64.U64, m0: Maybe<U64.U64>) -> Maybe<U256>:
  match m0:
    case None{}:
      None{}
    case Some{w0}:
      Some{U256{w0, w1, w2, w3}}

def u256_from_be_bytes.w1(w3: U64.U64, w2: U64.U64, m1: Maybe<U64.U64>, r0: +List<U32>) -> Maybe<U256>:
  match m1:
    case None{}:
      None{}
    case Some{w1}:
      u256_from_be_bytes.w0(w3, w2, w1, U64.from_be_bytes(r0))

def u256_from_be_bytes.s2(w3: U64.U64, w2: U64.U64, s: Maybe<Split8>) -> Maybe<U256>:
  match s:
    case None{}:
      None{}
    case Some{Split8{c1, r0}}:
      u256_from_be_bytes.w1(w3, w2, U64.from_be_bytes(c1), r0)

def u256_from_be_bytes.w2(w3: U64.U64, m2: Maybe<U64.U64>, r1: +List<U32>) -> Maybe<U256>:
  match m2:
    case None{}:
      None{}
    case Some{w2}:
      u256_from_be_bytes.s2(w3, w2, split8(r1))

def u256_from_be_bytes.s1(w3: U64.U64, s: Maybe<Split8>) -> Maybe<U256>:
  match s:
    case None{}:
      None{}
    case Some{Split8{c2, r1}}:
      u256_from_be_bytes.w2(w3, U64.from_be_bytes(c2), r1)

def u256_from_be_bytes.w3(m3: Maybe<U64.U64>, r2: +List<U32>) -> Maybe<U256>:
  match m3:
    case None{}:
      None{}
    case Some{w3}:
      u256_from_be_bytes.s1(w3, split8(r2))

def u256_from_be_bytes.s0(s: Maybe<Split8>) -> Maybe<U256>:
  match s:
    case None{}:
      None{}
    case Some{Split8{c3, r2}}:
      u256_from_be_bytes.w3(U64.from_be_bytes(c3), r2)

def u256_from_be_bytes(bs: +List<U32>) -> Maybe<U256>:
  u256_from_be_bytes.s0(split8(bs))

# ------------------------------------------------------------------------------
# Exact 256-bit restoring binary division (for Bitcoin GetBlockProof)
# ------------------------------------------------------------------------------

def shl1_u32(+w: U32, cin: U32) -> (U32 & U32):
  (U32.or(U32.shln(w, 1n), cin), U32.shrn(w, 31n))

def shl1_u64.hi(lo1: U32, p1: (U32 & U32)) -> (U64.U64 & U32):
  match p1:
    case (hi1, c1):
      (U64.U64{lo1, hi1}, c1)

def shl1_u64.lo(hi: U32, p0: (U32 & U32)) -> (U64.U64 & U32):
  match p0:
    case (lo1, c0):
      shl1_u64.hi(lo1, shl1_u32(hi, c0))

def shl1_u64(x: U64.U64, cin: U32) -> (U64.U64 & U32):
  match x:
    case U64.U64{lo, hi}:
      shl1_u64.lo(hi, shl1_u32(lo, cin))

def shl1_u256.w3(r0: U64.U64, r1: U64.U64, r2: U64.U64, p3: (U64.U64 & U32)) -> (U256 & Bool):
  match p3:
    case (r3, c3):
      (U256{r0, r1, r2, r3}, U32.is_eq(c3, 1))

def shl1_u256.w2(r0: U64.U64, r1: U64.U64, w3: U64.U64, p2: (U64.U64 & U32)) -> (U256 & Bool):
  match p2:
    case (r2, c2):
      shl1_u256.w3(r0, r1, r2, shl1_u64(w3, c2))

def shl1_u256.w1(r0: U64.U64, w2: U64.U64, w3: U64.U64, p1: (U64.U64 & U32)) -> (U256 & Bool):
  match p1:
    case (r1, c1):
      shl1_u256.w2(r0, r1, w3, shl1_u64(w2, c1))

def shl1_u256.w0(w1: U64.U64, w2: U64.U64, w3: U64.U64, p0: (U64.U64 & U32)) -> (U256 & Bool):
  match p0:
    case (r0, c0):
      shl1_u256.w1(r0, w2, w3, shl1_u64(w1, c0))

def shl1_u256(x: U256, cin: U32) -> (U256 & Bool):
  match x:
    case U256{w0, w1, w2, w3}:
      shl1_u256.w0(w1, w2, w3, shl1_u64(w0, cin))

type DivState is Data:
  DivState{q: U256, rem: U256}

def div_step.decide(+rem1: U256, +den: U256, q: U256, ge: Bool) -> DivState:
  match ge:
    case True{}:
      DivState{fst_u256(shl1_u256(q, 1)), fst_u256(sub_u256_with_flags(rem1, den))}
    case False{}:
      DivState{fst_u256(shl1_u256(q, 0)), rem1}

def div_step.shifted(q: U256, +den: U256, shifted: (U256 & Bool)) -> DivState:
  match shifted:
    case (+rem1, rem_carry):
      div_step.decide(rem1, den, q, (rem_carry || ge_u256(rem1, den) : Bool))

def div_step(st: DivState, bit: U32, +den: U256) -> DivState:
  match st:
    case DivState{q, rem}:
      div_step.shifted(q, den, shl1_u256(rem, bit))

# Shift 32 bits out of one U32 limb (MSB first). `steps` is a fixed 32n bit count.
def div_word(steps: Nat, +word: U32, st: DivState, +den: U256) -> DivState:
  match steps:
    case 0n:
      st
    case 1n+k:
      div_word(k, U32.shln(word, 1n), div_step(st, U32.shrn(word, 31n), den), den)

def div_u64(x: U64.U64, st: DivState, +den: U256) -> DivState:
  match x:
    case U64.U64{lo, hi}:
      st1 = div_word(32n, hi, st, den)
      div_word(32n, lo, st1, den)

def div_u256.extract(st: DivState) -> U256:
  match st:
    case DivState{q, _}:
      q

def div_u256(num: U256, +den: U256) -> U256:
  match num:
    case U256{w0, w1, w2, w3}:
      s1 = div_u64(w3, DivState{u256_zero(), u256_zero()}, den)
      s2 = div_u64(w2, s1, den)
      s3 = div_u64(w1, s2, den)
      div_u256.extract(div_u64(w0, s3, den))

# ------------------------------------------------------------------------------
# Bitcoin Consensus GetBlockProof: floor((~target) / (target + 1)) + 1
# ------------------------------------------------------------------------------

def block_work.div_add(target: U256, rden: Result<&2, &2, HeaderChainError, U256>) -> Result<&2, &2, HeaderChainError, U256>:
  match rden:
    case Fail{_}:
      # Valid compact targets satisfy target <= 0xff * 2^248 < 2^256 - 1;
      # fail closed if a non-compact target ever reaches this helper.
      Fail{SpvError{Spv.InsufficientWork{}}}
    case Done{den}:
      add_u256(div_u256(not_u256(target), den), u256_one())

def block_work.from_target(+target: U256) -> Result<&2, &2, HeaderChainError, U256>:
  block_work.div_add(target, add_u256(target, u256_one()))

def block_work.decoded(m: Maybe<U256>) -> Result<&2, &2, HeaderChainError, U256>:
  match m:
    case None{}:
      Fail{SpvError{Spv.InsufficientWork{}}}
    case Some{target}:
      block_work.from_target(target)

def block_work.target(mt: Maybe<+List<U32>>) -> Result<&2, &2, HeaderChainError, U256>:
  match mt:
    case None{}:
      Fail{SpvError{Spv.InsufficientWork{}}}
    case Some{bs}:
      block_work.decoded(u256_from_le_bytes(bs))

def block_work(bits: U32) -> Result<&2, &2, HeaderChainError, U256>:
  block_work.target(Spv.compact_target(bits))

# ------------------------------------------------------------------------------
# Tip construction, genesis anchor, and incremental PoW header-chain extension
# ------------------------------------------------------------------------------

def valid_tip_id(+header_id: +List<U32>) -> Bool:
  Validated.exactly_32(header_id) && Validated.bytes_ok(header_id)

def valid_tip(tip: ChainTip) -> Bool:
  match tip:
    case ChainTip{_, header_id, _}:
      valid_tip_id(header_id)

# Bitcoin SV mainnet genesis block work: bits = 0x1d00ffff -> 0x100010001
def genesis_work() -> U256:
  U256{U64.U64{65537, 1}, u64_zero(), u64_zero(), u64_zero()}

def genesis_tip() -> ChainTip:
  ChainTip{u64_zero(), Spv.header_id(Spv.mainnet_genesis_header()), genesis_work()}

def inc_height.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, HeaderChainError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{InvalidHeight{}}
    case Done{h1}:
      Done{h1}

def inc_height(h: U64.U64) -> Result<&2, &2, HeaderChainError, U64.U64>:
  inc_height.go(U64.add(h, u64_one()))

def tip_from_header.total(height: U64.U64, id: +List<U32>, r: Result<&2, &2, HeaderChainError, U256>) -> Result<&2, &2, HeaderChainError, ChainTip>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{total}:
      Done{ChainTip{height, id, total}}

def tip_from_header.add_work(height: U64.U64, id: +List<U32>, prior_work: U256, r: Result<&2, &2, HeaderChainError, U256>) -> Result<&2, &2, HeaderChainError, ChainTip>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{w}:
      tip_from_header.total(height, id, add_u256(prior_work, w))

def tip_from_header.pow(height: U64.U64, bits: U32, prior_work: U256, r: Result<&2, &2, Spv.SpvError, +List<U32>>) -> Result<&2, &2, HeaderChainError, ChainTip>:
  match r:
    case Fail{e}:
      Fail{SpvError{e}}
    case Done{id}:
      tip_from_header.add_work(height, id, prior_work, block_work(bits))

def tip_from_header(height: U64.U64, +h: Spv.BlockHeader, prior_work: U256) -> Result<&2, &2, HeaderChainError, ChainTip>:
  match h:
    case Spv.BlockHeader{_, _, _, _, bits, _}:
      tip_from_header.pow(height, bits, prior_work, Spv.pow_header_id(h))

def extend_step.total(new_height: U64.U64, new_id: +List<U32>, w: U256, r: Result<&2, &2, HeaderChainError, U256>) -> Result<&2, &2, HeaderChainError, StepOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{total}:
      Done{StepOk{ChainTip{new_height, new_id, total}, w}}

def extend_step.finish(new_height: U64.U64, new_id: +List<U32>, cur_work: U256, +w: U256) -> Result<&2, &2, HeaderChainError, StepOk>:
  extend_step.total(new_height, new_id, w, add_u256(cur_work, w))

def extend_step.work(new_height: U64.U64, new_id: +List<U32>, cur_work: U256, r: Result<&2, &2, HeaderChainError, U256>) -> Result<&2, &2, HeaderChainError, StepOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{w}:
      extend_step.finish(new_height, new_id, cur_work, w)

def extend_step.height(new_id: +List<U32>, cur_work: U256, bits: U32, r: Result<&2, &2, HeaderChainError, U64.U64>) -> Result<&2, &2, HeaderChainError, StepOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{new_height}:
      extend_step.work(new_height, new_id, cur_work, block_work(bits))

def extend_step.pow(cur_height: U64.U64, cur_work: U256, bits: U32, r: Result<&2, &2, Spv.SpvError, +List<U32>>) -> Result<&2, &2, HeaderChainError, StepOk>:
  match r:
    case Fail{e}:
      Fail{SpvError{e}}
    case Done{new_id}:
      extend_step.height(new_id, cur_work, bits, inc_height(cur_height))

def extend_step.linked(cur_height: U64.U64, cur_work: U256, +h: Spv.BlockHeader, bits: U32, ok: Bool) -> Result<&2, &2, HeaderChainError, StepOk>:
  match ok:
    case False{}:
      Fail{SpvError{Spv.BrokenLink{}}}
    case True{}:
      extend_step.pow(cur_height, cur_work, bits, Spv.pow_header_id(h))

def extend_step_trusted(tip: ChainTip, +h: Spv.BlockHeader) -> Result<&2, &2, HeaderChainError, StepOk>:
  match tip:
    case ChainTip{cur_height, cur_id, cur_work}:
      match h:
        case Spv.BlockHeader{_, prev, _, _, bits, _}:
          extend_step.linked(cur_height, cur_work, h, bits, Spv.hash_eq(prev, cur_id, True{}))

def extend_tip_one.unpack(r: Result<&2, &2, HeaderChainError, StepOk>) -> Result<&2, &2, HeaderChainError, ChainTip>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{StepOk{next_tip, _}}:
      Done{next_tip}

def extend_tip_one.check(tip: ChainTip, h: Spv.BlockHeader, ok: Bool) -> Result<&2, &2, HeaderChainError, ChainTip>:
  match ok:
    case False{}:
      Fail{InvalidTip{}}
    case True{}:
      extend_tip_one.unpack(extend_step_trusted(tip, h))

def extend_tip_one(+tip: ChainTip, h: Spv.BlockHeader) -> Result<&2, &2, HeaderChainError, ChainTip>:
  extend_tip_one.check(tip, h, valid_tip(tip))

def extend_batch_step.acc(next_tip: ChainTip, count1: U64.U64, r: Result<&2, &2, HeaderChainError, U256>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{acc1}:
      Done{BatchExtended{next_tip, count1, acc1}}

def extend_batch_step.cnt(next_tip: ChainTip, acc_work: U256, w: U256, r: Result<&2, &2, HeaderChainError, U64.U64>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{count1}:
      extend_batch_step.acc(next_tip, count1, add_u256(acc_work, w))

def extend_batch_step.unpack(count: U64.U64, acc_work: U256, r: Result<&2, &2, HeaderChainError, StepOk>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{StepOk{next_tip, w}}:
      extend_batch_step.cnt(next_tip, acc_work, w, inc_height(count))

def extend_batch_step(tip: ChainTip, count: U64.U64, acc_work: U256, h: Spv.BlockHeader) -> Result<&2, &2, HeaderChainError, BatchResult>:
  extend_batch_step.unpack(count, acc_work, extend_step_trusted(tip, h))

def extend_many.go(headers: +List<Spv.BlockHeader>, acc: Result<&2, &2, HeaderChainError, BatchResult>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match headers acc:
    case _ Fail{e}:
      Fail{e}
    case Nil{} Done{res}:
      Done{res}
    case Con{h, rest} Done{BatchExtended{tip, count, acc_work}}:
      extend_many.go(rest, extend_batch_step(tip, count, acc_work, h))

def extend_many_from(tip: ChainTip, headers: +List<Spv.BlockHeader>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  extend_many.go(headers, Done{BatchExtended{tip, u64_zero(), u256_zero()}})

def extend_tip.nonempty(tip: ChainTip, headers: +List<Spv.BlockHeader>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match headers:
    case Nil{}:
      Fail{EmptyHeaders{}}
    case Con{h, rest}:
      extend_many.go(rest, extend_batch_step(tip, u64_zero(), u256_zero(), h))

def extend_tip.check(tip: ChainTip, headers: +List<Spv.BlockHeader>, ok: Bool) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match ok:
    case False{}:
      Fail{InvalidTip{}}
    case True{}:
      extend_tip.nonempty(tip, headers)

def extend_tip(+tip: ChainTip, headers: +List<Spv.BlockHeader>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  extend_tip.check(tip, headers, valid_tip(tip))

# Parse a list of raw 80-byte headers in order (tail-recursive, stack-safe).
def parse_headers.one(acc: +List<Spv.BlockHeader>, r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>) -> Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>:
  match r:
    case Fail{e}:
      Fail{SpvError{e}}
    case Done{h}:
      Done{Con{h, acc}}

def parse_headers.go(raw_headers: +List<+List<U32>>, acc: Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>) -> Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>:
  match raw_headers acc:
    case _ Fail{e}:
      Fail{e}
    case Nil{} Done{rev}:
      Done{List.reverse(&2, Spv.BlockHeader, rev)}
    case Con{bs, rest} Done{rev}:
      parse_headers.go(rest, parse_headers.one(rev, Spv.parse_header(bs)))

def parse_headers(raw_headers: +List<+List<U32>>) -> Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>:
  parse_headers.go(raw_headers, Done{Nil{}})

def extend_tip_raw.go(tip: ChainTip, r: Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{hs}:
      extend_tip(tip, hs)

def extend_tip_raw(tip: ChainTip, raw_headers: +List<+List<U32>>) -> Result<&2, &2, HeaderChainError, BatchResult>:
  extend_tip_raw.go(tip, parse_headers(raw_headers))

# ------------------------------------------------------------------------------
# Most-work fork choice & competing-branch reorg evaluation (BRC-9 step 3)
# ------------------------------------------------------------------------------

def tip_work(tip: ChainTip) -> U256:
  match tip:
    case ChainTip{_, _, w}:
      w

def tip_height(tip: ChainTip) -> U64.U64:
  match tip:
    case ChainTip{h, _, _}:
      h

# Strictly greater cumulative work triggers reorg; equal or lesser work keeps
# the active canonical chain (Bitcoin consensus first-seen tie-breaking).
def decide_fork.cmp(ancestor_height: U64.U64, detached_count: U64.U64, current_tip: ChainTip, candidate_tip: ChainTip, order: Cmp) -> ForkDecision:
  match order:
    case GT{}:
      ReorgTo{ancestor_height, detached_count, candidate_tip}
    case _:
      KeepCurrent{current_tip, candidate_tip}

def decide_fork(ancestor_height: U64.U64, detached_count: U64.U64, +current_tip: ChainTip, +candidate_tip: ChainTip) -> ForkDecision:
  decide_fork.cmp(ancestor_height, detached_count, current_tip, candidate_tip, cmp_u256(tip_work(candidate_tip), tip_work(current_tip)))

def compare_fork.cand(ancestor_height: U64.U64, detached_count: U64.U64, current_tip: ChainTip, rc: Result<&2, &2, HeaderChainError, BatchResult>) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  match rc:
    case Fail{e}:
      Fail{e}
    case Done{BatchExtended{cand_tip, _, _}}:
      Done{decide_fork(ancestor_height, detached_count, current_tip, cand_tip)}

def compare_fork.cur(+ancestor: ChainTip, candidate_branch: +List<Spv.BlockHeader>, rcur: Result<&2, &2, HeaderChainError, BatchResult>) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  match rcur:
    case Fail{e}:
      Fail{e}
    case Done{BatchExtended{cur_tip, detached_count, _}}:
      compare_fork.cand(tip_height(ancestor), detached_count, cur_tip, extend_many_from(ancestor, candidate_branch))

def compare_fork.check(+ancestor: ChainTip, current_branch: +List<Spv.BlockHeader>, candidate_branch: +List<Spv.BlockHeader>, ok: Bool) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  match ok:
    case False{}:
      Fail{InvalidTip{}}
    case True{}:
      compare_fork.cur(ancestor, candidate_branch, extend_many_from(ancestor, current_branch))

def compare_fork(+ancestor: ChainTip, current_branch: +List<Spv.BlockHeader>, candidate_branch: +List<Spv.BlockHeader>) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  compare_fork.check(ancestor, current_branch, candidate_branch, valid_tip(ancestor))

def compare_fork_raw.cand(ancestor: ChainTip, cur_hs: +List<Spv.BlockHeader>, r: Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cand_hs}:
      compare_fork(ancestor, cur_hs, cand_hs)

def compare_fork_raw.cur(ancestor: ChainTip, candidate_raw: +List<+List<U32>>, r: Result<&2, &2, HeaderChainError, +List<Spv.BlockHeader>>) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cur_hs}:
      compare_fork_raw.cand(ancestor, cur_hs, parse_headers(candidate_raw))

def compare_fork_raw(ancestor: ChainTip, current_raw: +List<+List<U32>>, candidate_raw: +List<+List<U32>>) -> Result<&2, &2, HeaderChainError, ForkDecision>:
  compare_fork_raw.cur(ancestor, candidate_raw, parse_headers(current_raw))

# Build a trusted Spv.ChainView anchored at `anchor` for verifying a BUMP against
# `headers` (where `headers[0]` must be the anchor block header itself).
def to_chain_view(anchor: ChainTip, headers: +List<Spv.BlockHeader>) -> Spv.ChainView:
  match anchor:
    case ChainTip{+h, id, _}:
      Spv.ChainView{Spv.Anchor{Spv.TrustedAnchor{h, id}}, h, headers}

# ------------------------------------------------------------------------------
# Caller-selected confirmation depth vs a supplied tip (LOCAL POLICY only)
# ------------------------------------------------------------------------------
# Inclusive depth = tip_height - subject_height + 1, computed with checked
# U64 subtraction/addition (never Nat). Semantics: Confirmed iff the subject
# height is not above the tip and depth >= required. required = 0 therefore
# means any established membership (subject_height <= tip_height) suffices;
# required = 1 is tip inclusion itself. Corner: subject = 0 and tip = 2^64-1
# gives true depth 2^64, unrepresentable in U64; the reported depth saturates
# at 2^64-1 while the verdict is still Confirmed (true depth exceeds every
# representable required threshold). This function does NOT attest canonical
# membership/trust in `tip` (see ConfirmationVerdict comment above).

def confirmations_verdict.depth_cmp(+depth: U64.U64, +required: U64.U64, +order: Cmp) -> ConfirmationVerdict:
  match order:
    case LT{}:
      InsufficientConfirmations{depth, required}
    case _:
      Confirmed{depth}

def confirmations_verdict.sat(+required: U64.U64, p: (U64.U64 & Bool)) -> ConfirmationVerdict:
  match p:
    case (+depth, carry):
      match carry:
        case True{}:
          Confirmed{U64.U64{4294967295, 4294967295}}
        case False{}:
          confirmations_verdict.depth_cmp(depth, required, U64.cmp_u64(depth, required))

def confirmations_verdict.diff(+tip_h: U64.U64, +subject_height: U64.U64, required: U64.U64, r: Result<&2, &2, U64.AmountError, U64.U64>) -> ConfirmationVerdict:
  match r:
    case Fail{_}:
      FutureHeight{subject_height, tip_h}
    case Done{diff}:
      confirmations_verdict.sat(required, U64.add_with_flags(diff, u64_one()))

def confirmations_verdict(tip: ChainTip, +subject_height: U64.U64, required: U64.U64) -> ConfirmationVerdict:
  match tip:
    case ChainTip{+tip_h, _, _}:
      confirmations_verdict.diff(tip_h, subject_height, required, U64.sub(tip_h, subject_height))

def confirmations_verdict_batch(batch: BatchResult, subject_height: U64.U64, required: U64.U64) -> ConfirmationVerdict:
  match batch:
    case BatchExtended{tip, _, _}:
      confirmations_verdict(tip, subject_height, required)

def extend_and_confirm.go(subject_height: U64.U64, required: U64.U64, r: Result<&2, &2, HeaderChainError, BatchResult>) -> Result<&2, &2, HeaderChainError, ConfirmationVerdict>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{batch}:
      Done{confirmations_verdict_batch(batch, subject_height, required)}

# Extend an established tip by linkage/PoW-checked headers, then compare the
# resulting tip against the caller's required confirmations. Membership of
# the subject height in the extended chain remains the caller's obligation
# (this only compares heights against the extended tip).
def extend_and_confirm(tip: ChainTip, headers: +List<Spv.BlockHeader>, subject_height: U64.U64, required: U64.U64) -> Result<&2, &2, HeaderChainError, ConfirmationVerdict>:
  extend_and_confirm.go(subject_height, required, extend_tip(tip, headers))

def extend_tip_and_confirm_raw(tip: ChainTip, raw_headers: +List<+List<U32>>, subject_height: U64.U64, required: U64.U64) -> Result<&2, &2, HeaderChainError, ConfirmationVerdict>:
  extend_and_confirm.go(subject_height, required, extend_tip_raw(tip, raw_headers))
