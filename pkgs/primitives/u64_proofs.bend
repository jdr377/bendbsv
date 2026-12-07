import Base
import ./u64.bend as U64
import ./compactsize.bend as CompactSize
import ./cursor.bend as Cursor
import ./validated.bend as Validated

# ==============================================================================
# U64 proof support (bsv-plan-proof-u64)
#
# The semantic relation is fixed-binary structure: an amount is two wrapping
# U32 limbs (lo = bits 0..31, hi = bits 32..63), serialized little-endian as
# exactly 8 bytes. All carry/borrow facts are stated on the binary structure
# of the two limbs with an explicit overflow relation (add_with_flags /
# sub_with_flags produce the carry bit alongside the limbs); no 64-bit unary
# Nat anywhere. Closed vectors remain labelled vectors, never universal
# proofs; quantified laws ride on constructor induction only.
# ==============================================================================

# The LE8 payload width, in bytes.
def le8_encoded_len() -> U32:
  8

# ==============================================================================
# Octet-lane helpers for the actual U64 LE8 / BE8 codec roundtrip proofs
# (bsv-plan-u64-codec-proof)
#
# Each of the 4 byte lanes of a 32-bit word undergoes one fixed shift/mask/or
# bit-level combination in U64.reasm_word(b0, b1, b2, b3). Factoring Word(32n)
# through four Word(8n) octets over these four lanes avoids any numeric domain
# enumeration or Word.to_nat conversion.
# ==============================================================================

type Lane is Data:
  Lane0{}
  Lane1{}
  Lane2{}
  Lane3{}

def lane_bit(lane: Lane, +b: Bool) -> Bool:
  match lane:
    case Lane0{}:
      Bool.or(Bool.or(Bool.or(Bool.and(b, True{}), False{}), False{}), False{})
    case Lane1{}:
      Bool.or(Bool.or(Bool.or(Bool.and(b, False{}), Bool.and(b, True{})), False{}), False{})
    case Lane2{}:
      Bool.or(Bool.or(Bool.or(Bool.and(b, False{}), Bool.and(b, False{})), Bool.and(b, True{})), False{})
    case Lane3{}:
      Bool.or(Bool.or(Bool.or(Bool.and(b, False{}), Bool.and(b, False{})), Bool.and(b, False{})), Bool.and(b, True{}))

def word_append(n: Nat, m: Nat, lo: Word(n), hi: Word(m)) -> Word(Nat.add(n, m)):
  match n:
    case 0n:
      hi
    case 1n+p:
      match lo:
        case WCon{b, t}:
          WCon{b, word_append(p, m, t, hi)}

def word_map_lane(n: Nat, +lane: Lane, w: Word(n)) -> Word(n):
  match n:
    case 0n:
      WNil{}
    case 1n+p:
      match w:
        case WCon{b, t}:
          WCon{lane_bit(lane, b), word_map_lane(p, lane, t)}

# ==============================================================================
# Widened 64-bit binary-word add/sub relations and carry/borrow proof lemmas
# (bsv-plan-proof-u64)
#
# Defines explicit (n+1)-bit ripple-carry addition (word_adc_carry) and
# ripple-borrow subtraction (word_sbb_borrow) over fixed-width Word(n) values,
# plus their 64-bit U64 lifts (u64_widened_add, u64_widened_sub) and exact
# proof bridges showing that U64.add_with_flags, U64.sub_with_flags, U64.add,
# U64.sub, and U64.cmp_u64 agree identically with the widened 64-bit binary
# specification for all two-word inputs. Zero unary Nat magnitudes anywhere.
# ==============================================================================

def word_one(n: Nat) -> Word(n):
  match n:
    case 0n:
      WNil{}
    case 1n+p:
      WCon{True{}, Word.zero(p)}

def fst_w(n: Nat, p: (Word(n) & Bool)) -> Word(n):
  match p:
    case (w, _):
      w

def snd_w(n: Nat, p: (Word(n) & Bool)) -> Bool:
  match p:
    case (_, b):
      b

def snd_u64_flag(p: (U64.U64 & Bool)) -> Bool:
  match p:
    case (_, b):
      b

def fst_bb(p: (Bool & Bool)) -> Bool:
  match p:
    case (a, _):
      a

def snd_bb(p: (Bool & Bool)) -> Bool:
  match p:
    case (_, b):
      b

def u32_bits(x: U32) -> Word(32n):
  match x:
    case U32{w}:
      w

def adc_con(-p: Nat, s: Bool, r: (Word(p) & Bool)) -> (Word(1n+p) & Bool):
  match r:
    case (st, cout):
      (WCon{s, st}, cout)

def word_adc_carry(n: Nat, a: Word(n), b: Word(n), +c: Bool) -> (Word(n) & Bool):
  match n:
    case 0n:
      (WNil{}, c)
    case 1n+p:
      match a b:
        case WCon{+ab, at} WCon{+bb, bt}:
          adc_con(p, fst_bb(Bool.full_add(ab, bb, c)), word_adc_carry(p, at, bt, snd_bb(Bool.full_add(ab, bb, c))))

def word_sbb_borrow(n: Nat, a: Word(n), b: Word(n), +bor: Bool) -> (Word(n) & Bool):
  match n:
    case 0n:
      (WNil{}, bor)
    case 1n+p:
      match a b:
        case WCon{+ab, at} WCon{+bb, bt}:
          adc_con(p, fst_bb(Bool.full_add(ab, Bool.not(bb), Bool.not(bor))), word_sbb_borrow(p, at, bt, Bool.not(snd_bb(Bool.full_add(ab, Bool.not(bb), Bool.not(bor))))))

def split_con(-p: Nat, -m: Nat, b: Bool, r: (Word(p) & Word(m))) -> (Word(1n+p) & Word(m)):
  match r:
    case (lo, hi):
      (WCon{b, lo}, hi)

def word_split(n: Nat, m: Nat, w: Word(Nat.add(n, m))) -> (Word(n) & Word(m)):
  match n:
    case 0n:
      (WNil{}, w)
    case 1n+p:
      match w:
        case WCon{b, t}:
          split_con(p, m, b, word_split(p, m, t))

def u64_to_word64(x: U64.U64) -> Word(64n):
  match x:
    case U64.U64{U32{lo}, U32{hi}}:
      word_append(32n, 32n, lo, hi)

def pair_to_u64(r: (Word(32n) & Word(32n))) -> U64.U64:
  match r:
    case (lo, hi):
      U64.U64{U32{lo}, U32{hi}}

def word64_to_u64(w: Word(64n)) -> U64.U64:
  pair_to_u64(word_split(32n, 32n, w))

def unpack_u64_flag(r: (Word(64n) & Bool)) -> (U64.U64 & Bool):
  match r:
    case (w, flag):
      (word64_to_u64(w), flag)

def u64_widened_add(x: U64.U64, y: U64.U64) -> (U64.U64 & Bool):
  unpack_u64_flag(word_adc_carry(64n, u64_to_word64(x), u64_to_word64(y), False{}))

def u64_widened_sub(x: U64.U64, y: U64.U64) -> (U64.U64 & Bool):
  unpack_u64_flag(word_sbb_borrow(64n, u64_to_word64(x), u64_to_word64(y), False{}))

def add_from_widened(r: (U64.U64 & Bool)) -> Result<&2, &2, U64.AmountError, U64.U64>:
  match r:
    case (sum, carry):
      match carry:
        case True{}:
          Fail{U64.Overflow{}}
        case False{}:
          Done{sum}

def sub_from_widened(r: (U64.U64 & Bool)) -> Result<&2, &2, U64.AmountError, U64.U64>:
  match r:
    case (diff, bor):
      match bor:
        case True{}:
          Fail{U64.Underflow{}}
        case False{}:
          Done{diff}

def cmp_signals_flag(c: Bool, ord: Cmp) -> Bool:
  match c:
    case False{}:
      Cmp.is_lt(ord)
    case True{}:
      Cmp.is_le(ord)

def combine_hi_lo_cmp(c_hi: Cmp, c_lo: Cmp) -> Cmp:
  match c_hi:
    case EQ{}:
      c_lo
    case c:
      c

def combine_word_flag(-n: Nat, p1: (Word(n) & Bool), p2: (Word(n) & Bool)) -> (Word(n) & Bool):
  match p1:
    case (_, c0):
      match p2:
        case (w1, c1):
          (w1, Bool.or(c0, c1))

def add_step_combine(+n: Nat, p1: (Word(n) & Bool), c_in: Bool) -> (Word(n) & Bool):
  match p1:
    case (+s0, c0):
      combine_word_flag(n, (s0, c0), word_adc_carry(n, s0, Word.zero(n), c_in))

def sub_step_combine(+n: Nat, p1: (Word(n) & Bool), bor_in: Bool) -> (Word(n) & Bool):
  match p1:
    case (+d0, b0):
      combine_word_flag(n, (d0, b0), word_sbb_borrow(n, d0, Word.zero(n), bor_in))

def pack_lo_hi_flag(sl: Word(32n), hi: (Word(32n) & Bool)) -> (U64.U64 & Bool):
  match hi:
    case (sh, ch):
      (U64.U64{U32{sl}, U32{sh}}, ch)

def adc_split_apply(lo: (Word(32n) & Bool), ah: Word(32n), bh: Word(32n)) -> (U64.U64 & Bool):
  match lo:
    case (sl, cl):
      pack_lo_hi_flag(sl, word_adc_carry(32n, ah, bh, cl))

def sbb_split_apply(lo: (Word(32n) & Bool), ah: Word(32n), bh: Word(32n)) -> (U64.U64 & Bool):
  match lo:
    case (dl, bl):
      pack_lo_hi_flag(dl, word_sbb_borrow(32n, ah, bh, bl))

def adc_append_pair(n: Nat, m: Nat, sl: Word(n), hi: (Word(m) & Bool)) -> (Word(Nat.add(n, m)) & Bool):
  match hi:
    case (sh, ch):
      (word_append(n, m, sl, sh), ch)

def adc_append_rhs(n: Nat, +m: Nat, lo: (Word(n) & Bool), ah: Word(m), bh: Word(m)) -> (Word(Nat.add(n, m)) & Bool):
  match lo:
    case (sl, cl):
      adc_append_pair(n, m, sl, word_adc_carry(m, ah, bh, cl))

def sbb_append_rhs(n: Nat, +m: Nat, lo: (Word(n) & Bool), ah: Word(m), bh: Word(m)) -> (Word(Nat.add(n, m)) & Bool):
  match lo:
    case (dl, bl):
      adc_append_pair(n, m, dl, word_sbb_borrow(m, ah, bh, bl))

# --------------------------------------------------------------------------
# Internal binary-structure helper lemmas
# --------------------------------------------------------------------------

def bool_or_false_pf(b: Bool) -> {Bool.or(b, False{}) == b : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def word_split_append_pf(+n: Nat, +m: Nat, +lo: Word(n), +hi: Word(m)) -> {word_split(n, m, word_append(n, m, lo, hi)) == (lo, hi) : (Word(n) & Word(m))}:
  match n:
    case 0n:
      match lo:
        case WNil{}: {==}
    case 1n+p:
      match lo:
        case WCon{b, +t}:
          +ih = Equal.sym(
            (Word(p) & Word(m)),
            word_split(p, m, word_append(p, m, t, hi)),
            (t, hi),
            word_split_append_pf(p, m, t, hi)
          )
          %ih
            : {split_con(p, m, b, _) == (WCon{b, t}, hi) : (Word(1n+p) & Word(m))}
          {==}

def word_adc_carry_fst_con(+p: Nat, +s: Bool, r: (Word(p) & Bool)) -> {fst_w(1n+p, adc_con(p, s, r)) == WCon{s, fst_w(p, r)} : Word(1n+p)}:
  match r:
    case (st, cout): {==}

def snd_adc_con(+p: Nat, +s: Bool, r: (Word(p) & Bool)) -> {snd_w(1n+p, adc_con(p, s, r)) == snd_w(p, r) : Bool}:
  match r:
    case (st, cout): {==}

def word_adc_carry_fst_step(+p: Nat, +at: Word(p), +bt: Word(p), +s: Bool, +k: Bool, ih_pf: {fst_w(p, word_adc_carry(p, at, bt, k)) == Word.adc(p, at, bt, False{}, k) : Word(p)}) -> {fst_w(1n+p, adc_con(p, s, word_adc_carry(p, at, bt, k))) == WCon{s, Word.adc(p, at, bt, False{}, k)} : Word(1n+p)}:
  +c1 = word_adc_carry_fst_con(p, s, word_adc_carry(p, at, bt, k))
  +ih = Equal.cong(Word(p), Word(1n+p), t => WCon{s, t},
    fst_w(p, word_adc_carry(p, at, bt, k)),
    Word.adc(p, at, bt, False{}, k),
    ih_pf)
  Equal.trans(Word(1n+p),
    fst_w(1n+p, adc_con(p, s, word_adc_carry(p, at, bt, k))),
    WCon{s, fst_w(p, word_adc_carry(p, at, bt, k))},
    WCon{s, Word.adc(p, at, bt, False{}, k)},
    c1, ih)

def word_adc_carry_fst_pf(+n: Nat, +a: Word(n), +b: Word(n), +c: Bool) -> {fst_w(n, word_adc_carry(n, a, b, c)) == Word.adc(n, a, b, False{}, c) : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n+p:
      match a b c:
        case WCon{False{}, +at} WCon{False{}, +bt} False{}: word_adc_carry_fst_step(p, at, bt, False{}, False{}, word_adc_carry_fst_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{False{}, +bt} True{}:  word_adc_carry_fst_step(p, at, bt, True{},  False{}, word_adc_carry_fst_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{True{},  +bt} False{}: word_adc_carry_fst_step(p, at, bt, True{},  False{}, word_adc_carry_fst_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{True{},  +bt} True{}:  word_adc_carry_fst_step(p, at, bt, False{}, True{},  word_adc_carry_fst_pf(p, at, bt, True{}))
        case WCon{True{},  +at} WCon{False{}, +bt} False{}: word_adc_carry_fst_step(p, at, bt, True{},  False{}, word_adc_carry_fst_pf(p, at, bt, False{}))
        case WCon{True{},  +at} WCon{False{}, +bt} True{}:  word_adc_carry_fst_step(p, at, bt, False{}, True{},  word_adc_carry_fst_pf(p, at, bt, True{}))
        case WCon{True{},  +at} WCon{True{},  +bt} False{}: word_adc_carry_fst_step(p, at, bt, False{}, True{},  word_adc_carry_fst_pf(p, at, bt, True{}))
        case WCon{True{},  +at} WCon{True{},  +bt} True{}:  word_adc_carry_fst_step(p, at, bt, True{},  True{},  word_adc_carry_fst_pf(p, at, bt, True{}))

def word_sbb_borrow_fst_step(+p: Nat, +at: Word(p), +bt: Word(p), +d: Bool, +bor_next: Bool, ih_pf: {fst_w(p, word_sbb_borrow(p, at, bt, bor_next)) == Word.adc(p, at, bt, True{}, Bool.not(bor_next)) : Word(p)}) -> {fst_w(1n+p, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next))) == WCon{d, Word.adc(p, at, bt, True{}, Bool.not(bor_next))} : Word(1n+p)}:
  +c1 = word_adc_carry_fst_con(p, d, word_sbb_borrow(p, at, bt, bor_next))
  +ih = Equal.cong(Word(p), Word(1n+p), t => WCon{d, t},
    fst_w(p, word_sbb_borrow(p, at, bt, bor_next)),
    Word.adc(p, at, bt, True{}, Bool.not(bor_next)),
    ih_pf)
  Equal.trans(Word(1n+p),
    fst_w(1n+p, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next))),
    WCon{d, fst_w(p, word_sbb_borrow(p, at, bt, bor_next))},
    WCon{d, Word.adc(p, at, bt, True{}, Bool.not(bor_next))},
    c1, ih)

def word_sbb_borrow_fst_pf(+n: Nat, +a: Word(n), +b: Word(n), +bor: Bool) -> {fst_w(n, word_sbb_borrow(n, a, b, bor)) == Word.adc(n, a, b, True{}, Bool.not(bor)) : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n+p:
      match a b bor:
        case WCon{False{}, +at} WCon{False{}, +bt} False{}: word_sbb_borrow_fst_step(p, at, bt, False{}, False{}, word_sbb_borrow_fst_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{False{}, +bt} True{}:  word_sbb_borrow_fst_step(p, at, bt, True{},  True{},  word_sbb_borrow_fst_pf(p, at, bt, True{}))
        case WCon{False{}, +at} WCon{True{},  +bt} False{}: word_sbb_borrow_fst_step(p, at, bt, True{},  True{},  word_sbb_borrow_fst_pf(p, at, bt, True{}))
        case WCon{False{}, +at} WCon{True{},  +bt} True{}:  word_sbb_borrow_fst_step(p, at, bt, False{}, True{},  word_sbb_borrow_fst_pf(p, at, bt, True{}))
        case WCon{True{},  +at} WCon{False{}, +bt} False{}: word_sbb_borrow_fst_step(p, at, bt, True{},  False{}, word_sbb_borrow_fst_pf(p, at, bt, False{}))
        case WCon{True{},  +at} WCon{False{}, +bt} True{}:  word_sbb_borrow_fst_step(p, at, bt, False{}, False{}, word_sbb_borrow_fst_pf(p, at, bt, False{}))
        case WCon{True{},  +at} WCon{True{},  +bt} False{}: word_sbb_borrow_fst_step(p, at, bt, False{}, False{}, word_sbb_borrow_fst_pf(p, at, bt, False{}))
        case WCon{True{},  +at} WCon{True{},  +bt} True{}:  word_sbb_borrow_fst_step(p, at, bt, True{},  True{},  word_sbb_borrow_fst_pf(p, at, bt, True{}))

def adc_con_pair(+p: Nat, +m: Nat, +s: Bool, +sl: Word(p), hi: (Word(m) & Bool)) -> {adc_con(Nat.add(p, m), s, adc_append_pair(p, m, sl, hi)) == adc_append_pair(1n+p, m, WCon{s, sl}, hi) : (Word(1n+Nat.add(p, m)) & Bool)}:
  match hi:
    case (+sh, +ch): {==}

def adc_con_append_rhs(+p: Nat, +m: Nat, +s: Bool, lo: (Word(p) & Bool), +ah: Word(m), +bh: Word(m)) -> {adc_con(Nat.add(p, m), s, adc_append_rhs(p, m, lo, ah, bh)) == adc_append_rhs(1n+p, m, adc_con(p, s, lo), ah, bh) : (Word(1n+Nat.add(p, m)) & Bool)}:
  match lo:
    case (+sl, +cl):
      adc_con_pair(p, m, s, sl, word_adc_carry(m, ah, bh, cl))

def sbb_con_append_rhs(+p: Nat, +m: Nat, +d: Bool, lo: (Word(p) & Bool), +ah: Word(m), +bh: Word(m)) -> {adc_con(Nat.add(p, m), d, sbb_append_rhs(p, m, lo, ah, bh)) == sbb_append_rhs(1n+p, m, adc_con(p, d, lo), ah, bh) : (Word(1n+Nat.add(p, m)) & Bool)}:
  match lo:
    case (+dl, +bl):
      adc_con_pair(p, m, d, dl, word_sbb_borrow(m, ah, bh, bl))

def adc_append_pair_zero(+m: Nat, hi: (Word(m) & Bool)) -> {hi == adc_append_pair(0n, m, WNil{}, hi) : (Word(m) & Bool)}:
  match hi:
    case (+sh, +ch): {==}

def word_adc_carry_append_step(+p: Nat, +m: Nat, +at: Word(p), +ah: Word(m), +bt: Word(p), +bh: Word(m), +s: Bool, +k: Bool,
  ih_pf: {word_adc_carry(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), k) == adc_append_rhs(p, m, word_adc_carry(p, at, bt, k), ah, bh) : (Word(Nat.add(p, m)) & Bool)})
  -> {adc_con(Nat.add(p, m), s, word_adc_carry(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), k)) == adc_append_rhs(1n+p, m, adc_con(p, s, word_adc_carry(p, at, bt, k)), ah, bh) : (Word(1n+Nat.add(p, m)) & Bool)}:
  +ih = Equal.cong(
    (Word(Nat.add(p, m)) & Bool),
    (Word(1n+Nat.add(p, m)) & Bool),
    r => adc_con(Nat.add(p, m), s, r),
    word_adc_carry(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), k),
    adc_append_rhs(p, m, word_adc_carry(p, at, bt, k), ah, bh),
    ih_pf
  )
  +c2 = adc_con_append_rhs(p, m, s, word_adc_carry(p, at, bt, k), ah, bh)
  Equal.trans(
    (Word(1n+Nat.add(p, m)) & Bool),
    adc_con(Nat.add(p, m), s, word_adc_carry(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), k)),
    adc_con(Nat.add(p, m), s, adc_append_rhs(p, m, word_adc_carry(p, at, bt, k), ah, bh)),
    adc_append_rhs(1n+p, m, adc_con(p, s, word_adc_carry(p, at, bt, k)), ah, bh),
    ih, c2
  )

def word_adc_carry_append_pf(+n: Nat, +m: Nat, +al: Word(n), +ah: Word(m), +bl: Word(n), +bh: Word(m), +c: Bool) -> {word_adc_carry(Nat.add(n, m), word_append(n, m, al, ah), word_append(n, m, bl, bh), c) == adc_append_rhs(n, m, word_adc_carry(n, al, bl, c), ah, bh) : (Word(Nat.add(n, m)) & Bool)}:
  match n:
    case 0n:
      match al bl:
        case WNil{} WNil{}:
          adc_append_pair_zero(m, word_adc_carry(m, ah, bh, c))
    case 1n+p:
      match al bl:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          word_adc_carry_append_step(p, m, at, ah, bt, bh, fst_bb(Bool.full_add(ab, bb, c)), snd_bb(Bool.full_add(ab, bb, c)), word_adc_carry_append_pf(p, m, at, ah, bt, bh, snd_bb(Bool.full_add(ab, bb, c))))

def word_sbb_borrow_append_step(+p: Nat, +m: Nat, +at: Word(p), +ah: Word(m), +bt: Word(p), +bh: Word(m), +d: Bool, +bor_next: Bool,
  ih_pf: {word_sbb_borrow(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), bor_next) == sbb_append_rhs(p, m, word_sbb_borrow(p, at, bt, bor_next), ah, bh) : (Word(Nat.add(p, m)) & Bool)})
  -> {adc_con(Nat.add(p, m), d, word_sbb_borrow(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), bor_next)) == sbb_append_rhs(1n+p, m, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next)), ah, bh) : (Word(1n+Nat.add(p, m)) & Bool)}:
  +ih = Equal.cong(
    (Word(Nat.add(p, m)) & Bool),
    (Word(1n+Nat.add(p, m)) & Bool),
    r => adc_con(Nat.add(p, m), d, r),
    word_sbb_borrow(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), bor_next),
    sbb_append_rhs(p, m, word_sbb_borrow(p, at, bt, bor_next), ah, bh),
    ih_pf
  )
  +c2 = sbb_con_append_rhs(p, m, d, word_sbb_borrow(p, at, bt, bor_next), ah, bh)
  Equal.trans(
    (Word(1n+Nat.add(p, m)) & Bool),
    adc_con(Nat.add(p, m), d, word_sbb_borrow(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh), bor_next)),
    adc_con(Nat.add(p, m), d, sbb_append_rhs(p, m, word_sbb_borrow(p, at, bt, bor_next), ah, bh)),
    sbb_append_rhs(1n+p, m, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next)), ah, bh),
    ih, c2
  )

def word_sbb_borrow_append_pf(+n: Nat, +m: Nat, +al: Word(n), +ah: Word(m), +bl: Word(n), +bh: Word(m), +bor: Bool) -> {word_sbb_borrow(Nat.add(n, m), word_append(n, m, al, ah), word_append(n, m, bl, bh), bor) == sbb_append_rhs(n, m, word_sbb_borrow(n, al, bl, bor), ah, bh) : (Word(Nat.add(n, m)) & Bool)}:
  match n:
    case 0n:
      match al bl:
        case WNil{} WNil{}:
          adc_append_pair_zero(m, word_sbb_borrow(m, ah, bh, bor))
    case 1n+p:
      match al bl:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          word_sbb_borrow_append_step(p, m, at, ah, bt, bh, fst_bb(Bool.full_add(ab, Bool.not(bb), Bool.not(bor))), Bool.not(snd_bb(Bool.full_add(ab, Bool.not(bb), Bool.not(bor)))), word_sbb_borrow_append_pf(p, m, at, ah, bt, bh, Bool.not(snd_bb(Bool.full_add(ab, Bool.not(bb), Bool.not(bor))))))

def cmp_flag_step_add_pf(+ab: Bool, +bb: Bool, +c: Bool, ord: Cmp) -> {cmp_signals_flag(c, Word.cmp.fin(fst_bb(Bool.full_add(ab, bb, c)), ab, ord)) == cmp_signals_flag(snd_bb(Bool.full_add(ab, bb, c)), ord) : Bool}:
  match ab bb c ord:
    case False{} False{} False{} LT{}: {==}
    case False{} False{} False{} EQ{}: {==}
    case False{} False{} False{} GT{}: {==}
    case False{} False{} True{}  LT{}: {==}
    case False{} False{} True{}  EQ{}: {==}
    case False{} False{} True{}  GT{}: {==}
    case False{} True{}  False{} LT{}: {==}
    case False{} True{}  False{} EQ{}: {==}
    case False{} True{}  False{} GT{}: {==}
    case False{} True{}  True{}  LT{}: {==}
    case False{} True{}  True{}  EQ{}: {==}
    case False{} True{}  True{}  GT{}: {==}
    case True{}  False{} False{} LT{}: {==}
    case True{}  False{} False{} EQ{}: {==}
    case True{}  False{} False{} GT{}: {==}
    case True{}  False{} True{}  LT{}: {==}
    case True{}  False{} True{}  EQ{}: {==}
    case True{}  False{} True{}  GT{}: {==}
    case True{}  True{}  False{} LT{}: {==}
    case True{}  True{}  False{} EQ{}: {==}
    case True{}  True{}  False{} GT{}: {==}
    case True{}  True{}  True{}  LT{}: {==}
    case True{}  True{}  True{}  EQ{}: {==}
    case True{}  True{}  True{}  GT{}: {==}

def word_adc_carry_detect_arm(+p: Nat, +ab: Bool, +at: Word(p), +bt: Word(p), +s: Bool, +k: Bool, +c: Bool,
  hstep: {cmp_signals_flag(c, Word.cmp.fin(s, ab, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at))) == cmp_signals_flag(k, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at)) : Bool},
  ih: {cmp_signals_flag(k, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at)) == snd_w(p, word_adc_carry(p, at, bt, k)) : Bool})
  -> {cmp_signals_flag(c, Word.cmp.fin(s, ab, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at))) == snd_w(1n+p, adc_con(p, s, word_adc_carry(p, at, bt, k))) : Bool}:
  +c2 = Equal.sym(Bool, snd_w(1n+p, adc_con(p, s, word_adc_carry(p, at, bt, k))), snd_w(p, word_adc_carry(p, at, bt, k)), snd_adc_con(p, s, word_adc_carry(p, at, bt, k)))
  Equal.trans(Bool,
    cmp_signals_flag(c, Word.cmp.fin(s, ab, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at))),
    snd_w(p, word_adc_carry(p, at, bt, k)),
    snd_w(1n+p, adc_con(p, s, word_adc_carry(p, at, bt, k))),
    Equal.trans(Bool,
      cmp_signals_flag(c, Word.cmp.fin(s, ab, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at))),
      cmp_signals_flag(k, Word.cmp(p, Word.adc(p, at, bt, False{}, k), at)),
      snd_w(p, word_adc_carry(p, at, bt, k)),
      hstep, ih),
    c2)

def word_adc_carry_detect_pf(+n: Nat, +a: Word(n), +b: Word(n), +c: Bool) -> {cmp_signals_flag(c, Word.cmp(n, Word.adc(n, a, b, False{}, c), a)) == snd_w(n, word_adc_carry(n, a, b, c)) : Bool}:
  match n:
    case 0n:
      match a b c:
        case WNil{} WNil{} False{}: {==}
        case WNil{} WNil{} True{}: {==}
    case 1n+p:
      match a b c:
        case WCon{False{}, +at} WCon{False{}, +bt} False{}:
          word_adc_carry_detect_arm(p, False{}, at, bt, False{}, False{}, False{}, cmp_flag_step_add_pf(False{}, False{}, False{}, Word.cmp(p, Word.adc(p, at, bt, False{}, False{}), at)), word_adc_carry_detect_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{False{}, +bt} True{}:
          word_adc_carry_detect_arm(p, False{}, at, bt, True{}, False{}, True{}, cmp_flag_step_add_pf(False{}, False{}, True{}, Word.cmp(p, Word.adc(p, at, bt, False{}, False{}), at)), word_adc_carry_detect_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{True{}, +bt} False{}:
          word_adc_carry_detect_arm(p, False{}, at, bt, True{}, False{}, False{}, cmp_flag_step_add_pf(False{}, True{}, False{}, Word.cmp(p, Word.adc(p, at, bt, False{}, False{}), at)), word_adc_carry_detect_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{True{}, +bt} True{}:
          word_adc_carry_detect_arm(p, False{}, at, bt, False{}, True{}, True{}, cmp_flag_step_add_pf(False{}, True{}, True{}, Word.cmp(p, Word.adc(p, at, bt, False{}, True{}), at)), word_adc_carry_detect_pf(p, at, bt, True{}))
        case WCon{True{}, +at} WCon{False{}, +bt} False{}:
          word_adc_carry_detect_arm(p, True{}, at, bt, True{}, False{}, False{}, cmp_flag_step_add_pf(True{}, False{}, False{}, Word.cmp(p, Word.adc(p, at, bt, False{}, False{}), at)), word_adc_carry_detect_pf(p, at, bt, False{}))
        case WCon{True{}, +at} WCon{False{}, +bt} True{}:
          word_adc_carry_detect_arm(p, True{}, at, bt, False{}, True{}, True{}, cmp_flag_step_add_pf(True{}, False{}, True{}, Word.cmp(p, Word.adc(p, at, bt, False{}, True{}), at)), word_adc_carry_detect_pf(p, at, bt, True{}))
        case WCon{True{}, +at} WCon{True{}, +bt} False{}:
          word_adc_carry_detect_arm(p, True{}, at, bt, False{}, True{}, False{}, cmp_flag_step_add_pf(True{}, True{}, False{}, Word.cmp(p, Word.adc(p, at, bt, False{}, True{}), at)), word_adc_carry_detect_pf(p, at, bt, True{}))
        case WCon{True{}, +at} WCon{True{}, +bt} True{}:
          word_adc_carry_detect_arm(p, True{}, at, bt, True{}, True{}, True{}, cmp_flag_step_add_pf(True{}, True{}, True{}, Word.cmp(p, Word.adc(p, at, bt, False{}, True{}), at)), word_adc_carry_detect_pf(p, at, bt, True{}))

def cmp_flag_step_sub_pf(+ab: Bool, +bb: Bool, +bor: Bool, ord: Cmp) -> {cmp_signals_flag(bor, Word.cmp.fin(ab, bb, ord)) == cmp_signals_flag(Bool.not(snd_bb(Bool.full_add(ab, Bool.not(bb), Bool.not(bor)))), ord) : Bool}:
  match ab bb bor ord:
    case False{} False{} False{} LT{}: {==}
    case False{} False{} False{} EQ{}: {==}
    case False{} False{} False{} GT{}: {==}
    case False{} False{} True{}  LT{}: {==}
    case False{} False{} True{}  EQ{}: {==}
    case False{} False{} True{}  GT{}: {==}
    case False{} True{}  False{} LT{}: {==}
    case False{} True{}  False{} EQ{}: {==}
    case False{} True{}  False{} GT{}: {==}
    case False{} True{}  True{}  LT{}: {==}
    case False{} True{}  True{}  EQ{}: {==}
    case False{} True{}  True{}  GT{}: {==}
    case True{}  False{} False{} LT{}: {==}
    case True{}  False{} False{} EQ{}: {==}
    case True{}  False{} False{} GT{}: {==}
    case True{}  False{} True{}  LT{}: {==}
    case True{}  False{} True{}  EQ{}: {==}
    case True{}  False{} True{}  GT{}: {==}
    case True{}  True{}  False{} LT{}: {==}
    case True{}  True{}  False{} EQ{}: {==}
    case True{}  True{}  False{} GT{}: {==}
    case True{}  True{}  True{}  LT{}: {==}
    case True{}  True{}  True{}  EQ{}: {==}
    case True{}  True{}  True{}  GT{}: {==}

def word_sbb_borrow_detect_arm(+p: Nat, +ab: Bool, +bb: Bool, +at: Word(p), +bt: Word(p), +d: Bool, +bor_next: Bool, +bor: Bool,
  hstep: {cmp_signals_flag(bor, Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))) == cmp_signals_flag(bor_next, Word.cmp(p, at, bt)) : Bool},
  ih: {cmp_signals_flag(bor_next, Word.cmp(p, at, bt)) == snd_w(p, word_sbb_borrow(p, at, bt, bor_next)) : Bool})
  -> {cmp_signals_flag(bor, Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))) == snd_w(1n+p, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next))) : Bool}:
  +c2 = Equal.sym(Bool, snd_w(1n+p, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next))), snd_w(p, word_sbb_borrow(p, at, bt, bor_next)), snd_adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next)))
  Equal.trans(Bool,
    cmp_signals_flag(bor, Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))),
    snd_w(p, word_sbb_borrow(p, at, bt, bor_next)),
    snd_w(1n+p, adc_con(p, d, word_sbb_borrow(p, at, bt, bor_next))),
    Equal.trans(Bool,
      cmp_signals_flag(bor, Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))),
      cmp_signals_flag(bor_next, Word.cmp(p, at, bt)),
      snd_w(p, word_sbb_borrow(p, at, bt, bor_next)),
      hstep, ih),
    c2)

def word_sbb_borrow_detect_pf(+n: Nat, +a: Word(n), +b: Word(n), +bor: Bool) -> {cmp_signals_flag(bor, Word.cmp(n, a, b)) == snd_w(n, word_sbb_borrow(n, a, b, bor)) : Bool}:
  match n:
    case 0n:
      match a b bor:
        case WNil{} WNil{} False{}: {==}
        case WNil{} WNil{} True{}: {==}
    case 1n+p:
      match a b bor:
        case WCon{False{}, +at} WCon{False{}, +bt} False{}:
          word_sbb_borrow_detect_arm(p, False{}, False{}, at, bt, False{}, False{}, False{}, cmp_flag_step_sub_pf(False{}, False{}, False{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{False{}, +bt} True{}:
          word_sbb_borrow_detect_arm(p, False{}, False{}, at, bt, True{}, True{}, True{}, cmp_flag_step_sub_pf(False{}, False{}, True{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, True{}))
        case WCon{False{}, +at} WCon{True{}, +bt} False{}:
          word_sbb_borrow_detect_arm(p, False{}, True{}, at, bt, True{}, True{}, False{}, cmp_flag_step_sub_pf(False{}, True{}, False{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, True{}))
        case WCon{False{}, +at} WCon{True{}, +bt} True{}:
          word_sbb_borrow_detect_arm(p, False{}, True{}, at, bt, False{}, True{}, True{}, cmp_flag_step_sub_pf(False{}, True{}, True{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, True{}))
        case WCon{True{}, +at} WCon{False{}, +bt} False{}:
          word_sbb_borrow_detect_arm(p, True{}, False{}, at, bt, True{}, False{}, False{}, cmp_flag_step_sub_pf(True{}, False{}, False{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, False{}))
        case WCon{True{}, +at} WCon{False{}, +bt} True{}:
          word_sbb_borrow_detect_arm(p, True{}, False{}, at, bt, False{}, False{}, True{}, cmp_flag_step_sub_pf(True{}, False{}, True{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, False{}))
        case WCon{True{}, +at} WCon{True{}, +bt} False{}:
          word_sbb_borrow_detect_arm(p, True{}, True{}, at, bt, False{}, False{}, False{}, cmp_flag_step_sub_pf(True{}, True{}, False{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, False{}))
        case WCon{True{}, +at} WCon{True{}, +bt} True{}:
          word_sbb_borrow_detect_arm(p, True{}, True{}, at, bt, True{}, True{}, True{}, cmp_flag_step_sub_pf(True{}, True{}, True{}, Word.cmp(p, at, bt)), word_sbb_borrow_detect_pf(p, at, bt, True{}))

def word_adc_zero_false_pf(+n: Nat, +w: Word(n)) -> {word_adc_carry(n, w, Word.zero(n), False{}) == (w, False{}) : (Word(n) & Bool)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{False{}, +t}:
          Equal.cong((Word(p) & Bool), (Word(1n+p) & Bool), r => adc_con(p, False{}, r),
            word_adc_carry(p, t, Word.zero(p), False{}), (t, False{}), word_adc_zero_false_pf(p, t))
        case WCon{True{}, +t}:
          Equal.cong((Word(p) & Bool), (Word(1n+p) & Bool), r => adc_con(p, True{}, r),
            word_adc_carry(p, t, Word.zero(p), False{}), (t, False{}), word_adc_zero_false_pf(p, t))

def word_sbb_zero_false_pf(+n: Nat, +w: Word(n)) -> {word_sbb_borrow(n, w, Word.zero(n), False{}) == (w, False{}) : (Word(n) & Bool)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{False{}, +t}:
          Equal.cong((Word(p) & Bool), (Word(1n+p) & Bool), r => adc_con(p, False{}, r),
            word_sbb_borrow(p, t, Word.zero(p), False{}), (t, False{}), word_sbb_zero_false_pf(p, t))
        case WCon{True{}, +t}:
          Equal.cong((Word(p) & Bool), (Word(1n+p) & Bool), r => adc_con(p, True{}, r),
            word_sbb_borrow(p, t, Word.zero(p), False{}), (t, False{}), word_sbb_zero_false_pf(p, t))

def word_adc_one_eq_zero_true_pf(+p: Nat, +w: Word(1n+p)) -> {word_adc_carry(1n+p, w, word_one(1n+p), False{}) == word_adc_carry(1n+p, w, Word.zero(1n+p), True{}) : (Word(1n+p) & Bool)}:
  match w:
    case WCon{False{}, +t}: {==}
    case WCon{True{}, +t}: {==}

def word_sbb_one_eq_zero_true_pf(+p: Nat, +w: Word(1n+p)) -> {word_sbb_borrow(1n+p, w, word_one(1n+p), False{}) == word_sbb_borrow(1n+p, w, Word.zero(1n+p), True{}) : (Word(1n+p) & Bool)}:
  match w:
    case WCon{False{}, +t}: {==}
    case WCon{True{}, +t}: {==}

def combine_con_step_pair(+p: Nat, +s: Bool, +st: Word(p), +c0: Bool, r2: (Word(p) & Bool)) -> {combine_word_flag(1n+p, (WCon{s, st}, c0), adc_con(p, Bool.not(s), r2)) == adc_con(p, Bool.not(s), combine_word_flag(p, (st, c0), r2)) : (Word(1n+p) & Bool)}:
  match r2:
    case (st1, c1): {==}

def word_adc_two_step_false_pf(+n: Nat, r: (Word(n) & Bool)) -> {add_step_combine(n, r, False{}) == r : (Word(n) & Bool)}:
  match r:
    case (+s0, +c0):
      +sz = Equal.sym((Word(n) & Bool), word_adc_carry(n, s0, Word.zero(n), False{}), (s0, False{}), word_adc_zero_false_pf(n, s0))
      %sz : {combine_word_flag(n, (s0, c0), _) == (s0, c0) : (Word(n) & Bool)}
      Equal.cong(Bool, (Word(n) & Bool), b => (s0, b), Bool.or(c0, False{}), c0, bool_or_false_pf(c0))

def word_sbb_two_step_false_pf(+n: Nat, r: (Word(n) & Bool)) -> {sub_step_combine(n, r, False{}) == r : (Word(n) & Bool)}:
  match r:
    case (+d0, +b0):
      +sz = Equal.sym((Word(n) & Bool), word_sbb_borrow(n, d0, Word.zero(n), False{}), (d0, False{}), word_sbb_zero_false_pf(n, d0))
      %sz : {combine_word_flag(n, (d0, b0), _) == (d0, b0) : (Word(n) & Bool)}
      Equal.cong(Bool, (Word(n) & Bool), b => (d0, b), Bool.or(b0, False{}), b0, bool_or_false_pf(b0))

def word_adc_two_step_true_ff(+p: Nat, r: (Word(p) & Bool)) -> {add_step_combine(1n+p, adc_con(p, False{}, r), True{}) == adc_con(p, True{}, r) : (Word(1n+p) & Bool)}:
  match r:
    case (+st, +c0):
      +sz = Equal.sym((Word(p) & Bool), word_adc_carry(p, st, Word.zero(p), False{}), (st, False{}), word_adc_zero_false_pf(p, st))
      %sz : {combine_word_flag(1n+p, (WCon{False{}, st}, c0), adc_con(p, True{}, _)) == (WCon{True{}, st}, c0) : (Word(1n+p) & Bool)}
      Equal.cong(Bool, (Word(1n+p) & Bool), b => (WCon{True{}, st}, b), Bool.or(c0, False{}), c0, bool_or_false_pf(c0))

def word_adc_two_step_true_ft(+p: Nat, r: (Word(p) & Bool), r_t: (Word(p) & Bool), ih: {add_step_combine(p, r, True{}) == r_t : (Word(p) & Bool)}) -> {add_step_combine(1n+p, adc_con(p, True{}, r), True{}) == adc_con(p, False{}, r_t) : (Word(1n+p) & Bool)}:
  match r:
    case (+st, +c0):
      +c1 = combine_con_step_pair(p, True{}, st, c0, word_adc_carry(p, st, Word.zero(p), True{}))
      +c2 = Equal.cong((Word(p) & Bool), (Word(1n+p) & Bool), x => adc_con(p, False{}, x), add_step_combine(p, (st, c0), True{}), r_t, ih)
      Equal.trans((Word(1n+p) & Bool),
        combine_word_flag(1n+p, (WCon{True{}, st}, c0), adc_con(p, False{}, word_adc_carry(p, st, Word.zero(p), True{}))),
        adc_con(p, False{}, add_step_combine(p, (st, c0), True{})),
        adc_con(p, False{}, r_t),
        c1, c2)

def word_adc_two_step_true_pf(+n: Nat, +a: Word(n), +b: Word(n)) -> {add_step_combine(n, word_adc_carry(n, a, b, False{}), True{}) == word_adc_carry(n, a, b, True{}) : (Word(n) & Bool)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n+p:
      match a b:
        case WCon{False{}, +at} WCon{False{}, +bt}:
          word_adc_two_step_true_ff(p, word_adc_carry(p, at, bt, False{}))
        case WCon{False{}, +at} WCon{True{}, +bt}:
          word_adc_two_step_true_ft(p, word_adc_carry(p, at, bt, False{}), word_adc_carry(p, at, bt, True{}), word_adc_two_step_true_pf(p, at, bt))
        case WCon{True{}, +at} WCon{False{}, +bt}:
          word_adc_two_step_true_ft(p, word_adc_carry(p, at, bt, False{}), word_adc_carry(p, at, bt, True{}), word_adc_two_step_true_pf(p, at, bt))
        case WCon{True{}, +at} WCon{True{}, +bt}:
          word_adc_two_step_true_ff(p, word_adc_carry(p, at, bt, True{}))

def word_sbb_two_step_true_t(+p: Nat, r: (Word(p) & Bool)) -> {sub_step_combine(1n+p, adc_con(p, True{}, r), True{}) == adc_con(p, False{}, r) : (Word(1n+p) & Bool)}:
  match r:
    case (+dt, +b0):
      +sz = Equal.sym((Word(p) & Bool), word_sbb_borrow(p, dt, Word.zero(p), False{}), (dt, False{}), word_sbb_zero_false_pf(p, dt))
      %sz : {combine_word_flag(1n+p, (WCon{True{}, dt}, b0), adc_con(p, False{}, _)) == (WCon{False{}, dt}, b0) : (Word(1n+p) & Bool)}
      Equal.cong(Bool, (Word(1n+p) & Bool), b => (WCon{False{}, dt}, b), Bool.or(b0, False{}), b0, bool_or_false_pf(b0))

def word_sbb_two_step_true_f(+p: Nat, r: (Word(p) & Bool), r_t: (Word(p) & Bool), ih: {sub_step_combine(p, r, True{}) == r_t : (Word(p) & Bool)}) -> {sub_step_combine(1n+p, adc_con(p, False{}, r), True{}) == adc_con(p, True{}, r_t) : (Word(1n+p) & Bool)}:
  match r:
    case (+dt, +b0):
      +c1 = combine_con_step_pair(p, False{}, dt, b0, word_sbb_borrow(p, dt, Word.zero(p), True{}))
      +c2 = Equal.cong((Word(p) & Bool), (Word(1n+p) & Bool), x => adc_con(p, True{}, x), sub_step_combine(p, (dt, b0), True{}), r_t, ih)
      Equal.trans((Word(1n+p) & Bool),
        combine_word_flag(1n+p, (WCon{False{}, dt}, b0), adc_con(p, True{}, word_sbb_borrow(p, dt, Word.zero(p), True{}))),
        adc_con(p, True{}, sub_step_combine(p, (dt, b0), True{})),
        adc_con(p, True{}, r_t),
        c1, c2)

def word_sbb_two_step_true_pf(+n: Nat, +a: Word(n), +b: Word(n)) -> {sub_step_combine(n, word_sbb_borrow(n, a, b, False{}), True{}) == word_sbb_borrow(n, a, b, True{}) : (Word(n) & Bool)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n+p:
      match a b:
        case WCon{False{}, +at} WCon{False{}, +bt}:
          word_sbb_two_step_true_f(p, word_sbb_borrow(p, at, bt, False{}), word_sbb_borrow(p, at, bt, True{}), word_sbb_two_step_true_pf(p, at, bt))
        case WCon{False{}, +at} WCon{True{}, +bt}:
          word_sbb_two_step_true_t(p, word_sbb_borrow(p, at, bt, True{}))
        case WCon{True{}, +at} WCon{False{}, +bt}:
          word_sbb_two_step_true_t(p, word_sbb_borrow(p, at, bt, False{}))
        case WCon{True{}, +at} WCon{True{}, +bt}:
          word_sbb_two_step_true_f(p, word_sbb_borrow(p, at, bt, False{}), word_sbb_borrow(p, at, bt, True{}), word_sbb_two_step_true_pf(p, at, bt))

def pair_eta_w(+n: Nat, p: (Word(n) & Bool)) -> {(fst_w(n, p), snd_w(n, p)) == p : (Word(n) & Bool)}:
  match p:
    case (w, b): {==}

def u32_add_flag_pair_pf(+a: Word(32n), +b: Word(32n)) -> {(Word.add(32n, a, b), Cmp.is_lt(Word.cmp(32n, Word.add(32n, a, b), a))) == word_adc_carry(32n, a, b, False{}) : (Word(32n) & Bool)}:
  +efst = Equal.sym(Word(32n), fst_w(32n, word_adc_carry(32n, a, b, False{})), Word.add(32n, a, b), word_adc_carry_fst_pf(32n, a, b, False{}))
  +esnd = word_adc_carry_detect_pf(32n, a, b, False{})
  +p1 = Equal.trans((Word(32n) & Bool),
    (Word.add(32n, a, b), Cmp.is_lt(Word.cmp(32n, Word.add(32n, a, b), a))),
    (fst_w(32n, word_adc_carry(32n, a, b, False{})), Cmp.is_lt(Word.cmp(32n, Word.add(32n, a, b), a))),
    (fst_w(32n, word_adc_carry(32n, a, b, False{})), snd_w(32n, word_adc_carry(32n, a, b, False{}))),
    Equal.cong(Word(32n), (Word(32n) & Bool), w => (w, Cmp.is_lt(Word.cmp(32n, Word.add(32n, a, b), a))), Word.add(32n, a, b), fst_w(32n, word_adc_carry(32n, a, b, False{})), efst),
    Equal.cong(Bool, (Word(32n) & Bool), fl => (fst_w(32n, word_adc_carry(32n, a, b, False{})), fl), Cmp.is_lt(Word.cmp(32n, Word.add(32n, a, b), a)), snd_w(32n, word_adc_carry(32n, a, b, False{})), esnd))
  Equal.trans((Word(32n) & Bool),
    (Word.add(32n, a, b), Cmp.is_lt(Word.cmp(32n, Word.add(32n, a, b), a))),
    (fst_w(32n, word_adc_carry(32n, a, b, False{})), snd_w(32n, word_adc_carry(32n, a, b, False{}))),
    word_adc_carry(32n, a, b, False{}),
    p1, pair_eta_w(32n, word_adc_carry(32n, a, b, False{})))

def u32_sub_flag_pair_pf(+a: Word(32n), +b: Word(32n)) -> {(Word.sub(32n, a, b), Cmp.is_lt(Word.cmp(32n, a, b))) == word_sbb_borrow(32n, a, b, False{}) : (Word(32n) & Bool)}:
  +efst = Equal.sym(Word(32n), fst_w(32n, word_sbb_borrow(32n, a, b, False{})), Word.sub(32n, a, b), word_sbb_borrow_fst_pf(32n, a, b, False{}))
  +esnd = word_sbb_borrow_detect_pf(32n, a, b, False{})
  +p1 = Equal.trans((Word(32n) & Bool),
    (Word.sub(32n, a, b), Cmp.is_lt(Word.cmp(32n, a, b))),
    (fst_w(32n, word_sbb_borrow(32n, a, b, False{})), Cmp.is_lt(Word.cmp(32n, a, b))),
    (fst_w(32n, word_sbb_borrow(32n, a, b, False{})), snd_w(32n, word_sbb_borrow(32n, a, b, False{}))),
    Equal.cong(Word(32n), (Word(32n) & Bool), w => (w, Cmp.is_lt(Word.cmp(32n, a, b))), Word.sub(32n, a, b), fst_w(32n, word_sbb_borrow(32n, a, b, False{})), efst),
    Equal.cong(Bool, (Word(32n) & Bool), fl => (fst_w(32n, word_sbb_borrow(32n, a, b, False{})), fl), Cmp.is_lt(Word.cmp(32n, a, b)), snd_w(32n, word_sbb_borrow(32n, a, b, False{})), esnd))
  Equal.trans((Word(32n) & Bool),
    (Word.sub(32n, a, b), Cmp.is_lt(Word.cmp(32n, a, b))),
    (fst_w(32n, word_sbb_borrow(32n, a, b, False{})), snd_w(32n, word_sbb_borrow(32n, a, b, False{}))),
    word_sbb_borrow(32n, a, b, False{}),
    p1, pair_eta_w(32n, word_sbb_borrow(32n, a, b, False{})))

def unpack_append_pair(+sl: Word(32n), hi: (Word(32n) & Bool)) -> {unpack_u64_flag(adc_append_pair(32n, 32n, sl, hi)) == pack_lo_hi_flag(sl, hi) : (U64.U64 & Bool)}:
  match hi:
    case (+sh, +ch):
      +sp = Equal.sym((Word(32n) & Word(32n)), word_split(32n, 32n, word_append(32n, 32n, sl, sh)), (sl, sh), word_split_append_pf(32n, 32n, sl, sh))
      %sp : {(pair_to_u64(_), ch) == (U64.U64{U32{sl}, U32{sh}}, ch) : (U64.U64 & Bool)}
      {==}

def unpack_adc_append_rhs(lo: (Word(32n) & Bool), +ah: Word(32n), +bh: Word(32n)) -> {unpack_u64_flag(adc_append_rhs(32n, 32n, lo, ah, bh)) == adc_split_apply(lo, ah, bh) : (U64.U64 & Bool)}:
  match lo:
    case (+sl, +cl):
      unpack_append_pair(sl, word_adc_carry(32n, ah, bh, cl))

def unpack_sbb_append_rhs(lo: (Word(32n) & Bool), +ah: Word(32n), +bh: Word(32n)) -> {unpack_u64_flag(sbb_append_rhs(32n, 32n, lo, ah, bh)) == sbb_split_apply(lo, ah, bh) : (U64.U64 & Bool)}:
  match lo:
    case (+dl, +bl):
      unpack_append_pair(dl, word_sbb_borrow(32n, ah, bh, bl))

def u64_add_hi_raw(sl: Word(32n), +hx: Word(32n), +hy: Word(32n), cl: Bool) -> (U64.U64 & Bool):
  +hsum = Word.add(32n, hx, hy)
  ov1 = Cmp.is_lt(Word.cmp(32n, hsum, hx))
  +cin = u32_bits(U64.carry_bit(cl))
  +hfin = Word.add(32n, hsum, cin)
  ov2 = Cmp.is_lt(Word.cmp(32n, hfin, hsum))
  (U64.U64{U32{sl}, U32{hfin}}, Bool.or(ov1, ov2))

def u64_sub_hi_raw(dl: Word(32n), +hx: Word(32n), +hy: Word(32n), bl: Bool) -> (U64.U64 & Bool):
  +s1 = Word.sub(32n, hx, hy)
  bb1 = Cmp.is_lt(Word.cmp(32n, hx, hy))
  +bin = u32_bits(U64.carry_bit(bl))
  fin = Word.sub(32n, s1, bin)
  bb2 = Cmp.is_lt(Word.cmp(32n, s1, bin))
  (U64.U64{U32{dl}, U32{fin}}, Bool.or(bb1, bb2))

def u64_add_hi_step(+sl: Word(32n), +hx: Word(32n), +hy: Word(32n), +cl: Bool) -> {u64_add_hi_raw(sl, hx, hy, cl) == pack_lo_hi_flag(sl, word_adc_carry(32n, hx, hy, cl)) : (U64.U64 & Bool)}:
  match cl:
    case False{}:
      +hsum = Word.add(32n, hx, hy)
      +e1 = u32_add_flag_pair_pf(hx, hy)
      +e2 = u32_add_flag_pair_pf(hsum, Word.zero(32n))
      +e3 = word_adc_two_step_false_pf(32n, word_adc_carry(32n, hx, hy, False{}))
      +eh = Equal.trans((Word(32n) & Bool),
        combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), (Word.add(32n, hsum, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, Word.zero(32n)), hsum)))),
        add_step_combine(32n, word_adc_carry(32n, hx, hy, False{}), False{}),
        word_adc_carry(32n, hx, hy, False{}),
        Equal.trans((Word(32n) & Bool),
          combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), (Word.add(32n, hsum, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, Word.zero(32n)), hsum)))),
          combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), word_adc_carry(32n, hsum, Word.zero(32n), False{})),
          add_step_combine(32n, word_adc_carry(32n, hx, hy, False{}), False{}),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), r),
            (Word.add(32n, hsum, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, Word.zero(32n)), hsum))),
            word_adc_carry(32n, hsum, Word.zero(32n), False{}), e2),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => add_step_combine(32n, r, False{}),
            (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), word_adc_carry(32n, hx, hy, False{}), e1)),
        e3)
      Equal.cong((Word(32n) & Bool), (U64.U64 & Bool), r => pack_lo_hi_flag(sl, r),
        combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), (Word.add(32n, hsum, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, Word.zero(32n)), hsum)))),
        word_adc_carry(32n, hx, hy, False{}), eh)
    case True{}:
      +hsum = Word.add(32n, hx, hy)
      +e1 = u32_add_flag_pair_pf(hx, hy)
      +e2 = Equal.trans((Word(32n) & Bool),
        (Word.add(32n, hsum, word_one(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, word_one(32n)), hsum))),
        word_adc_carry(32n, hsum, word_one(32n), False{}),
        word_adc_carry(32n, hsum, Word.zero(32n), True{}),
        u32_add_flag_pair_pf(hsum, word_one(32n)),
        word_adc_one_eq_zero_true_pf(31n, hsum))
      +e3 = word_adc_two_step_true_pf(32n, hx, hy)
      +eh = Equal.trans((Word(32n) & Bool),
        combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), (Word.add(32n, hsum, word_one(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, word_one(32n)), hsum)))),
        add_step_combine(32n, word_adc_carry(32n, hx, hy, False{}), True{}),
        word_adc_carry(32n, hx, hy, True{}),
        Equal.trans((Word(32n) & Bool),
          combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), (Word.add(32n, hsum, word_one(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, word_one(32n)), hsum)))),
          combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), word_adc_carry(32n, hsum, Word.zero(32n), True{})),
          add_step_combine(32n, word_adc_carry(32n, hx, hy, False{}), True{}),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), r),
            (Word.add(32n, hsum, word_one(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, word_one(32n)), hsum))),
            word_adc_carry(32n, hsum, Word.zero(32n), True{}), e2),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => add_step_combine(32n, r, True{}),
            (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), word_adc_carry(32n, hx, hy, False{}), e1)),
        e3)
      Equal.cong((Word(32n) & Bool), (U64.U64 & Bool), r => pack_lo_hi_flag(sl, r),
        combine_word_flag(32n, (hsum, Cmp.is_lt(Word.cmp(32n, hsum, hx))), (Word.add(32n, hsum, word_one(32n)), Cmp.is_lt(Word.cmp(32n, Word.add(32n, hsum, word_one(32n)), hsum)))),
        word_adc_carry(32n, hx, hy, True{}), eh)

def u64_sub_hi_step(+dl: Word(32n), +hx: Word(32n), +hy: Word(32n), +bl: Bool) -> {u64_sub_hi_raw(dl, hx, hy, bl) == pack_lo_hi_flag(dl, word_sbb_borrow(32n, hx, hy, bl)) : (U64.U64 & Bool)}:
  match bl:
    case False{}:
      +s1 = Word.sub(32n, hx, hy)
      +e1 = u32_sub_flag_pair_pf(hx, hy)
      +e2 = u32_sub_flag_pair_pf(s1, Word.zero(32n))
      +e3 = word_sbb_two_step_false_pf(32n, word_sbb_borrow(32n, hx, hy, False{}))
      +eh = Equal.trans((Word(32n) & Bool),
        combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), (Word.sub(32n, s1, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, s1, Word.zero(32n))))),
        sub_step_combine(32n, word_sbb_borrow(32n, hx, hy, False{}), False{}),
        word_sbb_borrow(32n, hx, hy, False{}),
        Equal.trans((Word(32n) & Bool),
          combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), (Word.sub(32n, s1, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, s1, Word.zero(32n))))),
          combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), word_sbb_borrow(32n, s1, Word.zero(32n), False{})),
          sub_step_combine(32n, word_sbb_borrow(32n, hx, hy, False{}), False{}),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), r),
            (Word.sub(32n, s1, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, s1, Word.zero(32n)))),
            word_sbb_borrow(32n, s1, Word.zero(32n), False{}), e2),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => sub_step_combine(32n, r, False{}),
            (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), word_sbb_borrow(32n, hx, hy, False{}), e1)),
        e3)
      Equal.cong((Word(32n) & Bool), (U64.U64 & Bool), r => pack_lo_hi_flag(dl, r),
        combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), (Word.sub(32n, s1, Word.zero(32n)), Cmp.is_lt(Word.cmp(32n, s1, Word.zero(32n))))),
        word_sbb_borrow(32n, hx, hy, False{}), eh)
    case True{}:
      +s1 = Word.sub(32n, hx, hy)
      +e1 = u32_sub_flag_pair_pf(hx, hy)
      +e2 = Equal.trans((Word(32n) & Bool),
        (Word.sub(32n, s1, word_one(32n)), Cmp.is_lt(Word.cmp(32n, s1, word_one(32n)))),
        word_sbb_borrow(32n, s1, word_one(32n), False{}),
        word_sbb_borrow(32n, s1, Word.zero(32n), True{}),
        u32_sub_flag_pair_pf(s1, word_one(32n)),
        word_sbb_one_eq_zero_true_pf(31n, s1))
      +e3 = word_sbb_two_step_true_pf(32n, hx, hy)
      +eh = Equal.trans((Word(32n) & Bool),
        combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), (Word.sub(32n, s1, word_one(32n)), Cmp.is_lt(Word.cmp(32n, s1, word_one(32n))))),
        sub_step_combine(32n, word_sbb_borrow(32n, hx, hy, False{}), True{}),
        word_sbb_borrow(32n, hx, hy, True{}),
        Equal.trans((Word(32n) & Bool),
          combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), (Word.sub(32n, s1, word_one(32n)), Cmp.is_lt(Word.cmp(32n, s1, word_one(32n))))),
          combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), word_sbb_borrow(32n, s1, Word.zero(32n), True{})),
          sub_step_combine(32n, word_sbb_borrow(32n, hx, hy, False{}), True{}),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), r),
            (Word.sub(32n, s1, word_one(32n)), Cmp.is_lt(Word.cmp(32n, s1, word_one(32n)))),
            word_sbb_borrow(32n, s1, Word.zero(32n), True{}), e2),
          Equal.cong((Word(32n) & Bool), (Word(32n) & Bool), r => sub_step_combine(32n, r, True{}),
            (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), word_sbb_borrow(32n, hx, hy, False{}), e1)),
        e3)
      Equal.cong((Word(32n) & Bool), (U64.U64 & Bool), r => pack_lo_hi_flag(dl, r),
        combine_word_flag(32n, (s1, Cmp.is_lt(Word.cmp(32n, hx, hy))), (Word.sub(32n, s1, word_one(32n)), Cmp.is_lt(Word.cmp(32n, s1, word_one(32n))))),
        word_sbb_borrow(32n, hx, hy, True{}), eh)

def add_hi_eq_flags_go(+lsum: Word(32n), +hx: Word(32n), +hy: Word(32n), +cl: Bool) ->
  {(U64.U64{U32{lsum}, U32.add(U32{Word.add(32n, hx, hy)}, U64.carry_bit(cl))},
    Bool.or(Cmp.is_lt(Word.cmp(32n, Word.add(32n, hx, hy), hx)), U32.is_lt(U32.add(U32{Word.add(32n, hx, hy)}, U64.carry_bit(cl)), U32{Word.add(32n, hx, hy)})))
   == u64_add_hi_raw(lsum, hx, hy, cl) : (U64.U64 & Bool)}:
  match cl:
    case False{}: {==}
    case True{}: {==}

def sub_hi_eq_flags_go(+d: Word(32n), +hx: Word(32n), +hy: Word(32n), +bl: Bool) ->
  {(U64.U64{U32{d}, U32.sub(U32{Word.sub(32n, hx, hy)}, U64.carry_bit(bl))},
    Bool.or(Cmp.is_lt(Word.cmp(32n, hx, hy)), U32.is_lt(U32{Word.sub(32n, hx, hy)}, U64.carry_bit(bl))))
   == u64_sub_hi_raw(d, hx, hy, bl) : (U64.U64 & Bool)}:
  match bl:
    case False{}: {==}
    case True{}: {==}

def u64_add_with_flags_widened_pf(+x: U64.U64, +y: U64.U64) -> {U64.add_with_flags(x, y) == u64_widened_add(x, y) : (U64.U64 & Bool)}:
  match x y:
    case U64.U64{U32{+lx}, U32{+hx}} U64.U64{U32{+ly}, U32{+hy}}:
      +p0 = add_hi_eq_flags_go(Word.add(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, Word.add(32n, lx, ly), lx)))
      +p1 = u64_add_hi_step(Word.add(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, Word.add(32n, lx, ly), lx)))
      +p2 = Equal.cong((Word(32n) & Bool), (U64.U64 & Bool),
        lo => adc_split_apply(lo, hx, hy),
        (Word.add(32n, lx, ly), Cmp.is_lt(Word.cmp(32n, Word.add(32n, lx, ly), lx))),
        word_adc_carry(32n, lx, ly, False{}),
        u32_add_flag_pair_pf(lx, ly))
      +p3 = Equal.sym((U64.U64 & Bool),
        unpack_u64_flag(adc_append_rhs(32n, 32n, word_adc_carry(32n, lx, ly, False{}), hx, hy)),
        adc_split_apply(word_adc_carry(32n, lx, ly, False{}), hx, hy),
        unpack_adc_append_rhs(word_adc_carry(32n, lx, ly, False{}), hx, hy))
      +p4 = Equal.sym((U64.U64 & Bool),
        unpack_u64_flag(word_adc_carry(64n, word_append(32n, 32n, lx, hx), word_append(32n, 32n, ly, hy), False{})),
        unpack_u64_flag(adc_append_rhs(32n, 32n, word_adc_carry(32n, lx, ly, False{}), hx, hy)),
        Equal.cong((Word(64n) & Bool), (U64.U64 & Bool), unpack_u64_flag,
          word_adc_carry(64n, word_append(32n, 32n, lx, hx), word_append(32n, 32n, ly, hy), False{}),
          adc_append_rhs(32n, 32n, word_adc_carry(32n, lx, ly, False{}), hx, hy),
          word_adc_carry_append_pf(32n, 32n, lx, hx, ly, hy, False{})))
      Equal.trans((U64.U64 & Bool),
        U64.add_with_flags(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
        adc_split_apply(word_adc_carry(32n, lx, ly, False{}), hx, hy),
        u64_widened_add(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
        Equal.trans((U64.U64 & Bool),
          U64.add_with_flags(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
          u64_add_hi_raw(Word.add(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, Word.add(32n, lx, ly), lx))),
          adc_split_apply(word_adc_carry(32n, lx, ly, False{}), hx, hy),
          p0,
          Equal.trans((U64.U64 & Bool),
            u64_add_hi_raw(Word.add(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, Word.add(32n, lx, ly), lx))),
            pack_lo_hi_flag(Word.add(32n, lx, ly), word_adc_carry(32n, hx, hy, Cmp.is_lt(Word.cmp(32n, Word.add(32n, lx, ly), lx)))),
            adc_split_apply(word_adc_carry(32n, lx, ly, False{}), hx, hy),
            p1, p2)),
        Equal.trans((U64.U64 & Bool),
          adc_split_apply(word_adc_carry(32n, lx, ly, False{}), hx, hy),
          unpack_u64_flag(adc_append_rhs(32n, 32n, word_adc_carry(32n, lx, ly, False{}), hx, hy)),
          u64_widened_add(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
          p3, p4))

def u64_sub_with_flags_widened_pf(+x: U64.U64, +y: U64.U64) -> {U64.sub_with_flags(x, y) == u64_widened_sub(x, y) : (U64.U64 & Bool)}:
  match x y:
    case U64.U64{U32{+lx}, U32{+hx}} U64.U64{U32{+ly}, U32{+hy}}:
      +p0 = sub_hi_eq_flags_go(Word.sub(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, lx, ly)))
      +p1 = u64_sub_hi_step(Word.sub(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, lx, ly)))
      +p2 = Equal.cong((Word(32n) & Bool), (U64.U64 & Bool),
        lo => sbb_split_apply(lo, hx, hy),
        (Word.sub(32n, lx, ly), Cmp.is_lt(Word.cmp(32n, lx, ly))),
        word_sbb_borrow(32n, lx, ly, False{}),
        u32_sub_flag_pair_pf(lx, ly))
      +p3 = Equal.sym((U64.U64 & Bool),
        unpack_u64_flag(sbb_append_rhs(32n, 32n, word_sbb_borrow(32n, lx, ly, False{}), hx, hy)),
        sbb_split_apply(word_sbb_borrow(32n, lx, ly, False{}), hx, hy),
        unpack_sbb_append_rhs(word_sbb_borrow(32n, lx, ly, False{}), hx, hy))
      +p4 = Equal.sym((U64.U64 & Bool),
        unpack_u64_flag(word_sbb_borrow(64n, word_append(32n, 32n, lx, hx), word_append(32n, 32n, ly, hy), False{})),
        unpack_u64_flag(sbb_append_rhs(32n, 32n, word_sbb_borrow(32n, lx, ly, False{}), hx, hy)),
        Equal.cong((Word(64n) & Bool), (U64.U64 & Bool), unpack_u64_flag,
          word_sbb_borrow(64n, word_append(32n, 32n, lx, hx), word_append(32n, 32n, ly, hy), False{}),
          sbb_append_rhs(32n, 32n, word_sbb_borrow(32n, lx, ly, False{}), hx, hy),
          word_sbb_borrow_append_pf(32n, 32n, lx, hx, ly, hy, False{})))
      Equal.trans((U64.U64 & Bool),
        U64.sub_with_flags(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
        sbb_split_apply(word_sbb_borrow(32n, lx, ly, False{}), hx, hy),
        u64_widened_sub(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
        Equal.trans((U64.U64 & Bool),
          U64.sub_with_flags(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
          u64_sub_hi_raw(Word.sub(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, lx, ly))),
          sbb_split_apply(word_sbb_borrow(32n, lx, ly, False{}), hx, hy),
          p0,
          Equal.trans((U64.U64 & Bool),
            u64_sub_hi_raw(Word.sub(32n, lx, ly), hx, hy, Cmp.is_lt(Word.cmp(32n, lx, ly))),
            pack_lo_hi_flag(Word.sub(32n, lx, ly), word_sbb_borrow(32n, hx, hy, Cmp.is_lt(Word.cmp(32n, lx, ly)))),
            sbb_split_apply(word_sbb_borrow(32n, lx, ly, False{}), hx, hy),
            p1, p2)),
        Equal.trans((U64.U64 & Bool),
          sbb_split_apply(word_sbb_borrow(32n, lx, ly, False{}), hx, hy),
          unpack_u64_flag(sbb_append_rhs(32n, 32n, word_sbb_borrow(32n, lx, ly, False{}), hx, hy)),
          u64_widened_sub(U64.U64{U32{lx}, U32{hx}}, U64.U64{U32{ly}, U32{hy}}),
          p3, p4))

def add_pair_eq_from_widened(r: (U64.U64 & Bool)) -> {U64.add_pair(r) == add_from_widened(r) : Result<&2, &2, U64.AmountError, U64.U64>}:
  match r:
    case (sum, carry):
      match carry:
        case False{}: {==}
        case True{}: {==}

def sub_pair_eq_from_widened(r: (U64.U64 & Bool)) -> {U64.sub_pair(r) == sub_from_widened(r) : Result<&2, &2, U64.AmountError, U64.U64>}:
  match r:
    case (diff, bor):
      match bor:
        case False{}: {==}
        case True{}: {==}

def combine_cmp_eq_right(c: Cmp) -> {combine_hi_lo_cmp(c, EQ{}) == c : Cmp}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def cmp_fin_combine(+ab: Bool, +bb: Bool, c_hi: Cmp, c_lo: Cmp) -> {Word.cmp.fin(ab, bb, combine_hi_lo_cmp(c_hi, c_lo)) == combine_hi_lo_cmp(c_hi, Word.cmp.fin(ab, bb, c_lo)) : Cmp}:
  match c_hi:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def word_cmp_append_pf(+n: Nat, +m: Nat, +al: Word(n), +ah: Word(m), +bl: Word(n), +bh: Word(m)) -> {Word.cmp(Nat.add(n, m), word_append(n, m, al, ah), word_append(n, m, bl, bh)) == combine_hi_lo_cmp(Word.cmp(m, ah, bh), Word.cmp(n, al, bl)) : Cmp}:
  match n:
    case 0n:
      match al bl:
        case WNil{} WNil{}:
          Equal.sym(Cmp, combine_hi_lo_cmp(Word.cmp(m, ah, bh), EQ{}), Word.cmp(m, ah, bh), combine_cmp_eq_right(Word.cmp(m, ah, bh)))
    case 1n+p:
      match al bl:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          +ih = Equal.cong(Cmp, Cmp, t => Word.cmp.fin(ab, bb, t),
            Word.cmp(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh)),
            combine_hi_lo_cmp(Word.cmp(m, ah, bh), Word.cmp(p, at, bt)),
            word_cmp_append_pf(p, m, at, ah, bt, bh))
          +c2 = cmp_fin_combine(ab, bb, Word.cmp(m, ah, bh), Word.cmp(p, at, bt))
          Equal.trans(Cmp,
            Word.cmp.fin(ab, bb, Word.cmp(Nat.add(p, m), word_append(p, m, at, ah), word_append(p, m, bt, bh))),
            Word.cmp.fin(ab, bb, combine_hi_lo_cmp(Word.cmp(m, ah, bh), Word.cmp(p, at, bt))),
            combine_hi_lo_cmp(Word.cmp(m, ah, bh), Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))),
            ih, c2)

def cmp_lo_go_eq_combine(c_hi: Cmp, lx: Word(32n), ly: Word(32n)) -> {U64.cmp_lo_go(c_hi, U32{lx}, U32{ly}) == combine_hi_lo_cmp(c_hi, Word.cmp(32n, lx, ly)) : Cmp}:
  match c_hi:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def u64_cmp_eq_word64_pf(+x: U64.U64, +y: U64.U64) -> {U64.cmp_u64(x, y) == Word.cmp(64n, u64_to_word64(x), u64_to_word64(y)) : Cmp}:
  match x y:
    case U64.U64{U32{+lx}, U32{+hx}} U64.U64{U32{+ly}, U32{+hy}}:
      +c1 = cmp_lo_go_eq_combine(Word.cmp(32n, hx, hy), lx, ly)
      +c2 = Equal.sym(Cmp,
        Word.cmp(64n, word_append(32n, 32n, lx, hx), word_append(32n, 32n, ly, hy)),
        combine_hi_lo_cmp(Word.cmp(32n, hx, hy), Word.cmp(32n, lx, ly)),
        word_cmp_append_pf(32n, 32n, lx, hx, ly, hy))
      Equal.trans(Cmp,
        U64.cmp_lo_go(Word.cmp(32n, hx, hy), U32{lx}, U32{ly}),
        combine_hi_lo_cmp(Word.cmp(32n, hx, hy), Word.cmp(32n, lx, ly)),
        Word.cmp(64n, word_append(32n, 32n, lx, hx), word_append(32n, 32n, ly, hy)),
        c1, c2)

def snd_unpack_u64_flag(r: (Word(64n) & Bool)) -> {snd_u64_flag(unpack_u64_flag(r)) == snd_w(64n, r) : Bool}:
  match r:
    case (w, b): {==}


# BRC-12 wide CompactSize uses the high limb to choose the nine-byte marker.
def compact_bool_case(flag: Bool, P: Type) -> Type:
  match flag:
    case False{}: Unit
    case True{}: P

def compact_false_true(-P: Type, impossible: {False{} == True{} : Bool}) -> P:
  %impossible : compact_bool_case(_, P)
  Unit{}

def nonnegative_cmp_step(+bit: Bool, +tail: Cmp, h: {Cmp.is_lt(tail) == False{} : Bool}) ->
  {Cmp.is_lt(Word.cmp.fin(bit, False{}, tail)) == False{} : Bool}:
  match bit tail:
    case _ LT{}: h
    case False{} EQ{}: {==}
    case True{} EQ{}: {==}
    case _ GT{}: {==}

def compare_zero_nonnegative(+width: Nat, +word: Word(width)) ->
  {Cmp.is_lt(Word.cmp(width, word, Word.zero(width))) == False{} : Bool}:
  match width:
    case 0n:
      match word:
        case WNil{}: {==}
    case 1n+tail_width:
      match word:
        case WCon{bit, +tail}:
          nonnegative_cmp_step(bit, Word.cmp(tail_width, tail, Word.zero(tail_width)),
            compare_zero_nonnegative(tail_width, tail))

def nonzero_order(+order: Cmp, no_lt: {Cmp.is_lt(order) == False{} : Bool},
  no_eq: {Cmp.is_eq(order) == False{} : Bool}) -> {order == GT{} : Cmp}:
  match order:
    case GT{}: {==}
    case EQ{}: compact_false_true({EQ{} == GT{} : Cmp}, Equal.sym(Bool, True{}, False{}, no_eq))
    case LT{}: compact_false_true({LT{} == GT{} : Cmp}, Equal.sym(Bool, True{}, False{}, no_lt))

def compact_high_order(+hi: U32, nonzero: {U32.is_eq(hi, 0) == False{} : Bool}) ->
  {U32.cmp(hi, 0) == GT{} : Cmp}:
  match hi:
    case U32{+bits}:
      nonzero_order(Word.cmp(32n, bits, Word.zero(32n)), compare_zero_nonnegative(32n, bits), nonzero)

type ThreeComparisons<order: Cmp> is Type:
  ThreeComparisons{first: {order == GT{} : Cmp}, second: {order == GT{} : Cmp}, third: {order == GT{} : Cmp}}

def repeat_compare(+order: Cmp, h: {order == GT{} : Cmp}) -> ThreeComparisons<order>:
  %Equal.sym(Cmp, order, GT{}, h) : ThreeComparisons<_>
  ThreeComparisons{{==}, {==}, {==}}

def compact_wide_encode.parts(+lo: U32, +hi: U32, orders: ThreeComparisons<U32.cmp(hi, 0)>) ->
  {CompactSize.encode(U64.U64{lo, hi}) == 255 <> U64.to_le_bytes(U64.U64{lo, hi}) : +List<U32>}:
  match orders:
    case ThreeComparisons{first, second, third}:
      +value : U64.U64 = U64.U64{lo, hi}
      +order = U32.cmp(hi, 0)
      %Equal.sym(Cmp, order, GT{}, first) :
        {CompactSize.encode_gt252(U64.cmp_lo_go(_, lo, 252), value) ==
          255 <> U64.to_le_bytes(value) : +List<U32>}
      %Equal.sym(Cmp, order, GT{}, second) :
        {CompactSize.encode_gt65535(U64.cmp_lo_go(_, lo, 65535), value) ==
          255 <> U64.to_le_bytes(value) : +List<U32>}
      %Equal.sym(Cmp, order, GT{}, third) :
        {CompactSize.encode_gt4294967295(U64.cmp_lo_go(_, lo, 4294967295), value) ==
          255 <> U64.to_le_bytes(value) : +List<U32>}
      {==}

def compact_wide_encode(+lo: U32, +hi: U32, order: {U32.cmp(hi, 0) == GT{} : Cmp}) ->
  {CompactSize.encode(U64.U64{lo, hi}) == 255 <> U64.to_le_bytes(U64.U64{lo, hi}) : +List<U32>}:
  compact_wide_encode.parts(lo, hi, repeat_compare(U32.cmp(hi, 0), order))

def compact_read_wide(+lo: U32, +hi: U32, +bytes: +List<U32>, +suffix: Cursor.Cursor,
  decoded: {U64.from_le_bytes(bytes) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>},
  order: {U32.cmp(hi, 0) == GT{} : Cmp}) ->
  {CompactSize.read64_compose(bytes, suffix) == Done{CompactSize.CompactOut{U64.U64{lo, hi}, suffix}} :
    Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  -R = Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>
  +value : U64.U64 = U64.U64{lo, hi}
  %Equal.sym(Maybe<U64.U64>, U64.from_le_bytes(bytes), Some{value}, decoded) :
    {CompactSize.read64_maybe(_, suffix) == Done{CompactSize.CompactOut{value, suffix}} : R}
  %Equal.sym(Cmp, U32.cmp(hi, 0), GT{}, order) :
    {CompactSize.decode_u64_canon(U64.cmp_lo_go(_, lo, 4294967295), value, suffix) ==
      Done{CompactSize.CompactOut{value, suffix}} : R}
  {==}

def compact_reject_low_only.go(+order: Cmp, lo: U32, suffix: Cursor.Cursor,
  bounded: {Cmp.is_gt(order) == False{} : Bool}) ->
  {CompactSize.decode_u64_canon(order, U64.U64{lo, 0}, suffix) == Fail{CompactSize.NonMinimal{}} :
    Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match order:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}:
      compact_false_true(
        {Done{CompactSize.CompactOut{U64.U64{lo, 0}, suffix}} == Fail{CompactSize.NonMinimal{}} :
          Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>},
        Equal.sym(Bool, True{}, False{}, bounded))

def compact_reject_low_only(+lo: U32, +bytes: +List<U32>, +suffix: Cursor.Cursor,
  decoded: {U64.from_le_bytes(bytes) == Some{U64.U64{lo, 0}} : Maybe<U64.U64>},
  bounded: {Cmp.is_gt(U32.cmp(lo, 4294967295)) == False{} : Bool}) ->
  {CompactSize.read64_compose(bytes, suffix) == Fail{CompactSize.NonMinimal{}} :
    Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  %Equal.sym(Maybe<U64.U64>, U64.from_le_bytes(bytes), Some{U64.U64{lo, 0}}, decoded) :
    {CompactSize.read64_maybe(_, suffix) == Fail{CompactSize.NonMinimal{}} :
      Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
  compact_reject_low_only.go(U32.cmp(lo, 4294967295), lo, suffix, bounded)


def low_only_payload(+a: U32, +b: U32, +c: U32, +d: U32,
  valid: {Validated.bytes_ok([a, b, c, d, 0, 0, 0, 0]) == True{} : Bool}) ->
  {U64.from_le_bytes([a, b, c, d, 0, 0, 0, 0]) == Some{U64.U64{U64.reasm_word(a, b, c, d), 0}} : Maybe<U64.U64>}:
  %Equal.sym(Bool, Validated.bytes_ok([a, b, c, d, 0, 0, 0, 0]), True{}, valid) :
    {U64.from_le_maybe(_, [a, b, c, d, 0, 0, 0, 0]) ==
      Some{U64.U64{U64.reasm_word(a, b, c, d), 0}} : Maybe<U64.U64>}
  {==}


def compact_wide_roundtrip.parts(+lo: U32, +hi: U32, +suffix: +List<U32>,
  order: ThreeComparisons<U32.cmp(hi, 0)>,
  le8: {U64.from_le_bytes(U64.to_le_bytes(U64.U64{lo, hi})) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>},
  framed: {CompactSize.decode(Cursor.Cursor{255 <> List.append(&2, U32, U64.to_le_bytes(U64.U64{lo, hi}), suffix)}) ==
    CompactSize.read64_compose(U64.to_le_bytes(U64.U64{lo, hi}), Cursor.Cursor{suffix}) :
      Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}) ->
  {CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{lo, hi}), suffix)}) ==
    Done{CompactSize.CompactOut{U64.U64{lo, hi}, Cursor.Cursor{suffix}}} :
      Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match order:
    case ThreeComparisons{emit, parse, _}:
      +value : U64.U64 = U64.U64{lo, hi}
      +wire = U64.to_le_bytes(value)
      +tail : Cursor.Cursor = Cursor.Cursor{suffix}
      -R = Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>
      %Equal.sym(+List<U32>, CompactSize.encode(value), 255 <> wire, compact_wide_encode(lo, hi, emit)) :
        {CompactSize.decode(Cursor.Cursor{List.append(&2, U32, _, suffix)}) ==
          Done{CompactSize.CompactOut{value, tail}} : R}
      %Equal.sym(R, CompactSize.decode(Cursor.Cursor{255 <> List.append(&2, U32, wire, suffix)}),
        CompactSize.read64_compose(wire, tail), framed) :
        {_ == Done{CompactSize.CompactOut{value, tail}} : R}
      compact_read_wide(lo, hi, wire, tail, le8, parse)

def compact_wide_roundtrip(+lo: U32, +hi: U32, +suffix: +List<U32>,
  order: {U32.cmp(hi, 0) == GT{} : Cmp},
  le8: {U64.from_le_bytes(U64.to_le_bytes(U64.U64{lo, hi})) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>},
  framed: {CompactSize.decode(Cursor.Cursor{255 <> List.append(&2, U32, U64.to_le_bytes(U64.U64{lo, hi}), suffix)}) ==
    CompactSize.read64_compose(U64.to_le_bytes(U64.U64{lo, hi}), Cursor.Cursor{suffix}) :
      Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}) ->
  {CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{lo, hi}), suffix)}) ==
    Done{CompactSize.CompactOut{U64.U64{lo, hi}, Cursor.Cursor{suffix}}} :
      Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  compact_wide_roundtrip.parts(lo, hi, suffix, repeat_compare(U32.cmp(hi, 0), order), le8, framed)
