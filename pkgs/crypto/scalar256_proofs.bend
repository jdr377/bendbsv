import Base
import ../primitives/word_proofs.bend as WP
import ./scalar256.bend as Scalar

# ==============================================================================
# Scalar256 CIOS Emitted-Row and Composition Proofs
# (bsv-plan-scalar-row-proof & bsv-plan-scalar-composition-proof)
#
# Targets: pkgs/crypto/scalar256.bend (secp256k1 scalar field modulo
#   n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
#   16 x 16-bit LE limbs in U32, n' = -n^{-1} mod 2^16 = 45375 = 0xb13f).
#
# Every proof operates on fixed binary Word(n) structures using Base Word.add /
# Word.mul and the polymorphic binary Word ring & carry lemmas in
# pkgs/primitives/word_proofs.bend. No unary Nat magnitudes or domain
# enumerations are used anywhere.
#
# Discharged obligations (superseding the earlier bsv-crypto.3 OPEN ledger):
#   - MAC column exactness and tight 32-bit non-overflow bounds:
#       q = a_j * b_i <= 4294836225,
#       t_j + q <= 4294901760,
#       t_j + q + c <= 4294967295 (exact U32 saturation, zero carry-out),
#       s_j = lo16 < 2^16, k_j = hi16 < 2^16,
#       widened equation: t_j + a_j * b_i + c == lo16 + 2^16 * hi16.
#   - Low-digit cancellation:
#       m = (s0 * 45375) & 65535 => (s0 + m * 16705) & 65535 == 0
#       from (1 + 45375 * 16705) mod 2^16 == 0.
#   - Parameterized emitted CIOS row theorem (`cios_row_emitted_correct`):
#       Under canonical digits (a < n, b_i < 2^16, T < 2n), proves:
#       (a) low-digit cancellation v0 == 0,
#       (b) all Phase 1 / Phase 2 accumulator and outer carry bounds
#           (every q, t, r, u fits U32; t16, u16 <= 131070; s17 <= 1; v17 <= 2),
#       (c) exact widened Word(288n) row equation:
#             T + a * b_i + m * n == 65536 * T_next
#           where a is the full 16-limb operand,
#       (d) outgoing CIOS bound preservation T_next < 2n (so t16_next <= 1),
#       (e) row-0 emitted specialization equivalence to row(zero_state, a, b0).
# ==============================================================================

# --- Fixed-width 16-bit limb vectors and binary Word packing ---

def mul16(k: Nat) -> Nat:
  match k:
    case 0n: 0n
    case 1n+p: Nat.add(16n, mul16(p))

type LVNil is Data:
  LVNil{}

type LVCon<T: Data> is Data:
  LVCon{d: Word(16n), rest: T}

def LimbVec(k: Nat) -> Data:
  match k:
    case 0n: LVNil
    case 1n+p: LVCon<LimbVec(p)>

def pack_limbs(k: Nat, v: LimbVec(k)) -> Word(mul16(k)):
  match k:
    case 0n:
      match v:
        case LVNil{}: WNil{}
    case 1n++p:
      match v:
        case LVCon{d, rest}:
          WP.word_cat(16n, mul16(p), d, pack_limbs(p, rest))

def lv_snoc(k: Nat, v: LimbVec(k), +hi: Word(16n)) -> LimbVec(1n+k):
  match k:
    case 0n:
      match v:
        case LVNil{}: LVCon{hi, LVNil{}}
    case 1n+p:
      match v:
        case LVCon{d, rest}: LVCon{d, lv_snoc(p, rest, hi)}

def lv_zero(k: Nat) -> LimbVec(k):
  match k:
    case 0n: LVNil{}
    case 1n+p: LVCon{Word.zero(16n), lv_zero(p)}

def pack_limbs_zero(k: Nat) -> {pack_limbs(k, lv_zero(k)) == Word.zero(mul16(k)) : Word(mul16(k))}:
  match k:
    case 0n: {==}
    case 1n++p:
      Equal.trans(Word(Nat.add(16n, mul16(p))),
        WP.word_cat(16n, mul16(p), Word.zero(16n), pack_limbs(p, lv_zero(p))),
        WP.word_cat(16n, mul16(p), Word.zero(16n), Word.zero(mul16(p))),
        Word.zero(Nat.add(16n, mul16(p))),
        Equal.cong(Word(mul16(p)), Word(Nat.add(16n, mul16(p))),
          w => WP.word_cat(16n, mul16(p), Word.zero(16n), w),
          pack_limbs(p, lv_zero(p)), Word.zero(mul16(p)), pack_limbs_zero(p)),
        WP.word_zext_zero(16n, mul16(p)))

# --- U32 <-> Word(16n) helpers ---

def w16_to_u32(+d: Word(16n)) -> U32:
  U32{WP.word_zext(16n, 16n, d)}

def u32_lo16(+x: U32) -> Word(16n):
  WP.word_lo(16n, 16n, WP.u32_data(x))

def u32_hi16(+x: U32) -> Word(16n):
  WP.word_hi(16n, 16n, WP.u32_data(x))

# --- Section 1: Exact 16x16 -> 32-bit MAC Column Lemma ---

# Constant 65535 as Word(32n) and 4294836225 = 65535*65535 as Word(32n).
def w32_65535() -> Word(32n):
  WP.word_zext(16n, 16n, WP.word_ones(16n))

def w32_max_prod() -> Word(32n):
  Word.mul(32n, w32_65535(), w32_65535())

def w32_max_prod_eq() -> {w32_max_prod() == WP.u32_data(4294836225) : Word(32n)}:
  {==}

def w32_max_prod_plus_65535_eq() -> {Word.add(32n, w32_max_prod(), w32_65535()) == WP.u32_data(4294901760) : Word(32n)}:
  {==}

def w32_max_mac_eq() -> {Word.add(32n, Word.add(32n, w32_max_prod(), w32_65535()), w32_65535()) == WP.u32_data(4294967295) : Word(32n)}:
  {==}

# Every 16-bit zero-extended word has word_shl_safe(16n, 32n, zext16(b)) == True{}.
# Proved directly by matching the 16 bits of b (0 branching, pure symbolic Bool variables).
def word_shl_safe_16_32(+b: Word(16n)) ->
  {WP.word_shl_safe(16n, 32n, WP.word_zext(16n, 16n, b)) == True{} : Bool}:
  match b:
    case WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WNil{}}}}}}}}}}}}}}}}}:
      {==}

# Every 16-bit zero-extended word satisfies word_le(32n, zext16(x), w32_65535()) == True{}.
def w32_zext16_le_65535(+x: Word(16n)) ->
  {WP.word_le(32n, WP.word_zext(16n, 16n, x), w32_65535()) == True{} : Bool}:
  +hcmp = WP.word_cmp_cat(16n, 16n, x, Word.zero(16n), WP.word_ones(16n), Word.zero(16n))
  +h0 = Equal.cong(Cmp, Cmp, c => WP.cmp_lex(c, Word.cmp(16n, x, WP.word_ones(16n))),
    Word.cmp(16n, Word.zero(16n), Word.zero(16n)), EQ{}, WP.word_cmp_refl(16n, Word.zero(16n)))
  Equal.trans(Bool, WP.word_le(32n, WP.word_zext(16n, 16n, x), w32_65535()),
    WP.word_le(16n, x, WP.word_ones(16n)), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le,
      Word.cmp(32n, WP.word_zext(16n, 16n, x), w32_65535()),
      Word.cmp(16n, x, WP.word_ones(16n)),
      Equal.trans(Cmp, Word.cmp(32n, WP.word_zext(16n, 16n, x), w32_65535()),
        WP.cmp_lex(Word.cmp(16n, Word.zero(16n), Word.zero(16n)), Word.cmp(16n, x, WP.word_ones(16n))),
        Word.cmp(16n, x, WP.word_ones(16n)), hcmp, h0)),
    WP.word_cmp_le_ones(16n, x))

def word_zext_assoc_16_16(+r: Nat, +x: Word(16n)) ->
  {WP.word_zext(32n, r, WP.word_zext(16n, 16n, x)) == WP.word_zext(16n, Nat.add(16n, r), x) : Word(Nat.add(32n, r))}:
  match x:
    case WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}:
      Equal.cong(Word(Nat.add(16n, r)), Word(Nat.add(32n, r)),
        w => WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, w}}}}}}}}}}}}}}}},
        WP.word_zext(16n, r, Word.zero(16n)), Word.zero(Nat.add(16n, r)), WP.word_zext_zero(16n, r))

def word_mul16_zext.unpack(+r: Nat, +a: Word(16n), +b: Word(16n),
  res: WP.MulZextResult<16n, 32n, r, a, WP.word_zext(16n, 16n, b)>) ->
  {Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b)) ==
    WP.word_zext(32n, r, Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b))) : Word(Nat.add(32n, r))}:
  match res:
    case WP.MulZextOk{_, _, hz}:
      +z_a32 = WP.word_zext(16n, 16n, a)
      +z_b32 = WP.word_zext(16n, 16n, b)
      +z_ar = WP.word_zext(16n, Nat.add(16n, r), a)
      +z_br = WP.word_zext(16n, Nat.add(16n, r), b)
      +hbr = word_zext_assoc_16_16(r, b)
      +s1 = WP.word_mul_go_zext_a(16n, Nat.add(16n, r), Nat.add(32n, r), a, z_br)
      +s2 = Equal.cong(Word(Nat.add(32n, r)), Word(Nat.add(32n, r)),
        w => Word.mul.go(Nat.add(32n, r), 16n, a, w, Word.zero(Nat.add(32n, r))),
        z_br, WP.word_zext(32n, r, z_b32),
        Equal.sym(Word(Nat.add(32n, r)), WP.word_zext(32n, r, z_b32), z_br, hbr))
      +s3 = Equal.cong(Word(32n), Word(Nat.add(32n, r)), w => WP.word_zext(32n, r, w),
        Word.mul.go(32n, 16n, a, z_b32, Word.zero(32n)),
        Word.mul(32n, z_a32, z_b32),
        Equal.sym(Word(32n), Word.mul(32n, z_a32, z_b32), Word.mul.go(32n, 16n, a, z_b32, Word.zero(32n)),
          WP.word_mul_go_zext_a(16n, 16n, 32n, a, z_b32)))
      Equal.trans(Word(Nat.add(32n, r)),
        Word.mul(Nat.add(32n, r), z_ar, z_br),
        Word.mul.go(Nat.add(32n, r), 16n, a, z_br, Word.zero(Nat.add(32n, r))),
        WP.word_zext(32n, r, Word.mul(32n, z_a32, z_b32)),
        s1, Equal.trans(Word(Nat.add(32n, r)),
          Word.mul.go(Nat.add(32n, r), 16n, a, z_br, Word.zero(Nat.add(32n, r))),
          Word.mul.go(Nat.add(32n, r), 16n, a, WP.word_zext(32n, r, z_b32), Word.zero(Nat.add(32n, r))),
          WP.word_zext(32n, r, Word.mul(32n, z_a32, z_b32)),
          s2, Equal.trans(Word(Nat.add(32n, r)),
            Word.mul.go(Nat.add(32n, r), 16n, a, WP.word_zext(32n, r, z_b32), Word.zero(Nat.add(32n, r))),
            WP.word_zext(32n, r, Word.mul.go(32n, 16n, a, z_b32, Word.zero(32n))),
            WP.word_zext(32n, r, Word.mul(32n, z_a32, z_b32)), hz, s3)))

# Zero-extension of a 16x16 product into ANY Word(32n + r) is exact:
def word_mul16_zext(+r: Nat, +a: Word(16n), +b: Word(16n)) ->
  {Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b)) ==
    WP.word_zext(32n, r, Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b))) : Word(Nat.add(32n, r))}:
  word_mul16_zext.unpack(r, a, b, WP.word_mul_go_zext_bound(16n, 32n, r, a, WP.word_zext(16n, 16n, b), word_shl_safe_16_32(b)))

# Tight 16x16 product bound: a * b <= 65535 * 65535 = 4294836225 in Word(32n).
# Proved via the exact non-overflowing slack decomposition in Word(34n):
#   a*b + (not a)*b == 65535*b, and 65535*b + 65535*(not b) == 65535*65535.
def word_add_zext_carry_from_zext(+n: Nat, +r: Nat, +a: Word(n), +b: Word(n), +s: Word(n),
  heq: {Word.add(Nat.add(n, r), WP.word_zext(n, r, a), WP.word_zext(n, r, b)) == WP.word_zext(n, r, s) : Word(Nat.add(n, r))},
  +hr: {Word.zero(r) == Word.zero(r) : Word(r)}) ->
  {WP.word_cat(n, r, Word.add(n, a, b), Word.adc(r, Word.zero(r), Word.zero(r), False{}, WP.word_add_carry(n, a, b))) ==
    WP.word_zext(n, r, s) : Word(Nat.add(n, r))}:
  Equal.trans(Word(Nat.add(n, r)),
    WP.word_cat(n, r, Word.add(n, a, b), Word.adc(r, Word.zero(r), Word.zero(r), False{}, WP.word_add_carry(n, a, b))),
    Word.add(Nat.add(n, r), WP.word_zext(n, r, a), WP.word_zext(n, r, b)),
    WP.word_zext(n, r, s),
    Equal.sym(Word(Nat.add(n, r)),
      Word.add(Nat.add(n, r), WP.word_zext(n, r, a), WP.word_zext(n, r, b)),
      WP.word_cat(n, r, Word.add(n, a, b), Word.adc(r, Word.zero(r), Word.zero(r), False{}, WP.word_add_carry(n, a, b))),
      WP.word_adc_cat(n, r, a, Word.zero(r), b, Word.zero(r), False{})),
    heq)

def word_add_zext1_no_carry(+n: Nat, +a: Word(n), +b: Word(n), +s: Word(n),
  heq: {Word.add(Nat.add(n, 1n), WP.word_zext(n, 1n, a), WP.word_zext(n, 1n, b)) == WP.word_zext(n, 1n, s) : Word(Nat.add(n, 1n))}) ->
  ({WP.word_add_carry(n, a, b) == False{} : Bool} & {Word.add(n, a, b) == s : Word(n)}):
  +hcat = word_add_zext_carry_from_zext(n, 1n, a, b, s, heq, {==})
  +hlo = Equal.trans(Word(n), Word.add(n, a, b),
    WP.word_lo(n, 1n, WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
    s,
    Equal.sym(Word(n),
      WP.word_lo(n, 1n, WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
      Word.add(n, a, b),
      WP.word_lo_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
    Equal.trans(Word(n),
      WP.word_lo(n, 1n, WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
      WP.word_lo(n, 1n, WP.word_zext(n, 1n, s)), s,
      Equal.cong(Word(Nat.add(n, 1n)), Word(n), w => WP.word_lo(n, 1n, w),
        WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b))),
        WP.word_zext(n, 1n, s), hcat),
      WP.word_lo_cat(n, 1n, s, Word.zero(1n))))
  +hhi = Equal.trans(Word(1n),
    Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)),
    WP.word_hi(n, 1n, WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
    Word.zero(1n),
    Equal.sym(Word(1n),
      WP.word_hi(n, 1n, WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
      Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)),
      WP.word_hi_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
    Equal.trans(Word(1n),
      WP.word_hi(n, 1n, WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)))),
      WP.word_hi(n, 1n, WP.word_zext(n, 1n, s)), Word.zero(1n),
      Equal.cong(Word(Nat.add(n, 1n)), Word(1n), w => WP.word_hi(n, 1n, w),
        WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b))),
        WP.word_zext(n, 1n, s), hcat),
      WP.word_hi_cat(n, 1n, s, Word.zero(1n))))
  +hnc = Equal.trans(Bool, WP.word_add_carry(n, a, b),
    WP.word1_head(Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b))), False{},
    WP.word_adc1_zero_head(WP.word_add_carry(n, a, b)),
    Equal.cong(Word(1n), Bool, WP.word1_head,
      Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b)), Word.zero(1n), hhi))
  (hnc, hlo)

def word_add_not_zext16(+r: Nat, +x: Word(16n)) ->
  {Word.add(Nat.add(16n, r), WP.word_zext(16n, r, x), WP.word_zext(16n, r, WP.word_not(16n, x))) ==
    WP.word_zext(16n, r, WP.word_ones(16n)) : Word(Nat.add(16n, r))}:
  Equal.trans(Word(Nat.add(16n, r)),
    Word.add(Nat.add(16n, r), WP.word_zext(16n, r, x), WP.word_zext(16n, r, WP.word_not(16n, x))),
    WP.word_zext(16n, r, Word.add(16n, x, WP.word_not(16n, x))),
    WP.word_zext(16n, r, WP.word_ones(16n)),
    WP.word_add_zext_no_carry(16n, r, x, WP.word_not(16n, x),
      WP.word_le_not_imp_carry_false(16n, x, WP.word_not(16n, x),
        Equal.trans(Bool, WP.word_le(16n, x, WP.word_not(16n, WP.word_not(16n, x))), WP.word_le(16n, x, x), True{},
          Equal.cong(Word(16n), Bool, w => WP.word_le(16n, x, w), WP.word_not(16n, WP.word_not(16n, x)), x, WP.word_not_invol(16n, x)),
          WP.word_le_refl(16n, x)))),
    Equal.cong(Word(16n), Word(Nat.add(16n, r)), w => WP.word_zext(16n, r, w),
      Word.add(16n, x, WP.word_not(16n, x)), WP.word_ones(16n), WP.word_add_not(16n, x)))

def word_mul16_le_step.fin(+p1: Word(32n), +p2: Word(32n), +pm: Word(32n),
  pair: ({WP.word_add_carry(32n, p1, p2) == False{} : Bool} & {Word.add(32n, p1, p2) == pm : Word(32n)})) ->
  {WP.word_le(32n, p1, pm) == True{} : Bool}:
  match pair:
    case (hnc, hsum):
      Equal.trans(Bool, WP.word_le(32n, p1, pm), WP.word_le(32n, p1, Word.add(32n, p1, p2)), True{},
        Equal.cong(Word(32n), Bool, w => WP.word_le(32n, p1, w), pm, Word.add(32n, p1, p2),
          Equal.sym(Word(32n), Word.add(32n, p1, p2), pm, hsum)),
        WP.word_le_add_r(32n, p1, p2, hnc))

def word_mul16_le_step(+a: Word(16n), +b: Word(16n)) ->
  {WP.word_le(32n, Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b)),
    Word.mul(32n, w32_65535(), WP.word_zext(16n, 16n, b))) == True{} : Bool}:
  +a33 = WP.word_zext(16n, 17n, a)
  +na33 = WP.word_zext(16n, 17n, WP.word_not(16n, a))
  +b33 = WP.word_zext(16n, 17n, b)
  +m33 = WP.word_zext(16n, 17n, WP.word_ones(16n))
  +p1 = Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b))
  +p2 = Word.mul(32n, WP.word_zext(16n, 16n, WP.word_not(16n, a)), WP.word_zext(16n, 16n, b))
  +pm = Word.mul(32n, w32_65535(), WP.word_zext(16n, 16n, b))
  +heq33 = Equal.trans(Word(33n),
    Word.add(33n, WP.word_zext(32n, 1n, p1), WP.word_zext(32n, 1n, p2)),
    Word.add(33n, Word.mul(33n, a33, b33), Word.mul(33n, na33, b33)),
    WP.word_zext(32n, 1n, pm),
    Equal.trans(Word(33n),
      Word.add(33n, WP.word_zext(32n, 1n, p1), WP.word_zext(32n, 1n, p2)),
      Word.add(33n, Word.mul(33n, a33, b33), WP.word_zext(32n, 1n, p2)),
      Word.add(33n, Word.mul(33n, a33, b33), Word.mul(33n, na33, b33)),
      Equal.cong(Word(33n), Word(33n), w => Word.add(33n, w, WP.word_zext(32n, 1n, p2)),
        WP.word_zext(32n, 1n, p1), Word.mul(33n, a33, b33),
        Equal.sym(Word(33n), Word.mul(33n, a33, b33), WP.word_zext(32n, 1n, p1), word_mul16_zext(1n, a, b))),
      Equal.cong(Word(33n), Word(33n), w => Word.add(33n, Word.mul(33n, a33, b33), w),
        WP.word_zext(32n, 1n, p2), Word.mul(33n, na33, b33),
        Equal.sym(Word(33n), Word.mul(33n, na33, b33), WP.word_zext(32n, 1n, p2), word_mul16_zext(1n, WP.word_not(16n, a), b)))),
    Equal.trans(Word(33n),
      Word.add(33n, Word.mul(33n, a33, b33), Word.mul(33n, na33, b33)),
      Word.mul(33n, Word.add(33n, a33, na33), b33),
      WP.word_zext(32n, 1n, pm),
      Equal.sym(Word(33n), Word.mul(33n, Word.add(33n, a33, na33), b33),
        Word.add(33n, Word.mul(33n, a33, b33), Word.mul(33n, na33, b33)), WP.word_mul_distrib_l(33n, a33, na33, b33)),
      Equal.trans(Word(33n), Word.mul(33n, Word.add(33n, a33, na33), b33), Word.mul(33n, m33, b33), WP.word_zext(32n, 1n, pm),
        Equal.cong(Word(33n), Word(33n), w => Word.mul(33n, w, b33), Word.add(33n, a33, na33), m33, word_add_not_zext16(17n, a)),
        word_mul16_zext(1n, WP.word_ones(16n), b))))
  pair = word_add_zext1_no_carry(32n, p1, p2, pm, heq33)
  word_mul16_le_step.fin(p1, p2, pm, pair)

def word_mul16_le_max(+a: Word(16n), +b: Word(16n)) ->
  {WP.word_le(32n, Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b)), w32_max_prod()) == True{} : Bool}:
  +h1 = word_mul16_le_step(a, b)
  +h2 = word_mul16_le_step(b, WP.word_ones(16n))
  +h2c = Equal.trans(Bool,
    WP.word_le(32n, Word.mul(32n, w32_65535(), WP.word_zext(16n, 16n, b)), w32_max_prod()),
    WP.word_le(32n, Word.mul(32n, WP.word_zext(16n, 16n, b), w32_65535()), w32_max_prod()), True{},
    Equal.cong(Word(32n), Bool, w => WP.word_le(32n, w, w32_max_prod()),
      Word.mul(32n, w32_65535(), WP.word_zext(16n, 16n, b)),
      Word.mul(32n, WP.word_zext(16n, 16n, b), w32_65535()),
      WP.word_mul_comm(32n, w32_65535(), WP.word_zext(16n, 16n, b))), h2)
  WP.word_le_trans(32n,
    Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b)),
    Word.mul(32n, w32_65535(), WP.word_zext(16n, 16n, b)),
    w32_max_prod(), h1, h2c)

# MAC column theorem: for ANY four 16-bit limbs t, a, b, c and ANY extra width r:
#   q = a * b fits in U32 (<= 4294836225),
#   tq = t + q fits in U32 (no carry, <= 4294901760),
#   u = tq + c fits in U32 (no carry, <= 4294967295),
#   lo = u & 65535, hi = u >> 16 are both 16-bit limbs,
#   and in Word(32n + r):
#     zext(t) + zext(a)*zext(b) + zext(c) == zext(lo) + shl16(zext(hi))!
type Mac32Proof<+r: Nat, +t: Word(16n), +a: Word(16n), +b: Word(16n), +c: Word(16n)> is Type:
  Mac32Ok{
    q_bound: {WP.word_le(32n, WP.u32_data((w16_to_u32(a) * w16_to_u32(b) : U32)), WP.u32_data(4294836225)) == True{} : Bool},
    tq_nc: {WP.word_add_carry(32n, WP.word_zext(16n, 16n, t), WP.u32_data((w16_to_u32(a) * w16_to_u32(b) : U32))) == False{} : Bool},
    u_nc: {WP.word_add_carry(32n, WP.u32_data((w16_to_u32(t) + (w16_to_u32(a) * w16_to_u32(b) : U32) : U32)), WP.word_zext(16n, 16n, c)) == False{} : Bool},
    lo_eq: {U32.and(((w16_to_u32(t) + (w16_to_u32(a) * w16_to_u32(b) : U32) : U32) + w16_to_u32(c) : U32), 65535) ==
      w16_to_u32(u32_lo16(((w16_to_u32(t) + (w16_to_u32(a) * w16_to_u32(b) : U32) : U32) + w16_to_u32(c) : U32))) : U32},
    hi_eq: {U32.shrn(((w16_to_u32(t) + (w16_to_u32(a) * w16_to_u32(b) : U32) : U32) + w16_to_u32(c) : U32), 16n) ==
      w16_to_u32(u32_hi16(((w16_to_u32(t) + (w16_to_u32(a) * w16_to_u32(b) : U32) : U32) + w16_to_u32(c) : U32))) : U32},
    wide_eq: {Word.add(Nat.add(32n, r),
        Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
          Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
        WP.word_zext(16n, Nat.add(16n, r), c)) ==
      WP.word_zext(32n, r, WP.u32_data(((w16_to_u32(t) + (w16_to_u32(a) * w16_to_u32(b) : U32) : U32) + w16_to_u32(c) : U32))) : Word(Nat.add(32n, r))}
  }

def mac32_exact(+r: Nat, +t: Word(16n), +a: Word(16n), +b: Word(16n), +c: Word(16n)) ->
  Mac32Proof<r, t, a, b, c>:
  +t32 = WP.word_zext(16n, 16n, t)
  +c32 = WP.word_zext(16n, 16n, c)
  +q32 = Word.mul(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b))
  +tq32 = Word.add(32n, t32, q32)
  +u32 = Word.add(32n, tq32, c32)
  +hq_le = word_mul16_le_max(a, b)
  +ht_le = w32_zext16_le_65535(t)
  +hc_le = w32_zext16_le_65535(c)
  +htq_nc = WP.word_add_carry_mono(32n, t32, w32_65535(), q32, w32_max_prod(), ht_le, hq_le, {==})
  +htq_le = WP.word_add_le_mono(32n, t32, w32_65535(), q32, w32_max_prod(), ht_le, hq_le, {==})
  +hu_nc = WP.word_add_carry_mono(32n, tq32, Word.add(32n, w32_65535(), w32_max_prod()), c32, w32_65535(), htq_le, hc_le, {==})
  +s_t = Equal.sym(Word(Nat.add(32n, r)), WP.word_zext(32n, r, t32), WP.word_zext(16n, Nat.add(16n, r), t), word_zext_assoc_16_16(r, t))
  +s_c = Equal.sym(Word(Nat.add(32n, r)), WP.word_zext(32n, r, c32), WP.word_zext(16n, Nat.add(16n, r), c), word_zext_assoc_16_16(r, c))
  +s_q = word_mul16_zext(r, a, b)
  +s_tq = Equal.trans(Word(Nat.add(32n, r)),
    Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
      Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
    Word.add(Nat.add(32n, r), WP.word_zext(32n, r, t32), WP.word_zext(32n, r, q32)),
    WP.word_zext(32n, r, tq32),
    Equal.trans(Word(Nat.add(32n, r)),
      Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
        Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
      Word.add(Nat.add(32n, r), WP.word_zext(32n, r, t32),
        Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
      Word.add(Nat.add(32n, r), WP.word_zext(32n, r, t32), WP.word_zext(32n, r, q32)),
      Equal.cong(Word(Nat.add(32n, r)), Word(Nat.add(32n, r)),
        w => Word.add(Nat.add(32n, r), w, Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
        WP.word_zext(16n, Nat.add(16n, r), t), WP.word_zext(32n, r, t32), s_t),
      Equal.cong(Word(Nat.add(32n, r)), Word(Nat.add(32n, r)),
        w => Word.add(Nat.add(32n, r), WP.word_zext(32n, r, t32), w),
        Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b)),
        WP.word_zext(32n, r, q32), s_q)),
    WP.word_add_zext_no_carry(32n, r, t32, q32, htq_nc))
  +s_u = Equal.trans(Word(Nat.add(32n, r)),
    Word.add(Nat.add(32n, r),
      Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
        Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
      WP.word_zext(16n, Nat.add(16n, r), c)),
    Word.add(Nat.add(32n, r), WP.word_zext(32n, r, tq32), WP.word_zext(32n, r, c32)),
    WP.word_zext(32n, r, u32),
    Equal.trans(Word(Nat.add(32n, r)),
      Word.add(Nat.add(32n, r),
        Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
          Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
        WP.word_zext(16n, Nat.add(16n, r), c)),
      Word.add(Nat.add(32n, r), WP.word_zext(32n, r, tq32), WP.word_zext(16n, Nat.add(16n, r), c)),
      Word.add(Nat.add(32n, r), WP.word_zext(32n, r, tq32), WP.word_zext(32n, r, c32)),
      Equal.cong(Word(Nat.add(32n, r)), Word(Nat.add(32n, r)),
        w => Word.add(Nat.add(32n, r), w, WP.word_zext(16n, Nat.add(16n, r), c)),
        Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
          Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), b))),
        WP.word_zext(32n, r, tq32), s_tq),
      Equal.cong(Word(Nat.add(32n, r)), Word(Nat.add(32n, r)),
        w => Word.add(Nat.add(32n, r), WP.word_zext(32n, r, tq32), w),
        WP.word_zext(16n, Nat.add(16n, r), c), WP.word_zext(32n, r, c32), s_c)),
    WP.word_add_zext_no_carry(32n, r, tq32, c32, hu_nc))
  Mac32Ok{
    hq_le,
    htq_nc,
    hu_nc,
    WP.u32_and_65535_eq_zext_lo16(U32{u32}),
    WP.u32_shrn_16_eq_zext_hi16(U32{u32}),
    s_u
  }

# --- Section 2: Low-Digit Cancellation (m = s0 * 45375 mod 2^16 => v0 == 0) ---

def n0_w16() -> Word(16n):
  u32_lo16(16705)

def n0inv_w16() -> Word(16n):
  u32_lo16(45375)

def n0_mul_n0inv_plus_one_zero() ->
  {Word.add(16n, WP.word_one(16n), Word.mul(16n, n0inv_w16(), n0_w16())) == Word.zero(16n) : Word(16n)}:
  {==}

def low_digit_cancels_w16(+s0: Word(16n)) ->
  {Word.add(16n, s0, Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16())) == Word.zero(16n) : Word(16n)}:
  +s1 = Equal.cong(Word(16n), Word(16n), w => Word.add(16n, s0, w),
    Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16()),
    Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16())),
    WP.word_mul_assoc(16n, s0, n0inv_w16(), n0_w16()))
  +s2 = Equal.cong(Word(16n), Word(16n), w => Word.add(16n, w, Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16()))),
    s0, Word.mul(16n, s0, WP.word_one(16n)),
    Equal.sym(Word(16n), Word.mul(16n, s0, WP.word_one(16n)), s0, WP.word_mul_one_r(16n, s0)))
  +s3 = Equal.sym(Word(16n),
    Word.mul(16n, s0, Word.add(16n, WP.word_one(16n), Word.mul(16n, n0inv_w16(), n0_w16()))),
    Word.add(16n, Word.mul(16n, s0, WP.word_one(16n)), Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16()))),
    WP.word_mul_distrib_r(16n, s0, WP.word_one(16n), Word.mul(16n, n0inv_w16(), n0_w16())))
  +s4 = Equal.cong(Word(16n), Word(16n), w => Word.mul(16n, s0, w),
    Word.add(16n, WP.word_one(16n), Word.mul(16n, n0inv_w16(), n0_w16())),
    Word.zero(16n), n0_mul_n0inv_plus_one_zero())
  Equal.trans(Word(16n), Word.add(16n, s0, Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16())),
    Word.add(16n, s0, Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16()))), Word.zero(16n),
    s1, Equal.trans(Word(16n), Word.add(16n, s0, Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16()))),
      Word.add(16n, Word.mul(16n, s0, WP.word_one(16n)), Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16()))), Word.zero(16n),
      s2, Equal.trans(Word(16n), Word.add(16n, Word.mul(16n, s0, WP.word_one(16n)), Word.mul(16n, s0, Word.mul(16n, n0inv_w16(), n0_w16()))),
        Word.mul(16n, s0, Word.add(16n, WP.word_one(16n), Word.mul(16n, n0inv_w16(), n0_w16()))), Word.zero(16n),
        s3, Equal.trans(Word(16n), Word.mul(16n, s0, Word.add(16n, WP.word_one(16n), Word.mul(16n, n0inv_w16(), n0_w16()))),
          Word.mul(16n, s0, Word.zero(16n)), Word.zero(16n), s4, WP.word_mul_zero_r(16n, s0)))))

# Emitted U32 low-digit cancellation:
def low_digit_cancels_u32(+s0: Word(16n)) ->
  {U32.and((w16_to_u32(s0) + (U32.and((w16_to_u32(s0) * 45375 : U32), 65535) * 16705 : U32) : U32), 65535) == 0 : U32}:
  +s0_u = w16_to_u32(s0)
  +m_u = U32.and((s0_u * 45375 : U32), 65535)
  +m_lo = u32_lo16((s0_u * 45375 : U32))
  +hm_u = WP.u32_and_65535_eq_zext_lo16((s0_u * 45375 : U32))
  +hm_16 = Equal.trans(Word(16n), m_lo, Word.mul(16n, WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, s0)), n0inv_w16()),
    Word.mul(16n, s0, n0inv_w16()),
    WP.word_lo_mul(16n, 16n, WP.word_zext(16n, 16n, s0), WP.u32_data(45375)),
    Equal.cong(Word(16n), Word(16n), w => Word.mul(16n, w, n0inv_w16()),
      WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, s0)), s0, WP.word_lo_cat(16n, 16n, s0, Word.zero(16n))))
  +u0 = (s0_u + (m_u * 16705 : U32) : U32)
  +h_and = WP.u32_and_65535_eq_zext_lo16(u0)
  +h_lo_u0 = Equal.trans(Word(16n), u32_lo16(u0),
    Word.add(16n, WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, s0)), WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705)))),
    Word.zero(16n),
    WP.word_lo_add(16n, 16n, WP.word_zext(16n, 16n, s0), Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705))),
    Equal.trans(Word(16n),
      Word.add(16n, WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, s0)), WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705)))),
      Word.add(16n, s0, Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16())),
      Word.zero(16n),
      Equal.trans(Word(16n),
        Word.add(16n, WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, s0)), WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705)))),
        Word.add(16n, s0, WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705)))),
        Word.add(16n, s0, Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16())),
        Equal.cong(Word(16n), Word(16n), w => Word.add(16n, w, WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705)))),
          WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, s0)), s0, WP.word_lo_cat(16n, 16n, s0, Word.zero(16n))),
        Equal.cong(Word(16n), Word(16n), w => Word.add(16n, s0, w),
          WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705))),
          Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16()),
          Equal.trans(Word(16n),
            WP.word_lo(16n, 16n, Word.mul(32n, WP.u32_data(m_u), WP.u32_data(16705))),
            Word.mul(16n, WP.word_lo(16n, 16n, WP.u32_data(m_u)), n0_w16()),
            Word.mul(16n, Word.mul(16n, s0, n0inv_w16()), n0_w16()),
            WP.word_lo_mul(16n, 16n, WP.u32_data(m_u), WP.u32_data(16705)),
            Equal.cong(Word(16n), Word(16n), w => Word.mul(16n, w, n0_w16()),
              WP.word_lo(16n, 16n, WP.u32_data(m_u)), Word.mul(16n, s0, n0inv_w16()),
              Equal.trans(Word(16n), WP.word_lo(16n, 16n, WP.u32_data(m_u)),
                WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, m_lo)), Word.mul(16n, s0, n0inv_w16()),
                Equal.cong(U32, Word(16n), z => u32_lo16(z), m_u, w16_to_u32(m_lo), hm_u),
                Equal.trans(Word(16n), WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, m_lo)), m_lo, Word.mul(16n, s0, n0inv_w16()),
                  WP.word_lo_cat(16n, 16n, m_lo, Word.zero(16n)), hm_16)))))),
      low_digit_cancels_w16(s0)))
  Equal.trans(U32, U32.and(u0, 65535), w16_to_u32(u32_lo16(u0)), 0,
    h_and, Equal.cong(Word(16n), U32, w => w16_to_u32(w), u32_lo16(u0), Word.zero(16n), h_lo_u0))

# --- Section 3: Parameterized k-Column MAC Chain & Outer Carry Fold ---

def pack_padded(+k: Nat, v: LimbVec(k), +top: Word(16n)) -> Word(mul16(1n+k)):
  pack_limbs(1n+k, lv_snoc(k, v, top))

def word_cat_nil_16(+x: Word(16n)) -> {WP.word_cat(16n, 0n, x, WNil{}) == x : Word(16n)}:
  match x:
    case WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def mac_col_u(+t: Word(16n), +x: Word(16n), +y: Word(16n), +c: Word(16n)) -> U32:
  ((w16_to_u32(t) + (w16_to_u32(x) * w16_to_u32(y) : U32) : U32) + w16_to_u32(c) : U32)

type MacVecOut<k: Nat> is Data:
  MacVecOut{out: LimbVec(k), carry: Word(16n)}

def mac_vec.cons(+p: Nat, +lo: Word(16n), r: MacVecOut<p>) -> MacVecOut<1n+p>:
  match r:
    case MacVecOut{orest, cout}:
      MacVecOut{LVCon{lo, orest}, cout}

def mac_vec(+k: Nat, ts: LimbVec(k), xs: LimbVec(k), +y: Word(16n), +c: Word(16n)) -> MacVecOut<k>:
  match k:
    case 0n:
      match ts xs:
        case LVNil{} LVNil{}: MacVecOut{LVNil{}, c}
    case 1n++p:
      match ts xs:
        case LVCon{t0, trest} LVCon{x0, xrest}:
          +u = mac_col_u(t0, x0, y, c)
          mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))

def word_cat_assoc_16_16(+r: Nat, +a: Word(16n), +b: Word(16n), +c: Word(r)) ->
  {WP.word_cat(32n, r, WP.word_cat(16n, 16n, a, b), c) ==
    WP.word_cat(16n, Nat.add(16n, r), a, WP.word_cat(16n, r, b, c)) : Word(Nat.add(32n, r))}:
  match a:
    case WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def word_zext32_eq_cat16(+r: Nat, +w: Word(32n)) ->
  {WP.word_zext(32n, r, w) ==
    WP.word_cat(16n, Nat.add(16n, r), WP.word_lo(16n, 16n, w), WP.word_zext(16n, r, WP.word_hi(16n, 16n, w))) : Word(Nat.add(32n, r))}:
  +s1 = Equal.cong(Word(32n), Word(Nat.add(32n, r)), v => WP.word_zext(32n, r, v),
    w, WP.word_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w)),
    Equal.sym(Word(32n), WP.word_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w)), w, WP.word_cat_lo_hi(16n, 16n, w)))
  Equal.trans(Word(Nat.add(32n, r)),
    WP.word_zext(32n, r, w),
    WP.word_zext(32n, r, WP.word_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w))),
    WP.word_cat(16n, Nat.add(16n, r), WP.word_lo(16n, 16n, w), WP.word_zext(16n, r, WP.word_hi(16n, 16n, w))),
    s1, word_cat_assoc_16_16(r, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w), Word.zero(r)))

def word_mul_shl16_zext16(+r: Nat, +a: Word(Nat.add(16n, r)), +y: Word(16n)) ->
  {Word.mul(Nat.add(32n, r), WP.word_shl_k(16n, Nat.add(16n, r), a), WP.word_zext(16n, Nat.add(16n, r), y)) ==
    WP.word_shl_k(16n, Nat.add(16n, r), Word.mul(Nat.add(16n, r), a, WP.word_zext(16n, r, y))) : Word(Nat.add(32n, r))}:
  +n1 = Nat.add(16n, r)
  +n2 = Nat.add(32n, r)
  +s1 = WP.word_mul_comm(n2, WP.word_shl_k(16n, n1, a), WP.word_zext(16n, n1, y))
  +s2 = WP.word_mul_go_zext_a(16n, n1, n2, y, WP.word_shl_k(16n, n1, a))
  +s3 = WP.word_mul_go_shl_k(16n, n1, 16n, y, a)
  +s4 = Equal.cong(Word(n1), Word(n2), w => WP.word_shl_k(16n, n1, w),
    Word.mul.go(n1, 16n, y, a, Word.zero(n1)),
    Word.mul(n1, a, WP.word_zext(16n, r, y)),
    Equal.trans(Word(n1), Word.mul.go(n1, 16n, y, a, Word.zero(n1)),
      Word.mul(n1, WP.word_zext(16n, r, y), a), Word.mul(n1, a, WP.word_zext(16n, r, y)),
      Equal.sym(Word(n1), Word.mul(n1, WP.word_zext(16n, r, y), a), Word.mul.go(n1, 16n, y, a, Word.zero(n1)),
        WP.word_mul_go_zext_a(16n, r, n1, y, a)),
      WP.word_mul_comm(n1, WP.word_zext(16n, r, y), a)))
  Equal.trans(Word(n2),
    Word.mul(n2, WP.word_shl_k(16n, n1, a), WP.word_zext(16n, n1, y)),
    Word.mul(n2, WP.word_zext(16n, n1, y), WP.word_shl_k(16n, n1, a)),
    WP.word_shl_k(16n, n1, Word.mul(n1, a, WP.word_zext(16n, r, y))),
    s1, Equal.trans(Word(n2),
      Word.mul(n2, WP.word_zext(16n, n1, y), WP.word_shl_k(16n, n1, a)),
      Word.mul.go(n2, 16n, y, WP.word_shl_k(16n, n1, a), Word.zero(n2)),
      WP.word_shl_k(16n, n1, Word.mul(n1, a, WP.word_zext(16n, r, y))),
      s2, Equal.trans(Word(n2),
        Word.mul.go(n2, 16n, y, WP.word_shl_k(16n, n1, a), Word.zero(n2)),
        WP.word_shl_k(16n, n1, Word.mul.go(n1, 16n, y, a, Word.zero(n1))),
        WP.word_shl_k(16n, n1, Word.mul(n1, a, WP.word_zext(16n, r, y))), s3, s4)))

def mac32_wide_split(+r: Nat, +t: Word(16n), +x: Word(16n), +y: Word(16n), +c: Word(16n),
  pf: Mac32Proof<r, t, x, y, c>) ->
  {Word.add(Nat.add(32n, r),
    Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
      Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), x), WP.word_zext(16n, Nat.add(16n, r), y))),
    WP.word_zext(16n, Nat.add(16n, r), c)) ==
    Word.add(Nat.add(32n, r),
      WP.word_zext(16n, Nat.add(16n, r), u32_lo16(mac_col_u(t, x, y, c))),
      WP.word_shl_k(16n, Nat.add(16n, r), WP.word_zext(16n, r, u32_hi16(mac_col_u(t, x, y, c))))) : Word(Nat.add(32n, r))}:
  match pf:
    case Mac32Ok{_, _, _, _, _, hwide}:
      +u = mac_col_u(t, x, y, c)
      Equal.trans(Word(Nat.add(32n, r)),
        Word.add(Nat.add(32n, r),
          Word.add(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), t),
            Word.mul(Nat.add(32n, r), WP.word_zext(16n, Nat.add(16n, r), x), WP.word_zext(16n, Nat.add(16n, r), y))),
          WP.word_zext(16n, Nat.add(16n, r), c)),
        WP.word_zext(32n, r, WP.u32_data(u)),
        Word.add(Nat.add(32n, r),
          WP.word_zext(16n, Nat.add(16n, r), u32_lo16(u)),
          WP.word_shl_k(16n, Nat.add(16n, r), WP.word_zext(16n, r, u32_hi16(u)))),
        hwide,
        Equal.trans(Word(Nat.add(32n, r)),
          WP.word_zext(32n, r, WP.u32_data(u)),
          WP.word_cat(16n, Nat.add(16n, r), u32_lo16(u), WP.word_zext(16n, r, u32_hi16(u))),
          Word.add(Nat.add(32n, r),
            WP.word_zext(16n, Nat.add(16n, r), u32_lo16(u)),
            WP.word_shl_k(16n, Nat.add(16n, r), WP.word_zext(16n, r, u32_hi16(u)))),
          word_zext32_eq_cat16(r, WP.u32_data(u)),
          Equal.sym(Word(Nat.add(32n, r)),
            Word.add(Nat.add(32n, r),
              WP.word_zext(16n, Nat.add(16n, r), u32_lo16(u)),
              WP.word_shl_k(16n, Nat.add(16n, r), WP.word_zext(16n, r, u32_hi16(u)))),
            WP.word_cat(16n, Nat.add(16n, r), u32_lo16(u), WP.word_zext(16n, r, u32_hi16(u))),
            WP.word_cat_eq_add(16n, Nat.add(16n, r), u32_lo16(u), WP.word_zext(16n, r, u32_hi16(u))))))

def word_add_reassoc_mac(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n), +d: Word(n), +e: Word(n)) ->
  {Word.add(n, Word.add(n, Word.add(n, a, b), Word.add(n, c, d)), e) ==
    Word.add(n, Word.add(n, Word.add(n, a, c), e), Word.add(n, b, d)) : Word(n)}:
  +s1 = Equal.cong(Word(n), Word(n), w => Word.add(n, w, e),
    Word.add(n, Word.add(n, a, b), Word.add(n, c, d)),
    Word.add(n, Word.add(n, a, c), Word.add(n, b, d)),
    WP.word_add_swap_mid(n, a, b, c, d))
  +s2 = WP.word_add_assoc(n, Word.add(n, a, c), Word.add(n, b, d), e)
  +s3 = Equal.cong(Word(n), Word(n), w => Word.add(n, Word.add(n, a, c), w),
    Word.add(n, Word.add(n, b, d), e), Word.add(n, e, Word.add(n, b, d)),
    Word.add_comm(n, Word.add(n, b, d), e))
  +s4 = Equal.sym(Word(n), Word.add(n, Word.add(n, Word.add(n, a, c), e), Word.add(n, b, d)),
    Word.add(n, Word.add(n, a, c), Word.add(n, e, Word.add(n, b, d))),
    WP.word_add_assoc(n, Word.add(n, a, c), e, Word.add(n, b, d)))
  Equal.trans(Word(n), Word.add(n, Word.add(n, Word.add(n, a, b), Word.add(n, c, d)), e),
    Word.add(n, Word.add(n, Word.add(n, a, c), Word.add(n, b, d)), e),
    Word.add(n, Word.add(n, Word.add(n, a, c), e), Word.add(n, b, d)),
    s1, Equal.trans(Word(n), Word.add(n, Word.add(n, Word.add(n, a, c), Word.add(n, b, d)), e),
      Word.add(n, Word.add(n, a, c), Word.add(n, Word.add(n, b, d), e)),
      Word.add(n, Word.add(n, Word.add(n, a, c), e), Word.add(n, b, d)),
      s2, Equal.trans(Word(n), Word.add(n, Word.add(n, a, c), Word.add(n, Word.add(n, b, d), e)),
        Word.add(n, Word.add(n, a, c), Word.add(n, e, Word.add(n, b, d))),
        Word.add(n, Word.add(n, Word.add(n, a, c), e), Word.add(n, b, d)), s3, s4)))

def mac_vec_out_pack(+k: Nat, r: MacVecOut<k>) -> Word(mul16(1n+k)):
  match r:
    case MacVecOut{o, co}: pack_padded(k, o, co)

def mac_vec_cons_pack(+p: Nat, +lo: Word(16n), +r: MacVecOut<p>) ->
  {mac_vec_out_pack(1n+p, mac_vec.cons(p, lo, r)) ==
    WP.word_cat(16n, mul16(1n+p), lo, mac_vec_out_pack(p, r)) : Word(mul16(1n+1n+p))}:
  match r:
    case MacVecOut{_, _}: {==}

def mac_vec_exact(+k: Nat, +ts: LimbVec(k), +xs: LimbVec(k), +y: Word(16n), +c: Word(16n)) ->
  {Word.add(mul16(1n+k),
    Word.add(mul16(1n+k), pack_padded(k, ts, Word.zero(16n)),
      Word.mul(mul16(1n+k), pack_padded(k, xs, Word.zero(16n)), WP.word_zext(16n, mul16(k), y))),
    WP.word_zext(16n, mul16(k), c)) ==
    mac_vec_out_pack(k, mac_vec(k, ts, xs, y, c)) : Word(mul16(1n+k))}:
  match k:
    case 0n:
      match ts xs:
        case LVNil{} LVNil{}:
          +s1 = Equal.cong(Word(16n), Word(16n), w => Word.add(16n, Word.add(16n, Word.zero(16n), w), WP.word_cat(16n, 0n, c, WNil{})),
            Word.mul(16n, Word.zero(16n), WP.word_cat(16n, 0n, y, WNil{})), Word.zero(16n),
            WP.word_mul_zero_l(16n, WP.word_cat(16n, 0n, y, WNil{})))
          +s2 = Equal.cong(Word(16n), Word(16n), w => Word.add(16n, w, WP.word_cat(16n, 0n, c, WNil{})),
            Word.add(16n, Word.zero(16n), Word.zero(16n)), Word.zero(16n), WP.word_add_zero_r(16n, Word.zero(16n)))
          Equal.trans(Word(16n),
            Word.add(16n, Word.add(16n, Word.zero(16n), Word.mul(16n, Word.zero(16n), WP.word_cat(16n, 0n, y, WNil{}))), WP.word_cat(16n, 0n, c, WNil{})),
            Word.add(16n, Word.add(16n, Word.zero(16n), Word.zero(16n)), WP.word_cat(16n, 0n, c, WNil{})),
            WP.word_cat(16n, 0n, c, WNil{}),
            s1, Equal.trans(Word(16n),
              Word.add(16n, Word.add(16n, Word.zero(16n), Word.zero(16n)), WP.word_cat(16n, 0n, c, WNil{})),
              Word.add(16n, Word.zero(16n), WP.word_cat(16n, 0n, c, WNil{})),
              WP.word_cat(16n, 0n, c, WNil{}),
              s2, WP.word_add_zero_l(16n, WP.word_cat(16n, 0n, c, WNil{}))))
    case 1n++p:
      match ts xs:
        case LVCon{+t0, +trest} LVCon{+x0, +xrest}:
          +rp = mul16(p)
          +n1 = mul16(1n+p)
          +n2 = mul16(1n+1n+p)
          +u = mac_col_u(t0, x0, y, c)
          +lo = u32_lo16(u)
          +hi = u32_hi16(u)
          +T_hi = pack_padded(p, trest, Word.zero(16n))
          +X_hi = pack_padded(p, xrest, Word.zero(16n))
          +y_n2 = WP.word_zext(16n, n1, y)
          +y_n1 = WP.word_zext(16n, rp, y)
          +z_t0 = WP.word_zext(16n, n1, t0)
          +z_x0 = WP.word_zext(16n, n1, x0)
          +z_c  = WP.word_zext(16n, n1, c)
          +s_T = Equal.sym(Word(n2), Word.add(n2, z_t0, WP.word_shl_k(16n, n1, T_hi)),
            WP.word_cat(16n, n1, t0, T_hi), WP.word_cat_eq_add(16n, n1, t0, T_hi))
          +s_X = Equal.sym(Word(n2), Word.add(n2, z_x0, WP.word_shl_k(16n, n1, X_hi)),
            WP.word_cat(16n, n1, x0, X_hi), WP.word_cat_eq_add(16n, n1, x0, X_hi))
          +s_Xy = Equal.trans(Word(n2),
            Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2),
            Word.mul(n2, Word.add(n2, z_x0, WP.word_shl_k(16n, n1, X_hi)), y_n2),
            Word.add(n2, Word.mul(n2, z_x0, y_n2), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1))),
            Equal.cong(Word(n2), Word(n2), w => Word.mul(n2, w, y_n2),
              WP.word_cat(16n, n1, x0, X_hi), Word.add(n2, z_x0, WP.word_shl_k(16n, n1, X_hi)), s_X),
            Equal.trans(Word(n2),
              Word.mul(n2, Word.add(n2, z_x0, WP.word_shl_k(16n, n1, X_hi)), y_n2),
              Word.add(n2, Word.mul(n2, z_x0, y_n2), Word.mul(n2, WP.word_shl_k(16n, n1, X_hi), y_n2)),
              Word.add(n2, Word.mul(n2, z_x0, y_n2), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1))),
              WP.word_mul_distrib_l(n2, z_x0, WP.word_shl_k(16n, n1, X_hi), y_n2),
              Equal.cong(Word(n2), Word(n2), w => Word.add(n2, Word.mul(n2, z_x0, y_n2), w),
                Word.mul(n2, WP.word_shl_k(16n, n1, X_hi), y_n2),
                WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)),
                word_mul_shl16_zext16(rp, X_hi, y))))
          +step1 = Equal.trans(Word(n2),
            Word.add(n2, Word.add(n2, WP.word_cat(16n, n1, t0, T_hi), Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2)), z_c),
            Word.add(n2, Word.add(n2, Word.add(n2, z_t0, WP.word_shl_k(16n, n1, T_hi)),
              Word.add(n2, Word.mul(n2, z_x0, y_n2), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))), z_c),
            Word.add(n2, Word.add(n2, Word.add(n2, z_t0, Word.mul(n2, z_x0, y_n2)), z_c),
              Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
            Equal.trans(Word(n2),
              Word.add(n2, Word.add(n2, WP.word_cat(16n, n1, t0, T_hi), Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2)), z_c),
              Word.add(n2, Word.add(n2, Word.add(n2, z_t0, WP.word_shl_k(16n, n1, T_hi)), Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2)), z_c),
              Word.add(n2, Word.add(n2, Word.add(n2, z_t0, WP.word_shl_k(16n, n1, T_hi)),
                Word.add(n2, Word.mul(n2, z_x0, y_n2), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))), z_c),
              Equal.cong(Word(n2), Word(n2), w => Word.add(n2, Word.add(n2, w, Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2)), z_c),
                WP.word_cat(16n, n1, t0, T_hi), Word.add(n2, z_t0, WP.word_shl_k(16n, n1, T_hi)), s_T),
              Equal.cong(Word(n2), Word(n2), w => Word.add(n2, Word.add(n2, Word.add(n2, z_t0, WP.word_shl_k(16n, n1, T_hi)), w), z_c),
                Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2),
                Word.add(n2, Word.mul(n2, z_x0, y_n2), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1))), s_Xy)),
            word_add_reassoc_mac(n2, z_t0, WP.word_shl_k(16n, n1, T_hi), Word.mul(n2, z_x0, y_n2), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)), z_c))
          +hmac = mac32_wide_split(rp, t0, x0, y, c, mac32_exact(rp, t0, x0, y, c))
          +shl_sum = WP.word_shl_k_add(16n, n1, T_hi, Word.mul(n1, X_hi, y_n1))
          +step2 = Equal.trans(Word(n2),
            Word.add(n2, Word.add(n2, Word.add(n2, z_t0, Word.mul(n2, z_x0, y_n2)), z_c),
              Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
            Word.add(n2, Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi))),
              WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
            Word.add(n2, WP.word_zext(16n, n1, lo),
              WP.word_shl_k(16n, n1, Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi)))),
            Equal.trans(Word(n2),
              Word.add(n2, Word.add(n2, Word.add(n2, z_t0, Word.mul(n2, z_x0, y_n2)), z_c),
                Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
              Word.add(n2, Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi))),
                Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
              Word.add(n2, Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi))),
                WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
              Equal.cong(Word(n2), Word(n2), w => Word.add(n2, w, Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
                Word.add(n2, Word.add(n2, z_t0, Word.mul(n2, z_x0, y_n2)), z_c),
                Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi))), hmac),
              Equal.cong(Word(n2), Word(n2), w => Word.add(n2, Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi))), w),
                Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1))),
                WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1))), shl_sum)),
            Equal.trans(Word(n2),
              Word.add(n2, Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi))),
                WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
              Word.add(n2, WP.word_zext(16n, n1, lo),
                Word.add(n2, WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi)), WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1))))),
              Word.add(n2, WP.word_zext(16n, n1, lo),
                WP.word_shl_k(16n, n1, Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi)))),
              WP.word_add_assoc(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi)),
                WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
              Equal.cong(Word(n2), Word(n2), w => Word.add(n2, WP.word_zext(16n, n1, lo), w),
                Word.add(n2, WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi)), WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
                WP.word_shl_k(16n, n1, Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi))),
                Equal.trans(Word(n2),
                  Word.add(n2, WP.word_shl_k(16n, n1, WP.word_zext(16n, rp, hi)), WP.word_shl_k(16n, n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
                  WP.word_shl_k(16n, n1, Word.add(n1, WP.word_zext(16n, rp, hi), Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)))),
                  WP.word_shl_k(16n, n1, Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi))),
                  WP.word_shl_k_add(16n, n1, WP.word_zext(16n, rp, hi), Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1))),
                  Equal.cong(Word(n1), Word(n2), w => WP.word_shl_k(16n, n1, w),
                    Word.add(n1, WP.word_zext(16n, rp, hi), Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1))),
                    Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi)),
                    Word.add_comm(n1, WP.word_zext(16n, rp, hi), Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1))))))))
          +ih = mac_vec_exact(p, trest, xrest, y, hi)
          +step3 = Equal.trans(Word(n2),
            Word.add(n2, WP.word_zext(16n, n1, lo),
              WP.word_shl_k(16n, n1, Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi)))),
            Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, mac_vec_out_pack(p, mac_vec(p, trest, xrest, y, hi)))),
            mac_vec_out_pack(1n+p, mac_vec.cons(p, lo, mac_vec(p, trest, xrest, y, hi))),
            Equal.cong(Word(n1), Word(n2), w => Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, w)),
              Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi)),
              mac_vec_out_pack(p, mac_vec(p, trest, xrest, y, hi)), ih),
            Equal.trans(Word(n2),
              Word.add(n2, WP.word_zext(16n, n1, lo), WP.word_shl_k(16n, n1, mac_vec_out_pack(p, mac_vec(p, trest, xrest, y, hi)))),
              WP.word_cat(16n, n1, lo, mac_vec_out_pack(p, mac_vec(p, trest, xrest, y, hi))),
              mac_vec_out_pack(1n+p, mac_vec.cons(p, lo, mac_vec(p, trest, xrest, y, hi))),
              WP.word_cat_eq_add(16n, n1, lo, mac_vec_out_pack(p, mac_vec(p, trest, xrest, y, hi))),
              Equal.sym(Word(n2), mac_vec_out_pack(1n+p, mac_vec.cons(p, lo, mac_vec(p, trest, xrest, y, hi))),
                WP.word_cat(16n, n1, lo, mac_vec_out_pack(p, mac_vec(p, trest, xrest, y, hi))),
                mac_vec_cons_pack(p, lo, mac_vec(p, trest, xrest, y, hi)))))
          Equal.trans(Word(n2),
            Word.add(n2, Word.add(n2, WP.word_cat(16n, n1, t0, T_hi), Word.mul(n2, WP.word_cat(16n, n1, x0, X_hi), y_n2)), z_c),
            Word.add(n2, Word.add(n2, Word.add(n2, z_t0, Word.mul(n2, z_x0, y_n2)), z_c),
              Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
            mac_vec_out_pack(1n+p, mac_vec.cons(p, lo, mac_vec(p, trest, xrest, y, hi))),
            step1, Equal.trans(Word(n2),
              Word.add(n2, Word.add(n2, Word.add(n2, z_t0, Word.mul(n2, z_x0, y_n2)), z_c),
                Word.add(n2, WP.word_shl_k(16n, n1, T_hi), WP.word_shl_k(16n, n1, Word.mul(n1, X_hi, y_n1)))),
              Word.add(n2, WP.word_zext(16n, n1, lo),
                WP.word_shl_k(16n, n1, Word.add(n1, Word.add(n1, T_hi, Word.mul(n1, X_hi, y_n1)), WP.word_zext(16n, rp, hi)))),
              mac_vec_out_pack(1n+p, mac_vec.cons(p, lo, mac_vec(p, trest, xrest, y, hi))), step2, step3))


# --- Section 4: Emitted CIOS Row Definitions & Direct Linkage to Scalar.mont256s ---

type RowTrace is Data:
  RowTrace{
    m: U32,
    v0: U32,
    t16_acc: U32,
    s16: U32,
    s17: U32,
    u16: U32,
    h16: U32,
    v17: U32,
    next: Scalar.RowState
  }

def zero_row_state() -> Scalar.RowState:
  Scalar.RowState{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

def row_state_cond_sub_n(st: Scalar.RowState) -> Scalar.Scalar256:
  Scalar.cios_finish(st)

def cios_row0_emitted(a: Scalar.Scalar256, b0: U32) -> Scalar.RowState:
  Scalar.cios_first_row(a, b0)

# The trace exposes intermediates used by the structural carry and congruence proofs.
def cios_row_trace(st: Scalar.RowState, a: Scalar.Scalar256, +bi: U32) -> RowTrace:
  match st a:
    case Scalar.RowState{+v0_1, +v0_2, +v0_3, +v0_4, +v0_5, +v0_6, +v0_7, +v0_8, +v0_9, +v0_10, +v0_11, +v0_12, +v0_13, +v0_14, +v0_15, +v0_16, +v0_17} Scalar.Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      +q1_0 = (a0 * bi : U32)
      +t1_0 = ((v0_1 + q1_0 : U32))
      +s1_0 = (U32.and(t1_0, 65535))
      +k1_0 = (U32.shrn(t1_0, 16n))
      +q1_1 = (a1 * bi : U32)
      +t1_1 = (((v0_2 + q1_1 : U32) + k1_0 : U32))
      +s1_1 = (U32.and(t1_1, 65535))
      +k1_1 = (U32.shrn(t1_1, 16n))
      +q1_2 = (a2 * bi : U32)
      +t1_2 = (((v0_3 + q1_2 : U32) + k1_1 : U32))
      +s1_2 = (U32.and(t1_2, 65535))
      +k1_2 = (U32.shrn(t1_2, 16n))
      +q1_3 = (a3 * bi : U32)
      +t1_3 = (((v0_4 + q1_3 : U32) + k1_2 : U32))
      +s1_3 = (U32.and(t1_3, 65535))
      +k1_3 = (U32.shrn(t1_3, 16n))
      +q1_4 = (a4 * bi : U32)
      +t1_4 = (((v0_5 + q1_4 : U32) + k1_3 : U32))
      +s1_4 = (U32.and(t1_4, 65535))
      +k1_4 = (U32.shrn(t1_4, 16n))
      +q1_5 = (a5 * bi : U32)
      +t1_5 = (((v0_6 + q1_5 : U32) + k1_4 : U32))
      +s1_5 = (U32.and(t1_5, 65535))
      +k1_5 = (U32.shrn(t1_5, 16n))
      +q1_6 = (a6 * bi : U32)
      +t1_6 = (((v0_7 + q1_6 : U32) + k1_5 : U32))
      +s1_6 = (U32.and(t1_6, 65535))
      +k1_6 = (U32.shrn(t1_6, 16n))
      +q1_7 = (a7 * bi : U32)
      +t1_7 = (((v0_8 + q1_7 : U32) + k1_6 : U32))
      +s1_7 = (U32.and(t1_7, 65535))
      +k1_7 = (U32.shrn(t1_7, 16n))
      +q1_8 = (a8 * bi : U32)
      +t1_8 = (((v0_9 + q1_8 : U32) + k1_7 : U32))
      +s1_8 = (U32.and(t1_8, 65535))
      +k1_8 = (U32.shrn(t1_8, 16n))
      +q1_9 = (a9 * bi : U32)
      +t1_9 = (((v0_10 + q1_9 : U32) + k1_8 : U32))
      +s1_9 = (U32.and(t1_9, 65535))
      +k1_9 = (U32.shrn(t1_9, 16n))
      +q1_10 = (a10 * bi : U32)
      +t1_10 = (((v0_11 + q1_10 : U32) + k1_9 : U32))
      +s1_10 = (U32.and(t1_10, 65535))
      +k1_10 = (U32.shrn(t1_10, 16n))
      +q1_11 = (a11 * bi : U32)
      +t1_11 = (((v0_12 + q1_11 : U32) + k1_10 : U32))
      +s1_11 = (U32.and(t1_11, 65535))
      +k1_11 = (U32.shrn(t1_11, 16n))
      +q1_12 = (a12 * bi : U32)
      +t1_12 = (((v0_13 + q1_12 : U32) + k1_11 : U32))
      +s1_12 = (U32.and(t1_12, 65535))
      +k1_12 = (U32.shrn(t1_12, 16n))
      +q1_13 = (a13 * bi : U32)
      +t1_13 = (((v0_14 + q1_13 : U32) + k1_12 : U32))
      +s1_13 = (U32.and(t1_13, 65535))
      +k1_13 = (U32.shrn(t1_13, 16n))
      +q1_14 = (a14 * bi : U32)
      +t1_14 = (((v0_15 + q1_14 : U32) + k1_13 : U32))
      +s1_14 = (U32.and(t1_14, 65535))
      +k1_14 = (U32.shrn(t1_14, 16n))
      +q1_15 = (a15 * bi : U32)
      +t1_15 = (((v0_16 + q1_15 : U32) + k1_14 : U32))
      +s1_15 = (U32.and(t1_15, 65535))
      +k1_15 = (U32.shrn(t1_15, 16n))
      +t1_16 = ((v0_17 + k1_15 : U32))
      +s1_16 = (U32.and(t1_16, 65535))
      +d1_16 = (U32.shrn(t1_16, 16n))
      +s1_17 = (d1_16)
      +m1 = (U32.and((s1_0 * 45375 : U32), 65535))
      +r1_0 = (m1 * 16705 : U32)
      +u1_0 = ((s1_0 + r1_0 : U32))
      +v1_0 = (U32.and(u1_0, 65535))
      +w1_0 = (U32.shrn(u1_0, 16n))
      +r1_1 = (m1 * 53302 : U32)
      +u1_1 = (((s1_1 + r1_1 : U32) + w1_0 : U32))
      +v1_1 = (U32.and(u1_1, 65535))
      +w1_1 = (U32.shrn(u1_1, 16n))
      +r1_2 = (m1 * 24204 : U32)
      +u1_2 = (((s1_2 + r1_2 : U32) + w1_1 : U32))
      +v1_2 = (U32.and(u1_2, 65535))
      +w1_2 = (U32.shrn(u1_2, 16n))
      +r1_3 = (m1 * 49106 : U32)
      +u1_3 = (((s1_3 + r1_3 : U32) + w1_2 : U32))
      +v1_3 = (U32.and(u1_3, 65535))
      +w1_3 = (U32.shrn(u1_3, 16n))
      +r1_4 = (m1 * 41019 : U32)
      +u1_4 = (((s1_4 + r1_4 : U32) + w1_3 : U32))
      +v1_4 = (U32.and(u1_4, 65535))
      +w1_4 = (U32.shrn(u1_4, 16n))
      +r1_5 = (m1 * 44872 : U32)
      +u1_5 = (((s1_5 + r1_5 : U32) + w1_4 : U32))
      +v1_5 = (U32.and(u1_5, 65535))
      +w1_5 = (U32.shrn(u1_5, 16n))
      +r1_6 = (m1 * 56550 : U32)
      +u1_6 = (((s1_6 + r1_6 : U32) + w1_5 : U32))
      +v1_6 = (U32.and(u1_6, 65535))
      +w1_6 = (U32.shrn(u1_6, 16n))
      +r1_7 = (m1 * 47790 : U32)
      +u1_7 = (((s1_7 + r1_7 : U32) + w1_6 : U32))
      +v1_7 = (U32.and(u1_7, 65535))
      +w1_7 = (U32.shrn(u1_7, 16n))
      +r1_8 = (m1 * 65534 : U32)
      +u1_8 = (((s1_8 + r1_8 : U32) + w1_7 : U32))
      +v1_8 = (U32.and(u1_8, 65535))
      +w1_8 = (U32.shrn(u1_8, 16n))
      +r1_9 = (m1 * 65535 : U32)
      +u1_9 = (((s1_9 + r1_9 : U32) + w1_8 : U32))
      +v1_9 = (U32.and(u1_9, 65535))
      +w1_9 = (U32.shrn(u1_9, 16n))
      +r1_10 = (m1 * 65535 : U32)
      +u1_10 = (((s1_10 + r1_10 : U32) + w1_9 : U32))
      +v1_10 = (U32.and(u1_10, 65535))
      +w1_10 = (U32.shrn(u1_10, 16n))
      +r1_11 = (m1 * 65535 : U32)
      +u1_11 = (((s1_11 + r1_11 : U32) + w1_10 : U32))
      +v1_11 = (U32.and(u1_11, 65535))
      +w1_11 = (U32.shrn(u1_11, 16n))
      +r1_12 = (m1 * 65535 : U32)
      +u1_12 = (((s1_12 + r1_12 : U32) + w1_11 : U32))
      +v1_12 = (U32.and(u1_12, 65535))
      +w1_12 = (U32.shrn(u1_12, 16n))
      +r1_13 = (m1 * 65535 : U32)
      +u1_13 = (((s1_13 + r1_13 : U32) + w1_12 : U32))
      +v1_13 = (U32.and(u1_13, 65535))
      +w1_13 = (U32.shrn(u1_13, 16n))
      +r1_14 = (m1 * 65535 : U32)
      +u1_14 = (((s1_14 + r1_14 : U32) + w1_13 : U32))
      +v1_14 = (U32.and(u1_14, 65535))
      +w1_14 = (U32.shrn(u1_14, 16n))
      +r1_15 = (m1 * 65535 : U32)
      +u1_15 = (((s1_15 + r1_15 : U32) + w1_14 : U32))
      +v1_15 = (U32.and(u1_15, 65535))
      +w1_15 = (U32.shrn(u1_15, 16n))
      +u1_16 = ((s1_16 + w1_15 : U32))
      +v1_16 = (U32.and(u1_16, 65535))
      +h1_16 = (U32.shrn(u1_16, 16n))
      +v1_17 = ((s1_17 + h1_16 : U32))
      RowTrace{m1, v1_0, t1_16, s1_16, s1_17, u1_16, h1_16, v1_17,
        Scalar.RowState{v1_1, v1_2, v1_3, v1_4, v1_5, v1_6, v1_7, v1_8, v1_9, v1_10, v1_11, v1_12, v1_13, v1_14, v1_15, v1_16, v1_17}}

def row_trace_next(tr: RowTrace) -> Scalar.RowState:
  match tr:
    case RowTrace{_, _, _, _, _, _, _, _, nx}: nx

def cios_row_emitted(st: Scalar.RowState, a: Scalar.Scalar256, +bi: U32) -> Scalar.RowState:
  Scalar.cios_next_row(st, a, bi)

# The runtime row returns only the next state; the proof trace also exposes carries.
def cios_row_trace_link(st: Scalar.RowState, a: Scalar.Scalar256, +bi: U32) ->
  {row_trace_next(cios_row_trace(st, a, bi)) == cios_row_emitted(st, a, bi) : Scalar.RowState}:
  match st a:
    case Scalar.RowState{+t0, +t1, +t2, +t3, +t4, +t5, +t6, +t7, +t8, +t9, +t10, +t11, +t12, +t13, +t14, +t15, +t16} Scalar.Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      {==}

def mont256s_from_rows(+a: Scalar.Scalar256, b: Scalar.Scalar256) -> Scalar.Scalar256:
  match b:
    case Scalar.Scalar256{+b0, +b1, +b2, +b3, +b4, +b5, +b6, +b7, +b8, +b9, +b10, +b11, +b12, +b13, +b14, +b15}:
      st0  = cios_row0_emitted(a, b0)
      st1  = cios_row_emitted(st0, a, b1)
      st2  = cios_row_emitted(st1, a, b2)
      st3  = cios_row_emitted(st2, a, b3)
      st4  = cios_row_emitted(st3, a, b4)
      st5  = cios_row_emitted(st4, a, b5)
      st6  = cios_row_emitted(st5, a, b6)
      st7  = cios_row_emitted(st6, a, b7)
      st8  = cios_row_emitted(st7, a, b8)
      st9  = cios_row_emitted(st8, a, b9)
      st10 = cios_row_emitted(st9, a, b10)
      st11 = cios_row_emitted(st10, a, b11)
      st12 = cios_row_emitted(st11, a, b12)
      st13 = cios_row_emitted(st12, a, b13)
      st14 = cios_row_emitted(st13, a, b14)
      st15 = cios_row_emitted(st14, a, b15)
      row_state_cond_sub_n(st15)

# --- Section 4B: U32 MAC Vector Bridge & Row16 Model Equivalence ---

type UVNil is Data:
  UVNil{}

type UVCon<T: Data> is Data:
  UVCon{d: U32, rest: T}

def U32Vec(k: Nat) -> Data:
  match k:
    case 0n: UVNil
    case 1n+p: UVCon<U32Vec(p)>

def lv_to_u32v(k: Nat, v: LimbVec(k)) -> U32Vec(k):
  match k:
    case 0n:
      match v:
        case LVNil{}: UVNil{}
    case 1n+p:
      match v:
        case LVCon{d, rest}: UVCon{w16_to_u32(d), lv_to_u32v(p, rest)}

type MacU32Out<k: Nat> is Data:
  MacU32Out{out: U32Vec(k), carry: U32}

def mac_u32.cons(+p: Nat, +lo: U32, r: MacU32Out<p>) -> MacU32Out<1n+p>:
  match r:
    case MacU32Out{orest, cout}: MacU32Out{UVCon{lo, orest}, cout}

def mac_out_to_u32(+k: Nat, r: MacVecOut<k>) -> MacU32Out<k>:
  match r:
    case MacVecOut{o, c}: MacU32Out{lv_to_u32v(k, o), w16_to_u32(c)}

def mac_u32_step(+k: Nat, ts: U32Vec(k), xs: U32Vec(k), +y: U32, +c: U32) -> MacU32Out<k>:
  match k:
    case 0n:
      match ts xs:
        case UVNil{} UVNil{}: MacU32Out{UVNil{}, c}
    case 1n++p:
      match ts xs:
        case UVCon{t0, trest} UVCon{x0, xrest}:
          +q = (x0 * y : U32)
          +u = ((t0 + q : U32) + c : U32)
          mac_u32.cons(p, U32.and(u, 65535), mac_u32_step(p, trest, xrest, y, U32.shrn(u, 16n)))

def mac_u32_p1(+p: Nat, ts: U32Vec(1n+p), xs: U32Vec(1n+p), +y: U32) -> MacU32Out<1n+p>:
  match ts xs:
    case UVCon{t0, trest} UVCon{x0, xrest}:
      +q0 = (x0 * y : U32)
      +u0 = (t0 + q0 : U32)
      mac_u32.cons(p, U32.and(u0, 65535), mac_u32_step(p, trest, xrest, y, U32.shrn(u0, 16n)))

def mac_u32_p2_step(+k: Nat, ts: U32Vec(k), xs: U32Vec(k), +y: U32, +c: U32) -> MacU32Out<k>:
  match k:
    case 0n:
      match ts xs:
        case UVNil{} UVNil{}: MacU32Out{UVNil{}, c}
    case 1n++p:
      match ts xs:
        case UVCon{t0, trest} UVCon{x0, xrest}:
          +r = (y * x0 : U32)
          +u = ((t0 + r : U32) + c : U32)
          mac_u32.cons(p, U32.and(u, 65535), mac_u32_p2_step(p, trest, xrest, y, U32.shrn(u, 16n)))

def mac_u32_p2(+p: Nat, ts: U32Vec(1n+p), xs: U32Vec(1n+p), +y: U32) -> MacU32Out<1n+p>:
  match ts xs:
    case UVCon{t0, trest} UVCon{x0, xrest}:
      +r0 = (y * x0 : U32)
      +u0 = (t0 + r0 : U32)
      mac_u32.cons(p, U32.and(u0, 65535), mac_u32_p2_step(p, trest, xrest, y, U32.shrn(u0, 16n)))

def mac_u32_zero_step(+k: Nat, xs: U32Vec(k), +y: U32, +c: U32) -> MacU32Out<k>:
  match k:
    case 0n:
      match xs:
        case UVNil{}: MacU32Out{UVNil{}, c}
    case 1n++p:
      match xs:
        case UVCon{x0, xrest}:
          +q = (x0 * y : U32)
          +u = (q + c : U32)
          mac_u32.cons(p, U32.and(u, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(u, 16n)))

def mac_u32_p1_zero(+p: Nat, xs: U32Vec(1n+p), +y: U32) -> MacU32Out<1n+p>:
  match xs:
    case UVCon{x0, xrest}:
      +q0 = (x0 * y : U32)
      mac_u32.cons(p, U32.and(q0, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(q0, 16n)))

def mac_out_to_u32_cons(+p: Nat, +lo: Word(16n), r: MacVecOut<p>) ->
  {mac_u32.cons(p, w16_to_u32(lo), mac_out_to_u32(p, r)) ==
    mac_out_to_u32(1n+p, mac_vec.cons(p, lo, r)) : MacU32Out<1n+p>}:
  match r:
    case MacVecOut{_, _}: {==}

def mac_u32_step_eq(+k: Nat, ts: LimbVec(k), xs: LimbVec(k), +y: Word(16n), +c: Word(16n)) ->
  {mac_u32_step(k, lv_to_u32v(k, ts), lv_to_u32v(k, xs), w16_to_u32(y), w16_to_u32(c)) ==
    mac_out_to_u32(k, mac_vec(k, ts, xs, y, c)) : MacU32Out<k>}:
  match k:
    case 0n:
      match ts xs:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match ts xs:
        case LVCon{+t0, +trest} LVCon{+x0, +xrest}:
          +u = mac_col_u(t0, x0, y, c)
          +hlo = WP.u32_and_65535_eq_zext_lo16(u)
          +hhi = WP.u32_shrn_16_eq_zext_hi16(u)
          +ih = mac_u32_step_eq(p, trest, xrest, y, u32_hi16(u))
          +s1 = Equal.cong(U32, MacU32Out<1n+p>, lo_u => mac_u32.cons(p, lo_u, mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
            U32.and(u, 65535), w16_to_u32(u32_lo16(u)), hlo)
          +s2 = Equal.cong(U32, MacU32Out<1n+p>, hi_u => mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), hi_u)),
            U32.shrn(u, 16n), w16_to_u32(u32_hi16(u)), hhi)
          +s3 = Equal.cong(MacU32Out<p>, MacU32Out<1n+p>, r => mac_u32.cons(p, w16_to_u32(u32_lo16(u)), r),
            mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), w16_to_u32(u32_hi16(u))),
            mac_out_to_u32(p, mac_vec(p, trest, xrest, y, u32_hi16(u))), ih)
          Equal.trans(MacU32Out<1n+p>,
            mac_u32.cons(p, U32.and(u, 65535), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
            mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
            mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
            s1, Equal.trans(MacU32Out<1n+p>,
              mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
              mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), w16_to_u32(u32_hi16(u)))),
              mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
              s2, Equal.trans(MacU32Out<1n+p>,
                mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), w16_to_u32(u32_hi16(u)))),
                mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_out_to_u32(p, mac_vec(p, trest, xrest, y, u32_hi16(u)))),
                mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
                s3, mac_out_to_u32_cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u))))))

def mac_u32_p1_eq(+p: Nat, ts: LimbVec(1n+p), xs: LimbVec(1n+p), +y: Word(16n)) ->
  {mac_u32_p1(p, lv_to_u32v(1n+p, ts), lv_to_u32v(1n+p, xs), w16_to_u32(y)) ==
    mac_out_to_u32(1n+p, mac_vec(1n+p, ts, xs, y, Word.zero(16n))) : MacU32Out<1n+p>}:
  match ts xs:
    case LVCon{+t0, +trest} LVCon{+x0, +xrest}:
      +u0_em = (w16_to_u32(t0) + (w16_to_u32(x0) * w16_to_u32(y) : U32) : U32)
      +u0_mc = mac_col_u(t0, x0, y, Word.zero(16n))
      +hu0 = Equal.sym(U32, u0_mc, u0_em, WP.u32_add_zero_r(u0_em))
      +s0 = Equal.cong(U32, MacU32Out<1n+p>, u => mac_u32.cons(p, U32.and(u, 65535), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
        u0_em, u0_mc, hu0)
      Equal.trans(MacU32Out<1n+p>,
        mac_u32.cons(p, U32.and(u0_em, 65535), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u0_em, 16n))),
        mac_u32.cons(p, U32.and(u0_mc, 65535), mac_u32_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u0_mc, 16n))),
        mac_out_to_u32(1n+p, mac_vec(1n+p, LVCon{t0, trest}, LVCon{x0, xrest}, y, Word.zero(16n))),
        s0, mac_u32_step_eq(1n+p, LVCon{t0, trest}, LVCon{x0, xrest}, y, Word.zero(16n)))

def mac_u32_p2_step_eq(+k: Nat, ts: LimbVec(k), xs: LimbVec(k), +y: Word(16n), +c: Word(16n)) ->
  {mac_u32_p2_step(k, lv_to_u32v(k, ts), lv_to_u32v(k, xs), w16_to_u32(y), w16_to_u32(c)) ==
    mac_out_to_u32(k, mac_vec(k, ts, xs, y, c)) : MacU32Out<k>}:
  match k:
    case 0n:
      match ts xs:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match ts xs:
        case LVCon{+t0, +trest} LVCon{+x0, +xrest}:
          +u_em = ((w16_to_u32(t0) + (w16_to_u32(y) * w16_to_u32(x0) : U32) : U32) + w16_to_u32(c) : U32)
          +u = mac_col_u(t0, x0, y, c)
          +hu = Equal.cong(U32, U32, r => ((w16_to_u32(t0) + r : U32) + w16_to_u32(c) : U32),
            (w16_to_u32(y) * w16_to_u32(x0) : U32), (w16_to_u32(x0) * w16_to_u32(y) : U32),
            WP.u32_mul_comm(w16_to_u32(y), w16_to_u32(x0)))
          +s0 = Equal.cong(U32, MacU32Out<1n+p>, uu => mac_u32.cons(p, U32.and(uu, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(uu, 16n))),
            u_em, u, hu)
          +hlo = WP.u32_and_65535_eq_zext_lo16(u)
          +hhi = WP.u32_shrn_16_eq_zext_hi16(u)
          +ih = mac_u32_p2_step_eq(p, trest, xrest, y, u32_hi16(u))
          +s1 = Equal.cong(U32, MacU32Out<1n+p>, lo_u => mac_u32.cons(p, lo_u, mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
            U32.and(u, 65535), w16_to_u32(u32_lo16(u)), hlo)
          +s2 = Equal.cong(U32, MacU32Out<1n+p>, hi_u => mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), hi_u)),
            U32.shrn(u, 16n), w16_to_u32(u32_hi16(u)), hhi)
          +s3 = Equal.cong(MacU32Out<p>, MacU32Out<1n+p>, r => mac_u32.cons(p, w16_to_u32(u32_lo16(u)), r),
            mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), w16_to_u32(u32_hi16(u))),
            mac_out_to_u32(p, mac_vec(p, trest, xrest, y, u32_hi16(u))), ih)
          Equal.trans(MacU32Out<1n+p>,
            mac_u32.cons(p, U32.and(u_em, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u_em, 16n))),
            mac_u32.cons(p, U32.and(u, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
            mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
            s0, Equal.trans(MacU32Out<1n+p>,
              mac_u32.cons(p, U32.and(u, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
              mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
              mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
              s1, Equal.trans(MacU32Out<1n+p>,
                mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
                mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), w16_to_u32(u32_hi16(u)))),
                mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
                s2, Equal.trans(MacU32Out<1n+p>,
                  mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), w16_to_u32(u32_hi16(u)))),
                  mac_u32.cons(p, w16_to_u32(u32_lo16(u)), mac_out_to_u32(p, mac_vec(p, trest, xrest, y, u32_hi16(u)))),
                  mac_out_to_u32(1n+p, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
                  s3, mac_out_to_u32_cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))))))

def mac_u32_p2_eq(+p: Nat, ts: LimbVec(1n+p), xs: LimbVec(1n+p), +y: Word(16n)) ->
  {mac_u32_p2(p, lv_to_u32v(1n+p, ts), lv_to_u32v(1n+p, xs), w16_to_u32(y)) ==
    mac_out_to_u32(1n+p, mac_vec(1n+p, ts, xs, y, Word.zero(16n))) : MacU32Out<1n+p>}:
  match ts xs:
    case LVCon{+t0, +trest} LVCon{+x0, +xrest}:
      +u0_em = (w16_to_u32(t0) + (w16_to_u32(y) * w16_to_u32(x0) : U32) : U32)
      +u0_st = ((w16_to_u32(t0) + (w16_to_u32(y) * w16_to_u32(x0) : U32) : U32) + 0 : U32)
      +hu0 = Equal.sym(U32, u0_st, u0_em, WP.u32_add_zero_r(u0_em))
      +s0 = Equal.cong(U32, MacU32Out<1n+p>, u => mac_u32.cons(p, U32.and(u, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u, 16n))),
        u0_em, u0_st, hu0)
      Equal.trans(MacU32Out<1n+p>,
        mac_u32.cons(p, U32.and(u0_em, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u0_em, 16n))),
        mac_u32.cons(p, U32.and(u0_st, 65535), mac_u32_p2_step(p, lv_to_u32v(p, trest), lv_to_u32v(p, xrest), w16_to_u32(y), U32.shrn(u0_st, 16n))),
        mac_out_to_u32(1n+p, mac_vec(1n+p, LVCon{t0, trest}, LVCon{x0, xrest}, y, Word.zero(16n))),
        s0, mac_u32_p2_step_eq(1n+p, LVCon{t0, trest}, LVCon{x0, xrest}, y, Word.zero(16n)))

def u32v_zero(k: Nat) -> U32Vec(k):
  match k:
    case 0n: UVNil{}
    case 1n+p: UVCon{0, u32v_zero(p)}

def mac_u32_zero_step_eq(+k: Nat, xs: U32Vec(k), +y: U32, +c: U32) ->
  {mac_u32_zero_step(k, xs, y, c) == mac_u32_step(k, u32v_zero(k), xs, y, c) : MacU32Out<k>}:
  match k:
    case 0n:
      match xs:
        case UVNil{}: {==}
    case 1n++p:
      match xs:
        case UVCon{+x0, +xrest}:
          +q = (x0 * y : U32)
          +u_z = (q + c : U32)
          +u_s = ((0 + q : U32) + c : U32)
          +hu = Equal.cong(U32, U32, r => (r + c : U32), q, (0 + q : U32), Equal.sym(U32, (0 + q : U32), q, WP.u32_add_zero_l(q)))
          +s1 = Equal.cong(U32, MacU32Out<1n+p>, u => mac_u32.cons(p, U32.and(u, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(u, 16n))),
            u_z, u_s, hu)
          +ih = mac_u32_zero_step_eq(p, xrest, y, U32.shrn(u_s, 16n))
          Equal.trans(MacU32Out<1n+p>,
            mac_u32.cons(p, U32.and(u_z, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(u_z, 16n))),
            mac_u32.cons(p, U32.and(u_s, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(u_s, 16n))),
            mac_u32.cons(p, U32.and(u_s, 65535), mac_u32_step(p, u32v_zero(p), xrest, y, U32.shrn(u_s, 16n))),
            s1, Equal.cong(MacU32Out<p>, MacU32Out<1n+p>, r => mac_u32.cons(p, U32.and(u_s, 65535), r),
              mac_u32_zero_step(p, xrest, y, U32.shrn(u_s, 16n)),
              mac_u32_step(p, u32v_zero(p), xrest, y, U32.shrn(u_s, 16n)), ih))

def mac_u32_p1_zero_eq(+p: Nat, xs: U32Vec(1n+p), +y: U32) ->
  {mac_u32_p1_zero(p, xs, y) == mac_u32_p1(p, u32v_zero(1n+p), xs, y) : MacU32Out<1n+p>}:
  match xs:
    case UVCon{+x0, +xrest}:
      +q0 = (x0 * y : U32)
      +u0 = (0 + q0 : U32)
      +hu0 = Equal.sym(U32, u0, q0, WP.u32_add_zero_l(q0))
      +s1 = Equal.cong(U32, MacU32Out<1n+p>, u => mac_u32.cons(p, U32.and(u, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(u, 16n))),
        q0, u0, hu0)
      Equal.trans(MacU32Out<1n+p>,
        mac_u32.cons(p, U32.and(q0, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(q0, 16n))),
        mac_u32.cons(p, U32.and(u0, 65535), mac_u32_zero_step(p, xrest, y, U32.shrn(u0, 16n))),
        mac_u32.cons(p, U32.and(u0, 65535), mac_u32_step(p, u32v_zero(p), xrest, y, U32.shrn(u0, 16n))),
        s1, Equal.cong(MacU32Out<p>, MacU32Out<1n+p>, r => mac_u32.cons(p, U32.and(u0, 65535), r),
          mac_u32_zero_step(p, xrest, y, U32.shrn(u0, 16n)),
          mac_u32_step(p, u32v_zero(p), xrest, y, U32.shrn(u0, 16n)),
          mac_u32_zero_step_eq(p, xrest, y, U32.shrn(u0, 16n))))

# --- Row16 & Scalar16 representations + n_lv16 ---

def n_lv16() -> LimbVec(16n):
  LVCon{u32_lo16(16705),
  LVCon{u32_lo16(53302),
  LVCon{u32_lo16(24204),
  LVCon{u32_lo16(49106),
  LVCon{u32_lo16(41019),
  LVCon{u32_lo16(44872),
  LVCon{u32_lo16(56550),
  LVCon{u32_lo16(47790),
  LVCon{u32_lo16(65534),
  LVCon{u32_lo16(65535),
  LVCon{u32_lo16(65535),
  LVCon{u32_lo16(65535),
  LVCon{u32_lo16(65535),
  LVCon{u32_lo16(65535),
  LVCon{u32_lo16(65535),
  LVCon{u32_lo16(65535), LVNil{}}}}}}}}}}}}}}}}}

def n_u32v16() -> U32Vec(16n):
  UVCon{16705, UVCon{53302, UVCon{24204, UVCon{49106,
  UVCon{41019, UVCon{44872, UVCon{56550, UVCon{47790,
  UVCon{65534, UVCon{65535, UVCon{65535, UVCon{65535,
  UVCon{65535, UVCon{65535, UVCon{65535, UVCon{65535, UVNil{}}}}}}}}}}}}}}}}}

def lv_to_u32v_n() -> {lv_to_u32v(16n, n_lv16()) == n_u32v16() : U32Vec(16n)}:
  {==}

def scalar_to_u32v(a: Scalar.Scalar256) -> U32Vec(16n):
  match a:
    case Scalar.Scalar256{a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}:
      UVCon{a0, UVCon{a1, UVCon{a2, UVCon{a3,
      UVCon{a4, UVCon{a5, UVCon{a6, UVCon{a7,
      UVCon{a8, UVCon{a9, UVCon{a10, UVCon{a11,
      UVCon{a12, UVCon{a13, UVCon{a14, UVCon{a15, UVNil{}}}}}}}}}}}}}}}}}

def lv16_to_scalar(a: LimbVec(16n)) -> Scalar.Scalar256:
  match a:
    case LVCon{a0, LVCon{a1, LVCon{a2, LVCon{a3,
         LVCon{a4, LVCon{a5, LVCon{a6, LVCon{a7,
         LVCon{a8, LVCon{a9, LVCon{a10, LVCon{a11,
         LVCon{a12, LVCon{a13, LVCon{a14, LVCon{a15, LVNil{}}}}}}}}}}}}}}}}}:
      Scalar.Scalar256{
        w16_to_u32(a0), w16_to_u32(a1), w16_to_u32(a2), w16_to_u32(a3),
        w16_to_u32(a4), w16_to_u32(a5), w16_to_u32(a6), w16_to_u32(a7),
        w16_to_u32(a8), w16_to_u32(a9), w16_to_u32(a10), w16_to_u32(a11),
        w16_to_u32(a12), w16_to_u32(a13), w16_to_u32(a14), w16_to_u32(a15)
      }

def lv16_to_scalar_n() -> {lv16_to_scalar(n_lv16()) == Scalar.n256() : Scalar.Scalar256}:
  {==}

type Row16 is Data:
  Row16{lo: LimbVec(16n), hi: Word(16n)}

def row16_zero() -> Row16:
  Row16{lv_zero(16n), Word.zero(16n)}

def row16_hi(r: Row16) -> Word(16n):
  match r:
    case Row16{_, h}: h

def u32v16_hi_to_row_state(v: U32Vec(16n), t16: U32) -> Scalar.RowState:
  match v:
    case UVCon{t0, UVCon{t1, UVCon{t2, UVCon{t3,
         UVCon{t4, UVCon{t5, UVCon{t6, UVCon{t7,
         UVCon{t8, UVCon{t9, UVCon{t10, UVCon{t11,
         UVCon{t12, UVCon{t13, UVCon{t14, UVCon{t15, UVNil{}}}}}}}}}}}}}}}}}:
      Scalar.RowState{t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16}

def row_state_lo_u32v(st: Scalar.RowState) -> U32Vec(16n):
  match st:
    case Scalar.RowState{t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, _}:
      UVCon{t0, UVCon{t1, UVCon{t2, UVCon{t3,
      UVCon{t4, UVCon{t5, UVCon{t6, UVCon{t7,
      UVCon{t8, UVCon{t9, UVCon{t10, UVCon{t11,
      UVCon{t12, UVCon{t13, UVCon{t14, UVCon{t15, UVNil{}}}}}}}}}}}}}}}}}

def row_state_hi(st: Scalar.RowState) -> U32:
  match st:
    case Scalar.RowState{_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, t16}: t16

def row16_to_state(r: Row16) -> Scalar.RowState:
  match r:
    case Row16{lo, hi}: u32v16_hi_to_row_state(lv_to_u32v(16n, lo), w16_to_u32(hi))

def u32v_hd(+p: Nat, v: U32Vec(1n+p)) -> U32:
  match v:
    case UVCon{h, _}: h

def u32v_tl(+p: Nat, v: U32Vec(1n+p)) -> U32Vec(p):
  match v:
    case UVCon{_, t}: t

def u32v_snoc(k: Nat, v: U32Vec(k), +hi: U32) -> U32Vec(1n+k):
  match k:
    case 0n:
      match v:
        case UVNil{}: UVCon{hi, UVNil{}}
    case 1n+p:
      match v:
        case UVCon{h, t}: UVCon{h, u32v_snoc(p, t, hi)}

def lv_hd(+p: Nat, v: LimbVec(1n+p)) -> Word(16n):
  match v:
    case LVCon{h, _}: h

def lv_tl(+p: Nat, v: LimbVec(1n+p)) -> LimbVec(p):
  match v:
    case LVCon{_, t}: t

def lv_to_u32v_snoc(k: Nat, v: LimbVec(k), +hi: Word(16n)) ->
  {lv_to_u32v(1n+k, lv_snoc(k, v, hi)) == u32v_snoc(k, lv_to_u32v(k, v), w16_to_u32(hi)) : U32Vec(1n+k)}:
  match k:
    case 0n:
      match v:
        case LVNil{}: {==}
    case 1n++p:
      match v:
        case LVCon{d, rest}:
          Equal.cong(U32Vec(1n+p), U32Vec(1n+1n+p), r => UVCon{w16_to_u32(d), r},
            lv_to_u32v(1n+p, lv_snoc(p, rest, hi)), u32v_snoc(p, lv_to_u32v(p, rest), w16_to_u32(hi)),
            lv_to_u32v_snoc(p, rest, hi))

# Structured U32 row (definitionally identical to cios_row_trace)
def row_trace_from_p2(+m1: U32, +t16_acc: U32, +s16: U32, +s17: U32, p2: MacU32Out<16n>) -> RowTrace:
  match p2:
    case MacU32Out{v_vec, w15}:
      match v_vec:
        case UVCon{+v0, +v_tail}:
          +u16 = (s16 + w15 : U32)
          +v16 = U32.and(u16, 65535)
          +h16 = U32.shrn(u16, 16n)
          +v17 = (s17 + h16 : U32)
          RowTrace{m1, v0, t16_acc, s16, s17, u16, h16, v17,
            u32v16_hi_to_row_state(u32v_snoc(15n, v_tail, v16), v17)}

def row_trace_from_p1(+t16_in: U32, p1: MacU32Out<16n>) -> RowTrace:
  match p1:
    case MacU32Out{+s_vec, +k15}:
      +t16_acc = (t16_in + k15 : U32)
      +s16 = U32.and(t16_acc, 65535)
      +d16 = U32.shrn(t16_acc, 16n)
      +s17 = d16
      +m1 = U32.and((u32v_hd(15n, s_vec) * 45375 : U32), 65535)
      row_trace_from_p2(m1, t16_acc, s16, s17, mac_u32_p2(15n, s_vec, n_u32v16(), m1))

def row_trace_from_p1_zero(p1: MacU32Out<16n>) -> Scalar.RowState:
  match p1:
    case MacU32Out{+s_vec, +k15}:
      +t16_acc = k15
      +s16 = U32.and(t16_acc, 65535)
      +d16 = U32.shrn(t16_acc, 16n)
      +s17 = d16
      +m1 = U32.and((u32v_hd(15n, s_vec) * 45375 : U32), 65535)
      row_trace_next(row_trace_from_p2(m1, t16_acc, s16, s17, mac_u32_p2(15n, s_vec, n_u32v16(), m1)))

def cios_row_trace_structured(st: Scalar.RowState, a: Scalar.Scalar256, +bi: U32) -> RowTrace:
  match st:
    case Scalar.RowState{+t0, +t1, +t2, +t3, +t4, +t5, +t6, +t7, +t8, +t9, +t10, +t11, +t12, +t13, +t14, +t15, +t16}:
      row_trace_from_p1(t16,
        mac_u32_p1(15n,
          UVCon{t0, UVCon{t1, UVCon{t2, UVCon{t3, UVCon{t4, UVCon{t5, UVCon{t6, UVCon{t7,
          UVCon{t8, UVCon{t9, UVCon{t10, UVCon{t11, UVCon{t12, UVCon{t13, UVCon{t14, UVCon{t15, UVNil{}}}}}}}}}}}}}}}}},
          scalar_to_u32v(a), bi))

def cios_row_trace_eq_structured(st: Scalar.RowState, a: Scalar.Scalar256, +bi: U32) ->
  {cios_row_trace(st, a, bi) == cios_row_trace_structured(st, a, bi) : RowTrace}:
  match st a:
    case Scalar.RowState{+t0, +t1, +t2, +t3, +t4, +t5, +t6, +t7, +t8, +t9, +t10, +t11, +t12, +t13, +t14, +t15, +t16} Scalar.Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      {==}

def cios_row0_structured(a: Scalar.Scalar256, +b0: U32) -> Scalar.RowState:
  row_trace_from_p1_zero(mac_u32_p1_zero(15n, scalar_to_u32v(a), b0))

def cios_row0_eq_structured(a: Scalar.Scalar256, +b0: U32) ->
  {cios_row0_emitted(a, b0) == cios_row0_structured(a, b0) : Scalar.RowState}:
  match a:
    case Scalar.Scalar256{+a0, +a1, +a2, +a3, +a4, +a5, +a6, +a7, +a8, +a9, +a10, +a11, +a12, +a13, +a14, +a15}:
      {==}

def row_trace_from_p1_zero_eq(p1: MacU32Out<16n>) ->
  {row_trace_from_p1_zero(p1) == row_trace_next(row_trace_from_p1(0, p1)) : Scalar.RowState}:
  match p1:
    case MacU32Out{+s_vec, +k15}:
      +m1 = U32.and((u32v_hd(15n, s_vec) * 45375 : U32), 65535)
      +p2 = mac_u32_p2(15n, s_vec, n_u32v16(), m1)
      Equal.cong(U32, Scalar.RowState,
        t16 => row_trace_next(row_trace_from_p2(m1, t16, U32.and(t16, 65535), U32.shrn(t16, 16n), p2)),
        k15, (0 + k15 : U32), Equal.sym(U32, (0 + k15 : U32), k15, WP.u32_add_zero_l(k15)))

def cios_row0_eq_row_zero(+a: Scalar.Scalar256, +b0: U32) ->
  {cios_row0_emitted(a, b0) == cios_row_emitted(zero_row_state(), a, b0) : Scalar.RowState}:
  +s1 = cios_row0_eq_structured(a, b0)
  +s2 = Equal.cong(MacU32Out<16n>, Scalar.RowState, p1 => row_trace_from_p1_zero(p1),
    mac_u32_p1_zero(15n, scalar_to_u32v(a), b0),
    mac_u32_p1(15n, u32v_zero(16n), scalar_to_u32v(a), b0),
    mac_u32_p1_zero_eq(15n, scalar_to_u32v(a), b0))
  +s3 = row_trace_from_p1_zero_eq(mac_u32_p1(15n, u32v_zero(16n), scalar_to_u32v(a), b0))
  +s4 = Equal.cong(RowTrace, Scalar.RowState, row_trace_next,
    cios_row_trace_structured(zero_row_state(), a, b0),
    cios_row_trace(zero_row_state(), a, b0),
    Equal.sym(RowTrace, cios_row_trace(zero_row_state(), a, b0), cios_row_trace_structured(zero_row_state(), a, b0),
      cios_row_trace_eq_structured(zero_row_state(), a, b0)))
  Equal.trans(Scalar.RowState, cios_row0_emitted(a, b0), cios_row0_structured(a, b0), cios_row_emitted(zero_row_state(), a, b0),
    s1, Equal.trans(Scalar.RowState, cios_row0_structured(a, b0),
      row_trace_from_p1_zero(mac_u32_p1(15n, u32v_zero(16n), scalar_to_u32v(a), b0)),
      cios_row_emitted(zero_row_state(), a, b0),
      s2, Equal.trans(Scalar.RowState,
        row_trace_from_p1_zero(mac_u32_p1(15n, u32v_zero(16n), scalar_to_u32v(a), b0)),
        row_trace_next(cios_row_trace_structured(zero_row_state(), a, b0)),
        cios_row_emitted(zero_row_state(), a, b0), s3,
        Equal.trans(Scalar.RowState, row_trace_next(cios_row_trace_structured(zero_row_state(), a, b0)),
          row_trace_next(cios_row_trace(zero_row_state(), a, b0)), cios_row_emitted(zero_row_state(), a, b0),
          s4, cios_row_trace_link(zero_row_state(), a, b0)))))


# --- Section 4C: Outer-Carry Bounds, Word(288) Exact Row Equation & cios_row_emitted_correct ---

def pack_padded_add_top(+k: Nat, +v: LimbVec(k), +hi1: Word(16n), +hi2: Word(16n)) ->
  {Word.add(mul16(1n+k), pack_padded(k, v, hi1), pack_padded(k, lv_zero(k), hi2)) ==
    pack_padded(k, v, Word.add(16n, hi1, hi2)) : Word(mul16(1n+k))}:
  match k:
    case 0n:
      match v:
        case LVNil{}:
          Equal.trans(Word(16n),
            Word.add(16n, WP.word_cat(16n, 0n, hi1, WNil{}), WP.word_cat(16n, 0n, hi2, WNil{})),
            Word.add(16n, hi1, hi2),
            WP.word_cat(16n, 0n, Word.add(16n, hi1, hi2), WNil{}),
            Equal.trans(Word(16n),
              Word.add(16n, WP.word_cat(16n, 0n, hi1, WNil{}), WP.word_cat(16n, 0n, hi2, WNil{})),
              Word.add(16n, hi1, WP.word_cat(16n, 0n, hi2, WNil{})),
              Word.add(16n, hi1, hi2),
              Equal.cong(Word(16n), Word(16n), w => Word.add(16n, w, WP.word_cat(16n, 0n, hi2, WNil{})),
                WP.word_cat(16n, 0n, hi1, WNil{}), hi1, word_cat_nil_16(hi1)),
              Equal.cong(Word(16n), Word(16n), w => Word.add(16n, hi1, w),
                WP.word_cat(16n, 0n, hi2, WNil{}), hi2, word_cat_nil_16(hi2))),
            Equal.sym(Word(16n), WP.word_cat(16n, 0n, Word.add(16n, hi1, hi2), WNil{}), Word.add(16n, hi1, hi2),
              word_cat_nil_16(Word.add(16n, hi1, hi2))))
    case 1n++p:
      match v:
        case LVCon{+d, +rest}:
          +n1 = mul16(1n+p)
          +n2 = mul16(1n+1n+p)
          +s1 = WP.word_adc_cat(16n, n1, d, pack_padded(p, rest, hi1), Word.zero(16n), pack_padded(p, lv_zero(p), hi2), False{})
          +hd = WP.word_add_zero_r(16n, d)
          +hc = WP.word_adc_carry_zero_r(16n, d)
          +ih = pack_padded_add_top(p, rest, hi1, hi2)
          Equal.trans(Word(n2),
            Word.add(n2, WP.word_cat(16n, n1, d, pack_padded(p, rest, hi1)),
              WP.word_cat(16n, n1, Word.zero(16n), pack_padded(p, lv_zero(p), hi2))),
            WP.word_cat(16n, n1, Word.add(16n, d, Word.zero(16n)),
              Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, WP.word_adc_carry(16n, d, Word.zero(16n), False{}))),
            WP.word_cat(16n, n1, d, pack_padded(p, rest, Word.add(16n, hi1, hi2))),
            s1,
            Equal.trans(Word(n2),
              WP.word_cat(16n, n1, Word.add(16n, d, Word.zero(16n)),
                Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, WP.word_adc_carry(16n, d, Word.zero(16n), False{}))),
              WP.word_cat(16n, n1, d,
                Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, False{})),
              WP.word_cat(16n, n1, d, pack_padded(p, rest, Word.add(16n, hi1, hi2))),
              Equal.trans(Word(n2),
                WP.word_cat(16n, n1, Word.add(16n, d, Word.zero(16n)),
                  Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, WP.word_adc_carry(16n, d, Word.zero(16n), False{}))),
                WP.word_cat(16n, n1, d,
                  Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, WP.word_adc_carry(16n, d, Word.zero(16n), False{}))),
                WP.word_cat(16n, n1, d,
                  Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, False{})),
                Equal.cong(Word(16n), Word(n2), w => WP.word_cat(16n, n1, w,
                  Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, WP.word_adc_carry(16n, d, Word.zero(16n), False{}))),
                  Word.add(16n, d, Word.zero(16n)), d, hd),
                Equal.cong(Bool, Word(n2), cb => WP.word_cat(16n, n1, d,
                  Word.adc(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2), False{}, cb)),
                  WP.word_adc_carry(16n, d, Word.zero(16n), False{}), False{}, hc)),
              Equal.cong(Word(n1), Word(n2), w => WP.word_cat(16n, n1, d, w),
                Word.add(n1, pack_padded(p, rest, hi1), pack_padded(p, lv_zero(p), hi2)),
                pack_padded(p, rest, Word.add(16n, hi1, hi2)), ih)))

def pack_padded_cmp_snoc_zero(+k: Nat, +a: LimbVec(k), +b: LimbVec(k)) ->
  {Word.cmp(mul16(1n+k), pack_padded(k, a, Word.zero(16n)), pack_padded(k, b, Word.zero(16n))) ==
    Word.cmp(mul16(k), pack_limbs(k, a), pack_limbs(k, b)) : Cmp}:
  match k:
    case 0n:
      match a b:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match a b:
        case LVCon{+da, +ra} LVCon{+db, +rb}:
          +s1 = WP.word_cmp_cat(16n, mul16(1n+p), da, pack_padded(p, ra, Word.zero(16n)), db, pack_padded(p, rb, Word.zero(16n)))
          +s2 = Equal.cong(Cmp, Cmp, c => WP.cmp_lex(c, Word.cmp(16n, da, db)),
            Word.cmp(mul16(1n+p), pack_padded(p, ra, Word.zero(16n)), pack_padded(p, rb, Word.zero(16n))),
            Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)),
            pack_padded_cmp_snoc_zero(p, ra, rb))
          +s3 = Equal.sym(Cmp,
            Word.cmp(mul16(1n+p), WP.word_cat(16n, mul16(p), da, pack_limbs(p, ra)), WP.word_cat(16n, mul16(p), db, pack_limbs(p, rb))),
            WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db)),
            WP.word_cmp_cat(16n, mul16(p), da, pack_limbs(p, ra), db, pack_limbs(p, rb)))
          Equal.trans(Cmp,
            Word.cmp(mul16(1n+1n+p), WP.word_cat(16n, mul16(1n+p), da, pack_padded(p, ra, Word.zero(16n))), WP.word_cat(16n, mul16(1n+p), db, pack_padded(p, rb, Word.zero(16n)))),
            WP.cmp_lex(Word.cmp(mul16(1n+p), pack_padded(p, ra, Word.zero(16n)), pack_padded(p, rb, Word.zero(16n))), Word.cmp(16n, da, db)),
            Word.cmp(mul16(1n+p), WP.word_cat(16n, mul16(p), da, pack_limbs(p, ra)), WP.word_cat(16n, mul16(p), db, pack_limbs(p, rb))),
            s1, Equal.trans(Cmp,
              WP.cmp_lex(Word.cmp(mul16(1n+p), pack_padded(p, ra, Word.zero(16n)), pack_padded(p, rb, Word.zero(16n))), Word.cmp(16n, da, db)),
              WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db)),
              Word.cmp(mul16(1n+p), WP.word_cat(16n, mul16(p), da, pack_limbs(p, ra)), WP.word_cat(16n, mul16(p), db, pack_limbs(p, rb))),
              s2, s3))

def mac_vec_snoc.unpack(+k: Nat, +t_hi: Word(16n), +x_hi: Word(16n), +y: Word(16n), r: MacVecOut<k>) -> MacVecOut<1n+k>:
  match r:
    case MacVecOut{o, cout}:
      +u = mac_col_u(t_hi, x_hi, y, cout)
      MacVecOut{lv_snoc(k, o, u32_lo16(u)), u32_hi16(u)}

def mac_vec_snoc_cons(+p: Nat, +lo: Word(16n), +t_hi: Word(16n), +x_hi: Word(16n), +y: Word(16n), r: MacVecOut<p>) ->
  {mac_vec.cons(1n+p, lo, mac_vec_snoc.unpack(p, t_hi, x_hi, y, r)) ==
    mac_vec_snoc.unpack(1n+p, t_hi, x_hi, y, mac_vec.cons(p, lo, r)) : MacVecOut<1n+1n+p>}:
  match r:
    case MacVecOut{_, _}: {==}

def mac_vec_snoc(+k: Nat, ts: LimbVec(k), xs: LimbVec(k), +t_hi: Word(16n), +x_hi: Word(16n), +y: Word(16n), +c: Word(16n)) ->
  {mac_vec(1n+k, lv_snoc(k, ts, t_hi), lv_snoc(k, xs, x_hi), y, c) ==
    mac_vec_snoc.unpack(k, t_hi, x_hi, y, mac_vec(k, ts, xs, y, c)) : MacVecOut<1n+k>}:
  match k:
    case 0n:
      match ts xs:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match ts xs:
        case LVCon{+t0, +trest} LVCon{+x0, +xrest}:
          +u = mac_col_u(t0, x0, y, c)
          +ih = mac_vec_snoc(p, trest, xrest, t_hi, x_hi, y, u32_hi16(u))
          Equal.trans(MacVecOut<1n+1n+p>,
            mac_vec.cons(1n+p, u32_lo16(u), mac_vec(1n+p, lv_snoc(p, trest, t_hi), lv_snoc(p, xrest, x_hi), y, u32_hi16(u))),
            mac_vec.cons(1n+p, u32_lo16(u), mac_vec_snoc.unpack(p, t_hi, x_hi, y, mac_vec(p, trest, xrest, y, u32_hi16(u)))),
            mac_vec_snoc.unpack(1n+p, t_hi, x_hi, y, mac_vec.cons(p, u32_lo16(u), mac_vec(p, trest, xrest, y, u32_hi16(u)))),
            Equal.cong(MacVecOut<1n+p>, MacVecOut<1n+1n+p>, r => mac_vec.cons(1n+p, u32_lo16(u), r),
              mac_vec(1n+p, lv_snoc(p, trest, t_hi), lv_snoc(p, xrest, x_hi), y, u32_hi16(u)),
              mac_vec_snoc.unpack(p, t_hi, x_hi, y, mac_vec(p, trest, xrest, y, u32_hi16(u))), ih),
            mac_vec_snoc_cons(p, u32_lo16(u), t_hi, x_hi, y, mac_vec(p, trest, xrest, y, u32_hi16(u))))

def mac_col_u_zero_x(+t: Word(16n), +y: Word(16n), +c: Word(16n)) ->
  {mac_col_u(t, Word.zero(16n), y, c) == (w16_to_u32(t) + w16_to_u32(c) : U32) : U32}:
  +hm0 = Equal.cong(Word(32n), U32, r => U32{r},
    Word.mul(32n, Word.zero(32n), WP.word_zext(16n, 16n, y)), Word.zero(32n),
    WP.word_mul_zero_l(32n, WP.word_zext(16n, 16n, y)))
  +ht0 = Equal.trans(U32,
    (w16_to_u32(t) + (0 * w16_to_u32(y) : U32) : U32),
    (w16_to_u32(t) + 0 : U32),
    w16_to_u32(t),
    Equal.cong(U32, U32, r => (w16_to_u32(t) + r : U32), (0 * w16_to_u32(y) : U32), 0, hm0),
    WP.u32_add_zero_r(w16_to_u32(t)))
  Equal.cong(U32, U32, r => (r + w16_to_u32(c) : U32),
    (w16_to_u32(t) + (0 * w16_to_u32(y) : U32) : U32), w16_to_u32(t), ht0)

# Outer carry arithmetic bounds
def u32_le_131070_imp_hi16_le_1.go(ord: Cmp, +lo: Word(16n), +hi: Word(16n),
  eord: {Word.cmp(16n, hi, WP.word_one(16n)) == ord : Cmp},
  hle: {WP.cmp_is_le(WP.cmp_lex(ord, Word.cmp(16n, lo, u32_lo16(131070)))) == True{} : Bool}) ->
  {WP.word_le(16n, hi, WP.word_one(16n)) == True{} : Bool}:
  match ord:
    case LT{}: Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(16n, hi, WP.word_one(16n)), LT{}, eord)
    case EQ{}: Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(16n, hi, WP.word_one(16n)), EQ{}, eord)
    case GT{}: WP.absurd_false_eq_true({WP.word_le(16n, hi, WP.word_one(16n)) == True{} : Bool}, hle)

def u32_le_131070_imp_hi16_le_1(+u: U32, hle: {WP.word_le(32n, WP.u32_data(u), WP.u32_data(131070)) == True{} : Bool}) ->
  {WP.word_le(16n, u32_hi16(u), WP.word_one(16n)) == True{} : Bool}:
  match u:
    case U32{w}:
      +hcat = Equal.trans(Cmp,
        Word.cmp(32n, w, WP.word_cat(16n, 16n, u32_lo16(131070), WP.word_one(16n))),
        Word.cmp(32n, WP.word_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w)),
          WP.word_cat(16n, 16n, u32_lo16(131070), WP.word_one(16n))),
        WP.cmp_lex(Word.cmp(16n, WP.word_hi(16n, 16n, w), WP.word_one(16n)),
          Word.cmp(16n, WP.word_lo(16n, 16n, w), u32_lo16(131070))),
        Equal.cong(Word(32n), Cmp, r => Word.cmp(32n, r, WP.word_cat(16n, 16n, u32_lo16(131070), WP.word_one(16n))),
          w, WP.word_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w)),
          Equal.sym(Word(32n), WP.word_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w)), w, WP.word_cat_lo_hi(16n, 16n, w))),
        WP.word_cmp_cat(16n, 16n, WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w), u32_lo16(131070), WP.word_one(16n)))
      +h2 = Equal.trans(Bool,
        WP.cmp_is_le(WP.cmp_lex(Word.cmp(16n, WP.word_hi(16n, 16n, w), WP.word_one(16n)),
          Word.cmp(16n, WP.word_lo(16n, 16n, w), u32_lo16(131070)))),
        WP.word_le(32n, w, WP.u32_data(131070)), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le,
          WP.cmp_lex(Word.cmp(16n, WP.word_hi(16n, 16n, w), WP.word_one(16n)),
            Word.cmp(16n, WP.word_lo(16n, 16n, w), u32_lo16(131070))),
          Word.cmp(32n, w, WP.u32_data(131070)),
          Equal.sym(Cmp, Word.cmp(32n, w, WP.u32_data(131070)),
            WP.cmp_lex(Word.cmp(16n, WP.word_hi(16n, 16n, w), WP.word_one(16n)),
              Word.cmp(16n, WP.word_lo(16n, 16n, w), u32_lo16(131070))), hcat)), hle)
      u32_le_131070_imp_hi16_le_1.go(Word.cmp(16n, WP.word_hi(16n, 16n, w), WP.word_one(16n)),
        WP.word_lo(16n, 16n, w), WP.word_hi(16n, 16n, w), {==}, h2)

type Add16Proof<+x: Word(16n), +y: Word(16n)> is Type:
  Add16Ok{
    no_carry: {WP.word_add_carry(32n, WP.word_zext(16n, 16n, x), WP.word_zext(16n, 16n, y)) == False{} : Bool},
    le_131070: {WP.word_le(32n, WP.u32_data((w16_to_u32(x) + w16_to_u32(y) : U32)), WP.u32_data(131070)) == True{} : Bool},
    hi_le_1: {WP.word_le(16n, u32_hi16((w16_to_u32(x) + w16_to_u32(y) : U32)), WP.word_one(16n)) == True{} : Bool}
  }

def add16_u32_exact(+x: Word(16n), +y: Word(16n)) -> Add16Proof<x, y>:
  +hx = w32_zext16_le_65535(x)
  +hy = w32_zext16_le_65535(y)
  +hnc = WP.word_add_carry_mono(32n, WP.word_zext(16n, 16n, x), WP.u32_data(65535),
    WP.word_zext(16n, 16n, y), WP.u32_data(65535), hx, hy, {==})
  +hle = WP.word_add_le_mono(32n, WP.word_zext(16n, 16n, x), WP.u32_data(65535),
    WP.word_zext(16n, 16n, y), WP.u32_data(65535), hx, hy, {==})
  +hhi = u32_le_131070_imp_hi16_le_1((w16_to_u32(x) + w16_to_u32(y) : U32), hle)
  Add16Ok{hnc, hle, hhi}

type AddLe1Proof<+x: Word(16n), +y: Word(16n)> is Type:
  AddLe1Ok{
    le_2: {WP.word_le(32n, WP.u32_data((w16_to_u32(x) + w16_to_u32(y) : U32)), WP.u32_data(2)) == True{} : Bool},
    u32_eq_lo16: {(w16_to_u32(x) + w16_to_u32(y) : U32) == w16_to_u32(Word.add(16n, x, y)) : U32},
    no_carry_16: {WP.word_add_carry(16n, x, y) == False{} : Bool}
  }

def add_le1_u32_exact(+x: Word(16n), +y: Word(16n),
  +hx: {WP.word_le(16n, x, WP.word_one(16n)) == True{} : Bool},
  +hy: {WP.word_le(16n, y, WP.word_one(16n)) == True{} : Bool}) -> AddLe1Proof<x, y>:
  +hnc16 = WP.word_add_carry_mono(16n, x, WP.word_one(16n), y, WP.word_one(16n), hx, hy, {==})
  +hx32 = Equal.trans(Bool,
    WP.word_le(32n, WP.word_zext(16n, 16n, x), WP.word_zext(16n, 16n, WP.word_one(16n))),
    WP.word_le(16n, x, WP.word_one(16n)), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le,
      Word.cmp(32n, WP.word_zext(16n, 16n, x), WP.word_zext(16n, 16n, WP.word_one(16n))),
      Word.cmp(16n, x, WP.word_one(16n)), WP.word_cmp_zext(16n, 16n, x, WP.word_one(16n))), hx)
  +hy32 = Equal.trans(Bool,
    WP.word_le(32n, WP.word_zext(16n, 16n, y), WP.word_zext(16n, 16n, WP.word_one(16n))),
    WP.word_le(16n, y, WP.word_one(16n)), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le,
      Word.cmp(32n, WP.word_zext(16n, 16n, y), WP.word_zext(16n, 16n, WP.word_one(16n))),
      Word.cmp(16n, y, WP.word_one(16n)), WP.word_cmp_zext(16n, 16n, y, WP.word_one(16n))), hy)
  +hle2 = WP.word_add_le_mono(32n, WP.word_zext(16n, 16n, x), WP.u32_data(1),
    WP.word_zext(16n, 16n, y), WP.u32_data(1), hx32, hy32, {==})
  +heq = Equal.cong(Word(32n), U32, r => U32{r},
    Word.add(32n, WP.word_zext(16n, 16n, x), WP.word_zext(16n, 16n, y)),
    WP.word_zext(16n, 16n, Word.add(16n, x, y)),
    WP.word_add_zext_no_carry(16n, 16n, x, y, hnc16))
  AddLe1Ok{hle2, heq, hnc16}


def add16_le_131070(+x: Word(16n), +y: Word(16n), p: Add16Proof<x, y>) ->
  {WP.word_le(32n, WP.u32_data((w16_to_u32(x) + w16_to_u32(y) : U32)), WP.u32_data(131070)) == True{} : Bool}:
  match p:
    case Add16Ok{_, h, _}: h

def add16_hi_le_1(+x: Word(16n), +y: Word(16n), p: Add16Proof<x, y>) ->
  {WP.word_le(16n, u32_hi16((w16_to_u32(x) + w16_to_u32(y) : U32)), WP.word_one(16n)) == True{} : Bool}:
  match p:
    case Add16Ok{_, _, h}: h

def add_le1_le_2(+x: Word(16n), +y: Word(16n), p: AddLe1Proof<x, y>) ->
  {WP.word_le(32n, WP.u32_data((w16_to_u32(x) + w16_to_u32(y) : U32)), WP.u32_data(2)) == True{} : Bool}:
  match p:
    case AddLe1Ok{h, _, _}: h

def add_le1_u32_eq(+x: Word(16n), +y: Word(16n), p: AddLe1Proof<x, y>) ->
  {(w16_to_u32(x) + w16_to_u32(y) : U32) == w16_to_u32(Word.add(16n, x, y)) : U32}:
  match p:
    case AddLe1Ok{_, h, _}: h

# --- Row16 / Scalar16 packed Word(256) / Word(272) / Word(288) values ---

def scalar16_val256(a: LimbVec(16n)) -> Word(256n):
  pack_limbs(16n, a)

def scalar16_val288(a: LimbVec(16n)) -> Word(288n):
  pack_padded(17n, lv_snoc(16n, a, Word.zero(16n)), Word.zero(16n))

def row16_val272(r: Row16) -> Word(272n):
  match r:
    case Row16{lo, hi}: pack_padded(16n, lo, hi)

def row16_val288(r: Row16) -> Word(288n):
  match r:
    case Row16{lo, hi}: pack_padded(17n, lv_snoc(16n, lo, hi), Word.zero(16n))

def n_val256() -> Word(256n):
  scalar16_val256(n_lv16())

def n_val272() -> Word(272n):
  pack_padded(16n, n_lv16(), Word.zero(16n))

def two_n_val272() -> Word(272n):
  Word.shl(272n, n_val272())

def n_val288() -> Word(288n):
  scalar16_val288(n_lv16())

def two_n_val288() -> Word(288n):
  Word.shl(288n, n_val288())

def word_to_lv(k: Nat, +w: Word(mul16(k))) -> LimbVec(k):
  match k:
    case 0n: LVNil{}
    case 1n++p: LVCon{WP.word_lo(16n, mul16(p), w), word_to_lv(p, WP.word_hi(16n, mul16(p), w))}

def two_n_lv17() -> LimbVec(17n):
  word_to_lv(17n, two_n_val272())

def pack_two_n_lv17() -> {pack_limbs(17n, two_n_lv17()) == two_n_val272() : Word(272n)}:
  {==}

def pack_padded_two_n_lv17() -> {pack_padded(17n, two_n_lv17(), Word.zero(16n)) == two_n_val288() : Word(288n)}:
  {==}

def row16_lt_2n_to_288(+r: Row16, hlt: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool}) ->
  {WP.word_lt(288n, row16_val288(r), two_n_val288()) == True{} : Bool}:
  match r:
    case Row16{lo, hi}:
      Equal.trans(Bool,
        WP.word_lt(288n, pack_padded(17n, lv_snoc(16n, lo, hi), Word.zero(16n)), two_n_val288()),
        WP.word_lt(272n, pack_padded(16n, lo, hi), two_n_val272()),
        True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt,
          Word.cmp(288n, pack_padded(17n, lv_snoc(16n, lo, hi), Word.zero(16n)), pack_padded(17n, two_n_lv17(), Word.zero(16n))),
          Word.cmp(272n, pack_limbs(17n, lv_snoc(16n, lo, hi)), pack_limbs(17n, two_n_lv17())),
          pack_padded_cmp_snoc_zero(17n, lv_snoc(16n, lo, hi), two_n_lv17())),
        hlt)

def scalar16_lt_n_to_le_288(+a: LimbVec(16n), hlt: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {WP.word_le(288n, scalar16_val288(a), n_val288()) == True{} : Bool}:
  +hcmp272 = pack_padded_cmp_snoc_zero(16n, a, n_lv16())
  +hcmp288 = pack_padded_cmp_snoc_zero(17n, lv_snoc(16n, a, Word.zero(16n)), lv_snoc(16n, n_lv16(), Word.zero(16n)))
  +hcmp = Equal.trans(Cmp,
    Word.cmp(288n, scalar16_val288(a), n_val288()),
    Word.cmp(272n, pack_padded(16n, a, Word.zero(16n)), pack_padded(16n, n_lv16(), Word.zero(16n))),
    Word.cmp(256n, scalar16_val256(a), n_val256()),
    hcmp288, hcmp272)
  +hlt288 = Equal.trans(Bool, WP.word_lt(288n, scalar16_val288(a), n_val288()),
    WP.word_lt(256n, scalar16_val256(a), n_val256()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(288n, scalar16_val288(a), n_val288()), Word.cmp(256n, scalar16_val256(a), n_val256()), hcmp),
    hlt)
  WP.word_lt_imp_le(288n, scalar16_val288(a), n_val288(), hlt288)

def cmp_lex_assoc(a: Cmp, b: Cmp, c: Cmp) ->
  {WP.cmp_lex(WP.cmp_lex(a, b), c) == WP.cmp_lex(a, WP.cmp_lex(b, c)) : Cmp}:
  match a:
    case LT{}: {==}
    case GT{}: {==}
    case EQ{}: {==}

def pack_padded_cmp_hi(+k: Nat, +a: LimbVec(k), +ha: Word(16n), +b: LimbVec(k), +hb: Word(16n)) ->
  {Word.cmp(mul16(1n+k), pack_padded(k, a, ha), pack_padded(k, b, hb)) ==
    WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(k), pack_limbs(k, a), pack_limbs(k, b))) : Cmp}:
  match k:
    case 0n:
      match a b:
        case LVNil{} LVNil{}:
          Equal.trans(Cmp,
            Word.cmp(16n, WP.word_cat(16n, 0n, ha, WNil{}), WP.word_cat(16n, 0n, hb, WNil{})),
            Word.cmp(16n, ha, hb),
            WP.cmp_lex(Word.cmp(16n, ha, hb), EQ{}),
            Equal.trans(Cmp,
              Word.cmp(16n, WP.word_cat(16n, 0n, ha, WNil{}), WP.word_cat(16n, 0n, hb, WNil{})),
              Word.cmp(16n, ha, WP.word_cat(16n, 0n, hb, WNil{})),
              Word.cmp(16n, ha, hb),
              Equal.cong(Word(16n), Cmp, w => Word.cmp(16n, w, WP.word_cat(16n, 0n, hb, WNil{})), WP.word_cat(16n, 0n, ha, WNil{}), ha, word_cat_nil_16(ha)),
              Equal.cong(Word(16n), Cmp, w => Word.cmp(16n, ha, w), WP.word_cat(16n, 0n, hb, WNil{}), hb, word_cat_nil_16(hb))),
            Equal.sym(Cmp, WP.cmp_lex(Word.cmp(16n, ha, hb), EQ{}), Word.cmp(16n, ha, hb), WP.cmp_lex_eq_r(Word.cmp(16n, ha, hb))))
    case 1n++p:
      match a b:
        case LVCon{+da, +ra} LVCon{+db, +rb}:
          +s1 = WP.word_cmp_cat(16n, mul16(1n+p), da, pack_padded(p, ra, ha), db, pack_padded(p, rb, hb))
          +s2 = Equal.cong(Cmp, Cmp, c => WP.cmp_lex(c, Word.cmp(16n, da, db)),
            Word.cmp(mul16(1n+p), pack_padded(p, ra, ha), pack_padded(p, rb, hb)),
            WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))),
            pack_padded_cmp_hi(p, ra, ha, rb, hb))
          +s3 = cmp_lex_assoc(Word.cmp(16n, ha, hb), Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db))
          +s4 = Equal.cong(Cmp, Cmp, c => WP.cmp_lex(Word.cmp(16n, ha, hb), c),
            WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db)),
            Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb})),
            Equal.sym(Cmp, Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb})),
              WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db)),
              WP.word_cmp_cat(16n, mul16(p), da, pack_limbs(p, ra), db, pack_limbs(p, rb))))
          Equal.trans(Cmp,
            Word.cmp(mul16(1n+1n+p), pack_padded(1n+p, LVCon{da, ra}, ha), pack_padded(1n+p, LVCon{db, rb}, hb)),
            WP.cmp_lex(Word.cmp(mul16(1n+p), pack_padded(p, ra, ha), pack_padded(p, rb, hb)), Word.cmp(16n, da, db)),
            WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb}))),
            s1, Equal.trans(Cmp,
              WP.cmp_lex(Word.cmp(mul16(1n+p), pack_padded(p, ra, ha), pack_padded(p, rb, hb)), Word.cmp(16n, da, db)),
              WP.cmp_lex(WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), Word.cmp(16n, da, db)),
              WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb}))),
              s2, Equal.trans(Cmp,
                WP.cmp_lex(WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), Word.cmp(16n, da, db)),
                WP.cmp_lex(Word.cmp(16n, ha, hb), WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db))),
                WP.cmp_lex(Word.cmp(16n, ha, hb), Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb}))),
                s3, s4)))

def cmp_lex_lt_imp_hi_le(hi: Cmp, lo: Cmp, h: {WP.cmp_is_lt(WP.cmp_lex(hi, lo)) == True{} : Bool}) ->
  {WP.cmp_is_le(hi) == True{} : Bool}:
  match hi:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: WP.absurd_false_eq_true({False{} == True{} : Bool}, h)

def two_n_lo16() -> LimbVec(16n):
  word_to_lv(16n, WP.word_lo(256n, 16n, two_n_val272()))

def pack_two_n_lo16_one() -> {pack_padded(16n, two_n_lo16(), WP.word_one(16n)) == two_n_val272() : Word(272n)}:
  {==}

def row16_lt_2n_imp_hi_le_1(+r: Row16, hlt: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool}) ->
  {WP.word_le(16n, row16_hi(r), WP.word_one(16n)) == True{} : Bool}:
  match r:
    case Row16{lo, hi}:
      +hlex = Equal.trans(Bool,
        WP.cmp_is_lt(WP.cmp_lex(Word.cmp(16n, hi, WP.word_one(16n)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, two_n_lo16())))),
        WP.word_lt(272n, pack_padded(16n, lo, hi), two_n_val272()), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt,
          WP.cmp_lex(Word.cmp(16n, hi, WP.word_one(16n)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, two_n_lo16()))),
          Word.cmp(272n, pack_padded(16n, lo, hi), pack_padded(16n, two_n_lo16(), WP.word_one(16n))),
          Equal.sym(Cmp, Word.cmp(272n, pack_padded(16n, lo, hi), pack_padded(16n, two_n_lo16(), WP.word_one(16n))),
            WP.cmp_lex(Word.cmp(16n, hi, WP.word_one(16n)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, two_n_lo16()))),
            pack_padded_cmp_hi(16n, lo, hi, two_n_lo16(), WP.word_one(16n)))),
        hlt)
      cmp_lex_lt_imp_hi_le(Word.cmp(16n, hi, WP.word_one(16n)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, two_n_lo16())), hlex)

# --- Word(16)-level CIOS row model & equivalence to cios_row_trace ---

type RowModelOut is Data:
  RowModelOut{
    m16: Word(16n),
    v0_16: Word(16n),
    t16_acc: U32,
    s16: Word(16n),
    s17: Word(16n),
    u16: U32,
    h16: Word(16n),
    v17_u32: U32,
    v17: Word(16n),
    next16: Row16
  }

def cios_row_model.p2(+m16: Word(16n), +t16_acc: U32, +s16: Word(16n), +s17: Word(16n), p2: MacVecOut<16n>) -> RowModelOut:
  match p2:
    case MacVecOut{v_vec, w15}:
      match v_vec:
        case LVCon{+v0, +v_tail}:
          +u16 = (w16_to_u32(s16) + w16_to_u32(w15) : U32)
          +v16 = u32_lo16(u16)
          +h16 = u32_hi16(u16)
          +v17_u32 = (w16_to_u32(s17) + w16_to_u32(h16) : U32)
          +v17 = Word.add(16n, s17, h16)
          RowModelOut{m16, v0, t16_acc, s16, s17, u16, h16, v17_u32, v17, Row16{lv_snoc(15n, v_tail, v16), v17}}

def cios_row_model.p1(+t16: Word(16n), p1: MacVecOut<16n>) -> RowModelOut:
  match p1:
    case MacVecOut{+s_vec, +k15}:
      +t16_acc = (w16_to_u32(t16) + w16_to_u32(k15) : U32)
      +s16 = u32_lo16(t16_acc)
      +s17 = u32_hi16(t16_acc)
      +m16 = u32_lo16((w16_to_u32(lv_hd(15n, s_vec)) * 45375 : U32))
      cios_row_model.p2(m16, t16_acc, s16, s17, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)))

def cios_row_model(r: Row16, a: LimbVec(16n), +bi: Word(16n)) -> RowModelOut:
  match r:
    case Row16{lo, hi}:
      cios_row_model.p1(hi, mac_vec(16n, lo, a, bi, Word.zero(16n)))

def row_model_m(rm: RowModelOut) -> Word(16n):
  match rm:
    case RowModelOut{m, _, _, _, _, _, _, _, _, _}: m

def row_model_next(rm: RowModelOut) -> Row16:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, nx}: nx

def row_model_to_trace(rm: RowModelOut) -> RowTrace:
  match rm:
    case RowModelOut{m16, v0_16, t16_acc, s16, s17, u16, h16, v17_u32, _, next16}:
      RowTrace{w16_to_u32(m16), w16_to_u32(v0_16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16, w16_to_u32(h16), v17_u32, row16_to_state(next16)}

def u32v_hd_lv(+p: Nat, v: LimbVec(1n+p)) ->
  {u32v_hd(p, lv_to_u32v(1n+p, v)) == w16_to_u32(lv_hd(p, v)) : U32}:
  match v:
    case LVCon{_, _}: {==}

def scalar_to_u32v_lv16(a: LimbVec(16n)) ->
  {scalar_to_u32v(lv16_to_scalar(a)) == lv_to_u32v(16n, a) : U32Vec(16n)}:
  match a:
    case LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}:
      {==}

def cios_row_trace_structured_row16(+lo: LimbVec(16n), +hi: Word(16n), +a: LimbVec(16n), +bi: Word(16n)) ->
  {cios_row_trace_structured(row16_to_state(Row16{lo, hi}), lv16_to_scalar(a), w16_to_u32(bi)) ==
    row_trace_from_p1(w16_to_u32(hi), mac_u32_p1(15n, lv_to_u32v(16n, lo), lv_to_u32v(16n, a), w16_to_u32(bi))) : RowTrace}:
  match lo a:
    case LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVNil{}}}}}}}}}}}}}}}}} LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}:
      {==}

def row_trace_from_p2_eq_model(+m16: Word(16n), +t16_acc: U32, +s16: Word(16n), +s17: Word(16n),
  +hs17: {WP.word_le(16n, s17, WP.word_one(16n)) == True{} : Bool},
  p2: MacVecOut<16n>) ->
  {row_trace_from_p2(w16_to_u32(m16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_out_to_u32(16n, p2)) ==
    row_model_to_trace(cios_row_model.p2(m16, t16_acc, s16, s17, p2)) : RowTrace}:
  match p2:
    case MacVecOut{v_vec, +w15}:
      match v_vec:
        case LVCon{+v0, +v_tail}:
          +u16 = (w16_to_u32(s16) + w16_to_u32(w15) : U32)
          +v16 = u32_lo16(u16)
          +h16 = u32_hi16(u16)
          +hv16_u = WP.u32_and_65535_eq_zext_lo16(u16)
          +hh16_u = WP.u32_shrn_16_eq_zext_hi16(u16)
          +hh16_le1 = add16_hi_le_1(s16, w15, add16_u32_exact(s16, w15))
          +hv17_eq = add_le1_u32_eq(s17, h16, add_le1_u32_exact(s17, h16, hs17, hh16_le1))
          +hsnoc = Equal.sym(U32Vec(16n), lv_to_u32v(16n, lv_snoc(15n, v_tail, v16)),
            u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), lv_to_u32v_snoc(15n, v_tail, v16))
          +s1 = Equal.cong(U32, RowTrace,
            x => RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
              U32.shrn(u16, 16n), (w16_to_u32(s17) + U32.shrn(u16, 16n) : U32),
              u32v16_hi_to_row_state(u32v_snoc(15n, lv_to_u32v(15n, v_tail), x), (w16_to_u32(s17) + U32.shrn(u16, 16n) : U32))},
            U32.and(u16, 65535), w16_to_u32(v16), hv16_u)
          +s2 = Equal.cong(U32, RowTrace,
            y => RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
              y, (w16_to_u32(s17) + y : U32),
              u32v16_hi_to_row_state(u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), (w16_to_u32(s17) + y : U32))},
            U32.shrn(u16, 16n), w16_to_u32(h16), hh16_u)
          +s3 = Equal.cong(U32Vec(16n), RowTrace,
            vv => RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
              w16_to_u32(h16), (w16_to_u32(s17) + w16_to_u32(h16) : U32),
              u32v16_hi_to_row_state(vv, (w16_to_u32(s17) + w16_to_u32(h16) : U32))},
            u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), lv_to_u32v(16n, lv_snoc(15n, v_tail, v16)), hsnoc)
          +s4 = Equal.cong(U32, RowTrace,
            z => RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
              w16_to_u32(h16), (w16_to_u32(s17) + w16_to_u32(h16) : U32),
              u32v16_hi_to_row_state(lv_to_u32v(16n, lv_snoc(15n, v_tail, v16)), z)},
            (w16_to_u32(s17) + w16_to_u32(h16) : U32), w16_to_u32(Word.add(16n, s17, h16)), hv17_eq)
          Equal.trans(RowTrace,
            row_trace_from_p2(w16_to_u32(m16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_out_to_u32(16n, MacVecOut{LVCon{v0, v_tail}, w15})),
            RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
              U32.shrn(u16, 16n), (w16_to_u32(s17) + U32.shrn(u16, 16n) : U32),
              u32v16_hi_to_row_state(u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), (w16_to_u32(s17) + U32.shrn(u16, 16n) : U32))},
            row_model_to_trace(cios_row_model.p2(m16, t16_acc, s16, s17, MacVecOut{LVCon{v0, v_tail}, w15})),
            s1, Equal.trans(RowTrace,
              RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
                U32.shrn(u16, 16n), (w16_to_u32(s17) + U32.shrn(u16, 16n) : U32),
                u32v16_hi_to_row_state(u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), (w16_to_u32(s17) + U32.shrn(u16, 16n) : U32))},
              RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
                w16_to_u32(h16), (w16_to_u32(s17) + w16_to_u32(h16) : U32),
                u32v16_hi_to_row_state(u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), (w16_to_u32(s17) + w16_to_u32(h16) : U32))},
              row_model_to_trace(cios_row_model.p2(m16, t16_acc, s16, s17, MacVecOut{LVCon{v0, v_tail}, w15})),
              s2, Equal.trans(RowTrace,
                RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
                  w16_to_u32(h16), (w16_to_u32(s17) + w16_to_u32(h16) : U32),
                  u32v16_hi_to_row_state(u32v_snoc(15n, lv_to_u32v(15n, v_tail), w16_to_u32(v16)), (w16_to_u32(s17) + w16_to_u32(h16) : U32))},
                RowTrace{w16_to_u32(m16), w16_to_u32(v0), t16_acc, w16_to_u32(s16), w16_to_u32(s17), u16,
                  w16_to_u32(h16), (w16_to_u32(s17) + w16_to_u32(h16) : U32),
                  u32v16_hi_to_row_state(lv_to_u32v(16n, lv_snoc(15n, v_tail, v16)), (w16_to_u32(s17) + w16_to_u32(h16) : U32))},
                row_model_to_trace(cios_row_model.p2(m16, t16_acc, s16, s17, MacVecOut{LVCon{v0, v_tail}, w15})),
                s3, s4)))

def row_trace_from_p1_eq_model(+t16: Word(16n), p1: MacVecOut<16n>) ->
  {row_trace_from_p1(w16_to_u32(t16), mac_out_to_u32(16n, p1)) ==
    row_model_to_trace(cios_row_model.p1(t16, p1)) : RowTrace}:
  match p1:
    case MacVecOut{+s_vec, +k15}:
      +t16_acc = (w16_to_u32(t16) + w16_to_u32(k15) : U32)
      +s16 = u32_lo16(t16_acc)
      +s17 = u32_hi16(t16_acc)
      +s0_u = u32v_hd(15n, lv_to_u32v(16n, s_vec))
      +s0_w = lv_hd(15n, s_vec)
      +hs0 = u32v_hd_lv(15n, s_vec)
      +m_u_raw = U32.and((s0_u * 45375 : U32), 65535)
      +m_u_mid = U32.and((w16_to_u32(s0_w) * 45375 : U32), 65535)
      +m16 = u32_lo16((w16_to_u32(s0_w) * 45375 : U32))
      +hm_eq = Equal.trans(U32, m_u_raw, m_u_mid, w16_to_u32(m16),
        Equal.cong(U32, U32, x => U32.and((x * 45375 : U32), 65535), s0_u, w16_to_u32(s0_w), hs0),
        WP.u32_and_65535_eq_zext_lo16((w16_to_u32(s0_w) * 45375 : U32)))
      +hs16_u = WP.u32_and_65535_eq_zext_lo16(t16_acc)
      +hs17_u = WP.u32_shrn_16_eq_zext_hi16(t16_acc)
      +hs17_le1 = add16_hi_le_1(t16, k15, add16_u32_exact(t16, k15))
      +hp2_eq = Equal.trans(MacU32Out<16n>,
        mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), w16_to_u32(m16)),
        mac_u32_p2(15n, lv_to_u32v(16n, s_vec), lv_to_u32v(16n, n_lv16()), w16_to_u32(m16)),
        mac_out_to_u32(16n, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n))),
        Equal.cong(U32Vec(16n), MacU32Out<16n>, nv => mac_u32_p2(15n, lv_to_u32v(16n, s_vec), nv, w16_to_u32(m16)),
          n_u32v16(), lv_to_u32v(16n, n_lv16()), Equal.sym(U32Vec(16n), lv_to_u32v(16n, n_lv16()), n_u32v16(), lv_to_u32v_n())),
        mac_u32_p2_eq(15n, s_vec, n_lv16(), m16))
      +s1 = Equal.cong(U32, RowTrace,
        x => row_trace_from_p2(m_u_raw, t16_acc, x, U32.shrn(t16_acc, 16n), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), m_u_raw)),
        U32.and(t16_acc, 65535), w16_to_u32(s16), hs16_u)
      +s2 = Equal.cong(U32, RowTrace,
        y => row_trace_from_p2(m_u_raw, t16_acc, w16_to_u32(s16), y, mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), m_u_raw)),
        U32.shrn(t16_acc, 16n), w16_to_u32(s17), hs17_u)
      +s3 = Equal.cong(U32, RowTrace,
        mm => row_trace_from_p2(mm, t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), mm)),
        m_u_raw, w16_to_u32(m16), hm_eq)
      +s4 = Equal.cong(MacU32Out<16n>, RowTrace,
        p2 => row_trace_from_p2(w16_to_u32(m16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), p2),
        mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), w16_to_u32(m16)),
        mac_out_to_u32(16n, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n))), hp2_eq)
      Equal.trans(RowTrace,
        row_trace_from_p1(w16_to_u32(t16), mac_out_to_u32(16n, MacVecOut{s_vec, k15})),
        row_trace_from_p2(m_u_raw, t16_acc, w16_to_u32(s16), U32.shrn(t16_acc, 16n), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), m_u_raw)),
        row_model_to_trace(cios_row_model.p1(t16, MacVecOut{s_vec, k15})),
        s1, Equal.trans(RowTrace,
          row_trace_from_p2(m_u_raw, t16_acc, w16_to_u32(s16), U32.shrn(t16_acc, 16n), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), m_u_raw)),
          row_trace_from_p2(m_u_raw, t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), m_u_raw)),
          row_model_to_trace(cios_row_model.p1(t16, MacVecOut{s_vec, k15})),
          s2, Equal.trans(RowTrace,
            row_trace_from_p2(m_u_raw, t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), m_u_raw)),
            row_trace_from_p2(w16_to_u32(m16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), w16_to_u32(m16))),
            row_model_to_trace(cios_row_model.p1(t16, MacVecOut{s_vec, k15})),
            s3, Equal.trans(RowTrace,
              row_trace_from_p2(w16_to_u32(m16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_u32_p2(15n, lv_to_u32v(16n, s_vec), n_u32v16(), w16_to_u32(m16))),
              row_trace_from_p2(w16_to_u32(m16), t16_acc, w16_to_u32(s16), w16_to_u32(s17), mac_out_to_u32(16n, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)))),
              row_model_to_trace(cios_row_model.p1(t16, MacVecOut{s_vec, k15})),
              s4, row_trace_from_p2_eq_model(m16, t16_acc, s16, s17, hs17_le1, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)))))))

def cios_row_trace_eq_model(+r: Row16, +a: LimbVec(16n), +bi: Word(16n)) ->
  {cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)) ==
    row_model_to_trace(cios_row_model(r, a, bi)) : RowTrace}:
  match r:
    case Row16{+lo, +hi}:
      +s1 = cios_row_trace_eq_structured(row16_to_state(Row16{lo, hi}), lv16_to_scalar(a), w16_to_u32(bi))
      +s2 = cios_row_trace_structured_row16(lo, hi, a, bi)
      +s3 = Equal.cong(MacU32Out<16n>, RowTrace, p1 => row_trace_from_p1(w16_to_u32(hi), p1),
        mac_u32_p1(15n, lv_to_u32v(16n, lo), lv_to_u32v(16n, a), w16_to_u32(bi)),
        mac_out_to_u32(16n, mac_vec(16n, lo, a, bi, Word.zero(16n))),
        mac_u32_p1_eq(15n, lo, a, bi))
      +s4 = row_trace_from_p1_eq_model(hi, mac_vec(16n, lo, a, bi, Word.zero(16n)))
      Equal.trans(RowTrace,
        cios_row_trace(row16_to_state(Row16{lo, hi}), lv16_to_scalar(a), w16_to_u32(bi)),
        cios_row_trace_structured(row16_to_state(Row16{lo, hi}), lv16_to_scalar(a), w16_to_u32(bi)),
        row_model_to_trace(cios_row_model(Row16{lo, hi}, a, bi)),
        s1, Equal.trans(RowTrace,
          cios_row_trace_structured(row16_to_state(Row16{lo, hi}), lv16_to_scalar(a), w16_to_u32(bi)),
          row_trace_from_p1(w16_to_u32(hi), mac_u32_p1(15n, lv_to_u32v(16n, lo), lv_to_u32v(16n, a), w16_to_u32(bi))),
          row_model_to_trace(cios_row_model(Row16{lo, hi}, a, bi)),
          s2, Equal.trans(RowTrace,
            row_trace_from_p1(w16_to_u32(hi), mac_u32_p1(15n, lv_to_u32v(16n, lo), lv_to_u32v(16n, a), w16_to_u32(bi))),
            row_trace_from_p1(w16_to_u32(hi), mac_out_to_u32(16n, mac_vec(16n, lo, a, bi, Word.zero(16n)))),
            row_model_to_trace(cios_row_model(Row16{lo, hi}, a, bi)), s3, s4)))



# --- Section 4D: Exact Word(288) Row Equation, < 2n Invariant & cios_row_emitted_correct ---

def row_trace_m(tr: RowTrace) -> U32:
  match tr:
    case RowTrace{m, _, _, _, _, _, _, _, _}: m

def row_trace_v0(tr: RowTrace) -> U32:
  match tr:
    case RowTrace{_, v0, _, _, _, _, _, _, _}: v0

def row_trace_t16_acc(tr: RowTrace) -> U32:
  match tr:
    case RowTrace{_, _, t16, _, _, _, _, _, _}: t16

def row_trace_s17(tr: RowTrace) -> U32:
  match tr:
    case RowTrace{_, _, _, _, s17, _, _, _, _}: s17

def row_trace_u16(tr: RowTrace) -> U32:
  match tr:
    case RowTrace{_, _, _, _, _, u16, _, _, _}: u16

def row_trace_v17(tr: RowTrace) -> U32:
  match tr:
    case RowTrace{_, _, _, _, _, _, _, v17, _}: v17

def mac_vec_out_lo(+k: Nat, r: MacVecOut<k>) -> LimbVec(k):
  match r:
    case MacVecOut{o, _}: o

def mac_vec_cons_hd(+p: Nat, +lo: Word(16n), r: MacVecOut<p>) ->
  {lv_hd(p, mac_vec_out_lo(1n+p, mac_vec.cons(p, lo, r))) == lo : Word(16n)}:
  match r:
    case MacVecOut{_, _}: {==}

def low_digit_cancels_mac_vec(+s0: Word(16n), +s_rest: LimbVec(15n)) ->
  {lv_hd(15n, mac_vec_out_lo(16n, mac_vec(16n, LVCon{s0, s_rest}, n_lv16(), u32_lo16((w16_to_u32(s0) * 45375 : U32)), Word.zero(16n)))) == Word.zero(16n) : Word(16n)}:
  +m16 = u32_lo16((w16_to_u32(s0) * 45375 : U32))
  +u0_mc = mac_col_u(s0, u32_lo16(16705), m16, Word.zero(16n))
  +u0_em = (w16_to_u32(s0) + (w16_to_u32(m16) * 16705 : U32) : U32)
  +hm = WP.u32_and_65535_eq_zext_lo16((w16_to_u32(s0) * 45375 : U32))
  +u0_law = (w16_to_u32(s0) + (U32.and((w16_to_u32(s0) * 45375 : U32), 65535) * 16705 : U32) : U32)
  +hu_em_law = Equal.cong(U32, U32, mm => (w16_to_u32(s0) + (mm * 16705 : U32) : U32),
    w16_to_u32(m16), U32.and((w16_to_u32(s0) * 45375 : U32), 65535),
    Equal.sym(U32, U32.and((w16_to_u32(s0) * 45375 : U32), 65535), w16_to_u32(m16), hm))
  +hu_mc_em = Equal.trans(U32, u0_mc, (w16_to_u32(s0) + (16705 * w16_to_u32(m16) : U32) : U32), u0_em,
    WP.u32_add_zero_r((w16_to_u32(s0) + (16705 * w16_to_u32(m16) : U32) : U32)),
    Equal.cong(U32, U32, r => (w16_to_u32(s0) + r : U32),
      (16705 * w16_to_u32(m16) : U32), (w16_to_u32(m16) * 16705 : U32),
      WP.u32_mul_comm(16705, w16_to_u32(m16))))
  +hand_0 = Equal.trans(U32, w16_to_u32(u32_lo16(u0_mc)), U32.and(u0_law, 65535), 0,
    Equal.trans(U32, w16_to_u32(u32_lo16(u0_mc)), U32.and(u0_mc, 65535), U32.and(u0_law, 65535),
      Equal.sym(U32, U32.and(u0_mc, 65535), w16_to_u32(u32_lo16(u0_mc)), WP.u32_and_65535_eq_zext_lo16(u0_mc)),
      Equal.cong(U32, U32, z => U32.and(z, 65535), u0_mc, u0_law, Equal.trans(U32, u0_mc, u0_em, u0_law, hu_mc_em, hu_em_law))),
    low_digit_cancels_u32(s0))
  +hlo_0 = Equal.trans(Word(16n), u32_lo16(u0_mc), WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, u32_lo16(u0_mc))), Word.zero(16n),
    Equal.sym(Word(16n), WP.word_lo(16n, 16n, WP.word_zext(16n, 16n, u32_lo16(u0_mc))), u32_lo16(u0_mc),
      WP.word_lo_cat(16n, 16n, u32_lo16(u0_mc), Word.zero(16n))),
    Equal.cong(U32, Word(16n), z => u32_lo16(z), w16_to_u32(u32_lo16(u0_mc)), 0, hand_0))
  Equal.trans(Word(16n),
    lv_hd(15n, mac_vec_out_lo(16n, mac_vec(16n, LVCon{s0, s_rest}, n_lv16(), m16, Word.zero(16n)))),
    u32_lo16(u0_mc), Word.zero(16n),
    mac_vec_cons_hd(15n, u32_lo16(u0_mc), mac_vec(15n, s_rest, lv_tl(15n, n_lv16()), m16, u32_hi16(u0_mc))),
    hlo_0)

def mac_vec17_pack_eq(+ts16: LimbVec(16n), +t16: Word(16n), +xs16: LimbVec(16n), +y: Word(16n)) ->
  {Word.add(288n,
    pack_padded(17n, lv_snoc(16n, ts16, t16), Word.zero(16n)),
    Word.mul(288n, pack_padded(17n, lv_snoc(16n, xs16, Word.zero(16n)), Word.zero(16n)), WP.word_zext(16n, 272n, y))) ==
    mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, t16, Word.zero(16n), y, mac_vec(16n, ts16, xs16, y, Word.zero(16n)))) : Word(288n)}:
  +T = pack_padded(17n, lv_snoc(16n, ts16, t16), Word.zero(16n))
  +X = pack_padded(17n, lv_snoc(16n, xs16, Word.zero(16n)), Word.zero(16n))
  +Y = WP.word_zext(16n, 272n, y)
  +hz0 = Equal.sym(Word(288n),
    Word.add(288n, Word.add(288n, T, Word.mul(288n, X, Y)), Word.zero(288n)),
    Word.add(288n, T, Word.mul(288n, X, Y)),
    WP.word_add_zero_r(288n, Word.add(288n, T, Word.mul(288n, X, Y))))
  +he = mac_vec_exact(17n, lv_snoc(16n, ts16, t16), lv_snoc(16n, xs16, Word.zero(16n)), y, Word.zero(16n))
  +hsn = Equal.cong(MacVecOut<17n>, Word(288n), r => mac_vec_out_pack(17n, r),
    mac_vec(17n, lv_snoc(16n, ts16, t16), lv_snoc(16n, xs16, Word.zero(16n)), y, Word.zero(16n)),
    mac_vec_snoc.unpack(16n, t16, Word.zero(16n), y, mac_vec(16n, ts16, xs16, y, Word.zero(16n))),
    mac_vec_snoc(16n, ts16, xs16, t16, Word.zero(16n), y, Word.zero(16n)))
  Equal.trans(Word(288n), Word.add(288n, T, Word.mul(288n, X, Y)),
    Word.add(288n, Word.add(288n, T, Word.mul(288n, X, Y)), Word.zero(288n)),
    mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, t16, Word.zero(16n), y, mac_vec(16n, ts16, xs16, y, Word.zero(16n)))),
    hz0, Equal.trans(Word(288n),
      Word.add(288n, Word.add(288n, T, Word.mul(288n, X, Y)), Word.zero(288n)),
      mac_vec_out_pack(17n, mac_vec(17n, lv_snoc(16n, ts16, t16), lv_snoc(16n, xs16, Word.zero(16n)), y, Word.zero(16n))),
      mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, t16, Word.zero(16n), y, mac_vec(16n, ts16, xs16, y, Word.zero(16n)))),
      he, hsn))

def mac_vec17_unpack_zero_x(+t16: Word(16n), +y: Word(16n), +out16: LimbVec(16n), +c15: Word(16n)) ->
  {mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, t16, Word.zero(16n), y, MacVecOut{out16, c15})) ==
    pack_padded(17n, lv_snoc(16n, out16, u32_lo16((w16_to_u32(t16) + w16_to_u32(c15) : U32))),
      u32_hi16((w16_to_u32(t16) + w16_to_u32(c15) : U32))) : Word(288n)}:
  Equal.cong(U32, Word(288n), u => pack_padded(17n, lv_snoc(16n, out16, u32_lo16(u)), u32_hi16(u)),
    mac_col_u(t16, Word.zero(16n), y, c15), (w16_to_u32(t16) + w16_to_u32(c15) : U32),
    mac_col_u_zero_x(t16, y, c15))

def match_rm_v0(rm: RowModelOut) -> Word(16n):
  match rm:
    case RowModelOut{_, v0, _, _, _, _, _, _, _, _}: v0

def match_rm_t16_acc(rm: RowModelOut) -> U32:
  match rm:
    case RowModelOut{_, _, t16, _, _, _, _, _, _, _}: t16

def match_rm_s17(rm: RowModelOut) -> Word(16n):
  match rm:
    case RowModelOut{_, _, _, _, s17, _, _, _, _, _}: s17

def match_rm_u16(rm: RowModelOut) -> U32:
  match rm:
    case RowModelOut{_, _, _, _, _, u16, _, _, _, _}: u16

def match_rm_v17_u32(rm: RowModelOut) -> U32:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, v17, _, _}: v17

type RowModelProps<+rm: RowModelOut> is Type:
  RowModelPropsOk{
    v0_zero: {match_rm_v0(rm) == Word.zero(16n) : Word(16n)},
    t16_acc_le: {WP.word_le(32n, WP.u32_data(match_rm_t16_acc(rm)), WP.u32_data(131070)) == True{} : Bool},
    s17_le: {WP.word_le(32n, WP.u32_data(w16_to_u32(match_rm_s17(rm))), WP.u32_data(1)) == True{} : Bool},
    u16_le: {WP.word_le(32n, WP.u32_data(match_rm_u16(rm)), WP.u32_data(131070)) == True{} : Bool},
    v17_le: {WP.word_le(32n, WP.u32_data(match_rm_v17_u32(rm)), WP.u32_data(2)) == True{} : Bool}
  }

def row_model_p2_m_eq(+m16: Word(16n), +t16_acc: U32, +s16: Word(16n), +s17: Word(16n), p2: MacVecOut<16n>) ->
  {row_model_m(cios_row_model.p2(m16, t16_acc, s16, s17, p2)) == m16 : Word(16n)}:
  match p2:
    case MacVecOut{v_vec, _}:
      match v_vec:
        case LVCon{_, _}: {==}

def cios_row_model.p2_eq(+s_vec: LimbVec(16n), +t16_acc: U32, +s16: Word(16n), +s17: Word(16n), +m16: Word(16n),
  +p2: MacVecOut<16n>,
  ep2: {mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)) == p2 : MacVecOut<16n>},
  hv0: {lv_hd(15n, mac_vec_out_lo(16n, p2)) == Word.zero(16n) : Word(16n)}) ->
  {Word.add(288n,
    pack_padded(17n, lv_snoc(16n, s_vec, s16), s17),
    Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288())) ==
    WP.word_shl_k(16n, 272n, row16_val272(row_model_next(cios_row_model.p2(m16, t16_acc, s16, s17, p2)))) : Word(288n)}:
  match p2:
    case MacVecOut{v_vec, +w15}:
      match v_vec:
        case LVCon{+v0, +v_tail}:
          +u16 = (w16_to_u32(s16) + w16_to_u32(w15) : U32)
          +v16 = u32_lo16(u16)
          +h16 = u32_hi16(u16)
          +v17 = Word.add(16n, s17, h16)
          +S0 = pack_padded(17n, lv_snoc(16n, s_vec, s16), Word.zero(16n))
          +Z17 = pack_padded(17n, lv_zero(17n), s17)
          +MN = Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288())
          +NM = Word.mul(288n, n_val288(), WP.word_zext(16n, 272n, m16))
          +hp2_17 = Equal.trans(Word(288n),
            Word.add(288n, S0, NM),
            mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, s16, Word.zero(16n), m16, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)))),
            pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), h16),
            mac_vec17_pack_eq(s_vec, s16, n_lv16(), m16),
            Equal.trans(Word(288n),
              mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, s16, Word.zero(16n), m16, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)))),
              mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, s16, Word.zero(16n), m16, MacVecOut{LVCon{v0, v_tail}, w15})),
              pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), h16),
              Equal.cong(MacVecOut<16n>, Word(288n), r => mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, s16, Word.zero(16n), m16, r)),
                mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)), MacVecOut{LVCon{v0, v_tail}, w15}, ep2),
              mac_vec17_unpack_zero_x(s16, m16, LVCon{v0, v_tail}, w15)))
          +hs_split = Equal.sym(Word(288n), Word.add(288n, S0, Z17), pack_padded(17n, lv_snoc(16n, s_vec, s16), s17),
            Equal.trans(Word(288n), Word.add(288n, S0, Z17),
              pack_padded(17n, lv_snoc(16n, s_vec, s16), Word.add(16n, Word.zero(16n), s17)),
              pack_padded(17n, lv_snoc(16n, s_vec, s16), s17),
              pack_padded_add_top(17n, lv_snoc(16n, s_vec, s16), Word.zero(16n), s17),
              Equal.cong(Word(16n), Word(288n), w => pack_padded(17n, lv_snoc(16n, s_vec, s16), w),
                Word.add(16n, Word.zero(16n), s17), s17, WP.word_add_zero_l(16n, s17))))
          +step1 = Equal.trans(Word(288n),
            Word.add(288n, pack_padded(17n, lv_snoc(16n, s_vec, s16), s17), MN),
            Word.add(288n, Word.add(288n, S0, Z17), NM),
            Word.add(288n, Word.add(288n, S0, NM), Z17),
            Equal.trans(Word(288n),
              Word.add(288n, pack_padded(17n, lv_snoc(16n, s_vec, s16), s17), MN),
              Word.add(288n, Word.add(288n, S0, Z17), MN),
              Word.add(288n, Word.add(288n, S0, Z17), NM),
              Equal.cong(Word(288n), Word(288n), w => Word.add(288n, w, MN),
                pack_padded(17n, lv_snoc(16n, s_vec, s16), s17), Word.add(288n, S0, Z17), hs_split),
              Equal.cong(Word(288n), Word(288n), w => Word.add(288n, Word.add(288n, S0, Z17), w),
                MN, NM, WP.word_mul_comm(288n, WP.word_zext(16n, 272n, m16), n_val288()))),
            Equal.trans(Word(288n),
              Word.add(288n, Word.add(288n, S0, Z17), NM),
              Word.add(288n, S0, Word.add(288n, Z17, NM)),
              Word.add(288n, Word.add(288n, S0, NM), Z17),
              WP.word_add_assoc(288n, S0, Z17, NM),
              Equal.trans(Word(288n),
                Word.add(288n, S0, Word.add(288n, Z17, NM)),
                Word.add(288n, S0, Word.add(288n, NM, Z17)),
                Word.add(288n, Word.add(288n, S0, NM), Z17),
                Equal.cong(Word(288n), Word(288n), w => Word.add(288n, S0, w), Word.add(288n, Z17, NM), Word.add(288n, NM, Z17), Word.add_comm(288n, Z17, NM)),
                Equal.sym(Word(288n), Word.add(288n, Word.add(288n, S0, NM), Z17), Word.add(288n, S0, Word.add(288n, NM, Z17)),
                  WP.word_add_assoc(288n, S0, NM, Z17)))))
          +step2 = Equal.trans(Word(288n),
            Word.add(288n, Word.add(288n, S0, NM), Z17),
            Word.add(288n, pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), h16), Z17),
            pack_padded(17n, lv_snoc(16n, LVCon{Word.zero(16n), v_tail}, v16), v17),
            Equal.cong(Word(288n), Word(288n), w => Word.add(288n, w, Z17),
              Word.add(288n, S0, NM), pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), h16), hp2_17),
            Equal.trans(Word(288n),
              Word.add(288n, pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), h16), Z17),
              pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), Word.add(16n, h16, s17)),
              pack_padded(17n, lv_snoc(16n, LVCon{Word.zero(16n), v_tail}, v16), v17),
              pack_padded_add_top(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), h16, s17),
              Equal.trans(Word(288n),
                pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), Word.add(16n, h16, s17)),
                pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), v17),
                pack_padded(17n, lv_snoc(16n, LVCon{Word.zero(16n), v_tail}, v16), v17),
                Equal.cong(Word(16n), Word(288n), w => pack_padded(17n, lv_snoc(16n, LVCon{v0, v_tail}, v16), w),
                  Word.add(16n, h16, s17), v17, Word.add_comm(16n, h16, s17)),
                Equal.cong(Word(16n), Word(288n), z => WP.word_cat(16n, 272n, z, pack_padded(16n, lv_snoc(15n, v_tail, v16), v17)),
                  v0, Word.zero(16n), hv0))))
          Equal.trans(Word(288n),
            Word.add(288n, pack_padded(17n, lv_snoc(16n, s_vec, s16), s17), MN),
            Word.add(288n, Word.add(288n, S0, NM), Z17),
            WP.word_shl_k(16n, 272n, row16_val272(row_model_next(cios_row_model.p2(m16, t16_acc, s16, s17, MacVecOut{LVCon{v0, v_tail}, w15})))),
            step1, step2)

def cios_row_model.p1_eq(+lo: LimbVec(16n), +hi: Word(16n), +a: LimbVec(16n), +bi: Word(16n),
  +p1: MacVecOut<16n>,
  ep1: {mac_vec(16n, lo, a, bi, Word.zero(16n)) == p1 : MacVecOut<16n>}) ->
  {Word.add(288n,
    Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
    Word.mul(288n, WP.word_zext(16n, 272n, row_model_m(cios_row_model.p1(hi, p1))), n_val288())) ==
    WP.word_shl_k(16n, 272n, row16_val272(row_model_next(cios_row_model.p1(hi, p1)))) : Word(288n)}:
  match p1:
    case MacVecOut{s_vec, +k15}:
      match s_vec:
        case LVCon{+s0, +s_rest}:
          +t16_acc = (w16_to_u32(hi) + w16_to_u32(k15) : U32)
          +s16 = u32_lo16(t16_acc)
          +s17 = u32_hi16(t16_acc)
          +m16 = u32_lo16((w16_to_u32(s0) * 45375 : U32))
          +p2 = mac_vec(16n, LVCon{s0, s_rest}, n_lv16(), m16, Word.zero(16n))
          +hp1 = Equal.trans(Word(288n),
            Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
            mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, hi, Word.zero(16n), bi, mac_vec(16n, lo, a, bi, Word.zero(16n)))),
            pack_padded(17n, lv_snoc(16n, LVCon{s0, s_rest}, s16), s17),
            mac_vec17_pack_eq(lo, hi, a, bi),
            Equal.trans(Word(288n),
              mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, hi, Word.zero(16n), bi, mac_vec(16n, lo, a, bi, Word.zero(16n)))),
              mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, hi, Word.zero(16n), bi, MacVecOut{LVCon{s0, s_rest}, k15})),
              pack_padded(17n, lv_snoc(16n, LVCon{s0, s_rest}, s16), s17),
              Equal.cong(MacVecOut<16n>, Word(288n), r => mac_vec_out_pack(17n, mac_vec_snoc.unpack(16n, hi, Word.zero(16n), bi, r)),
                mac_vec(16n, lo, a, bi, Word.zero(16n)), MacVecOut{LVCon{s0, s_rest}, k15}, ep1),
              mac_vec17_unpack_zero_x(hi, bi, LVCon{s0, s_rest}, k15)))
          +hp2 = cios_row_model.p2_eq(LVCon{s0, s_rest}, t16_acc, s16, s17, m16, p2, {==}, low_digit_cancels_mac_vec(s0, s_rest))
          +hm_eq = row_model_p2_m_eq(m16, t16_acc, s16, s17, p2)
          Equal.trans(Word(288n),
            Word.add(288n,
              Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
              Word.mul(288n, WP.word_zext(16n, 272n, row_model_m(cios_row_model.p2(m16, t16_acc, s16, s17, p2))), n_val288())),
            Word.add(288n, pack_padded(17n, lv_snoc(16n, LVCon{s0, s_rest}, s16), s17),
              Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288())),
            WP.word_shl_k(16n, 272n, row16_val272(row_model_next(cios_row_model.p2(m16, t16_acc, s16, s17, p2)))),
            Equal.trans(Word(288n),
              Word.add(288n,
                Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
                Word.mul(288n, WP.word_zext(16n, 272n, row_model_m(cios_row_model.p2(m16, t16_acc, s16, s17, p2))), n_val288())),
              Word.add(288n,
                Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
                Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288())),
              Word.add(288n, pack_padded(17n, lv_snoc(16n, LVCon{s0, s_rest}, s16), s17),
                Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288())),
              Equal.cong(Word(16n), Word(288n), mm => Word.add(288n,
                Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
                Word.mul(288n, WP.word_zext(16n, 272n, mm), n_val288())),
                row_model_m(cios_row_model.p2(m16, t16_acc, s16, s17, p2)), m16, hm_eq),
              Equal.cong(Word(288n), Word(288n), w => Word.add(288n, w, Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288())),
                Word.add(288n, row16_val288(Row16{lo, hi}), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
                pack_padded(17n, lv_snoc(16n, LVCon{s0, s_rest}, s16), s17), hp1)),
            hp2)

def cios_row_word288_eq(+r: Row16, +a: LimbVec(16n), +bi: Word(16n)) ->
  {Word.add(288n,
    Word.add(288n, row16_val288(r), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
    Word.mul(288n, WP.word_zext(16n, 272n, row_model_m(cios_row_model(r, a, bi))), n_val288())) ==
    WP.word_shl_k(16n, 272n, row16_val272(row_model_next(cios_row_model(r, a, bi)))) : Word(288n)}:
  match r:
    case Row16{+lo, +hi}:
      cios_row_model.p1_eq(lo, hi, a, bi, mac_vec(16n, lo, a, bi, Word.zero(16n)), {==})

# Model bounds & v0 == 0
def cios_row_model_p2_bounds(+m16: Word(16n), +t16_acc: U32, +s16: Word(16n), +s17: Word(16n),
  +ht16_le: {WP.word_le(32n, WP.u32_data(t16_acc), WP.u32_data(131070)) == True{} : Bool},
  +hs17_le1: {WP.word_le(16n, s17, WP.word_one(16n)) == True{} : Bool},
  +p2: MacVecOut<16n>,
  +hv0: {lv_hd(15n, mac_vec_out_lo(16n, p2)) == Word.zero(16n) : Word(16n)}) ->
  RowModelProps<cios_row_model.p2(m16, t16_acc, s16, s17, p2)>:
  match p2:
    case MacVecOut{v_vec, +w15}:
      match v_vec:
        case LVCon{+v0, +v_tail}:
          +u16 = (w16_to_u32(s16) + w16_to_u32(w15) : U32)
          +h16 = u32_hi16(u16)
          ha16 = add16_u32_exact(s16, w15)
          +hu16_le = add16_le_131070(s16, w15, ha16)
          +hh16_le1 = add16_hi_le_1(s16, w15, add16_u32_exact(s16, w15))
          +hv17_le = add_le1_le_2(s17, h16, add_le1_u32_exact(s17, h16, hs17_le1, hh16_le1))
          +hs17_32 = Equal.trans(Bool,
            WP.word_le(32n, WP.word_zext(16n, 16n, s17), WP.word_zext(16n, 16n, WP.word_one(16n))),
            WP.word_le(16n, s17, WP.word_one(16n)), True{},
            Equal.cong(Cmp, Bool, WP.cmp_is_le,
              Word.cmp(32n, WP.word_zext(16n, 16n, s17), WP.word_zext(16n, 16n, WP.word_one(16n))),
              Word.cmp(16n, s17, WP.word_one(16n)), WP.word_cmp_zext(16n, 16n, s17, WP.word_one(16n))), hs17_le1)
          RowModelPropsOk{hv0, ht16_le, hs17_32, hu16_le, hv17_le}

def cios_row_model_p1_bounds(+hi: Word(16n), +p1: MacVecOut<16n>) ->
  RowModelProps<cios_row_model.p1(hi, p1)>:
  match p1:
    case MacVecOut{s_vec, +k15}:
      match s_vec:
        case LVCon{+s0, +s_rest}:
          +t16_acc = (w16_to_u32(hi) + w16_to_u32(k15) : U32)
          +s16 = u32_lo16(t16_acc)
          +s17 = u32_hi16(t16_acc)
          +m16 = u32_lo16((w16_to_u32(s0) * 45375 : U32))
          +ht16_le = add16_le_131070(hi, k15, add16_u32_exact(hi, k15))
          +hs17_le1 = add16_hi_le_1(hi, k15, add16_u32_exact(hi, k15))
          cios_row_model_p2_bounds(m16, t16_acc, s16, s17, ht16_le, hs17_le1,
            mac_vec(16n, LVCon{s0, s_rest}, n_lv16(), m16, Word.zero(16n)),
            low_digit_cancels_mac_vec(s0, s_rest))

def cios_row_model_bounds(+r: Row16, +a: LimbVec(16n), +bi: Word(16n)) ->
  RowModelProps<cios_row_model(r, a, bi)>:
  match r:
    case Row16{+lo, +hi}:
      cios_row_model_p1_bounds(hi, mac_vec(16n, lo, a, bi, Word.zero(16n)))

# --- Outgoing CIOS < 2n bound preservation ---

def mul16_n288_plus_n_bound.unpack(+y: Word(16n), mz: WP.MulZextResult<16n, 288n, 0n, y, n_val288()>) ->
  ({WP.word_add_carry(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()) == False{} : Bool} &
   {WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()),
     WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}):
  match mz:
    case WP.MulZextOk{+hnc, +hle, _}:
      +hgo = WP.word_mul_go_zext_a(16n, 272n, 288n, y, n_val288())
      +hnc2 = Equal.trans(Bool,
        WP.word_add_carry(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()),
        WP.word_add_carry(288n, Word.mul.go(288n, 16n, y, n_val288(), Word.zero(288n)), n_val288()), False{},
        Equal.cong(Word(288n), Bool, w => WP.word_add_carry(288n, w, n_val288()),
          Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()),
          Word.mul.go(288n, 16n, y, n_val288(), Word.zero(288n)), hgo), hnc)
      +hle2 = Equal.trans(Bool,
        WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()),
          WP.word_shl_iter(16n, 288n, n_val288())),
        WP.word_le(288n, Word.add(288n, Word.mul.go(288n, 16n, y, n_val288(), Word.zero(288n)), n_val288()),
          WP.word_shl_iter(16n, 288n, n_val288())), True{},
        Equal.cong(Word(288n), Bool, w => WP.word_le(288n, Word.add(288n, w, n_val288()), WP.word_shl_iter(16n, 288n, n_val288())),
          Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()),
          Word.mul.go(288n, 16n, y, n_val288(), Word.zero(288n)), hgo), hle)
      (hnc2, hle2)

def mul16_n288_plus_n_bound(+y: Word(16n)) ->
  ({WP.word_add_carry(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()) == False{} : Bool} &
   {WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()),
     WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}):
  mul16_n288_plus_n_bound.unpack(y, WP.word_mul_go_zext_bound(16n, 288n, 0n, y, n_val288(), {==}))

def word288_sum_reassoc_2n(+T: Word(288n), +P: Word(288n), +Q: Word(288n), +N: Word(288n)) ->
  {Word.add(288n, Word.add(288n, Word.add(288n, T, P), Q), Word.shl(288n, N)) ==
    Word.add(288n, Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, Q, N)) : Word(288n)}:
  +h2n = WP.word_shl_eq_add_self(288n, N)
  +s1 = Equal.cong(Word(288n), Word(288n), w => Word.add(288n, Word.add(288n, Word.add(288n, T, P), Q), w),
    Word.shl(288n, N), Word.add(288n, N, N), h2n)
  +s2 = WP.word_add_swap_mid(288n, Word.add(288n, T, P), Q, N, N)
  +s3 = Equal.cong(Word(288n), Word(288n), w => Word.add(288n, w, Word.add(288n, Q, N)),
    Word.add(288n, Word.add(288n, T, P), N), Word.add(288n, T, Word.add(288n, P, N)),
    WP.word_add_assoc(288n, T, P, N))
  Equal.trans(Word(288n),
    Word.add(288n, Word.add(288n, Word.add(288n, T, P), Q), Word.shl(288n, N)),
    Word.add(288n, Word.add(288n, Word.add(288n, T, P), Q), Word.add(288n, N, N)),
    Word.add(288n, Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, Q, N)),
    s1, Equal.trans(Word(288n),
      Word.add(288n, Word.add(288n, Word.add(288n, T, P), Q), Word.add(288n, N, N)),
      Word.add(288n, Word.add(288n, Word.add(288n, T, P), N), Word.add(288n, Q, N)),
      Word.add(288n, Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, Q, N)), s2, s3))

def word_le_ones_poly.step(b: Bool, ord: Cmp, h: {WP.cmp_is_le(ord) == True{} : Bool}) ->
  {WP.cmp_is_le(Word.cmp.fin(b, True{}, ord)) == True{} : Bool}:
  match b ord:
    case False{} LT{}: {==}
    case True{} LT{}: {==}
    case False{} EQ{}: {==}
    case True{} EQ{}: {==}
    case False{} GT{}: WP.absurd_false_eq_true({WP.cmp_is_le(Word.cmp.fin(False{}, True{}, GT{})) == True{} : Bool}, h)
    case True{} GT{}: WP.absurd_false_eq_true({WP.cmp_is_le(Word.cmp.fin(True{}, True{}, GT{})) == True{} : Bool}, h)

def word_le_ones_poly(n: Nat, +x: Word(n)) -> {WP.word_le(n, x, WP.word_ones(n)) == True{} : Bool}:
  match n:
    case 0n:
      match x:
        case WNil{}: {==}
    case 1n++p:
      match x:
        case WCon{b, t}:
          word_le_ones_poly.step(b, Word.cmp(p, t, WP.word_ones(p)), word_le_ones_poly(p, t))

def lv_ones(k: Nat) -> LimbVec(k):
  match k:
    case 0n: LVNil{}
    case 1n+p: LVCon{WP.word_ones(16n), lv_ones(p)}

def cmp_lex_le_both(hi: Cmp, lo: Cmp, h1: {WP.cmp_is_le(hi) == True{} : Bool}, h2: {WP.cmp_is_le(lo) == True{} : Bool}) ->
  {WP.cmp_is_le(WP.cmp_lex(hi, lo)) == True{} : Bool}:
  match hi:
    case LT{}: {==}
    case EQ{}: h2
    case GT{}: WP.absurd_false_eq_true({False{} == True{} : Bool}, h1)

def row16_hi_le_2_imp_le_max(+lo: LimbVec(16n), +hi: Word(16n),
  +hhi: {WP.word_le(16n, hi, u32_lo16(2)) == True{} : Bool}) ->
  {WP.word_le(272n, pack_padded(16n, lo, hi), pack_padded(16n, lv_ones(16n), u32_lo16(2))) == True{} : Bool}:
  +hcmp = pack_padded_cmp_hi(16n, lo, hi, lv_ones(16n), u32_lo16(2))
  +hlo = word_le_ones_poly(256n, pack_limbs(16n, lo))
  Equal.trans(Bool,
    WP.word_le(272n, pack_padded(16n, lo, hi), pack_padded(16n, lv_ones(16n), u32_lo16(2))),
    WP.cmp_is_le(WP.cmp_lex(Word.cmp(16n, hi, u32_lo16(2)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, lv_ones(16n))))),
    True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le,
      Word.cmp(272n, pack_padded(16n, lo, hi), pack_padded(16n, lv_ones(16n), u32_lo16(2))),
      WP.cmp_lex(Word.cmp(16n, hi, u32_lo16(2)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, lv_ones(16n)))),
      hcmp),
    cmp_lex_le_both(Word.cmp(16n, hi, u32_lo16(2)), Word.cmp(256n, pack_limbs(16n, lo), pack_limbs(16n, lv_ones(16n))), hhi, hlo))

def cios_row_next_lt_2n.go(+T: Word(288n), +P: Word(288n), +Q: Word(288n), +next16: Row16,
  +hT: {WP.word_lt(288n, T, two_n_val288()) == True{} : Bool},
  +hle_pn: {WP.word_le(288n, Word.add(288n, P, n_val288()), WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool},
  +hle_qn: {WP.word_le(288n, Word.add(288n, Q, n_val288()), WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool},
  +hhi_le2: {WP.word_le(16n, row16_hi(next16), u32_lo16(2)) == True{} : Bool},
  +hrow: {Word.add(288n, Word.add(288n, T, P), Q) == WP.word_shl_k(16n, 272n, row16_val272(next16)) : Word(288n)}) ->
  {WP.word_lt(272n, row16_val272(next16), two_n_val272()) == True{} : Bool}:
  match next16:
    case Row16{+nlo, +nhi}:
      +next272 = pack_padded(16n, nlo, nhi)
      +N = n_val288()
      +TN = two_n_val288()
      +SN = WP.word_shl_iter(16n, 288n, N)
      +hlt_t_pn = WP.word_add_lt_le_mono(288n, T, TN, Word.add(288n, P, N), SN, hT, hle_pn, {==})
      +hlt_all = WP.word_add_lt_le_mono(288n,
        Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, TN, SN),
        Word.add(288n, Q, N), SN, hlt_t_pn, hle_qn, {==})
      +hre = word288_sum_reassoc_2n(T, P, Q, N)
      +hlt_lhs = Equal.trans(Bool,
        WP.word_lt(288n, Word.add(288n, WP.word_shl_k(16n, 272n, next272), TN), Word.add(288n, WP.word_shl_k(16n, 272n, two_n_val272()), TN)),
        WP.word_lt(288n, Word.add(288n, Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, Q, N)), Word.add(288n, Word.add(288n, TN, SN), SN)),
        True{},
        Equal.cong(Word(288n), Bool, w => WP.word_lt(288n, w, Word.add(288n, Word.add(288n, TN, SN), SN)),
          Word.add(288n, WP.word_shl_k(16n, 272n, next272), TN),
          Word.add(288n, Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, Q, N)),
          Equal.trans(Word(288n),
            Word.add(288n, WP.word_shl_k(16n, 272n, next272), TN),
            Word.add(288n, Word.add(288n, Word.add(288n, T, P), Q), TN),
            Word.add(288n, Word.add(288n, T, Word.add(288n, P, N)), Word.add(288n, Q, N)),
            Equal.cong(Word(288n), Word(288n), w => Word.add(288n, w, TN),
              WP.word_shl_k(16n, 272n, next272), Word.add(288n, Word.add(288n, T, P), Q),
              Equal.sym(Word(288n), Word.add(288n, Word.add(288n, T, P), Q), WP.word_shl_k(16n, 272n, next272), hrow)),
            hre)),
        hlt_all)
      +hmax272 = pack_padded(16n, lv_ones(16n), u32_lo16(2))
      +hle_max = row16_hi_le_2_imp_le_max(nlo, nhi, hhi_le2)
      +hle_shl_max = Equal.trans(Bool,
        WP.word_le(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, hmax272)),
        WP.word_le(272n, next272, hmax272), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le,
          Word.cmp(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, hmax272)),
          Word.cmp(272n, next272, hmax272), WP.word_cmp_shl_k(16n, 272n, next272, hmax272)), hle_max)
      +hnc_lhs = WP.word_add_carry_mono(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, hmax272),
        TN, TN, hle_shl_max, Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(288n, TN, TN), EQ{}, WP.word_cmp_refl(288n, TN)), {==})
      +hlt_shl = WP.word_add_cancel_lt_r(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, two_n_val272()), TN,
        hnc_lhs, {==}, hlt_lhs)
      Equal.trans(Bool,
        WP.word_lt(272n, next272, two_n_val272()),
        WP.word_lt(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, two_n_val272())),
        True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt,
          Word.cmp(272n, next272, two_n_val272()),
          Word.cmp(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, two_n_val272())),
          Equal.sym(Cmp, Word.cmp(288n, WP.word_shl_k(16n, 272n, next272), WP.word_shl_k(16n, 272n, two_n_val272())),
            Word.cmp(272n, next272, two_n_val272()), WP.word_cmp_shl_k(16n, 272n, next272, two_n_val272()))),
        hlt_shl)

def mul_a_bi_plus_n_bound.unpack(+a: LimbVec(16n), +bi: Word(16n),
  +ha_le: {WP.word_le(288n, scalar16_val288(a), n_val288()) == True{} : Bool},
  nb: ({WP.word_add_carry(288n, Word.mul(288n, WP.word_zext(16n, 272n, bi), n_val288()), n_val288()) == False{} : Bool} &
       {WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, bi), n_val288()), n_val288()),
         WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool})) ->
  {WP.word_le(288n, Word.add(288n, Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi)), n_val288()),
    WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}:
  match nb:
    case (+hnc_nb, +hle_nb):
      +A = scalar16_val288(a)
      +N = n_val288()
      +B = WP.word_zext(16n, 272n, bi)
      +hgo_a = Equal.trans(Word(288n), Word.mul(288n, A, B), Word.mul(288n, B, A), Word.mul.go(288n, 16n, bi, A, Word.zero(288n)),
        WP.word_mul_comm(288n, A, B), WP.word_mul_go_zext_a(16n, 272n, 288n, bi, A))
      +hgo_n = WP.word_mul_go_zext_a(16n, 272n, 288n, bi, N)
      +hle_go = WP.word_mul_go_le_b(16n, 288n, bi, A, N, ha_le, {==})
      +hle_mul = Equal.trans(Bool,
        WP.word_le(288n, Word.mul(288n, A, B), Word.mul(288n, B, N)),
        WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), Word.mul.go(288n, 16n, bi, N, Word.zero(288n))),
        True{},
        Equal.trans(Bool,
          WP.word_le(288n, Word.mul(288n, A, B), Word.mul(288n, B, N)),
          WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), Word.mul(288n, B, N)),
          WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), Word.mul.go(288n, 16n, bi, N, Word.zero(288n))),
          Equal.cong(Word(288n), Bool, w => WP.word_le(288n, w, Word.mul(288n, B, N)),
            Word.mul(288n, A, B), Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), hgo_a),
          Equal.cong(Word(288n), Bool, w => WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), w),
            Word.mul(288n, B, N), Word.mul.go(288n, 16n, bi, N, Word.zero(288n)), hgo_n)),
        hle_go)
      +hstep = WP.word_add_le_mono(288n, Word.mul(288n, A, B), Word.mul(288n, B, N), N, N, hle_mul,
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(288n, N, N), EQ{}, WP.word_cmp_refl(288n, N)), hnc_nb)
      WP.word_le_trans(288n, Word.add(288n, Word.mul(288n, A, B), N), Word.add(288n, Word.mul(288n, B, N), N),
        WP.word_shl_iter(16n, 288n, N), hstep, hle_nb)

def mul_a_bi_plus_n_bound(+a: LimbVec(16n), +bi: Word(16n),
  +ha_lt: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {WP.word_le(288n, Word.add(288n, Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi)), n_val288()),
    WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}:
  mul_a_bi_plus_n_bound.unpack(a, bi, scalar16_lt_n_to_le_288(a, ha_lt), mul16_n288_plus_n_bound(bi))

def mul_m_n_plus_n_bound.snd(+m16: Word(16n),
  nb: ({WP.word_add_carry(288n, Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288()), n_val288()) == False{} : Bool} &
       {WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288()), n_val288()),
         WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool})) ->
  {WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288()), n_val288()),
    WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}:
  match nb:
    case (_, hle): hle

def row_model_next_hi_le_2.p2(+m16: Word(16n), +t16_acc: U32, +s16: Word(16n), +s17: Word(16n),
  +hs17: {WP.word_le(16n, s17, WP.word_one(16n)) == True{} : Bool},
  p2: MacVecOut<16n>) ->
  {WP.word_le(16n, row16_hi(row_model_next(cios_row_model.p2(m16, t16_acc, s16, s17, p2))), u32_lo16(2)) == True{} : Bool}:
  match p2:
    case MacVecOut{v_vec, +w15}:
      match v_vec:
        case LVCon{_, _}:
          +h16 = u32_hi16((w16_to_u32(s16) + w16_to_u32(w15) : U32))
          +hh16 = add16_hi_le_1(s16, w15, add16_u32_exact(s16, w15))
          WP.word_add_le_mono(16n, s17, WP.word_one(16n), h16, WP.word_one(16n), hs17, hh16, {==})

def row_model_next_hi_le_2.p1(+hi: Word(16n), p1: MacVecOut<16n>) ->
  {WP.word_le(16n, row16_hi(row_model_next(cios_row_model.p1(hi, p1))), u32_lo16(2)) == True{} : Bool}:
  match p1:
    case MacVecOut{+s_vec, +k15}:
      +t16_acc = (w16_to_u32(hi) + w16_to_u32(k15) : U32)
      +s16 = u32_lo16(t16_acc)
      +s17 = u32_hi16(t16_acc)
      +m16 = u32_lo16((w16_to_u32(lv_hd(15n, s_vec)) * 45375 : U32))
      +hs17 = add16_hi_le_1(hi, k15, add16_u32_exact(hi, k15))
      row_model_next_hi_le_2.p2(m16, t16_acc, s16, s17, hs17, mac_vec(16n, s_vec, n_lv16(), m16, Word.zero(16n)))

def row_model_next_hi_le_2(+r: Row16, +a: LimbVec(16n), +bi: Word(16n)) ->
  {WP.word_le(16n, row16_hi(row_model_next(cios_row_model(r, a, bi))), u32_lo16(2)) == True{} : Bool}:
  match r:
    case Row16{+lo, +hi}:
      row_model_next_hi_le_2.p1(hi, mac_vec(16n, lo, a, bi, Word.zero(16n)))

def cios_row_next_lt_2n(+r: Row16, +a: LimbVec(16n), +bi: Word(16n),
  +hr: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool},
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {WP.word_lt(272n, row16_val272(row_model_next(cios_row_model(r, a, bi))), two_n_val272()) == True{} : Bool}:
  +rm = cios_row_model(r, a, bi)
  +m16 = row_model_m(rm)
  cios_row_next_lt_2n.go(
    row16_val288(r),
    Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi)),
    Word.mul(288n, WP.word_zext(16n, 272n, m16), n_val288()),
    row_model_next(rm),
    row16_lt_2n_to_288(r, hr),
    mul_a_bi_plus_n_bound(a, bi, ha),
    mul_m_n_plus_n_bound.snd(m16, mul16_n288_plus_n_bound(m16)),
    row_model_next_hi_le_2(r, a, bi),
    cios_row_word288_eq(r, a, bi))

# --- THE NAMED EMITTED-ROW THEOREM (bsv-plan-scalar-row-proof) ---

type CiosRowProof<+r: Row16, +a: LimbVec(16n), +bi: Word(16n)> is Type:
  CiosRowOk{
    trace_eq: {cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)) ==
      row_model_to_trace(cios_row_model(r, a, bi)) : RowTrace},
    next_eq: {cios_row_emitted(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)) ==
      row16_to_state(row_model_next(cios_row_model(r, a, bi))) : Scalar.RowState},
    v0_zero: {row_trace_v0(cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi))) == 0 : U32},
    t16_acc_le_131070: {WP.word_le(32n, WP.u32_data(row_trace_t16_acc(cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)))), WP.u32_data(131070)) == True{} : Bool},
    s17_le_1: {WP.word_le(32n, WP.u32_data(row_trace_s17(cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)))), WP.u32_data(1)) == True{} : Bool},
    u16_le_131070: {WP.word_le(32n, WP.u32_data(row_trace_u16(cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)))), WP.u32_data(131070)) == True{} : Bool},
    v17_le_2: {WP.word_le(32n, WP.u32_data(row_trace_v17(cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi)))), WP.u32_data(2)) == True{} : Bool},
    row_eq_288: {Word.add(288n,
      Word.add(288n, row16_val288(r), Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi))),
      Word.mul(288n, WP.word_zext(16n, 272n, row_model_m(cios_row_model(r, a, bi))), n_val288())) ==
      WP.word_shl_k(16n, 272n, row16_val272(row_model_next(cios_row_model(r, a, bi)))) : Word(288n)},
    next_lt_2n: {WP.word_lt(272n, row16_val272(row_model_next(cios_row_model(r, a, bi))), two_n_val272()) == True{} : Bool},
    next_hi_le_1: {WP.word_le(16n, row16_hi(row_model_next(cios_row_model(r, a, bi))), WP.word_one(16n)) == True{} : Bool}
  }

def row_model_to_trace_next(rm: RowModelOut) ->
  {row_trace_next(row_model_to_trace(rm)) == row16_to_state(row_model_next(rm)) : Scalar.RowState}:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, _}: {==}

def row_model_to_trace_v0(rm: RowModelOut) ->
  {row_trace_v0(row_model_to_trace(rm)) == w16_to_u32(match_rm_v0(rm)) : U32}:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, _}: {==}

def row_model_to_trace_t16(rm: RowModelOut) ->
  {row_trace_t16_acc(row_model_to_trace(rm)) == match_rm_t16_acc(rm) : U32}:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, _}: {==}

def row_model_to_trace_s17(rm: RowModelOut) ->
  {row_trace_s17(row_model_to_trace(rm)) == w16_to_u32(match_rm_s17(rm)) : U32}:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, _}: {==}

def row_model_to_trace_u16(rm: RowModelOut) ->
  {row_trace_u16(row_model_to_trace(rm)) == match_rm_u16(rm) : U32}:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, _}: {==}

def row_model_to_trace_v17(rm: RowModelOut) ->
  {row_trace_v17(row_model_to_trace(rm)) == match_rm_v17_u32(rm) : U32}:
  match rm:
    case RowModelOut{_, _, _, _, _, _, _, _, _, _}: {==}

def cios_row_emitted_correct.pack(+r: Row16, +a: LimbVec(16n), +bi: Word(16n),
  +hr: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool},
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  props: RowModelProps<cios_row_model(r, a, bi)>) -> CiosRowProof<r, a, bi>:
  match props:
    case RowModelPropsOk{+hv0, +ht16, +hs17, +hu16, +hv17}:
      +tr = cios_row_trace(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi))
      +rm = cios_row_model(r, a, bi)
      +htr = cios_row_trace_eq_model(r, a, bi)
      +hnx = Equal.trans(Scalar.RowState, row_trace_next(tr), row_trace_next(row_model_to_trace(rm)), row16_to_state(row_model_next(rm)),
        Equal.cong(RowTrace, Scalar.RowState, row_trace_next, tr, row_model_to_trace(rm), htr),
        row_model_to_trace_next(rm))
      +hv0_tr = Equal.trans(U32, row_trace_v0(tr), w16_to_u32(match_rm_v0(rm)), 0,
        Equal.trans(U32, row_trace_v0(tr), row_trace_v0(row_model_to_trace(rm)), w16_to_u32(match_rm_v0(rm)),
          Equal.cong(RowTrace, U32, row_trace_v0, tr, row_model_to_trace(rm), htr),
          row_model_to_trace_v0(rm)),
        Equal.cong(Word(16n), U32, w => w16_to_u32(w), match_rm_v0(rm), Word.zero(16n), hv0))
      +ht16_tr = Equal.trans(Bool,
        WP.word_le(32n, WP.u32_data(row_trace_t16_acc(tr)), WP.u32_data(131070)),
        WP.word_le(32n, WP.u32_data(match_rm_t16_acc(rm)), WP.u32_data(131070)), True{},
        Equal.cong(U32, Bool, x => WP.word_le(32n, WP.u32_data(x), WP.u32_data(131070)),
          row_trace_t16_acc(tr), match_rm_t16_acc(rm),
          Equal.trans(U32, row_trace_t16_acc(tr), row_trace_t16_acc(row_model_to_trace(rm)), match_rm_t16_acc(rm),
            Equal.cong(RowTrace, U32, row_trace_t16_acc, tr, row_model_to_trace(rm), htr), row_model_to_trace_t16(rm))), ht16)
      +hs17_tr = Equal.trans(Bool,
        WP.word_le(32n, WP.u32_data(row_trace_s17(tr)), WP.u32_data(1)),
        WP.word_le(32n, WP.u32_data(w16_to_u32(match_rm_s17(rm))), WP.u32_data(1)), True{},
        Equal.cong(U32, Bool, x => WP.word_le(32n, WP.u32_data(x), WP.u32_data(1)),
          row_trace_s17(tr), w16_to_u32(match_rm_s17(rm)),
          Equal.trans(U32, row_trace_s17(tr), row_trace_s17(row_model_to_trace(rm)), w16_to_u32(match_rm_s17(rm)),
            Equal.cong(RowTrace, U32, row_trace_s17, tr, row_model_to_trace(rm), htr), row_model_to_trace_s17(rm))), hs17)
      +hu16_tr = Equal.trans(Bool,
        WP.word_le(32n, WP.u32_data(row_trace_u16(tr)), WP.u32_data(131070)),
        WP.word_le(32n, WP.u32_data(match_rm_u16(rm)), WP.u32_data(131070)), True{},
        Equal.cong(U32, Bool, x => WP.word_le(32n, WP.u32_data(x), WP.u32_data(131070)),
          row_trace_u16(tr), match_rm_u16(rm),
          Equal.trans(U32, row_trace_u16(tr), row_trace_u16(row_model_to_trace(rm)), match_rm_u16(rm),
            Equal.cong(RowTrace, U32, row_trace_u16, tr, row_model_to_trace(rm), htr), row_model_to_trace_u16(rm))), hu16)
      +hv17_tr = Equal.trans(Bool,
        WP.word_le(32n, WP.u32_data(row_trace_v17(tr)), WP.u32_data(2)),
        WP.word_le(32n, WP.u32_data(match_rm_v17_u32(rm)), WP.u32_data(2)), True{},
        Equal.cong(U32, Bool, x => WP.word_le(32n, WP.u32_data(x), WP.u32_data(2)),
          row_trace_v17(tr), match_rm_v17_u32(rm),
          Equal.trans(U32, row_trace_v17(tr), row_trace_v17(row_model_to_trace(rm)), match_rm_v17_u32(rm),
            Equal.cong(RowTrace, U32, row_trace_v17, tr, row_model_to_trace(rm), htr), row_model_to_trace_v17(rm))), hv17)
      +heq288 = cios_row_word288_eq(r, a, bi)
      +hlt2n = cios_row_next_lt_2n(r, a, bi, hr, ha)
      +hhi1 = row16_lt_2n_imp_hi_le_1(row_model_next(rm), hlt2n)
      +runtime_next = cios_row_emitted(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi))
      +link = cios_row_trace_link(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(bi))
      +runtime_eq = Equal.trans(Scalar.RowState, runtime_next, row_trace_next(tr), row16_to_state(row_model_next(rm)),
        Equal.sym(Scalar.RowState, row_trace_next(tr), runtime_next, link), hnx)
      CiosRowOk{htr, runtime_eq, hv0_tr, ht16_tr, hs17_tr, hu16_tr, hv17_tr, heq288, hlt2n, hhi1}

def cios_row_emitted_correct(+r: Row16, +a: LimbVec(16n), +bi: Word(16n),
  +hr: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool},
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  CiosRowProof<r, a, bi>:
  cios_row_emitted_correct.pack(r, a, bi, hr, ha, cios_row_model_bounds(r, a, bi))



# ==============================================================================
# Section 5: 16-Row CIOS Composition, Emitted cond_sub_n, Conversions & mul256s
# (bsv-plan-scalar-composition-proof)
# ==============================================================================

# --- Stage 5A: Exact U32 division by 65536 on 17-bit values & Scalar.cond_sub_n ---

def bool_to_u32(b: Bool) -> U32:
  match b:
    case False{}: 0
    case True{}: 1

def cmp_zero_le_imp_ge(c0: Cmp, c1: Cmp, hant: {c1 == WP.flip_cmp(c0) : Cmp}, hle: {WP.cmp_is_le(c0) == True{} : Bool}) ->
  {Cmp.is_ge(c1) == True{} : Bool}:
  match c0:
    case LT{}: Equal.cong(Cmp, Bool, Cmp.is_ge, c1, GT{}, hant)
    case EQ{}: Equal.cong(Cmp, Bool, Cmp.is_ge, c1, EQ{}, hant)
    case GT{}: WP.absurd_false_eq_true({Cmp.is_ge(c1) == True{} : Bool}, hle)

def w32_is_ge_65536_false(+lo: Word(16n)) ->
  {U32.is_ge(U32{WP.word_zext(16n, 16n, lo)}, 65536) == False{} : Bool}:
  +hc = WP.word_cmp_cat(16n, 16n, lo, Word.zero(16n), Word.zero(16n), WP.word_one(16n))
  Equal.cong(Cmp, Bool, Cmp.is_ge,
    Word.cmp(32n, WP.word_cat(16n, 16n, lo, Word.zero(16n)), WP.word_cat(16n, 16n, Word.zero(16n), WP.word_one(16n))),
    LT{}, hc)

def w32_is_ge_65536_true(+lo: Word(16n)) ->
  {U32.is_ge(U32{WP.word_cat(16n, 16n, lo, WP.word_one(16n))}, 65536) == True{} : Bool}:
  +hc = WP.word_cmp_cat(16n, 16n, lo, WP.word_one(16n), Word.zero(16n), WP.word_one(16n))
  +hle = WP.word_zero_le(16n, lo)
  +hcmp = Equal.trans(Cmp,
    Word.cmp(32n, WP.word_cat(16n, 16n, lo, WP.word_one(16n)), WP.word_cat(16n, 16n, Word.zero(16n), WP.word_one(16n))),
    WP.cmp_lex(Word.cmp(16n, WP.word_one(16n), WP.word_one(16n)), Word.cmp(16n, lo, Word.zero(16n))),
    Word.cmp(16n, lo, Word.zero(16n)),
    hc, {==})
  Equal.trans(Bool,
    U32.is_ge(U32{WP.word_cat(16n, 16n, lo, WP.word_one(16n))}, 65536),
    Cmp.is_ge(Word.cmp(16n, lo, Word.zero(16n))), True{},
    Equal.cong(Cmp, Bool, Cmp.is_ge,
      Word.cmp(32n, WP.word_cat(16n, 16n, lo, WP.word_one(16n)), WP.word_cat(16n, 16n, Word.zero(16n), WP.word_one(16n))),
      Word.cmp(16n, lo, Word.zero(16n)), hcmp),
    cmp_zero_le_imp_ge(Word.cmp(16n, Word.zero(16n), lo), Word.cmp(16n, lo, Word.zero(16n)),
      WP.word_cmp_antisym(16n, lo, Word.zero(16n)), hle))

def divmod_shl_lt65536(+p: Nat, +q: Word(p), +r16: Word(16n)) ->
  {U32.divmod.go.shl(p, q, 65536, (False{}, WP.word_zext(16n, 16n, r16))) ==
    (WCon{False{}, q}, U32{WP.word_zext(16n, 16n, r16)}) : Word(1n+p) & U32}:
  Equal.cong(Bool, Word(1n+p) & U32,
    g => U32.divmod.go.fin(p, q, U32{WP.word_zext(16n, 16n, r16)}, 65536, g),
    U32.is_ge(U32{WP.word_zext(16n, 16n, r16)}, 65536), False{},
    w32_is_ge_65536_false(r16))

def divmod_shl_ge65536(+p: Nat, +q: Word(p), +r16: Word(16n)) ->
  {U32.divmod.go.shl(p, q, 65536, (False{}, WP.word_cat(16n, 16n, r16, WP.word_one(16n)))) ==
    (WCon{True{}, q}, U32.sub(U32{WP.word_cat(16n, 16n, r16, WP.word_one(16n))}, 65536)) : Word(1n+p) & U32}:
  Equal.cong(Bool, Word(1n+p) & U32,
    g => U32.divmod.go.fin(p, q, U32{WP.word_cat(16n, 16n, r16, WP.word_one(16n))}, 65536, g),
    U32.is_ge(U32{WP.word_cat(16n, 16n, r16, WP.word_one(16n))}, 65536), True{},
    w32_is_ge_65536_true(r16))

def divmod_rec_step(+p: Nat, a0: Bool, +q: Word(p), +r: U32, +r16: Word(16n),
  qr: Word(p) & U32,
  hqr: {qr == (q, r) : Word(p) & U32},
  hshl: {Word.shl.out(32n, a0, WP.u32_data(r)) == (False{}, WP.word_zext(16n, 16n, r16)) : Bool & Word(32n)}) ->
  {U32.divmod.go.rec(p, a0, 65536, qr) == (WCon{False{}, q}, U32{WP.word_zext(16n, 16n, r16)}) : Word(1n+p) & U32}:
  match r:
    case U32{rw}:
      Equal.trans(Word(1n+p) & U32,
        U32.divmod.go.rec(p, a0, 65536, qr),
        U32.divmod.go.shl(p, q, 65536, Word.shl.out(32n, a0, rw)),
        (WCon{False{}, q}, U32{WP.word_zext(16n, 16n, r16)}),
        Equal.cong(Word(p) & U32, Word(1n+p) & U32, x => U32.divmod.go.rec(p, a0, 65536, x), qr, (q, U32{rw}), hqr),
        Equal.trans(Word(1n+p) & U32,
          U32.divmod.go.shl(p, q, 65536, Word.shl.out(32n, a0, rw)),
          U32.divmod.go.shl(p, q, 65536, (False{}, WP.word_zext(16n, 16n, r16))),
          (WCon{False{}, q}, U32{WP.word_zext(16n, 16n, r16)}),
          Equal.cong(Bool & Word(32n), Word(1n+p) & U32, ts => U32.divmod.go.shl(p, q, 65536, ts),
            Word.shl.out(32n, a0, rw), (False{}, WP.word_zext(16n, 16n, r16)), hshl),
          divmod_shl_lt65536(p, q, r16)))

def id_w16(w: Word(16n)) -> Word(16n):
  w

def u32_div_65536_bit16_false(+lo: Word(16n)) ->
  {(U32{WP.word_cat(16n, 16n, lo, Word.zero(16n))} / 65536 : U32) == 0 : U32}:
  match lo:
    case WCon{+b0, WCon{+b1, WCon{+b2, WCon{+b3, WCon{+b4, WCon{+b5, WCon{+b6, WCon{+b7,
         WCon{+b8, WCon{+b9, WCon{+b10, WCon{+b11, WCon{+b12, WCon{+b13, WCon{+b14, WCon{+b15, WNil{}}}}}}}}}}}}}}}}}:
      +w15 = id_w16(WCon{b15, Word.zero(15n)})
      +w14 = id_w16(WCon{b14, WCon{b15, Word.zero(14n)}})
      +w13 = id_w16(WCon{b13, WCon{b14, WCon{b15, Word.zero(13n)}}})
      +w12 = id_w16(WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(12n)}}}})
      +w11 = id_w16(WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(11n)}}}}})
      +w10 = id_w16(WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(10n)}}}}}})
      +w9  = id_w16(WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(9n)}}}}}}})
      +w8  = id_w16(WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(8n)}}}}}}}})
      +w7  = id_w16(WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(7n)}}}}}}}}})
      +w6  = id_w16(WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(6n)}}}}}}}}}})
      +w5  = id_w16(WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(5n)}}}}}}}}}}})
      +w4  = id_w16(WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(4n)}}}}}}}}}}}})
      +w3  = id_w16(WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(3n)}}}}}}}}}}}}})
      +w2  = id_w16(WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(2n)}}}}}}}}}}}}}})
      +w1  = id_w16(WCon{b1,  WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(1n)}}}}}}}}}}}}}}})
      +w0  = id_w16(WCon{b0,  WCon{b1,  WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}})
      +h15 = divmod_rec_step(16n, b15, Word.zero(16n), 0, w15, U32.divmod.go(16n, Word.zero(16n), 65536), {==}, {==})
      +h14 = divmod_rec_step(17n, b14, Word.zero(17n), U32{WP.word_zext(16n, 16n, w15)}, w14, U32.divmod.go(17n, WCon{b15, Word.zero(16n)}, 65536), h15, {==})
      +h13 = divmod_rec_step(18n, b13, Word.zero(18n), U32{WP.word_zext(16n, 16n, w14)}, w13, U32.divmod.go(18n, WCon{b14, WCon{b15, Word.zero(16n)}}, 65536), h14, {==})
      +h12 = divmod_rec_step(19n, b12, Word.zero(19n), U32{WP.word_zext(16n, 16n, w13)}, w12, U32.divmod.go(19n, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}, 65536), h13, {==})
      +h11 = divmod_rec_step(20n, b11, Word.zero(20n), U32{WP.word_zext(16n, 16n, w12)}, w11, U32.divmod.go(20n, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}, 65536), h12, {==})
      +h10 = divmod_rec_step(21n, b10, Word.zero(21n), U32{WP.word_zext(16n, 16n, w11)}, w10, U32.divmod.go(21n, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}, 65536), h11, {==})
      +h9  = divmod_rec_step(22n, b9,  Word.zero(22n), U32{WP.word_zext(16n, 16n, w10)}, w9,  U32.divmod.go(22n, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}, 65536), h10, {==})
      +h8  = divmod_rec_step(23n, b8,  Word.zero(23n), U32{WP.word_zext(16n, 16n, w9)},  w8,  U32.divmod.go(23n, WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}, 65536), h9, {==})
      +h7  = divmod_rec_step(24n, b7,  Word.zero(24n), U32{WP.word_zext(16n, 16n, w8)},  w7,  U32.divmod.go(24n, WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}, 65536), h8, {==})
      +h6  = divmod_rec_step(25n, b6,  Word.zero(25n), U32{WP.word_zext(16n, 16n, w7)},  w6,  U32.divmod.go(25n, WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}, 65536), h7, {==})
      +h5  = divmod_rec_step(26n, b5,  Word.zero(26n), U32{WP.word_zext(16n, 16n, w6)},  w5,  U32.divmod.go(26n, WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}}, 65536), h6, {==})
      +h4  = divmod_rec_step(27n, b4,  Word.zero(27n), U32{WP.word_zext(16n, 16n, w5)},  w4,  U32.divmod.go(27n, WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}}}, 65536), h5, {==})
      +h3  = divmod_rec_step(28n, b3,  Word.zero(28n), U32{WP.word_zext(16n, 16n, w4)},  w3,  U32.divmod.go(28n, WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}}}}, 65536), h4, {==})
      +h2  = divmod_rec_step(29n, b2,  Word.zero(29n), U32{WP.word_zext(16n, 16n, w3)},  w2,  U32.divmod.go(29n, WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}}}}}, 65536), h3, {==})
      +h1  = divmod_rec_step(30n, b1,  Word.zero(30n), U32{WP.word_zext(16n, 16n, w2)},  w1,  U32.divmod.go(30n, WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}}}}}}, 65536), h2, {==})
      +h0  = divmod_rec_step(31n, b0,  Word.zero(31n), U32{WP.word_zext(16n, 16n, w1)},  w0,  U32.divmod.go(31n, WCon{b1,  WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, Word.zero(16n)}}}}}}}}}}}}}}}, 65536), h1, {==})
      Equal.cong(Word(32n) & U32, U32, U32.div.fin,
        U32.divmod.go(32n, WP.word_cat(16n, 16n, w0, Word.zero(16n)), 65536),
        (Word.zero(32n), U32{WP.word_zext(16n, 16n, w0)}), h0)

def u32_div_65536_bit16_true(+lo: Word(16n)) ->
  {(U32{WP.word_cat(16n, 16n, lo, WP.word_one(16n))} / 65536 : U32) == 1 : U32}:
  match lo:
    case WCon{+b0, WCon{+b1, WCon{+b2, WCon{+b3, WCon{+b4, WCon{+b5, WCon{+b6, WCon{+b7,
         WCon{+b8, WCon{+b9, WCon{+b10, WCon{+b11, WCon{+b12, WCon{+b13, WCon{+b14, WCon{+b15, WNil{}}}}}}}}}}}}}}}}}:
      +w15 = id_w16(WCon{b15, WCon{True{}, Word.zero(14n)}})
      +w14 = id_w16(WCon{b14, WCon{b15, WCon{True{}, Word.zero(13n)}}})
      +w13 = id_w16(WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(12n)}}}})
      +w12 = id_w16(WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(11n)}}}}})
      +w11 = id_w16(WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(10n)}}}}}})
      +w10 = id_w16(WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(9n)}}}}}}})
      +w9  = id_w16(WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(8n)}}}}}}}})
      +w8  = id_w16(WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(7n)}}}}}}}}})
      +w7  = id_w16(WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(6n)}}}}}}}}}})
      +w6  = id_w16(WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(5n)}}}}}}}}}}})
      +w5  = id_w16(WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(4n)}}}}}}}}}}}})
      +w4  = id_w16(WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(3n)}}}}}}}}}}}}})
      +w3  = id_w16(WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(2n)}}}}}}}}}}}}}})
      +w2  = id_w16(WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, Word.zero(1n)}}}}}}}}}}}}}}})
      +w1  = id_w16(WCon{b1,  WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WCon{True{}, WNil{}}}}}}}}}}}}}}}}})
      +w0  = id_w16(WCon{b0,  WCon{b1,  WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}})
      +h15 = divmod_rec_step(16n, b15, Word.zero(16n), 1, w15, U32.divmod.go(16n, WP.word_one(16n), 65536), {==}, {==})
      +h14 = divmod_rec_step(17n, b14, Word.zero(17n), U32{WP.word_zext(16n, 16n, w15)}, w14, U32.divmod.go(17n, WCon{b15, WP.word_one(16n)}, 65536), h15, {==})
      +h13 = divmod_rec_step(18n, b13, Word.zero(18n), U32{WP.word_zext(16n, 16n, w14)}, w13, U32.divmod.go(18n, WCon{b14, WCon{b15, WP.word_one(16n)}}, 65536), h14, {==})
      +h12 = divmod_rec_step(19n, b12, Word.zero(19n), U32{WP.word_zext(16n, 16n, w13)}, w12, U32.divmod.go(19n, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}, 65536), h13, {==})
      +h11 = divmod_rec_step(20n, b11, Word.zero(20n), U32{WP.word_zext(16n, 16n, w12)}, w11, U32.divmod.go(20n, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}, 65536), h12, {==})
      +h10 = divmod_rec_step(21n, b10, Word.zero(21n), U32{WP.word_zext(16n, 16n, w11)}, w10, U32.divmod.go(21n, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}, 65536), h11, {==})
      +h9  = divmod_rec_step(22n, b9,  Word.zero(22n), U32{WP.word_zext(16n, 16n, w10)}, w9,  U32.divmod.go(22n, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}, 65536), h10, {==})
      +h8  = divmod_rec_step(23n, b8,  Word.zero(23n), U32{WP.word_zext(16n, 16n, w9)},  w8,  U32.divmod.go(23n, WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}, 65536), h9, {==})
      +h7  = divmod_rec_step(24n, b7,  Word.zero(24n), U32{WP.word_zext(16n, 16n, w8)},  w7,  U32.divmod.go(24n, WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}, 65536), h8, {==})
      +h6  = divmod_rec_step(25n, b6,  Word.zero(25n), U32{WP.word_zext(16n, 16n, w7)},  w6,  U32.divmod.go(25n, WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}, 65536), h7, {==})
      +h5  = divmod_rec_step(26n, b5,  Word.zero(26n), U32{WP.word_zext(16n, 16n, w6)},  w5,  U32.divmod.go(26n, WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}}, 65536), h6, {==})
      +h4  = divmod_rec_step(27n, b4,  Word.zero(27n), U32{WP.word_zext(16n, 16n, w5)},  w4,  U32.divmod.go(27n, WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}}}, 65536), h5, {==})
      +h3  = divmod_rec_step(28n, b3,  Word.zero(28n), U32{WP.word_zext(16n, 16n, w4)},  w3,  U32.divmod.go(28n, WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}}}}, 65536), h4, {==})
      +h2  = divmod_rec_step(29n, b2,  Word.zero(29n), U32{WP.word_zext(16n, 16n, w3)},  w2,  U32.divmod.go(29n, WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}}}}}, 65536), h3, {==})
      +h1  = divmod_rec_step(30n, b1,  Word.zero(30n), U32{WP.word_zext(16n, 16n, w2)},  w1,  U32.divmod.go(30n, WCon{b2,  WCon{b3,  WCon{b4,  WCon{b5,  WCon{b6,  WCon{b7,  WCon{b8,  WCon{b9,  WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}}}}}}, 65536), h2, {==})
      +h0  = Equal.trans(Word(32n) & U32,
        U32.divmod.go(32n, WP.word_cat(16n, 16n, w0, WP.word_one(16n)), 65536),
        U32.divmod.go.shl(31n, Word.zero(31n), 65536, (False{}, WP.word_cat(16n, 16n, w0, WP.word_one(16n)))),
        (WCon{True{}, Word.zero(31n)}, U32.sub(U32{WP.word_cat(16n, 16n, w0, WP.word_one(16n))}, 65536)),
        Equal.cong(Word(31n) & U32, Word(32n) & U32, x => U32.divmod.go.rec(31n, b0, 65536, x),
          U32.divmod.go(31n, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WP.word_one(16n)}}}}}}}}}}}}}}}, 65536),
          (Word.zero(31n), U32{WP.word_zext(16n, 16n, w1)}), h1),
        divmod_shl_ge65536(31n, Word.zero(31n), w0))
      Equal.cong(Word(32n) & U32, U32, U32.div.fin,
        U32.divmod.go(32n, WP.word_cat(16n, 16n, w0, WP.word_one(16n)), 65536),
        (WCon{True{}, Word.zero(31n)}, U32.sub(U32{WP.word_cat(16n, 16n, w0, WP.word_one(16n))}, 65536)), h0)

def u32_div_65536_bit16(+lo: Word(16n), b: Bool) ->
  {(U32{WP.word_cat(16n, 16n, lo, WCon{b, Word.zero(15n)})} / 65536 : U32) == bool_to_u32(b) : U32}:
  match b:
    case False{}: u32_div_65536_bit16_false(lo)
    case True{}: u32_div_65536_bit16_true(lo)



# --- Exact cond_sub_n step, 17-limb borrow chain, and Scalar.is_well_formed bridge ---

def word_not_cat(+k: Nat, +m: Nat, +a: Word(k), +b: Word(m)) ->
  {WP.word_not(Nat.add(k, m), WP.word_cat(k, m, a, b)) ==
    WP.word_cat(k, m, WP.word_not(k, a), WP.word_not(m, b)) : Word(Nat.add(k, m))}:
  match k:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match a:
        case WCon{ab, at}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), w => WCon{Bool.not(ab), w},
            WP.word_not(Nat.add(p, m), WP.word_cat(p, m, at, b)),
            WP.word_cat(p, m, WP.word_not(p, at), WP.word_not(m, b)),
            word_not_cat(p, m, at, b))

def word_adc_1_ones(c: Bool) ->
  {Word.adc(16n, WP.word_one(16n), WP.word_ones(16n), False{}, c) == WCon{c, Word.zero(15n)} : Word(16n)}:
  match c:
    case False{}: {==}
    case True{}: {==}

def word_not_zero_eq_ones(n: Nat) -> {WP.word_not(n, Word.zero(n)) == WP.word_ones(n) : Word(n)}:
  match n:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(p), Word(1n+p), w => WCon{True{}, w}, WP.word_not(p, Word.zero(p)), WP.word_ones(p), word_not_zero_eq_ones(p))

def word_one_eq_inc_zero(n: Nat) -> {WP.word_one(n) == Word.inc(n, Word.zero(n)) : Word(n)}:
  match n:
    case 0n: {==}
    case 1n+p: {==}

def word_sub_zero_r(+n: Nat, +a: Word(n)) -> {Word.sub(n, a, Word.zero(n)) == a : Word(n)}:
  Equal.trans(Word(n), Word.sub(n, a, Word.zero(n)),
    Word.inc(n, Word.add(n, a, WP.word_not(n, Word.zero(n)))), a,
    WP.word_sub_eq_inc_add_not(n, a, Word.zero(n)),
    Equal.trans(Word(n), Word.inc(n, Word.add(n, a, WP.word_not(n, Word.zero(n)))),
      Word.add(n, a, Word.inc(n, WP.word_not(n, Word.zero(n)))), a,
      Equal.sym(Word(n), Word.add(n, a, Word.inc(n, WP.word_not(n, Word.zero(n)))),
        Word.inc(n, Word.add(n, a, WP.word_not(n, Word.zero(n)))),
        WP.word_add_inc_r(n, a, WP.word_not(n, Word.zero(n)))),
      Equal.trans(Word(n), Word.add(n, a, Word.inc(n, WP.word_not(n, Word.zero(n)))),
        Word.add(n, a, Word.zero(n)), a,
        Equal.cong(Word(n), Word(n), w => Word.add(n, a, w),
          Word.inc(n, WP.word_not(n, Word.zero(n))), Word.zero(n),
          Equal.trans(Word(n), Word.inc(n, WP.word_not(n, Word.zero(n))), Word.inc(n, WP.word_ones(n)), Word.zero(n),
            Equal.cong(Word(n), Word(n), Word.inc(n), WP.word_not(n, Word.zero(n)), WP.word_ones(n), word_not_zero_eq_ones(n)),
            WP.word_inc_ones(n))),
        WP.word_add_zero_r(n, a))))

def u32_sub_zero_r(+x: U32) -> {(x - 0 : U32) == x : U32}:
  match x:
    case U32{w}: Equal.cong(Word(32n), U32, r => U32{r}, Word.sub(32n, w, Word.zero(32n)), w, word_sub_zero_r(32n, w))

def word_sub_inc_one(+n: Nat, +a: Word(n)) -> {Word.sub(n, Word.inc(n, a), WP.word_one(n)) == a : Word(n)}:
  +h1 = Equal.sym(Word(n), Word.add(n, a, WP.word_one(n)), Word.inc(n, a),
    Equal.trans(Word(n), Word.add(n, a, WP.word_one(n)), Word.add(n, a, Word.inc(n, Word.zero(n))), Word.inc(n, a),
      Equal.cong(Word(n), Word(n), w => Word.add(n, a, w), WP.word_one(n), Word.inc(n, Word.zero(n)), word_one_eq_inc_zero(n)),
      Equal.trans(Word(n), Word.add(n, a, Word.inc(n, Word.zero(n))), Word.inc(n, Word.add(n, a, Word.zero(n))), Word.inc(n, a),
        WP.word_add_inc_r(n, a, Word.zero(n)),
        Equal.cong(Word(n), Word(n), Word.inc(n), Word.add(n, a, Word.zero(n)), a, WP.word_add_zero_r(n, a)))))
  Equal.trans(Word(n), Word.sub(n, Word.inc(n, a), WP.word_one(n)),
    Word.sub(n, Word.add(n, a, WP.word_one(n)), WP.word_one(n)), a,
    Equal.cong(Word(n), Word(n), w => Word.sub(n, w, WP.word_one(n)), Word.inc(n, a), Word.add(n, a, WP.word_one(n)), h1),
    WP.word_add_sub_cancel(n, a, WP.word_one(n)))

def u32_add_65536_w16(+v: Word(16n)) ->
  {(w16_to_u32(v) + 65536 : U32) == U32{WP.word_cat(16n, 16n, v, WP.word_one(16n))} : U32}:
  +hcat = WP.word_adc_cat(16n, 16n, v, Word.zero(16n), Word.zero(16n), WP.word_one(16n), False{})
  +hv = WP.word_add_zero_r(16n, v)
  +hc = WP.word_adc_carry_zero_r(16n, v)
  Equal.cong(Word(32n), U32, r => U32{r},
    Word.add(32n, WP.word_cat(16n, 16n, v, Word.zero(16n)), WP.word_cat(16n, 16n, Word.zero(16n), WP.word_one(16n))),
    WP.word_cat(16n, 16n, v, WP.word_one(16n)),
    Equal.trans(Word(32n),
      Word.add(32n, WP.word_cat(16n, 16n, v, Word.zero(16n)), WP.word_cat(16n, 16n, Word.zero(16n), WP.word_one(16n))),
      WP.word_cat(16n, 16n, Word.add(16n, v, Word.zero(16n)), Word.adc(16n, Word.zero(16n), WP.word_one(16n), False{}, WP.word_adc_carry(16n, v, Word.zero(16n), False{}))),
      WP.word_cat(16n, 16n, v, WP.word_one(16n)),
      hcat,
      Equal.trans(Word(32n),
        WP.word_cat(16n, 16n, Word.add(16n, v, Word.zero(16n)), Word.adc(16n, Word.zero(16n), WP.word_one(16n), False{}, WP.word_adc_carry(16n, v, Word.zero(16n), False{}))),
        WP.word_cat(16n, 16n, v, Word.adc(16n, Word.zero(16n), WP.word_one(16n), False{}, WP.word_adc_carry(16n, v, Word.zero(16n), False{}))),
        WP.word_cat(16n, 16n, v, WP.word_one(16n)),
        Equal.cong(Word(16n), Word(32n), x => WP.word_cat(16n, 16n, x, Word.adc(16n, Word.zero(16n), WP.word_one(16n), False{}, WP.word_adc_carry(16n, v, Word.zero(16n), False{}))),
          Word.add(16n, v, Word.zero(16n)), v, hv),
        Equal.cong(Bool, Word(32n), cb => WP.word_cat(16n, 16n, v, Word.adc(16n, Word.zero(16n), WP.word_one(16n), False{}, cb)),
          WP.word_adc_carry(16n, v, Word.zero(16n), False{}), False{}, hc))))

def cond_sub_y_adc(+v: Word(16n), +nj: Word(16n), +cin: Bool) ->
  {Word.adc(32n, WP.word_cat(16n, 16n, v, WP.word_one(16n)), WP.word_cat(16n, 16n, WP.word_not(16n, nj), WP.word_ones(16n)), False{}, cin) ==
    WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, cin),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), cin), Word.zero(15n)}) : Word(32n)}:
  +hcat = WP.word_adc_cat(16n, 16n, v, WP.word_one(16n), WP.word_not(16n, nj), WP.word_ones(16n), cin)
  Equal.trans(Word(32n),
    Word.adc(32n, WP.word_cat(16n, 16n, v, WP.word_one(16n)), WP.word_cat(16n, 16n, WP.word_not(16n, nj), WP.word_ones(16n)), False{}, cin),
    WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, cin),
      Word.adc(16n, WP.word_one(16n), WP.word_ones(16n), False{}, WP.word_adc_carry(16n, v, WP.word_not(16n, nj), cin))),
    WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, cin),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), cin), Word.zero(15n)}),
    hcat,
    Equal.cong(Word(16n), Word(32n), hi => WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, cin), hi),
      Word.adc(16n, WP.word_one(16n), WP.word_ones(16n), False{}, WP.word_adc_carry(16n, v, WP.word_not(16n, nj), cin)),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), cin), Word.zero(15n)},
      word_adc_1_ones(WP.word_adc_carry(16n, v, WP.word_not(16n, nj), cin))))

def cond_sub_y0_eq(+v: Word(16n), +nj: Word(16n)) ->
  {((w16_to_u32(v) + 65536 : U32) - w16_to_u32(nj) : U32) ==
    U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, True{}),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), True{}), Word.zero(15n)})} : U32}:
  +v1 = WP.word_cat(16n, 16n, v, WP.word_one(16n))
  +n0 = WP.word_cat(16n, 16n, nj, Word.zero(16n))
  +nn = WP.word_cat(16n, 16n, WP.word_not(16n, nj), WP.word_ones(16n))
  +s1 = Equal.cong(U32, U32, x => (x - w16_to_u32(nj) : U32), (w16_to_u32(v) + 65536 : U32), U32{v1}, u32_add_65536_w16(v))
  +s2 = Equal.cong(Word(32n), U32, r => U32{r}, Word.sub(32n, v1, n0),
    Word.adc(32n, v1, nn, False{}, True{}),
    Equal.trans(Word(32n), Word.sub(32n, v1, n0), Word.inc(32n, Word.add(32n, v1, WP.word_not(32n, n0))),
      Word.adc(32n, v1, nn, False{}, True{}),
      WP.word_sub_eq_inc_add_not(32n, v1, n0),
      Equal.trans(Word(32n), Word.inc(32n, Word.add(32n, v1, WP.word_not(32n, n0))),
        Word.inc(32n, Word.add(32n, v1, nn)), Word.adc(32n, v1, nn, False{}, True{}),
        Equal.cong(Word(32n), Word(32n), z => Word.inc(32n, Word.add(32n, v1, z)), WP.word_not(32n, n0), nn, word_not_cat(16n, 16n, nj, Word.zero(16n))),
        Equal.sym(Word(32n), Word.adc(32n, v1, nn, False{}, True{}), Word.inc(32n, Word.add(32n, v1, nn)), WP.word_adc_true_eq_inc(32n, v1, nn)))))
  +s3 = Equal.cong(Word(32n), U32, r => U32{r}, Word.adc(32n, v1, nn, False{}, True{}),
    WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, True{}),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), True{}), Word.zero(15n)}),
    cond_sub_y_adc(v, nj, True{}))
  Equal.trans(U32, ((w16_to_u32(v) + 65536 : U32) - w16_to_u32(nj) : U32), (U32{v1} - w16_to_u32(nj) : U32),
    U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, True{}),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), True{}), Word.zero(15n)})},
    s1, Equal.trans(U32, (U32{v1} - w16_to_u32(nj) : U32), U32{Word.adc(32n, v1, nn, False{}, True{})},
      U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, True{}),
        WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), True{}), Word.zero(15n)})}, s2, s3))

def cond_sub_y_eq(+v: Word(16n), +nj: Word(16n), w: Bool) ->
  {(((w16_to_u32(v) + 65536 : U32) - w16_to_u32(nj) : U32) - bool_to_u32(w) : U32) ==
    U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, Bool.not(w)),
      WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), Bool.not(w)), Word.zero(15n)})} : U32}:
  match w:
    case False{}:
      +y0 = ((w16_to_u32(v) + 65536 : U32) - w16_to_u32(nj) : U32)
      Equal.trans(U32, (y0 - 0 : U32), y0,
        U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, True{}),
          WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), True{}), Word.zero(15n)})},
        u32_sub_zero_r(y0), cond_sub_y0_eq(v, nj))
    case True{}:
      +v1 = WP.word_cat(16n, 16n, v, WP.word_one(16n))
      +n0 = WP.word_cat(16n, 16n, nj, Word.zero(16n))
      +nn = WP.word_cat(16n, 16n, WP.word_not(16n, nj), WP.word_ones(16n))
      +s1 = Equal.cong(U32, U32, x => ((x - w16_to_u32(nj) : U32) - 1 : U32), (w16_to_u32(v) + 65536 : U32), U32{v1}, u32_add_65536_w16(v))
      +hsub = Equal.trans(Word(32n), Word.sub(32n, v1, n0), Word.inc(32n, Word.add(32n, v1, WP.word_not(32n, n0))),
        Word.inc(32n, Word.add(32n, v1, nn)),
        WP.word_sub_eq_inc_add_not(32n, v1, n0),
        Equal.cong(Word(32n), Word(32n), z => Word.inc(32n, Word.add(32n, v1, z)), WP.word_not(32n, n0), nn, word_not_cat(16n, 16n, nj, Word.zero(16n))))
      +s2 = Equal.cong(Word(32n), U32, r => U32{r},
        Word.sub(32n, Word.sub(32n, v1, n0), WP.word_one(32n)), Word.add(32n, v1, nn),
        Equal.trans(Word(32n), Word.sub(32n, Word.sub(32n, v1, n0), WP.word_one(32n)),
          Word.sub(32n, Word.inc(32n, Word.add(32n, v1, nn)), WP.word_one(32n)), Word.add(32n, v1, nn),
          Equal.cong(Word(32n), Word(32n), x => Word.sub(32n, x, WP.word_one(32n)), Word.sub(32n, v1, n0), Word.inc(32n, Word.add(32n, v1, nn)), hsub),
          word_sub_inc_one(32n, Word.add(32n, v1, nn))))
      +s3 = Equal.cong(Word(32n), U32, r => U32{r}, Word.add(32n, v1, nn),
        WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, False{}),
          WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), False{}), Word.zero(15n)}),
        cond_sub_y_adc(v, nj, False{}))
      Equal.trans(U32, (((w16_to_u32(v) + 65536 : U32) - w16_to_u32(nj) : U32) - 1 : U32),
        ((U32{v1} - w16_to_u32(nj) : U32) - 1 : U32),
        U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, False{}),
          WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), False{}), Word.zero(15n)})},
        s1, Equal.trans(U32, ((U32{v1} - w16_to_u32(nj) : U32) - 1 : U32), U32{Word.add(32n, v1, nn)},
          U32{WP.word_cat(16n, 16n, Word.adc(16n, v, WP.word_not(16n, nj), False{}, False{}),
            WCon{WP.word_adc_carry(16n, v, WP.word_not(16n, nj), False{}), Word.zero(15n)})}, s2, s3))

def u32_1_minus_bool(b: Bool) -> {(1 - bool_to_u32(b) : U32) == bool_to_u32(Bool.not(b)) : U32}:
  match b:
    case False{}: {==}
    case True{}: {==}

def cond_sub_lo_and_borrow(+r: Word(16n), +c: Bool) ->
  ({U32.and(U32{WP.word_cat(16n, 16n, r, WCon{c, Word.zero(15n)})}, 65535) == w16_to_u32(r) : U32} &
   {(1 - (U32{WP.word_cat(16n, 16n, r, WCon{c, Word.zero(15n)})} / 65536 : U32) : U32) == bool_to_u32(Bool.not(c)) : U32}):
  +y = {U32{WP.word_cat(16n, 16n, r, WCon{c, Word.zero(15n)})} : U32}
  +hand = Equal.trans(U32, U32.and(y, 65535), w16_to_u32(u32_lo16(y)), w16_to_u32(r),
    WP.u32_and_65535_eq_zext_lo16(y),
    Equal.cong(Word(16n), U32, w => w16_to_u32(w), u32_lo16(y), r, WP.word_lo_cat(16n, 16n, r, WCon{c, Word.zero(15n)})))
  +hbor = Equal.trans(U32, (1 - (y / 65536 : U32) : U32), (1 - bool_to_u32(c) : U32), bool_to_u32(Bool.not(c)),
    Equal.cong(U32, U32, d => (1 - d : U32), (y / 65536 : U32), bool_to_u32(c), u32_div_65536_bit16(r, c)),
    u32_1_minus_bool(c))
  (hand, hbor)

# Structured borrow-chain matching Scalar.cond_sub_n
type SubU32Out<k: Nat> is Data:
  SubU32Out{out: U32Vec(k), borrow: U32}

def sub_u32.cons(+p: Nat, +r: U32, s: SubU32Out<p>) -> SubU32Out<1n+p>:
  match s:
    case SubU32Out{orest, b}: SubU32Out{UVCon{r, orest}, b}

def sub_u32_step(+k: Nat, vs: U32Vec(k), ns: U32Vec(k), +w: U32) -> SubU32Out<k>:
  match k:
    case 0n:
      match vs ns:
        case UVNil{} UVNil{}: SubU32Out{UVNil{}, w}
    case 1n++p:
      match vs ns:
        case UVCon{v0, vrest} UVCon{n0, nrest}:
          +y = (((v0 + 65536 : U32) - n0 : U32) - w : U32)
          +w1 = (1 - (y / 65536 : U32) : U32)
          +r0 = U32.and(y, 65535)
          sub_u32.cons(p, r0, sub_u32_step(p, vrest, nrest, w1))

def sub_u32_chain(+p: Nat, vs: U32Vec(1n+p), ns: U32Vec(1n+p)) -> SubU32Out<1n+p>:
  match vs ns:
    case UVCon{v0, vrest} UVCon{n0, nrest}:
      +y0 = ((v0 + 65536 : U32) - n0 : U32)
      +w0 = (1 - (y0 / 65536 : U32) : U32)
      +r0 = U32.and(y0, 65535)
      sub_u32.cons(p, r0, sub_u32_step(p, vrest, nrest, w0))

type SubW16Out<k: Nat> is Data:
  SubW16Out{out: LimbVec(k), borrow: Bool}

def sub_w16.cons(+p: Nat, +r: Word(16n), s: SubW16Out<p>) -> SubW16Out<1n+p>:
  match s:
    case SubW16Out{orest, b}: SubW16Out{LVCon{r, orest}, b}

def sub_w16_step(+k: Nat, vs: LimbVec(k), ns: LimbVec(k), +w: Bool) -> SubW16Out<k>:
  match k:
    case 0n:
      match vs ns:
        case LVNil{} LVNil{}: SubW16Out{LVNil{}, w}
    case 1n++p:
      match vs ns:
        case LVCon{+v0, +vrest} LVCon{+n0, +nrest}:
          +r0 = Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w))
          +c0 = WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))
          sub_w16.cons(p, r0, sub_w16_step(p, vrest, nrest, Bool.not(c0)))

def sub_w16_to_u32(+k: Nat, s: SubW16Out<k>) -> SubU32Out<k>:
  match s:
    case SubW16Out{o, b}: SubU32Out{lv_to_u32v(k, o), bool_to_u32(b)}

def sub_w16_to_u32_cons(+p: Nat, +r: Word(16n), s: SubW16Out<p>) ->
  {sub_u32.cons(p, w16_to_u32(r), sub_w16_to_u32(p, s)) == sub_w16_to_u32(1n+p, sub_w16.cons(p, r, s)) : SubU32Out<1n+p>}:
  match s:
    case SubW16Out{_, _}: {==}

def sub_u32_step_eq.go(+p: Nat, +v0: Word(16n), +vrest: LimbVec(p), +n0: Word(16n), +nrest: LimbVec(p), +w: Bool,
  +y_em: U32,
  hy: {y_em == U32{WP.word_cat(16n, 16n, Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w)),
    WCon{WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)), Word.zero(15n)})} : U32},
  pair: ({U32.and(U32{WP.word_cat(16n, 16n, Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w)),
           WCon{WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)), Word.zero(15n)})}, 65535) ==
          w16_to_u32(Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w))) : U32} &
         {(1 - (U32{WP.word_cat(16n, 16n, Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w)),
           WCon{WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)), Word.zero(15n)})} / 65536 : U32) : U32) ==
          bool_to_u32(Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)))) : U32}),
  ih: {sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), bool_to_u32(Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))))) ==
       sub_w16_to_u32(p, sub_w16_step(p, vrest, nrest, Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))))) : SubU32Out<p>}) ->
  {sub_u32.cons(p, U32.and(y_em, 65535), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_em / 65536 : U32) : U32))) ==
    sub_w16_to_u32(1n+p, sub_w16.cons(p, Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w)),
      sub_w16_step(p, vrest, nrest, Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)))))) : SubU32Out<1n+p>}:
  match pair:
    case (+hand, +hbor):
      +r0 = Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w))
      +c0 = WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))
      +y_cat = {U32{WP.word_cat(16n, 16n, r0, WCon{c0, Word.zero(15n)})} : U32}
      +s0 = Equal.cong(U32, SubU32Out<1n+p>, y => sub_u32.cons(p, U32.and(y, 65535),
        sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y / 65536 : U32) : U32))), y_em, y_cat, hy)
      +s1 = Equal.cong(U32, SubU32Out<1n+p>, rr => sub_u32.cons(p, rr,
        sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_cat / 65536 : U32) : U32))), U32.and(y_cat, 65535), w16_to_u32(r0), hand)
      +s2 = Equal.cong(U32, SubU32Out<1n+p>, bb => sub_u32.cons(p, w16_to_u32(r0),
        sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), bb)), (1 - (y_cat / 65536 : U32) : U32), bool_to_u32(Bool.not(c0)), hbor)
      +s3 = Equal.cong(SubU32Out<p>, SubU32Out<1n+p>, rest => sub_u32.cons(p, w16_to_u32(r0), rest),
        sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), bool_to_u32(Bool.not(c0))),
        sub_w16_to_u32(p, sub_w16_step(p, vrest, nrest, Bool.not(c0))), ih)
      Equal.trans(SubU32Out<1n+p>,
        sub_u32.cons(p, U32.and(y_em, 65535), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_em / 65536 : U32) : U32))),
        sub_u32.cons(p, U32.and(y_cat, 65535), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_cat / 65536 : U32) : U32))),
        sub_w16_to_u32(1n+p, sub_w16.cons(p, r0, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
        s0, Equal.trans(SubU32Out<1n+p>,
          sub_u32.cons(p, U32.and(y_cat, 65535), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_cat / 65536 : U32) : U32))),
          sub_u32.cons(p, w16_to_u32(r0), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_cat / 65536 : U32) : U32))),
          sub_w16_to_u32(1n+p, sub_w16.cons(p, r0, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
          s1, Equal.trans(SubU32Out<1n+p>,
            sub_u32.cons(p, w16_to_u32(r0), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), (1 - (y_cat / 65536 : U32) : U32))),
            sub_u32.cons(p, w16_to_u32(r0), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), bool_to_u32(Bool.not(c0)))),
            sub_w16_to_u32(1n+p, sub_w16.cons(p, r0, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
            s2, Equal.trans(SubU32Out<1n+p>,
              sub_u32.cons(p, w16_to_u32(r0), sub_u32_step(p, lv_to_u32v(p, vrest), lv_to_u32v(p, nrest), bool_to_u32(Bool.not(c0)))),
              sub_u32.cons(p, w16_to_u32(r0), sub_w16_to_u32(p, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
              sub_w16_to_u32(1n+p, sub_w16.cons(p, r0, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
              s3, sub_w16_to_u32_cons(p, r0, sub_w16_step(p, vrest, nrest, Bool.not(c0)))))))

def sub_u32_step_eq(+k: Nat, vs: LimbVec(k), ns: LimbVec(k), +w: Bool) ->
  {sub_u32_step(k, lv_to_u32v(k, vs), lv_to_u32v(k, ns), bool_to_u32(w)) ==
    sub_w16_to_u32(k, sub_w16_step(k, vs, ns, w)) : SubU32Out<k>}:
  match k:
    case 0n:
      match vs ns:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match vs ns:
        case LVCon{+v0, +vrest} LVCon{+n0, +nrest}:
          +r0 = Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w))
          +c0 = WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))
          sub_u32_step_eq.go(p, v0, vrest, n0, nrest, w,
            (((w16_to_u32(v0) + 65536 : U32) - w16_to_u32(n0) : U32) - bool_to_u32(w) : U32),
            cond_sub_y_eq(v0, n0, w),
            cond_sub_lo_and_borrow(r0, c0),
            sub_u32_step_eq(p, vrest, nrest, Bool.not(c0)))

def sub_u32_chain_eq(+p: Nat, vs: LimbVec(1n+p), ns: LimbVec(1n+p)) ->
  {sub_u32_chain(p, lv_to_u32v(1n+p, vs), lv_to_u32v(1n+p, ns)) ==
    sub_w16_to_u32(1n+p, sub_w16_step(1n+p, vs, ns, False{})) : SubU32Out<1n+p>}:
  match vs ns:
    case LVCon{+v0, +vrest} LVCon{+n0, +nrest}:
      +r0 = Word.adc(16n, v0, WP.word_not(16n, n0), False{}, True{})
      +c0 = WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), True{})
      sub_u32_step_eq.go(p, v0, vrest, n0, nrest, False{},
        ((w16_to_u32(v0) + 65536 : U32) - w16_to_u32(n0) : U32),
        cond_sub_y0_eq(v0, n0),
        cond_sub_lo_and_borrow(r0, c0),
        sub_u32_step_eq(p, vrest, nrest, Bool.not(c0)))

def sub_w16_out_vec(+k: Nat, s: SubW16Out<k>) -> LimbVec(k):
  match s:
    case SubW16Out{o, _}: o

def sub_w16_out_borrow(+k: Nat, s: SubW16Out<k>) -> Bool:
  match s:
    case SubW16Out{_, b}: b

def bool_not_invol(b: Bool) -> {Bool.not(Bool.not(b)) == b : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def sub_w16_step_pack.unpack(+p: Nat, +v0: Word(16n), +vrest: LimbVec(p), +n0: Word(16n), +nrest: LimbVec(p), +w: Bool,
  +s_rest: SubW16Out<p>,
  +es: {sub_w16_step(p, vrest, nrest, Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)))) == s_rest : SubW16Out<p>},
  ih: ({pack_limbs(p, sub_w16_out_vec(p, sub_w16_step(p, vrest, nrest, Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)))))) ==
        Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{},
          Bool.not(Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))))) : Word(mul16(p))} &
       {sub_w16_out_borrow(p, sub_w16_step(p, vrest, nrest, Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))))) ==
        Bool.not(WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)),
          Bool.not(Bool.not(WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w)))))) : Bool})) ->
  ({pack_limbs(1n+p, sub_w16_out_vec(1n+p, sub_w16.cons(p, Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w)), s_rest))) ==
    Word.adc(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), False{}, Bool.not(w)) : Word(mul16(1n+p))} &
   {sub_w16_out_borrow(1n+p, sub_w16.cons(p, Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w)), s_rest)) ==
    Bool.not(WP.word_adc_carry(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), Bool.not(w))) : Bool}):
  match s_rest:
    case SubW16Out{+or, +br}:
      match ih:
        case (+ih_v, +ih_b):
          +r0 = Word.adc(16n, v0, WP.word_not(16n, n0), False{}, Bool.not(w))
          +c0 = WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))
          +hnn = bool_not_invol(c0)
          +hnot_cat = word_not_cat(16n, mul16(p), n0, pack_limbs(p, nrest))
          +hor = Equal.trans(Word(mul16(p)), pack_limbs(p, or),
            pack_limbs(p, sub_w16_out_vec(p, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
            Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, c0),
            Equal.cong(SubW16Out<p>, Word(mul16(p)), s => pack_limbs(p, sub_w16_out_vec(p, s)),
              SubW16Out{or, br}, sub_w16_step(p, vrest, nrest, Bool.not(c0)),
              Equal.sym(SubW16Out<p>, sub_w16_step(p, vrest, nrest, Bool.not(c0)), SubW16Out{or, br}, es)),
            Equal.trans(Word(mul16(p)),
              pack_limbs(p, sub_w16_out_vec(p, sub_w16_step(p, vrest, nrest, Bool.not(c0)))),
              Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, Bool.not(Bool.not(c0))),
              Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, c0),
              ih_v,
              Equal.cong(Bool, Word(mul16(p)), cb => Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, cb),
                Bool.not(Bool.not(c0)), c0, hnn)))
          +hv = Equal.trans(Word(mul16(1n+p)),
            WP.word_cat(16n, mul16(p), r0, pack_limbs(p, or)),
            WP.word_cat(16n, mul16(p), r0, Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, c0)),
            Word.adc(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), False{}, Bool.not(w)),
            Equal.cong(Word(mul16(p)), Word(mul16(1n+p)), x => WP.word_cat(16n, mul16(p), r0, x),
              pack_limbs(p, or), Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, c0), hor),
            Equal.trans(Word(mul16(1n+p)),
              WP.word_cat(16n, mul16(p), r0, Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, c0)),
              Word.adc(mul16(1n+p), WP.word_cat(16n, mul16(p), v0, pack_limbs(p, vrest)), WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))), False{}, Bool.not(w)),
              Word.adc(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), False{}, Bool.not(w)),
              Equal.sym(Word(mul16(1n+p)),
                Word.adc(mul16(1n+p), WP.word_cat(16n, mul16(p), v0, pack_limbs(p, vrest)), WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))), False{}, Bool.not(w)),
                WP.word_cat(16n, mul16(p), r0, Word.adc(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), False{}, c0)),
                WP.word_adc_cat(16n, mul16(p), v0, pack_limbs(p, vrest), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest)), Bool.not(w))),
              Equal.cong(Word(mul16(1n+p)), Word(mul16(1n+p)), z => Word.adc(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), z, False{}, Bool.not(w)),
                WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))),
                WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})),
                Equal.sym(Word(mul16(1n+p)), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})),
                  WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))), hnot_cat))))
          +hb = Equal.trans(Bool, br,
            Bool.not(WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), c0)),
            Bool.not(WP.word_adc_carry(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), Bool.not(w))),
            Equal.trans(Bool, br,
              sub_w16_out_borrow(p, sub_w16_step(p, vrest, nrest, Bool.not(c0))),
              Bool.not(WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), c0)),
              Equal.cong(SubW16Out<p>, Bool, s => sub_w16_out_borrow(p, s),
                SubW16Out{or, br}, sub_w16_step(p, vrest, nrest, Bool.not(c0)),
                Equal.sym(SubW16Out<p>, sub_w16_step(p, vrest, nrest, Bool.not(c0)), SubW16Out{or, br}, es)),
              Equal.trans(Bool,
                sub_w16_out_borrow(p, sub_w16_step(p, vrest, nrest, Bool.not(c0))),
                Bool.not(WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), Bool.not(Bool.not(c0)))),
                Bool.not(WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), c0)),
                ih_b,
                Equal.cong(Bool, Bool, cb => Bool.not(WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), cb)),
                  Bool.not(Bool.not(c0)), c0, hnn))),
            Equal.cong(Bool, Bool, Bool.not,
              WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), c0),
              WP.word_adc_carry(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), Bool.not(w)),
              Equal.trans(Bool,
                WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), c0),
                WP.word_adc_carry(mul16(1n+p), WP.word_cat(16n, mul16(p), v0, pack_limbs(p, vrest)), WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))), Bool.not(w)),
                WP.word_adc_carry(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})), Bool.not(w)),
                Equal.sym(Bool,
                  WP.word_adc_carry(mul16(1n+p), WP.word_cat(16n, mul16(p), v0, pack_limbs(p, vrest)), WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))), Bool.not(w)),
                  WP.word_adc_carry(mul16(p), pack_limbs(p, vrest), WP.word_not(mul16(p), pack_limbs(p, nrest)), c0),
                  WP.word_adc_carry_cat(16n, mul16(p), v0, pack_limbs(p, vrest), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest)), Bool.not(w))),
                Equal.cong(Word(mul16(1n+p)), Bool, z => WP.word_adc_carry(mul16(1n+p), pack_limbs(1n+p, LVCon{v0, vrest}), z, Bool.not(w)),
                  WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))),
                  WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})),
                  Equal.sym(Word(mul16(1n+p)), WP.word_not(mul16(1n+p), pack_limbs(1n+p, LVCon{n0, nrest})),
                    WP.word_cat(16n, mul16(p), WP.word_not(16n, n0), WP.word_not(mul16(p), pack_limbs(p, nrest))), hnot_cat)))))
          (hv, hb)

def sub_w16_step_pack(+k: Nat, +vs: LimbVec(k), +ns: LimbVec(k), +w: Bool) ->
  ({pack_limbs(k, sub_w16_out_vec(k, sub_w16_step(k, vs, ns, w))) ==
    Word.adc(mul16(k), pack_limbs(k, vs), WP.word_not(mul16(k), pack_limbs(k, ns)), False{}, Bool.not(w)) : Word(mul16(k))} &
   {sub_w16_out_borrow(k, sub_w16_step(k, vs, ns, w)) ==
    Bool.not(WP.word_adc_carry(mul16(k), pack_limbs(k, vs), WP.word_not(mul16(k), pack_limbs(k, ns)), Bool.not(w))) : Bool}):
  match k:
    case 0n:
      match vs ns:
        case LVNil{} LVNil{}:
          ({==}, Equal.sym(Bool, Bool.not(Bool.not(w)), w, bool_not_invol(w)))
    case 1n++p:
      match vs ns:
        case LVCon{+v0, +vrest} LVCon{+n0, +nrest}:
          +c0 = WP.word_adc_carry(16n, v0, WP.word_not(16n, n0), Bool.not(w))
          sub_w16_step_pack.unpack(p, v0, vrest, n0, nrest, w,
            sub_w16_step(p, vrest, nrest, Bool.not(c0)), {==},
            sub_w16_step_pack(p, vrest, nrest, Bool.not(c0)))


# --- Emitted Scalar.cond_sub_n linkage, cmp256s/is_well_formed bridge, and cond_sub_n_correct ---

def cond_select_u32v(+k: Nat, +b_out: U32, raw: U32Vec(k), orig: U32Vec(k)) -> U32Vec(k):
  match k:
    case 0n:
      match raw orig:
        case UVNil{} UVNil{}: UVNil{}
    case 1n++p:
      match raw orig:
        case UVCon{r0, rrest} UVCon{v0, vrest}:
          UVCon{Scalar.cond_digit(b_out, r0, v0), cond_select_u32v(p, b_out, rrest, vrest)}

def u32v16_to_scalar(v: U32Vec(16n)) -> Scalar.Scalar256:
  match v:
    case UVCon{d0, UVCon{d1, UVCon{d2, UVCon{d3,
         UVCon{d4, UVCon{d5, UVCon{d6, UVCon{d7,
         UVCon{d8, UVCon{d9, UVCon{d10, UVCon{d11,
         UVCon{d12, UVCon{d13, UVCon{d14, UVCon{d15, UVNil{}}}}}}}}}}}}}}}}}:
      Scalar.Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}

def cond_sub_n_finish(+v_lo: U32Vec(16n), s: SubU32Out<17n>) -> Scalar.Scalar256:
  match s:
    case SubU32Out{r17, b_out}:
      match r17:
        case UVCon{r0, UVCon{r1, UVCon{r2, UVCon{r3,
             UVCon{r4, UVCon{r5, UVCon{r6, UVCon{r7,
             UVCon{r8, UVCon{r9, UVCon{r10, UVCon{r11,
             UVCon{r12, UVCon{r13, UVCon{r14, UVCon{r15, UVCon{_, UVNil{}}}}}}}}}}}}}}}}}}:
          u32v16_to_scalar(cond_select_u32v(16n, b_out,
            UVCon{r0, UVCon{r1, UVCon{r2, UVCon{r3, UVCon{r4, UVCon{r5, UVCon{r6, UVCon{r7,
            UVCon{r8, UVCon{r9, UVCon{r10, UVCon{r11, UVCon{r12, UVCon{r13, UVCon{r14, UVCon{r15, UVNil{}}}}}}}}}}}}}}}}},
            v_lo))

def id_u32v16(v: U32Vec(16n)) -> U32Vec(16n):
  v

def id_lv16(v: LimbVec(16n)) -> LimbVec(16n):
  v

def cond_sub_n_structured(st: Scalar.RowState) -> Scalar.Scalar256:
  match st:
    case Scalar.RowState{+v0, +v1, +v2, +v3, +v4, +v5, +v6, +v7, +v8, +v9, +v10, +v11, +v12, +v13, +v14, +v15, +v16}:
      +vlo = id_u32v16(UVCon{v0, UVCon{v1, UVCon{v2, UVCon{v3, UVCon{v4, UVCon{v5, UVCon{v6, UVCon{v7,
             UVCon{v8, UVCon{v9, UVCon{v10, UVCon{v11, UVCon{v12, UVCon{v13, UVCon{v14, UVCon{v15, UVNil{}}}}}}}}}}}}}}}}})
      +v17 = u32v_snoc(16n, vlo, v16)
      +n17 = u32v_snoc(16n, n_u32v16(), 0)
      cond_sub_n_finish(vlo, sub_u32_chain(16n, v17, n17))

def cond_sub_n_eq_structured(st: Scalar.RowState) ->
  {row_state_cond_sub_n(st) == cond_sub_n_structured(st) : Scalar.Scalar256}:
  match st:
    case Scalar.RowState{+v0, +v1, +v2, +v3, +v4, +v5, +v6, +v7, +v8, +v9, +v10, +v11, +v12, +v13, +v14, +v15, +v16}:
      {==}

def cond_select_u32v_bool(+k: Nat, +b: Bool, +raw: U32Vec(k), +orig: U32Vec(k)) ->
  {cond_select_u32v(k, bool_to_u32(b), raw, orig) ==
    Bool.pick(U32Vec(k), b, orig, raw) : U32Vec(k)}:
  match k:
    case 0n:
      match b:
        case False{}:
          match raw orig:
            case UVNil{} UVNil{}: {==}
        case True{}:
          match raw orig:
            case UVNil{} UVNil{}: {==}
    case 1n++p:
      match b:
        case False{}:
          match raw orig:
            case UVCon{+r0, +rrest} UVCon{+v0, +vrest}:
              Equal.cong(U32Vec(p), U32Vec(1n+p), x => UVCon{r0, x},
                cond_select_u32v(p, 0, rrest, vrest), rrest,
                cond_select_u32v_bool(p, False{}, rrest, vrest))
        case True{}:
          match raw orig:
            case UVCon{+r0, +rrest} UVCon{+v0, +vrest}:
              Equal.cong(U32Vec(p), U32Vec(1n+p), x => UVCon{v0, x},
                cond_select_u32v(p, 1, rrest, vrest), vrest,
                cond_select_u32v_bool(p, True{}, rrest, vrest))

def lv17_take16(v: LimbVec(17n)) -> LimbVec(16n):
  match v:
    case LVCon{d0, LVCon{d1, LVCon{d2, LVCon{d3,
         LVCon{d4, LVCon{d5, LVCon{d6, LVCon{d7,
         LVCon{d8, LVCon{d9, LVCon{d10, LVCon{d11,
         LVCon{d12, LVCon{d13, LVCon{d14, LVCon{d15, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}}:
      LVCon{d0, LVCon{d1, LVCon{d2, LVCon{d3, LVCon{d4, LVCon{d5, LVCon{d6, LVCon{d7,
      LVCon{d8, LVCon{d9, LVCon{d10, LVCon{d11, LVCon{d12, LVCon{d13, LVCon{d14, LVCon{d15, LVNil{}}}}}}}}}}}}}}}}}

def lv17_last(v: LimbVec(17n)) -> Word(16n):
  match v:
    case LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{d16, LVNil{}}}}}}}}}}}}}}}}}}:
      d16

def lv17_eq_snoc(v: LimbVec(17n)) ->
  {lv_snoc(16n, lv17_take16(v), lv17_last(v)) == v : LimbVec(17n)}:
  match v:
    case LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}}:
      {==}

def cond_sub_res16(r: Row16) -> LimbVec(16n):
  match r:
    case Row16{+vlo, +vhi}:
      +s = sub_w16_step(17n, lv_snoc(16n, vlo, vhi), lv_snoc(16n, n_lv16(), Word.zero(16n)), False{})
      Bool.pick(LimbVec(16n), sub_w16_out_borrow(17n, s), vlo, lv17_take16(sub_w16_out_vec(17n, s)))

def cond_sub_n_term(r: Row16) -> Word(272n):
  Bool.pick(Word(272n), WP.word_le(272n, n_val272(), row16_val272(r)), n_val272(), Word.zero(272n))

def u32v16_to_scalar_lv16(v: LimbVec(16n)) ->
  {u32v16_to_scalar(lv_to_u32v(16n, v)) == lv16_to_scalar(v) : Scalar.Scalar256}:
  match v:
    case LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}:
      {==}

def cond_sub_n_finish_pick(b: Bool, +vlo: LimbVec(16n), +r16: LimbVec(16n)) ->
  {u32v16_to_scalar(Bool.pick(U32Vec(16n), b, lv_to_u32v(16n, vlo), lv_to_u32v(16n, r16))) ==
    lv16_to_scalar(Bool.pick(LimbVec(16n), b, vlo, r16)) : Scalar.Scalar256}:
  match b:
    case True{}: u32v16_to_scalar_lv16(vlo)
    case False{}: u32v16_to_scalar_lv16(r16)

def cond_sub_n_finish_w16(+vlo: LimbVec(16n), +s: SubW16Out<17n>) ->
  {cond_sub_n_finish(lv_to_u32v(16n, vlo), sub_w16_to_u32(17n, s)) ==
    lv16_to_scalar(Bool.pick(LimbVec(16n), sub_w16_out_borrow(17n, s), vlo, lv17_take16(sub_w16_out_vec(17n, s)))) : Scalar.Scalar256}:
  match s:
    case SubW16Out{+r17, +b}:
      match r17:
        case LVCon{+r0, LVCon{+r1, LVCon{+r2, LVCon{+r3,
             LVCon{+r4, LVCon{+r5, LVCon{+r6, LVCon{+r7,
             LVCon{+r8, LVCon{+r9, LVCon{+r10, LVCon{+r11,
             LVCon{+r12, LVCon{+r13, LVCon{+r14, LVCon{+r15, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}}:
          +r16 = id_lv16(LVCon{r0, LVCon{r1, LVCon{r2, LVCon{r3, LVCon{r4, LVCon{r5, LVCon{r6, LVCon{r7,
                 LVCon{r8, LVCon{r9, LVCon{r10, LVCon{r11, LVCon{r12, LVCon{r13, LVCon{r14, LVCon{r15, LVNil{}}}}}}}}}}}}}}}}})
          +hsel = cond_select_u32v_bool(16n, b, lv_to_u32v(16n, r16), lv_to_u32v(16n, vlo))
          +h1 = Equal.cong(U32Vec(16n), Scalar.Scalar256, u32v16_to_scalar,
            cond_select_u32v(16n, bool_to_u32(b), lv_to_u32v(16n, r16), lv_to_u32v(16n, vlo)),
            Bool.pick(U32Vec(16n), b, lv_to_u32v(16n, vlo), lv_to_u32v(16n, r16)), hsel)
          Equal.trans(Scalar.Scalar256,
            u32v16_to_scalar(cond_select_u32v(16n, bool_to_u32(b), lv_to_u32v(16n, r16), lv_to_u32v(16n, vlo))),
            u32v16_to_scalar(Bool.pick(U32Vec(16n), b, lv_to_u32v(16n, vlo), lv_to_u32v(16n, r16))),
            lv16_to_scalar(Bool.pick(LimbVec(16n), b, vlo, r16)),
            h1, cond_sub_n_finish_pick(b, vlo, r16))

def cond_sub_n_structured_row16(+lo: LimbVec(16n), +hi: Word(16n)) ->
  {cond_sub_n_structured(row16_to_state(Row16{lo, hi})) ==
    cond_sub_n_finish(lv_to_u32v(16n, lo), sub_u32_chain(16n, lv_to_u32v(17n, lv_snoc(16n, lo, hi)), lv_to_u32v(17n, lv_snoc(16n, n_lv16(), Word.zero(16n))))) : Scalar.Scalar256}:
  match lo:
    case LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_,
         LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVCon{_, LVNil{}}}}}}}}}}}}}}}}}:
      {==}

def cond_sub_n_eq_res16(+r: Row16) ->
  {row_state_cond_sub_n(row16_to_state(r)) == lv16_to_scalar(cond_sub_res16(r)) : Scalar.Scalar256}:
  match r:
    case Row16{+lo, +hi}:
      +v17 = lv_snoc(16n, lo, hi)
      +n17 = lv_snoc(16n, n_lv16(), Word.zero(16n))
      +s1 = cond_sub_n_eq_structured(row16_to_state(Row16{lo, hi}))
      +s2 = cond_sub_n_structured_row16(lo, hi)
      +s3 = Equal.cong(SubU32Out<17n>, Scalar.Scalar256, su => cond_sub_n_finish(lv_to_u32v(16n, lo), su),
        sub_u32_chain(16n, lv_to_u32v(17n, v17), lv_to_u32v(17n, n17)),
        sub_w16_to_u32(17n, sub_w16_step(17n, v17, n17, False{})),
        sub_u32_chain_eq(16n, v17, n17))
      +s4 = cond_sub_n_finish_w16(lo, sub_w16_step(17n, v17, n17, False{}))
      Equal.trans(Scalar.Scalar256,
        row_state_cond_sub_n(row16_to_state(Row16{lo, hi})),
        cond_sub_n_structured(row16_to_state(Row16{lo, hi})),
        lv16_to_scalar(cond_sub_res16(Row16{lo, hi})),
        s1, Equal.trans(Scalar.Scalar256,
          cond_sub_n_structured(row16_to_state(Row16{lo, hi})),
          cond_sub_n_finish(lv_to_u32v(16n, lo), sub_u32_chain(16n, lv_to_u32v(17n, v17), lv_to_u32v(17n, n17))),
          lv16_to_scalar(cond_sub_res16(Row16{lo, hi})),
          s2, Equal.trans(Scalar.Scalar256,
            cond_sub_n_finish(lv_to_u32v(16n, lo), sub_u32_chain(16n, lv_to_u32v(17n, v17), lv_to_u32v(17n, n17))),
            cond_sub_n_finish(lv_to_u32v(16n, lo), sub_w16_to_u32(17n, sub_w16_step(17n, v17, n17, False{}))),
            lv16_to_scalar(cond_sub_res16(Row16{lo, hi})), s3, s4)))

# --- Scalar.cmp256s / lt256s / is_well_formed bridge ---

def cmp_to_nat(c: Cmp) -> Nat:
  match c:
    case EQ{}: 0n
    case LT{}: 1n
    case GT{}: 2n

def cmp_pair_go_eq(c: Cmp) ->
  {Scalar.cmp_pair.go(Cmp.is_lt(c), Cmp.is_gt(c)) == cmp_to_nat(c) : Nat}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def cmp_pair_w16(+a: Word(16n), +b: Word(16n)) ->
  {Scalar.cmp_pair(w16_to_u32(a), w16_to_u32(b)) == cmp_to_nat(Word.cmp(16n, a, b)) : Nat}:
  +hz = WP.word_cmp_zext(16n, 16n, a, b)
  +h1 = Equal.cong(Cmp, Nat, c => Scalar.cmp_pair.go(Cmp.is_lt(c), Cmp.is_gt(c)),
    Word.cmp(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b)),
    Word.cmp(16n, a, b), hz)
  Equal.trans(Nat,
    Scalar.cmp_pair.go(Cmp.is_lt(Word.cmp(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b))),
      Cmp.is_gt(Word.cmp(32n, WP.word_zext(16n, 16n, a), WP.word_zext(16n, 16n, b)))),
    Scalar.cmp_pair.go(Cmp.is_lt(Word.cmp(16n, a, b)), Cmp.is_gt(Word.cmp(16n, a, b))),
    cmp_to_nat(Word.cmp(16n, a, b)),
    h1, cmp_pair_go_eq(Word.cmp(16n, a, b)))

def cmp_tail_dispatch(hi: Nat, lo: Nat) -> Nat:
  match hi:
    case 0n: lo
    case _: hi

def cmp_tail_lex(hi: Cmp, lo: Cmp) ->
  {cmp_tail_dispatch(cmp_to_nat(hi), cmp_to_nat(lo)) == cmp_to_nat(WP.cmp_lex(hi, lo)) : Nat}:
  match hi:
    case EQ{}: {==}
    case LT{}: {==}
    case GT{}: {==}

def cmp256s_vec(+k: Nat, +a: LimbVec(k), +b: LimbVec(k)) -> Nat:
  match k:
    case 0n: 0n
    case 1n++p:
      match a b:
        case LVCon{da, ra} LVCon{db, rb}:
          cmp_tail_dispatch(cmp256s_vec(p, ra, rb), Scalar.cmp_pair(w16_to_u32(da), w16_to_u32(db)))

def cmp256s_vec_eq_word_cmp(+k: Nat, +a: LimbVec(k), +b: LimbVec(k)) ->
  {cmp256s_vec(k, a, b) == cmp_to_nat(Word.cmp(mul16(k), pack_limbs(k, a), pack_limbs(k, b))) : Nat}:
  match k:
    case 0n:
      match a b:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match a b:
        case LVCon{+da, +ra} LVCon{+db, +rb}:
          +s1 = Equal.cong(Nat, Nat, h => cmp_tail_dispatch(h, Scalar.cmp_pair(w16_to_u32(da), w16_to_u32(db))),
            cmp256s_vec(p, ra, rb), cmp_to_nat(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))),
            cmp256s_vec_eq_word_cmp(p, ra, rb))
          +s2 = Equal.cong(Nat, Nat, l => cmp_tail_dispatch(cmp_to_nat(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), l),
            Scalar.cmp_pair(w16_to_u32(da), w16_to_u32(db)), cmp_to_nat(Word.cmp(16n, da, db)),
            cmp_pair_w16(da, db))
          +s3 = cmp_tail_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db))
          +s4 = Equal.cong(Cmp, Nat, cmp_to_nat,
            WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db)),
            Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb})),
            Equal.sym(Cmp, Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb})),
              WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db)),
              WP.word_cmp_cat(16n, mul16(p), da, pack_limbs(p, ra), db, pack_limbs(p, rb))))
          Equal.trans(Nat,
            cmp_tail_dispatch(cmp256s_vec(p, ra, rb), Scalar.cmp_pair(w16_to_u32(da), w16_to_u32(db))),
            cmp_tail_dispatch(cmp_to_nat(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), Scalar.cmp_pair(w16_to_u32(da), w16_to_u32(db))),
            cmp_to_nat(Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb}))),
            s1, Equal.trans(Nat,
              cmp_tail_dispatch(cmp_to_nat(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), Scalar.cmp_pair(w16_to_u32(da), w16_to_u32(db))),
              cmp_tail_dispatch(cmp_to_nat(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), cmp_to_nat(Word.cmp(16n, da, db))),
              cmp_to_nat(Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb}))),
              s2, Equal.trans(Nat,
                cmp_tail_dispatch(cmp_to_nat(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb))), cmp_to_nat(Word.cmp(16n, da, db))),
                cmp_to_nat(WP.cmp_lex(Word.cmp(mul16(p), pack_limbs(p, ra), pack_limbs(p, rb)), Word.cmp(16n, da, db))),
                cmp_to_nat(Word.cmp(mul16(1n+p), pack_limbs(1n+p, LVCon{da, ra}), pack_limbs(1n+p, LVCon{db, rb}))), s3, s4)))

def cmp_tail_dispatch_assoc(a: Nat, b: Nat, c: Nat) ->
  {cmp_tail_dispatch(cmp_tail_dispatch(a, b), c) == cmp_tail_dispatch(a, cmp_tail_dispatch(b, c)) : Nat}:
  match a:
    case 0n: {==}
    case 1n+p: {==}

def cmp_fold_15(+p15: Nat, +p14: Nat, +p13: Nat, +p12: Nat, +p11: Nat, +p10: Nat, +p9: Nat, +p8: Nat,
  +p7: Nat, +p6: Nat, +p5: Nat, +p4: Nat, +p3: Nat, +p2: Nat, +p1: Nat, +p0: Nat) ->
  {cmp_tail_dispatch(p15, cmp_tail_dispatch(p14, cmp_tail_dispatch(p13, cmp_tail_dispatch(p12,
   cmp_tail_dispatch(p11, cmp_tail_dispatch(p10, cmp_tail_dispatch(p9, cmp_tail_dispatch(p8,
   cmp_tail_dispatch(p7, cmp_tail_dispatch(p6, cmp_tail_dispatch(p5, cmp_tail_dispatch(p4,
   cmp_tail_dispatch(p3, cmp_tail_dispatch(p2, cmp_tail_dispatch(p1, p0))))))))))))))) ==
   cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(
   cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(
   cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(
   cmp_tail_dispatch(cmp_tail_dispatch(cmp_tail_dispatch(p15, p14), p13), p12),
   p11), p10), p9), p8), p7), p6), p5), p4), p3), p2), p1), p0) : Nat}:
  +d14 = cmp_tail_dispatch(p15, p14)
  +d13 = cmp_tail_dispatch(d14, p13)
  +d12 = cmp_tail_dispatch(d13, p12)
  +d11 = cmp_tail_dispatch(d12, p11)
  +d10 = cmp_tail_dispatch(d11, p10)
  +d9  = cmp_tail_dispatch(d10, p9)
  +d8  = cmp_tail_dispatch(d9, p8)
  +d7  = cmp_tail_dispatch(d8, p7)
  +d6  = cmp_tail_dispatch(d7, p6)
  +d5  = cmp_tail_dispatch(d6, p5)
  +d4  = cmp_tail_dispatch(d5, p4)
  +d3  = cmp_tail_dispatch(d4, p3)
  +d2  = cmp_tail_dispatch(d3, p2)
  +d1  = cmp_tail_dispatch(d2, p1)
  +r0 = cmp_tail_dispatch(p1, p0)
  +r1 = cmp_tail_dispatch(p2, r0)
  +r2 = cmp_tail_dispatch(p3, r1)
  +r3 = cmp_tail_dispatch(p4, r2)
  +r4 = cmp_tail_dispatch(p5, r3)
  +r5 = cmp_tail_dispatch(p6, r4)
  +r6 = cmp_tail_dispatch(p7, r5)
  +r7 = cmp_tail_dispatch(p8, r6)
  +r8 = cmp_tail_dispatch(p9, r7)
  +r9 = cmp_tail_dispatch(p10, r8)
  +r10 = cmp_tail_dispatch(p11, r9)
  +r11 = cmp_tail_dispatch(p12, r10)
  +r12 = cmp_tail_dispatch(p13, r11)
  +r13 = cmp_tail_dispatch(p14, r12)
  +s14 = Equal.sym(Nat, cmp_tail_dispatch(d14, r12), cmp_tail_dispatch(p15, r13), cmp_tail_dispatch_assoc(p15, p14, r12))
  +s13 = Equal.sym(Nat, cmp_tail_dispatch(d13, r11), cmp_tail_dispatch(d14, r12), cmp_tail_dispatch_assoc(d14, p13, r11))
  +s12 = Equal.sym(Nat, cmp_tail_dispatch(d12, r10), cmp_tail_dispatch(d13, r11), cmp_tail_dispatch_assoc(d13, p12, r10))
  +s11 = Equal.sym(Nat, cmp_tail_dispatch(d11, r9),  cmp_tail_dispatch(d12, r10), cmp_tail_dispatch_assoc(d12, p11, r9))
  +s10 = Equal.sym(Nat, cmp_tail_dispatch(d10, r8),  cmp_tail_dispatch(d11, r9),  cmp_tail_dispatch_assoc(d11, p10, r8))
  +s9  = Equal.sym(Nat, cmp_tail_dispatch(d9,  r7),  cmp_tail_dispatch(d10, r8),  cmp_tail_dispatch_assoc(d10, p9,  r7))
  +s8  = Equal.sym(Nat, cmp_tail_dispatch(d8,  r6),  cmp_tail_dispatch(d9,  r7),  cmp_tail_dispatch_assoc(d9,  p8,  r6))
  +s7  = Equal.sym(Nat, cmp_tail_dispatch(d7,  r5),  cmp_tail_dispatch(d8,  r6),  cmp_tail_dispatch_assoc(d8,  p7,  r5))
  +s6  = Equal.sym(Nat, cmp_tail_dispatch(d6,  r4),  cmp_tail_dispatch(d7,  r5),  cmp_tail_dispatch_assoc(d7,  p6,  r4))
  +s5  = Equal.sym(Nat, cmp_tail_dispatch(d5,  r3),  cmp_tail_dispatch(d6,  r4),  cmp_tail_dispatch_assoc(d6,  p5,  r3))
  +s4  = Equal.sym(Nat, cmp_tail_dispatch(d4,  r2),  cmp_tail_dispatch(d5,  r3),  cmp_tail_dispatch_assoc(d5,  p4,  r2))
  +s3  = Equal.sym(Nat, cmp_tail_dispatch(d3,  r1),  cmp_tail_dispatch(d4,  r2),  cmp_tail_dispatch_assoc(d4,  p3,  r1))
  +s2  = Equal.sym(Nat, cmp_tail_dispatch(d2,  r0),  cmp_tail_dispatch(d3,  r1),  cmp_tail_dispatch_assoc(d3,  p2,  r0))
  +s1  = Equal.sym(Nat, cmp_tail_dispatch(d1,  p0),  cmp_tail_dispatch(d2,  r0),  cmp_tail_dispatch_assoc(d2,  p1,  p0))
  Equal.trans(Nat, cmp_tail_dispatch(p15, r13), cmp_tail_dispatch(d14, r12), cmp_tail_dispatch(d1, p0), s14,
  Equal.trans(Nat, cmp_tail_dispatch(d14, r12), cmp_tail_dispatch(d13, r11), cmp_tail_dispatch(d1, p0), s13,
  Equal.trans(Nat, cmp_tail_dispatch(d13, r11), cmp_tail_dispatch(d12, r10), cmp_tail_dispatch(d1, p0), s12,
  Equal.trans(Nat, cmp_tail_dispatch(d12, r10), cmp_tail_dispatch(d11, r9),  cmp_tail_dispatch(d1, p0), s11,
  Equal.trans(Nat, cmp_tail_dispatch(d11, r9),  cmp_tail_dispatch(d10, r8),  cmp_tail_dispatch(d1, p0), s10,
  Equal.trans(Nat, cmp_tail_dispatch(d10, r8),  cmp_tail_dispatch(d9,  r7),  cmp_tail_dispatch(d1, p0), s9,
  Equal.trans(Nat, cmp_tail_dispatch(d9,  r7),  cmp_tail_dispatch(d8,  r6),  cmp_tail_dispatch(d1, p0), s8,
  Equal.trans(Nat, cmp_tail_dispatch(d8,  r6),  cmp_tail_dispatch(d7,  r5),  cmp_tail_dispatch(d1, p0), s7,
  Equal.trans(Nat, cmp_tail_dispatch(d7,  r5),  cmp_tail_dispatch(d6,  r4),  cmp_tail_dispatch(d1, p0), s6,
  Equal.trans(Nat, cmp_tail_dispatch(d6,  r4),  cmp_tail_dispatch(d5,  r3),  cmp_tail_dispatch(d1, p0), s5,
  Equal.trans(Nat, cmp_tail_dispatch(d5,  r3),  cmp_tail_dispatch(d4,  r2),  cmp_tail_dispatch(d1, p0), s4,
  Equal.trans(Nat, cmp_tail_dispatch(d4,  r2),  cmp_tail_dispatch(d3,  r1),  cmp_tail_dispatch(d1, p0), s3,
  Equal.trans(Nat, cmp_tail_dispatch(d3,  r1),  cmp_tail_dispatch(d2,  r0),  cmp_tail_dispatch(d1, p0), s2, s1)))))))))))))

def cmp_tail1_eq(c: Nat, l0: U32, m0: U32) ->
  {Scalar.cmp_tail1(c, l0, m0) == cmp_tail_dispatch(c, Scalar.cmp_pair(l0, m0)) : Nat}:
  match c:
    case 0n: {==}
    case 1n+p: {==}

def cmp_tail2_eq(c: Nat, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail2(c, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))) : Nat}:
  match c:
    case 0n: cmp_tail1_eq(Scalar.cmp_pair(l1, m1), l0, m0)
    case 1n+p: {==}

def cmp_tail3_eq(c: Nat, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail3(c, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))) : Nat}:
  match c:
    case 0n: cmp_tail2_eq(Scalar.cmp_pair(l2, m2), l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail4_eq(c: Nat, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail4(c, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))))) : Nat}:
  match c:
    case 0n: cmp_tail3_eq(Scalar.cmp_pair(l3, m3), l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail5_eq(c: Nat, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail5(c, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))))) : Nat}:
  match c:
    case 0n: cmp_tail4_eq(Scalar.cmp_pair(l4, m4), l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail6_eq(c: Nat, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail6(c, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))))))) : Nat}:
  match c:
    case 0n: cmp_tail5_eq(Scalar.cmp_pair(l5, m5), l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail7_eq(c: Nat, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail7(c, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))))))) : Nat}:
  match c:
    case 0n: cmp_tail6_eq(Scalar.cmp_pair(l6, m6), l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail8_eq(c: Nat, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail8(c, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))))))))) : Nat}:
  match c:
    case 0n: cmp_tail7_eq(Scalar.cmp_pair(l7, m7), l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail9_eq(c: Nat, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail9(c, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))))))))) : Nat}:
  match c:
    case 0n: cmp_tail8_eq(Scalar.cmp_pair(l8, m8), l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail10_eq(c: Nat, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail10(c, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l9, m9),
      cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))))))))))) : Nat}:
  match c:
    case 0n: cmp_tail9_eq(Scalar.cmp_pair(l9, m9), l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail11_eq(c: Nat, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail11(c, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l10, m10),
      cmp_tail_dispatch(Scalar.cmp_pair(l9, m9),
      cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))))))))))) : Nat}:
  match c:
    case 0n: cmp_tail10_eq(Scalar.cmp_pair(l10, m10), l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail12_eq(c: Nat, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail12(c, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l11, m11),
      cmp_tail_dispatch(Scalar.cmp_pair(l10, m10),
      cmp_tail_dispatch(Scalar.cmp_pair(l9, m9),
      cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))))))))))))) : Nat}:
  match c:
    case 0n: cmp_tail11_eq(Scalar.cmp_pair(l11, m11), l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail13_eq(c: Nat, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail13(c, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l12, m12),
      cmp_tail_dispatch(Scalar.cmp_pair(l11, m11),
      cmp_tail_dispatch(Scalar.cmp_pair(l10, m10),
      cmp_tail_dispatch(Scalar.cmp_pair(l9, m9),
      cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))))))))))))) : Nat}:
  match c:
    case 0n: cmp_tail12_eq(Scalar.cmp_pair(l12, m12), l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail14_eq(c: Nat, l13: U32, m13: U32, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail14(c, l13, m13, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l13, m13),
      cmp_tail_dispatch(Scalar.cmp_pair(l12, m12),
      cmp_tail_dispatch(Scalar.cmp_pair(l11, m11),
      cmp_tail_dispatch(Scalar.cmp_pair(l10, m10),
      cmp_tail_dispatch(Scalar.cmp_pair(l9, m9),
      cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0))))))))))))))) : Nat}:
  match c:
    case 0n: cmp_tail13_eq(Scalar.cmp_pair(l13, m13), l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp_tail15_eq(c: Nat, l14: U32, m14: U32, l13: U32, m13: U32, l12: U32, m12: U32, l11: U32, m11: U32, l10: U32, m10: U32, l9: U32, m9: U32, l8: U32, m8: U32, l7: U32, m7: U32, l6: U32, m6: U32, l5: U32, m5: U32, l4: U32, m4: U32, l3: U32, m3: U32, l2: U32, m2: U32, l1: U32, m1: U32, l0: U32, m0: U32) ->
  {Scalar.cmp_tail15(c, l14, m14, l13, m13, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0) ==
    cmp_tail_dispatch(c, cmp_tail_dispatch(Scalar.cmp_pair(l14, m14),
      cmp_tail_dispatch(Scalar.cmp_pair(l13, m13),
      cmp_tail_dispatch(Scalar.cmp_pair(l12, m12),
      cmp_tail_dispatch(Scalar.cmp_pair(l11, m11),
      cmp_tail_dispatch(Scalar.cmp_pair(l10, m10),
      cmp_tail_dispatch(Scalar.cmp_pair(l9, m9),
      cmp_tail_dispatch(Scalar.cmp_pair(l8, m8),
      cmp_tail_dispatch(Scalar.cmp_pair(l7, m7),
      cmp_tail_dispatch(Scalar.cmp_pair(l6, m6),
      cmp_tail_dispatch(Scalar.cmp_pair(l5, m5),
      cmp_tail_dispatch(Scalar.cmp_pair(l4, m4),
      cmp_tail_dispatch(Scalar.cmp_pair(l3, m3),
      cmp_tail_dispatch(Scalar.cmp_pair(l2, m2),
      cmp_tail_dispatch(Scalar.cmp_pair(l1, m1), Scalar.cmp_pair(l0, m0)))))))))))))))) : Nat}:
  match c:
    case 0n: cmp_tail14_eq(Scalar.cmp_pair(l14, m14), l13, m13, l12, m12, l11, m11, l10, m10, l9, m9, l8, m8, l7, m7, l6, m6, l5, m5, l4, m4, l3, m3, l2, m2, l1, m1, l0, m0)
    case 1n+p: {==}

def cmp256s_eq_word_cmp(+a: LimbVec(16n), +b: LimbVec(16n)) ->
  {Scalar.cmp256s(lv16_to_scalar(a), lv16_to_scalar(b)) ==
    cmp_to_nat(Word.cmp(256n, scalar16_val256(a), scalar16_val256(b))) : Nat}:
  match a b:
    case LVCon{+a0, LVCon{+a1, LVCon{+a2, LVCon{+a3, LVCon{+a4, LVCon{+a5, LVCon{+a6, LVCon{+a7,
         LVCon{+a8, LVCon{+a9, LVCon{+a10, LVCon{+a11, LVCon{+a12, LVCon{+a13, LVCon{+a14, LVCon{+a15, LVNil{}}}}}}}}}}}}}}}}} LVCon{+b0, LVCon{+b1, LVCon{+b2, LVCon{+b3, LVCon{+b4, LVCon{+b5, LVCon{+b6, LVCon{+b7,
         LVCon{+b8, LVCon{+b9, LVCon{+b10, LVCon{+b11, LVCon{+b12, LVCon{+b13, LVCon{+b14, LVCon{+b15, LVNil{}}}}}}}}}}}}}}}}}:
      +p15 = Scalar.cmp_pair(w16_to_u32(a15), w16_to_u32(b15))
      +p14 = Scalar.cmp_pair(w16_to_u32(a14), w16_to_u32(b14))
      +p13 = Scalar.cmp_pair(w16_to_u32(a13), w16_to_u32(b13))
      +p12 = Scalar.cmp_pair(w16_to_u32(a12), w16_to_u32(b12))
      +p11 = Scalar.cmp_pair(w16_to_u32(a11), w16_to_u32(b11))
      +p10 = Scalar.cmp_pair(w16_to_u32(a10), w16_to_u32(b10))
      +p9  = Scalar.cmp_pair(w16_to_u32(a9),  w16_to_u32(b9))
      +p8  = Scalar.cmp_pair(w16_to_u32(a8),  w16_to_u32(b8))
      +p7  = Scalar.cmp_pair(w16_to_u32(a7),  w16_to_u32(b7))
      +p6  = Scalar.cmp_pair(w16_to_u32(a6),  w16_to_u32(b6))
      +p5  = Scalar.cmp_pair(w16_to_u32(a5),  w16_to_u32(b5))
      +p4  = Scalar.cmp_pair(w16_to_u32(a4),  w16_to_u32(b4))
      +p3  = Scalar.cmp_pair(w16_to_u32(a3),  w16_to_u32(b3))
      +p2  = Scalar.cmp_pair(w16_to_u32(a2),  w16_to_u32(b2))
      +p1  = Scalar.cmp_pair(w16_to_u32(a1),  w16_to_u32(b1))
      +p0  = Scalar.cmp_pair(w16_to_u32(a0),  w16_to_u32(b0))
      +r0  = cmp_tail_dispatch(p1,  p0)
      +r1  = cmp_tail_dispatch(p2,  r0)
      +r2  = cmp_tail_dispatch(p3,  r1)
      +r3  = cmp_tail_dispatch(p4,  r2)
      +r4  = cmp_tail_dispatch(p5,  r3)
      +r5  = cmp_tail_dispatch(p6,  r4)
      +r6  = cmp_tail_dispatch(p7,  r5)
      +r7  = cmp_tail_dispatch(p8,  r6)
      +r8  = cmp_tail_dispatch(p9,  r7)
      +r9  = cmp_tail_dispatch(p10, r8)
      +r10 = cmp_tail_dispatch(p11, r9)
      +r11 = cmp_tail_dispatch(p12, r10)
      +r12 = cmp_tail_dispatch(p13, r11)
      +r13 = cmp_tail_dispatch(p14, r12)
      +r14 = cmp_tail_dispatch(p15, r13)
      +q14 = cmp_tail_dispatch(p15, p14)
      +q13 = cmp_tail_dispatch(q14, p13)
      +q12 = cmp_tail_dispatch(q13, p12)
      +q11 = cmp_tail_dispatch(q12, p11)
      +q10 = cmp_tail_dispatch(q11, p10)
      +q9  = cmp_tail_dispatch(q10, p9)
      +q8  = cmp_tail_dispatch(q9,  p8)
      +q7  = cmp_tail_dispatch(q8,  p7)
      +q6  = cmp_tail_dispatch(q7,  p6)
      +q5  = cmp_tail_dispatch(q6,  p5)
      +q4  = cmp_tail_dispatch(q5,  p4)
      +q3  = cmp_tail_dispatch(q4,  p3)
      +q2  = cmp_tail_dispatch(q3,  p2)
      +q1  = cmp_tail_dispatch(q2,  p1)
      +q0  = cmp_tail_dispatch(q1,  p0)
      +htail = cmp_tail15_eq(p15,
        w16_to_u32(a14), w16_to_u32(b14), w16_to_u32(a13), w16_to_u32(b13),
        w16_to_u32(a12), w16_to_u32(b12), w16_to_u32(a11), w16_to_u32(b11),
        w16_to_u32(a10), w16_to_u32(b10), w16_to_u32(a9),  w16_to_u32(b9),
        w16_to_u32(a8),  w16_to_u32(b8),  w16_to_u32(a7),  w16_to_u32(b7),
        w16_to_u32(a6),  w16_to_u32(b6),  w16_to_u32(a5),  w16_to_u32(b5),
        w16_to_u32(a4),  w16_to_u32(b4),  w16_to_u32(a3),  w16_to_u32(b3),
        w16_to_u32(a2),  w16_to_u32(b2),  w16_to_u32(a1),  w16_to_u32(b1),
        w16_to_u32(a0),  w16_to_u32(b0))
      +heq = cmp_fold_15(p15, p14, p13, p12, p11, p10, p9, p8, p7, p6, p5, p4, p3, p2, p1, p0)
      +av = id_lv16(LVCon{a0, LVCon{a1, LVCon{a2, LVCon{a3, LVCon{a4, LVCon{a5, LVCon{a6, LVCon{a7,
            LVCon{a8, LVCon{a9, LVCon{a10, LVCon{a11, LVCon{a12, LVCon{a13, LVCon{a14, LVCon{a15, LVNil{}}}}}}}}}}}}}}}}})
      +bv = id_lv16(LVCon{b0, LVCon{b1, LVCon{b2, LVCon{b3, LVCon{b4, LVCon{b5, LVCon{b6, LVCon{b7,
            LVCon{b8, LVCon{b9, LVCon{b10, LVCon{b11, LVCon{b12, LVCon{b13, LVCon{b14, LVCon{b15, LVNil{}}}}}}}}}}}}}}}}})
      Equal.trans(Nat, Scalar.cmp256s(lv16_to_scalar(av), lv16_to_scalar(bv)), r14,
        cmp_to_nat(Word.cmp(256n, scalar16_val256(av), scalar16_val256(bv))),
        htail,
        Equal.trans(Nat, r14, q0,
          cmp_to_nat(Word.cmp(256n, scalar16_val256(av), scalar16_val256(bv))),
          heq, cmp256s_vec_eq_word_cmp(16n, av, bv)))

def lt256s_go_cmp_to_nat(c: Cmp) -> {Scalar.lt256s.go(cmp_to_nat(c)) == WP.cmp_is_lt(c) : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def lt256s_eq_word_lt(+a: LimbVec(16n), +b: LimbVec(16n)) ->
  {Scalar.lt256s(lv16_to_scalar(a), lv16_to_scalar(b)) ==
    WP.word_lt(256n, scalar16_val256(a), scalar16_val256(b)) : Bool}:
  Equal.trans(Bool,
    Scalar.lt256s.go(Scalar.cmp256s(lv16_to_scalar(a), lv16_to_scalar(b))),
    Scalar.lt256s.go(cmp_to_nat(Word.cmp(256n, scalar16_val256(a), scalar16_val256(b)))),
    WP.word_lt(256n, scalar16_val256(a), scalar16_val256(b)),
    Equal.cong(Nat, Bool, Scalar.lt256s.go,
      Scalar.cmp256s(lv16_to_scalar(a), lv16_to_scalar(b)),
      cmp_to_nat(Word.cmp(256n, scalar16_val256(a), scalar16_val256(b))),
      cmp256s_eq_word_cmp(a, b)),
    lt256s_go_cmp_to_nat(Word.cmp(256n, scalar16_val256(a), scalar16_val256(b))))

def bool_and_true_l(a: Bool, b: Bool, ha: {a == True{} : Bool}, hb: {b == True{} : Bool}) ->
  {a && b == True{} : Bool}:
  Equal.trans(Bool, a && b, True{} && True{}, True{},
    Equal.trans(Bool, a && b, True{} && b, True{} && True{},
      Equal.cong(Bool, Bool, x => x && b, a, True{}, ha),
      Equal.cong(Bool, Bool, y => True{} && y, b, True{}, hb)), {==})

def is_well_formed_of_lv16_lt_n(+a: LimbVec(16n), hlt: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Scalar.is_well_formed(lv16_to_scalar(a)) == True{} : Bool}:
  match a:
    case LVCon{+d0, LVCon{+d1, LVCon{+d2, LVCon{+d3, LVCon{+d4, LVCon{+d5, LVCon{+d6, LVCon{+d7,
         LVCon{+d8, LVCon{+d9, LVCon{+d10, LVCon{+d11, LVCon{+d12, LVCon{+d13, LVCon{+d14, LVCon{+d15, LVNil{}}}}}}}}}}}}}}}}}:
      +av = id_lv16(LVCon{d0, LVCon{d1, LVCon{d2, LVCon{d3, LVCon{d4, LVCon{d5, LVCon{d6, LVCon{d7,
            LVCon{d8, LVCon{d9, LVCon{d10, LVCon{d11, LVCon{d12, LVCon{d13, LVCon{d14, LVCon{d15, LVNil{}}}}}}}}}}}}}}}}})
      +h_lt = Equal.trans(Bool, Scalar.lt256s(lv16_to_scalar(av), Scalar.n256()),
        WP.word_lt(256n, scalar16_val256(av), n_val256()), True{},
        lt256s_eq_word_lt(av, n_lv16()), hlt)
      +h0  = WP.u32_zext16_is_lt_65536(d0)
      +h1  = WP.u32_zext16_is_lt_65536(d1)
      +h2  = WP.u32_zext16_is_lt_65536(d2)
      +h3  = WP.u32_zext16_is_lt_65536(d3)
      +h4  = WP.u32_zext16_is_lt_65536(d4)
      +h5  = WP.u32_zext16_is_lt_65536(d5)
      +h6  = WP.u32_zext16_is_lt_65536(d6)
      +h7  = WP.u32_zext16_is_lt_65536(d7)
      +h8  = WP.u32_zext16_is_lt_65536(d8)
      +h9  = WP.u32_zext16_is_lt_65536(d9)
      +h10 = WP.u32_zext16_is_lt_65536(d10)
      +h11 = WP.u32_zext16_is_lt_65536(d11)
      +h12 = WP.u32_zext16_is_lt_65536(d12)
      +h13 = WP.u32_zext16_is_lt_65536(d13)
      +h14 = WP.u32_zext16_is_lt_65536(d14)
      +h15 = WP.u32_zext16_is_lt_65536(d15)
      +c0  = U32.is_lt(w16_to_u32(d0),  65536)
      +c1  = U32.is_lt(w16_to_u32(d1),  65536)
      +c2  = U32.is_lt(w16_to_u32(d2),  65536)
      +c3  = U32.is_lt(w16_to_u32(d3),  65536)
      +c4  = U32.is_lt(w16_to_u32(d4),  65536)
      +c5  = U32.is_lt(w16_to_u32(d5),  65536)
      +c6  = U32.is_lt(w16_to_u32(d6),  65536)
      +c7  = U32.is_lt(w16_to_u32(d7),  65536)
      +c8  = U32.is_lt(w16_to_u32(d8),  65536)
      +c9  = U32.is_lt(w16_to_u32(d9),  65536)
      +c10 = U32.is_lt(w16_to_u32(d10), 65536)
      +c11 = U32.is_lt(w16_to_u32(d11), 65536)
      +c12 = U32.is_lt(w16_to_u32(d12), 65536)
      +c13 = U32.is_lt(w16_to_u32(d13), 65536)
      +c14 = U32.is_lt(w16_to_u32(d14), 65536)
      +c15 = U32.is_lt(w16_to_u32(d15), 65536)
      +p1  = (c0  && c1)
      +p2  = (p1  && c2)
      +p3  = (p2  && c3)
      +p4  = (p3  && c4)
      +p5  = (p4  && c5)
      +p6  = (p5  && c6)
      +p7  = (p6  && c7)
      +p8  = (p7  && c8)
      +p9  = (p8  && c9)
      +p10 = (p9  && c10)
      +p11 = (p10 && c11)
      +p12 = (p11 && c12)
      +p13 = (p12 && c13)
      +p14 = (p13 && c14)
      +p15 = (p14 && c15)
      +q1  = bool_and_true_l(c0,  c1,  h0,  h1)
      +q2  = bool_and_true_l(p1,  c2,  q1,  h2)
      +q3  = bool_and_true_l(p2,  c3,  q2,  h3)
      +q4  = bool_and_true_l(p3,  c4,  q3,  h4)
      +q5  = bool_and_true_l(p4,  c5,  q4,  h5)
      +q6  = bool_and_true_l(p5,  c6,  q5,  h6)
      +q7  = bool_and_true_l(p6,  c7,  q6,  h7)
      +q8  = bool_and_true_l(p7,  c8,  q7,  h8)
      +q9  = bool_and_true_l(p8,  c9,  q8,  h9)
      +q10 = bool_and_true_l(p9,  c10, q9,  h10)
      +q11 = bool_and_true_l(p10, c11, q10, h11)
      +q12 = bool_and_true_l(p11, c12, q11, h12)
      +q13 = bool_and_true_l(p12, c13, q12, h13)
      +q14 = bool_and_true_l(p13, c14, q13, h14)
      +q15 = bool_and_true_l(p14, c15, q14, h15)
      bool_and_true_l(p15, Scalar.lt256s(lv16_to_scalar(av), Scalar.n256()), q15, h_lt)

def scalar_to_lv16(s: Scalar.Scalar256) -> LimbVec(16n):
  match s:
    case Scalar.Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15}:
      LVCon{u32_lo16(d0), LVCon{u32_lo16(d1), LVCon{u32_lo16(d2), LVCon{u32_lo16(d3),
      LVCon{u32_lo16(d4), LVCon{u32_lo16(d5), LVCon{u32_lo16(d6), LVCon{u32_lo16(d7),
      LVCon{u32_lo16(d8), LVCon{u32_lo16(d9), LVCon{u32_lo16(d10), LVCon{u32_lo16(d11),
      LVCon{u32_lo16(d12), LVCon{u32_lo16(d13), LVCon{u32_lo16(d14), LVCon{u32_lo16(d15), LVNil{}}}}}}}}}}}}}}}}}

def scalar256_cong16(+a0: U32, +b0: U32, +a1: U32, +b1: U32, +a2: U32, +b2: U32, +a3: U32, +b3: U32,
  +a4: U32, +b4: U32, +a5: U32, +b5: U32, +a6: U32, +b6: U32, +a7: U32, +b7: U32,
  +a8: U32, +b8: U32, +a9: U32, +b9: U32, +a10: U32, +b10: U32, +a11: U32, +b11: U32,
  +a12: U32, +b12: U32, +a13: U32, +b13: U32, +a14: U32, +b14: U32, +a15: U32, +b15: U32,
  e0: {a0 == b0 : U32}, e1: {a1 == b1 : U32}, e2: {a2 == b2 : U32}, e3: {a3 == b3 : U32},
  e4: {a4 == b4 : U32}, e5: {a5 == b5 : U32}, e6: {a6 == b6 : U32}, e7: {a7 == b7 : U32},
  e8: {a8 == b8 : U32}, e9: {a9 == b9 : U32}, e10: {a10 == b10 : U32}, e11: {a11 == b11 : U32},
  e12: {a12 == b12 : U32}, e13: {a13 == b13 : U32}, e14: {a14 == b14 : U32}, e15: {a15 == b15 : U32}) ->
  {Scalar.Scalar256{a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} ==
   Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15} : Scalar.Scalar256}:
  +s0  = {Scalar.Scalar256{a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s1  = {Scalar.Scalar256{b0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s2  = {Scalar.Scalar256{b0, b1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s3  = {Scalar.Scalar256{b0, b1, b2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s4  = {Scalar.Scalar256{b0, b1, b2, b3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s5  = {Scalar.Scalar256{b0, b1, b2, b3, b4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s6  = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s7  = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, a7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s8  = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, a8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s9  = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, a9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s10 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, a10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s11 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, a11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s12 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, a12, a13, a14, a15} : Scalar.Scalar256}
  +s13 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, a13, a14, a15} : Scalar.Scalar256}
  +s14 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, a14, a15} : Scalar.Scalar256}
  +s15 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, a15} : Scalar.Scalar256}
  +s16 = {Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15} : Scalar.Scalar256}
  Equal.trans(Scalar.Scalar256, s0, s1, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{x, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a0, b0, e0),
  Equal.trans(Scalar.Scalar256, s1, s2, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, x, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a1, b1, e1),
  Equal.trans(Scalar.Scalar256, s2, s3, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, x, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a2, b2, e2),
  Equal.trans(Scalar.Scalar256, s3, s4, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, x, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a3, b3, e3),
  Equal.trans(Scalar.Scalar256, s4, s5, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, x, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a4, b4, e4),
  Equal.trans(Scalar.Scalar256, s5, s6, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, x, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a5, b5, e5),
  Equal.trans(Scalar.Scalar256, s6, s7, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, x, a7, a8, a9, a10, a11, a12, a13, a14, a15}, a6, b6, e6),
  Equal.trans(Scalar.Scalar256, s7, s8, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, x, a8, a9, a10, a11, a12, a13, a14, a15}, a7, b7, e7),
  Equal.trans(Scalar.Scalar256, s8, s9, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, x, a9, a10, a11, a12, a13, a14, a15}, a8, b8, e8),
  Equal.trans(Scalar.Scalar256, s9, s10, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, x, a10, a11, a12, a13, a14, a15}, a9, b9, e9),
  Equal.trans(Scalar.Scalar256, s10, s11, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, x, a11, a12, a13, a14, a15}, a10, b10, e10),
  Equal.trans(Scalar.Scalar256, s11, s12, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, x, a12, a13, a14, a15}, a11, b11, e11),
  Equal.trans(Scalar.Scalar256, s12, s13, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, x, a13, a14, a15}, a12, b12, e12),
  Equal.trans(Scalar.Scalar256, s13, s14, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, x, a14, a15}, a13, b13, e13),
  Equal.trans(Scalar.Scalar256, s14, s15, s16, Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, x, a15}, a14, b14, e14),
  Equal.cong(U32, Scalar.Scalar256, x => Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, x}, a15, b15, e15))))))))))))))))

def scalar_wf_unpack(+s: Scalar.Scalar256, +hwf: {Scalar.is_well_formed(s) == True{} : Bool}) ->
  ({s == lv16_to_scalar(scalar_to_lv16(s)) : Scalar.Scalar256} &
   {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(s)), n_val256()) == True{} : Bool}):
  match s:
    case Scalar.Scalar256{+d0, +d1, +d2, +d3, +d4, +d5, +d6, +d7, +d8, +d9, +d10, +d11, +d12, +d13, +d14, +d15}:
      +sc = {Scalar.Scalar256{d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15} : Scalar.Scalar256}
      +c0  = U32.is_lt(d0,  65536)
      +c1  = U32.is_lt(d1,  65536)
      +c2  = U32.is_lt(d2,  65536)
      +c3  = U32.is_lt(d3,  65536)
      +c4  = U32.is_lt(d4,  65536)
      +c5  = U32.is_lt(d5,  65536)
      +c6  = U32.is_lt(d6,  65536)
      +c7  = U32.is_lt(d7,  65536)
      +c8  = U32.is_lt(d8,  65536)
      +c9  = U32.is_lt(d9,  65536)
      +c10 = U32.is_lt(d10, 65536)
      +c11 = U32.is_lt(d11, 65536)
      +c12 = U32.is_lt(d12, 65536)
      +c13 = U32.is_lt(d13, 65536)
      +c14 = U32.is_lt(d14, 65536)
      +c15 = U32.is_lt(d15, 65536)
      +p1  = (c0  && c1)
      +p2  = (p1  && c2)
      +p3  = (p2  && c3)
      +p4  = (p3  && c4)
      +p5  = (p4  && c5)
      +p6  = (p5  && c6)
      +p7  = (p6  && c7)
      +p8  = (p7  && c8)
      +p9  = (p8  && c9)
      +p10 = (p9  && c10)
      +p11 = (p10 && c11)
      +p12 = (p11 && c12)
      +p13 = (p12 && c13)
      +p14 = (p13 && c14)
      +p15 = (p14 && c15)
      +hlt_sc = WP.bool_and_right(p15, Scalar.lt256s(sc, Scalar.n256()), hwf)
      +r15    = WP.bool_and_left(p15, Scalar.lt256s(sc, Scalar.n256()), hwf)
      +h15    = WP.bool_and_right(p14, c15, r15)
      +r14    = WP.bool_and_left(p14, c15, r15)
      +h14    = WP.bool_and_right(p13, c14, r14)
      +r13    = WP.bool_and_left(p13, c14, r14)
      +h13    = WP.bool_and_right(p12, c13, r13)
      +r12    = WP.bool_and_left(p12, c13, r13)
      +h12    = WP.bool_and_right(p11, c12, r12)
      +r11    = WP.bool_and_left(p11, c12, r12)
      +h11    = WP.bool_and_right(p10, c11, r11)
      +r10    = WP.bool_and_left(p10, c11, r11)
      +h10    = WP.bool_and_right(p9,  c10, r10)
      +r9     = WP.bool_and_left(p9,  c10, r10)
      +h9     = WP.bool_and_right(p8,  c9,  r9)
      +r8     = WP.bool_and_left(p8,  c9,  r9)
      +h8     = WP.bool_and_right(p7,  c8,  r8)
      +r7     = WP.bool_and_left(p7,  c8,  r8)
      +h7     = WP.bool_and_right(p6,  c7,  r7)
      +r6     = WP.bool_and_left(p6,  c7,  r7)
      +h6     = WP.bool_and_right(p5,  c6,  r6)
      +r5     = WP.bool_and_left(p5,  c6,  r6)
      +h5     = WP.bool_and_right(p4,  c5,  r5)
      +r4     = WP.bool_and_left(p4,  c5,  r5)
      +h4     = WP.bool_and_right(p3,  c4,  r4)
      +r3     = WP.bool_and_left(p3,  c4,  r4)
      +h3     = WP.bool_and_right(p2,  c3,  r3)
      +r2     = WP.bool_and_left(p2,  c3,  r3)
      +h2     = WP.bool_and_right(p1,  c2,  r2)
      +r1     = WP.bool_and_left(p1,  c2,  r2)
      +h1     = WP.bool_and_right(c0,  c1,  r1)
      +h0     = WP.bool_and_left(c0,  c1,  r1)
      +e0  = WP.u32_lt_65536_eq_zext16(d0,  h0)
      +e1  = WP.u32_lt_65536_eq_zext16(d1,  h1)
      +e2  = WP.u32_lt_65536_eq_zext16(d2,  h2)
      +e3  = WP.u32_lt_65536_eq_zext16(d3,  h3)
      +e4  = WP.u32_lt_65536_eq_zext16(d4,  h4)
      +e5  = WP.u32_lt_65536_eq_zext16(d5,  h5)
      +e6  = WP.u32_lt_65536_eq_zext16(d6,  h6)
      +e7  = WP.u32_lt_65536_eq_zext16(d7,  h7)
      +e8  = WP.u32_lt_65536_eq_zext16(d8,  h8)
      +e9  = WP.u32_lt_65536_eq_zext16(d9,  h9)
      +e10 = WP.u32_lt_65536_eq_zext16(d10, h10)
      +e11 = WP.u32_lt_65536_eq_zext16(d11, h11)
      +e12 = WP.u32_lt_65536_eq_zext16(d12, h12)
      +e13 = WP.u32_lt_65536_eq_zext16(d13, h13)
      +e14 = WP.u32_lt_65536_eq_zext16(d14, h14)
      +e15 = WP.u32_lt_65536_eq_zext16(d15, h15)
      +heq_s = scalar256_cong16(d0, w16_to_u32(u32_lo16(d0)), d1, w16_to_u32(u32_lo16(d1)),
        d2, w16_to_u32(u32_lo16(d2)), d3, w16_to_u32(u32_lo16(d3)),
        d4, w16_to_u32(u32_lo16(d4)), d5, w16_to_u32(u32_lo16(d5)),
        d6, w16_to_u32(u32_lo16(d6)), d7, w16_to_u32(u32_lo16(d7)),
        d8, w16_to_u32(u32_lo16(d8)), d9, w16_to_u32(u32_lo16(d9)),
        d10, w16_to_u32(u32_lo16(d10)), d11, w16_to_u32(u32_lo16(d11)),
        d12, w16_to_u32(u32_lo16(d12)), d13, w16_to_u32(u32_lo16(d13)),
        d14, w16_to_u32(u32_lo16(d14)), d15, w16_to_u32(u32_lo16(d15)),
        e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15)
      +hlt_w = Equal.trans(Bool, WP.word_lt(256n, scalar16_val256(scalar_to_lv16(sc)), n_val256()),
        Scalar.lt256s(lv16_to_scalar(scalar_to_lv16(sc)), Scalar.n256()), True{},
        Equal.sym(Bool, Scalar.lt256s(lv16_to_scalar(scalar_to_lv16(sc)), Scalar.n256()),
          WP.word_lt(256n, scalar16_val256(scalar_to_lv16(sc)), n_val256()),
          lt256s_eq_word_lt(scalar_to_lv16(sc), n_lv16())),
        Equal.trans(Bool, Scalar.lt256s(lv16_to_scalar(scalar_to_lv16(sc)), Scalar.n256()),
          Scalar.lt256s(sc, Scalar.n256()), True{},
          Equal.cong(Scalar.Scalar256, Bool, x => Scalar.lt256s(x, Scalar.n256()),
            lv16_to_scalar(scalar_to_lv16(sc)), sc, Equal.sym(Scalar.Scalar256, sc, lv16_to_scalar(scalar_to_lv16(sc)), heq_s)),
          hlt_sc))
      (heq_s, hlt_w)

# --- Main Stage 5A theorem: cond_sub_n_correct ---

def pack_padded_lt_n_imp_hi_zero.go(ord: Cmp, +lo: LimbVec(16n), +hi: Word(16n),
  eord: {Word.cmp(16n, hi, Word.zero(16n)) == ord : Cmp},
  hlt: {WP.cmp_is_lt(WP.cmp_lex(ord, Word.cmp(256n, pack_limbs(16n, lo), n_val256()))) == True{} : Bool}) ->
  {hi == Word.zero(16n) : Word(16n)}:
  match ord:
    case EQ{}: WP.word_cmp_eq_eq(16n, hi, Word.zero(16n), eord)
    case LT{}:
      WP.absurd_false_eq_true({hi == Word.zero(16n) : Word(16n)},
        Equal.trans(Bool, False{}, WP.word_le(16n, Word.zero(16n), hi), True{},
          Equal.sym(Bool, WP.word_le(16n, Word.zero(16n), hi), False{},
            Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(16n, Word.zero(16n), hi), GT{},
              Equal.trans(Cmp, Word.cmp(16n, Word.zero(16n), hi), WP.flip_cmp(Word.cmp(16n, hi, Word.zero(16n))), GT{},
                WP.word_cmp_antisym(16n, Word.zero(16n), hi),
                Equal.cong(Cmp, Cmp, WP.flip_cmp, Word.cmp(16n, hi, Word.zero(16n)), LT{}, eord)))),
          WP.word_zero_le(16n, hi)))
    case GT{}: WP.absurd_false_eq_true({hi == Word.zero(16n) : Word(16n)}, hlt)

def pack_padded_lt_n_imp_hi_zero(+lo: LimbVec(16n), +hi: Word(16n),
  +hlt: {WP.word_lt(272n, pack_padded(16n, lo, hi), n_val272()) == True{} : Bool}) ->
  ({hi == Word.zero(16n) : Word(16n)} & {WP.word_lt(256n, pack_limbs(16n, lo), n_val256()) == True{} : Bool}):
  +hlex = Equal.trans(Bool,
    WP.cmp_is_lt(WP.cmp_lex(Word.cmp(16n, hi, Word.zero(16n)), Word.cmp(256n, pack_limbs(16n, lo), n_val256()))),
    WP.word_lt(272n, pack_padded(16n, lo, hi), n_val272()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt,
      WP.cmp_lex(Word.cmp(16n, hi, Word.zero(16n)), Word.cmp(256n, pack_limbs(16n, lo), n_val256())),
      Word.cmp(272n, pack_padded(16n, lo, hi), n_val272()),
      Equal.sym(Cmp, Word.cmp(272n, pack_padded(16n, lo, hi), n_val272()),
        WP.cmp_lex(Word.cmp(16n, hi, Word.zero(16n)), Word.cmp(256n, pack_limbs(16n, lo), n_val256())),
        pack_padded_cmp_hi(16n, lo, hi, n_lv16(), Word.zero(16n)))), hlt)
  +hhi = pack_padded_lt_n_imp_hi_zero.go(Word.cmp(16n, hi, Word.zero(16n)), lo, hi, {==}, hlex)
  +h0 = Equal.trans(Bool, WP.word_lt(272n, pack_padded(16n, lo, Word.zero(16n)), n_val272()),
    WP.word_lt(272n, pack_padded(16n, lo, hi), n_val272()), True{},
    Equal.cong(Word(16n), Bool, z => WP.word_lt(272n, pack_padded(16n, lo, z), n_val272()),
      Word.zero(16n), hi, Equal.sym(Word(16n), hi, Word.zero(16n), hhi)), hlt)
  +hlo = Equal.trans(Bool, WP.word_lt(256n, pack_limbs(16n, lo), n_val256()),
    WP.word_lt(272n, pack_padded(16n, lo, Word.zero(16n)), n_val272()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt,
      Word.cmp(256n, pack_limbs(16n, lo), n_val256()),
      Word.cmp(272n, pack_padded(16n, lo, Word.zero(16n)), n_val272()),
      Equal.sym(Cmp, Word.cmp(272n, pack_padded(16n, lo, Word.zero(16n)), n_val272()),
        Word.cmp(256n, pack_limbs(16n, lo), n_val256()), pack_padded_cmp_snoc_zero(16n, lo, n_lv16()))), h0)
  (hhi, hlo)

def word_add_carry_true_imp_sum_lt(+n: Nat, +a: Word(n), +b: Word(n),
  +hc: {WP.word_add_carry(n, a, b) == True{} : Bool}) ->
  {WP.word_lt(n, Word.add(n, a, b), b) == True{} : Bool}:
  +a1 = WP.word_zext(n, 1n, a)
  +b1 = WP.word_zext(n, 1n, b)
  +sum_cat = Equal.trans(Word(Nat.add(n, 1n)),
    Word.add(Nat.add(n, 1n), a1, b1),
    WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, WP.word_add_carry(n, a, b))),
    WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)),
    WP.word_adc_cat(n, 1n, a, Word.zero(1n), b, Word.zero(1n), False{}),
    Equal.cong(Bool, Word(Nat.add(n, 1n)), cb => WP.word_cat(n, 1n, Word.add(n, a, b), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, cb)),
      WP.word_add_carry(n, a, b), True{}, hc))
  +h2n_cat = Equal.sym(Word(Nat.add(n, 1n)),
    Word.add(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1),
    WP.word_cat(n, 1n, b, WP.word_one(1n)),
    Equal.trans(Word(Nat.add(n, 1n)),
      Word.add(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1),
      WP.word_cat(n, 1n, Word.add(n, Word.zero(n), b), Word.adc(1n, WP.word_one(1n), Word.zero(1n), False{}, WP.word_adc_carry(n, Word.zero(n), b, False{}))),
      WP.word_cat(n, 1n, b, WP.word_one(1n)),
      WP.word_adc_cat(n, 1n, Word.zero(n), WP.word_one(1n), b, Word.zero(1n), False{}),
      Equal.trans(Word(Nat.add(n, 1n)),
        WP.word_cat(n, 1n, Word.add(n, Word.zero(n), b), Word.adc(1n, WP.word_one(1n), Word.zero(1n), False{}, WP.word_adc_carry(n, Word.zero(n), b, False{}))),
        WP.word_cat(n, 1n, b, Word.adc(1n, WP.word_one(1n), Word.zero(1n), False{}, WP.word_adc_carry(n, Word.zero(n), b, False{}))),
        WP.word_cat(n, 1n, b, WP.word_one(1n)),
        Equal.cong(Word(n), Word(Nat.add(n, 1n)), w => WP.word_cat(n, 1n, w, Word.adc(1n, WP.word_one(1n), Word.zero(1n), False{}, WP.word_adc_carry(n, Word.zero(n), b, False{}))),
          Word.add(n, Word.zero(n), b), b, WP.word_add_zero_l(n, b)),
        Equal.cong(Bool, Word(Nat.add(n, 1n)), cb => WP.word_cat(n, 1n, b, Word.adc(1n, WP.word_one(1n), Word.zero(1n), False{}, cb)),
          WP.word_adc_carry(n, Word.zero(n), b, False{}), False{}, WP.word_adc_carry_zero_l(n, b)))))
  +ha_lt_2n = Equal.cong(Cmp, Bool, WP.cmp_is_lt,
    Word.cmp(Nat.add(n, 1n), a1, WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n))), LT{},
    WP.word_cmp_cat(n, 1n, a, Word.zero(1n), Word.zero(n), WP.word_one(1n)))
  +hnc_2n_b = Equal.trans(Bool,
    WP.word_add_carry(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1),
    WP.word_adc_carry(1n, WP.word_one(1n), Word.zero(1n), WP.word_adc_carry(n, Word.zero(n), b, False{})), False{},
    WP.word_adc_carry_cat(n, 1n, Word.zero(n), WP.word_one(1n), b, Word.zero(1n), False{}),
    Equal.cong(Bool, Bool, cb => WP.word_adc_carry(1n, WP.word_one(1n), Word.zero(1n), cb),
      WP.word_adc_carry(n, Word.zero(n), b, False{}), False{}, WP.word_adc_carry_zero_l(n, b)))
  +hlt1 = WP.word_add_lt_mono_l(Nat.add(n, 1n), a1, WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1, ha_lt_2n, hnc_2n_b)
  +hlt_cat = Equal.trans(Bool,
    WP.word_lt(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), WP.word_cat(n, 1n, b, WP.word_one(1n))),
    WP.word_lt(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), a1, b1), Word.add(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1)),
    True{},
    Equal.trans(Bool,
      WP.word_lt(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), WP.word_cat(n, 1n, b, WP.word_one(1n))),
      WP.word_lt(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), a1, b1), WP.word_cat(n, 1n, b, WP.word_one(1n))),
      WP.word_lt(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), a1, b1), Word.add(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1)),
      Equal.cong(Word(Nat.add(n, 1n)), Bool, x => WP.word_lt(Nat.add(n, 1n), x, WP.word_cat(n, 1n, b, WP.word_one(1n))),
        WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), Word.add(Nat.add(n, 1n), a1, b1),
        Equal.sym(Word(Nat.add(n, 1n)), Word.add(Nat.add(n, 1n), a1, b1), WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), sum_cat)),
      Equal.cong(Word(Nat.add(n, 1n)), Bool, y => WP.word_lt(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), a1, b1), y),
        WP.word_cat(n, 1n, b, WP.word_one(1n)), Word.add(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.zero(n), WP.word_one(1n)), b1),
        h2n_cat)), hlt1)
  Equal.trans(Bool, WP.word_lt(n, Word.add(n, a, b), b),
    WP.word_lt(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), WP.word_cat(n, 1n, b, WP.word_one(1n))),
    True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt,
      Word.cmp(n, Word.add(n, a, b), b),
      Word.cmp(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), WP.word_cat(n, 1n, b, WP.word_one(1n))),
      Equal.sym(Cmp, Word.cmp(Nat.add(n, 1n), WP.word_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n)), WP.word_cat(n, 1n, b, WP.word_one(1n))),
        Word.cmp(n, Word.add(n, a, b), b), WP.word_cmp_cat(n, 1n, Word.add(n, a, b), WP.word_one(1n), b, WP.word_one(1n)))), hlt_cat)

def word_add_carry_false_of_sum_ge.go(c: Bool, +n: Nat, +a: Word(n), +b: Word(n),
  ec: {WP.word_add_carry(n, a, b) == c : Bool},
  +hge: {WP.word_le(n, b, Word.add(n, a, b)) == True{} : Bool}) ->
  {WP.word_add_carry(n, a, b) == False{} : Bool}:
  match c:
    case False{}: ec
    case True{}:
      +hlt = word_add_carry_true_imp_sum_lt(n, a, b, ec)
      +hloop = WP.word_le_lt_trans(n, b, Word.add(n, a, b), b, hge, hlt)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(n, b, b), True{},
        Equal.sym(Bool, WP.word_lt(n, b, b), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(n, b, b), EQ{}, WP.word_cmp_refl(n, b))), hloop)
      WP.absurd_false_eq_true({WP.word_add_carry(n, a, b) == False{} : Bool}, hbad)

def word_add_carry_false_of_sum_ge(+n: Nat, +a: Word(n), +b: Word(n),
  +hge: {WP.word_le(n, b, Word.add(n, a, b)) == True{} : Bool}) ->
  {WP.word_add_carry(n, a, b) == False{} : Bool}:
  word_add_carry_false_of_sum_ge.go(WP.word_add_carry(n, a, b), n, a, b, {==}, hge)

def word_sub_add_no_carry(+n: Nat, +v: Word(n), +m: Word(n),
  +hge: {WP.word_le(n, m, v) == True{} : Bool}) ->
  {WP.word_add_carry(n, Word.sub(n, v, m), m) == False{} : Bool}:
  word_add_carry_false_of_sum_ge(n, Word.sub(n, v, m), m,
    Equal.trans(Bool, WP.word_le(n, m, Word.add(n, Word.sub(n, v, m), m)), WP.word_le(n, m, v), True{},
      Equal.cong(Word(n), Bool, w => WP.word_le(n, m, w), Word.add(n, Word.sub(n, v, m), m), v, WP.word_sub_add_cancel(n, v, m)), hge))

def word_sub_lt_of_ge_and_lt_2n(+v: Word(272n),
  +hge: {WP.word_le(272n, n_val272(), v) == True{} : Bool},
  +hlt2: {WP.word_lt(272n, v, two_n_val272()) == True{} : Bool}) ->
  {WP.word_lt(272n, Word.sub(272n, v, n_val272()), n_val272()) == True{} : Bool}:
  +d = Word.sub(272n, v, n_val272())
  +hdn = WP.word_sub_add_cancel(272n, v, n_val272())
  +hnc_dn = word_sub_add_no_carry(272n, v, n_val272(), hge)
  +h2n = WP.word_shl_eq_add_self(272n, n_val272())
  +hlt_sum = Equal.trans(Bool,
    WP.word_lt(272n, Word.add(272n, d, n_val272()), Word.add(272n, n_val272(), n_val272())),
    WP.word_lt(272n, v, two_n_val272()), True{},
    Equal.trans(Bool,
      WP.word_lt(272n, Word.add(272n, d, n_val272()), Word.add(272n, n_val272(), n_val272())),
      WP.word_lt(272n, v, Word.add(272n, n_val272(), n_val272())),
      WP.word_lt(272n, v, two_n_val272()),
      Equal.cong(Word(272n), Bool, x => WP.word_lt(272n, x, Word.add(272n, n_val272(), n_val272())), Word.add(272n, d, n_val272()), v, hdn),
      Equal.cong(Word(272n), Bool, y => WP.word_lt(272n, v, y), Word.add(272n, n_val272(), n_val272()), two_n_val272(),
        Equal.sym(Word(272n), two_n_val272(), Word.add(272n, n_val272(), n_val272()), h2n))), hlt2)
  WP.word_add_cancel_lt_r(272n, d, n_val272(), n_val272(), hnc_dn, {==}, hlt_sum)

type CondSubProof<+r: Row16> is Type:
  CondSubOk{
    eq_emitted: {row_state_cond_sub_n(row16_to_state(r)) == lv16_to_scalar(cond_sub_res16(r)) : Scalar.Scalar256},
    well_formed: {Scalar.is_well_formed(row_state_cond_sub_n(row16_to_state(r))) == True{} : Bool},
    lt_n: {WP.word_lt(256n, scalar16_val256(cond_sub_res16(r)), n_val256()) == True{} : Bool},
    eq_272: {row16_val272(r) == Word.add(272n, pack_padded(16n, cond_sub_res16(r), Word.zero(16n)), cond_sub_n_term(r)) : Word(272n)}
  }

def word_not_le_imp_lt.go(ord: Cmp, +n: Nat, +a: Word(n), +b: Word(n),
  eord: {Word.cmp(n, b, a) == ord : Cmp},
  hnot: {WP.cmp_is_le(ord) == False{} : Bool}) ->
  {WP.word_lt(n, a, b) == True{} : Bool}:
  match ord:
    case LT{}: WP.absurd_false_eq_true({WP.word_lt(n, a, b) == True{} : Bool}, Equal.sym(Bool, True{}, False{}, hnot))
    case EQ{}: WP.absurd_false_eq_true({WP.word_lt(n, a, b) == True{} : Bool}, Equal.sym(Bool, True{}, False{}, hnot))
    case GT{}:
      Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(n, a, b), LT{},
        Equal.trans(Cmp, Word.cmp(n, a, b), WP.flip_cmp(Word.cmp(n, b, a)), LT{},
          WP.word_cmp_antisym(n, a, b), Equal.cong(Cmp, Cmp, WP.flip_cmp, Word.cmp(n, b, a), GT{}, eord)))

def cond_sub_n_correct.branch_true(+lo: LimbVec(16n), +hi: Word(16n), +r17: LimbVec(17n), +b_sub: Bool,
  +hb_eq: {b_sub == False{} : Bool},
  +hr17_snoc: {pack_padded(16n, lv17_take16(r17), lv17_last(r17)) == Word.sub(272n, pack_padded(16n, lo, hi), n_val272()) : Word(272n)},
  pair: ({lv17_last(r17) == Word.zero(16n) : Word(16n)} & {WP.word_lt(256n, scalar16_val256(lv17_take16(r17)), n_val256()) == True{} : Bool})) ->
  ({WP.word_lt(256n, scalar16_val256(Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17))), n_val256()) == True{} : Bool} &
   {pack_padded(16n, lo, hi) == Word.add(272n, pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)), n_val272()) : Word(272n)}):
  match pair:
    case (+hlast0, +hlt_res):
      +hpick = Equal.cong(Bool, LimbVec(16n), b => Bool.pick(LimbVec(16n), b, lo, lv17_take16(r17)), b_sub, False{}, hb_eq)
      +hlt = Equal.trans(Bool, WP.word_lt(256n, scalar16_val256(Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17))), n_val256()),
        WP.word_lt(256n, scalar16_val256(lv17_take16(r17)), n_val256()), True{},
        Equal.cong(LimbVec(16n), Bool, v => WP.word_lt(256n, scalar16_val256(v), n_val256()),
          Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), lv17_take16(r17), hpick), hlt_res)
      +hpad_eq = Equal.trans(Word(272n), pack_padded(16n, lv17_take16(r17), Word.zero(16n)),
        pack_padded(16n, lv17_take16(r17), lv17_last(r17)), Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
        Equal.cong(Word(16n), Word(272n), z => pack_padded(16n, lv17_take16(r17), z),
          Word.zero(16n), lv17_last(r17), Equal.sym(Word(16n), lv17_last(r17), Word.zero(16n), hlast0)),
        hr17_snoc)
      +heq272 = Equal.trans(Word(272n), pack_padded(16n, lo, hi),
        Word.add(272n, Word.sub(272n, pack_padded(16n, lo, hi), n_val272()), n_val272()),
        Word.add(272n, pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)), n_val272()),
        Equal.sym(Word(272n), Word.add(272n, Word.sub(272n, pack_padded(16n, lo, hi), n_val272()), n_val272()),
          pack_padded(16n, lo, hi), WP.word_sub_add_cancel(272n, pack_padded(16n, lo, hi), n_val272())),
        Equal.cong(Word(272n), Word(272n), w => Word.add(272n, w, n_val272()),
          Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
          pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)),
          Equal.trans(Word(272n), Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
            pack_padded(16n, lv17_take16(r17), Word.zero(16n)),
            pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)),
            Equal.sym(Word(272n), pack_padded(16n, lv17_take16(r17), Word.zero(16n)),
              Word.sub(272n, pack_padded(16n, lo, hi), n_val272()), hpad_eq),
            Equal.cong(LimbVec(16n), Word(272n), v => pack_padded(16n, v, Word.zero(16n)),
              lv17_take16(r17), Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)),
              Equal.sym(LimbVec(16n), Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), lv17_take16(r17), hpick)))))
      (hlt, heq272)

def cond_sub_n_correct.branch_false(+lo: LimbVec(16n), +hi: Word(16n), +r17: LimbVec(17n), +b_sub: Bool,
  +hb_eq: {b_sub == True{} : Bool},
  pair: ({hi == Word.zero(16n) : Word(16n)} & {WP.word_lt(256n, scalar16_val256(lo), n_val256()) == True{} : Bool})) ->
  ({WP.word_lt(256n, scalar16_val256(Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17))), n_val256()) == True{} : Bool} &
   {pack_padded(16n, lo, hi) == Word.add(272n, pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)), Word.zero(272n)) : Word(272n)}):
  match pair:
    case (+hhi0, +hlt_lo):
      +hpick = Equal.cong(Bool, LimbVec(16n), b => Bool.pick(LimbVec(16n), b, lo, lv17_take16(r17)), b_sub, True{}, hb_eq)
      +hlt = Equal.trans(Bool, WP.word_lt(256n, scalar16_val256(Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17))), n_val256()),
        WP.word_lt(256n, scalar16_val256(lo), n_val256()), True{},
        Equal.cong(LimbVec(16n), Bool, v => WP.word_lt(256n, scalar16_val256(v), n_val256()),
          Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), lo, hpick), hlt_lo)
      +heq272 = Equal.trans(Word(272n), pack_padded(16n, lo, hi),
        pack_padded(16n, lo, Word.zero(16n)),
        Word.add(272n, pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)), Word.zero(272n)),
        Equal.cong(Word(16n), Word(272n), z => pack_padded(16n, lo, z), hi, Word.zero(16n), hhi0),
        Equal.trans(Word(272n), pack_padded(16n, lo, Word.zero(16n)),
          Word.add(272n, pack_padded(16n, lo, Word.zero(16n)), Word.zero(272n)),
          Word.add(272n, pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)), Word.zero(272n)),
          Equal.sym(Word(272n), Word.add(272n, pack_padded(16n, lo, Word.zero(16n)), Word.zero(272n)),
            pack_padded(16n, lo, Word.zero(16n)), WP.word_add_zero_r(272n, pack_padded(16n, lo, Word.zero(16n)))),
          Equal.cong(LimbVec(16n), Word(272n), v => Word.add(272n, pack_padded(16n, v, Word.zero(16n)), Word.zero(272n)),
            lo, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)),
            Equal.sym(LimbVec(16n), Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), lo, hpick))))
      (hlt, heq272)

def cond_sub_n_correct.branch(ge: Bool, +lo: LimbVec(16n), +hi: Word(16n),
  +r17: LimbVec(17n), +b_sub: Bool,
  +ege: {WP.word_le(272n, n_val272(), pack_padded(16n, lo, hi)) == ge : Bool},
  +hb_eq: {b_sub == Bool.not(ge) : Bool},
  +hr17_pack: {pack_limbs(17n, r17) == Word.sub(272n, pack_padded(16n, lo, hi), n_val272()) : Word(272n)},
  +hlt2: {WP.word_lt(272n, pack_padded(16n, lo, hi), two_n_val272()) == True{} : Bool}) ->
  ({WP.word_lt(256n, scalar16_val256(Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17))), n_val256()) == True{} : Bool} &
   {pack_padded(16n, lo, hi) == Word.add(272n, pack_padded(16n, Bool.pick(LimbVec(16n), b_sub, lo, lv17_take16(r17)), Word.zero(16n)),
     Bool.pick(Word(272n), ge, n_val272(), Word.zero(272n))) : Word(272n)}):
  match ge:
    case True{}:
      +hsub_lt = word_sub_lt_of_ge_and_lt_2n(pack_padded(16n, lo, hi), ege, hlt2)
      +hr17_snoc = Equal.trans(Word(272n), pack_padded(16n, lv17_take16(r17), lv17_last(r17)),
        pack_limbs(17n, r17), Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
        Equal.cong(LimbVec(17n), Word(272n), v => pack_limbs(17n, v), lv_snoc(16n, lv17_take16(r17), lv17_last(r17)), r17, lv17_eq_snoc(r17)),
        hr17_pack)
      +hpad_lt = Equal.trans(Bool, WP.word_lt(272n, pack_padded(16n, lv17_take16(r17), lv17_last(r17)), n_val272()),
        WP.word_lt(272n, Word.sub(272n, pack_padded(16n, lo, hi), n_val272()), n_val272()), True{},
        Equal.cong(Word(272n), Bool, w => WP.word_lt(272n, w, n_val272()),
          pack_padded(16n, lv17_take16(r17), lv17_last(r17)), Word.sub(272n, pack_padded(16n, lo, hi), n_val272()), hr17_snoc), hsub_lt)
      hpair = pack_padded_lt_n_imp_hi_zero(lv17_take16(r17), lv17_last(r17), hpad_lt)
      cond_sub_n_correct.branch_true(lo, hi, r17, b_sub, hb_eq, hr17_snoc, hpair)
    case False{}:
      +hlt_n = word_not_le_imp_lt.go(Word.cmp(272n, n_val272(), pack_padded(16n, lo, hi)), 272n, pack_padded(16n, lo, hi), n_val272(), {==}, ege)
      hpair = pack_padded_lt_n_imp_hi_zero(lo, hi, hlt_n)
      cond_sub_n_correct.branch_false(lo, hi, r17, b_sub, hb_eq, hpair)

def cond_sub_n_correct.finish(+lo: LimbVec(16n), +hi: Word(16n),
  res_pair: ({WP.word_lt(256n, scalar16_val256(cond_sub_res16(Row16{lo, hi})), n_val256()) == True{} : Bool} &
             {pack_padded(16n, lo, hi) == Word.add(272n, pack_padded(16n, cond_sub_res16(Row16{lo, hi}), Word.zero(16n)), cond_sub_n_term(Row16{lo, hi})) : Word(272n)})) ->
  CondSubProof<Row16{lo, hi}>:
  match res_pair:
    case (+hlt, +heq272):
      +heq_em = cond_sub_n_eq_res16(Row16{lo, hi})
      +hwf = Equal.trans(Bool,
        Scalar.is_well_formed(row_state_cond_sub_n(row16_to_state(Row16{lo, hi}))),
        Scalar.is_well_formed(lv16_to_scalar(cond_sub_res16(Row16{lo, hi}))), True{},
        Equal.cong(Scalar.Scalar256, Bool, x => Scalar.is_well_formed(x),
          row_state_cond_sub_n(row16_to_state(Row16{lo, hi})),
          lv16_to_scalar(cond_sub_res16(Row16{lo, hi})), heq_em),
        is_well_formed_of_lv16_lt_n(cond_sub_res16(Row16{lo, hi}), hlt))
      CondSubOk{heq_em, hwf, hlt, heq272}

def cmp_not_is_lt_eq_is_le_flip(c: Cmp) -> {Bool.not(WP.cmp_is_lt(c)) == WP.cmp_is_le(WP.flip_cmp(c)) : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def not_word_lt_eq_word_le(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Bool.not(WP.word_lt(n, a, b)) == WP.word_le(n, b, a) : Bool}:
  Equal.trans(Bool,
    Bool.not(WP.word_lt(n, a, b)),
    WP.cmp_is_le(WP.flip_cmp(Word.cmp(n, a, b))),
    WP.word_le(n, b, a),
    cmp_not_is_lt_eq_is_le_flip(Word.cmp(n, a, b)),
    Equal.cong(Cmp, Bool, WP.cmp_is_le,
      WP.flip_cmp(Word.cmp(n, a, b)), Word.cmp(n, b, a),
      Equal.sym(Cmp, Word.cmp(n, b, a), WP.flip_cmp(Word.cmp(n, a, b)), WP.word_cmp_antisym(n, b, a))))

def cond_sub_n_correct.unpack(+lo: LimbVec(16n), +hi: Word(16n),
  +hlt2: {WP.word_lt(272n, pack_padded(16n, lo, hi), two_n_val272()) == True{} : Bool},
  pack_pair: ({pack_limbs(17n, sub_w16_out_vec(17n, sub_w16_step(17n, lv_snoc(16n, lo, hi), lv_snoc(16n, n_lv16(), Word.zero(16n)), False{}))) ==
               Word.adc(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), False{}, True{}) : Word(272n)} &
              {sub_w16_out_borrow(17n, sub_w16_step(17n, lv_snoc(16n, lo, hi), lv_snoc(16n, n_lv16(), Word.zero(16n)), False{})) ==
               Bool.not(WP.word_adc_carry(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), True{})) : Bool})) ->
  CondSubProof<Row16{lo, hi}>:
  match pack_pair:
    case (+hv, +hb):
      +s = sub_w16_step(17n, lv_snoc(16n, lo, hi), lv_snoc(16n, n_lv16(), Word.zero(16n)), False{})
      +r17 = sub_w16_out_vec(17n, s)
      +b_sub = sub_w16_out_borrow(17n, s)
      +hr17_sub = Equal.trans(Word(272n), pack_limbs(17n, r17),
        Word.adc(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), False{}, True{}),
        Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
        hv,
        Equal.trans(Word(272n),
          Word.adc(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), False{}, True{}),
          Word.inc(272n, Word.add(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()))),
          Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
          WP.word_adc_true_eq_inc(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272())),
          Equal.sym(Word(272n), Word.sub(272n, pack_padded(16n, lo, hi), n_val272()),
            Word.inc(272n, Word.add(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()))),
            WP.word_sub_eq_inc_add_not(272n, pack_padded(16n, lo, hi), n_val272()))))
      +hb_ge = Equal.trans(Bool, b_sub,
        Bool.not(WP.word_adc_carry(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), True{})),
        Bool.not(WP.word_le(272n, n_val272(), pack_padded(16n, lo, hi))),
        hb,
        Equal.cong(Bool, Bool, Bool.not,
          WP.word_adc_carry(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), True{}),
          WP.word_le(272n, n_val272(), pack_padded(16n, lo, hi)),
          Equal.trans(Bool,
            WP.word_adc_carry(272n, pack_padded(16n, lo, hi), WP.word_not(272n, n_val272()), True{}),
            Bool.not(WP.word_lt(272n, pack_padded(16n, lo, hi), n_val272())),
            WP.word_le(272n, n_val272(), pack_padded(16n, lo, hi)),
            WP.word_sub_carry_eq_ge(272n, pack_padded(16n, lo, hi), n_val272()),
            not_word_lt_eq_word_le(272n, pack_padded(16n, lo, hi), n_val272()))))
      cond_sub_n_correct.finish(lo, hi, cond_sub_n_correct.branch(WP.word_le(272n, n_val272(), pack_padded(16n, lo, hi)),
        lo, hi, r17, b_sub, {==}, hb_ge, hr17_sub, hlt2))

def cond_sub_n_correct(+r: Row16, +hlt2: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool}) ->
  CondSubProof<r>:
  match r:
    case Row16{+lo, +hi}:
      cond_sub_n_correct.unpack(lo, hi, hlt2,
        sub_w16_step_pack(17n, lv_snoc(16n, lo, hi), lv_snoc(16n, n_lv16(), Word.zero(16n)), False{}))


# --- Stage 5B: 16-Row CIOS Composition (polymorphic pad, Word(544n) & Word(800n)) ---

def word_zext_cat16(+m: Nat, +r: Nat, +d: Word(16n), +t: Word(m)) ->
  {WP.word_zext(Nat.add(16n, m), r, WP.word_cat(16n, m, d, t)) ==
    WP.word_cat(16n, Nat.add(m, r), d, WP.word_zext(m, r, t)) : Word(Nat.add(16n, Nat.add(m, r)))}:
  match d:
    case WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7,
         WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def word_zext_16_assoc(+m: Nat, +r: Nat, +d: Word(16n)) ->
  {WP.word_zext(Nat.add(16n, m), r, WP.word_zext(16n, m, d)) ==
    WP.word_zext(16n, Nat.add(m, r), d) : Word(Nat.add(16n, Nat.add(m, r)))}:
  Equal.trans(Word(Nat.add(16n, Nat.add(m, r))),
    WP.word_zext(Nat.add(16n, m), r, WP.word_cat(16n, m, d, Word.zero(m))),
    WP.word_cat(16n, Nat.add(m, r), d, WP.word_zext(m, r, Word.zero(m))),
    WP.word_cat(16n, Nat.add(m, r), d, Word.zero(Nat.add(m, r))),
    word_zext_cat16(m, r, d, Word.zero(m)),
    Equal.cong(Word(Nat.add(m, r)), Word(Nat.add(16n, Nat.add(m, r))),
      w => WP.word_cat(16n, Nat.add(m, r), d, w),
      WP.word_zext(m, r, Word.zero(m)), Word.zero(Nat.add(m, r)), WP.word_zext_zero(m, r)))

def word_zext_cat16_chain(+km: Nat, +r: Nat, +d: Word(16n), +t1: Word(km), +t2: Word(Nat.add(km, r)),
  +e_mid: {WP.word_zext(km, r, t1) == t2 : Word(Nat.add(km, r))}) ->
  {WP.word_zext(Nat.add(16n, km), r, WP.word_cat(16n, km, d, t1)) ==
    WP.word_cat(16n, Nat.add(km, r), d, t2) : Word(Nat.add(16n, Nat.add(km, r)))}:
  Equal.trans(Word(Nat.add(16n, Nat.add(km, r))),
    WP.word_zext(Nat.add(16n, km), r, WP.word_cat(16n, km, d, t1)),
    WP.word_cat(16n, Nat.add(km, r), d, WP.word_zext(km, r, t1)),
    WP.word_cat(16n, Nat.add(km, r), d, t2),
    word_zext_cat16(km, r, d, t1),
    Equal.cong(Word(Nat.add(km, r)), Word(Nat.add(16n, Nat.add(km, r))),
      w => WP.word_cat(16n, Nat.add(km, r), d, w), WP.word_zext(km, r, t1), t2, e_mid))

def word_zext_lv1(+m: Nat, +r: Nat, +v: LimbVec(1n)) ->
  {WP.word_zext(Nat.add(16n, m), r, WP.word_zext(16n, m, pack_limbs(1n, v))) ==
    WP.word_zext(16n, Nat.add(m, r), pack_limbs(1n, v)) : Word(Nat.add(16n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, LVNil{}}:
      +w_in = WP.word_cat(16n, 0n, d, WNil{})
      Equal.trans(Word(Nat.add(16n, Nat.add(m, r))),
        WP.word_zext(Nat.add(16n, m), r, WP.word_zext(16n, m, w_in)),
        WP.word_zext(Nat.add(16n, m), r, WP.word_cat(16n, m, d, Word.zero(m))),
        WP.word_zext(16n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(16n, m)), Word(Nat.add(16n, Nat.add(m, r))), z => WP.word_zext(Nat.add(16n, m), r, z),
          WP.word_zext(16n, m, w_in), WP.word_cat(16n, m, d, Word.zero(m)), word_zext_cat16(0n, m, d, WNil{})),
        Equal.trans(Word(Nat.add(16n, Nat.add(m, r))),
          WP.word_zext(Nat.add(16n, m), r, WP.word_cat(16n, m, d, Word.zero(m))),
          WP.word_cat(16n, Nat.add(m, r), d, Word.zero(Nat.add(m, r))),
          WP.word_zext(16n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(m, r, d, Word.zero(m), Word.zero(Nat.add(m, r)), WP.word_zext_zero(m, r)),
          Equal.sym(Word(Nat.add(16n, Nat.add(m, r))), WP.word_zext(16n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(m, r), d, Word.zero(Nat.add(m, r))), word_zext_cat16(0n, Nat.add(m, r), d, WNil{}))))

def word_zext_lv2(+m: Nat, +r: Nat, +v: LimbVec(2n)) ->
  {WP.word_zext(Nat.add(32n, m), r, WP.word_zext(32n, m, pack_limbs(2n, v))) ==
    WP.word_zext(32n, Nat.add(m, r), pack_limbs(2n, v)) : Word(Nat.add(32n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 16n, d, pack_limbs(1n, t))
      Equal.trans(Word(Nat.add(32n, Nat.add(m, r))),
        WP.word_zext(Nat.add(32n, m), r, WP.word_zext(32n, m, w_in)),
        WP.word_zext(Nat.add(32n, m), r, WP.word_cat(16n, Nat.add(16n, m), d, WP.word_zext(16n, m, pack_limbs(1n, t)))),
        WP.word_zext(32n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(32n, m)), Word(Nat.add(32n, Nat.add(m, r))), z => WP.word_zext(Nat.add(32n, m), r, z),
          WP.word_zext(32n, m, w_in), WP.word_cat(16n, Nat.add(16n, m), d, WP.word_zext(16n, m, pack_limbs(1n, t))), word_zext_cat16(16n, m, d, pack_limbs(1n, t))),
        Equal.trans(Word(Nat.add(32n, Nat.add(m, r))),
          WP.word_zext(Nat.add(32n, m), r, WP.word_cat(16n, Nat.add(16n, m), d, WP.word_zext(16n, m, pack_limbs(1n, t)))),
          WP.word_cat(16n, Nat.add(16n, Nat.add(m, r)), d, WP.word_zext(16n, Nat.add(m, r), pack_limbs(1n, t))),
          WP.word_zext(32n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(16n, m), r, d, WP.word_zext(16n, m, pack_limbs(1n, t)), WP.word_zext(16n, Nat.add(m, r), pack_limbs(1n, t)), word_zext_lv1(m, r, t)),
          Equal.sym(Word(Nat.add(32n, Nat.add(m, r))), WP.word_zext(32n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(16n, Nat.add(m, r)), d, WP.word_zext(16n, Nat.add(m, r), pack_limbs(1n, t))), word_zext_cat16(16n, Nat.add(m, r), d, pack_limbs(1n, t)))))

def word_zext_lv3(+m: Nat, +r: Nat, +v: LimbVec(3n)) ->
  {WP.word_zext(Nat.add(48n, m), r, WP.word_zext(48n, m, pack_limbs(3n, v))) ==
    WP.word_zext(48n, Nat.add(m, r), pack_limbs(3n, v)) : Word(Nat.add(48n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 32n, d, pack_limbs(2n, t))
      Equal.trans(Word(Nat.add(48n, Nat.add(m, r))),
        WP.word_zext(Nat.add(48n, m), r, WP.word_zext(48n, m, w_in)),
        WP.word_zext(Nat.add(48n, m), r, WP.word_cat(16n, Nat.add(32n, m), d, WP.word_zext(32n, m, pack_limbs(2n, t)))),
        WP.word_zext(48n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(48n, m)), Word(Nat.add(48n, Nat.add(m, r))), z => WP.word_zext(Nat.add(48n, m), r, z),
          WP.word_zext(48n, m, w_in), WP.word_cat(16n, Nat.add(32n, m), d, WP.word_zext(32n, m, pack_limbs(2n, t))), word_zext_cat16(32n, m, d, pack_limbs(2n, t))),
        Equal.trans(Word(Nat.add(48n, Nat.add(m, r))),
          WP.word_zext(Nat.add(48n, m), r, WP.word_cat(16n, Nat.add(32n, m), d, WP.word_zext(32n, m, pack_limbs(2n, t)))),
          WP.word_cat(16n, Nat.add(32n, Nat.add(m, r)), d, WP.word_zext(32n, Nat.add(m, r), pack_limbs(2n, t))),
          WP.word_zext(48n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(32n, m), r, d, WP.word_zext(32n, m, pack_limbs(2n, t)), WP.word_zext(32n, Nat.add(m, r), pack_limbs(2n, t)), word_zext_lv2(m, r, t)),
          Equal.sym(Word(Nat.add(48n, Nat.add(m, r))), WP.word_zext(48n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(32n, Nat.add(m, r)), d, WP.word_zext(32n, Nat.add(m, r), pack_limbs(2n, t))), word_zext_cat16(32n, Nat.add(m, r), d, pack_limbs(2n, t)))))

def word_zext_lv4(+m: Nat, +r: Nat, +v: LimbVec(4n)) ->
  {WP.word_zext(Nat.add(64n, m), r, WP.word_zext(64n, m, pack_limbs(4n, v))) ==
    WP.word_zext(64n, Nat.add(m, r), pack_limbs(4n, v)) : Word(Nat.add(64n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 48n, d, pack_limbs(3n, t))
      Equal.trans(Word(Nat.add(64n, Nat.add(m, r))),
        WP.word_zext(Nat.add(64n, m), r, WP.word_zext(64n, m, w_in)),
        WP.word_zext(Nat.add(64n, m), r, WP.word_cat(16n, Nat.add(48n, m), d, WP.word_zext(48n, m, pack_limbs(3n, t)))),
        WP.word_zext(64n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(64n, m)), Word(Nat.add(64n, Nat.add(m, r))), z => WP.word_zext(Nat.add(64n, m), r, z),
          WP.word_zext(64n, m, w_in), WP.word_cat(16n, Nat.add(48n, m), d, WP.word_zext(48n, m, pack_limbs(3n, t))), word_zext_cat16(48n, m, d, pack_limbs(3n, t))),
        Equal.trans(Word(Nat.add(64n, Nat.add(m, r))),
          WP.word_zext(Nat.add(64n, m), r, WP.word_cat(16n, Nat.add(48n, m), d, WP.word_zext(48n, m, pack_limbs(3n, t)))),
          WP.word_cat(16n, Nat.add(48n, Nat.add(m, r)), d, WP.word_zext(48n, Nat.add(m, r), pack_limbs(3n, t))),
          WP.word_zext(64n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(48n, m), r, d, WP.word_zext(48n, m, pack_limbs(3n, t)), WP.word_zext(48n, Nat.add(m, r), pack_limbs(3n, t)), word_zext_lv3(m, r, t)),
          Equal.sym(Word(Nat.add(64n, Nat.add(m, r))), WP.word_zext(64n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(48n, Nat.add(m, r)), d, WP.word_zext(48n, Nat.add(m, r), pack_limbs(3n, t))), word_zext_cat16(48n, Nat.add(m, r), d, pack_limbs(3n, t)))))

def word_zext_lv5(+m: Nat, +r: Nat, +v: LimbVec(5n)) ->
  {WP.word_zext(Nat.add(80n, m), r, WP.word_zext(80n, m, pack_limbs(5n, v))) ==
    WP.word_zext(80n, Nat.add(m, r), pack_limbs(5n, v)) : Word(Nat.add(80n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 64n, d, pack_limbs(4n, t))
      Equal.trans(Word(Nat.add(80n, Nat.add(m, r))),
        WP.word_zext(Nat.add(80n, m), r, WP.word_zext(80n, m, w_in)),
        WP.word_zext(Nat.add(80n, m), r, WP.word_cat(16n, Nat.add(64n, m), d, WP.word_zext(64n, m, pack_limbs(4n, t)))),
        WP.word_zext(80n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(80n, m)), Word(Nat.add(80n, Nat.add(m, r))), z => WP.word_zext(Nat.add(80n, m), r, z),
          WP.word_zext(80n, m, w_in), WP.word_cat(16n, Nat.add(64n, m), d, WP.word_zext(64n, m, pack_limbs(4n, t))), word_zext_cat16(64n, m, d, pack_limbs(4n, t))),
        Equal.trans(Word(Nat.add(80n, Nat.add(m, r))),
          WP.word_zext(Nat.add(80n, m), r, WP.word_cat(16n, Nat.add(64n, m), d, WP.word_zext(64n, m, pack_limbs(4n, t)))),
          WP.word_cat(16n, Nat.add(64n, Nat.add(m, r)), d, WP.word_zext(64n, Nat.add(m, r), pack_limbs(4n, t))),
          WP.word_zext(80n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(64n, m), r, d, WP.word_zext(64n, m, pack_limbs(4n, t)), WP.word_zext(64n, Nat.add(m, r), pack_limbs(4n, t)), word_zext_lv4(m, r, t)),
          Equal.sym(Word(Nat.add(80n, Nat.add(m, r))), WP.word_zext(80n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(64n, Nat.add(m, r)), d, WP.word_zext(64n, Nat.add(m, r), pack_limbs(4n, t))), word_zext_cat16(64n, Nat.add(m, r), d, pack_limbs(4n, t)))))

def word_zext_lv6(+m: Nat, +r: Nat, +v: LimbVec(6n)) ->
  {WP.word_zext(Nat.add(96n, m), r, WP.word_zext(96n, m, pack_limbs(6n, v))) ==
    WP.word_zext(96n, Nat.add(m, r), pack_limbs(6n, v)) : Word(Nat.add(96n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 80n, d, pack_limbs(5n, t))
      Equal.trans(Word(Nat.add(96n, Nat.add(m, r))),
        WP.word_zext(Nat.add(96n, m), r, WP.word_zext(96n, m, w_in)),
        WP.word_zext(Nat.add(96n, m), r, WP.word_cat(16n, Nat.add(80n, m), d, WP.word_zext(80n, m, pack_limbs(5n, t)))),
        WP.word_zext(96n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(96n, m)), Word(Nat.add(96n, Nat.add(m, r))), z => WP.word_zext(Nat.add(96n, m), r, z),
          WP.word_zext(96n, m, w_in), WP.word_cat(16n, Nat.add(80n, m), d, WP.word_zext(80n, m, pack_limbs(5n, t))), word_zext_cat16(80n, m, d, pack_limbs(5n, t))),
        Equal.trans(Word(Nat.add(96n, Nat.add(m, r))),
          WP.word_zext(Nat.add(96n, m), r, WP.word_cat(16n, Nat.add(80n, m), d, WP.word_zext(80n, m, pack_limbs(5n, t)))),
          WP.word_cat(16n, Nat.add(80n, Nat.add(m, r)), d, WP.word_zext(80n, Nat.add(m, r), pack_limbs(5n, t))),
          WP.word_zext(96n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(80n, m), r, d, WP.word_zext(80n, m, pack_limbs(5n, t)), WP.word_zext(80n, Nat.add(m, r), pack_limbs(5n, t)), word_zext_lv5(m, r, t)),
          Equal.sym(Word(Nat.add(96n, Nat.add(m, r))), WP.word_zext(96n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(80n, Nat.add(m, r)), d, WP.word_zext(80n, Nat.add(m, r), pack_limbs(5n, t))), word_zext_cat16(80n, Nat.add(m, r), d, pack_limbs(5n, t)))))

def word_zext_lv7(+m: Nat, +r: Nat, +v: LimbVec(7n)) ->
  {WP.word_zext(Nat.add(112n, m), r, WP.word_zext(112n, m, pack_limbs(7n, v))) ==
    WP.word_zext(112n, Nat.add(m, r), pack_limbs(7n, v)) : Word(Nat.add(112n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 96n, d, pack_limbs(6n, t))
      Equal.trans(Word(Nat.add(112n, Nat.add(m, r))),
        WP.word_zext(Nat.add(112n, m), r, WP.word_zext(112n, m, w_in)),
        WP.word_zext(Nat.add(112n, m), r, WP.word_cat(16n, Nat.add(96n, m), d, WP.word_zext(96n, m, pack_limbs(6n, t)))),
        WP.word_zext(112n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(112n, m)), Word(Nat.add(112n, Nat.add(m, r))), z => WP.word_zext(Nat.add(112n, m), r, z),
          WP.word_zext(112n, m, w_in), WP.word_cat(16n, Nat.add(96n, m), d, WP.word_zext(96n, m, pack_limbs(6n, t))), word_zext_cat16(96n, m, d, pack_limbs(6n, t))),
        Equal.trans(Word(Nat.add(112n, Nat.add(m, r))),
          WP.word_zext(Nat.add(112n, m), r, WP.word_cat(16n, Nat.add(96n, m), d, WP.word_zext(96n, m, pack_limbs(6n, t)))),
          WP.word_cat(16n, Nat.add(96n, Nat.add(m, r)), d, WP.word_zext(96n, Nat.add(m, r), pack_limbs(6n, t))),
          WP.word_zext(112n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(96n, m), r, d, WP.word_zext(96n, m, pack_limbs(6n, t)), WP.word_zext(96n, Nat.add(m, r), pack_limbs(6n, t)), word_zext_lv6(m, r, t)),
          Equal.sym(Word(Nat.add(112n, Nat.add(m, r))), WP.word_zext(112n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(96n, Nat.add(m, r)), d, WP.word_zext(96n, Nat.add(m, r), pack_limbs(6n, t))), word_zext_cat16(96n, Nat.add(m, r), d, pack_limbs(6n, t)))))

def word_zext_lv8(+m: Nat, +r: Nat, +v: LimbVec(8n)) ->
  {WP.word_zext(Nat.add(128n, m), r, WP.word_zext(128n, m, pack_limbs(8n, v))) ==
    WP.word_zext(128n, Nat.add(m, r), pack_limbs(8n, v)) : Word(Nat.add(128n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 112n, d, pack_limbs(7n, t))
      Equal.trans(Word(Nat.add(128n, Nat.add(m, r))),
        WP.word_zext(Nat.add(128n, m), r, WP.word_zext(128n, m, w_in)),
        WP.word_zext(Nat.add(128n, m), r, WP.word_cat(16n, Nat.add(112n, m), d, WP.word_zext(112n, m, pack_limbs(7n, t)))),
        WP.word_zext(128n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(128n, m)), Word(Nat.add(128n, Nat.add(m, r))), z => WP.word_zext(Nat.add(128n, m), r, z),
          WP.word_zext(128n, m, w_in), WP.word_cat(16n, Nat.add(112n, m), d, WP.word_zext(112n, m, pack_limbs(7n, t))), word_zext_cat16(112n, m, d, pack_limbs(7n, t))),
        Equal.trans(Word(Nat.add(128n, Nat.add(m, r))),
          WP.word_zext(Nat.add(128n, m), r, WP.word_cat(16n, Nat.add(112n, m), d, WP.word_zext(112n, m, pack_limbs(7n, t)))),
          WP.word_cat(16n, Nat.add(112n, Nat.add(m, r)), d, WP.word_zext(112n, Nat.add(m, r), pack_limbs(7n, t))),
          WP.word_zext(128n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(112n, m), r, d, WP.word_zext(112n, m, pack_limbs(7n, t)), WP.word_zext(112n, Nat.add(m, r), pack_limbs(7n, t)), word_zext_lv7(m, r, t)),
          Equal.sym(Word(Nat.add(128n, Nat.add(m, r))), WP.word_zext(128n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(112n, Nat.add(m, r)), d, WP.word_zext(112n, Nat.add(m, r), pack_limbs(7n, t))), word_zext_cat16(112n, Nat.add(m, r), d, pack_limbs(7n, t)))))

def word_zext_lv9(+m: Nat, +r: Nat, +v: LimbVec(9n)) ->
  {WP.word_zext(Nat.add(144n, m), r, WP.word_zext(144n, m, pack_limbs(9n, v))) ==
    WP.word_zext(144n, Nat.add(m, r), pack_limbs(9n, v)) : Word(Nat.add(144n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 128n, d, pack_limbs(8n, t))
      Equal.trans(Word(Nat.add(144n, Nat.add(m, r))),
        WP.word_zext(Nat.add(144n, m), r, WP.word_zext(144n, m, w_in)),
        WP.word_zext(Nat.add(144n, m), r, WP.word_cat(16n, Nat.add(128n, m), d, WP.word_zext(128n, m, pack_limbs(8n, t)))),
        WP.word_zext(144n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(144n, m)), Word(Nat.add(144n, Nat.add(m, r))), z => WP.word_zext(Nat.add(144n, m), r, z),
          WP.word_zext(144n, m, w_in), WP.word_cat(16n, Nat.add(128n, m), d, WP.word_zext(128n, m, pack_limbs(8n, t))), word_zext_cat16(128n, m, d, pack_limbs(8n, t))),
        Equal.trans(Word(Nat.add(144n, Nat.add(m, r))),
          WP.word_zext(Nat.add(144n, m), r, WP.word_cat(16n, Nat.add(128n, m), d, WP.word_zext(128n, m, pack_limbs(8n, t)))),
          WP.word_cat(16n, Nat.add(128n, Nat.add(m, r)), d, WP.word_zext(128n, Nat.add(m, r), pack_limbs(8n, t))),
          WP.word_zext(144n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(128n, m), r, d, WP.word_zext(128n, m, pack_limbs(8n, t)), WP.word_zext(128n, Nat.add(m, r), pack_limbs(8n, t)), word_zext_lv8(m, r, t)),
          Equal.sym(Word(Nat.add(144n, Nat.add(m, r))), WP.word_zext(144n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(128n, Nat.add(m, r)), d, WP.word_zext(128n, Nat.add(m, r), pack_limbs(8n, t))), word_zext_cat16(128n, Nat.add(m, r), d, pack_limbs(8n, t)))))

def word_zext_lv10(+m: Nat, +r: Nat, +v: LimbVec(10n)) ->
  {WP.word_zext(Nat.add(160n, m), r, WP.word_zext(160n, m, pack_limbs(10n, v))) ==
    WP.word_zext(160n, Nat.add(m, r), pack_limbs(10n, v)) : Word(Nat.add(160n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 144n, d, pack_limbs(9n, t))
      Equal.trans(Word(Nat.add(160n, Nat.add(m, r))),
        WP.word_zext(Nat.add(160n, m), r, WP.word_zext(160n, m, w_in)),
        WP.word_zext(Nat.add(160n, m), r, WP.word_cat(16n, Nat.add(144n, m), d, WP.word_zext(144n, m, pack_limbs(9n, t)))),
        WP.word_zext(160n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(160n, m)), Word(Nat.add(160n, Nat.add(m, r))), z => WP.word_zext(Nat.add(160n, m), r, z),
          WP.word_zext(160n, m, w_in), WP.word_cat(16n, Nat.add(144n, m), d, WP.word_zext(144n, m, pack_limbs(9n, t))), word_zext_cat16(144n, m, d, pack_limbs(9n, t))),
        Equal.trans(Word(Nat.add(160n, Nat.add(m, r))),
          WP.word_zext(Nat.add(160n, m), r, WP.word_cat(16n, Nat.add(144n, m), d, WP.word_zext(144n, m, pack_limbs(9n, t)))),
          WP.word_cat(16n, Nat.add(144n, Nat.add(m, r)), d, WP.word_zext(144n, Nat.add(m, r), pack_limbs(9n, t))),
          WP.word_zext(160n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(144n, m), r, d, WP.word_zext(144n, m, pack_limbs(9n, t)), WP.word_zext(144n, Nat.add(m, r), pack_limbs(9n, t)), word_zext_lv9(m, r, t)),
          Equal.sym(Word(Nat.add(160n, Nat.add(m, r))), WP.word_zext(160n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(144n, Nat.add(m, r)), d, WP.word_zext(144n, Nat.add(m, r), pack_limbs(9n, t))), word_zext_cat16(144n, Nat.add(m, r), d, pack_limbs(9n, t)))))

def word_zext_lv11(+m: Nat, +r: Nat, +v: LimbVec(11n)) ->
  {WP.word_zext(Nat.add(176n, m), r, WP.word_zext(176n, m, pack_limbs(11n, v))) ==
    WP.word_zext(176n, Nat.add(m, r), pack_limbs(11n, v)) : Word(Nat.add(176n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 160n, d, pack_limbs(10n, t))
      Equal.trans(Word(Nat.add(176n, Nat.add(m, r))),
        WP.word_zext(Nat.add(176n, m), r, WP.word_zext(176n, m, w_in)),
        WP.word_zext(Nat.add(176n, m), r, WP.word_cat(16n, Nat.add(160n, m), d, WP.word_zext(160n, m, pack_limbs(10n, t)))),
        WP.word_zext(176n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(176n, m)), Word(Nat.add(176n, Nat.add(m, r))), z => WP.word_zext(Nat.add(176n, m), r, z),
          WP.word_zext(176n, m, w_in), WP.word_cat(16n, Nat.add(160n, m), d, WP.word_zext(160n, m, pack_limbs(10n, t))), word_zext_cat16(160n, m, d, pack_limbs(10n, t))),
        Equal.trans(Word(Nat.add(176n, Nat.add(m, r))),
          WP.word_zext(Nat.add(176n, m), r, WP.word_cat(16n, Nat.add(160n, m), d, WP.word_zext(160n, m, pack_limbs(10n, t)))),
          WP.word_cat(16n, Nat.add(160n, Nat.add(m, r)), d, WP.word_zext(160n, Nat.add(m, r), pack_limbs(10n, t))),
          WP.word_zext(176n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(160n, m), r, d, WP.word_zext(160n, m, pack_limbs(10n, t)), WP.word_zext(160n, Nat.add(m, r), pack_limbs(10n, t)), word_zext_lv10(m, r, t)),
          Equal.sym(Word(Nat.add(176n, Nat.add(m, r))), WP.word_zext(176n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(160n, Nat.add(m, r)), d, WP.word_zext(160n, Nat.add(m, r), pack_limbs(10n, t))), word_zext_cat16(160n, Nat.add(m, r), d, pack_limbs(10n, t)))))

def word_zext_lv12(+m: Nat, +r: Nat, +v: LimbVec(12n)) ->
  {WP.word_zext(Nat.add(192n, m), r, WP.word_zext(192n, m, pack_limbs(12n, v))) ==
    WP.word_zext(192n, Nat.add(m, r), pack_limbs(12n, v)) : Word(Nat.add(192n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 176n, d, pack_limbs(11n, t))
      Equal.trans(Word(Nat.add(192n, Nat.add(m, r))),
        WP.word_zext(Nat.add(192n, m), r, WP.word_zext(192n, m, w_in)),
        WP.word_zext(Nat.add(192n, m), r, WP.word_cat(16n, Nat.add(176n, m), d, WP.word_zext(176n, m, pack_limbs(11n, t)))),
        WP.word_zext(192n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(192n, m)), Word(Nat.add(192n, Nat.add(m, r))), z => WP.word_zext(Nat.add(192n, m), r, z),
          WP.word_zext(192n, m, w_in), WP.word_cat(16n, Nat.add(176n, m), d, WP.word_zext(176n, m, pack_limbs(11n, t))), word_zext_cat16(176n, m, d, pack_limbs(11n, t))),
        Equal.trans(Word(Nat.add(192n, Nat.add(m, r))),
          WP.word_zext(Nat.add(192n, m), r, WP.word_cat(16n, Nat.add(176n, m), d, WP.word_zext(176n, m, pack_limbs(11n, t)))),
          WP.word_cat(16n, Nat.add(176n, Nat.add(m, r)), d, WP.word_zext(176n, Nat.add(m, r), pack_limbs(11n, t))),
          WP.word_zext(192n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(176n, m), r, d, WP.word_zext(176n, m, pack_limbs(11n, t)), WP.word_zext(176n, Nat.add(m, r), pack_limbs(11n, t)), word_zext_lv11(m, r, t)),
          Equal.sym(Word(Nat.add(192n, Nat.add(m, r))), WP.word_zext(192n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(176n, Nat.add(m, r)), d, WP.word_zext(176n, Nat.add(m, r), pack_limbs(11n, t))), word_zext_cat16(176n, Nat.add(m, r), d, pack_limbs(11n, t)))))

def word_zext_lv13(+m: Nat, +r: Nat, +v: LimbVec(13n)) ->
  {WP.word_zext(Nat.add(208n, m), r, WP.word_zext(208n, m, pack_limbs(13n, v))) ==
    WP.word_zext(208n, Nat.add(m, r), pack_limbs(13n, v)) : Word(Nat.add(208n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 192n, d, pack_limbs(12n, t))
      Equal.trans(Word(Nat.add(208n, Nat.add(m, r))),
        WP.word_zext(Nat.add(208n, m), r, WP.word_zext(208n, m, w_in)),
        WP.word_zext(Nat.add(208n, m), r, WP.word_cat(16n, Nat.add(192n, m), d, WP.word_zext(192n, m, pack_limbs(12n, t)))),
        WP.word_zext(208n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(208n, m)), Word(Nat.add(208n, Nat.add(m, r))), z => WP.word_zext(Nat.add(208n, m), r, z),
          WP.word_zext(208n, m, w_in), WP.word_cat(16n, Nat.add(192n, m), d, WP.word_zext(192n, m, pack_limbs(12n, t))), word_zext_cat16(192n, m, d, pack_limbs(12n, t))),
        Equal.trans(Word(Nat.add(208n, Nat.add(m, r))),
          WP.word_zext(Nat.add(208n, m), r, WP.word_cat(16n, Nat.add(192n, m), d, WP.word_zext(192n, m, pack_limbs(12n, t)))),
          WP.word_cat(16n, Nat.add(192n, Nat.add(m, r)), d, WP.word_zext(192n, Nat.add(m, r), pack_limbs(12n, t))),
          WP.word_zext(208n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(192n, m), r, d, WP.word_zext(192n, m, pack_limbs(12n, t)), WP.word_zext(192n, Nat.add(m, r), pack_limbs(12n, t)), word_zext_lv12(m, r, t)),
          Equal.sym(Word(Nat.add(208n, Nat.add(m, r))), WP.word_zext(208n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(192n, Nat.add(m, r)), d, WP.word_zext(192n, Nat.add(m, r), pack_limbs(12n, t))), word_zext_cat16(192n, Nat.add(m, r), d, pack_limbs(12n, t)))))

def word_zext_lv14(+m: Nat, +r: Nat, +v: LimbVec(14n)) ->
  {WP.word_zext(Nat.add(224n, m), r, WP.word_zext(224n, m, pack_limbs(14n, v))) ==
    WP.word_zext(224n, Nat.add(m, r), pack_limbs(14n, v)) : Word(Nat.add(224n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 208n, d, pack_limbs(13n, t))
      Equal.trans(Word(Nat.add(224n, Nat.add(m, r))),
        WP.word_zext(Nat.add(224n, m), r, WP.word_zext(224n, m, w_in)),
        WP.word_zext(Nat.add(224n, m), r, WP.word_cat(16n, Nat.add(208n, m), d, WP.word_zext(208n, m, pack_limbs(13n, t)))),
        WP.word_zext(224n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(224n, m)), Word(Nat.add(224n, Nat.add(m, r))), z => WP.word_zext(Nat.add(224n, m), r, z),
          WP.word_zext(224n, m, w_in), WP.word_cat(16n, Nat.add(208n, m), d, WP.word_zext(208n, m, pack_limbs(13n, t))), word_zext_cat16(208n, m, d, pack_limbs(13n, t))),
        Equal.trans(Word(Nat.add(224n, Nat.add(m, r))),
          WP.word_zext(Nat.add(224n, m), r, WP.word_cat(16n, Nat.add(208n, m), d, WP.word_zext(208n, m, pack_limbs(13n, t)))),
          WP.word_cat(16n, Nat.add(208n, Nat.add(m, r)), d, WP.word_zext(208n, Nat.add(m, r), pack_limbs(13n, t))),
          WP.word_zext(224n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(208n, m), r, d, WP.word_zext(208n, m, pack_limbs(13n, t)), WP.word_zext(208n, Nat.add(m, r), pack_limbs(13n, t)), word_zext_lv13(m, r, t)),
          Equal.sym(Word(Nat.add(224n, Nat.add(m, r))), WP.word_zext(224n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(208n, Nat.add(m, r)), d, WP.word_zext(208n, Nat.add(m, r), pack_limbs(13n, t))), word_zext_cat16(208n, Nat.add(m, r), d, pack_limbs(13n, t)))))

def word_zext_lv15(+m: Nat, +r: Nat, +v: LimbVec(15n)) ->
  {WP.word_zext(Nat.add(240n, m), r, WP.word_zext(240n, m, pack_limbs(15n, v))) ==
    WP.word_zext(240n, Nat.add(m, r), pack_limbs(15n, v)) : Word(Nat.add(240n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 224n, d, pack_limbs(14n, t))
      Equal.trans(Word(Nat.add(240n, Nat.add(m, r))),
        WP.word_zext(Nat.add(240n, m), r, WP.word_zext(240n, m, w_in)),
        WP.word_zext(Nat.add(240n, m), r, WP.word_cat(16n, Nat.add(224n, m), d, WP.word_zext(224n, m, pack_limbs(14n, t)))),
        WP.word_zext(240n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(240n, m)), Word(Nat.add(240n, Nat.add(m, r))), z => WP.word_zext(Nat.add(240n, m), r, z),
          WP.word_zext(240n, m, w_in), WP.word_cat(16n, Nat.add(224n, m), d, WP.word_zext(224n, m, pack_limbs(14n, t))), word_zext_cat16(224n, m, d, pack_limbs(14n, t))),
        Equal.trans(Word(Nat.add(240n, Nat.add(m, r))),
          WP.word_zext(Nat.add(240n, m), r, WP.word_cat(16n, Nat.add(224n, m), d, WP.word_zext(224n, m, pack_limbs(14n, t)))),
          WP.word_cat(16n, Nat.add(224n, Nat.add(m, r)), d, WP.word_zext(224n, Nat.add(m, r), pack_limbs(14n, t))),
          WP.word_zext(240n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(224n, m), r, d, WP.word_zext(224n, m, pack_limbs(14n, t)), WP.word_zext(224n, Nat.add(m, r), pack_limbs(14n, t)), word_zext_lv14(m, r, t)),
          Equal.sym(Word(Nat.add(240n, Nat.add(m, r))), WP.word_zext(240n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(224n, Nat.add(m, r)), d, WP.word_zext(224n, Nat.add(m, r), pack_limbs(14n, t))), word_zext_cat16(224n, Nat.add(m, r), d, pack_limbs(14n, t)))))

def word_zext_lv16(+m: Nat, +r: Nat, +v: LimbVec(16n)) ->
  {WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, pack_limbs(16n, v))) ==
    WP.word_zext(256n, Nat.add(m, r), pack_limbs(16n, v)) : Word(Nat.add(256n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 240n, d, pack_limbs(15n, t))
      Equal.trans(Word(Nat.add(256n, Nat.add(m, r))),
        WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, w_in)),
        WP.word_zext(Nat.add(256n, m), r, WP.word_cat(16n, Nat.add(240n, m), d, WP.word_zext(240n, m, pack_limbs(15n, t)))),
        WP.word_zext(256n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(256n, m)), Word(Nat.add(256n, Nat.add(m, r))), z => WP.word_zext(Nat.add(256n, m), r, z),
          WP.word_zext(256n, m, w_in), WP.word_cat(16n, Nat.add(240n, m), d, WP.word_zext(240n, m, pack_limbs(15n, t))), word_zext_cat16(240n, m, d, pack_limbs(15n, t))),
        Equal.trans(Word(Nat.add(256n, Nat.add(m, r))),
          WP.word_zext(Nat.add(256n, m), r, WP.word_cat(16n, Nat.add(240n, m), d, WP.word_zext(240n, m, pack_limbs(15n, t)))),
          WP.word_cat(16n, Nat.add(240n, Nat.add(m, r)), d, WP.word_zext(240n, Nat.add(m, r), pack_limbs(15n, t))),
          WP.word_zext(256n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(240n, m), r, d, WP.word_zext(240n, m, pack_limbs(15n, t)), WP.word_zext(240n, Nat.add(m, r), pack_limbs(15n, t)), word_zext_lv15(m, r, t)),
          Equal.sym(Word(Nat.add(256n, Nat.add(m, r))), WP.word_zext(256n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(240n, Nat.add(m, r)), d, WP.word_zext(240n, Nat.add(m, r), pack_limbs(15n, t))), word_zext_cat16(240n, Nat.add(m, r), d, pack_limbs(15n, t)))))

def word_zext_lv17(+m: Nat, +r: Nat, +v: LimbVec(17n)) ->
  {WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, pack_limbs(17n, v))) ==
    WP.word_zext(272n, Nat.add(m, r), pack_limbs(17n, v)) : Word(Nat.add(272n, Nat.add(m, r)))}:
  match v:
    case LVCon{+d, +t}:
      +w_in = WP.word_cat(16n, 256n, d, pack_limbs(16n, t))
      Equal.trans(Word(Nat.add(272n, Nat.add(m, r))),
        WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, w_in)),
        WP.word_zext(Nat.add(272n, m), r, WP.word_cat(16n, Nat.add(256n, m), d, WP.word_zext(256n, m, pack_limbs(16n, t)))),
        WP.word_zext(272n, Nat.add(m, r), w_in),
        Equal.cong(Word(Nat.add(272n, m)), Word(Nat.add(272n, Nat.add(m, r))), z => WP.word_zext(Nat.add(272n, m), r, z),
          WP.word_zext(272n, m, w_in), WP.word_cat(16n, Nat.add(256n, m), d, WP.word_zext(256n, m, pack_limbs(16n, t))), word_zext_cat16(256n, m, d, pack_limbs(16n, t))),
        Equal.trans(Word(Nat.add(272n, Nat.add(m, r))),
          WP.word_zext(Nat.add(272n, m), r, WP.word_cat(16n, Nat.add(256n, m), d, WP.word_zext(256n, m, pack_limbs(16n, t)))),
          WP.word_cat(16n, Nat.add(256n, Nat.add(m, r)), d, WP.word_zext(256n, Nat.add(m, r), pack_limbs(16n, t))),
          WP.word_zext(272n, Nat.add(m, r), w_in),
          word_zext_cat16_chain(Nat.add(256n, m), r, d, WP.word_zext(256n, m, pack_limbs(16n, t)), WP.word_zext(256n, Nat.add(m, r), pack_limbs(16n, t)), word_zext_lv16(m, r, t)),
          Equal.sym(Word(Nat.add(272n, Nat.add(m, r))), WP.word_zext(272n, Nat.add(m, r), w_in),
            WP.word_cat(16n, Nat.add(256n, Nat.add(m, r)), d, WP.word_zext(256n, Nat.add(m, r), pack_limbs(16n, t))), word_zext_cat16(256n, Nat.add(m, r), d, pack_limbs(16n, t)))))

def word_shl_iter_add(k: Nat, +w: Nat, +x: Word(w), +y: Word(w)) ->
  {WP.word_shl_iter(k, w, Word.add(w, x, y)) ==
    Word.add(w, WP.word_shl_iter(k, w, x), WP.word_shl_iter(k, w, y)) : Word(w)}:
  match k:
    case 0n: {==}
    case 1n++p:
      Equal.trans(Word(w),
        WP.word_shl_iter(p, w, Word.shl(w, Word.add(w, x, y))),
        WP.word_shl_iter(p, w, Word.add(w, Word.shl(w, x), Word.shl(w, y))),
        Word.add(w, WP.word_shl_iter(p, w, Word.shl(w, x)), WP.word_shl_iter(p, w, Word.shl(w, y))),
        Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(p, w, z),
          Word.shl(w, Word.add(w, x, y)), Word.add(w, Word.shl(w, x), Word.shl(w, y)), WP.word_shl_add(w, x, y)),
        word_shl_iter_add(p, w, Word.shl(w, x), Word.shl(w, y)))

def word_shl_iter_mul_l(k: Nat, +w: Nat, +x: Word(w), +y: Word(w)) ->
  {WP.word_shl_iter(k, w, Word.mul(w, x, y)) ==
    Word.mul(w, WP.word_shl_iter(k, w, x), y) : Word(w)}:
  match k:
    case 0n: {==}
    case 1n++p:
      Equal.trans(Word(w),
        WP.word_shl_iter(p, w, Word.shl(w, Word.mul(w, x, y))),
        WP.word_shl_iter(p, w, Word.mul(w, Word.shl(w, x), y)),
        Word.mul(w, WP.word_shl_iter(p, w, Word.shl(w, x)), y),
        Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(p, w, z),
          Word.shl(w, Word.mul(w, x, y)), Word.mul(w, Word.shl(w, x), y),
          Equal.sym(Word(w), Word.mul(w, Word.shl(w, x), y), Word.shl(w, Word.mul(w, x, y)), WP.word_mul_shl_l(w, x, y))),
        word_shl_iter_mul_l(p, w, Word.shl(w, x), y))

def word_shl_iter_mul_r(+k: Nat, +w: Nat, +x: Word(w), +y: Word(w)) ->
  {WP.word_shl_iter(k, w, Word.mul(w, x, y)) ==
    Word.mul(w, x, WP.word_shl_iter(k, w, y)) : Word(w)}:
  Equal.trans(Word(w),
    WP.word_shl_iter(k, w, Word.mul(w, x, y)),
    WP.word_shl_iter(k, w, Word.mul(w, y, x)),
    Word.mul(w, x, WP.word_shl_iter(k, w, y)),
    Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(k, w, z),
      Word.mul(w, x, y), Word.mul(w, y, x), WP.word_mul_comm(w, x, y)),
    Equal.trans(Word(w),
      WP.word_shl_iter(k, w, Word.mul(w, y, x)),
      Word.mul(w, WP.word_shl_iter(k, w, y), x),
      Word.mul(w, x, WP.word_shl_iter(k, w, y)),
      word_shl_iter_mul_l(k, w, y, x),
      WP.word_mul_comm(w, WP.word_shl_iter(k, w, y), x)))

def word_shl_iter_compose(a: Nat, +b: Nat, +w: Nat, +x: Word(w)) ->
  {WP.word_shl_iter(b, w, WP.word_shl_iter(a, w, x)) ==
    WP.word_shl_iter(Nat.add(a, b), w, x) : Word(w)}:
  match a:
    case 0n: {==}
    case 1n++p:
      word_shl_iter_compose(p, b, w, Word.shl(w, x))

def word_shl_iter_zero(k: Nat, +w: Nat) ->
  {WP.word_shl_iter(k, w, Word.zero(w)) == Word.zero(w) : Word(w)}:
  match k:
    case 0n: {==}
    case 1n++p:
      Equal.trans(Word(w),
        WP.word_shl_iter(p, w, Word.shl(w, Word.zero(w))),
        WP.word_shl_iter(p, w, Word.zero(w)),
        Word.zero(w),
        Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(p, w, z),
          Word.shl(w, Word.zero(w)), Word.zero(w),
          Equal.trans(Word(w), Word.shl(w, Word.zero(w)), Word.add(w, Word.zero(w), Word.zero(w)), Word.zero(w),
            WP.word_shl_eq_add_self(w, Word.zero(w)), WP.word_add_zero_l(w, Word.zero(w)))),
        word_shl_iter_zero(p, w))

def word_mul_go_shl_k_one(k: Nat, +m: Nat, +w: Nat, +y: Word(w)) ->
  {Word.mul.go(w, Nat.add(k, m), WP.word_shl_k(k, m, WP.word_one(m)), y, Word.zero(w)) ==
    Word.mul.go(w, m, WP.word_one(m), WP.word_shl_iter(k, w, y), Word.zero(w)) : Word(w)}:
  match k:
    case 0n: {==}
    case 1n++p:
      word_mul_go_shl_k_one(p, m, w, Word.shl(w, y))

def nat_add_zero_r(a: Nat) -> {Nat.add(a, 0n) == a : Nat}:
  match a:
    case 0n: {==}
    case 1n++p: Equal.cong(Nat, Nat, x => 1n+x, Nat.add(p, 0n), p, nat_add_zero_r(p))

def nat_add_succ_r(a: Nat, +b: Nat) -> {Nat.add(a, 1n+b) == 1n+Nat.add(a, b) : Nat}:
  match a:
    case 0n: {==}
    case 1n++p: Equal.cong(Nat, Nat, x => 1n+x, Nat.add(p, 1n+b), 1n+Nat.add(p, b), nat_add_succ_r(p, b))

def nat_add_comm(a: Nat, +b: Nat) -> {Nat.add(a, b) == Nat.add(b, a) : Nat}:
  match a:
    case 0n: Equal.sym(Nat, Nat.add(b, 0n), b, nat_add_zero_r(b))
    case 1n++p:
      Equal.trans(Nat, 1n+Nat.add(p, b), 1n+Nat.add(b, p), Nat.add(b, 1n+p),
        Equal.cong(Nat, Nat, x => 1n+x, Nat.add(p, b), Nat.add(b, p), nat_add_comm(p, b)),
        Equal.sym(Nat, Nat.add(b, 1n+p), 1n+Nat.add(b, p), nat_add_succ_r(b, p)))

def word_mul_go_zero_acc(m: Nat, +w: Nat, +b: Word(w), +acc: Word(w)) ->
  {Word.mul.go(w, m, Word.zero(m), b, acc) == acc : Word(w)}:
  match m:
    case 0n: {==}
    case 1n++p: word_mul_go_zero_acc(p, w, Word.shl(w, b), acc)

def word_mul_go_one_any(+m: Nat, +w: Nat, +y: Word(w)) ->
  {Word.mul.go(w, 1n+m, WP.word_one(1n+m), y, Word.zero(w)) == y : Word(w)}:
  Equal.trans(Word(w),
    Word.mul.go(w, m, Word.zero(m), Word.shl(w, y), Word.add(w, Word.zero(w), y)),
    Word.add(w, Word.zero(w), y),
    y,
    word_mul_go_zero_acc(m, w, Word.shl(w, y), Word.add(w, Word.zero(w), y)),
    WP.word_add_zero_l(w, y))

def word_mul_shl_k_one(+k: Nat, +m: Nat, +y: Word(Nat.add(k, 1n+m))) ->
  {Word.mul(Nat.add(k, 1n+m), WP.word_shl_k(k, 1n+m, WP.word_one(1n+m)), y) ==
    WP.word_shl_iter(k, Nat.add(k, 1n+m), y) : Word(Nat.add(k, 1n+m))}:
  +w = Nat.add(k, 1n+m)
  Equal.trans(Word(w),
    Word.mul.go(w, w, WP.word_shl_k(k, 1n+m, WP.word_one(1n+m)), y, Word.zero(w)),
    Word.mul.go(w, 1n+m, WP.word_one(1n+m), WP.word_shl_iter(k, w, y), Word.zero(w)),
    WP.word_shl_iter(k, w, y),
    word_mul_go_shl_k_one(k, 1n+m, w, y),
    word_mul_go_one_any(m, w, WP.word_shl_iter(k, w, y)))

def word_zext_288_shl16_eq_iter(+pad: Nat, +x: Word(272n)) ->
  {WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, x)) ==
    WP.word_shl_iter(16n, Nat.add(288n, pad), WP.word_zext(272n, Nat.add(16n, pad), x)) : Word(Nat.add(288n, pad))}:
  +m = Nat.add(272n, pad)
  +w = Nat.add(288n, pad)
  +p16 = WP.word_shl_k(16n, m, WP.word_one(m))
  +xz = WP.word_zext(272n, Nat.add(16n, pad), x)
  # LHS reduces definitionally to WP.word_shl_k(16n, m, WP.word_zext(272n, pad, x))
  +s1 = Equal.cong(Word(m), Word(w), z => WP.word_shl_k(16n, m, z),
    WP.word_zext(272n, pad, x), Word.mul(m, WP.word_zext(272n, pad, x), WP.word_one(m)),
    Equal.sym(Word(m), Word.mul(m, WP.word_zext(272n, pad, x), WP.word_one(m)), WP.word_zext(272n, pad, x),
      WP.word_mul_one_r(m, WP.word_zext(272n, pad, x))))
  +s2 = Equal.cong(Word(m), Word(w), z => WP.word_shl_k(16n, m, z),
    Word.mul(m, WP.word_zext(272n, pad, x), WP.word_one(m)),
    Word.mul.go(m, 272n, x, WP.word_one(m), Word.zero(m)),
    WP.word_mul_go_zext_a(272n, pad, m, x, WP.word_one(m)))
  +s3 = Equal.sym(Word(w),
    Word.mul.go(w, 272n, x, p16, Word.zero(w)),
    WP.word_shl_k(16n, m, Word.mul.go(m, 272n, x, WP.word_one(m), Word.zero(m))),
    WP.word_mul_go_shl_k(16n, m, 272n, x, WP.word_one(m)))
  +s4 = Equal.sym(Word(w),
    Word.mul(w, xz, p16),
    Word.mul.go(w, 272n, x, p16, Word.zero(w)),
    WP.word_mul_go_zext_a(272n, Nat.add(16n, pad), w, x, p16))
  +s5 = WP.word_mul_comm(w, xz, p16)
  +s6 = word_mul_shl_k_one(16n, Nat.add(271n, pad), xz)
  Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, x)),
    WP.word_shl_k(16n, m, Word.mul(m, WP.word_zext(272n, pad, x), WP.word_one(m))),
    WP.word_shl_iter(16n, w, xz), s1,
    Equal.trans(Word(w), WP.word_shl_k(16n, m, Word.mul(m, WP.word_zext(272n, pad, x), WP.word_one(m))),
      WP.word_shl_k(16n, m, Word.mul.go(m, 272n, x, WP.word_one(m), Word.zero(m))),
      WP.word_shl_iter(16n, w, xz), s2,
      Equal.trans(Word(w), WP.word_shl_k(16n, m, Word.mul.go(m, 272n, x, WP.word_one(m), Word.zero(m))),
        Word.mul.go(w, 272n, x, p16, Word.zero(w)),
        WP.word_shl_iter(16n, w, xz), s3,
        Equal.trans(Word(w), Word.mul.go(w, 272n, x, p16, Word.zero(w)),
          Word.mul(w, xz, p16), WP.word_shl_iter(16n, w, xz), s4,
          Equal.trans(Word(w), Word.mul(w, xz, p16), Word.mul(w, p16, xz),
            WP.word_shl_iter(16n, w, xz), s5, s6)))))

# --- Lift one CIOS row equation from Word(288n) to Word(Nat.add(288n, pad)) ---

def mul16_zext_lift.unpack(+pad: Nat, +y: Word(16n), +b: Word(288n),
  mz: WP.MulZextResult<16n, 288n, pad, y, b>) ->
  {WP.word_zext(288n, pad, Word.mul(288n, WP.word_zext(16n, 272n, y), b)) ==
    Word.mul(Nat.add(288n, pad), WP.word_zext(16n, Nat.add(272n, pad), y), WP.word_zext(288n, pad, b)) : Word(Nat.add(288n, pad))}:
  match mz:
    case WP.MulZextOk{_, _, +hz}:
      +w = Nat.add(288n, pad)
      +h1 = Equal.cong(Word(288n), Word(w), z => WP.word_zext(288n, pad, z),
        Word.mul(288n, WP.word_zext(16n, 272n, y), b),
        Word.mul.go(288n, 16n, y, b, Word.zero(288n)),
        WP.word_mul_go_zext_a(16n, 272n, 288n, y, b))
      +h2 = Equal.sym(Word(w),
        Word.mul.go(w, 16n, y, WP.word_zext(288n, pad, b), Word.zero(w)),
        WP.word_zext(288n, pad, Word.mul.go(288n, 16n, y, b, Word.zero(288n))), hz)
      +h3 = Equal.sym(Word(w),
        Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), y), WP.word_zext(288n, pad, b)),
        Word.mul.go(w, 16n, y, WP.word_zext(288n, pad, b), Word.zero(w)),
        WP.word_mul_go_zext_a(16n, Nat.add(272n, pad), w, y, WP.word_zext(288n, pad, b)))
      Equal.trans(Word(w),
        WP.word_zext(288n, pad, Word.mul(288n, WP.word_zext(16n, 272n, y), b)),
        WP.word_zext(288n, pad, Word.mul.go(288n, 16n, y, b, Word.zero(288n))),
        Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), y), WP.word_zext(288n, pad, b)),
        h1, Equal.trans(Word(w),
          WP.word_zext(288n, pad, Word.mul.go(288n, 16n, y, b, Word.zero(288n))),
          Word.mul.go(w, 16n, y, WP.word_zext(288n, pad, b), Word.zero(w)),
          Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), y), WP.word_zext(288n, pad, b)),
          h2, h3))

def mul16_zext_lift(+pad: Nat, +y: Word(16n), +b: Word(288n),
  +hsafe: {WP.word_shl_safe(16n, 288n, b) == True{} : Bool}) ->
  {WP.word_zext(288n, pad, Word.mul(288n, WP.word_zext(16n, 272n, y), b)) ==
    Word.mul(Nat.add(288n, pad), WP.word_zext(16n, Nat.add(272n, pad), y), WP.word_zext(288n, pad, b)) : Word(Nat.add(288n, pad))}:
  mul16_zext_lift.unpack(pad, y, b, WP.word_mul_go_zext_bound(16n, 288n, pad, y, b, hsafe))

def mul16_le_shl_n.go(+y: Word(16n),
  nb: ({WP.word_add_carry(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()) == False{} : Bool} &
       {WP.word_le(288n, Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()),
         WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool})) ->
  {WP.word_le(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}:
  match nb:
    case (+hnc, +hle):
      WP.word_le_trans(288n,
        Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()),
        Word.add(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288()),
        WP.word_shl_iter(16n, 288n, n_val288()),
        WP.word_le_add_r(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), n_val288(), hnc), hle)

def mul16_le_shl_n(+y: Word(16n)) ->
  {WP.word_le(288n, Word.mul(288n, WP.word_zext(16n, 272n, y), n_val288()), WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}:
  mul16_le_shl_n.go(y, mul16_n288_plus_n_bound(y))

def mul_a_bi_le_shl_n(+a: LimbVec(16n), +bi: Word(16n),
  +ha_le: {WP.word_le(288n, scalar16_val288(a), n_val288()) == True{} : Bool}) ->
  {WP.word_le(288n, Word.mul(288n, scalar16_val288(a), WP.word_zext(16n, 272n, bi)), WP.word_shl_iter(16n, 288n, n_val288())) == True{} : Bool}:
  +A = scalar16_val288(a)
  +N = n_val288()
  +B = WP.word_zext(16n, 272n, bi)
  +hgo_a = Equal.trans(Word(288n), Word.mul(288n, A, B), Word.mul(288n, B, A), Word.mul.go(288n, 16n, bi, A, Word.zero(288n)),
    WP.word_mul_comm(288n, A, B), WP.word_mul_go_zext_a(16n, 272n, 288n, bi, A))
  +hgo_n = WP.word_mul_go_zext_a(16n, 272n, 288n, bi, N)
  +hle_go = WP.word_mul_go_le_b(16n, 288n, bi, A, N, ha_le, {==})
  +hle_mul = Equal.trans(Bool,
    WP.word_le(288n, Word.mul(288n, A, B), Word.mul(288n, B, N)),
    WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), Word.mul.go(288n, 16n, bi, N, Word.zero(288n))),
    True{},
    Equal.trans(Bool,
      WP.word_le(288n, Word.mul(288n, A, B), Word.mul(288n, B, N)),
      WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), Word.mul(288n, B, N)),
      WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), Word.mul.go(288n, 16n, bi, N, Word.zero(288n))),
      Equal.cong(Word(288n), Bool, w => WP.word_le(288n, w, Word.mul(288n, B, N)), Word.mul(288n, A, B), Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), hgo_a),
      Equal.cong(Word(288n), Bool, w => WP.word_le(288n, Word.mul.go(288n, 16n, bi, A, Word.zero(288n)), w), Word.mul(288n, B, N), Word.mul.go(288n, 16n, bi, N, Word.zero(288n)), hgo_n)),
    hle_go)
  WP.word_le_trans(288n, Word.mul(288n, A, B), Word.mul(288n, B, N), WP.word_shl_iter(16n, 288n, N), hle_mul, mul16_le_shl_n(bi))

def pack_padded_zero_step(+m: Nat, +d: Word(16n), +t: Word(m), +p_t: Word(Nat.add(m, 16n)),
  +ih: {p_t == WP.word_zext(m, 16n, t) : Word(Nat.add(m, 16n))}) ->
  {WP.word_cat(16n, Nat.add(m, 16n), d, p_t) ==
    WP.word_zext(Nat.add(16n, m), 16n, WP.word_cat(16n, m, d, t)) : Word(Nat.add(16n, Nat.add(m, 16n)))}:
  Equal.trans(Word(Nat.add(16n, Nat.add(m, 16n))),
    WP.word_cat(16n, Nat.add(m, 16n), d, p_t),
    WP.word_cat(16n, Nat.add(m, 16n), d, WP.word_zext(m, 16n, t)),
    WP.word_zext(Nat.add(16n, m), 16n, WP.word_cat(16n, m, d, t)),
    Equal.cong(Word(Nat.add(m, 16n)), Word(Nat.add(16n, Nat.add(m, 16n))),
      w => WP.word_cat(16n, Nat.add(m, 16n), d, w), p_t, WP.word_zext(m, 16n, t), ih),
    Equal.sym(Word(Nat.add(16n, Nat.add(m, 16n))),
      WP.word_zext(Nat.add(16n, m), 16n, WP.word_cat(16n, m, d, t)),
      WP.word_cat(16n, Nat.add(m, 16n), d, WP.word_zext(m, 16n, t)),
      word_zext_cat16(m, 16n, d, t)))

def pack_padded_zero_16(+v: LimbVec(16n)) ->
  {pack_padded(16n, v, Word.zero(16n)) == WP.word_zext(256n, 16n, pack_limbs(16n, v)) : Word(272n)}:
  match v:
    case LVCon{+d0, LVCon{+d1, LVCon{+d2, LVCon{+d3, LVCon{+d4, LVCon{+d5, LVCon{+d6, LVCon{+d7,
         LVCon{+d8, LVCon{+d9, LVCon{+d10, LVCon{+d11, LVCon{+d12, LVCon{+d13, LVCon{+d14, LVCon{+d15, LVNil{}}}}}}}}}}}}}}}}}:
      +v0  = {LVNil{} : LimbVec(0n)}
      +v1  = {LVCon{d15, v0}  : LimbVec(1n)}
      +v2  = {LVCon{d14, v1}  : LimbVec(2n)}
      +v3  = {LVCon{d13, v2}  : LimbVec(3n)}
      +v4  = {LVCon{d12, v3}  : LimbVec(4n)}
      +v5  = {LVCon{d11, v4}  : LimbVec(5n)}
      +v6  = {LVCon{d10, v5}  : LimbVec(6n)}
      +v7  = {LVCon{d9,  v6}  : LimbVec(7n)}
      +v8  = {LVCon{d8,  v7}  : LimbVec(8n)}
      +v9  = {LVCon{d7,  v8}  : LimbVec(9n)}
      +v10 = {LVCon{d6,  v9}  : LimbVec(10n)}
      +v11 = {LVCon{d5,  v10} : LimbVec(11n)}
      +v12 = {LVCon{d4,  v11} : LimbVec(12n)}
      +v13 = {LVCon{d3,  v12} : LimbVec(13n)}
      +v14 = {LVCon{d2,  v13} : LimbVec(14n)}
      +v15 = {LVCon{d1,  v14} : LimbVec(15n)}
      +h1  = pack_padded_zero_step(0n,   d15, WNil{},               Word.zero(16n),                    {==})
      +h2  = pack_padded_zero_step(16n,  d14, pack_limbs(1n,  v1),  pack_padded(1n,  v1,  Word.zero(16n)), h1)
      +h3  = pack_padded_zero_step(32n,  d13, pack_limbs(2n,  v2),  pack_padded(2n,  v2,  Word.zero(16n)), h2)
      +h4  = pack_padded_zero_step(48n,  d12, pack_limbs(3n,  v3),  pack_padded(3n,  v3,  Word.zero(16n)), h3)
      +h5  = pack_padded_zero_step(64n,  d11, pack_limbs(4n,  v4),  pack_padded(4n,  v4,  Word.zero(16n)), h4)
      +h6  = pack_padded_zero_step(80n,  d10, pack_limbs(5n,  v5),  pack_padded(5n,  v5,  Word.zero(16n)), h5)
      +h7  = pack_padded_zero_step(96n,  d9,  pack_limbs(6n,  v6),  pack_padded(6n,  v6,  Word.zero(16n)), h6)
      +h8  = pack_padded_zero_step(112n, d8,  pack_limbs(7n,  v7),  pack_padded(7n,  v7,  Word.zero(16n)), h7)
      +h9  = pack_padded_zero_step(128n, d7,  pack_limbs(8n,  v8),  pack_padded(8n,  v8,  Word.zero(16n)), h8)
      +h10 = pack_padded_zero_step(144n, d6,  pack_limbs(9n,  v9),  pack_padded(9n,  v9,  Word.zero(16n)), h9)
      +h11 = pack_padded_zero_step(160n, d5,  pack_limbs(10n, v10), pack_padded(10n, v10, Word.zero(16n)), h10)
      +h12 = pack_padded_zero_step(176n, d4,  pack_limbs(11n, v11), pack_padded(11n, v11, Word.zero(16n)), h11)
      +h13 = pack_padded_zero_step(192n, d3,  pack_limbs(12n, v12), pack_padded(12n, v12, Word.zero(16n)), h12)
      +h14 = pack_padded_zero_step(208n, d2,  pack_limbs(13n, v13), pack_padded(13n, v13, Word.zero(16n)), h13)
      +h15 = pack_padded_zero_step(224n, d1,  pack_limbs(14n, v14), pack_padded(14n, v14, Word.zero(16n)), h14)
      pack_padded_zero_step(240n, d0, pack_limbs(15n, v15), pack_padded(15n, v15, Word.zero(16n)), h15)

def pack_padded_zero_17(+v: LimbVec(17n)) ->
  {pack_padded(17n, v, Word.zero(16n)) == WP.word_zext(272n, 16n, pack_limbs(17n, v)) : Word(288n)}:
  match v:
    case LVCon{+d0, +rest}:
      pack_padded_zero_step(256n, d0, pack_limbs(16n, rest), pack_padded(16n, rest, Word.zero(16n)), pack_padded_zero_16(rest))

def scalar16_val288_eq_zext(+a: LimbVec(16n)) ->
  {scalar16_val288(a) == WP.word_zext(256n, 32n, scalar16_val256(a)) : Word(288n)}:
  Equal.trans(Word(288n),
    pack_padded(17n, lv_snoc(16n, a, Word.zero(16n)), Word.zero(16n)),
    WP.word_zext(272n, 16n, pack_padded(16n, a, Word.zero(16n))),
    WP.word_zext(256n, 32n, scalar16_val256(a)),
    pack_padded_zero_17(lv_snoc(16n, a, Word.zero(16n))),
    Equal.trans(Word(288n),
      WP.word_zext(272n, 16n, pack_padded(16n, a, Word.zero(16n))),
      WP.word_zext(272n, 16n, WP.word_zext(256n, 16n, scalar16_val256(a))),
      WP.word_zext(256n, 32n, scalar16_val256(a)),
      Equal.cong(Word(272n), Word(288n), z => WP.word_zext(272n, 16n, z),
        pack_padded(16n, a, Word.zero(16n)), WP.word_zext(256n, 16n, scalar16_val256(a)), pack_padded_zero_16(a)),
      word_zext_lv16(16n, 16n, a)))

def row16_val288_eq_zext(+rn: Row16) ->
  {row16_val288(rn) == WP.word_zext(272n, 16n, row16_val272(rn)) : Word(288n)}:
  match rn:
    case Row16{+rlo, +rhi}:
      pack_padded_zero_17(lv_snoc(16n, rlo, rhi))

def row16_zext_assoc(+pad: Nat, +rn: Row16) ->
  {WP.word_zext(288n, pad, row16_val288(rn)) == WP.word_zext(272n, Nat.add(16n, pad), row16_val272(rn)) : Word(Nat.add(288n, pad))}:
  match rn:
    case Row16{+rlo, +rhi}:
      +v17 = lv_snoc(16n, rlo, rhi)
      Equal.trans(Word(Nat.add(288n, pad)),
        WP.word_zext(288n, pad, pack_padded(17n, v17, Word.zero(16n))),
        WP.word_zext(288n, pad, WP.word_zext(272n, 16n, pack_limbs(17n, v17))),
        WP.word_zext(272n, Nat.add(16n, pad), pack_limbs(17n, v17)),
        Equal.cong(Word(288n), Word(Nat.add(288n, pad)), z => WP.word_zext(288n, pad, z),
          pack_padded(17n, v17, Word.zero(16n)), WP.word_zext(272n, 16n, pack_limbs(17n, v17)), pack_padded_zero_17(v17)),
        word_zext_lv17(16n, pad, v17))

def cios_row_word_lift(+pad: Nat, +r: Row16, +a: LimbVec(16n), +bi: Word(16n),
  +hr: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool},
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Word.add(Nat.add(288n, pad),
     Word.add(Nat.add(288n, pad),
       WP.word_zext(288n, pad, row16_val288(r)),
       Word.mul(Nat.add(288n, pad), WP.word_zext(288n, pad, scalar16_val288(a)), WP.word_zext(16n, Nat.add(272n, pad), bi))),
     Word.mul(Nat.add(288n, pad),
       WP.word_zext(16n, Nat.add(272n, pad), row_model_m(cios_row_model(r, a, bi))),
       WP.word_zext(288n, pad, n_val288()))) ==
   WP.word_shl_iter(16n, Nat.add(288n, pad),
     WP.word_zext(288n, pad, row16_val288(row_model_next(cios_row_model(r, a, bi))))) : Word(Nat.add(288n, pad))}:
  +w = Nat.add(288n, pad)
  +T = row16_val288(r)
  +A = scalar16_val288(a)
  +B = WP.word_zext(16n, 272n, bi)
  +P = Word.mul(288n, A, B)
  +rm = cios_row_model(r, a, bi)
  +m = row_model_m(rm)
  +rn = row_model_next(rm)
  +Q = Word.mul(288n, WP.word_zext(16n, 272n, m), n_val288())
  +N = n_val288()
  +TN = two_n_val288()
  +SN = WP.word_shl_iter(16n, 288n, N)
  +hT_cmp = Equal.trans(Cmp, Word.cmp(288n, T, TN),
    Word.cmp(288n, WP.word_zext(272n, 16n, row16_val272(r)), WP.word_zext(272n, 16n, two_n_val272())),
    Word.cmp(272n, row16_val272(r), two_n_val272()),
    Equal.cong(Word(288n), Cmp, z => Word.cmp(288n, z, TN), T, WP.word_zext(272n, 16n, row16_val272(r)), row16_val288_eq_zext(r)),
    WP.word_cmp_zext(272n, 16n, row16_val272(r), two_n_val272()))
  +hT_lt = Equal.trans(Bool, WP.word_lt(288n, T, TN), WP.word_lt(272n, row16_val272(r), two_n_val272()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(288n, T, TN), Word.cmp(272n, row16_val272(r), two_n_val272()), hT_cmp), hr)
  +hT_le = WP.word_lt_imp_le(288n, T, TN, hT_lt)
  +ha_cmp = Equal.trans(Cmp, Word.cmp(288n, A, N),
    Word.cmp(288n, WP.word_zext(256n, 32n, scalar16_val256(a)), WP.word_zext(256n, 32n, n_val256())),
    Word.cmp(256n, scalar16_val256(a), n_val256()),
    Equal.cong(Word(288n), Cmp, z => Word.cmp(288n, z, N), A, WP.word_zext(256n, 32n, scalar16_val256(a)), scalar16_val288_eq_zext(a)),
    WP.word_cmp_zext(256n, 32n, scalar16_val256(a), n_val256()))
  +ha_lt288 = Equal.trans(Bool, WP.word_lt(288n, A, N), WP.word_lt(256n, scalar16_val256(a), n_val256()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(288n, A, N), Word.cmp(256n, scalar16_val256(a), n_val256()), ha_cmp), ha)
  +ha_le = WP.word_lt_imp_le(288n, A, N, ha_lt288)
  +hP_le = mul_a_bi_le_shl_n(a, bi, ha_le)
  +hQ_le = mul16_le_shl_n(m)
  +hnc1 = WP.word_add_carry_mono(288n, T, TN, P, SN, hT_le, hP_le, {==})
  +hTP_le = WP.word_add_le_mono(288n, T, TN, P, SN, hT_le, hP_le, {==})
  +hnc2 = WP.word_add_carry_mono(288n, Word.add(288n, T, P), Word.add(288n, TN, SN), Q, SN, hTP_le, hQ_le, {==})
  +hsafe_a = WP.word_shl_safe_mono(16n, 288n, A, N, ha_le, {==})
  +hP_lift = Equal.trans(Word(w),
    WP.word_zext(288n, pad, P),
    WP.word_zext(288n, pad, Word.mul(288n, B, A)),
    Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi)),
    Equal.cong(Word(288n), Word(w), z => WP.word_zext(288n, pad, z), P, Word.mul(288n, B, A), WP.word_mul_comm(288n, A, B)),
    Equal.trans(Word(w),
      WP.word_zext(288n, pad, Word.mul(288n, B, A)),
      Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), bi), WP.word_zext(288n, pad, A)),
      Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi)),
      mul16_zext_lift(pad, bi, A, hsafe_a),
      WP.word_mul_comm(w, WP.word_zext(16n, Nat.add(272n, pad), bi), WP.word_zext(288n, pad, A))))
  +hQ_lift = mul16_zext_lift(pad, m, N, {==})
  +hadd_lift = Equal.trans(Word(w),
    WP.word_zext(288n, pad, Word.add(288n, Word.add(288n, T, P), Q)),
    Word.add(w, WP.word_zext(288n, pad, Word.add(288n, T, P)), WP.word_zext(288n, pad, Q)),
    Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))),
      Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), m), WP.word_zext(288n, pad, N))),
    Equal.sym(Word(w), Word.add(w, WP.word_zext(288n, pad, Word.add(288n, T, P)), WP.word_zext(288n, pad, Q)),
      WP.word_zext(288n, pad, Word.add(288n, Word.add(288n, T, P), Q)),
      WP.word_add_zext_no_carry(288n, pad, Word.add(288n, T, P), Q, hnc2)),
    Equal.trans(Word(w),
      Word.add(w, WP.word_zext(288n, pad, Word.add(288n, T, P)), WP.word_zext(288n, pad, Q)),
      Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), WP.word_zext(288n, pad, P)), WP.word_zext(288n, pad, Q)),
      Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))),
        Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), m), WP.word_zext(288n, pad, N))),
      Equal.cong(Word(w), Word(w), z => Word.add(w, z, WP.word_zext(288n, pad, Q)),
        WP.word_zext(288n, pad, Word.add(288n, T, P)),
        Word.add(w, WP.word_zext(288n, pad, T), WP.word_zext(288n, pad, P)),
        Equal.sym(Word(w), Word.add(w, WP.word_zext(288n, pad, T), WP.word_zext(288n, pad, P)),
          WP.word_zext(288n, pad, Word.add(288n, T, P)), WP.word_add_zext_no_carry(288n, pad, T, P, hnc1))),
      Equal.trans(Word(w),
        Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), WP.word_zext(288n, pad, P)), WP.word_zext(288n, pad, Q)),
        Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))), WP.word_zext(288n, pad, Q)),
        Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))),
          Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), m), WP.word_zext(288n, pad, N))),
        Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), z), WP.word_zext(288n, pad, Q)),
          WP.word_zext(288n, pad, P), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi)), hP_lift),
        Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))), z),
          WP.word_zext(288n, pad, Q), Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), m), WP.word_zext(288n, pad, N)), hQ_lift))))
  +hrow_zext = Equal.cong(Word(288n), Word(w), z => WP.word_zext(288n, pad, z),
    Word.add(288n, Word.add(288n, T, P), Q), WP.word_shl_k(16n, 272n, row16_val272(rn)), cios_row_word288_eq(r, a, bi))
  +hrn_assoc = row16_zext_assoc(pad, rn)
  +hrhs = Equal.trans(Word(w),
    WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, row16_val272(rn))),
    WP.word_shl_iter(16n, w, WP.word_zext(272n, Nat.add(16n, pad), row16_val272(rn))),
    WP.word_shl_iter(16n, w, WP.word_zext(288n, pad, row16_val288(rn))),
    word_zext_288_shl16_eq_iter(pad, row16_val272(rn)),
    Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(16n, w, z),
      WP.word_zext(272n, Nat.add(16n, pad), row16_val272(rn)),
      WP.word_zext(288n, pad, row16_val288(rn)),
      Equal.sym(Word(w), WP.word_zext(288n, pad, row16_val288(rn)), WP.word_zext(272n, Nat.add(16n, pad), row16_val272(rn)), hrn_assoc)))
  Equal.trans(Word(w),
    Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))),
      Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), m), WP.word_zext(288n, pad, N))),
    WP.word_zext(288n, pad, Word.add(288n, Word.add(288n, T, P), Q)),
    WP.word_shl_iter(16n, w, WP.word_zext(288n, pad, row16_val288(rn))),
    Equal.sym(Word(w), WP.word_zext(288n, pad, Word.add(288n, Word.add(288n, T, P), Q)),
      Word.add(w, Word.add(w, WP.word_zext(288n, pad, T), Word.mul(w, WP.word_zext(288n, pad, A), WP.word_zext(16n, Nat.add(272n, pad), bi))),
        Word.mul(w, WP.word_zext(16n, Nat.add(272n, pad), m), WP.word_zext(288n, pad, N))),
      hadd_lift),
    Equal.trans(Word(w),
      WP.word_zext(288n, pad, Word.add(288n, Word.add(288n, T, P), Q)),
      WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, row16_val272(rn))),
      WP.word_shl_iter(16n, w, WP.word_zext(288n, pad, row16_val288(rn))),
      hrow_zext, hrhs))

# --- Emitted 16-row CIOS runner & inductive multi-row composition model ---

def cios_rows_emitted(k: Nat, st: Scalar.RowState, +a: Scalar.Scalar256, bs: U32Vec(k)) -> Scalar.RowState:
  match k:
    case 0n: st
    case 1n+p:
      match bs:
        case UVCon{bi, brest}:
          cios_rows_emitted(p, cios_row_emitted(st, a, bi), a, brest)

def mont256s_pre_sub_from_rows(+a: Scalar.Scalar256, +b: Scalar.Scalar256) -> Scalar.RowState:
  match b:
    case Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15}:
      +st0 = cios_row0_emitted(a, b0)
      +rest = {UVCon{b1, UVCon{b2, UVCon{b3, UVCon{b4, UVCon{b5, UVCon{b6, UVCon{b7,
               UVCon{b8, UVCon{b9, UVCon{b10, UVCon{b11, UVCon{b12, UVCon{b13, UVCon{b14, UVCon{b15, UVNil{}}}}}}}}}}}}}}}} : U32Vec(15n)}
      cios_rows_emitted(15n, st0, a, rest)

def mont256s_from_rows_eq_pre_sub(+a: Scalar.Scalar256, +b: Scalar.Scalar256) ->
  {mont256s_from_rows(a, b) == row_state_cond_sub_n(mont256s_pre_sub_from_rows(a, b)) : Scalar.Scalar256}:
  match b:
    case Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15}:
      {==}

type CiosRowsModelOut<k: Nat> is Data:
  CiosRowsModelOut{final_row: Row16, m_limbs: LimbVec(k)}

def cios_rows_model_final(k: Nat, out: CiosRowsModelOut<k>) -> Row16:
  match out:
    case CiosRowsModelOut{rf, _}: rf

def cios_rows_model_ms(k: Nat, out: CiosRowsModelOut<k>) -> LimbVec(k):
  match out:
    case CiosRowsModelOut{_, ms}: ms

def cios_rows_model(k: Nat, r: Row16, +a: LimbVec(16n), bs: LimbVec(k)) -> CiosRowsModelOut<k>:
  match k:
    case 0n:
      match bs:
        case LVNil{}: CiosRowsModelOut{r, LVNil{}}
    case 1n++p:
      match bs:
        case LVCon{b0, brest}:
          +rm = cios_row_model(r, a, b0)
          +rec = cios_rows_model(p, row_model_next(rm), a, brest)
          CiosRowsModelOut{cios_rows_model_final(p, rec), LVCon{row_model_m(rm), cios_rows_model_ms(p, rec)}}

def pack_lv_ext(k: Nat, +pad: Nat, v: LimbVec(k)) -> Word(Nat.add(288n, pad)):
  match k:
    case 0n: Word.zero(Nat.add(288n, pad))
    case 1n+p:
      match v:
        case LVCon{d, rest}:
          Word.add(Nat.add(288n, pad),
            WP.word_zext(16n, Nat.add(272n, pad), d),
            WP.word_shl_iter(16n, Nat.add(288n, pad), pack_lv_ext(p, pad, rest)))

# Algebra helper: (T + a*b0 + m0*n) + a*B' + M'*n == T + a*(b0 + B') + (m0 + M')*n
def ring_step_reassoc(+w: Nat, +T: Word(w), +a: Word(w), +b0: Word(w), +B1: Word(w), +m0: Word(w), +M1: Word(w), +N: Word(w)) ->
  {Word.add(w,
     Word.add(w, Word.add(w, Word.add(w, T, Word.mul(w, a, b0)), Word.mul(w, m0, N)), Word.mul(w, a, B1)),
     Word.mul(w, M1, N)) ==
   Word.add(w,
     Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))),
     Word.mul(w, Word.add(w, m0, M1), N)) : Word(w)}:
  +ab0 = Word.mul(w, a, b0)
  +aB1 = Word.mul(w, a, B1)
  +m0N = Word.mul(w, m0, N)
  +M1N = Word.mul(w, M1, N)
  +s0 = WP.word_add_assoc(w, Word.add(w, Word.add(w, T, ab0), m0N), aB1, M1N)
  +s1 = WP.word_add_swap_mid(w, Word.add(w, T, ab0), m0N, aB1, M1N)
  +s2 = Equal.cong(Word(w), Word(w), z => Word.add(w, z, Word.add(w, m0N, M1N)),
    Word.add(w, Word.add(w, T, ab0), aB1), Word.add(w, T, Word.add(w, ab0, aB1)),
    WP.word_add_assoc(w, T, ab0, aB1))
  +h_da = Equal.sym(Word(w), Word.mul(w, a, Word.add(w, b0, B1)), Word.add(w, ab0, aB1),
    Equal.trans(Word(w), Word.mul(w, a, Word.add(w, b0, B1)), Word.mul(w, Word.add(w, b0, B1), a), Word.add(w, ab0, aB1),
      WP.word_mul_comm(w, a, Word.add(w, b0, B1)),
      Equal.trans(Word(w), Word.mul(w, Word.add(w, b0, B1), a),
        Word.add(w, Word.mul(w, b0, a), Word.mul(w, B1, a)), Word.add(w, ab0, aB1),
        WP.word_mul_distrib_l(w, b0, B1, a),
        Equal.trans(Word(w), Word.add(w, Word.mul(w, b0, a), Word.mul(w, B1, a)),
          Word.add(w, ab0, Word.mul(w, B1, a)), Word.add(w, ab0, aB1),
          Equal.cong(Word(w), Word(w), z => Word.add(w, z, Word.mul(w, B1, a)), Word.mul(w, b0, a), ab0, WP.word_mul_comm(w, b0, a)),
          Equal.cong(Word(w), Word(w), z => Word.add(w, ab0, z), Word.mul(w, B1, a), aB1, WP.word_mul_comm(w, B1, a))))))
  +h_dn = Equal.sym(Word(w), Word.mul(w, Word.add(w, m0, M1), N), Word.add(w, m0N, M1N),
    WP.word_mul_distrib_l(w, m0, M1, N))
  +s3 = Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, T, z), Word.add(w, m0N, M1N)),
    Word.add(w, ab0, aB1), Word.mul(w, a, Word.add(w, b0, B1)), h_da)
  +s4 = Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))), z),
    Word.add(w, m0N, M1N), Word.mul(w, Word.add(w, m0, M1), N), h_dn)
  Equal.trans(Word(w),
    Word.add(w, Word.add(w, Word.add(w, Word.add(w, T, ab0), m0N), aB1), M1N),
    Word.add(w, Word.add(w, Word.add(w, T, ab0), m0N), Word.add(w, aB1, M1N)),
    Word.add(w, Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))), Word.mul(w, Word.add(w, m0, M1), N)),
    s0, Equal.trans(Word(w),
      Word.add(w, Word.add(w, Word.add(w, T, ab0), m0N), Word.add(w, aB1, M1N)),
      Word.add(w, Word.add(w, Word.add(w, T, ab0), aB1), Word.add(w, m0N, M1N)),
      Word.add(w, Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))), Word.mul(w, Word.add(w, m0, M1), N)),
      s1, Equal.trans(Word(w),
        Word.add(w, Word.add(w, Word.add(w, T, ab0), aB1), Word.add(w, m0N, M1N)),
        Word.add(w, Word.add(w, T, Word.add(w, ab0, aB1)), Word.add(w, m0N, M1N)),
        Word.add(w, Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))), Word.mul(w, Word.add(w, m0, M1), N)),
        s2, Equal.trans(Word(w),
          Word.add(w, Word.add(w, T, Word.add(w, ab0, aB1)), Word.add(w, m0N, M1N)),
          Word.add(w, Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))), Word.add(w, m0N, M1N)),
          Word.add(w, Word.add(w, T, Word.mul(w, a, Word.add(w, b0, B1))), Word.mul(w, Word.add(w, m0, M1), N)),
          s3, s4))))

type CiosRowsProof<+k: Nat, +pad: Nat, +r: Row16, +a: LimbVec(16n), +bs: LimbVec(k)> is Type:
  CiosRowsOk{
    emitted_eq: {cios_rows_emitted(k, row16_to_state(r), lv16_to_scalar(a), lv_to_u32v(k, bs)) ==
      row16_to_state(cios_rows_model_final(k, cios_rows_model(k, r, a, bs))) : Scalar.RowState},
    final_lt_2n: {WP.word_lt(272n, row16_val272(cios_rows_model_final(k, cios_rows_model(k, r, a, bs))), two_n_val272()) == True{} : Bool},
    ring_eq: {Word.add(Nat.add(288n, pad),
      Word.add(Nat.add(288n, pad),
        WP.word_zext(288n, pad, row16_val288(r)),
        Word.mul(Nat.add(288n, pad), WP.word_zext(288n, pad, scalar16_val288(a)), pack_lv_ext(k, pad, bs))),
      Word.mul(Nat.add(288n, pad),
        pack_lv_ext(k, pad, cios_rows_model_ms(k, cios_rows_model(k, r, a, bs))),
        WP.word_zext(288n, pad, n_val288()))) ==
      WP.word_shl_iter(mul16(k), Nat.add(288n, pad),
        WP.word_zext(288n, pad, row16_val288(cios_rows_model_final(k, cios_rows_model(k, r, a, bs))))) : Word(Nat.add(288n, pad))}
  }

def cios_rows_compose.step(+p: Nat, +pad: Nat, +r: Row16, +a: LimbVec(16n), +b0: Word(16n), +brest: LimbVec(p),
  row_pf: CiosRowProof<r, a, b0>,
  +hrow_lift: {Word.add(Nat.add(288n, pad),
      Word.add(Nat.add(288n, pad),
        WP.word_zext(288n, pad, row16_val288(r)),
        Word.mul(Nat.add(288n, pad), WP.word_zext(288n, pad, scalar16_val288(a)), WP.word_zext(16n, Nat.add(272n, pad), b0))),
      Word.mul(Nat.add(288n, pad),
        WP.word_zext(16n, Nat.add(272n, pad), row_model_m(cios_row_model(r, a, b0))),
        WP.word_zext(288n, pad, n_val288()))) ==
      WP.word_shl_iter(16n, Nat.add(288n, pad),
        WP.word_zext(288n, pad, row16_val288(row_model_next(cios_row_model(r, a, b0))))) : Word(Nat.add(288n, pad))},
  rec_pf: CiosRowsProof<p, pad, row_model_next(cios_row_model(r, a, b0)), a, brest>) ->
  CiosRowsProof<1n+p, pad, r, a, LVCon{b0, brest}>:
  match row_pf:
    case CiosRowOk{_, +hnx0, _, _, _, _, _, _, _, _}:
      match rec_pf:
        case CiosRowsOk{+hem_rec, +hlt_rec, +hring_rec}:
          +w = Nat.add(288n, pad)
          +rm = cios_row_model(r, a, b0)
          +r1 = row_model_next(rm)
          +m0 = row_model_m(rm)
          +rec = cios_rows_model(p, r1, a, brest)
          +rf = cios_rows_model_final(p, rec)
          +mrest = cios_rows_model_ms(p, rec)
          +hem = Equal.trans(Scalar.RowState,
            cios_rows_emitted(p, cios_row_emitted(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(b0)), lv16_to_scalar(a), lv_to_u32v(p, brest)),
            cios_rows_emitted(p, row16_to_state(r1), lv16_to_scalar(a), lv_to_u32v(p, brest)),
            row16_to_state(rf),
            Equal.cong(Scalar.RowState, Scalar.RowState, st => cios_rows_emitted(p, st, lv16_to_scalar(a), lv_to_u32v(p, brest)),
              cios_row_emitted(row16_to_state(r), lv16_to_scalar(a), w16_to_u32(b0)), row16_to_state(r1), hnx0),
            hem_rec)
          +T = WP.word_zext(288n, pad, row16_val288(r))
          +T1 = WP.word_zext(288n, pad, row16_val288(r1))
          +Tf = WP.word_zext(288n, pad, row16_val288(rf))
          +A = WP.word_zext(288n, pad, scalar16_val288(a))
          +N = WP.word_zext(288n, pad, n_val288())
          +b0z = WP.word_zext(16n, Nat.add(272n, pad), b0)
          +m0z = WP.word_zext(16n, Nat.add(272n, pad), m0)
          +Brest = pack_lv_ext(p, pad, brest)
          +Mrest = pack_lv_ext(p, pad, mrest)
          +B1 = WP.word_shl_iter(16n, w, Brest)
          +M1 = WP.word_shl_iter(16n, w, Mrest)
          # Apply shl_iter(16n) to hring_rec
          +hshl_rec = Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(16n, w, z),
            Word.add(w, Word.add(w, T1, Word.mul(w, A, Brest)), Word.mul(w, Mrest, N)),
            WP.word_shl_iter(mul16(p), w, Tf), hring_rec)
          +hd1 = word_shl_iter_add(16n, w, Word.add(w, T1, Word.mul(w, A, Brest)), Word.mul(w, Mrest, N))
          +hd2 = Equal.cong(Word(w), Word(w), z => Word.add(w, z, WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
            WP.word_shl_iter(16n, w, Word.add(w, T1, Word.mul(w, A, Brest))),
            Word.add(w, WP.word_shl_iter(16n, w, T1), WP.word_shl_iter(16n, w, Word.mul(w, A, Brest))),
            word_shl_iter_add(16n, w, T1, Word.mul(w, A, Brest)))
          +hd3 = Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), z), WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
            WP.word_shl_iter(16n, w, Word.mul(w, A, Brest)), Word.mul(w, A, B1), word_shl_iter_mul_r(16n, w, A, Brest))
          +hd4 = Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), z),
            WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N)), Word.mul(w, M1, N), word_shl_iter_mul_l(16n, w, Mrest, N))
          +hlhs_shl = Equal.trans(Word(w),
            WP.word_shl_iter(16n, w, Word.add(w, Word.add(w, T1, Word.mul(w, A, Brest)), Word.mul(w, Mrest, N))),
            Word.add(w, WP.word_shl_iter(16n, w, Word.add(w, T1, Word.mul(w, A, Brest))), WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
            Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
            hd1, Equal.trans(Word(w),
              Word.add(w, WP.word_shl_iter(16n, w, Word.add(w, T1, Word.mul(w, A, Brest))), WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
              Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), WP.word_shl_iter(16n, w, Word.mul(w, A, Brest))), WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
              Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
              hd2, Equal.trans(Word(w),
                Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), WP.word_shl_iter(16n, w, Word.mul(w, A, Brest))), WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
                Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), WP.word_shl_iter(16n, w, Word.mul(w, Mrest, N))),
                Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
                hd3, hd4)))
          +hcomp = Equal.trans(Word(w),
            WP.word_shl_iter(16n, w, WP.word_shl_iter(mul16(p), w, Tf)),
            WP.word_shl_iter(Nat.add(mul16(p), 16n), w, Tf),
            WP.word_shl_iter(Nat.add(16n, mul16(p)), w, Tf),
            word_shl_iter_compose(mul16(p), 16n, w, Tf),
            Equal.cong(Nat, Word(w), n => WP.word_shl_iter(n, w, Tf), Nat.add(mul16(p), 16n), Nat.add(16n, mul16(p)), nat_add_comm(mul16(p), 16n)))
          +hmid = Equal.trans(Word(w),
            Word.add(w, Word.add(w, Word.add(w, Word.add(w, T, Word.mul(w, A, b0z)), Word.mul(w, m0z, N)), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
            Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
            WP.word_shl_iter(Nat.add(16n, mul16(p)), w, Tf),
            Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, z, Word.mul(w, A, B1)), Word.mul(w, M1, N)),
              Word.add(w, Word.add(w, T, Word.mul(w, A, b0z)), Word.mul(w, m0z, N)), WP.word_shl_iter(16n, w, T1), hrow_lift),
            Equal.trans(Word(w),
              Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
              WP.word_shl_iter(16n, w, Word.add(w, Word.add(w, T1, Word.mul(w, A, Brest)), Word.mul(w, Mrest, N))),
              WP.word_shl_iter(Nat.add(16n, mul16(p)), w, Tf),
              Equal.sym(Word(w),
                WP.word_shl_iter(16n, w, Word.add(w, Word.add(w, T1, Word.mul(w, A, Brest)), Word.mul(w, Mrest, N))),
                Word.add(w, Word.add(w, WP.word_shl_iter(16n, w, T1), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
                hlhs_shl),
              Equal.trans(Word(w),
                WP.word_shl_iter(16n, w, Word.add(w, Word.add(w, T1, Word.mul(w, A, Brest)), Word.mul(w, Mrest, N))),
                WP.word_shl_iter(16n, w, WP.word_shl_iter(mul16(p), w, Tf)),
                WP.word_shl_iter(Nat.add(16n, mul16(p)), w, Tf),
                hshl_rec, hcomp)))
          +hring = Equal.trans(Word(w),
            Word.add(w, Word.add(w, T, Word.mul(w, A, Word.add(w, b0z, B1))), Word.mul(w, Word.add(w, m0z, M1), N)),
            Word.add(w, Word.add(w, Word.add(w, Word.add(w, T, Word.mul(w, A, b0z)), Word.mul(w, m0z, N)), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
            WP.word_shl_iter(Nat.add(16n, mul16(p)), w, Tf),
            Equal.sym(Word(w),
              Word.add(w, Word.add(w, Word.add(w, Word.add(w, T, Word.mul(w, A, b0z)), Word.mul(w, m0z, N)), Word.mul(w, A, B1)), Word.mul(w, M1, N)),
              Word.add(w, Word.add(w, T, Word.mul(w, A, Word.add(w, b0z, B1))), Word.mul(w, Word.add(w, m0z, M1), N)),
              ring_step_reassoc(w, T, A, b0z, B1, m0z, M1, N)),
            hmid)
          CiosRowsOk{hem, hlt_rec, hring}

def cios_rows_compose(k: Nat, +pad: Nat, +r: Row16, +a: LimbVec(16n), +bs: LimbVec(k),
  +hr: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool},
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  CiosRowsProof<k, pad, r, a, bs>:
  match k:
    case 0n:
      match bs:
        case LVNil{}:
          +w = Nat.add(288n, pad)
          +T = WP.word_zext(288n, pad, row16_val288(r))
          +A = WP.word_zext(288n, pad, scalar16_val288(a))
          +N = WP.word_zext(288n, pad, n_val288())
          +h0 = Equal.trans(Word(w),
            Word.add(w, Word.add(w, T, Word.mul(w, A, Word.zero(w))), Word.mul(w, Word.zero(w), N)),
            Word.add(w, Word.add(w, T, Word.zero(w)), Word.zero(w)),
            T,
            Equal.trans(Word(w),
              Word.add(w, Word.add(w, T, Word.mul(w, A, Word.zero(w))), Word.mul(w, Word.zero(w), N)),
              Word.add(w, Word.add(w, T, Word.zero(w)), Word.mul(w, Word.zero(w), N)),
              Word.add(w, Word.add(w, T, Word.zero(w)), Word.zero(w)),
              Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, T, z), Word.mul(w, Word.zero(w), N)),
                Word.mul(w, A, Word.zero(w)), Word.zero(w), WP.word_mul_zero_r(w, A)),
              Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, T, Word.zero(w)), z),
                Word.mul(w, Word.zero(w), N), Word.zero(w), WP.word_mul_zero_l(w, N))),
            Equal.trans(Word(w), Word.add(w, Word.add(w, T, Word.zero(w)), Word.zero(w)), Word.add(w, T, Word.zero(w)), T,
              WP.word_add_zero_r(w, Word.add(w, T, Word.zero(w))), WP.word_add_zero_r(w, T)))
          CiosRowsOk{{==}, hr, h0}
    case 1n++p:
      match bs:
        case LVCon{+b0, +brest}:
          +hlt2n = cios_row_next_lt_2n(r, a, b0, hr, ha)
          cios_rows_compose.step(p, pad, r, a, b0, brest,
            cios_row_emitted_correct(r, a, b0, hr, ha),
            cios_row_word_lift(pad, r, a, b0, hr, ha),
            cios_rows_compose(p, pad, row_model_next(cios_row_model(r, a, b0)), a, brest, hlt2n, ha))

# --- Bridge pack_lv_ext(16n, pad, v) == WP.word_zext(288n, pad, scalar16_val288(v)) ---

def pack_lv_ext_step(+pad: Nat, +d: Word(16n), +t: Word(272n)) ->
  {Word.add(Nat.add(288n, pad),
     WP.word_zext(16n, Nat.add(272n, pad), d),
     WP.word_shl_iter(16n, Nat.add(288n, pad), WP.word_zext(272n, Nat.add(16n, pad), t))) ==
   WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t)) : Word(Nat.add(288n, pad))}:
  +m = Nat.add(272n, pad)
  +w = Nat.add(288n, pad)
  +s1 = Equal.cong(Word(w), Word(w), z => Word.add(w, WP.word_zext(16n, m, d), z),
    WP.word_shl_iter(16n, w, WP.word_zext(272n, Nat.add(16n, pad), t)),
    WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, t)),
    Equal.sym(Word(w), WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, t)),
      WP.word_shl_iter(16n, w, WP.word_zext(272n, Nat.add(16n, pad), t)),
      word_zext_288_shl16_eq_iter(pad, t)))
  # WP.word_zext(288n, pad, WP.word_shl_k(16n, 272n, t)) is def-eq to WP.word_shl_k(16n, m, WP.word_zext(272n, pad, t))
  +s2 = WP.word_cat_eq_add(16n, m, d, WP.word_zext(272n, pad, t))
  +s3 = Equal.sym(Word(w), WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t)),
    WP.word_cat(16n, m, d, WP.word_zext(272n, pad, t)), word_zext_cat16(272n, pad, d, t))
  Equal.trans(Word(w),
    Word.add(w, WP.word_zext(16n, m, d), WP.word_shl_iter(16n, w, WP.word_zext(272n, Nat.add(16n, pad), t))),
    Word.add(w, WP.word_zext(16n, m, d), WP.word_shl_k(16n, m, WP.word_zext(272n, pad, t))),
    WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t)),
    s1, Equal.trans(Word(w),
      Word.add(w, WP.word_zext(16n, m, d), WP.word_shl_k(16n, m, WP.word_zext(272n, pad, t))),
      WP.word_cat(16n, m, d, WP.word_zext(272n, pad, t)),
      WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t)), s2, s3))

def pack_lv_ext_lift_step(+pad: Nat, +d: Word(16n), +t: Word(272n), +e: Word(Nat.add(288n, pad)),
  +he: {e == WP.word_zext(272n, Nat.add(16n, pad), t) : Word(Nat.add(288n, pad))}) ->
  {Word.add(Nat.add(288n, pad),
     WP.word_zext(16n, Nat.add(272n, pad), d),
     WP.word_shl_iter(16n, Nat.add(288n, pad), e)) ==
   WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t)) : Word(Nat.add(288n, pad))}:
  +w = Nat.add(288n, pad)
  Equal.trans(Word(w),
    Word.add(w, WP.word_zext(16n, Nat.add(272n, pad), d), WP.word_shl_iter(16n, w, e)),
    Word.add(w, WP.word_zext(16n, Nat.add(272n, pad), d), WP.word_shl_iter(16n, w, WP.word_zext(272n, Nat.add(16n, pad), t))),
    WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t)),
    Equal.cong(Word(w), Word(w), z => Word.add(w, WP.word_zext(16n, Nat.add(272n, pad), d), WP.word_shl_iter(16n, w, z)),
      e, WP.word_zext(272n, Nat.add(16n, pad), t), he),
    pack_lv_ext_step(pad, d, t))

# Concrete 16-limb bridge: pack_lv_ext(16n, pad, v) == WP.word_zext(288n, pad, scalar16_val288(v))
def pack_lv_ext_16.step_to_272(+pad: Nat, +d: Word(16n), +t_in: Word(272n), +t_mid: Word(288n), +t_out: Word(272n),
  +e: Word(Nat.add(288n, pad)),
  +hcat: {Word.add(Nat.add(288n, pad), WP.word_zext(16n, Nat.add(272n, pad), d), WP.word_shl_iter(16n, Nat.add(288n, pad), e)) ==
          WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t_in)) : Word(Nat.add(288n, pad))},
  +heq_cat: {WP.word_cat(16n, 272n, d, t_in) == t_mid : Word(288n)},
  +heq_zext: {WP.word_zext(288n, pad, t_mid) == WP.word_zext(272n, Nat.add(16n, pad), t_out) : Word(Nat.add(288n, pad))}) ->
  {Word.add(Nat.add(288n, pad), WP.word_zext(16n, Nat.add(272n, pad), d), WP.word_shl_iter(16n, Nat.add(288n, pad), e)) ==
   WP.word_zext(272n, Nat.add(16n, pad), t_out) : Word(Nat.add(288n, pad))}:
  +w = Nat.add(288n, pad)
  Equal.trans(Word(w),
    Word.add(w, WP.word_zext(16n, Nat.add(272n, pad), d), WP.word_shl_iter(16n, w, e)),
    WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t_in)),
    WP.word_zext(272n, Nat.add(16n, pad), t_out),
    hcat,
    Equal.trans(Word(w),
      WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d, t_in)),
      WP.word_zext(288n, pad, t_mid),
      WP.word_zext(272n, Nat.add(16n, pad), t_out),
      Equal.cong(Word(288n), Word(w), z => WP.word_zext(288n, pad, z),
        WP.word_cat(16n, 272n, d, t_in), t_mid, heq_cat),
      heq_zext))

def pack_lv_ext_16(+pad: Nat, +v: LimbVec(16n)) ->
  {pack_lv_ext(16n, pad, v) == WP.word_zext(288n, pad, scalar16_val288(v)) : Word(Nat.add(288n, pad))}:
  match v:
    case LVCon{+d0, LVCon{+d1, LVCon{+d2, LVCon{+d3, LVCon{+d4, LVCon{+d5, LVCon{+d6, LVCon{+d7,
         LVCon{+d8, LVCon{+d9, LVCon{+d10, LVCon{+d11, LVCon{+d12, LVCon{+d13, LVCon{+d14, LVCon{+d15, LVNil{}}}}}}}}}}}}}}}}}:
      +w = Nat.add(288n, pad)
      +v0  = {LVNil{} : LimbVec(0n)}
      +v1  = {LVCon{d15, v0}  : LimbVec(1n)}
      +v2  = {LVCon{d14, v1}  : LimbVec(2n)}
      +v3  = {LVCon{d13, v2}  : LimbVec(3n)}
      +v4  = {LVCon{d12, v3}  : LimbVec(4n)}
      +v5  = {LVCon{d11, v4}  : LimbVec(5n)}
      +v6  = {LVCon{d10, v5}  : LimbVec(6n)}
      +v7  = {LVCon{d9,  v6}  : LimbVec(7n)}
      +v8  = {LVCon{d8,  v7}  : LimbVec(8n)}
      +v9  = {LVCon{d7,  v8}  : LimbVec(9n)}
      +v10 = {LVCon{d6,  v9}  : LimbVec(10n)}
      +v11 = {LVCon{d5,  v10} : LimbVec(11n)}
      +v12 = {LVCon{d4,  v11} : LimbVec(12n)}
      +v13 = {LVCon{d3,  v12} : LimbVec(13n)}
      +v14 = {LVCon{d2,  v13} : LimbVec(14n)}
      +v15 = {LVCon{d1,  v14} : LimbVec(15n)}
      +v16 = {LVCon{d0,  v15} : LimbVec(16n)}
      +h0 = Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), Word.zero(272n)), Word.zero(w),
        WP.word_zext_zero(272n, Nat.add(16n, pad)))
      +h1 = pack_lv_ext_16.step_to_272(pad, d15, Word.zero(272n), WP.word_zext(16n, 272n, pack_limbs(1n, v1)), WP.word_zext(16n, 256n, pack_limbs(1n, v1)), pack_lv_ext(0n, pad, v0),
        pack_lv_ext_lift_step(pad, d15, Word.zero(272n), pack_lv_ext(0n, pad, v0), h0),
        Equal.sym(Word(288n), WP.word_zext(16n, 272n, pack_limbs(1n, v1)), WP.word_cat(16n, 272n, d15, Word.zero(272n)), word_zext_cat16(0n, 272n, d15, WNil{})),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(16n, 272n, pack_limbs(1n, v1))),
          WP.word_zext(16n, Nat.add(272n, pad), pack_limbs(1n, v1)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(16n, 256n, pack_limbs(1n, v1))),
          word_zext_lv1(272n, pad, v1),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(16n, 256n, pack_limbs(1n, v1))),
            WP.word_zext(16n, Nat.add(272n, pad), pack_limbs(1n, v1)), word_zext_lv1(256n, Nat.add(16n, pad), v1))))
      +h2 = pack_lv_ext_16.step_to_272(pad, d14, WP.word_zext(16n, 256n, pack_limbs(1n, v1)), WP.word_zext(32n, 256n, pack_limbs(2n, v2)), WP.word_zext(32n, 240n, pack_limbs(2n, v2)), pack_lv_ext(1n, pad, v1),
        pack_lv_ext_lift_step(pad, d14, WP.word_zext(16n, 256n, pack_limbs(1n, v1)), pack_lv_ext(1n, pad, v1), h1),
        Equal.sym(Word(288n), WP.word_zext(32n, 256n, pack_limbs(2n, v2)), WP.word_cat(16n, 272n, d14, WP.word_zext(16n, 256n, pack_limbs(1n, v1))), word_zext_cat16(16n, 256n, d14, pack_limbs(1n, v1))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(32n, 256n, pack_limbs(2n, v2))),
          WP.word_zext(32n, Nat.add(256n, pad), pack_limbs(2n, v2)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(32n, 240n, pack_limbs(2n, v2))),
          word_zext_lv2(256n, pad, v2),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(32n, 240n, pack_limbs(2n, v2))),
            WP.word_zext(32n, Nat.add(256n, pad), pack_limbs(2n, v2)), word_zext_lv2(240n, Nat.add(16n, pad), v2))))
      +h3 = pack_lv_ext_16.step_to_272(pad, d13, WP.word_zext(32n, 240n, pack_limbs(2n, v2)), WP.word_zext(48n, 240n, pack_limbs(3n, v3)), WP.word_zext(48n, 224n, pack_limbs(3n, v3)), pack_lv_ext(2n, pad, v2),
        pack_lv_ext_lift_step(pad, d13, WP.word_zext(32n, 240n, pack_limbs(2n, v2)), pack_lv_ext(2n, pad, v2), h2),
        Equal.sym(Word(288n), WP.word_zext(48n, 240n, pack_limbs(3n, v3)), WP.word_cat(16n, 272n, d13, WP.word_zext(32n, 240n, pack_limbs(2n, v2))), word_zext_cat16(32n, 240n, d13, pack_limbs(2n, v2))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(48n, 240n, pack_limbs(3n, v3))),
          WP.word_zext(48n, Nat.add(240n, pad), pack_limbs(3n, v3)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(48n, 224n, pack_limbs(3n, v3))),
          word_zext_lv3(240n, pad, v3),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(48n, 224n, pack_limbs(3n, v3))),
            WP.word_zext(48n, Nat.add(240n, pad), pack_limbs(3n, v3)), word_zext_lv3(224n, Nat.add(16n, pad), v3))))
      +h4 = pack_lv_ext_16.step_to_272(pad, d12, WP.word_zext(48n, 224n, pack_limbs(3n, v3)), WP.word_zext(64n, 224n, pack_limbs(4n, v4)), WP.word_zext(64n, 208n, pack_limbs(4n, v4)), pack_lv_ext(3n, pad, v3),
        pack_lv_ext_lift_step(pad, d12, WP.word_zext(48n, 224n, pack_limbs(3n, v3)), pack_lv_ext(3n, pad, v3), h3),
        Equal.sym(Word(288n), WP.word_zext(64n, 224n, pack_limbs(4n, v4)), WP.word_cat(16n, 272n, d12, WP.word_zext(48n, 224n, pack_limbs(3n, v3))), word_zext_cat16(48n, 224n, d12, pack_limbs(3n, v3))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(64n, 224n, pack_limbs(4n, v4))),
          WP.word_zext(64n, Nat.add(224n, pad), pack_limbs(4n, v4)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(64n, 208n, pack_limbs(4n, v4))),
          word_zext_lv4(224n, pad, v4),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(64n, 208n, pack_limbs(4n, v4))),
            WP.word_zext(64n, Nat.add(224n, pad), pack_limbs(4n, v4)), word_zext_lv4(208n, Nat.add(16n, pad), v4))))
      +h5 = pack_lv_ext_16.step_to_272(pad, d11, WP.word_zext(64n, 208n, pack_limbs(4n, v4)), WP.word_zext(80n, 208n, pack_limbs(5n, v5)), WP.word_zext(80n, 192n, pack_limbs(5n, v5)), pack_lv_ext(4n, pad, v4),
        pack_lv_ext_lift_step(pad, d11, WP.word_zext(64n, 208n, pack_limbs(4n, v4)), pack_lv_ext(4n, pad, v4), h4),
        Equal.sym(Word(288n), WP.word_zext(80n, 208n, pack_limbs(5n, v5)), WP.word_cat(16n, 272n, d11, WP.word_zext(64n, 208n, pack_limbs(4n, v4))), word_zext_cat16(64n, 208n, d11, pack_limbs(4n, v4))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(80n, 208n, pack_limbs(5n, v5))),
          WP.word_zext(80n, Nat.add(208n, pad), pack_limbs(5n, v5)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(80n, 192n, pack_limbs(5n, v5))),
          word_zext_lv5(208n, pad, v5),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(80n, 192n, pack_limbs(5n, v5))),
            WP.word_zext(80n, Nat.add(208n, pad), pack_limbs(5n, v5)), word_zext_lv5(192n, Nat.add(16n, pad), v5))))
      +h6 = pack_lv_ext_16.step_to_272(pad, d10, WP.word_zext(80n, 192n, pack_limbs(5n, v5)), WP.word_zext(96n, 192n, pack_limbs(6n, v6)), WP.word_zext(96n, 176n, pack_limbs(6n, v6)), pack_lv_ext(5n, pad, v5),
        pack_lv_ext_lift_step(pad, d10, WP.word_zext(80n, 192n, pack_limbs(5n, v5)), pack_lv_ext(5n, pad, v5), h5),
        Equal.sym(Word(288n), WP.word_zext(96n, 192n, pack_limbs(6n, v6)), WP.word_cat(16n, 272n, d10, WP.word_zext(80n, 192n, pack_limbs(5n, v5))), word_zext_cat16(80n, 192n, d10, pack_limbs(5n, v5))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(96n, 192n, pack_limbs(6n, v6))),
          WP.word_zext(96n, Nat.add(192n, pad), pack_limbs(6n, v6)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(96n, 176n, pack_limbs(6n, v6))),
          word_zext_lv6(192n, pad, v6),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(96n, 176n, pack_limbs(6n, v6))),
            WP.word_zext(96n, Nat.add(192n, pad), pack_limbs(6n, v6)), word_zext_lv6(176n, Nat.add(16n, pad), v6))))
      +h7 = pack_lv_ext_16.step_to_272(pad, d9, WP.word_zext(96n, 176n, pack_limbs(6n, v6)), WP.word_zext(112n, 176n, pack_limbs(7n, v7)), WP.word_zext(112n, 160n, pack_limbs(7n, v7)), pack_lv_ext(6n, pad, v6),
        pack_lv_ext_lift_step(pad, d9, WP.word_zext(96n, 176n, pack_limbs(6n, v6)), pack_lv_ext(6n, pad, v6), h6),
        Equal.sym(Word(288n), WP.word_zext(112n, 176n, pack_limbs(7n, v7)), WP.word_cat(16n, 272n, d9, WP.word_zext(96n, 176n, pack_limbs(6n, v6))), word_zext_cat16(96n, 176n, d9, pack_limbs(6n, v6))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(112n, 176n, pack_limbs(7n, v7))),
          WP.word_zext(112n, Nat.add(176n, pad), pack_limbs(7n, v7)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(112n, 160n, pack_limbs(7n, v7))),
          word_zext_lv7(176n, pad, v7),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(112n, 160n, pack_limbs(7n, v7))),
            WP.word_zext(112n, Nat.add(176n, pad), pack_limbs(7n, v7)), word_zext_lv7(160n, Nat.add(16n, pad), v7))))
      +h8 = pack_lv_ext_16.step_to_272(pad, d8, WP.word_zext(112n, 160n, pack_limbs(7n, v7)), WP.word_zext(128n, 160n, pack_limbs(8n, v8)), WP.word_zext(128n, 144n, pack_limbs(8n, v8)), pack_lv_ext(7n, pad, v7),
        pack_lv_ext_lift_step(pad, d8, WP.word_zext(112n, 160n, pack_limbs(7n, v7)), pack_lv_ext(7n, pad, v7), h7),
        Equal.sym(Word(288n), WP.word_zext(128n, 160n, pack_limbs(8n, v8)), WP.word_cat(16n, 272n, d8, WP.word_zext(112n, 160n, pack_limbs(7n, v7))), word_zext_cat16(112n, 160n, d8, pack_limbs(7n, v7))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(128n, 160n, pack_limbs(8n, v8))),
          WP.word_zext(128n, Nat.add(160n, pad), pack_limbs(8n, v8)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(128n, 144n, pack_limbs(8n, v8))),
          word_zext_lv8(160n, pad, v8),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(128n, 144n, pack_limbs(8n, v8))),
            WP.word_zext(128n, Nat.add(160n, pad), pack_limbs(8n, v8)), word_zext_lv8(144n, Nat.add(16n, pad), v8))))
      +h9 = pack_lv_ext_16.step_to_272(pad, d7, WP.word_zext(128n, 144n, pack_limbs(8n, v8)), WP.word_zext(144n, 144n, pack_limbs(9n, v9)), WP.word_zext(144n, 128n, pack_limbs(9n, v9)), pack_lv_ext(8n, pad, v8),
        pack_lv_ext_lift_step(pad, d7, WP.word_zext(128n, 144n, pack_limbs(8n, v8)), pack_lv_ext(8n, pad, v8), h8),
        Equal.sym(Word(288n), WP.word_zext(144n, 144n, pack_limbs(9n, v9)), WP.word_cat(16n, 272n, d7, WP.word_zext(128n, 144n, pack_limbs(8n, v8))), word_zext_cat16(128n, 144n, d7, pack_limbs(8n, v8))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(144n, 144n, pack_limbs(9n, v9))),
          WP.word_zext(144n, Nat.add(144n, pad), pack_limbs(9n, v9)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(144n, 128n, pack_limbs(9n, v9))),
          word_zext_lv9(144n, pad, v9),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(144n, 128n, pack_limbs(9n, v9))),
            WP.word_zext(144n, Nat.add(144n, pad), pack_limbs(9n, v9)), word_zext_lv9(128n, Nat.add(16n, pad), v9))))
      +h10 = pack_lv_ext_16.step_to_272(pad, d6, WP.word_zext(144n, 128n, pack_limbs(9n, v9)), WP.word_zext(160n, 128n, pack_limbs(10n, v10)), WP.word_zext(160n, 112n, pack_limbs(10n, v10)), pack_lv_ext(9n, pad, v9),
        pack_lv_ext_lift_step(pad, d6, WP.word_zext(144n, 128n, pack_limbs(9n, v9)), pack_lv_ext(9n, pad, v9), h9),
        Equal.sym(Word(288n), WP.word_zext(160n, 128n, pack_limbs(10n, v10)), WP.word_cat(16n, 272n, d6, WP.word_zext(144n, 128n, pack_limbs(9n, v9))), word_zext_cat16(144n, 128n, d6, pack_limbs(9n, v9))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(160n, 128n, pack_limbs(10n, v10))),
          WP.word_zext(160n, Nat.add(128n, pad), pack_limbs(10n, v10)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(160n, 112n, pack_limbs(10n, v10))),
          word_zext_lv10(128n, pad, v10),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(160n, 112n, pack_limbs(10n, v10))),
            WP.word_zext(160n, Nat.add(128n, pad), pack_limbs(10n, v10)), word_zext_lv10(112n, Nat.add(16n, pad), v10))))
      +h11 = pack_lv_ext_16.step_to_272(pad, d5, WP.word_zext(160n, 112n, pack_limbs(10n, v10)), WP.word_zext(176n, 112n, pack_limbs(11n, v11)), WP.word_zext(176n, 96n, pack_limbs(11n, v11)), pack_lv_ext(10n, pad, v10),
        pack_lv_ext_lift_step(pad, d5, WP.word_zext(160n, 112n, pack_limbs(10n, v10)), pack_lv_ext(10n, pad, v10), h10),
        Equal.sym(Word(288n), WP.word_zext(176n, 112n, pack_limbs(11n, v11)), WP.word_cat(16n, 272n, d5, WP.word_zext(160n, 112n, pack_limbs(10n, v10))), word_zext_cat16(160n, 112n, d5, pack_limbs(10n, v10))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(176n, 112n, pack_limbs(11n, v11))),
          WP.word_zext(176n, Nat.add(112n, pad), pack_limbs(11n, v11)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(176n, 96n, pack_limbs(11n, v11))),
          word_zext_lv11(112n, pad, v11),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(176n, 96n, pack_limbs(11n, v11))),
            WP.word_zext(176n, Nat.add(112n, pad), pack_limbs(11n, v11)), word_zext_lv11(96n, Nat.add(16n, pad), v11))))
      +h12 = pack_lv_ext_16.step_to_272(pad, d4, WP.word_zext(176n, 96n, pack_limbs(11n, v11)), WP.word_zext(192n, 96n, pack_limbs(12n, v12)), WP.word_zext(192n, 80n, pack_limbs(12n, v12)), pack_lv_ext(11n, pad, v11),
        pack_lv_ext_lift_step(pad, d4, WP.word_zext(176n, 96n, pack_limbs(11n, v11)), pack_lv_ext(11n, pad, v11), h11),
        Equal.sym(Word(288n), WP.word_zext(192n, 96n, pack_limbs(12n, v12)), WP.word_cat(16n, 272n, d4, WP.word_zext(176n, 96n, pack_limbs(11n, v11))), word_zext_cat16(176n, 96n, d4, pack_limbs(11n, v11))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(192n, 96n, pack_limbs(12n, v12))),
          WP.word_zext(192n, Nat.add(96n, pad), pack_limbs(12n, v12)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(192n, 80n, pack_limbs(12n, v12))),
          word_zext_lv12(96n, pad, v12),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(192n, 80n, pack_limbs(12n, v12))),
            WP.word_zext(192n, Nat.add(96n, pad), pack_limbs(12n, v12)), word_zext_lv12(80n, Nat.add(16n, pad), v12))))
      +h13 = pack_lv_ext_16.step_to_272(pad, d3, WP.word_zext(192n, 80n, pack_limbs(12n, v12)), WP.word_zext(208n, 80n, pack_limbs(13n, v13)), WP.word_zext(208n, 64n, pack_limbs(13n, v13)), pack_lv_ext(12n, pad, v12),
        pack_lv_ext_lift_step(pad, d3, WP.word_zext(192n, 80n, pack_limbs(12n, v12)), pack_lv_ext(12n, pad, v12), h12),
        Equal.sym(Word(288n), WP.word_zext(208n, 80n, pack_limbs(13n, v13)), WP.word_cat(16n, 272n, d3, WP.word_zext(192n, 80n, pack_limbs(12n, v12))), word_zext_cat16(192n, 80n, d3, pack_limbs(12n, v12))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(208n, 80n, pack_limbs(13n, v13))),
          WP.word_zext(208n, Nat.add(80n, pad), pack_limbs(13n, v13)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(208n, 64n, pack_limbs(13n, v13))),
          word_zext_lv13(80n, pad, v13),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(208n, 64n, pack_limbs(13n, v13))),
            WP.word_zext(208n, Nat.add(80n, pad), pack_limbs(13n, v13)), word_zext_lv13(64n, Nat.add(16n, pad), v13))))
      +h14 = pack_lv_ext_16.step_to_272(pad, d2, WP.word_zext(208n, 64n, pack_limbs(13n, v13)), WP.word_zext(224n, 64n, pack_limbs(14n, v14)), WP.word_zext(224n, 48n, pack_limbs(14n, v14)), pack_lv_ext(13n, pad, v13),
        pack_lv_ext_lift_step(pad, d2, WP.word_zext(208n, 64n, pack_limbs(13n, v13)), pack_lv_ext(13n, pad, v13), h13),
        Equal.sym(Word(288n), WP.word_zext(224n, 64n, pack_limbs(14n, v14)), WP.word_cat(16n, 272n, d2, WP.word_zext(208n, 64n, pack_limbs(13n, v13))), word_zext_cat16(208n, 64n, d2, pack_limbs(13n, v13))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(224n, 64n, pack_limbs(14n, v14))),
          WP.word_zext(224n, Nat.add(64n, pad), pack_limbs(14n, v14)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(224n, 48n, pack_limbs(14n, v14))),
          word_zext_lv14(64n, pad, v14),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(224n, 48n, pack_limbs(14n, v14))),
            WP.word_zext(224n, Nat.add(64n, pad), pack_limbs(14n, v14)), word_zext_lv14(48n, Nat.add(16n, pad), v14))))
      +h15 = pack_lv_ext_16.step_to_272(pad, d1, WP.word_zext(224n, 48n, pack_limbs(14n, v14)), WP.word_zext(240n, 48n, pack_limbs(15n, v15)), WP.word_zext(240n, 32n, pack_limbs(15n, v15)), pack_lv_ext(14n, pad, v14),
        pack_lv_ext_lift_step(pad, d1, WP.word_zext(224n, 48n, pack_limbs(14n, v14)), pack_lv_ext(14n, pad, v14), h14),
        Equal.sym(Word(288n), WP.word_zext(240n, 48n, pack_limbs(15n, v15)), WP.word_cat(16n, 272n, d1, WP.word_zext(224n, 48n, pack_limbs(14n, v14))), word_zext_cat16(224n, 48n, d1, pack_limbs(14n, v14))),
        Equal.trans(Word(w), WP.word_zext(288n, pad, WP.word_zext(240n, 48n, pack_limbs(15n, v15))),
          WP.word_zext(240n, Nat.add(48n, pad), pack_limbs(15n, v15)),
          WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(240n, 32n, pack_limbs(15n, v15))),
          word_zext_lv15(48n, pad, v15),
          Equal.sym(Word(w), WP.word_zext(272n, Nat.add(16n, pad), WP.word_zext(240n, 32n, pack_limbs(15n, v15))),
            WP.word_zext(240n, Nat.add(48n, pad), pack_limbs(15n, v15)), word_zext_lv15(32n, Nat.add(16n, pad), v15))))
      Equal.trans(Word(w),
        pack_lv_ext(16n, pad, v16),
        WP.word_zext(288n, pad, WP.word_cat(16n, 272n, d0, WP.word_zext(240n, 32n, pack_limbs(15n, v15)))),
        WP.word_zext(288n, pad, scalar16_val288(v16)),
        pack_lv_ext_lift_step(pad, d0, WP.word_zext(240n, 32n, pack_limbs(15n, v15)), pack_lv_ext(15n, pad, v15), h15),
        Equal.cong(Word(288n), Word(w), z => WP.word_zext(288n, pad, z),
          WP.word_cat(16n, 272n, d0, WP.word_zext(240n, 32n, pack_limbs(15n, v15))),
          scalar16_val288(v16),
          Equal.trans(Word(288n),
            WP.word_cat(16n, 272n, d0, WP.word_zext(240n, 32n, pack_limbs(15n, v15))),
            WP.word_zext(256n, 32n, pack_limbs(16n, v16)),
            scalar16_val288(v16),
            Equal.sym(Word(288n), WP.word_zext(256n, 32n, pack_limbs(16n, v16)),
              WP.word_cat(16n, 272n, d0, WP.word_zext(240n, 32n, pack_limbs(15n, v15))),
              word_zext_cat16(240n, 32n, d0, pack_limbs(15n, v15))),
            Equal.sym(Word(288n), scalar16_val288(v16), WP.word_zext(256n, 32n, pack_limbs(16n, v16)),
              scalar16_val288_eq_zext(v16)))))

# --- Pre-subtraction 16-row theorem + full mont256s_from_rows_correct ---

def mont256s_pre_sub_eq_rows(+a: LimbVec(16n), +b: LimbVec(16n)) ->
  {mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)) ==
    cios_rows_emitted(16n, row16_to_state(row16_zero()), lv16_to_scalar(a), lv_to_u32v(16n, b)) : Scalar.RowState}:
  match b:
    case LVCon{+b0, LVCon{+b1, LVCon{+b2, LVCon{+b3, LVCon{+b4, LVCon{+b5, LVCon{+b6, LVCon{+b7,
         LVCon{+b8, LVCon{+b9, LVCon{+b10, LVCon{+b11, LVCon{+b12, LVCon{+b13, LVCon{+b14, LVCon{+b15, LVNil{}}}}}}}}}}}}}}}}}:
      +rest = {UVCon{w16_to_u32(b1), UVCon{w16_to_u32(b2), UVCon{w16_to_u32(b3), UVCon{w16_to_u32(b4),
               UVCon{w16_to_u32(b5), UVCon{w16_to_u32(b6), UVCon{w16_to_u32(b7), UVCon{w16_to_u32(b8),
               UVCon{w16_to_u32(b9), UVCon{w16_to_u32(b10), UVCon{w16_to_u32(b11), UVCon{w16_to_u32(b12),
               UVCon{w16_to_u32(b13), UVCon{w16_to_u32(b14), UVCon{w16_to_u32(b15), UVNil{}}}}}}}}}}}}}}}} : U32Vec(15n)}
      Equal.cong(Scalar.RowState, Scalar.RowState, st => cios_rows_emitted(15n, st, lv16_to_scalar(a), rest),
        cios_row0_emitted(lv16_to_scalar(a), w16_to_u32(b0)),
        cios_row_emitted(row16_to_state(row16_zero()), lv16_to_scalar(a), w16_to_u32(b0)),
        cios_row0_eq_row_zero(lv16_to_scalar(a), w16_to_u32(b0)))

def row16_zero_val288_eq() -> {row16_val288(row16_zero()) == Word.zero(288n) : Word(288n)}:
  {==}

def cond_sub_n_term_ext(+pad: Nat, +r: Row16) -> Word(Nat.add(288n, pad)):
  Bool.pick(Word(Nat.add(288n, pad)),
    WP.word_le(272n, n_val272(), row16_val272(r)),
    WP.word_zext(288n, pad, n_val288()),
    Word.zero(Nat.add(288n, pad)))

def cond_sub_n_term_zext.go(ge: Bool, +pad: Nat) ->
  {WP.word_zext(288n, pad, WP.word_zext(272n, 16n, Bool.pick(Word(272n), ge, n_val272(), Word.zero(272n)))) ==
    Bool.pick(Word(Nat.add(288n, pad)), ge, WP.word_zext(288n, pad, n_val288()), Word.zero(Nat.add(288n, pad))) : Word(Nat.add(288n, pad))}:
  match ge:
    case True{}: {==}
    case False{}: WP.word_zext_zero(288n, pad)

def cond_sub_n_term_zext(+pad: Nat, +r: Row16) ->
  {WP.word_zext(288n, pad, WP.word_zext(272n, 16n, cond_sub_n_term(r))) ==
    cond_sub_n_term_ext(pad, r) : Word(Nat.add(288n, pad))}:
  cond_sub_n_term_zext.go(WP.word_le(272n, n_val272(), row16_val272(r)), pad)

def cond_sub_n_term_le_n.go(ge: Bool) ->
  {WP.word_le(272n, Bool.pick(Word(272n), ge, n_val272(), Word.zero(272n)), n_val272()) == True{} : Bool}:
  match ge:
    case True{}: WP.word_le_refl(272n, n_val272())
    case False{}: WP.word_zero_le(272n, n_val272())

def cond_sub_n_val_ext(+pad: Nat, +r: Row16,
  +hlt_res: {WP.word_lt(256n, scalar16_val256(cond_sub_res16(r)), n_val256()) == True{} : Bool},
  +heq272: {row16_val272(r) == Word.add(272n, pack_padded(16n, cond_sub_res16(r), Word.zero(16n)), cond_sub_n_term(r)) : Word(272n)}) ->
  {WP.word_zext(288n, pad, row16_val288(r)) ==
    Word.add(Nat.add(288n, pad),
      WP.word_zext(288n, pad, scalar16_val288(cond_sub_res16(r))),
      cond_sub_n_term_ext(pad, r)) : Word(Nat.add(288n, pad))}:
  +w = Nat.add(288n, pad)
  +res = cond_sub_res16(r)
  +res272 = pack_padded(16n, res, Word.zero(16n))
  +term272 = cond_sub_n_term(r)
  +hres_cmp272 = Equal.trans(Cmp, Word.cmp(272n, res272, n_val272()),
    Word.cmp(272n, WP.word_zext(256n, 16n, scalar16_val256(res)), WP.word_zext(256n, 16n, n_val256())),
    Word.cmp(256n, scalar16_val256(res), n_val256()),
    Equal.cong(Word(272n), Cmp, z => Word.cmp(272n, z, n_val272()), res272, WP.word_zext(256n, 16n, scalar16_val256(res)), pack_padded_zero_16(res)),
    WP.word_cmp_zext(256n, 16n, scalar16_val256(res), n_val256()))
  +hres_lt272 = Equal.trans(Bool, WP.word_lt(272n, res272, n_val272()),
    WP.word_lt(256n, scalar16_val256(res), n_val256()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(272n, res272, n_val272()), Word.cmp(256n, scalar16_val256(res), n_val256()), hres_cmp272), hlt_res)
  +hres_le = WP.word_lt_imp_le(272n, res272, n_val272(), hres_lt272)
  +hterm_le = cond_sub_n_term_le_n.go(WP.word_le(272n, n_val272(), row16_val272(r)))
  +hnc272 = WP.word_add_carry_mono(272n, res272, n_val272(), term272, n_val272(), hres_le, hterm_le, {==})
  +hres288 = Equal.trans(Word(288n), WP.word_zext(272n, 16n, res272),
    WP.word_zext(256n, 32n, scalar16_val256(res)), scalar16_val288(res),
    Equal.trans(Word(288n), WP.word_zext(272n, 16n, res272),
      WP.word_zext(272n, 16n, WP.word_zext(256n, 16n, scalar16_val256(res))),
      WP.word_zext(256n, 32n, scalar16_val256(res)),
      Equal.cong(Word(272n), Word(288n), z => WP.word_zext(272n, 16n, z), res272, WP.word_zext(256n, 16n, scalar16_val256(res)), pack_padded_zero_16(res)),
      word_zext_lv16(16n, 16n, res)),
    Equal.sym(Word(288n), scalar16_val288(res), WP.word_zext(256n, 32n, scalar16_val256(res)), scalar16_val288_eq_zext(res)))
  +h288 = Equal.trans(Word(288n),
    row16_val288(r),
    WP.word_zext(272n, 16n, Word.add(272n, res272, term272)),
    Word.add(288n, scalar16_val288(res), WP.word_zext(272n, 16n, term272)),
    Equal.trans(Word(288n), row16_val288(r), WP.word_zext(272n, 16n, row16_val272(r)),
      WP.word_zext(272n, 16n, Word.add(272n, res272, term272)),
      row16_val288_eq_zext(r),
      Equal.cong(Word(272n), Word(288n), z => WP.word_zext(272n, 16n, z),
        row16_val272(r), Word.add(272n, res272, term272), heq272)),
    Equal.trans(Word(288n),
      WP.word_zext(272n, 16n, Word.add(272n, res272, term272)),
      Word.add(288n, WP.word_zext(272n, 16n, res272), WP.word_zext(272n, 16n, term272)),
      Word.add(288n, scalar16_val288(res), WP.word_zext(272n, 16n, term272)),
      Equal.sym(Word(288n), Word.add(288n, WP.word_zext(272n, 16n, res272), WP.word_zext(272n, 16n, term272)),
        WP.word_zext(272n, 16n, Word.add(272n, res272, term272)),
        WP.word_add_zext_no_carry(272n, 16n, res272, term272, hnc272)),
      Equal.cong(Word(288n), Word(288n), z => Word.add(288n, z, WP.word_zext(272n, 16n, term272)),
        WP.word_zext(272n, 16n, res272), scalar16_val288(res), hres288)))
  +hres_cmp288 = Equal.trans(Cmp, Word.cmp(288n, scalar16_val288(res), n_val288()),
    Word.cmp(288n, WP.word_zext(256n, 32n, scalar16_val256(res)), WP.word_zext(256n, 32n, n_val256())),
    Word.cmp(256n, scalar16_val256(res), n_val256()),
    Equal.cong(Word(288n), Cmp, z => Word.cmp(288n, z, n_val288()), scalar16_val288(res), WP.word_zext(256n, 32n, scalar16_val256(res)), scalar16_val288_eq_zext(res)),
    WP.word_cmp_zext(256n, 32n, scalar16_val256(res), n_val256()))
  +hres_le288 = Equal.trans(Bool, WP.word_le(288n, scalar16_val288(res), n_val288()),
    WP.word_le(256n, scalar16_val256(res), n_val256()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(288n, scalar16_val288(res), n_val288()), Word.cmp(256n, scalar16_val256(res), n_val256()), hres_cmp288),
    WP.word_lt_imp_le(256n, scalar16_val256(res), n_val256(), hlt_res))
  +hterm_le288 = Equal.trans(Bool, WP.word_le(288n, WP.word_zext(272n, 16n, term272), n_val288()),
    WP.word_le(272n, term272, n_val272()), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(288n, WP.word_zext(272n, 16n, term272), n_val288()), Word.cmp(272n, term272, n_val272()),
      WP.word_cmp_zext(272n, 16n, term272, n_val272())), hterm_le)
  +hnc288 = WP.word_add_carry_mono(288n, scalar16_val288(res), n_val288(), WP.word_zext(272n, 16n, term272), n_val288(), hres_le288, hterm_le288, {==})
  Equal.trans(Word(w),
    WP.word_zext(288n, pad, row16_val288(r)),
    WP.word_zext(288n, pad, Word.add(288n, scalar16_val288(res), WP.word_zext(272n, 16n, term272))),
    Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), cond_sub_n_term_ext(pad, r)),
    Equal.cong(Word(288n), Word(w), z => WP.word_zext(288n, pad, z),
      row16_val288(r), Word.add(288n, scalar16_val288(res), WP.word_zext(272n, 16n, term272)), h288),
    Equal.trans(Word(w),
      WP.word_zext(288n, pad, Word.add(288n, scalar16_val288(res), WP.word_zext(272n, 16n, term272))),
      Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), WP.word_zext(288n, pad, WP.word_zext(272n, 16n, term272))),
      Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), cond_sub_n_term_ext(pad, r)),
      Equal.sym(Word(w),
        Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), WP.word_zext(288n, pad, WP.word_zext(272n, 16n, term272))),
        WP.word_zext(288n, pad, Word.add(288n, scalar16_val288(res), WP.word_zext(272n, 16n, term272))),
        WP.word_add_zext_no_carry(288n, pad, scalar16_val288(res), WP.word_zext(272n, 16n, term272), hnc288)),
      Equal.cong(Word(w), Word(w), z => Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), z),
        WP.word_zext(288n, pad, WP.word_zext(272n, 16n, term272)), cond_sub_n_term_ext(pad, r),
        cond_sub_n_term_zext(pad, r))))

def mont_model_16(+a: LimbVec(16n), +b: LimbVec(16n)) -> CiosRowsModelOut<16n>:
  cios_rows_model(16n, row16_zero(), a, b)

def mont_pre_row(+a: LimbVec(16n), +b: LimbVec(16n)) -> Row16:
  cios_rows_model_final(16n, mont_model_16(a, b))

def mont_m_limbs(+a: LimbVec(16n), +b: LimbVec(16n)) -> LimbVec(16n):
  cios_rows_model_ms(16n, mont_model_16(a, b))

def mont_res_lv(+a: LimbVec(16n), +b: LimbVec(16n)) -> LimbVec(16n):
  cond_sub_res16(mont_pre_row(a, b))

type MontLiftProof<+pad: Nat, +a: LimbVec(16n), +b: LimbVec(16n)> is Type:
  MontLiftOk{
    pre_emitted_eq: {mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)) ==
      row16_to_state(mont_pre_row(a, b)) : Scalar.RowState},
    pre_lt_2n: {WP.word_lt(272n, row16_val272(mont_pre_row(a, b)), two_n_val272()) == True{} : Bool},
    res_eq: {mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)) ==
      lv16_to_scalar(mont_res_lv(a, b)) : Scalar.Scalar256},
    res_wf: {Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b))) == True{} : Bool},
    res_lt_n: {WP.word_lt(256n, scalar16_val256(mont_res_lv(a, b)), n_val256()) == True{} : Bool},
    mont_eq: {Word.add(Nat.add(288n, pad),
      Word.mul(Nat.add(288n, pad), WP.word_zext(288n, pad, scalar16_val288(a)), WP.word_zext(288n, pad, scalar16_val288(b))),
      Word.mul(Nat.add(288n, pad), WP.word_zext(288n, pad, scalar16_val288(mont_m_limbs(a, b))), WP.word_zext(288n, pad, n_val288()))) ==
      Word.add(Nat.add(288n, pad),
        WP.word_shl_iter(256n, Nat.add(288n, pad), WP.word_zext(288n, pad, scalar16_val288(mont_res_lv(a, b)))),
        WP.word_shl_iter(256n, Nat.add(288n, pad), cond_sub_n_term_ext(pad, mont_pre_row(a, b)))) : Word(Nat.add(288n, pad))}
  }

def mont256s_from_rows_lift.finish(+pad: Nat, +a: LimbVec(16n), +b: LimbVec(16n),
  rows_pf: CiosRowsProof<16n, pad, row16_zero(), a, b>,
  cs_pf: CondSubProof<mont_pre_row(a, b)>) -> MontLiftProof<pad, a, b>:
  match rows_pf:
    case CiosRowsOk{+hem_rows, +hlt2n, +hring}:
      match cs_pf:
        case CondSubOk{+hcs_em, +hcs_wf, +hcs_lt, +hcs_eq272}:
          +w = Nat.add(288n, pad)
          +rf = mont_pre_row(a, b)
          +ms = mont_m_limbs(a, b)
          +res = mont_res_lv(a, b)
          +hpre_em = Equal.trans(Scalar.RowState,
            mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)),
            cios_rows_emitted(16n, row16_to_state(row16_zero()), lv16_to_scalar(a), lv_to_u32v(16n, b)),
            row16_to_state(rf),
            mont256s_pre_sub_eq_rows(a, b), hem_rows)
          +hpre_wrap = mont256s_from_rows_eq_pre_sub(lv16_to_scalar(a), lv16_to_scalar(b))
          +hres_eq = Equal.trans(Scalar.Scalar256,
            mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)),
            row_state_cond_sub_n(mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b))),
            lv16_to_scalar(res),
            hpre_wrap,
            Equal.trans(Scalar.Scalar256,
              row_state_cond_sub_n(mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b))),
              row_state_cond_sub_n(row16_to_state(rf)),
              lv16_to_scalar(res),
              Equal.cong(Scalar.RowState, Scalar.Scalar256, row_state_cond_sub_n,
                mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)), row16_to_state(rf), hpre_em),
              hcs_em))
          +hres_wf = Equal.trans(Bool,
            Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b))),
            Scalar.is_well_formed(row_state_cond_sub_n(mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)))),
            True{},
            Equal.cong(Scalar.Scalar256, Bool, x => Scalar.is_well_formed(x),
              mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)),
              row_state_cond_sub_n(mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b))), hpre_wrap),
            Equal.trans(Bool,
              Scalar.is_well_formed(row_state_cond_sub_n(mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)))),
              Scalar.is_well_formed(row_state_cond_sub_n(row16_to_state(rf))),
              True{},
              Equal.cong(Scalar.RowState, Bool, st => Scalar.is_well_formed(row_state_cond_sub_n(st)),
                mont256s_pre_sub_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)), row16_to_state(rf), hpre_em),
              hcs_wf))
          +A = WP.word_zext(288n, pad, scalar16_val288(a))
          +B = WP.word_zext(288n, pad, scalar16_val288(b))
          +M = WP.word_zext(288n, pad, scalar16_val288(ms))
          +N = WP.word_zext(288n, pad, n_val288())
          +T0 = WP.word_zext(288n, pad, row16_val288(row16_zero()))
          +ht0_zero = WP.word_zext_zero(288n, pad)
          +hpb = pack_lv_ext_16(pad, b)
          +hpm = pack_lv_ext_16(pad, ms)
          +hlhs_ring = Equal.trans(Word(w),
            Word.add(w, Word.mul(w, A, B), Word.mul(w, M, N)),
            Word.add(w, Word.add(w, T0, Word.mul(w, A, pack_lv_ext(16n, pad, b))), Word.mul(w, pack_lv_ext(16n, pad, ms), N)),
            WP.word_shl_iter(256n, w, WP.word_zext(288n, pad, row16_val288(rf))),
            Equal.trans(Word(w),
              Word.add(w, Word.mul(w, A, B), Word.mul(w, M, N)),
              Word.add(w, Word.add(w, Word.zero(w), Word.mul(w, A, B)), Word.mul(w, M, N)),
              Word.add(w, Word.add(w, T0, Word.mul(w, A, pack_lv_ext(16n, pad, b))), Word.mul(w, pack_lv_ext(16n, pad, ms), N)),
              Equal.cong(Word(w), Word(w), z => Word.add(w, z, Word.mul(w, M, N)),
                Word.mul(w, A, B), Word.add(w, Word.zero(w), Word.mul(w, A, B)),
                Equal.sym(Word(w), Word.add(w, Word.zero(w), Word.mul(w, A, B)), Word.mul(w, A, B), WP.word_add_zero_l(w, Word.mul(w, A, B)))),
              Equal.trans(Word(w),
                Word.add(w, Word.add(w, Word.zero(w), Word.mul(w, A, B)), Word.mul(w, M, N)),
                Word.add(w, Word.add(w, T0, Word.mul(w, A, B)), Word.mul(w, M, N)),
                Word.add(w, Word.add(w, T0, Word.mul(w, A, pack_lv_ext(16n, pad, b))), Word.mul(w, pack_lv_ext(16n, pad, ms), N)),
                Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, z, Word.mul(w, A, B)), Word.mul(w, M, N)),
                  Word.zero(w), T0, Equal.sym(Word(w), T0, Word.zero(w), ht0_zero)),
                Equal.trans(Word(w),
                  Word.add(w, Word.add(w, T0, Word.mul(w, A, B)), Word.mul(w, M, N)),
                  Word.add(w, Word.add(w, T0, Word.mul(w, A, pack_lv_ext(16n, pad, b))), Word.mul(w, M, N)),
                  Word.add(w, Word.add(w, T0, Word.mul(w, A, pack_lv_ext(16n, pad, b))), Word.mul(w, pack_lv_ext(16n, pad, ms), N)),
                  Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, T0, Word.mul(w, A, z)), Word.mul(w, M, N)),
                    B, pack_lv_ext(16n, pad, b), Equal.sym(Word(w), pack_lv_ext(16n, pad, b), B, hpb)),
                  Equal.cong(Word(w), Word(w), z => Word.add(w, Word.add(w, T0, Word.mul(w, A, pack_lv_ext(16n, pad, b))), Word.mul(w, z, N)),
                    M, pack_lv_ext(16n, pad, ms), Equal.sym(Word(w), pack_lv_ext(16n, pad, ms), M, hpm))))),
            hring)
          +hcs_val = cond_sub_n_val_ext(pad, rf, hcs_lt, hcs_eq272)
          +hrhs = Equal.trans(Word(w),
            WP.word_shl_iter(256n, w, WP.word_zext(288n, pad, row16_val288(rf))),
            WP.word_shl_iter(256n, w, Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), cond_sub_n_term_ext(pad, rf))),
            Word.add(w, WP.word_shl_iter(256n, w, WP.word_zext(288n, pad, scalar16_val288(res))),
              WP.word_shl_iter(256n, w, cond_sub_n_term_ext(pad, rf))),
            Equal.cong(Word(w), Word(w), z => WP.word_shl_iter(256n, w, z),
              WP.word_zext(288n, pad, row16_val288(rf)),
              Word.add(w, WP.word_zext(288n, pad, scalar16_val288(res)), cond_sub_n_term_ext(pad, rf)), hcs_val),
            word_shl_iter_add(256n, w, WP.word_zext(288n, pad, scalar16_val288(res)), cond_sub_n_term_ext(pad, rf)))
          +hmont_eq = Equal.trans(Word(w),
            Word.add(w, Word.mul(w, A, B), Word.mul(w, M, N)),
            WP.word_shl_iter(256n, w, WP.word_zext(288n, pad, row16_val288(rf))),
            Word.add(w, WP.word_shl_iter(256n, w, WP.word_zext(288n, pad, scalar16_val288(res))),
              WP.word_shl_iter(256n, w, cond_sub_n_term_ext(pad, rf))),
            hlhs_ring, hrhs)
          MontLiftOk{hpre_em, hlt2n, hres_eq, hres_wf, hcs_lt, hmont_eq}

def mont256s_from_rows_lift.go(+pad: Nat, +a: LimbVec(16n), +b: LimbVec(16n),
  rows_pf: CiosRowsProof<16n, pad, row16_zero(), a, b>) -> MontLiftProof<pad, a, b>:
  match rows_pf:
    case CiosRowsOk{+hem, +hlt2n, +hring}:
      mont256s_from_rows_lift.finish(pad, a, b, CiosRowsOk{hem, hlt2n, hring},
        cond_sub_n_correct(mont_pre_row(a, b), hlt2n))

def mont256s_from_rows_lift_correct(+pad: Nat, +a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  MontLiftProof<pad, a, b>:
  mont256s_from_rows_lift.go(pad, a, b,
    cios_rows_compose(16n, pad, row16_zero(), a, b, {==}, ha))



# --- Stage 5C-1: 2-adic Cancellation (Odd Modulus) & Euclidean Uniqueness ---

def word_msb_or_false_zero(n: Nat) -> {WP.word_msb_or(n, Word.zero(n), False{}) == False{} : Bool}:
  match n:
    case 0n: {==}
    case 1n++p: word_msb_or_false_zero(p)

def word_msb_or_cat(k: Nat, +m: Nat, +a: Word(k), +b: Word(m), c: Bool) ->
  {WP.word_msb_or(Nat.add(k, m), WP.word_cat(k, m, a, b), c) ==
    WP.word_msb_or(m, b, WP.word_msb_or(k, a, c)) : Bool}:
  match k:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match a:
        case WCon{False{}, t}: word_msb_or_cat(p, m, t, b, False{})
        case WCon{True{}, t}: word_msb_or_cat(p, m, t, b, True{})

def word_msb_or_zext_zero(+k: Nat, +r: Nat, +a: Word(k), c: Bool) ->
  {WP.word_msb_or(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, a), c) == False{} : Bool}:
  Equal.trans(Bool,
    WP.word_msb_or(Nat.add(k, 1n+r), WP.word_cat(k, 1n+r, a, Word.zero(1n+r)), c),
    WP.word_msb_or(1n+r, Word.zero(1n+r), WP.word_msb_or(k, a, c)),
    False{},
    word_msb_or_cat(k, 1n+r, a, Word.zero(1n+r), c),
    word_msb_or_false_zero(r))

def word_add_carry_self_zext(+k: Nat, +r: Nat, +a: Word(k)) ->
  {WP.word_add_carry(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, a), WP.word_zext(k, 1n+r, a)) == False{} : Bool}:
  Equal.trans(Bool,
    WP.word_add_carry(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, a), WP.word_zext(k, 1n+r, a)),
    WP.word_msb_or(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, a), False{}),
    False{},
    WP.word_add_carry_self(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, a)),
    word_msb_or_zext_zero(k, r, a, False{}))

def word_shl_put_zero(r: Nat, b: Bool) ->
  {Word.shl.put(1n+r, b, Word.zero(1n+r)) == WCon{b, Word.zero(r)} : Word(1n+r)}:
  match r:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(1n+p), Word(1n+1n+p), w => WCon{b, w},
        Word.shl.put(1n+p, False{}, Word.zero(1n+p)), WCon{False{}, Word.zero(p)}, word_shl_put_zero(p, False{}))

# --- Polymorphic shift-safety via word_bit(w, idx) (zero Nat casts, zero constant unfolding!) ---

def nat_lt(a: Nat, b: Nat) -> Bool:
  match a b:
    case 0n 0n: False{}
    case 0n 1n+bp: True{}
    case 1n+ap 0n: False{}
    case 1n+ap 1n+bp: nat_lt(ap, bp)

def nat_lt_step_l(a: Nat, b: Nat, h: {nat_lt(1n+a, b) == True{} : Bool}) -> {nat_lt(a, b) == True{} : Bool}:
  match a b:
    case 0n 0n: WP.absurd_false_eq_true({False{} == True{} : Bool}, h)
    case 0n 1n+bp: {==}
    case 1n+ap 0n: WP.absurd_false_eq_true({False{} == True{} : Bool}, h)
    case 1n+ap 1n+bp: nat_lt_step_l(ap, bp, h)

def nat_lt_add_r(k: Nat, +a: Nat, +b: Nat, +h: {nat_lt(Nat.add(k, a), b) == True{} : Bool}) ->
  {nat_lt(a, b) == True{} : Bool}:
  match k:
    case 0n: h
    case 1n++kp: nat_lt_add_r(kp, a, b, nat_lt_step_l(Nat.add(kp, a), b, h))

def word_bit(w: Nat, idx: Nat) -> Word(w):
  match w:
    case 0n: WNil{}
    case 1n+wp:
      match idx:
        case 0n: WCon{True{}, Word.zero(wp)}
        case 1n+ip: WCon{False{}, word_bit(wp, ip)}

def word_msb_or_bit(w: Nat, idx: Nat, hlt: {nat_lt(1n+idx, w) == True{} : Bool}) ->
  {WP.word_msb_or(w, word_bit(w, idx), False{}) == False{} : Bool}:
  match w:
    case 0n: WP.absurd_false_eq_true({False{} == False{} : Bool}, hlt)
    case 1n++wp:
      match wp:
        case 0n:
          match idx:
            case 0n: WP.absurd_false_eq_true({True{} == False{} : Bool}, hlt)
            case 1n+ip: WP.absurd_false_eq_true({False{} == False{} : Bool}, hlt)
        case 1n++wpp:
          match idx:
            case 0n: word_msb_or_false_zero(wpp)
            case 1n++ip: word_msb_or_bit(1n+wpp, ip, hlt)

def word_shl_put_bit(w: Nat, b: Bool, idx: Nat) ->
  {Word.shl.put(1n+w, b, word_bit(1n+w, idx)) == WCon{b, word_bit(w, idx)} : Word(1n+w)}:
  match w:
    case 0n:
      match idx:
        case 0n: {==}
        case 1n+ip: {==}
    case 1n++wp:
      match idx:
        case 0n:
          Equal.cong(Word(1n+wp), Word(1n+1n+wp), z => WCon{b, z},
            Word.shl.put(1n+wp, True{}, Word.zero(1n+wp)), WCon{True{}, Word.zero(wp)},
            word_shl_put_zero(wp, True{}))
        case 1n++ip:
          Equal.cong(Word(1n+wp), Word(1n+1n+wp), z => WCon{b, z},
            Word.shl.put(1n+wp, False{}, word_bit(1n+wp, ip)), WCon{False{}, word_bit(wp, ip)},
            word_shl_put_bit(wp, False{}, ip))

def word_shl_bit(w: Nat, +idx: Nat) -> {Word.shl(w, word_bit(w, idx)) == word_bit(w, 1n+idx) : Word(w)}:
  match w:
    case 0n: {==}
    case 1n++wp:
      match idx:
        case 0n: word_shl_put_bit(wp, False{}, 0n)
        case 1n+ip: word_shl_put_bit(wp, False{}, 1n+ip)

def word_shl_safe_bit(k: Nat, +w: Nat, +idx: Nat,
  +hlt: {nat_lt(Nat.add(k, idx), w) == True{} : Bool}) ->
  {WP.word_shl_safe(k, w, word_bit(w, idx)) == True{} : Bool}:
  match k:
    case 0n: {==}
    case 1n++kp:
      +hlt_1 = nat_lt_add_r(kp, 1n+idx, w,
        Equal.trans(Bool, nat_lt(Nat.add(kp, 1n+idx), w), nat_lt(1n+Nat.add(kp, idx), w), True{},
          Equal.cong(Nat, Bool, n => nat_lt(n, w), Nat.add(kp, 1n+idx), 1n+Nat.add(kp, idx), nat_add_succ_r(kp, idx)), hlt))
      +hnc = Equal.trans(Bool,
        WP.word_add_carry(w, word_bit(w, idx), word_bit(w, idx)),
        WP.word_msb_or(w, word_bit(w, idx), False{}), False{},
        WP.word_add_carry_self(w, word_bit(w, idx)),
        word_msb_or_bit(w, idx, hlt_1))
      +hlt_next = Equal.trans(Bool, nat_lt(Nat.add(kp, 1n+idx), w), nat_lt(1n+Nat.add(kp, idx), w), True{},
        Equal.cong(Nat, Bool, n => nat_lt(n, w), Nat.add(kp, 1n+idx), 1n+Nat.add(kp, idx), nat_add_succ_r(kp, idx)), hlt)
      +hih = Equal.trans(Bool,
        WP.word_shl_safe(kp, w, Word.shl(w, word_bit(w, idx))),
        WP.word_shl_safe(kp, w, word_bit(w, 1n+idx)), True{},
        Equal.cong(Word(w), Bool, z => WP.word_shl_safe(kp, w, z),
          Word.shl(w, word_bit(w, idx)), word_bit(w, 1n+idx), word_shl_bit(w, idx)),
        word_shl_safe_bit(kp, w, 1n+idx, hlt_next))
      bool_and_true_l(Bool.not(WP.word_add_carry(w, word_bit(w, idx), word_bit(w, idx))),
        WP.word_shl_safe(kp, w, Word.shl(w, word_bit(w, idx))),
        Equal.cong(Bool, Bool, Bool.not, WP.word_add_carry(w, word_bit(w, idx), word_bit(w, idx)), False{}, hnc), hih)

def word_bit_eq_shl_k(m: Nat, +r: Nat) ->
  {word_bit(Nat.add(m, 1n+r), m) == WP.word_shl_k(m, 1n+r, WP.word_one(1n+r)) : Word(Nat.add(m, 1n+r))}:
  match m:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(Nat.add(p, 1n+r)), Word(1n+Nat.add(p, 1n+r)), w => WCon{False{}, w},
        word_bit(Nat.add(p, 1n+r), p), WP.word_shl_k(p, 1n+r, WP.word_one(1n+r)), word_bit_eq_shl_k(p, r))

def word_zext_le_shl_k_one(+m: Nat, +r: Nat, +x: Word(m)) ->
  {WP.word_le(Nat.add(m, 1n+r), WP.word_zext(m, 1n+r, x), WP.word_shl_k(m, 1n+r, WP.word_one(1n+r))) == True{} : Bool}:
  +hcmp = WP.word_cmp_cat(m, 1n+r, x, Word.zero(1n+r), Word.zero(m), WP.word_one(1n+r))
  +h0lt1 = Equal.trans(Cmp, Word.cmp(1n+r, Word.zero(1n+r), WP.word_one(1n+r)),
    Word.cmp.fin(False{}, True{}, Word.cmp(r, Word.zero(r), Word.zero(r))), LT{},
    {==}, Equal.cong(Cmp, Cmp, c => Word.cmp.fin(False{}, True{}, c), Word.cmp(r, Word.zero(r), Word.zero(r)), EQ{}, WP.word_cmp_refl(r, Word.zero(r))))
  Equal.trans(Bool,
    WP.word_le(Nat.add(m, 1n+r), WP.word_zext(m, 1n+r, x), WP.word_shl_k(m, 1n+r, WP.word_one(1n+r))),
    WP.cmp_is_le(WP.cmp_lex(Word.cmp(1n+r, Word.zero(1n+r), WP.word_one(1n+r)), Word.cmp(m, x, Word.zero(m)))),
    True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_le,
      Word.cmp(Nat.add(m, 1n+r), WP.word_zext(m, 1n+r, x), WP.word_shl_k(m, 1n+r, WP.word_one(1n+r))),
      WP.cmp_lex(Word.cmp(1n+r, Word.zero(1n+r), WP.word_one(1n+r)), Word.cmp(m, x, Word.zero(m))), hcmp),
    Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.cmp_lex(c, Word.cmp(m, x, Word.zero(m)))),
      Word.cmp(1n+r, Word.zero(1n+r), WP.word_one(1n+r)), LT{}, h0lt1))

def word_shl_safe_zext_any(+k: Nat, +m: Nat, +r: Nat, +x: Word(m),
  +hlt: {nat_lt(Nat.add(k, m), Nat.add(m, 1n+r)) == True{} : Bool}) ->
  {WP.word_shl_safe(k, Nat.add(m, 1n+r), WP.word_zext(m, 1n+r, x)) == True{} : Bool}:
  +w = Nat.add(m, 1n+r)
  +hs_one = Equal.trans(Bool,
    WP.word_shl_safe(k, w, WP.word_shl_k(m, 1n+r, WP.word_one(1n+r))),
    WP.word_shl_safe(k, w, word_bit(w, m)), True{},
    Equal.cong(Word(w), Bool, z => WP.word_shl_safe(k, w, z),
      WP.word_shl_k(m, 1n+r, WP.word_one(1n+r)), word_bit(w, m),
      Equal.sym(Word(w), word_bit(w, m), WP.word_shl_k(m, 1n+r, WP.word_one(1n+r)), word_bit_eq_shl_k(m, r))),
    word_shl_safe_bit(k, w, m, hlt))
  WP.word_shl_safe_mono(k, w, WP.word_zext(m, 1n+r, x), WP.word_shl_k(m, 1n+r, WP.word_one(1n+r)),
    word_zext_le_shl_k_one(m, r, x), hs_one)

# --- Clean snoc, shr, shl injectivity, and odd-modulus 2-adic cancellation ---

def word_snoc(n: Nat, w: Word(n), b: Bool) -> Word(1n+n):
  match n:
    case 0n:
      match w:
        case WNil{}: WCon{b, WNil{}}
    case 1n+p:
      match w:
        case WCon{h, t}: WCon{h, word_snoc(p, t, b)}

def word_snoc_zero_false(n: Nat) -> {word_snoc(n, Word.zero(n), False{}) == Word.zero(1n+n) : Word(1n+n)}:
  match n:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(1n+p), Word(1n+1n+p), w => WCon{False{}, w},
        word_snoc(p, Word.zero(p), False{}), Word.zero(1n+p), word_snoc_zero_false(p))

def word_shl_put_snoc(n: Nat, b: Bool, +t: Word(n), hi: Bool) ->
  {Word.shl.put(1n+n, b, word_snoc(n, t, hi)) == WCon{b, t} : Word(1n+n)}:
  match n:
    case 0n:
      match t:
        case WNil{}: {==}
    case 1n++p:
      match t:
        case WCon{h, r}:
          Equal.cong(Word(1n+p), Word(1n+1n+p), w => WCon{b, w},
            Word.shl.put(1n+p, h, word_snoc(p, r, hi)), WCon{h, r}, word_shl_put_snoc(p, h, r, hi))

# Clean shift-safe lemma via WP.word_shl_zext_no_carry (zero Nat.add_succ_r casts!)
def word_shl_safe_zext_pad(k: Nat, +m: Nat, +r: Nat, +x: Word(m),
  +hsafe: {WP.word_shl_safe(k, m, x) == True{} : Bool}) ->
  {WP.word_shl_safe(k, Nat.add(m, r), WP.word_zext(m, r, x)) == True{} : Bool}:
  match k:
    case 0n: {==}
    case 1n++kp:
      +hnc = WP.bool_not_true_is_false(WP.word_add_carry(m, x, x),
        WP.bool_and_left(Bool.not(WP.word_add_carry(m, x, x)), WP.word_shl_safe(kp, m, Word.shl(m, x)), hsafe))
      +hs2 = WP.bool_and_right(Bool.not(WP.word_add_carry(m, x, x)), WP.word_shl_safe(kp, m, Word.shl(m, x)), hsafe)
      +hnc_z = Equal.trans(Bool,
        WP.word_add_carry(Nat.add(m, r), WP.word_zext(m, r, x), WP.word_zext(m, r, x)),
        WP.word_adc_carry(r, Word.zero(r), Word.zero(r), WP.word_add_carry(m, x, x)), False{},
        WP.word_adc_carry_cat(m, r, x, Word.zero(r), x, Word.zero(r), False{}),
        Equal.trans(Bool,
          WP.word_adc_carry(r, Word.zero(r), Word.zero(r), WP.word_add_carry(m, x, x)),
          WP.word_adc_carry(r, Word.zero(r), Word.zero(r), False{}), False{},
          Equal.cong(Bool, Bool, c => WP.word_adc_carry(r, Word.zero(r), Word.zero(r), c),
            WP.word_add_carry(m, x, x), False{}, hnc),
          WP.word_adc_carry_zero_r(r, Word.zero(r))))
      +hshl = WP.word_shl_zext_no_carry(m, r, x, hnc)
      +hih = Equal.trans(Bool,
        WP.word_shl_safe(kp, Nat.add(m, r), Word.shl(Nat.add(m, r), WP.word_zext(m, r, x))),
        WP.word_shl_safe(kp, Nat.add(m, r), WP.word_zext(m, r, Word.shl(m, x))), True{},
        Equal.cong(Word(Nat.add(m, r)), Bool, z => WP.word_shl_safe(kp, Nat.add(m, r), z),
          Word.shl(Nat.add(m, r), WP.word_zext(m, r, x)), WP.word_zext(m, r, Word.shl(m, x)), hshl),
        word_shl_safe_zext_pad(kp, m, r, Word.shl(m, x), hs2))
      bool_and_true_l(Bool.not(WP.word_add_carry(Nat.add(m, r), WP.word_zext(m, r, x), WP.word_zext(m, r, x))),
        WP.word_shl_safe(kp, Nat.add(m, r), Word.shl(Nat.add(m, r), WP.word_zext(m, r, x))),
        Equal.cong(Bool, Bool, Bool.not, WP.word_add_carry(Nat.add(m, r), WP.word_zext(m, r, x), WP.word_zext(m, r, x)), False{}, hnc_z),
        hih)

# Concrete width-free shift safety: any x : Word(256n) is 528-shift-safe in Word(785n) and 144-shift-safe in Word(416n)!
# Even better: any x : Word(k) is m-shift-safe in Word(Nat.add(k, 1n+m)) using Word.shl_k!
def word_shl_safe_from_ones(k: Nat, +n: Nat, +x: Word(n), +b: Word(n),
  +hle: {WP.word_le(n, x, b) == True{} : Bool},
  +hsafe: {WP.word_shl_safe(k, n, b) == True{} : Bool}) ->
  {WP.word_shl_safe(k, n, x) == True{} : Bool}:
  WP.word_shl_safe_mono(k, n, x, b, hle, hsafe)

def word_shl_iter_zext_no_carry(k: Nat, +n: Nat, +r: Nat, +x: Word(n),
  +hsafe: {WP.word_shl_safe(k, n, x) == True{} : Bool}) ->
  {WP.word_shl_iter(k, Nat.add(n, r), WP.word_zext(n, r, x)) ==
    WP.word_zext(n, r, WP.word_shl_iter(k, n, x)) : Word(Nat.add(n, r))}:
  match k:
    case 0n: {==}
    case 1n++kp:
      +hnc = WP.bool_not_true_is_false(WP.word_add_carry(n, x, x),
        WP.bool_and_left(Bool.not(WP.word_add_carry(n, x, x)), WP.word_shl_safe(kp, n, Word.shl(n, x)), hsafe))
      +hs2 = WP.bool_and_right(Bool.not(WP.word_add_carry(n, x, x)), WP.word_shl_safe(kp, n, Word.shl(n, x)), hsafe)
      Equal.trans(Word(Nat.add(n, r)),
        WP.word_shl_iter(kp, Nat.add(n, r), Word.shl(Nat.add(n, r), WP.word_zext(n, r, x))),
        WP.word_shl_iter(kp, Nat.add(n, r), WP.word_zext(n, r, Word.shl(n, x))),
        WP.word_zext(n, r, WP.word_shl_iter(kp, n, Word.shl(n, x))),
        Equal.cong(Word(Nat.add(n, r)), Word(Nat.add(n, r)), z => WP.word_shl_iter(kp, Nat.add(n, r), z),
          Word.shl(Nat.add(n, r), WP.word_zext(n, r, x)), WP.word_zext(n, r, Word.shl(n, x)),
          WP.word_shl_zext_no_carry(n, r, x, hnc)),
        word_shl_iter_zext_no_carry(kp, n, r, Word.shl(n, x), hs2))

# LSB, tail, SHR, and injectivity of Word.shl when MSB == False
def word_lsb(+p: Nat, w: Word(1n+p)) -> Bool:
  match w:
    case WCon{b, _}: b

def word_tail_w(+p: Nat, w: Word(1n+p)) -> Word(p):
  match w:
    case WCon{_, t}: t

def word_shr(+p: Nat, w: Word(1n+p)) -> Word(1n+p):
  match w:
    case WCon{_, t}: word_snoc(p, t, False{})

def word_shr_iter(k: Nat, +p: Nat, w: Word(1n+p)) -> Word(1n+p):
  match k:
    case 0n: w
    case 1n+kp: word_shr_iter(kp, p, word_shr(p, w))

def word_shl_shr_even(p: Nat, +t: Word(p)) ->
  {Word.shl(1n+p, word_shr(p, WCon{False{}, t})) == WCon{False{}, t} : Word(1n+p)}:
  match p:
    case 0n:
      match t:
        case WNil{}: {==}
    case 1n++pp:
      match t:
        case WCon{h, r}: word_shl_put_snoc(1n+pp, False{}, WCon{h, r}, False{})

def word_add_one_even(+p: Nat, +t: Word(p)) ->
  {Word.add(1n+p, WCon{False{}, t}, WP.word_one(1n+p)) == WCon{True{}, t} : Word(1n+p)}:
  Equal.cong(Word(p), Word(1n+p), w => WCon{True{}, w},
    Word.add(p, t, Word.zero(p)), t, WP.word_add_zero_r(p, t))

def word_zext_snoc_false(n: Nat, +r: Nat, +t: Word(n)) ->
  {WP.word_zext(1n+n, r, word_snoc(n, t, False{})) ==
    word_snoc(Nat.add(n, r), WP.word_zext(n, r, t), False{}) : Word(1n+Nat.add(n, r))}:
  match n:
    case 0n:
      match t:
        case WNil{}:
          Equal.sym(Word(1n+r), word_snoc(r, Word.zero(r), False{}), Word.zero(1n+r),
            word_snoc_zero_false(r))
    case 1n++p:
      match t:
        case WCon{h, rest}:
          Equal.cong(Word(1n+Nat.add(p, r)), Word(1n+1n+Nat.add(p, r)), w => WCon{h, w},
            WP.word_zext(1n+p, r, word_snoc(p, rest, False{})),
            word_snoc(Nat.add(p, r), WP.word_zext(p, r, rest), False{}),
            word_zext_snoc_false(p, r, rest))

def word_zext_shr(+p: Nat, +r: Nat, +w: Word(1n+p)) ->
  {WP.word_zext(1n+p, r, word_shr(p, w)) == word_shr(Nat.add(p, r), WP.word_zext(1n+p, r, w)) : Word(1n+Nat.add(p, r))}:
  match w:
    case WCon{_, t}: word_zext_snoc_false(p, r, t)

def word_shl_put_inj.pack(+p: Nat, +b1: Bool, +b2: Bool, +h1: Bool, +h2: Bool, +r1: Word(p), +r2: Word(p),
  +hb: {b1 == b2 : Bool},
  ih: ({h1 == h2 : Bool} & {r1 == r2 : Word(p)})) ->
  ({b1 == b2 : Bool} & {WCon{h1, r1} == WCon{h2, r2} : Word(1n+p)}):
  match ih:
    case (+hh, +hr):
      (hb, Equal.trans(Word(1n+p), WCon{h1, r1}, WCon{h2, r1}, WCon{h2, r2},
        Equal.cong(Bool, Word(1n+p), b => WCon{b, r1}, h1, h2, hh),
        Equal.cong(Word(p), Word(1n+p), r => WCon{h2, r}, r1, r2, hr)))

def word_shl_put_inj(n: Nat, +b1: Bool, +b2: Bool, +t1: Word(n), +t2: Word(n),
  +heq: {Word.shl.put(n, b1, t1) == Word.shl.put(n, b2, t2) : Word(n)},
  +hm1: {WP.word_msb_or(n, t1, b1) == False{} : Bool},
  +hm2: {WP.word_msb_or(n, t2, b2) == False{} : Bool}) ->
  ({b1 == b2 : Bool} & {t1 == t2 : Word(n)}):
  match n:
    case 0n:
      match t1 t2:
        case WNil{} WNil{}:
          (Equal.trans(Bool, b1, False{}, b2, hm1, Equal.sym(Bool, b2, False{}, hm2)), {==})
    case 1n++p:
      match t1 t2:
        case WCon{+h1, +r1} WCon{+h2, +r2}:
          +hb = Equal.cong(Word(1n+p), Bool, w => word_lsb(p, w),
            WCon{b1, Word.shl.put(p, h1, r1)}, WCon{b2, Word.shl.put(p, h2, r2)}, heq)
          +ht = Equal.cong(Word(1n+p), Word(p), w => word_tail_w(p, w),
            WCon{b1, Word.shl.put(p, h1, r1)}, WCon{b2, Word.shl.put(p, h2, r2)}, heq)
          word_shl_put_inj.pack(p, b1, b2, h1, h2, r1, r2, hb, word_shl_put_inj(p, h1, h2, r1, r2, ht, hm1, hm2))

def word_shl_inj.snd(+n: Nat, +u: Word(n), +v: Word(n),
  p: ({False{} == False{} : Bool} & {u == v : Word(n)})) -> {u == v : Word(n)}:
  match p:
    case (_, +hu): hu

def word_shl_inj(n: Nat, +u: Word(n), +v: Word(n),
  +heq: {Word.shl(n, u) == Word.shl(n, v) : Word(n)},
  +hm1: {WP.word_msb_or(n, u, False{}) == False{} : Bool},
  +hm2: {WP.word_msb_or(n, v, False{}) == False{} : Bool}) ->
  {u == v : Word(n)}:
  match n:
    case 0n:
      match u v:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match u v:
        case WCon{b1, t1} WCon{b2, t2}:
          word_shl_inj.snd(1n+p, WCon{b1, t1}, WCon{b2, t2},
            word_shl_put_inj(1n+p, False{}, False{}, WCon{b1, t1}, WCon{b2, t2}, heq, hm1, hm2))

# Unconditional abelian-group cancellation in Word(w): a + c == b + c => a == b
def word_add_cancel_r(+w: Nat, +a: Word(w), +b: Word(w), +c: Word(w),
  +heq: {Word.add(w, a, c) == Word.add(w, b, c) : Word(w)}) -> {a == b : Word(w)}:
  Equal.trans(Word(w), a, Word.sub(w, Word.add(w, a, c), c), b,
    Equal.sym(Word(w), Word.sub(w, Word.add(w, a, c), c), a, WP.word_add_sub_cancel(w, a, c)),
    Equal.trans(Word(w), Word.sub(w, Word.add(w, a, c), c), Word.sub(w, Word.add(w, b, c), c), b,
      Equal.cong(Word(w), Word(w), z => Word.sub(w, z, c), Word.add(w, a, c), Word.add(w, b, c), heq),
      WP.word_add_sub_cancel(w, b, c)))

# LSB of add, shl, and mul with an odd word
def word_lsb_add(+p: Nat, +a: Word(1n+p), +b: Word(1n+p)) ->
  {word_lsb(p, Word.add(1n+p, a, b)) == Bool.xor(word_lsb(p, a), word_lsb(p, b)) : Bool}:
  match a b:
    case WCon{False{}, _} WCon{False{}, _}: {==}
    case WCon{False{}, _} WCon{True{}, _}:  {==}
    case WCon{True{}, _}  WCon{False{}, _}: {==}
    case WCon{True{}, _}  WCon{True{}, _}:  {==}

def word_lsb_shl(+p: Nat, +a: Word(1n+p)) -> {word_lsb(p, Word.shl(1n+p, a)) == False{} : Bool}:
  match a:
    case WCon{_, _}: {==}

def bool_xor_false_r(b: Bool) -> {Bool.xor(b, False{}) == b : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def bool_xor_false_l(b: Bool) -> {Bool.xor(False{}, b) == b : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def word_lsb_mul_go_even(k: Nat, +p: Nat, +a: Word(k), +b: Word(1n+p), +acc: Word(1n+p),
  +hb: {word_lsb(p, b) == False{} : Bool}) ->
  {word_lsb(p, Word.mul.go(1n+p, k, a, b, acc)) == word_lsb(p, acc) : Bool}:
  match k:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++kp:
      match a:
        case WCon{False{}, t}:
          word_lsb_mul_go_even(kp, p, t, Word.shl(1n+p, b), acc, word_lsb_shl(p, b))
        case WCon{True{}, t}:
          +hadd = Equal.trans(Bool, word_lsb(p, Word.add(1n+p, acc, b)),
            Bool.xor(word_lsb(p, acc), word_lsb(p, b)), word_lsb(p, acc),
            word_lsb_add(p, acc, b),
            Equal.trans(Bool, Bool.xor(word_lsb(p, acc), word_lsb(p, b)),
              Bool.xor(word_lsb(p, acc), False{}), word_lsb(p, acc),
              Equal.cong(Bool, Bool, x => Bool.xor(word_lsb(p, acc), x), word_lsb(p, b), False{}, hb),
              bool_xor_false_r(word_lsb(p, acc))))
          Equal.trans(Bool,
            word_lsb(p, Word.mul.go(1n+p, kp, t, Word.shl(1n+p, b), Word.add(1n+p, acc, b))),
            word_lsb(p, Word.add(1n+p, acc, b)), word_lsb(p, acc),
            word_lsb_mul_go_even(kp, p, t, Word.shl(1n+p, b), Word.add(1n+p, acc, b), word_lsb_shl(p, b)),
            hadd)

def word_lsb_mul_odd(+p: Nat, +a: Word(1n+p), +b: Word(1n+p),
  +hb: {word_lsb(p, b) == True{} : Bool}) ->
  {word_lsb(p, Word.mul(1n+p, a, b)) == word_lsb(p, a) : Bool}:
  match a:
    case WCon{False{}, t}:
      word_lsb_mul_go_even(p, p, t, Word.shl(1n+p, b), Word.zero(1n+p), word_lsb_shl(p, b))
    case WCon{True{}, t}:
      Equal.trans(Bool,
        word_lsb(p, Word.mul.go(1n+p, p, t, Word.shl(1n+p, b), Word.add(1n+p, Word.zero(1n+p), b))),
        word_lsb(p, Word.add(1n+p, Word.zero(1n+p), b)), True{},
        word_lsb_mul_go_even(p, p, t, Word.shl(1n+p, b), Word.add(1n+p, Word.zero(1n+p), b), word_lsb_shl(p, b)),
        Equal.trans(Bool, word_lsb(p, Word.add(1n+p, Word.zero(1n+p), b)), word_lsb(p, b), True{},
          Equal.cong(Word(1n+p), Bool, z => word_lsb(p, z), Word.add(1n+p, Word.zero(1n+p), b), b, WP.word_add_zero_l(1n+p, b)), hb))

def word_lsb_shl_plus_mul_odd(+p: Nat, +x: Word(1n+p), +c: Word(1n+p), +n: Word(1n+p),
  +hn: {word_lsb(p, n) == True{} : Bool}) ->
  {word_lsb(p, Word.add(1n+p, Word.shl(1n+p, x), Word.mul(1n+p, c, n))) == word_lsb(p, c) : Bool}:
  Equal.trans(Bool,
    word_lsb(p, Word.add(1n+p, Word.shl(1n+p, x), Word.mul(1n+p, c, n))),
    Bool.xor(word_lsb(p, Word.shl(1n+p, x)), word_lsb(p, Word.mul(1n+p, c, n))),
    word_lsb(p, c),
    word_lsb_add(p, Word.shl(1n+p, x), Word.mul(1n+p, c, n)),
    Equal.trans(Bool,
      Bool.xor(word_lsb(p, Word.shl(1n+p, x)), word_lsb(p, Word.mul(1n+p, c, n))),
      Bool.xor(False{}, word_lsb(p, c)),
      word_lsb(p, c),
      Equal.trans(Bool,
        Bool.xor(word_lsb(p, Word.shl(1n+p, x)), word_lsb(p, Word.mul(1n+p, c, n))),
        Bool.xor(False{}, word_lsb(p, Word.mul(1n+p, c, n))),
        Bool.xor(False{}, word_lsb(p, c)),
        Equal.cong(Bool, Bool, z => Bool.xor(z, word_lsb(p, Word.mul(1n+p, c, n))),
          word_lsb(p, Word.shl(1n+p, x)), False{}, word_lsb_shl(p, x)),
        Equal.cong(Bool, Bool, z => Bool.xor(False{}, z),
          word_lsb(p, Word.mul(1n+p, c, n)), word_lsb(p, c), word_lsb_mul_odd(p, c, n, hn))),
      bool_xor_false_l(word_lsb(p, c))))

# --- Word(785n) -> Word(800n) safe product, MSB == False, and 2-adic cancellation ---

def word_pack_unpack_lv(k: Nat, +w: Word(mul16(k))) ->
  {pack_limbs(k, word_to_lv(k, w)) == w : Word(mul16(k))}:
  match k:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      Equal.trans(Word(Nat.add(16n, mul16(p))),
        WP.word_cat(16n, mul16(p), WP.word_lo(16n, mul16(p), w), pack_limbs(p, word_to_lv(p, WP.word_hi(16n, mul16(p), w)))),
        WP.word_cat(16n, mul16(p), WP.word_lo(16n, mul16(p), w), WP.word_hi(16n, mul16(p), w)),
        w,
        Equal.cong(Word(mul16(p)), Word(Nat.add(16n, mul16(p))), z => WP.word_cat(16n, mul16(p), WP.word_lo(16n, mul16(p), w), z),
          pack_limbs(p, word_to_lv(p, WP.word_hi(16n, mul16(p), w))), WP.word_hi(16n, mul16(p), w),
          word_pack_unpack_lv(p, WP.word_hi(16n, mul16(p), w))),
        WP.word_cat_lo_hi(16n, mul16(p), w))

def word_zext_256_assoc(+m: Nat, +r: Nat, +x: Word(256n)) ->
  {WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, x)) ==
    WP.word_zext(256n, Nat.add(m, r), x) : Word(Nat.add(256n, Nat.add(m, r)))}:
  +v = word_to_lv(16n, x)
  +hpk = word_pack_unpack_lv(16n, x)
  Equal.trans(Word(Nat.add(256n, Nat.add(m, r))),
    WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, x)),
    WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, pack_limbs(16n, v))),
    WP.word_zext(256n, Nat.add(m, r), x),
    Equal.cong(Word(256n), Word(Nat.add(256n, Nat.add(m, r))),
      z => WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, z)),
      x, pack_limbs(16n, v), Equal.sym(Word(256n), pack_limbs(16n, v), x, hpk)),
    Equal.trans(Word(Nat.add(256n, Nat.add(m, r))),
      WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, pack_limbs(16n, v))),
      WP.word_zext(256n, Nat.add(m, r), pack_limbs(16n, v)),
      WP.word_zext(256n, Nat.add(m, r), x),
      word_zext_lv16(m, r, v),
      Equal.cong(Word(256n), Word(Nat.add(256n, Nat.add(m, r))),
        z => WP.word_zext(256n, Nat.add(m, r), z), pack_limbs(16n, v), x, hpk)))

def word_mul_go_zext_eq_safe.unpack(+k: Nat, +n: Nat, +r: Nat, +a: Word(k), +b: Word(n),
  mz: WP.MulZextResult<k, n, r, a, b>) ->
  {Word.mul.go(Nat.add(n, r), k, a, WP.word_zext(n, r, b), Word.zero(Nat.add(n, r))) ==
    WP.word_zext(n, r, Word.mul.go(n, k, a, b, Word.zero(n))) : Word(Nat.add(n, r))}:
  match mz:
    case WP.MulZextOk{_, _, +hz}: hz

def word_mul_go_zext_eq_safe(+k: Nat, +m: Nat, +r: Nat, +extra: Nat,
  +a: Word(k), +b: Word(m),
  +hlt: {nat_lt(Nat.add(k, m), Nat.add(m, 1n+r)) == True{} : Bool}) ->
  {Word.mul.go(Nat.add(Nat.add(m, 1n+r), extra), k, a,
    WP.word_zext(Nat.add(m, 1n+r), extra, WP.word_zext(m, 1n+r, b)),
    Word.zero(Nat.add(Nat.add(m, 1n+r), extra))) ==
    WP.word_zext(Nat.add(m, 1n+r), extra,
      Word.mul.go(Nat.add(m, 1n+r), k, a, WP.word_zext(m, 1n+r, b), Word.zero(Nat.add(m, 1n+r)))) :
    Word(Nat.add(Nat.add(m, 1n+r), extra))}:
  word_mul_go_zext_eq_safe.unpack(k, Nat.add(m, 1n+r), extra, a, WP.word_zext(m, 1n+r, b),
    WP.word_mul_go_zext_bound(k, Nat.add(m, 1n+r), extra, a, WP.word_zext(m, 1n+r, b),
      word_shl_safe_zext_any(k, m, r, b, hlt)))

def word_mul_528_256_zext_785(+c: Word(528n), +n: Word(256n)) ->
  {Word.mul(800n, WP.word_zext(528n, 272n, c), WP.word_zext(256n, 544n, n)) ==
    WP.word_zext(785n, 15n, Word.mul.go(785n, 528n, c, WP.word_zext(256n, 529n, n), Word.zero(785n))) : Word(800n)}:
  +hz = word_mul_go_zext_eq_safe(528n, 256n, 528n, 15n, c, n, {==})
  Equal.trans(Word(800n),
    Word.mul(800n, WP.word_zext(528n, 272n, c), WP.word_zext(256n, 544n, n)),
    Word.mul.go(800n, 528n, c, WP.word_zext(256n, 544n, n), Word.zero(800n)),
    WP.word_zext(785n, 15n, Word.mul.go(785n, 528n, c, WP.word_zext(256n, 529n, n), Word.zero(785n))),
    WP.word_mul_go_zext_a(528n, 272n, 800n, c, WP.word_zext(256n, 544n, n)),
    Equal.trans(Word(800n),
      Word.mul.go(800n, 528n, c, WP.word_zext(256n, 544n, n), Word.zero(800n)),
      Word.mul.go(800n, 528n, c, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, n)), Word.zero(800n)),
      WP.word_zext(785n, 15n, Word.mul.go(785n, 528n, c, WP.word_zext(256n, 529n, n), Word.zero(785n))),
      Equal.cong(Word(800n), Word(800n), z => Word.mul.go(800n, 528n, c, z, Word.zero(800n)),
        WP.word_zext(256n, 544n, n), WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, n)),
        Equal.sym(Word(800n), WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, n)), WP.word_zext(256n, 544n, n),
          word_zext_256_assoc(529n, 15n, n))),
      hz))

def word_adc_zero_carry_msb_any(+r: Nat, c: Bool, b_in: Bool) ->
  {WP.word_msb_or(1n+1n+r, Word.adc(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r), False{}, c), b_in) == False{} : Bool}:
  match c:
    case False{}:
      Equal.trans(Bool,
        WP.word_msb_or(1n+1n+r, Word.add(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r)), b_in),
        WP.word_msb_or(1n+1n+r, Word.zero(1n+1n+r), b_in), False{},
        Equal.cong(Word(1n+1n+r), Bool, z => WP.word_msb_or(1n+1n+r, z, b_in),
          Word.add(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r)), Word.zero(1n+1n+r),
          WP.word_add_zero_l(1n+1n+r, Word.zero(1n+1n+r))),
        word_msb_or_false_zero(1n+r))
    case True{}:
      Equal.trans(Bool,
        WP.word_msb_or(1n+r, Word.adc(1n+r, Word.zero(1n+r), Word.zero(1n+r), False{}, False{}), True{}),
        WP.word_msb_or(1n+r, Word.zero(1n+r), True{}), False{},
        Equal.cong(Word(1n+r), Bool, z => WP.word_msb_or(1n+r, z, True{}),
          Word.add(1n+r, Word.zero(1n+r), Word.zero(1n+r)), Word.zero(1n+r),
          WP.word_add_zero_l(1n+r, Word.zero(1n+r))),
        word_msb_or_false_zero(r))

def word_add_zext_msb_false(+k: Nat, +r: Nat, +x: Word(k), +y: Word(k)) ->
  {WP.word_msb_or(Nat.add(k, 1n+1n+r),
    Word.add(Nat.add(k, 1n+1n+r), WP.word_zext(k, 1n+1n+r, x), WP.word_zext(k, 1n+1n+r, y)), False{}) == False{} : Bool}:
  +w = Nat.add(k, 1n+1n+r)
  +c = WP.word_adc_carry(k, x, y, False{})
  +hcat = WP.word_adc_cat(k, 1n+1n+r, x, Word.zero(1n+1n+r), y, Word.zero(1n+1n+r), False{})
  Equal.trans(Bool,
    WP.word_msb_or(w, Word.add(w, WP.word_zext(k, 1n+1n+r, x), WP.word_zext(k, 1n+1n+r, y)), False{}),
    WP.word_msb_or(w, WP.word_cat(k, 1n+1n+r, Word.add(k, x, y), Word.adc(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r), False{}, c)), False{}),
    False{},
    Equal.cong(Word(w), Bool, z => WP.word_msb_or(w, z, False{}),
      Word.add(w, WP.word_zext(k, 1n+1n+r, x), WP.word_zext(k, 1n+1n+r, y)),
      WP.word_cat(k, 1n+1n+r, Word.add(k, x, y), Word.adc(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r), False{}, c)), hcat),
    Equal.trans(Bool,
      WP.word_msb_or(w, WP.word_cat(k, 1n+1n+r, Word.add(k, x, y), Word.adc(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r), False{}, c)), False{}),
      WP.word_msb_or(1n+1n+r, Word.adc(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r), False{}, c), WP.word_msb_or(k, Word.add(k, x, y), False{})),
      False{},
      word_msb_or_cat(k, 1n+1n+r, Word.add(k, x, y), Word.adc(1n+1n+r, Word.zero(1n+1n+r), Word.zero(1n+1n+r), False{}, c), False{}),
      word_adc_zero_carry_msb_any(r, c, WP.word_msb_or(k, Word.add(k, x, y), False{}))))

def word_adc_carry_zero_any(+r: Nat, c: Bool) ->
  {WP.word_adc_carry(1n+r, Word.zero(1n+r), Word.zero(1n+r), c) == False{} : Bool}:
  match c:
    case False{}: WP.word_adc_carry_zero_r(1n+r, Word.zero(1n+r))
    case True{}: WP.word_adc_carry_zero_r(r, Word.zero(r))

def word_add_carry_zext_false(+k: Nat, +r: Nat, +x: Word(k), +y: Word(k)) ->
  {WP.word_add_carry(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, x), WP.word_zext(k, 1n+r, y)) == False{} : Bool}:
  Equal.trans(Bool,
    WP.word_add_carry(Nat.add(k, 1n+r), WP.word_zext(k, 1n+r, x), WP.word_zext(k, 1n+r, y)),
    WP.word_adc_carry(1n+r, Word.zero(1n+r), Word.zero(1n+r), WP.word_adc_carry(k, x, y, False{})), False{},
    WP.word_adc_carry_cat(k, 1n+r, x, Word.zero(1n+r), y, Word.zero(1n+r), False{}),
    word_adc_carry_zero_any(r, WP.word_adc_carry(k, x, y, False{})))

# Helper: word_msb_or of (zext_785(x) + zext_528(c) * zext_256(n)) in Word(800n) is ALWAYS False!
def word_785_plus_mul_msb_false(+x: Word(785n), +c: Word(528n), +n: Word(256n)) ->
  {WP.word_msb_or(800n,
    Word.add(800n, WP.word_zext(785n, 15n, x),
      Word.mul(800n, WP.word_zext(528n, 272n, c), WP.word_zext(256n, 544n, n))), False{}) == False{} : Bool}:
  +p785 = Word.mul.go(785n, 528n, c, WP.word_zext(256n, 529n, n), Word.zero(785n))
  Equal.trans(Bool,
    WP.word_msb_or(800n, Word.add(800n, WP.word_zext(785n, 15n, x), Word.mul(800n, WP.word_zext(528n, 272n, c), WP.word_zext(256n, 544n, n))), False{}),
    WP.word_msb_or(800n, Word.add(800n, WP.word_zext(785n, 15n, x), WP.word_zext(785n, 15n, p785)), False{}),
    False{},
    Equal.cong(Word(800n), Bool, z => WP.word_msb_or(800n, Word.add(800n, WP.word_zext(785n, 15n, x), z), False{}),
      Word.mul(800n, WP.word_zext(528n, 272n, c), WP.word_zext(256n, 544n, n)), WP.word_zext(785n, 15n, p785),
      word_mul_528_256_zext_785(c, n)),
    word_add_zext_msb_false(785n, 13n, x, p785))

# Helper: zext(528, 272, WCon{b, t}) decomposed as shl(zext(shr)) [+ 1]
def word_zext_even_eq_shl_shr(+t: Word(527n)) ->
  {WP.word_zext(528n, 272n, WCon{False{}, t}) ==
    Word.shl(800n, WP.word_zext(528n, 272n, word_shr(527n, WCon{False{}, t}))) : Word(800n)}:
  Equal.trans(Word(800n),
    WP.word_zext(528n, 272n, WCon{False{}, t}),
    Word.shl(800n, word_shr(799n, WP.word_zext(528n, 272n, WCon{False{}, t}))),
    Word.shl(800n, WP.word_zext(528n, 272n, word_shr(527n, WCon{False{}, t}))),
    Equal.sym(Word(800n), Word.shl(800n, word_shr(799n, WCon{False{}, WP.word_zext(527n, 272n, t)})),
      WCon{False{}, WP.word_zext(527n, 272n, t)}, word_shl_shr_even(799n, WP.word_zext(527n, 272n, t))),
    Equal.cong(Word(800n), Word(800n), z => Word.shl(800n, z),
      word_shr(799n, WP.word_zext(528n, 272n, WCon{False{}, t})),
      WP.word_zext(528n, 272n, word_shr(527n, WCon{False{}, t})),
      Equal.sym(Word(800n), WP.word_zext(528n, 272n, word_shr(527n, WCon{False{}, t})),
        word_shr(799n, WP.word_zext(528n, 272n, WCon{False{}, t})), word_zext_shr(527n, 272n, WCon{False{}, t}))))

def word_zext_odd_eq_add_one(+t: Word(527n)) ->
  {WP.word_zext(528n, 272n, WCon{True{}, t}) ==
    Word.add(800n, WP.word_zext(528n, 272n, WCon{False{}, t}), WP.word_one(800n)) : Word(800n)}:
  Equal.sym(Word(800n),
    Word.add(800n, WCon{False{}, WP.word_zext(527n, 272n, t)}, WP.word_one(800n)),
    WCon{True{}, WP.word_zext(527n, 272n, t)},
    word_add_one_even(799n, WP.word_zext(527n, 272n, t)))

# Core 1-step 2-adic cancellation for odd N : Word(256n)
def odd_cancel_shl_1.even(+x: Word(785n), +y: Word(785n), +t1: Word(527n), +t2: Word(527n), +n: Word(256n),
  +heq: {Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, x)),
           Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, y)),
           Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(785n, 15n, x),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, WCon{False{}, t1})), WP.word_zext(256n, 544n, n))) ==
   Word.add(800n, WP.word_zext(785n, 15n, y),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, WCon{False{}, t2})), WP.word_zext(256n, 544n, n))) : Word(800n)}:
  +X = WP.word_zext(785n, 15n, x)
  +Y = WP.word_zext(785n, 15n, y)
  +N = WP.word_zext(256n, 544n, n)
  +q1 = word_shr(527n, WCon{False{}, t1})
  +q2 = word_shr(527n, WCon{False{}, t2})
  +Q1 = WP.word_zext(528n, 272n, q1)
  +Q2 = WP.word_zext(528n, 272n, q2)
  +hlhs = Equal.trans(Word(800n),
    Word.shl(800n, Word.add(800n, X, Word.mul(800n, Q1, N))),
    Word.add(800n, Word.shl(800n, X), Word.shl(800n, Word.mul(800n, Q1, N))),
    Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N)),
    WP.word_shl_add(800n, X, Word.mul(800n, Q1, N)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.shl(800n, X), z),
      Word.shl(800n, Word.mul(800n, Q1, N)), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N),
      Equal.trans(Word(800n), Word.shl(800n, Word.mul(800n, Q1, N)), Word.mul(800n, Word.shl(800n, Q1), N),
        Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N),
        Equal.sym(Word(800n), Word.mul(800n, Word.shl(800n, Q1), N), Word.shl(800n, Word.mul(800n, Q1, N)), WP.word_mul_shl_l(800n, Q1, N)),
        Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N), Word.shl(800n, Q1), WP.word_zext(528n, 272n, WCon{False{}, t1}),
          Equal.sym(Word(800n), WP.word_zext(528n, 272n, WCon{False{}, t1}), Word.shl(800n, Q1), word_zext_even_eq_shl_shr(t1))))))
  +hrhs = Equal.trans(Word(800n),
    Word.shl(800n, Word.add(800n, Y, Word.mul(800n, Q2, N))),
    Word.add(800n, Word.shl(800n, Y), Word.shl(800n, Word.mul(800n, Q2, N))),
    Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N)),
    WP.word_shl_add(800n, Y, Word.mul(800n, Q2, N)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.shl(800n, Y), z),
      Word.shl(800n, Word.mul(800n, Q2, N)), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N),
      Equal.trans(Word(800n), Word.shl(800n, Word.mul(800n, Q2, N)), Word.mul(800n, Word.shl(800n, Q2), N),
        Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N),
        Equal.sym(Word(800n), Word.mul(800n, Word.shl(800n, Q2), N), Word.shl(800n, Word.mul(800n, Q2, N)), WP.word_mul_shl_l(800n, Q2, N)),
        Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N), Word.shl(800n, Q2), WP.word_zext(528n, 272n, WCon{False{}, t2}),
          Equal.sym(Word(800n), WP.word_zext(528n, 272n, WCon{False{}, t2}), Word.shl(800n, Q2), word_zext_even_eq_shl_shr(t2))))))
  +hshl_eq = Equal.trans(Word(800n),
    Word.shl(800n, Word.add(800n, X, Word.mul(800n, Q1, N))),
    Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N)),
    Word.shl(800n, Word.add(800n, Y, Word.mul(800n, Q2, N))),
    hlhs, Equal.trans(Word(800n),
      Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N)),
      Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N)),
      Word.shl(800n, Word.add(800n, Y, Word.mul(800n, Q2, N))),
      heq, Equal.sym(Word(800n), Word.shl(800n, Word.add(800n, Y, Word.mul(800n, Q2, N))),
        Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N)), hrhs)))
  word_shl_inj(800n, Word.add(800n, X, Word.mul(800n, Q1, N)), Word.add(800n, Y, Word.mul(800n, Q2, N)),
    hshl_eq, word_785_plus_mul_msb_false(x, q1, n), word_785_plus_mul_msb_false(y, q2, n))

def odd_cancel_shl_1.odd_split(+x: Word(800n), +t: Word(527n), +N: Word(800n)) ->
  {Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, WCon{True{}, t}), N)) ==
    Word.add(800n, Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t}), N)), N) : Word(800n)}:
  +E = WP.word_zext(528n, 272n, WCon{False{}, t})
  +h1 = Equal.cong(Word(800n), Word(800n), z => Word.add(800n, x, Word.mul(800n, z, N)),
    WP.word_zext(528n, 272n, WCon{True{}, t}), Word.add(800n, E, WP.word_one(800n)), word_zext_odd_eq_add_one(t))
  +h2 = Equal.cong(Word(800n), Word(800n), z => Word.add(800n, x, z),
    Word.mul(800n, Word.add(800n, E, WP.word_one(800n)), N),
    Word.add(800n, Word.mul(800n, E, N), N),
    Equal.trans(Word(800n), Word.mul(800n, Word.add(800n, E, WP.word_one(800n)), N),
      Word.add(800n, Word.mul(800n, E, N), Word.mul(800n, WP.word_one(800n), N)),
      Word.add(800n, Word.mul(800n, E, N), N),
      WP.word_mul_distrib_l(800n, E, WP.word_one(800n), N),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, E, N), z),
        Word.mul(800n, WP.word_one(800n), N), N,
        Equal.trans(Word(800n), Word.mul(800n, WP.word_one(800n), N), Word.mul(800n, N, WP.word_one(800n)), N,
          WP.word_mul_comm(800n, WP.word_one(800n), N), WP.word_mul_one_r(800n, N)))))
  Equal.trans(Word(800n),
    Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, WCon{True{}, t}), N)),
    Word.add(800n, x, Word.mul(800n, Word.add(800n, E, WP.word_one(800n)), N)),
    Word.add(800n, Word.add(800n, x, Word.mul(800n, E, N)), N),
    h1, Equal.trans(Word(800n),
      Word.add(800n, x, Word.mul(800n, Word.add(800n, E, WP.word_one(800n)), N)),
      Word.add(800n, x, Word.add(800n, Word.mul(800n, E, N), N)),
      Word.add(800n, Word.add(800n, x, Word.mul(800n, E, N)), N),
      h2, Equal.sym(Word(800n), Word.add(800n, Word.add(800n, x, Word.mul(800n, E, N)), N),
        Word.add(800n, x, Word.add(800n, Word.mul(800n, E, N), N)), WP.word_add_assoc(800n, x, Word.mul(800n, E, N), N))))

def word_lsb_zext(+p: Nat, +r: Nat, +w: Word(1n+p)) ->
  {word_lsb(Nat.add(p, r), WP.word_zext(1n+p, r, w)) == word_lsb(p, w) : Bool}:
  match w:
    case WCon{_, _}: {==}

def word_shr_iter_comm(k: Nat, +p: Nat, +w: Word(1n+p)) ->
  {word_shr_iter(k, p, word_shr(p, w)) == word_shr(p, word_shr_iter(k, p, w)) : Word(1n+p)}:
  match k:
    case 0n: {==}
    case 1n++kp: word_shr_iter_comm(kp, p, word_shr(p, w))

def odd_cancel_shl_1.cases(+x: Word(785n), +y: Word(785n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +heq: {Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, x)),
           Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, y)),
           Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)},
  +hpar: {word_lsb(799n, WP.word_zext(528n, 272n, c1)) == word_lsb(799n, WP.word_zext(528n, 272n, c2)) : Bool}) ->
  {Word.add(800n, WP.word_zext(785n, 15n, x),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, c1)), WP.word_zext(256n, 544n, n))) ==
   Word.add(800n, WP.word_zext(785n, 15n, y),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, c2)), WP.word_zext(256n, 544n, n))) : Word(800n)}:
  match c1 c2:
    case WCon{False{}, +t1} WCon{False{}, +t2}:
      odd_cancel_shl_1.even(x, y, t1, t2, n, heq)
    case WCon{False{}, +t1} WCon{True{}, +t2}:
      +X = WP.word_zext(785n, 15n, x)
      +Y = WP.word_zext(785n, 15n, y)
      +N = WP.word_zext(256n, 544n, n)
      WP.absurd_false_eq_true(
        {Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, word_snoc(527n, t1, False{})), N)) ==
         Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, word_snoc(527n, t2, False{})), N)) : Word(800n)},
        hpar)
    case WCon{True{}, +t1} WCon{False{}, +t2}:
      +X = WP.word_zext(785n, 15n, x)
      +Y = WP.word_zext(785n, 15n, y)
      +N = WP.word_zext(256n, 544n, n)
      WP.absurd_false_eq_true(
        {Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, word_snoc(527n, t1, False{})), N)) ==
         Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, word_snoc(527n, t2, False{})), N)) : Word(800n)},
        Equal.sym(Bool, True{}, False{}, hpar))
    case WCon{True{}, +t1} WCon{True{}, +t2}:
      +X = WP.word_zext(785n, 15n, x)
      +Y = WP.word_zext(785n, 15n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hadd_n = Equal.trans(Word(800n),
        Word.add(800n, Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N)), N),
        Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{True{}, t1}), N)),
        Word.add(800n, Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N)), N),
        Equal.sym(Word(800n),
          Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{True{}, t1}), N)),
          Word.add(800n, Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N)), N),
          odd_cancel_shl_1.odd_split(Word.shl(800n, X), t1, N)),
        Equal.trans(Word(800n),
          Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{True{}, t1}), N)),
          Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{True{}, t2}), N)),
          Word.add(800n, Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N)), N),
          heq, odd_cancel_shl_1.odd_split(Word.shl(800n, Y), t2, N)))
      +heven = word_add_cancel_r(800n,
        Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t1}), N)),
        Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, WCon{False{}, t2}), N)), N, hadd_n)
      odd_cancel_shl_1.even(x, y, t1, t2, n, heven)

def odd_cancel_shl_1(+x: Word(785n), +y: Word(785n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hn: {word_lsb(255n, n) == True{} : Bool},
  +heq: {Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, x)),
           Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, y)),
           Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(785n, 15n, x),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, c1)), WP.word_zext(256n, 544n, n))) ==
   Word.add(800n, WP.word_zext(785n, 15n, y),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, c2)), WP.word_zext(256n, 544n, n))) : Word(800n)}:
  +X = WP.word_zext(785n, 15n, x)
  +Y = WP.word_zext(785n, 15n, y)
  +N = WP.word_zext(256n, 544n, n)
  +hn800 = Equal.trans(Bool, word_lsb(799n, N), word_lsb(255n, n), True{}, word_lsb_zext(255n, 544n, n), hn)
  +hl1 = word_lsb_shl_plus_mul_odd(799n, X, WP.word_zext(528n, 272n, c1), N, hn800)
  +hl2 = word_lsb_shl_plus_mul_odd(799n, Y, WP.word_zext(528n, 272n, c2), N, hn800)
  +hpar = Equal.trans(Bool,
    word_lsb(799n, WP.word_zext(528n, 272n, c1)),
    word_lsb(799n, Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, c1), N))),
    word_lsb(799n, WP.word_zext(528n, 272n, c2)),
    Equal.sym(Bool, word_lsb(799n, Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, c1), N))),
      word_lsb(799n, WP.word_zext(528n, 272n, c1)), hl1),
    Equal.trans(Bool,
      word_lsb(799n, Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, c1), N))),
      word_lsb(799n, Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, c2), N))),
      word_lsb(799n, WP.word_zext(528n, 272n, c2)),
      Equal.cong(Word(800n), Bool, z => word_lsb(799n, z),
        Word.add(800n, Word.shl(800n, X), Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
        Word.add(800n, Word.shl(800n, Y), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)), heq),
      hl2))
  odd_cancel_shl_1.cases(x, y, c1, c2, n, heq, hpar)

# Iterated k-step 2-adic cancellation for odd N : Word(256n)
def odd_cancel_shl_k(k: Nat, +x: Word(785n), +y: Word(785n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hn: {word_lsb(255n, n) == True{} : Bool},
  +hx_safe: {WP.word_shl_safe(k, 785n, x) == True{} : Bool},
  +hy_safe: {WP.word_shl_safe(k, 785n, y) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_shl_iter(k, 800n, WP.word_zext(785n, 15n, x)),
           Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_shl_iter(k, 800n, WP.word_zext(785n, 15n, y)),
           Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(785n, 15n, x),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(k, 527n, c1)), WP.word_zext(256n, 544n, n))) ==
   Word.add(800n, WP.word_zext(785n, 15n, y),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(k, 527n, c2)), WP.word_zext(256n, 544n, n))) : Word(800n)}:
  match k:
    case 0n: heq
    case 1n++kp:
      +hnc_x = WP.bool_not_true_is_false(WP.word_add_carry(785n, x, x),
        WP.bool_and_left(Bool.not(WP.word_add_carry(785n, x, x)), WP.word_shl_safe(kp, 785n, Word.shl(785n, x)), hx_safe))
      +hs_x2 = WP.bool_and_right(Bool.not(WP.word_add_carry(785n, x, x)), WP.word_shl_safe(kp, 785n, Word.shl(785n, x)), hx_safe)
      +hnc_y = WP.bool_not_true_is_false(WP.word_add_carry(785n, y, y),
        WP.bool_and_left(Bool.not(WP.word_add_carry(785n, y, y)), WP.word_shl_safe(kp, 785n, Word.shl(785n, y)), hy_safe))
      +hs_y2 = WP.bool_and_right(Bool.not(WP.word_add_carry(785n, y, y)), WP.word_shl_safe(kp, 785n, Word.shl(785n, y)), hy_safe)
      +N = WP.word_zext(256n, 544n, n)
      +heq_inner = Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(kp, 800n, WP.word_zext(785n, 15n, Word.shl(785n, x))),
          Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
        Word.add(800n, WP.word_shl_iter(kp, 800n, Word.shl(800n, WP.word_zext(785n, 15n, x))),
          Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
        Word.add(800n, WP.word_shl_iter(kp, 800n, WP.word_zext(785n, 15n, Word.shl(785n, y))),
          Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(kp, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
          WP.word_zext(785n, 15n, Word.shl(785n, x)), Word.shl(800n, WP.word_zext(785n, 15n, x)),
          Equal.sym(Word(800n), Word.shl(800n, WP.word_zext(785n, 15n, x)), WP.word_zext(785n, 15n, Word.shl(785n, x)),
            WP.word_shl_zext_no_carry(785n, 15n, x, hnc_x))),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(kp, 800n, Word.shl(800n, WP.word_zext(785n, 15n, x))),
            Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
          Word.add(800n, WP.word_shl_iter(kp, 800n, Word.shl(800n, WP.word_zext(785n, 15n, y))),
            Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
          Word.add(800n, WP.word_shl_iter(kp, 800n, WP.word_zext(785n, 15n, Word.shl(785n, y))),
            Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
          heq,
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(kp, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
            Word.shl(800n, WP.word_zext(785n, 15n, y)), WP.word_zext(785n, 15n, Word.shl(785n, y)),
            WP.word_shl_zext_no_carry(785n, 15n, y, hnc_y))))
      +hih = odd_cancel_shl_k(kp, Word.shl(785n, x), Word.shl(785n, y), c1, c2, n, hn, hs_x2, hs_y2, heq_inner)
      +hstep_in = Equal.trans(Word(800n),
        Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, x)),
          Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c1)), N)),
        Word.add(800n, WP.word_zext(785n, 15n, Word.shl(785n, x)),
          Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c1)), N)),
        Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, y)),
          Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c2)), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c1)), N)),
          Word.shl(800n, WP.word_zext(785n, 15n, x)), WP.word_zext(785n, 15n, Word.shl(785n, x)),
          WP.word_shl_zext_no_carry(785n, 15n, x, hnc_x)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_zext(785n, 15n, Word.shl(785n, x)),
            Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c1)), N)),
          Word.add(800n, WP.word_zext(785n, 15n, Word.shl(785n, y)),
            Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c2)), N)),
          Word.add(800n, Word.shl(800n, WP.word_zext(785n, 15n, y)),
            Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c2)), N)),
          hih,
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, c2)), N)),
            WP.word_zext(785n, 15n, Word.shl(785n, y)), Word.shl(800n, WP.word_zext(785n, 15n, y)),
            Equal.sym(Word(800n), Word.shl(800n, WP.word_zext(785n, 15n, y)), WP.word_zext(785n, 15n, Word.shl(785n, y)),
              WP.word_shl_zext_no_carry(785n, 15n, y, hnc_y)))))
      +hfin = odd_cancel_shl_1(x, y, word_shr_iter(kp, 527n, c1), word_shr_iter(kp, 527n, c2), n, hn, hstep_in)
      +hshr1 = word_shr_iter_comm(kp, 527n, c1)
      +hshr2 = word_shr_iter_comm(kp, 527n, c2)
      Equal.trans(Word(800n),
        Word.add(800n, WP.word_zext(785n, 15n, x), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, word_shr(527n, c1))), N)),
        Word.add(800n, WP.word_zext(785n, 15n, x), Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, word_shr_iter(kp, 527n, c1))), N)),
        Word.add(800n, WP.word_zext(785n, 15n, y), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, word_shr(527n, c2))), N)),
        Equal.cong(Word(528n), Word(800n), z => Word.add(800n, WP.word_zext(785n, 15n, x), Word.mul(800n, WP.word_zext(528n, 272n, z), N)),
          word_shr_iter(kp, 527n, word_shr(527n, c1)), word_shr(527n, word_shr_iter(kp, 527n, c1)), hshr1),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_zext(785n, 15n, x), Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, word_shr_iter(kp, 527n, c1))), N)),
          Word.add(800n, WP.word_zext(785n, 15n, y), Word.mul(800n, WP.word_zext(528n, 272n, word_shr(527n, word_shr_iter(kp, 527n, c2))), N)),
          Word.add(800n, WP.word_zext(785n, 15n, y), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(kp, 527n, word_shr(527n, c2))), N)),
          hfin,
          Equal.cong(Word(528n), Word(800n), z => Word.add(800n, WP.word_zext(785n, 15n, y), Word.mul(800n, WP.word_zext(528n, 272n, z), N)),
            word_shr(527n, word_shr_iter(kp, 527n, c2)), word_shr_iter(kp, 527n, word_shr(527n, c2)),
            Equal.sym(Word(528n), word_shr_iter(kp, 527n, word_shr(527n, c2)), word_shr(527n, word_shr_iter(kp, 527n, c2)), hshr2))))

def odd_cancel_shl_k_256_513(+k: Nat, +x: Word(256n), +y: Word(513n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hn: {word_lsb(255n, n) == True{} : Bool},
  +hltx: {nat_lt(Nat.add(k, 256n), 785n) == True{} : Bool},
  +hlty: {nat_lt(Nat.add(k, 513n), 785n) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_shl_iter(k, 800n, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, x))),
           Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_shl_iter(k, 800n, WP.word_zext(785n, 15n, WP.word_zext(513n, 272n, y))),
           Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, x)),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(k, 527n, c1)), WP.word_zext(256n, 544n, n))) ==
   Word.add(800n, WP.word_zext(785n, 15n, WP.word_zext(513n, 272n, y)),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(k, 527n, c2)), WP.word_zext(256n, 544n, n))) : Word(800n)}:
  odd_cancel_shl_k(k, WP.word_zext(256n, 529n, x), WP.word_zext(513n, 272n, y), c1, c2, n, hn,
    word_shl_safe_zext_any(k, 256n, 528n, x, hltx),
    word_shl_safe_zext_any(k, 513n, 271n, y, hlty), heq)

def odd_cancel_shl_k_256_256(+k: Nat, +x: Word(256n), +y: Word(256n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hn: {word_lsb(255n, n) == True{} : Bool},
  +hltx: {nat_lt(Nat.add(k, 256n), 785n) == True{} : Bool},
  +hlty: {nat_lt(Nat.add(k, 256n), 785n) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_shl_iter(k, 800n, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, x))),
           Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_shl_iter(k, 800n, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, y))),
           Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, x)),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(k, 527n, c1)), WP.word_zext(256n, 544n, n))) ==
   Word.add(800n, WP.word_zext(785n, 15n, WP.word_zext(256n, 529n, y)),
     Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(k, 527n, c2)), WP.word_zext(256n, 544n, n))) : Word(800n)}:
  odd_cancel_shl_k(k, WP.word_zext(256n, 529n, x), WP.word_zext(256n, 529n, y), c1, c2, n, hn,
    word_shl_safe_zext_any(k, 256n, 528n, x, hltx),
    word_shl_safe_zext_any(k, 256n, 528n, y, hlty), heq)




# --- Euclidean quotient reduction, uniqueness mod n, and Word(544n) projection ---

def word_cat_assoc_16(+b: Nat, +c: Nat, +x: Word(16n), +y: Word(b), +z: Word(c)) ->
  {WP.word_cat(Nat.add(16n, b), c, WP.word_cat(16n, b, x, y), z) ==
    WP.word_cat(16n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)) : Word(Nat.add(16n, Nat.add(b, c)))}:
  match x:
    case WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7,
         WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def word_zext_cat_w32(+m: Nat, +r: Nat, +x: Word(32n), +t: Word(m)) ->
  {WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, x, t)) ==
    WP.word_cat(32n, Nat.add(m, r), x, WP.word_zext(m, r, t)) : Word(Nat.add(32n, Nat.add(m, r)))}:
  +d = WP.word_lo(16n, 16n, x)
  +y = WP.word_hi(16n, 16n, x)
  +hx = WP.word_cat_lo_hi(16n, 16n, x)
  +h1 = Equal.cong(Word(32n), Word(Nat.add(32n, Nat.add(m, r))), z => WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, z, t)),
    x, WP.word_cat(16n, 16n, d, y), Equal.sym(Word(32n), WP.word_cat(16n, 16n, d, y), x, hx))
  +h2 = Equal.cong(Word(Nat.add(32n, m)), Word(Nat.add(32n, Nat.add(m, r))), z => WP.word_zext(Nat.add(32n, m), r, z),
    WP.word_cat(32n, m, WP.word_cat(16n, 16n, d, y), t), WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, y, t)), word_cat_assoc_16(16n, m, d, y, t))
  +h3 = word_zext_cat16_chain(Nat.add(16n, m), r, d, WP.word_cat(16n, m, y, t), WP.word_cat(16n, Nat.add(m, r), y, WP.word_zext(m, r, t)), word_zext_cat16(m, r, y, t))
  +h4 = Equal.sym(Word(Nat.add(32n, Nat.add(m, r))), WP.word_cat(32n, Nat.add(m, r), WP.word_cat(16n, 16n, d, y), WP.word_zext(m, r, t)),
    WP.word_cat(16n, Nat.add(16n, Nat.add(m, r)), d, WP.word_cat(16n, Nat.add(m, r), y, WP.word_zext(m, r, t))), word_cat_assoc_16(16n, Nat.add(m, r), d, y, WP.word_zext(m, r, t)))
  +h5 = Equal.cong(Word(32n), Word(Nat.add(32n, Nat.add(m, r))), z => WP.word_cat(32n, Nat.add(m, r), z, WP.word_zext(m, r, t)), WP.word_cat(16n, 16n, d, y), x, hx)
  Equal.trans(Word(Nat.add(32n, Nat.add(m, r))), WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, x, t)),
    WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, WP.word_cat(16n, 16n, d, y), t)), WP.word_cat(32n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h1,
    Equal.trans(Word(Nat.add(32n, Nat.add(m, r))), WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, WP.word_cat(16n, 16n, d, y), t)),
      WP.word_zext(Nat.add(32n, m), r, WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, y, t))), WP.word_cat(32n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h2,
      Equal.trans(Word(Nat.add(32n, Nat.add(m, r))), WP.word_zext(Nat.add(32n, m), r, WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, y, t))),
        WP.word_cat(16n, Nat.add(16n, Nat.add(m, r)), d, WP.word_cat(16n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(32n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h3,
        Equal.trans(Word(Nat.add(32n, Nat.add(m, r))), WP.word_cat(16n, Nat.add(16n, Nat.add(m, r)), d, WP.word_cat(16n, Nat.add(m, r), y, WP.word_zext(m, r, t))),
          WP.word_cat(32n, Nat.add(m, r), WP.word_cat(16n, 16n, d, y), WP.word_zext(m, r, t)), WP.word_cat(32n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h4, h5))))

def word_cat_assoc_32(+b: Nat, +c: Nat, +x: Word(32n), +y: Word(b), +z: Word(c)) ->
  {WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, x, y), z) ==
    WP.word_cat(32n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)) : Word(Nat.add(32n, Nat.add(b, c)))}:
  +d = WP.word_lo(16n, 16n, x)
  +r = WP.word_hi(16n, 16n, x)
  +hx = WP.word_cat_lo_hi(16n, 16n, x)
  +w = Nat.add(32n, Nat.add(b, c))
  +s1 = Equal.cong(Word(32n), Word(w), u => WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, u, y), z), x, WP.word_cat(16n, 16n, d, r), Equal.sym(Word(32n), WP.word_cat(16n, 16n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(32n, b)), Word(w), u => WP.word_cat(Nat.add(32n, b), c, u, z), WP.word_cat(32n, b, WP.word_cat(16n, 16n, d, r), y), WP.word_cat(16n, Nat.add(16n, b), d, WP.word_cat(16n, b, r, y)), word_cat_assoc_16(16n, b, d, r, y))
  +s3 = word_cat_assoc_16(Nat.add(16n, b), c, d, WP.word_cat(16n, b, r, y), z)
  +s4 = Equal.cong(Word(Nat.add(16n, Nat.add(b, c))), Word(w), u => WP.word_cat(16n, Nat.add(16n, Nat.add(b, c)), d, u),
    WP.word_cat(Nat.add(16n, b), c, WP.word_cat(16n, b, r, y), z), WP.word_cat(16n, Nat.add(b, c), r, WP.word_cat(b, c, y, z)), word_cat_assoc_16(b, c, r, y, z))
  +s5 = Equal.sym(Word(w), WP.word_cat(32n, Nat.add(b, c), WP.word_cat(16n, 16n, d, r), WP.word_cat(b, c, y, z)),
    WP.word_cat(16n, Nat.add(16n, Nat.add(b, c)), d, WP.word_cat(16n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), word_cat_assoc_16(16n, Nat.add(b, c), d, r, WP.word_cat(b, c, y, z)))
  +s6 = Equal.cong(Word(32n), Word(w), u => WP.word_cat(32n, Nat.add(b, c), u, WP.word_cat(b, c, y, z)), WP.word_cat(16n, 16n, d, r), x, hx)
  Equal.trans(Word(w), WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, x, y), z), WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, WP.word_cat(16n, 16n, d, r), y), z), WP.word_cat(32n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s1,
    Equal.trans(Word(w), WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, WP.word_cat(16n, 16n, d, r), y), z), WP.word_cat(Nat.add(32n, b), c, WP.word_cat(16n, Nat.add(16n, b), d, WP.word_cat(16n, b, r, y)), z), WP.word_cat(32n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s2,
      Equal.trans(Word(w), WP.word_cat(Nat.add(32n, b), c, WP.word_cat(16n, Nat.add(16n, b), d, WP.word_cat(16n, b, r, y)), z), WP.word_cat(16n, Nat.add(16n, Nat.add(b, c)), d, WP.word_cat(Nat.add(16n, b), c, WP.word_cat(16n, b, r, y), z)), WP.word_cat(32n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s3,
        Equal.trans(Word(w), WP.word_cat(16n, Nat.add(16n, Nat.add(b, c)), d, WP.word_cat(Nat.add(16n, b), c, WP.word_cat(16n, b, r, y), z)), WP.word_cat(16n, Nat.add(16n, Nat.add(b, c)), d, WP.word_cat(16n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(32n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s4,
          Equal.trans(Word(w), WP.word_cat(16n, Nat.add(16n, Nat.add(b, c)), d, WP.word_cat(16n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(32n, Nat.add(b, c), WP.word_cat(16n, 16n, d, r), WP.word_cat(b, c, y, z)), WP.word_cat(32n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s5, s6)))))

def word_zext_cat_w64(+m: Nat, +r: Nat, +x: Word(64n), +t: Word(m)) ->
  {WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, x, t)) ==
    WP.word_cat(64n, Nat.add(m, r), x, WP.word_zext(m, r, t)) : Word(Nat.add(64n, Nat.add(m, r)))}:
  +d = WP.word_lo(32n, 32n, x)
  +y = WP.word_hi(32n, 32n, x)
  +hx = WP.word_cat_lo_hi(32n, 32n, x)
  +w = Nat.add(64n, Nat.add(m, r))
  +h1 = Equal.cong(Word(64n), Word(w), z => WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, z, t)), x, WP.word_cat(32n, 32n, d, y), Equal.sym(Word(64n), WP.word_cat(32n, 32n, d, y), x, hx))
  +h2 = Equal.cong(Word(Nat.add(64n, m)), Word(w), z => WP.word_zext(Nat.add(64n, m), r, z), WP.word_cat(64n, m, WP.word_cat(32n, 32n, d, y), t), WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, y, t)), word_cat_assoc_32(32n, m, d, y, t))
  +h3 = Equal.trans(Word(w), WP.word_zext(Nat.add(64n, m), r, WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, y, t))),
    WP.word_cat(32n, Nat.add(32n, Nat.add(m, r)), d, WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, y, t))),
    WP.word_cat(32n, Nat.add(32n, Nat.add(m, r)), d, WP.word_cat(32n, Nat.add(m, r), y, WP.word_zext(m, r, t))),
    word_zext_cat_w32(Nat.add(32n, m), r, d, WP.word_cat(32n, m, y, t)),
    Equal.cong(Word(Nat.add(32n, Nat.add(m, r))), Word(w), u => WP.word_cat(32n, Nat.add(32n, Nat.add(m, r)), d, u),
      WP.word_zext(Nat.add(32n, m), r, WP.word_cat(32n, m, y, t)), WP.word_cat(32n, Nat.add(m, r), y, WP.word_zext(m, r, t)), word_zext_cat_w32(m, r, y, t)))
  +h4 = Equal.sym(Word(w), WP.word_cat(64n, Nat.add(m, r), WP.word_cat(32n, 32n, d, y), WP.word_zext(m, r, t)),
    WP.word_cat(32n, Nat.add(32n, Nat.add(m, r)), d, WP.word_cat(32n, Nat.add(m, r), y, WP.word_zext(m, r, t))), word_cat_assoc_32(32n, Nat.add(m, r), d, y, WP.word_zext(m, r, t)))
  +h5 = Equal.cong(Word(64n), Word(w), z => WP.word_cat(64n, Nat.add(m, r), z, WP.word_zext(m, r, t)), WP.word_cat(32n, 32n, d, y), x, hx)
  Equal.trans(Word(w), WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, x, t)), WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, WP.word_cat(32n, 32n, d, y), t)), WP.word_cat(64n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h1,
    Equal.trans(Word(w), WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, WP.word_cat(32n, 32n, d, y), t)), WP.word_zext(Nat.add(64n, m), r, WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, y, t))), WP.word_cat(64n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h2,
      Equal.trans(Word(w), WP.word_zext(Nat.add(64n, m), r, WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, y, t))), WP.word_cat(32n, Nat.add(32n, Nat.add(m, r)), d, WP.word_cat(32n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(64n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h3,
        Equal.trans(Word(w), WP.word_cat(32n, Nat.add(32n, Nat.add(m, r)), d, WP.word_cat(32n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(64n, Nat.add(m, r), WP.word_cat(32n, 32n, d, y), WP.word_zext(m, r, t)), WP.word_cat(64n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h4, h5))))

def word_cat_assoc_64(+b: Nat, +c: Nat, +x: Word(64n), +y: Word(b), +z: Word(c)) ->
  {WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, x, y), z) ==
    WP.word_cat(64n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)) : Word(Nat.add(64n, Nat.add(b, c)))}:
  +d = WP.word_lo(32n, 32n, x)
  +r = WP.word_hi(32n, 32n, x)
  +hx = WP.word_cat_lo_hi(32n, 32n, x)
  +w = Nat.add(64n, Nat.add(b, c))
  +s1 = Equal.cong(Word(64n), Word(w), u => WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, u, y), z), x, WP.word_cat(32n, 32n, d, r), Equal.sym(Word(64n), WP.word_cat(32n, 32n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(64n, b)), Word(w), u => WP.word_cat(Nat.add(64n, b), c, u, z), WP.word_cat(64n, b, WP.word_cat(32n, 32n, d, r), y), WP.word_cat(32n, Nat.add(32n, b), d, WP.word_cat(32n, b, r, y)), word_cat_assoc_32(32n, b, d, r, y))
  +s3 = word_cat_assoc_32(Nat.add(32n, b), c, d, WP.word_cat(32n, b, r, y), z)
  +s4 = Equal.cong(Word(Nat.add(32n, Nat.add(b, c))), Word(w), u => WP.word_cat(32n, Nat.add(32n, Nat.add(b, c)), d, u),
    WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, r, y), z), WP.word_cat(32n, Nat.add(b, c), r, WP.word_cat(b, c, y, z)), word_cat_assoc_32(b, c, r, y, z))
  +s5 = Equal.sym(Word(w), WP.word_cat(64n, Nat.add(b, c), WP.word_cat(32n, 32n, d, r), WP.word_cat(b, c, y, z)),
    WP.word_cat(32n, Nat.add(32n, Nat.add(b, c)), d, WP.word_cat(32n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), word_cat_assoc_32(32n, Nat.add(b, c), d, r, WP.word_cat(b, c, y, z)))
  +s6 = Equal.cong(Word(64n), Word(w), u => WP.word_cat(64n, Nat.add(b, c), u, WP.word_cat(b, c, y, z)), WP.word_cat(32n, 32n, d, r), x, hx)
  Equal.trans(Word(w), WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, x, y), z), WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, WP.word_cat(32n, 32n, d, r), y), z), WP.word_cat(64n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s1,
    Equal.trans(Word(w), WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, WP.word_cat(32n, 32n, d, r), y), z), WP.word_cat(Nat.add(64n, b), c, WP.word_cat(32n, Nat.add(32n, b), d, WP.word_cat(32n, b, r, y)), z), WP.word_cat(64n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s2,
      Equal.trans(Word(w), WP.word_cat(Nat.add(64n, b), c, WP.word_cat(32n, Nat.add(32n, b), d, WP.word_cat(32n, b, r, y)), z), WP.word_cat(32n, Nat.add(32n, Nat.add(b, c)), d, WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, r, y), z)), WP.word_cat(64n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s3,
        Equal.trans(Word(w), WP.word_cat(32n, Nat.add(32n, Nat.add(b, c)), d, WP.word_cat(Nat.add(32n, b), c, WP.word_cat(32n, b, r, y), z)), WP.word_cat(32n, Nat.add(32n, Nat.add(b, c)), d, WP.word_cat(32n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(64n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s4,
          Equal.trans(Word(w), WP.word_cat(32n, Nat.add(32n, Nat.add(b, c)), d, WP.word_cat(32n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(64n, Nat.add(b, c), WP.word_cat(32n, 32n, d, r), WP.word_cat(b, c, y, z)), WP.word_cat(64n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s5, s6)))))

def word_zext_cat_w128(+m: Nat, +r: Nat, +x: Word(128n), +t: Word(m)) ->
  {WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, x, t)) ==
    WP.word_cat(128n, Nat.add(m, r), x, WP.word_zext(m, r, t)) : Word(Nat.add(128n, Nat.add(m, r)))}:
  +d = WP.word_lo(64n, 64n, x)
  +y = WP.word_hi(64n, 64n, x)
  +hx = WP.word_cat_lo_hi(64n, 64n, x)
  +w = Nat.add(128n, Nat.add(m, r))
  +h1 = Equal.cong(Word(128n), Word(w), z => WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, z, t)), x, WP.word_cat(64n, 64n, d, y), Equal.sym(Word(128n), WP.word_cat(64n, 64n, d, y), x, hx))
  +h2 = Equal.cong(Word(Nat.add(128n, m)), Word(w), z => WP.word_zext(Nat.add(128n, m), r, z), WP.word_cat(128n, m, WP.word_cat(64n, 64n, d, y), t), WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, y, t)), word_cat_assoc_64(64n, m, d, y, t))
  +h3 = Equal.trans(Word(w), WP.word_zext(Nat.add(128n, m), r, WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, y, t))),
    WP.word_cat(64n, Nat.add(64n, Nat.add(m, r)), d, WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, y, t))),
    WP.word_cat(64n, Nat.add(64n, Nat.add(m, r)), d, WP.word_cat(64n, Nat.add(m, r), y, WP.word_zext(m, r, t))),
    word_zext_cat_w64(Nat.add(64n, m), r, d, WP.word_cat(64n, m, y, t)),
    Equal.cong(Word(Nat.add(64n, Nat.add(m, r))), Word(w), u => WP.word_cat(64n, Nat.add(64n, Nat.add(m, r)), d, u),
      WP.word_zext(Nat.add(64n, m), r, WP.word_cat(64n, m, y, t)), WP.word_cat(64n, Nat.add(m, r), y, WP.word_zext(m, r, t)), word_zext_cat_w64(m, r, y, t)))
  +h4 = Equal.sym(Word(w), WP.word_cat(128n, Nat.add(m, r), WP.word_cat(64n, 64n, d, y), WP.word_zext(m, r, t)),
    WP.word_cat(64n, Nat.add(64n, Nat.add(m, r)), d, WP.word_cat(64n, Nat.add(m, r), y, WP.word_zext(m, r, t))), word_cat_assoc_64(64n, Nat.add(m, r), d, y, WP.word_zext(m, r, t)))
  +h5 = Equal.cong(Word(128n), Word(w), z => WP.word_cat(128n, Nat.add(m, r), z, WP.word_zext(m, r, t)), WP.word_cat(64n, 64n, d, y), x, hx)
  Equal.trans(Word(w), WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, x, t)), WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, WP.word_cat(64n, 64n, d, y), t)), WP.word_cat(128n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h1,
    Equal.trans(Word(w), WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, WP.word_cat(64n, 64n, d, y), t)), WP.word_zext(Nat.add(128n, m), r, WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, y, t))), WP.word_cat(128n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h2,
      Equal.trans(Word(w), WP.word_zext(Nat.add(128n, m), r, WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, y, t))), WP.word_cat(64n, Nat.add(64n, Nat.add(m, r)), d, WP.word_cat(64n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(128n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h3,
        Equal.trans(Word(w), WP.word_cat(64n, Nat.add(64n, Nat.add(m, r)), d, WP.word_cat(64n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(128n, Nat.add(m, r), WP.word_cat(64n, 64n, d, y), WP.word_zext(m, r, t)), WP.word_cat(128n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h4, h5))))

def word_cat_assoc_128(+b: Nat, +c: Nat, +x: Word(128n), +y: Word(b), +z: Word(c)) ->
  {WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, x, y), z) ==
    WP.word_cat(128n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)) : Word(Nat.add(128n, Nat.add(b, c)))}:
  +d = WP.word_lo(64n, 64n, x)
  +r = WP.word_hi(64n, 64n, x)
  +hx = WP.word_cat_lo_hi(64n, 64n, x)
  +w = Nat.add(128n, Nat.add(b, c))
  +s1 = Equal.cong(Word(128n), Word(w), u => WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, u, y), z), x, WP.word_cat(64n, 64n, d, r), Equal.sym(Word(128n), WP.word_cat(64n, 64n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(128n, b)), Word(w), u => WP.word_cat(Nat.add(128n, b), c, u, z), WP.word_cat(128n, b, WP.word_cat(64n, 64n, d, r), y), WP.word_cat(64n, Nat.add(64n, b), d, WP.word_cat(64n, b, r, y)), word_cat_assoc_64(64n, b, d, r, y))
  +s3 = word_cat_assoc_64(Nat.add(64n, b), c, d, WP.word_cat(64n, b, r, y), z)
  +s4 = Equal.cong(Word(Nat.add(64n, Nat.add(b, c))), Word(w), u => WP.word_cat(64n, Nat.add(64n, Nat.add(b, c)), d, u),
    WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, r, y), z), WP.word_cat(64n, Nat.add(b, c), r, WP.word_cat(b, c, y, z)), word_cat_assoc_64(b, c, r, y, z))
  +s5 = Equal.sym(Word(w), WP.word_cat(128n, Nat.add(b, c), WP.word_cat(64n, 64n, d, r), WP.word_cat(b, c, y, z)),
    WP.word_cat(64n, Nat.add(64n, Nat.add(b, c)), d, WP.word_cat(64n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), word_cat_assoc_64(64n, Nat.add(b, c), d, r, WP.word_cat(b, c, y, z)))
  +s6 = Equal.cong(Word(128n), Word(w), u => WP.word_cat(128n, Nat.add(b, c), u, WP.word_cat(b, c, y, z)), WP.word_cat(64n, 64n, d, r), x, hx)
  Equal.trans(Word(w), WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, x, y), z), WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, WP.word_cat(64n, 64n, d, r), y), z), WP.word_cat(128n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s1,
    Equal.trans(Word(w), WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, WP.word_cat(64n, 64n, d, r), y), z), WP.word_cat(Nat.add(128n, b), c, WP.word_cat(64n, Nat.add(64n, b), d, WP.word_cat(64n, b, r, y)), z), WP.word_cat(128n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s2,
      Equal.trans(Word(w), WP.word_cat(Nat.add(128n, b), c, WP.word_cat(64n, Nat.add(64n, b), d, WP.word_cat(64n, b, r, y)), z), WP.word_cat(64n, Nat.add(64n, Nat.add(b, c)), d, WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, r, y), z)), WP.word_cat(128n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s3,
        Equal.trans(Word(w), WP.word_cat(64n, Nat.add(64n, Nat.add(b, c)), d, WP.word_cat(Nat.add(64n, b), c, WP.word_cat(64n, b, r, y), z)), WP.word_cat(64n, Nat.add(64n, Nat.add(b, c)), d, WP.word_cat(64n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(128n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s4,
          Equal.trans(Word(w), WP.word_cat(64n, Nat.add(64n, Nat.add(b, c)), d, WP.word_cat(64n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(128n, Nat.add(b, c), WP.word_cat(64n, 64n, d, r), WP.word_cat(b, c, y, z)), WP.word_cat(128n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s5, s6)))))

def word_zext_cat256(+m: Nat, +r: Nat, +x: Word(256n), +t: Word(m)) ->
  {WP.word_zext(Nat.add(256n, m), r, WP.word_cat(256n, m, x, t)) ==
    WP.word_cat(256n, Nat.add(m, r), x, WP.word_zext(m, r, t)) : Word(Nat.add(256n, Nat.add(m, r)))}:
  +d = WP.word_lo(128n, 128n, x)
  +y = WP.word_hi(128n, 128n, x)
  +hx = WP.word_cat_lo_hi(128n, 128n, x)
  +w = Nat.add(256n, Nat.add(m, r))
  +h1 = Equal.cong(Word(256n), Word(w), z => WP.word_zext(Nat.add(256n, m), r, WP.word_cat(256n, m, z, t)), x, WP.word_cat(128n, 128n, d, y), Equal.sym(Word(256n), WP.word_cat(128n, 128n, d, y), x, hx))
  +h2 = Equal.cong(Word(Nat.add(256n, m)), Word(w), z => WP.word_zext(Nat.add(256n, m), r, z), WP.word_cat(256n, m, WP.word_cat(128n, 128n, d, y), t), WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, y, t)), word_cat_assoc_128(128n, m, d, y, t))
  +h3 = Equal.trans(Word(w), WP.word_zext(Nat.add(256n, m), r, WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, y, t))),
    WP.word_cat(128n, Nat.add(128n, Nat.add(m, r)), d, WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, y, t))),
    WP.word_cat(128n, Nat.add(128n, Nat.add(m, r)), d, WP.word_cat(128n, Nat.add(m, r), y, WP.word_zext(m, r, t))),
    word_zext_cat_w128(Nat.add(128n, m), r, d, WP.word_cat(128n, m, y, t)),
    Equal.cong(Word(Nat.add(128n, Nat.add(m, r))), Word(w), u => WP.word_cat(128n, Nat.add(128n, Nat.add(m, r)), d, u),
      WP.word_zext(Nat.add(128n, m), r, WP.word_cat(128n, m, y, t)), WP.word_cat(128n, Nat.add(m, r), y, WP.word_zext(m, r, t)), word_zext_cat_w128(m, r, y, t)))
  +h4 = Equal.sym(Word(w), WP.word_cat(256n, Nat.add(m, r), WP.word_cat(128n, 128n, d, y), WP.word_zext(m, r, t)),
    WP.word_cat(128n, Nat.add(128n, Nat.add(m, r)), d, WP.word_cat(128n, Nat.add(m, r), y, WP.word_zext(m, r, t))), word_cat_assoc_128(128n, Nat.add(m, r), d, y, WP.word_zext(m, r, t)))
  +h5 = Equal.cong(Word(256n), Word(w), z => WP.word_cat(256n, Nat.add(m, r), z, WP.word_zext(m, r, t)), WP.word_cat(128n, 128n, d, y), x, hx)
  Equal.trans(Word(w), WP.word_zext(Nat.add(256n, m), r, WP.word_cat(256n, m, x, t)), WP.word_zext(Nat.add(256n, m), r, WP.word_cat(256n, m, WP.word_cat(128n, 128n, d, y), t)), WP.word_cat(256n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h1,
    Equal.trans(Word(w), WP.word_zext(Nat.add(256n, m), r, WP.word_cat(256n, m, WP.word_cat(128n, 128n, d, y), t)), WP.word_zext(Nat.add(256n, m), r, WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, y, t))), WP.word_cat(256n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h2,
      Equal.trans(Word(w), WP.word_zext(Nat.add(256n, m), r, WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, y, t))), WP.word_cat(128n, Nat.add(128n, Nat.add(m, r)), d, WP.word_cat(128n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(256n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h3,
        Equal.trans(Word(w), WP.word_cat(128n, Nat.add(128n, Nat.add(m, r)), d, WP.word_cat(128n, Nat.add(m, r), y, WP.word_zext(m, r, t))), WP.word_cat(256n, Nat.add(m, r), WP.word_cat(128n, 128n, d, y), WP.word_zext(m, r, t)), WP.word_cat(256n, Nat.add(m, r), x, WP.word_zext(m, r, t)), h4, h5))))

def word_zext_272_assoc(+m: Nat, +r: Nat, +x: Word(272n)) ->
  {WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, x)) ==
    WP.word_zext(272n, Nat.add(m, r), x) : Word(Nat.add(272n, Nat.add(m, r)))}:
  +v = word_to_lv(17n, x)
  +hpk = word_pack_unpack_lv(17n, x)
  Equal.trans(Word(Nat.add(272n, Nat.add(m, r))),
    WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, x)),
    WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, pack_limbs(17n, v))),
    WP.word_zext(272n, Nat.add(m, r), x),
    Equal.cong(Word(272n), Word(Nat.add(272n, Nat.add(m, r))),
      z => WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, z)),
      x, pack_limbs(17n, v), Equal.sym(Word(272n), pack_limbs(17n, v), x, hpk)),
    Equal.trans(Word(Nat.add(272n, Nat.add(m, r))),
      WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, pack_limbs(17n, v))),
      WP.word_zext(272n, Nat.add(m, r), pack_limbs(17n, v)),
      WP.word_zext(272n, Nat.add(m, r), x),
      word_zext_lv17(m, r, v),
      Equal.cong(Word(272n), Word(Nat.add(272n, Nat.add(m, r))),
        z => WP.word_zext(272n, Nat.add(m, r), z), pack_limbs(17n, v), x, hpk)))

def word_zext_528_assoc(+m: Nat, +r: Nat, +x: Word(528n)) ->
  {WP.word_zext(Nat.add(528n, m), r, WP.word_zext(528n, m, x)) ==
    WP.word_zext(528n, Nat.add(m, r), x) : Word(Nat.add(528n, Nat.add(m, r)))}:
  +lo = WP.word_lo(256n, 272n, x)
  +hi = WP.word_hi(256n, 272n, x)
  +hcat = WP.word_cat_lo_hi(256n, 272n, x)
  +hlo_cat = Equal.trans(Word(Nat.add(528n, Nat.add(m, r))),
    WP.word_zext(Nat.add(528n, m), r, WP.word_zext(528n, m, WP.word_cat(256n, 272n, lo, hi))),
    WP.word_zext(Nat.add(528n, m), r, WP.word_cat(256n, Nat.add(272n, m), lo, WP.word_zext(272n, m, hi))),
    WP.word_zext(528n, Nat.add(m, r), WP.word_cat(256n, 272n, lo, hi)),
    Equal.cong(Word(Nat.add(528n, m)), Word(Nat.add(528n, Nat.add(m, r))),
      z => WP.word_zext(Nat.add(528n, m), r, z),
      WP.word_zext(528n, m, WP.word_cat(256n, 272n, lo, hi)),
      WP.word_cat(256n, Nat.add(272n, m), lo, WP.word_zext(272n, m, hi)),
      word_zext_cat256(272n, m, lo, hi)),
    Equal.trans(Word(Nat.add(528n, Nat.add(m, r))),
      WP.word_zext(Nat.add(528n, m), r, WP.word_cat(256n, Nat.add(272n, m), lo, WP.word_zext(272n, m, hi))),
      WP.word_cat(256n, Nat.add(272n, Nat.add(m, r)), lo, WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, hi))),
      WP.word_zext(528n, Nat.add(m, r), WP.word_cat(256n, 272n, lo, hi)),
      word_zext_cat256(Nat.add(272n, m), r, lo, WP.word_zext(272n, m, hi)),
      Equal.trans(Word(Nat.add(528n, Nat.add(m, r))),
        WP.word_cat(256n, Nat.add(272n, Nat.add(m, r)), lo, WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, hi))),
        WP.word_cat(256n, Nat.add(272n, Nat.add(m, r)), lo, WP.word_zext(272n, Nat.add(m, r), hi)),
        WP.word_zext(528n, Nat.add(m, r), WP.word_cat(256n, 272n, lo, hi)),
        Equal.cong(Word(Nat.add(272n, Nat.add(m, r))), Word(Nat.add(528n, Nat.add(m, r))),
          z => WP.word_cat(256n, Nat.add(272n, Nat.add(m, r)), lo, z),
          WP.word_zext(Nat.add(272n, m), r, WP.word_zext(272n, m, hi)),
          WP.word_zext(272n, Nat.add(m, r), hi),
          word_zext_272_assoc(m, r, hi)),
        Equal.sym(Word(Nat.add(528n, Nat.add(m, r))),
          WP.word_zext(528n, Nat.add(m, r), WP.word_cat(256n, 272n, lo, hi)),
          WP.word_cat(256n, Nat.add(272n, Nat.add(m, r)), lo, WP.word_zext(272n, Nat.add(m, r), hi)),
          word_zext_cat256(272n, Nat.add(m, r), lo, hi)))))
  Equal.trans(Word(Nat.add(528n, Nat.add(m, r))),
    WP.word_zext(Nat.add(528n, m), r, WP.word_zext(528n, m, x)),
    WP.word_zext(Nat.add(528n, m), r, WP.word_zext(528n, m, WP.word_cat(256n, 272n, lo, hi))),
    WP.word_zext(528n, Nat.add(m, r), x),
    Equal.cong(Word(528n), Word(Nat.add(528n, Nat.add(m, r))),
      z => WP.word_zext(Nat.add(528n, m), r, WP.word_zext(528n, m, z)),
      x, WP.word_cat(256n, 272n, lo, hi), Equal.sym(Word(528n), WP.word_cat(256n, 272n, lo, hi), x, hcat)),
    Equal.trans(Word(Nat.add(528n, Nat.add(m, r))),
      WP.word_zext(Nat.add(528n, m), r, WP.word_zext(528n, m, WP.word_cat(256n, 272n, lo, hi))),
      WP.word_zext(528n, Nat.add(m, r), WP.word_cat(256n, 272n, lo, hi)),
      WP.word_zext(528n, Nat.add(m, r), x),
      hlo_cat,
      Equal.cong(Word(528n), Word(Nat.add(528n, Nat.add(m, r))),
        z => WP.word_zext(528n, Nat.add(m, r), z), WP.word_cat(256n, 272n, lo, hi), x, hcat)))

def word_sub_mul_cancel_800(+x: Word(800n), +y: Word(800n), +c1: Word(528n), +c2: Word(528n), +N: Word(800n),
  +hle: {WP.word_le(528n, c2, c1) == True{} : Bool},
  +heq: {Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, c1), N)) ==
         Word.add(800n, y, Word.mul(800n, WP.word_zext(528n, 272n, c2), N)) : Word(800n)}) ->
  {Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, Word.sub(528n, c1, c2)), N)) == y : Word(800n)}:
  +q = Word.sub(528n, c1, c2)
  +hnc = word_sub_add_no_carry(528n, c1, c2, hle)
  +hsplit = Equal.trans(Word(800n),
    WP.word_zext(528n, 272n, c1),
    WP.word_zext(528n, 272n, Word.add(528n, q, c2)),
    Word.add(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2)),
    Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z),
      c1, Word.add(528n, q, c2), Equal.sym(Word(528n), Word.add(528n, q, c2), c1, WP.word_sub_add_cancel(528n, c1, c2))),
    Equal.sym(Word(800n), Word.add(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2)),
      WP.word_zext(528n, 272n, Word.add(528n, q, c2)), WP.word_add_zext_no_carry(528n, 272n, q, c2, hnc)))
  +hdist = Equal.trans(Word(800n),
    Word.add(800n, Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
    Word.add(800n, x, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N))),
    Word.add(800n, y, Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
    WP.word_add_assoc(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
    Equal.trans(Word(800n),
      Word.add(800n, x, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N))),
      Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
      Word.add(800n, y, Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, x, z),
        Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
        Word.mul(800n, WP.word_zext(528n, 272n, c1), N),
        Equal.trans(Word(800n),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
          Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2)), N),
          Word.mul(800n, WP.word_zext(528n, 272n, c1), N),
          Equal.sym(Word(800n), Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2)), N),
            Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
            WP.word_mul_distrib_l(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2), N)),
          Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
            Word.add(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2)), WP.word_zext(528n, 272n, c1),
            Equal.sym(Word(800n), WP.word_zext(528n, 272n, c1), Word.add(800n, WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, c2)), hsplit)))),
      heq))
  word_add_cancel_r(800n, Word.add(800n, x, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), y,
    Word.mul(800n, WP.word_zext(528n, 272n, c2), N), hdist)

def word_mul_ge_sub_800(+d: Word(528n), +b: Word(528n), +n: Word(256n),
  +hle: {WP.word_le(528n, b, d) == True{} : Bool}) ->
  {WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), WP.word_zext(256n, 544n, n)),
                    Word.mul(800n, WP.word_zext(528n, 272n, d), WP.word_zext(256n, 544n, n))) == True{} : Bool}:
  +r = Word.sub(528n, d, b)
  +N = WP.word_zext(256n, 544n, n)
  +hnc_rb = word_sub_add_no_carry(528n, d, b, hle)
  +hd = Equal.trans(Word(800n),
    Word.mul(800n, WP.word_zext(528n, 272n, d), N),
    Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, r), WP.word_zext(528n, 272n, b)), N),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N)),
    Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
      WP.word_zext(528n, 272n, d), Word.add(800n, WP.word_zext(528n, 272n, r), WP.word_zext(528n, 272n, b)),
      Equal.trans(Word(800n), WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, Word.add(528n, r, b)),
        Word.add(800n, WP.word_zext(528n, 272n, r), WP.word_zext(528n, 272n, b)),
        Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), d, Word.add(528n, r, b),
          Equal.sym(Word(528n), Word.add(528n, r, b), d, WP.word_sub_add_cancel(528n, d, b))),
        Equal.sym(Word(800n), Word.add(800n, WP.word_zext(528n, 272n, r), WP.word_zext(528n, 272n, b)),
          WP.word_zext(528n, 272n, Word.add(528n, r, b)), WP.word_add_zext_no_carry(528n, 272n, r, b, hnc_rb)))),
    Equal.trans(Word(800n),
      Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, r), WP.word_zext(528n, 272n, b)), N),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, r), N), Word.mul(800n, WP.word_zext(528n, 272n, b), N)),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N)),
      WP.word_mul_distrib_l(800n, WP.word_zext(528n, 272n, r), WP.word_zext(528n, 272n, b), N),
      Word.add_comm(800n, Word.mul(800n, WP.word_zext(528n, 272n, r), N), Word.mul(800n, WP.word_zext(528n, 272n, b), N))))
  +pb785 = Word.mul.go(785n, 528n, b, WP.word_zext(256n, 529n, n), Word.zero(785n))
  +pr785 = Word.mul.go(785n, 528n, r, WP.word_zext(256n, 529n, n), Word.zero(785n))
  +hnc800 = Equal.trans(Bool,
    WP.word_add_carry(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N)),
    WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), WP.word_zext(785n, 15n, pr785)), False{},
    Equal.trans(Bool,
      WP.word_add_carry(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N)),
      WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), Word.mul(800n, WP.word_zext(528n, 272n, r), N)),
      WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), WP.word_zext(785n, 15n, pr785)),
      Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, r), N)),
        Word.mul(800n, WP.word_zext(528n, 272n, b), N), WP.word_zext(785n, 15n, pb785), word_mul_528_256_zext_785(b, n)),
      Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), z),
        Word.mul(800n, WP.word_zext(528n, 272n, r), N), WP.word_zext(785n, 15n, pr785), word_mul_528_256_zext_785(r, n))),
    word_add_carry_zext_false(785n, 14n, pb785, pr785))
  Equal.trans(Bool,
    WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
    WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N))), True{},
    Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), z),
      Word.mul(800n, WP.word_zext(528n, 272n, d), N),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N)), hd),
    WP.word_le_add_r(800n, Word.mul(800n, WP.word_zext(528n, 272n, b), N), Word.mul(800n, WP.word_zext(528n, 272n, r), N), hnc800))

def word_add_zext528_mul_ge_r(+y: Word(528n), +d: Word(528n), +n: Word(256n)) ->
  {WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), WP.word_zext(256n, 544n, n)),
                    Word.add(800n, WP.word_zext(528n, 272n, y),
                      Word.mul(800n, WP.word_zext(528n, 272n, d), WP.word_zext(256n, 544n, n)))) == True{} : Bool}:
  +N = WP.word_zext(256n, 544n, n)
  +Y = WP.word_zext(528n, 272n, y)
  +D = Word.mul(800n, WP.word_zext(528n, 272n, d), N)
  +pd785 = Word.mul.go(785n, 528n, d, WP.word_zext(256n, 529n, n), Word.zero(785n))
  +y785 = WP.word_zext(528n, 257n, y)
  +hy_eq = Equal.sym(Word(800n), WP.word_zext(785n, 15n, y785), Y, word_zext_528_assoc(257n, 15n, y))
  +hnc = Equal.trans(Bool, WP.word_add_carry(800n, D, Y),
    WP.word_add_carry(800n, WP.word_zext(785n, 15n, pd785), WP.word_zext(785n, 15n, y785)), False{},
    Equal.trans(Bool, WP.word_add_carry(800n, D, Y),
      WP.word_add_carry(800n, WP.word_zext(785n, 15n, pd785), Y),
      WP.word_add_carry(800n, WP.word_zext(785n, 15n, pd785), WP.word_zext(785n, 15n, y785)),
      Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, z, Y), D, WP.word_zext(785n, 15n, pd785), word_mul_528_256_zext_785(d, n)),
      Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, WP.word_zext(785n, 15n, pd785), z), Y, WP.word_zext(785n, 15n, y785), hy_eq)),
    word_add_carry_zext_false(785n, 14n, pd785, y785))
  Equal.trans(Bool, WP.word_le(800n, D, Word.add(800n, Y, D)), WP.word_le(800n, D, Word.add(800n, D, Y)), True{},
    Equal.cong(Word(800n), Bool, z => WP.word_le(800n, D, z), Word.add(800n, Y, D), Word.add(800n, D, Y), Word.add_comm(800n, Y, D)),
    WP.word_le_add_r(800n, D, Y, hnc))

def word_lt_imp_sub_ge_one.go(ord: Cmp, +w: Nat, +a: Word(w), +b: Word(w),
  +eord: {Word.cmp(w, Word.sub(w, b, a), WP.word_one(w)) == ord : Cmp},
  +hlt: {WP.word_lt(w, a, b) == True{} : Bool}) ->
  {WP.word_le(w, WP.word_one(w), Word.sub(w, b, a)) == True{} : Bool}:
  match ord:
    case LT{}:
      +hd0 = WP.word_lt_one_is_zero(w, Word.sub(w, b, a), eord)
      +hba = Equal.trans(Word(w), b, Word.add(w, Word.sub(w, b, a), a), a,
        Equal.sym(Word(w), Word.add(w, Word.sub(w, b, a), a), b, WP.word_sub_add_cancel(w, b, a)),
        Equal.trans(Word(w), Word.add(w, Word.sub(w, b, a), a), Word.add(w, Word.zero(w), a), a,
          Equal.cong(Word(w), Word(w), z => Word.add(w, z, a), Word.sub(w, b, a), Word.zero(w), hd0),
          WP.word_add_zero_l(w, a)))
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(w, a, a), True{},
        Equal.sym(Bool, WP.word_lt(w, a, a), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(w, a, a), EQ{}, WP.word_cmp_refl(w, a))),
        Equal.trans(Bool, WP.word_lt(w, a, a), WP.word_lt(w, a, b), True{},
          Equal.cong(Word(w), Bool, z => WP.word_lt(w, a, z), a, b, Equal.sym(Word(w), b, a, hba)), hlt))
      WP.absurd_false_eq_true({WP.word_le(w, WP.word_one(w), Word.sub(w, b, a)) == True{} : Bool}, hbad)
    case EQ{}:
      Equal.trans(Bool, WP.word_le(w, WP.word_one(w), Word.sub(w, b, a)),
        WP.cmp_is_le(WP.flip_cmp(Word.cmp(w, Word.sub(w, b, a), WP.word_one(w)))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(w, WP.word_one(w), Word.sub(w, b, a)),
          WP.flip_cmp(Word.cmp(w, Word.sub(w, b, a), WP.word_one(w))), WP.word_cmp_antisym(w, WP.word_one(w), Word.sub(w, b, a))),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(w, Word.sub(w, b, a), WP.word_one(w)), EQ{}, eord))
    case GT{}:
      Equal.trans(Bool, WP.word_le(w, WP.word_one(w), Word.sub(w, b, a)),
        WP.cmp_is_le(WP.flip_cmp(Word.cmp(w, Word.sub(w, b, a), WP.word_one(w)))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(w, WP.word_one(w), Word.sub(w, b, a)),
          WP.flip_cmp(Word.cmp(w, Word.sub(w, b, a), WP.word_one(w))), WP.word_cmp_antisym(w, WP.word_one(w), Word.sub(w, b, a))),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(w, Word.sub(w, b, a), WP.word_one(w)), GT{}, eord))

def word_lt_imp_sub_ge_one(+w: Nat, +a: Word(w), +b: Word(w),
  +hlt: {WP.word_lt(w, a, b) == True{} : Bool}) ->
  {WP.word_le(w, WP.word_one(w), Word.sub(w, b, a)) == True{} : Bool}:
  word_lt_imp_sub_ge_one.go(Word.cmp(w, Word.sub(w, b, a), WP.word_one(w)), w, a, b, {==}, hlt)

def mod_n_eq_sub.go(ord: Cmp, +x: Word(256n), +y: Word(528n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +eord: {Word.cmp(528n, c1, c2) == ord : Cmp},
  +hx: {WP.word_lt(256n, x, n) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_zext(528n, 272n, y), Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(256n, 544n, x),
     Word.mul(800n, WP.word_zext(528n, 272n, Word.sub(528n, c1, c2)), WP.word_zext(256n, 544n, n))) ==
   WP.word_zext(528n, 272n, y) : Word(800n)}:
  match ord:
    case LT{}:
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(528n, 272n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hlt = Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(528n, c1, c2), LT{}, eord)
      +hle = WP.word_lt_imp_le(528n, c1, c2, hlt)
      +d = Word.sub(528n, c2, c1)
      +heq_rev = Equal.sym(Word(800n), Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
        Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, c2), N)), heq)
      +hsub = word_sub_mul_cancel_800(Y, X, c2, c1, N, hle, heq_rev)
      +hd_ge1 = word_lt_imp_sub_ge_one(528n, c1, c2, hlt)
      +h1N = Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N),
        Word.mul(800n, N, WP.word_one(800n)), N,
        WP.word_mul_comm(800n, WP.word_one(800n), N), WP.word_mul_one_r(800n, N))
      +hN_le_dN = Equal.trans(Bool, WP.word_le(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          N, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), N, h1N)),
        word_mul_ge_sub_800(d, WP.word_one(528n), n, hd_ge1))
      +hN_le_X = Equal.trans(Bool, WP.word_le(800n, N, X),
        WP.word_le(800n, N, Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, d), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, N, z), X, Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          Equal.sym(Word(800n), Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, d), N)), X, hsub)),
        WP.word_le_trans(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, d), N),
          Word.add(800n, Y, Word.mul(800n, WP.word_zext(528n, 272n, d), N)), hN_le_dN, word_add_zext528_mul_ge_r(y, d, n)))
      +hX_lt_N = Equal.trans(Bool, WP.word_lt(800n, X, N), WP.word_lt(256n, x, n), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, X, N), Word.cmp(256n, x, n), WP.word_cmp_zext(256n, 544n, x, n)), hx)
      +hloop = WP.word_le_lt_trans(800n, N, X, N, hN_le_X, hX_lt_N)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(800n, N, N), True{},
        Equal.sym(Bool, WP.word_lt(800n, N, N), False{}, Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, N, N), EQ{}, WP.word_cmp_refl(800n, N))), hloop)
      WP.absurd_false_eq_true({Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, Word.sub(528n, c1, c2)), N)) == Y : Word(800n)}, hbad)
    case EQ{}:
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(528n, 272n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hle2 = Equal.trans(Bool, WP.word_le(528n, c2, c1), WP.cmp_is_le(WP.flip_cmp(Word.cmp(528n, c1, c2))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(528n, c2, c1), WP.flip_cmp(Word.cmp(528n, c1, c2)), WP.word_cmp_antisym(528n, c2, c1)),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(528n, c1, c2), EQ{}, eord))
      word_sub_mul_cancel_800(X, Y, c1, c2, N, hle2, heq)
    case GT{}:
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(528n, 272n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hle2 = Equal.trans(Bool, WP.word_le(528n, c2, c1), WP.cmp_is_le(WP.flip_cmp(Word.cmp(528n, c1, c2))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(528n, c2, c1), WP.flip_cmp(Word.cmp(528n, c1, c2)), WP.word_cmp_antisym(528n, c2, c1)),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(528n, c1, c2), GT{}, eord))
      word_sub_mul_cancel_800(X, Y, c1, c2, N, hle2, heq)

def mod_n_eq_sub(+x: Word(256n), +y: Word(528n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hx: {WP.word_lt(256n, x, n) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_zext(528n, 272n, y), Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(800n, WP.word_zext(256n, 544n, x),
     Word.mul(800n, WP.word_zext(528n, 272n, Word.sub(528n, c1, c2)), WP.word_zext(256n, 544n, n))) ==
   WP.word_zext(528n, 272n, y) : Word(800n)}:
  mod_n_eq_sub.go(Word.cmp(528n, c1, c2), x, y, c1, c2, n, {==}, hx, heq)

# Uniqueness of canonical residues < n!
def word_lo_zext(k: Nat, +m: Nat, +x: Word(k)) -> {WP.word_lo(k, m, WP.word_zext(k, m, x)) == x : Word(k)}:
  match k:
    case 0n:
      match x:
        case WNil{}: {==}
    case 1n++p:
      match x:
        case WCon{b, t}:
          Equal.cong(Word(p), Word(1n+p), w => WCon{b, w}, WP.word_lo(p, m, WP.word_zext(p, m, t)), t, word_lo_zext(p, m, t))

def mod_n_unique_lt_n.go(ord: Cmp, +x: Word(256n), +y: Word(256n), +q: Word(528n), +n: Word(256n),
  +eord: {Word.cmp(528n, q, WP.word_one(528n)) == ord : Cmp},
  +hy: {WP.word_lt(256n, y, n) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, q), WP.word_zext(256n, 544n, n))) ==
         WP.word_zext(256n, 544n, y) : Word(800n)}) ->
  {x == y : Word(256n)}:
  match ord:
    case LT{}:
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(256n, 544n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hq0 = WP.word_lt_one_is_zero(528n, q, eord)
      +hXY = Equal.trans(Word(800n), X, Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), Y,
        Equal.trans(Word(800n), X, Word.add(800n, X, Word.zero(800n)), Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          Equal.sym(Word(800n), Word.add(800n, X, Word.zero(800n)), X, WP.word_add_zero_r(800n, X)),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, X, z), Word.zero(800n), Word.mul(800n, WP.word_zext(528n, 272n, q), N),
            Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.zero(800n),
              Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.mul(800n, Word.zero(800n), N), Word.zero(800n),
                Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N), WP.word_zext(528n, 272n, q), Word.zero(800n),
                  Equal.trans(Word(800n), WP.word_zext(528n, 272n, q), WP.word_zext(528n, 272n, Word.zero(528n)), Word.zero(800n),
                    Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), q, Word.zero(528n), hq0),
                    WP.word_zext_zero(528n, 272n))),
                WP.word_mul_zero_l(800n, N))))),
        heq)
      Equal.trans(Word(256n), x, WP.word_lo(256n, 544n, X), y,
        Equal.sym(Word(256n), WP.word_lo(256n, 544n, X), x, word_lo_zext(256n, 544n, x)),
        Equal.trans(Word(256n), WP.word_lo(256n, 544n, X), WP.word_lo(256n, 544n, Y), y,
          Equal.cong(Word(800n), Word(256n), z => WP.word_lo(256n, 544n, z), X, Y, hXY),
          word_lo_zext(256n, 544n, y)))
    case EQ{}:
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(256n, 544n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hq_ge1 = Equal.trans(Bool, WP.word_le(528n, WP.word_one(528n), q), WP.cmp_is_le(WP.flip_cmp(Word.cmp(528n, q, WP.word_one(528n)))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(528n, WP.word_one(528n), q), WP.flip_cmp(Word.cmp(528n, q, WP.word_one(528n))), WP.word_cmp_antisym(528n, WP.word_one(528n), q)),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(528n, q, WP.word_one(528n)), EQ{}, eord))
      +h1N = Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N),
        Word.mul(800n, N, WP.word_one(800n)), N, WP.word_mul_comm(800n, WP.word_one(800n), N), WP.word_mul_one_r(800n, N))
      +hN_le_qN = Equal.trans(Bool, WP.word_le(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Word.mul(800n, WP.word_zext(528n, 272n, q), N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          N, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), N, h1N)),
        word_mul_ge_sub_800(q, WP.word_one(528n), n, hq_ge1))
      +hX_eq = Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), X, word_zext_256_assoc(272n, 272n, x))
      +hqN_le_Y = Equal.trans(Bool, WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), z), Y,
          Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          Equal.trans(Word(800n), Y, Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Equal.sym(Word(800n), Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), Y, heq),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
              X, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), hX_eq))),
        word_add_zext528_mul_ge_r(WP.word_zext(256n, 272n, x), q, n))
      +hY_lt_N = Equal.trans(Bool, WP.word_lt(800n, Y, N), WP.word_lt(256n, y, n), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, Y, N), Word.cmp(256n, y, n), WP.word_cmp_zext(256n, 544n, y, n)), hy)
      +hloop = WP.word_le_lt_trans(800n, N, Y, N, WP.word_le_trans(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y, hN_le_qN, hqN_le_Y), hY_lt_N)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(800n, N, N), True{},
        Equal.sym(Bool, WP.word_lt(800n, N, N), False{}, Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, N, N), EQ{}, WP.word_cmp_refl(800n, N))), hloop)
      WP.absurd_false_eq_true({x == y : Word(256n)}, hbad)
    case GT{}:
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(256n, 544n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hq_ge1 = Equal.trans(Bool, WP.word_le(528n, WP.word_one(528n), q), WP.cmp_is_le(WP.flip_cmp(Word.cmp(528n, q, WP.word_one(528n)))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(528n, WP.word_one(528n), q), WP.flip_cmp(Word.cmp(528n, q, WP.word_one(528n))), WP.word_cmp_antisym(528n, WP.word_one(528n), q)),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(528n, q, WP.word_one(528n)), GT{}, eord))
      +h1N = Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N),
        Word.mul(800n, N, WP.word_one(800n)), N, WP.word_mul_comm(800n, WP.word_one(800n), N), WP.word_mul_one_r(800n, N))
      +hN_le_qN = Equal.trans(Bool, WP.word_le(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Word.mul(800n, WP.word_zext(528n, 272n, q), N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          N, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), N, h1N)),
        word_mul_ge_sub_800(q, WP.word_one(528n), n, hq_ge1))
      +hX_eq = Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), X, word_zext_256_assoc(272n, 272n, x))
      +hqN_le_Y = Equal.trans(Bool, WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), z), Y,
          Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          Equal.trans(Word(800n), Y, Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Equal.sym(Word(800n), Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), Y, heq),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
              X, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), hX_eq))),
        word_add_zext528_mul_ge_r(WP.word_zext(256n, 272n, x), q, n))
      +hY_lt_N = Equal.trans(Bool, WP.word_lt(800n, Y, N), WP.word_lt(256n, y, n), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, Y, N), Word.cmp(256n, y, n), WP.word_cmp_zext(256n, 544n, y, n)), hy)
      +hloop = WP.word_le_lt_trans(800n, N, Y, N, WP.word_le_trans(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y, hN_le_qN, hqN_le_Y), hY_lt_N)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(800n, N, N), True{},
        Equal.sym(Bool, WP.word_lt(800n, N, N), False{}, Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, N, N), EQ{}, WP.word_cmp_refl(800n, N))), hloop)
      WP.absurd_false_eq_true({x == y : Word(256n)}, hbad)

def mod_n_unique_lt_n(+x: Word(256n), +y: Word(256n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hx: {WP.word_lt(256n, x, n) == True{} : Bool},
  +hy: {WP.word_lt(256n, y, n) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_zext(256n, 544n, y), Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {x == y : Word(256n)}:
  +hy_eq = Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, y)), WP.word_zext(256n, 544n, y), word_zext_256_assoc(272n, 272n, y))
  +heq2 = Equal.trans(Word(800n),
    Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))),
    Word.add(800n, WP.word_zext(256n, 544n, y), Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))),
    Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, y)), Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))),
    heq, Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))),
      WP.word_zext(256n, 544n, y), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, y)), hy_eq))
  +hsub = Equal.trans(Word(800n),
    Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, Word.sub(528n, c1, c2)), WP.word_zext(256n, 544n, n))),
    WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, y)), WP.word_zext(256n, 544n, y),
    mod_n_eq_sub(x, WP.word_zext(256n, 272n, y), c1, c2, n, hx, heq2),
    word_zext_256_assoc(272n, 272n, y))
  mod_n_unique_lt_n.go(Word.cmp(528n, Word.sub(528n, c1, c2), WP.word_one(528n)), x, y, Word.sub(528n, c1, c2), n, {==}, hy, hsub)

# Quotient bound Q < 2^256 when x + Q*n == y < R*n, plus projection to Word(544n)!
def word_lo_add(+k: Nat, +m: Nat, +a: Word(Nat.add(k, m)), +b: Word(Nat.add(k, m))) ->
  {WP.word_lo(k, m, Word.add(Nat.add(k, m), a, b)) == Word.add(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b)) : Word(k)}:
  +ha = WP.word_cat_lo_hi(k, m, a)
  +hb = WP.word_cat_lo_hi(k, m, b)
  +hcat = WP.word_adc_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a), WP.word_lo(k, m, b), WP.word_hi(k, m, b), False{})
  +hsum = Equal.trans(Word(Nat.add(k, m)),
    Word.add(Nat.add(k, m), a, b),
    Word.add(Nat.add(k, m), WP.word_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a)), WP.word_cat(k, m, WP.word_lo(k, m, b), WP.word_hi(k, m, b))),
    WP.word_cat(k, m, Word.add(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b)),
      Word.adc(m, WP.word_hi(k, m, a), WP.word_hi(k, m, b), False{}, WP.word_adc_carry(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b), False{}))),
    Equal.trans(Word(Nat.add(k, m)),
      Word.add(Nat.add(k, m), a, b),
      Word.add(Nat.add(k, m), WP.word_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a)), b),
      Word.add(Nat.add(k, m), WP.word_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a)), WP.word_cat(k, m, WP.word_lo(k, m, b), WP.word_hi(k, m, b))),
      Equal.cong(Word(Nat.add(k, m)), Word(Nat.add(k, m)), z => Word.add(Nat.add(k, m), z, b), a, WP.word_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a)), Equal.sym(Word(Nat.add(k, m)), WP.word_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a)), a, ha)),
      Equal.cong(Word(Nat.add(k, m)), Word(Nat.add(k, m)), z => Word.add(Nat.add(k, m), WP.word_cat(k, m, WP.word_lo(k, m, a), WP.word_hi(k, m, a)), z), b, WP.word_cat(k, m, WP.word_lo(k, m, b), WP.word_hi(k, m, b)), Equal.sym(Word(Nat.add(k, m)), WP.word_cat(k, m, WP.word_lo(k, m, b), WP.word_hi(k, m, b)), b, hb))),
    hcat)
  Equal.trans(Word(k),
    WP.word_lo(k, m, Word.add(Nat.add(k, m), a, b)),
    WP.word_lo(k, m, WP.word_cat(k, m, Word.add(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b)),
      Word.adc(m, WP.word_hi(k, m, a), WP.word_hi(k, m, b), False{}, WP.word_adc_carry(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b), False{})))),
    Word.add(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b)),
    Equal.cong(Word(Nat.add(k, m)), Word(k), z => WP.word_lo(k, m, z), Word.add(Nat.add(k, m), a, b),
      WP.word_cat(k, m, Word.add(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b)),
        Word.adc(m, WP.word_hi(k, m, a), WP.word_hi(k, m, b), False{}, WP.word_adc_carry(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b), False{}))), hsum),
    WP.word_lo_cat(k, m, Word.add(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b)),
      Word.adc(m, WP.word_hi(k, m, a), WP.word_hi(k, m, b), False{}, WP.word_adc_carry(k, WP.word_lo(k, m, a), WP.word_lo(k, m, b), False{}))))

def word_lt_r256_imp_hi_zero.go(ord: Cmp, +q: Word(528n),
  +eord: {Word.cmp(272n, WP.word_hi(256n, 272n, q), WP.word_one(272n)) == ord : Cmp},
  +hlt: {WP.word_lt(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))) == True{} : Bool}) ->
  {q == WP.word_zext(256n, 272n, WP.word_lo(256n, 272n, q)) : Word(528n)}:
  match ord:
    case LT{}:
      +lo = WP.word_lo(256n, 272n, q)
      +hi = WP.word_hi(256n, 272n, q)
      +hcat = WP.word_cat_lo_hi(256n, 272n, q)
      +hhi0 = WP.word_lt_one_is_zero(272n, hi, eord)
      Equal.trans(Word(528n), q, WP.word_cat(256n, 272n, lo, hi), WP.word_zext(256n, 272n, lo),
        Equal.sym(Word(528n), WP.word_cat(256n, 272n, lo, hi), q, hcat),
        Equal.cong(Word(272n), Word(528n), z => WP.word_cat(256n, 272n, lo, z), hi, Word.zero(272n), hhi0))
    case EQ{}:
      +lo = WP.word_lo(256n, 272n, q)
      +hi = WP.word_hi(256n, 272n, q)
      +hcat = WP.word_cat_lo_hi(256n, 272n, q)
      +hcmp = Equal.trans(Cmp, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))),
        WP.cmp_lex(Word.cmp(272n, hi, WP.word_one(272n)), Word.cmp(256n, lo, Word.zero(256n))),
        Word.cmp(256n, lo, Word.zero(256n)),
        Equal.trans(Cmp, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))),
          Word.cmp(528n, WP.word_cat(256n, 272n, lo, hi), WP.word_shl_k(256n, 272n, WP.word_one(272n))),
          WP.cmp_lex(Word.cmp(272n, hi, WP.word_one(272n)), Word.cmp(256n, lo, Word.zero(256n))),
          Equal.cong(Word(528n), Cmp, z => Word.cmp(528n, z, WP.word_shl_k(256n, 272n, WP.word_one(272n))), q, WP.word_cat(256n, 272n, lo, hi), Equal.sym(Word(528n), WP.word_cat(256n, 272n, lo, hi), q, hcat)),
          WP.word_cmp_cat(256n, 272n, lo, hi, Word.zero(256n), WP.word_one(272n))),
        Equal.cong(Cmp, Cmp, c => WP.cmp_lex(c, Word.cmp(256n, lo, Word.zero(256n))), Word.cmp(272n, hi, WP.word_one(272n)), EQ{}, eord))
      +hlo_lt0 = Equal.trans(Bool, WP.word_lt(256n, lo, Word.zero(256n)), WP.word_lt(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(256n, lo, Word.zero(256n)), Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))),
          Equal.sym(Cmp, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), Word.cmp(256n, lo, Word.zero(256n)), hcmp)), hlt)
      +hloop = WP.word_le_lt_trans(256n, Word.zero(256n), lo, Word.zero(256n), WP.word_zero_le(256n, lo), hlo_lt0)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(256n, Word.zero(256n), Word.zero(256n)), True{},
        Equal.sym(Bool, WP.word_lt(256n, Word.zero(256n), Word.zero(256n)), False{}, Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(256n, Word.zero(256n), Word.zero(256n)), EQ{}, WP.word_cmp_refl(256n, Word.zero(256n)))), hloop)
      WP.absurd_false_eq_true({q == WP.word_zext(256n, 272n, lo) : Word(528n)}, hbad)
    case GT{}:
      +lo = WP.word_lo(256n, 272n, q)
      +hi = WP.word_hi(256n, 272n, q)
      +hcat = WP.word_cat_lo_hi(256n, 272n, q)
      +hcmp = Equal.trans(Cmp, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))),
        WP.cmp_lex(Word.cmp(272n, hi, WP.word_one(272n)), Word.cmp(256n, lo, Word.zero(256n))), GT{},
        Equal.trans(Cmp, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))),
          Word.cmp(528n, WP.word_cat(256n, 272n, lo, hi), WP.word_shl_k(256n, 272n, WP.word_one(272n))),
          WP.cmp_lex(Word.cmp(272n, hi, WP.word_one(272n)), Word.cmp(256n, lo, Word.zero(256n))),
          Equal.cong(Word(528n), Cmp, z => Word.cmp(528n, z, WP.word_shl_k(256n, 272n, WP.word_one(272n))), q, WP.word_cat(256n, 272n, lo, hi), Equal.sym(Word(528n), WP.word_cat(256n, 272n, lo, hi), q, hcat)),
          WP.word_cmp_cat(256n, 272n, lo, hi, Word.zero(256n), WP.word_one(272n))),
        Equal.cong(Cmp, Cmp, c => WP.cmp_lex(c, Word.cmp(256n, lo, Word.zero(256n))), Word.cmp(272n, hi, WP.word_one(272n)), GT{}, eord))
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), True{},
        Equal.sym(Bool, WP.word_lt(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), GT{}, hcmp)), hlt)
      WP.absurd_false_eq_true({q == WP.word_zext(256n, 272n, lo) : Word(528n)}, hbad)

def mod_n_euclid_544.q_lt_r(ord: Cmp, +x: Word(256n), +y: Word(528n), +q: Word(528n), +n: Word(256n),
  +eord: {Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))) == ord : Cmp},
  +hy_lt: {WP.word_lt(800n, WP.word_zext(528n, 272n, y), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n))) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, q), WP.word_zext(256n, 544n, n))) ==
         WP.word_zext(528n, 272n, y) : Word(800n)}) ->
  {WP.word_lt(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))) == True{} : Bool}:
  match ord:
    case LT{}: Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), LT{}, eord)
    case EQ{}:
      +R528 = WP.word_shl_k(256n, 272n, WP.word_one(272n))
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(528n, 272n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hge = Equal.trans(Bool, WP.word_le(528n, R528, q), WP.cmp_is_le(WP.flip_cmp(Word.cmp(528n, q, R528))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(528n, R528, q), WP.flip_cmp(Word.cmp(528n, q, R528)), WP.word_cmp_antisym(528n, R528, q)),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(528n, q, R528), EQ{}, eord))
      +hRN = word_mul_shl_k_one(256n, 543n, N)
      +hRN_le_qN = Equal.trans(Bool, WP.word_le(800n, WP.word_shl_iter(256n, 800n, N), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.mul(800n, WP.word_zext(528n, 272n, q), N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          WP.word_shl_iter(256n, 800n, N), Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
          Equal.sym(Word(800n), Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), N), WP.word_shl_iter(256n, 800n, N), hRN)),
        word_mul_ge_sub_800(q, R528, n, hge))
      +hX_eq = Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), X, word_zext_256_assoc(272n, 272n, x))
      +hqN_le_Y = Equal.trans(Bool, WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), z), Y,
          Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          Equal.trans(Word(800n), Y, Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Equal.sym(Word(800n), Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), Y, heq),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), X, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), hX_eq))),
        word_add_zext528_mul_ge_r(WP.word_zext(256n, 272n, x), q, n))
      +hloop = WP.word_le_lt_trans(800n, WP.word_shl_iter(256n, 800n, N), Y, WP.word_shl_iter(256n, 800n, N),
        WP.word_le_trans(800n, WP.word_shl_iter(256n, 800n, N), Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y, hRN_le_qN, hqN_le_Y), hy_lt)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(800n, WP.word_shl_iter(256n, 800n, N), WP.word_shl_iter(256n, 800n, N)), True{},
        Equal.sym(Bool, WP.word_lt(800n, WP.word_shl_iter(256n, 800n, N), WP.word_shl_iter(256n, 800n, N)), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, WP.word_shl_iter(256n, 800n, N), WP.word_shl_iter(256n, 800n, N)), EQ{}, WP.word_cmp_refl(800n, WP.word_shl_iter(256n, 800n, N)))), hloop)
      WP.absurd_false_eq_true({WP.word_lt(528n, q, R528) == True{} : Bool}, hbad)
    case GT{}:
      +R528 = WP.word_shl_k(256n, 272n, WP.word_one(272n))
      +X = WP.word_zext(256n, 544n, x)
      +Y = WP.word_zext(528n, 272n, y)
      +N = WP.word_zext(256n, 544n, n)
      +hge = Equal.trans(Bool, WP.word_le(528n, R528, q), WP.cmp_is_le(WP.flip_cmp(Word.cmp(528n, q, R528))), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(528n, R528, q), WP.flip_cmp(Word.cmp(528n, q, R528)), WP.word_cmp_antisym(528n, R528, q)),
        Equal.cong(Cmp, Bool, c => WP.cmp_is_le(WP.flip_cmp(c)), Word.cmp(528n, q, R528), GT{}, eord))
      +hRN = word_mul_shl_k_one(256n, 543n, N)
      +hRN_le_qN = Equal.trans(Bool, WP.word_le(800n, WP.word_shl_iter(256n, 800n, N), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.mul(800n, WP.word_zext(528n, 272n, q), N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          WP.word_shl_iter(256n, 800n, N), Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
          Equal.sym(Word(800n), Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), N), WP.word_shl_iter(256n, 800n, N), hRN)),
        word_mul_ge_sub_800(q, R528, n, hge))
      +hX_eq = Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), X, word_zext_256_assoc(272n, 272n, x))
      +hqN_le_Y = Equal.trans(Bool, WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, q), N), z), Y,
          Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
          Equal.trans(Word(800n), Y, Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), Word.mul(800n, WP.word_zext(528n, 272n, q), N)),
            Equal.sym(Word(800n), Word.add(800n, X, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), Y, heq),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, q), N)), X, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, x)), hX_eq))),
        word_add_zext528_mul_ge_r(WP.word_zext(256n, 272n, x), q, n))
      +hloop = WP.word_le_lt_trans(800n, WP.word_shl_iter(256n, 800n, N), Y, WP.word_shl_iter(256n, 800n, N),
        WP.word_le_trans(800n, WP.word_shl_iter(256n, 800n, N), Word.mul(800n, WP.word_zext(528n, 272n, q), N), Y, hRN_le_qN, hqN_le_Y), hy_lt)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(800n, WP.word_shl_iter(256n, 800n, N), WP.word_shl_iter(256n, 800n, N)), True{},
        Equal.sym(Bool, WP.word_lt(800n, WP.word_shl_iter(256n, 800n, N), WP.word_shl_iter(256n, 800n, N)), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, WP.word_shl_iter(256n, 800n, N), WP.word_shl_iter(256n, 800n, N)), EQ{}, WP.word_cmp_refl(800n, WP.word_shl_iter(256n, 800n, N)))), hloop)
      WP.absurd_false_eq_true({WP.word_lt(528n, q, R528) == True{} : Bool}, hbad)

def mod_n_euclid_544(+x: Word(256n), +y: Word(528n), +c1: Word(528n), +c2: Word(528n), +n: Word(256n),
  +hx: {WP.word_lt(256n, x, n) == True{} : Bool},
  +hy_lt: {WP.word_lt(800n, WP.word_zext(528n, 272n, y), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n))) == True{} : Bool},
  +heq: {Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(256n, 544n, n))) ==
         Word.add(800n, WP.word_zext(528n, 272n, y), Word.mul(800n, WP.word_zext(528n, 272n, c2), WP.word_zext(256n, 544n, n))) : Word(800n)}) ->
  {Word.add(544n, WP.word_zext(256n, 288n, x),
     Word.mul(544n, WP.word_zext(256n, 288n, WP.word_lo(256n, 272n, Word.sub(528n, c1, c2))), WP.word_zext(256n, 288n, n))) ==
   WP.word_zext(528n, 16n, y) : Word(544n)}:
  +q = Word.sub(528n, c1, c2)
  +q256 = WP.word_lo(256n, 272n, q)
  +hsub = mod_n_eq_sub(x, y, c1, c2, n, hx, heq)
  +hq_lt = mod_n_euclid_544.q_lt_r(Word.cmp(528n, q, WP.word_shl_k(256n, 272n, WP.word_one(272n))), x, y, q, n, {==}, hy_lt, hsub)
  +hq_eq = word_lt_r256_imp_hi_zero.go(Word.cmp(272n, WP.word_hi(256n, 272n, q), WP.word_one(272n)), q, {==}, hq_lt)
  +hq_800 = Equal.trans(Word(800n), WP.word_zext(528n, 272n, q),
    WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, q256)), WP.word_zext(256n, 544n, q256),
    Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), q, WP.word_zext(256n, 272n, q256), hq_eq),
    word_zext_256_assoc(272n, 272n, q256))
  +heq800 = Equal.trans(Word(800n),
    Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n))),
    Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(528n, 272n, q), WP.word_zext(256n, 544n, n))),
    WP.word_zext(528n, 272n, y),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, z, WP.word_zext(256n, 544n, n))),
      WP.word_zext(256n, 544n, q256), WP.word_zext(528n, 272n, q), Equal.sym(Word(800n), WP.word_zext(528n, 272n, q), WP.word_zext(256n, 544n, q256), hq_800)),
    hsub)
  # Project both sides with WP.word_lo(544n, 256n, _)
  +hlo_eq = Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z),
    Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n))),
    WP.word_zext(528n, 272n, y), heq800)
  +hlo_x = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)),
    WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, x))), WP.word_zext(256n, 288n, x),
    Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, x), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, x)),
      Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, x)), WP.word_zext(256n, 544n, x), word_zext_256_assoc(288n, 256n, x))),
    word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, x)))
  +hlo_q = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, q256)),
    WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, q256))), WP.word_zext(256n, 288n, q256),
    Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, q256), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, q256)),
      Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, q256)), WP.word_zext(256n, 544n, q256), word_zext_256_assoc(288n, 256n, q256))),
    word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, q256)))
  +hlo_n = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n)),
    WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, n))), WP.word_zext(256n, 288n, n),
    Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, n)),
      Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, n)), WP.word_zext(256n, 544n, n), word_zext_256_assoc(288n, 256n, n))),
    word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, n)))
  +hlo_y = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(528n, 272n, y)),
    WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(528n, 16n, y))), WP.word_zext(528n, 16n, y),
    Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(528n, 272n, y), WP.word_zext(544n, 256n, WP.word_zext(528n, 16n, y)),
      Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(528n, 16n, y)), WP.word_zext(528n, 272n, y), word_zext_528_assoc(16n, 256n, y))),
    word_lo_zext(544n, 256n, WP.word_zext(528n, 16n, y)))
  +hlo_mul = Equal.trans(Word(544n),
    WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n))),
    Word.mul(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, q256)), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n))),
    Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n)),
    WP.word_lo_mul(544n, 256n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)),
    Equal.trans(Word(544n),
      Word.mul(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, q256)), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n))),
      Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n))),
      Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n)),
      Equal.cong(Word(544n), Word(544n), z => Word.mul(544n, z, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n))),
        WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, q256)), WP.word_zext(256n, 288n, q256), hlo_q),
      Equal.cong(Word(544n), Word(544n), z => Word.mul(544n, WP.word_zext(256n, 288n, q256), z),
        WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n)), WP.word_zext(256n, 288n, n), hlo_n)))
  +hlo_lhs = Equal.trans(Word(544n),
    WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
    Word.add(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
    Word.add(544n, WP.word_zext(256n, 288n, x), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n))),
    word_lo_add(544n, 256n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n))),
    Equal.trans(Word(544n),
      Word.add(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
      Word.add(544n, WP.word_zext(256n, 288n, x), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
      Word.add(544n, WP.word_zext(256n, 288n, x), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n))),
      Equal.cong(Word(544n), Word(544n), z => Word.add(544n, z, WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
        WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)), WP.word_zext(256n, 288n, x), hlo_x),
      Equal.cong(Word(544n), Word(544n), z => Word.add(544n, WP.word_zext(256n, 288n, x), z),
        WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n))),
        Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n)), hlo_mul)))
  Equal.trans(Word(544n),
    Word.add(544n, WP.word_zext(256n, 288n, x), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n))),
    WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
    WP.word_zext(528n, 16n, y),
    Equal.sym(Word(544n),
      WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
      Word.add(544n, WP.word_zext(256n, 288n, x), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n))), hlo_lhs),
    Equal.trans(Word(544n),
      WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, x), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n)))),
      WP.word_lo(544n, 256n, WP.word_zext(528n, 272n, y)), WP.word_zext(528n, 16n, y), hlo_eq, hlo_y))


# --- Stage 5C-2: Audited Constants, Conversions (to_mont256 / from_mont256), Roundtrips & mul256s ---

def to_mont256_from_rows(+a: Scalar.Scalar256) -> Scalar.Scalar256:
  mont256s_from_rows(a, Scalar.r2_mod_n256())

def from_mont256_from_rows(+a: Scalar.Scalar256) -> Scalar.Scalar256:
  mont256s_from_rows(a, Scalar.one256())

def mul256s_from_rows(+a: Scalar.Scalar256, +b: Scalar.Scalar256) -> Scalar.Scalar256:
  mont256s_from_rows(mont256s_from_rows(a, b), Scalar.r2_mod_n256())

def one_lv16() -> LimbVec(16n):
  LVCon{u32_lo16(1), LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n),
  LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n),
  LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n),
  LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVCon{Word.zero(16n), LVNil{}}}}}}}}}}}}}}}}}

def r_mod_n_lv9() -> LimbVec(9n):
  LVCon{u32_lo16(48831), LVCon{u32_lo16(12233), LVCon{u32_lo16(41331), LVCon{u32_lo16(16429),
  LVCon{u32_lo16(24516), LVCon{u32_lo16(20663), LVCon{u32_lo16(8985),  LVCon{u32_lo16(17745),
  LVCon{u32_lo16(1), LVNil{}}}}}}}}}}

def q_r2_lv9() -> LimbVec(9n):
  LVCon{u32_lo16(48832), LVCon{u32_lo16(12233), LVCon{u32_lo16(41331), LVCon{u32_lo16(16429),
  LVCon{u32_lo16(24516), LVCon{u32_lo16(20663), LVCon{u32_lo16(8985),  LVCon{u32_lo16(17745),
  LVCon{u32_lo16(1), LVNil{}}}}}}}}}}

def r_mod_n_lv16() -> LimbVec(16n):
  LVCon{u32_lo16(48831), LVCon{u32_lo16(12233), LVCon{u32_lo16(41331), LVCon{u32_lo16(16429),
  LVCon{u32_lo16(24516), LVCon{u32_lo16(20663), LVCon{u32_lo16(8985),  LVCon{u32_lo16(17745),
  LVCon{u32_lo16(1),     LVCon{Word.zero(16n),  LVCon{Word.zero(16n),  LVCon{Word.zero(16n),
  LVCon{Word.zero(16n),  LVCon{Word.zero(16n),  LVCon{Word.zero(16n),  LVCon{Word.zero(16n), LVNil{}}}}}}}}}}}}}}}}}

def r2_mod_n_lv16() -> LimbVec(16n):
  LVCon{u32_lo16(53568), LVCon{u32_lo16(26583), LVCon{u32_lo16(61972), LVCon{u32_lo16(35180),
  LVCon{u32_lo16(63608), LVCon{u32_lo16(3708),  LVCon{u32_lo16(38594), LVCon{u32_lo16(29716),
  LVCon{u32_lo16(1990),  LVCon{u32_lo16(23501), LVCon{u32_lo16(62948), LVCon{u32_lo16(59031),
  LVCon{u32_lo16(39877), LVCon{u32_lo16(33222), LVCon{u32_lo16(7381),  LVCon{u32_lo16(40295), LVNil{}}}}}}}}}}}}}}}}}

def lv16_one_eq() -> {lv16_to_scalar(one_lv16()) == Scalar.one256() : Scalar.Scalar256}: {==}
def lv16_r_mod_n_eq() -> {lv16_to_scalar(r_mod_n_lv16()) == Scalar.r_mod_n256() : Scalar.Scalar256}: {==}
def lv16_r2_mod_n_eq() -> {lv16_to_scalar(r2_mod_n_lv16()) == Scalar.r2_mod_n256() : Scalar.Scalar256}: {==}
def n_lsb_true() -> {word_lsb(255n, n_val256()) == True{} : Bool}: {==}

# Fast constant identities:
# (1) R == r_mod_n + n in Word(800n) (single 800-bit addition!)
def r_800_eq_rmodn_plus_n() ->
  {WP.word_shl_k(256n, 544n, WP.word_one(544n)) ==
    Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(r_mod_n_lv16())), WP.word_zext(256n, 544n, n_val256())) : Word(800n)}:
  {==}

def shl256_800_eq_rmodn_plus_n(+x: Word(800n)) ->
  {WP.word_shl_iter(256n, 800n, x) ==
    Word.add(800n,
      Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(r_mod_n_lv16())), x),
      Word.mul(800n, WP.word_zext(256n, 544n, n_val256()), x)) : Word(800n)}:
  +R800 = WP.word_shl_k(256n, 544n, WP.word_one(544n))
  +RM = WP.word_zext(256n, 544n, scalar16_val256(r_mod_n_lv16()))
  +N = WP.word_zext(256n, 544n, n_val256())
  Equal.trans(Word(800n),
    WP.word_shl_iter(256n, 800n, x),
    Word.mul(800n, R800, x),
    Word.add(800n, Word.mul(800n, RM, x), Word.mul(800n, N, x)),
    Equal.sym(Word(800n), Word.mul(800n, R800, x), WP.word_shl_iter(256n, 800n, x), word_mul_shl_k_one(256n, 543n, x)),
    Equal.trans(Word(800n), Word.mul(800n, R800, x), Word.mul(800n, Word.add(800n, RM, N), x),
      Word.add(800n, Word.mul(800n, RM, x), Word.mul(800n, N, x)),
      Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, x), R800, Word.add(800n, RM, N), r_800_eq_rmodn_plus_n()),
      WP.word_mul_distrib_l(800n, RM, N, x)))

# (2) R * r_mod_n == r2_mod_n + q_r2 * n in Word(416n), lifted cleanly to Word(800n)
def r_times_rmodn_416_eq() ->
  {WP.word_shl_k(256n, 160n, WP.word_zext(144n, 16n, pack_limbs(9n, r_mod_n_lv9()))) ==
    Word.add(416n, WP.word_zext(256n, 160n, scalar16_val256(r2_mod_n_lv16())),
      Word.mul.go(416n, 144n, pack_limbs(9n, q_r2_lv9()), WP.word_zext(256n, 160n, n_val256()), Word.zero(416n))) : Word(416n)}:
  {==}

def r_times_rmodn_416_nc() ->
  {WP.word_add_carry(416n, WP.word_zext(256n, 160n, scalar16_val256(r2_mod_n_lv16())),
    Word.mul.go(416n, 144n, pack_limbs(9n, q_r2_lv9()), WP.word_zext(256n, 160n, n_val256()), Word.zero(416n))) == False{} : Bool}:
  {==}

def r_times_rmodn_lhs_const() ->
  {WP.word_zext(416n, 384n, WP.word_shl_k(256n, 160n, WP.word_zext(144n, 16n, pack_limbs(9n, r_mod_n_lv9())))) ==
    WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, scalar16_val256(r_mod_n_lv16()))) : Word(800n)}:
  {==}

def r_times_rmodn_800_eq() ->
  {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(r_mod_n_lv16()))) ==
    Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(r2_mod_n_lv16())),
      Word.mul(800n, WP.word_zext(144n, 656n, pack_limbs(9n, q_r2_lv9())), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)}:
  +qr = pack_limbs(9n, q_r2_lv9())
  +rm9 = pack_limbs(9n, r_mod_n_lv9())
  +rm16 = scalar16_val256(r_mod_n_lv16())
  +r2 = scalar16_val256(r2_mod_n_lv16())
  +n256 = n_val256()
  +P416 = Word.mul.go(416n, 144n, qr, WP.word_zext(256n, 160n, n256), Word.zero(416n))
  +hz_raw = word_mul_go_zext_eq_safe(144n, 256n, 159n, 384n, qr, n256, {==})
  +hz = Equal.trans(Word(800n),
    Word.mul.go(800n, 144n, qr, WP.word_zext(256n, 544n, n256), Word.zero(800n)),
    Word.mul.go(800n, 144n, qr, WP.word_zext(416n, 384n, WP.word_zext(256n, 160n, n256)), Word.zero(800n)),
    WP.word_zext(416n, 384n, P416),
    Equal.cong(Word(800n), Word(800n), z => Word.mul.go(800n, 144n, qr, z, Word.zero(800n)),
      WP.word_zext(256n, 544n, n256), WP.word_zext(416n, 384n, WP.word_zext(256n, 160n, n256)),
      Equal.sym(Word(800n), WP.word_zext(416n, 384n, WP.word_zext(256n, 160n, n256)), WP.word_zext(256n, 544n, n256),
        word_zext_256_assoc(160n, 384n, n256))),
    hz_raw)
  +hlhs_const = r_times_rmodn_lhs_const()
  +hshl_eq = Equal.trans(Word(800n),
    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, rm16)),
    Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, rm16)),
    WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)),
    Equal.sym(Word(800n), Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, rm16)),
      WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, rm16)),
      word_mul_shl_k_one(256n, 543n, WP.word_zext(256n, 544n, rm16))),
    Equal.trans(Word(800n),
      Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, rm16)),
      Word.mul(800n, WP.word_zext(256n, 544n, rm16), WP.word_shl_k(256n, 544n, WP.word_one(544n))),
      WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)),
      WP.word_mul_comm(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, rm16)),
      Equal.trans(Word(800n),
        Word.mul(800n, WP.word_zext(256n, 544n, rm16), WP.word_shl_k(256n, 544n, WP.word_one(544n))),
        Word.mul.go(800n, 256n, rm16, WP.word_shl_k(256n, 544n, WP.word_one(544n)), Word.zero(800n)),
        WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)),
        WP.word_mul_go_zext_a(256n, 544n, 800n, rm16, WP.word_shl_k(256n, 544n, WP.word_one(544n))),
        Equal.trans(Word(800n),
          Word.mul.go(800n, 256n, rm16, WP.word_shl_k(256n, 544n, WP.word_one(544n)), Word.zero(800n)),
          WP.word_shl_k(256n, 544n, Word.mul.go(544n, 256n, rm16, WP.word_one(544n), Word.zero(544n))),
          WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)),
          WP.word_mul_go_shl_k(256n, 544n, 256n, rm16, WP.word_one(544n)),
          Equal.cong(Word(544n), Word(800n), z => WP.word_shl_k(256n, 544n, z),
            Word.mul.go(544n, 256n, rm16, WP.word_one(544n), Word.zero(544n)), WP.word_zext(256n, 288n, rm16),
            Equal.trans(Word(544n), Word.mul.go(544n, 256n, rm16, WP.word_one(544n), Word.zero(544n)),
              Word.mul(544n, WP.word_zext(256n, 288n, rm16), WP.word_one(544n)), WP.word_zext(256n, 288n, rm16),
              Equal.sym(Word(544n), Word.mul(544n, WP.word_zext(256n, 288n, rm16), WP.word_one(544n)),
                Word.mul.go(544n, 256n, rm16, WP.word_one(544n), Word.zero(544n)),
                WP.word_mul_go_zext_a(256n, 288n, 544n, rm16, WP.word_one(544n))),
              WP.word_mul_one_r(544n, WP.word_zext(256n, 288n, rm16))))))))
  +hlift = Equal.cong(Word(416n), Word(800n), z => WP.word_zext(416n, 384n, z),
    WP.word_shl_k(256n, 160n, WP.word_zext(144n, 16n, rm9)),
    Word.add(416n, WP.word_zext(256n, 160n, r2), P416), r_times_rmodn_416_eq())
  +hadd = Equal.sym(Word(800n),
    Word.add(800n, WP.word_zext(416n, 384n, WP.word_zext(256n, 160n, r2)), WP.word_zext(416n, 384n, P416)),
    WP.word_zext(416n, 384n, Word.add(416n, WP.word_zext(256n, 160n, r2), P416)),
    WP.word_add_zext_no_carry(416n, 384n, WP.word_zext(256n, 160n, r2), P416, r_times_rmodn_416_nc()))
  +hmul_eq = Equal.trans(Word(800n),
    WP.word_zext(416n, 384n, P416),
    Word.mul.go(800n, 144n, qr, WP.word_zext(256n, 544n, n256), Word.zero(800n)),
    Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256)),
    Equal.sym(Word(800n), Word.mul.go(800n, 144n, qr, WP.word_zext(256n, 544n, n256), Word.zero(800n)), WP.word_zext(416n, 384n, P416), hz),
    Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256)),
      Word.mul.go(800n, 144n, qr, WP.word_zext(256n, 544n, n256), Word.zero(800n)),
      WP.word_mul_go_zext_a(144n, 656n, 800n, qr, WP.word_zext(256n, 544n, n256))))
  Equal.trans(Word(800n),
    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, rm16)),
    WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)),
    Word.add(800n, WP.word_zext(256n, 544n, r2), Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256))),
    hshl_eq,
    Equal.trans(Word(800n),
      WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)),
      WP.word_zext(416n, 384n, WP.word_shl_k(256n, 160n, WP.word_zext(144n, 16n, rm9))),
      Word.add(800n, WP.word_zext(256n, 544n, r2), Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256))),
      Equal.sym(Word(800n), WP.word_zext(416n, 384n, WP.word_shl_k(256n, 160n, WP.word_zext(144n, 16n, rm9))),
        WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, rm16)), hlhs_const),
      Equal.trans(Word(800n),
        WP.word_zext(416n, 384n, WP.word_shl_k(256n, 160n, WP.word_zext(144n, 16n, rm9))),
        WP.word_zext(416n, 384n, Word.add(416n, WP.word_zext(256n, 160n, r2), P416)),
        Word.add(800n, WP.word_zext(256n, 544n, r2), Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256))),
        hlift,
        Equal.trans(Word(800n),
          WP.word_zext(416n, 384n, Word.add(416n, WP.word_zext(256n, 160n, r2), P416)),
          Word.add(800n, WP.word_zext(416n, 384n, WP.word_zext(256n, 160n, r2)), WP.word_zext(416n, 384n, P416)),
          Word.add(800n, WP.word_zext(256n, 544n, r2), Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256))),
          hadd,
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_zext(256n, 544n, r2), z),
            WP.word_zext(416n, 384n, P416), Word.mul(800n, WP.word_zext(144n, 656n, qr), WP.word_zext(256n, 544n, n256)), hmul_eq)))))

# --- Uniform Word(800n) Montgomery equation & safe Word(513n)/Word(528n) product helpers ---

def mont_q_c(+a: LimbVec(16n), +b: LimbVec(16n)) -> Word(528n):
  Bool.pick(Word(528n), WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, b))),
    WP.word_shl_k(256n, 272n, WP.word_one(272n)), Word.zero(528n))

def mont_q_c_513(+a: LimbVec(16n), +b: LimbVec(16n)) -> Word(513n):
  Bool.pick(Word(513n), WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, b))),
    WP.word_shl_k(256n, 257n, WP.word_one(257n)), Word.zero(513n))

def mont_q_c_eq_zext513.go(ge: Bool) ->
  {Bool.pick(Word(528n), ge, WP.word_shl_k(256n, 272n, WP.word_one(272n)), Word.zero(528n)) ==
    WP.word_zext(513n, 15n, Bool.pick(Word(513n), ge, WP.word_shl_k(256n, 257n, WP.word_one(257n)), Word.zero(513n))) : Word(528n)}:
  match ge:
    case True{}: {==}
    case False{}: {==}

def mont_q_c_term_800.go(ge: Bool) ->
  {WP.word_shl_iter(256n, 800n, Bool.pick(Word(800n), ge, WP.word_zext(288n, 512n, n_val288()), Word.zero(800n))) ==
    Word.mul(800n, WP.word_zext(528n, 272n, Bool.pick(Word(528n), ge, WP.word_shl_k(256n, 272n, WP.word_one(272n)), Word.zero(528n))),
      WP.word_zext(256n, 544n, n_val256())) : Word(800n)}:
  match ge:
    case True{}:
      Equal.sym(Word(800n),
        Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, n_val256())),
        WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256())),
        word_mul_shl_k_one(256n, 543n, WP.word_zext(256n, 544n, n_val256())))
    case False{}:
      Equal.trans(Word(800n),
        WP.word_shl_iter(256n, 800n, Word.zero(800n)), Word.zero(800n),
        Word.mul(800n, Word.zero(800n), WP.word_zext(256n, 544n, n_val256())),
        word_shl_iter_zero(256n, 800n),
        Equal.sym(Word(800n), Word.mul(800n, Word.zero(800n), WP.word_zext(256n, 544n, n_val256())),
          Word.zero(800n), WP.word_mul_zero_l(800n, WP.word_zext(256n, 544n, n_val256()))))

def scalar16_zext_288_800(+a: LimbVec(16n)) ->
  {WP.word_zext(288n, 512n, scalar16_val288(a)) == WP.word_zext(256n, 544n, scalar16_val256(a)) : Word(800n)}:
  Equal.trans(Word(800n),
    WP.word_zext(288n, 512n, scalar16_val288(a)),
    WP.word_zext(288n, 512n, WP.word_zext(256n, 32n, scalar16_val256(a))),
    WP.word_zext(256n, 544n, scalar16_val256(a)),
    Equal.cong(Word(288n), Word(800n), z => WP.word_zext(288n, 512n, z),
      scalar16_val288(a), WP.word_zext(256n, 32n, scalar16_val256(a)), scalar16_val288_eq_zext(a)),
    word_zext_lv16(32n, 512n, a))

def mont256s_800_eq.unpack(+a: LimbVec(16n), +b: LimbVec(16n), pf: MontLiftProof<512n, a, b>) ->
  {Word.add(800n,
     WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(mont_res_lv(a, b)))),
     Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
   Word.add(800n,
     Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))),
     Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(mont_m_limbs(a, b)))),
       WP.word_zext(256n, 544n, n_val256()))) : Word(800n)}:
  match pf:
    case MontLiftOk{_, _, _, _, _, +hmont}:
      +res = mont_res_lv(a, b)
      +ms = mont_m_limbs(a, b)
      +N = WP.word_zext(256n, 544n, n_val256())
      +ha8 = scalar16_zext_288_800(a)
      +hb8 = scalar16_zext_288_800(b)
      +hm8 = Equal.trans(Word(800n), WP.word_zext(288n, 512n, scalar16_val288(ms)),
        WP.word_zext(256n, 544n, scalar16_val256(ms)), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(ms))),
        scalar16_zext_288_800(ms),
        Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(ms))),
          WP.word_zext(256n, 544n, scalar16_val256(ms)), word_zext_256_assoc(272n, 272n, scalar16_val256(ms))))
      +hres8 = scalar16_zext_288_800(res)
      +hq8 = mont_q_c_term_800.go(WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, b))))
      +hlhs = Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(res))),
          Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(288n, 512n, scalar16_val288(res))),
          WP.word_shl_iter(256n, 800n, cond_sub_n_term_ext(512n, mont_pre_row(a, b)))),
        Word.add(800n,
          Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(a)), WP.word_zext(288n, 512n, scalar16_val288(b))),
          Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(res))),
            Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(288n, 512n, scalar16_val288(res))),
            Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(288n, 512n, scalar16_val288(res))),
            WP.word_shl_iter(256n, 800n, cond_sub_n_term_ext(512n, mont_pre_row(a, b)))),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N)),
            WP.word_zext(256n, 544n, scalar16_val256(res)), WP.word_zext(288n, 512n, scalar16_val288(res)),
            Equal.sym(Word(800n), WP.word_zext(288n, 512n, scalar16_val288(res)), WP.word_zext(256n, 544n, scalar16_val256(res)), hres8)),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(288n, 512n, scalar16_val288(res))), z),
            Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N),
            WP.word_shl_iter(256n, 800n, cond_sub_n_term_ext(512n, mont_pre_row(a, b))),
            Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, cond_sub_n_term_ext(512n, mont_pre_row(a, b))),
              Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N), hq8))),
        Equal.sym(Word(800n),
          Word.add(800n, Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(a)), WP.word_zext(288n, 512n, scalar16_val288(b))),
            Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(288n, 512n, scalar16_val288(res))),
            WP.word_shl_iter(256n, 800n, cond_sub_n_term_ext(512n, mont_pre_row(a, b)))), hmont))
      Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(res))),
          Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), N)),
        Word.add(800n, Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(a)), WP.word_zext(288n, 512n, scalar16_val288(b))),
          Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
        Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))),
          Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(ms))), N)),
        hlhs,
        Equal.trans(Word(800n),
          Word.add(800n, Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(a)), WP.word_zext(288n, 512n, scalar16_val288(b))),
            Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
          Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))),
            Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
          Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))),
            Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(ms))), N)),
          Equal.trans(Word(800n),
            Word.add(800n, Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(a)), WP.word_zext(288n, 512n, scalar16_val288(b))),
              Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
            Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(288n, 512n, scalar16_val288(b))),
              Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
            Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))),
              Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, z, WP.word_zext(288n, 512n, scalar16_val288(b))), Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
              WP.word_zext(288n, 512n, scalar16_val288(a)), WP.word_zext(256n, 544n, scalar16_val256(a)), ha8),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), z), Word.mul(800n, WP.word_zext(288n, 512n, scalar16_val288(ms)), N)),
              WP.word_zext(288n, 512n, scalar16_val288(b)), WP.word_zext(256n, 544n, scalar16_val256(b)), hb8)),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))), Word.mul(800n, z, N)),
            WP.word_zext(288n, 512n, scalar16_val288(ms)), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(ms))), hm8)))

def mont256s_800_eq(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Word.add(800n,
     WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(mont_res_lv(a, b)))),
     Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
   Word.add(800n,
     Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))),
     Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, scalar16_val256(mont_m_limbs(a, b)))),
       WP.word_zext(256n, 544n, n_val256()))) : Word(800n)}:
  mont256s_800_eq.unpack(a, b, mont256s_from_rows_lift_correct(512n, a, b, ha))

# Safe 256x256 -> Word(513n) -> Word(528n) -> Word(800n) product helper
def word_mul_256_256_513(+a: Word(256n), +b: Word(256n)) -> Word(513n):
  Word.mul.go(513n, 256n, a, WP.word_zext(256n, 257n, b), Word.zero(513n))

def word_zext_257_assoc(+m: Nat, +r: Nat, hi: Word(257n)) ->
  {WP.word_zext(Nat.add(257n, m), r, WP.word_zext(257n, m, hi)) ==
    WP.word_zext(257n, Nat.add(m, r), hi) : Word(Nat.add(257n, Nat.add(m, r)))}:
  match hi:
    case WCon{b0, t}:
      Equal.cong(Word(Nat.add(256n, Nat.add(m, r))), Word(1n+Nat.add(256n, Nat.add(m, r))), z => WCon{b0, z},
        WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, t)),
        WP.word_zext(256n, Nat.add(m, r), t), word_zext_256_assoc(m, r, t))

def word_zext_513_assoc(+m: Nat, +r: Nat, +x: Word(513n)) ->
  {WP.word_zext(Nat.add(513n, m), r, WP.word_zext(513n, m, x)) ==
    WP.word_zext(513n, Nat.add(m, r), x) : Word(Nat.add(513n, Nat.add(m, r)))}:
  +lo = WP.word_lo(256n, 257n, x)
  +hi = WP.word_hi(256n, 257n, x)
  +hcat = WP.word_cat_lo_hi(256n, 257n, x)
  +hhi_assoc = word_zext_257_assoc(m, r, hi)
  +hinner = Equal.trans(Word(Nat.add(513n, Nat.add(m, r))),
    WP.word_zext(Nat.add(513n, m), r, WP.word_zext(513n, m, WP.word_cat(256n, 257n, lo, hi))),
    WP.word_zext(Nat.add(513n, m), r, WP.word_cat(256n, Nat.add(257n, m), lo, WP.word_zext(257n, m, hi))),
    WP.word_zext(513n, Nat.add(m, r), WP.word_cat(256n, 257n, lo, hi)),
    Equal.cong(Word(Nat.add(513n, m)), Word(Nat.add(513n, Nat.add(m, r))), z => WP.word_zext(Nat.add(513n, m), r, z),
      WP.word_zext(513n, m, WP.word_cat(256n, 257n, lo, hi)),
      WP.word_cat(256n, Nat.add(257n, m), lo, WP.word_zext(257n, m, hi)), word_zext_cat256(257n, m, lo, hi)),
    Equal.trans(Word(Nat.add(513n, Nat.add(m, r))),
      WP.word_zext(Nat.add(513n, m), r, WP.word_cat(256n, Nat.add(257n, m), lo, WP.word_zext(257n, m, hi))),
      WP.word_cat(256n, Nat.add(257n, Nat.add(m, r)), lo, WP.word_zext(Nat.add(257n, m), r, WP.word_zext(257n, m, hi))),
      WP.word_zext(513n, Nat.add(m, r), WP.word_cat(256n, 257n, lo, hi)),
      word_zext_cat256(Nat.add(257n, m), r, lo, WP.word_zext(257n, m, hi)),
      Equal.trans(Word(Nat.add(513n, Nat.add(m, r))),
        WP.word_cat(256n, Nat.add(257n, Nat.add(m, r)), lo, WP.word_zext(Nat.add(257n, m), r, WP.word_zext(257n, m, hi))),
        WP.word_cat(256n, Nat.add(257n, Nat.add(m, r)), lo, WP.word_zext(257n, Nat.add(m, r), hi)),
        WP.word_zext(513n, Nat.add(m, r), WP.word_cat(256n, 257n, lo, hi)),
        Equal.cong(Word(Nat.add(257n, Nat.add(m, r))), Word(Nat.add(513n, Nat.add(m, r))), z => WP.word_cat(256n, Nat.add(257n, Nat.add(m, r)), lo, z),
          WP.word_zext(Nat.add(257n, m), r, WP.word_zext(257n, m, hi)), WP.word_zext(257n, Nat.add(m, r), hi), hhi_assoc),
        Equal.sym(Word(Nat.add(513n, Nat.add(m, r))),
          WP.word_zext(513n, Nat.add(m, r), WP.word_cat(256n, 257n, lo, hi)),
          WP.word_cat(256n, Nat.add(257n, Nat.add(m, r)), lo, WP.word_zext(257n, Nat.add(m, r), hi)),
          word_zext_cat256(257n, Nat.add(m, r), lo, hi)))))
  Equal.trans(Word(Nat.add(513n, Nat.add(m, r))),
    WP.word_zext(Nat.add(513n, m), r, WP.word_zext(513n, m, x)),
    WP.word_zext(Nat.add(513n, m), r, WP.word_zext(513n, m, WP.word_cat(256n, 257n, lo, hi))),
    WP.word_zext(513n, Nat.add(m, r), x),
    Equal.cong(Word(513n), Word(Nat.add(513n, Nat.add(m, r))), z => WP.word_zext(Nat.add(513n, m), r, WP.word_zext(513n, m, z)),
      x, WP.word_cat(256n, 257n, lo, hi), Equal.sym(Word(513n), WP.word_cat(256n, 257n, lo, hi), x, hcat)),
    Equal.trans(Word(Nat.add(513n, Nat.add(m, r))),
      WP.word_zext(Nat.add(513n, m), r, WP.word_zext(513n, m, WP.word_cat(256n, 257n, lo, hi))),
      WP.word_zext(513n, Nat.add(m, r), WP.word_cat(256n, 257n, lo, hi)),
      WP.word_zext(513n, Nat.add(m, r), x), hinner,
      Equal.cong(Word(513n), Word(Nat.add(513n, Nat.add(m, r))), z => WP.word_zext(513n, Nat.add(m, r), z),
        WP.word_cat(256n, 257n, lo, hi), x, hcat)))

def word_mul_256_256_zext_528(+a: Word(256n), +b: Word(256n)) ->
  {Word.mul(800n, WP.word_zext(256n, 544n, a), WP.word_zext(256n, 544n, b)) ==
    WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, word_mul_256_256_513(a, b))) : Word(800n)}:
  +hz = word_mul_go_zext_eq_safe(256n, 256n, 256n, 287n, a, b, {==})
  +p = word_mul_256_256_513(a, b)
  Equal.trans(Word(800n),
    Word.mul(800n, WP.word_zext(256n, 544n, a), WP.word_zext(256n, 544n, b)),
    Word.mul.go(800n, 256n, a, WP.word_zext(256n, 544n, b), Word.zero(800n)),
    WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, p)),
    WP.word_mul_go_zext_a(256n, 544n, 800n, a, WP.word_zext(256n, 544n, b)),
    Equal.trans(Word(800n),
      Word.mul.go(800n, 256n, a, WP.word_zext(256n, 544n, b), Word.zero(800n)),
      Word.mul.go(800n, 256n, a, WP.word_zext(513n, 287n, WP.word_zext(256n, 257n, b)), Word.zero(800n)),
      WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, p)),
      Equal.cong(Word(800n), Word(800n), z => Word.mul.go(800n, 256n, a, z, Word.zero(800n)),
        WP.word_zext(256n, 544n, b), WP.word_zext(513n, 287n, WP.word_zext(256n, 257n, b)),
        Equal.sym(Word(800n), WP.word_zext(513n, 287n, WP.word_zext(256n, 257n, b)), WP.word_zext(256n, 544n, b),
          word_zext_256_assoc(257n, 287n, b))),
      Equal.trans(Word(800n),
        Word.mul.go(800n, 256n, a, WP.word_zext(513n, 287n, WP.word_zext(256n, 257n, b)), Word.zero(800n)),
        WP.word_zext(513n, 287n, p),
        WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, p)),
        hz,
        Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, p)), WP.word_zext(513n, 287n, p),
          word_zext_513_assoc(15n, 272n, p)))))


# --- Stage 5C-2b: Right-shift top-zero projection, safe 513-bit addition, ordering, and final theorems ---

def pack_limbs_inj(k: Nat, v1: LimbVec(k), v2: LimbVec(k),
  +heq: {pack_limbs(k, v1) == pack_limbs(k, v2) : Word(mul16(k))}) -> {v1 == v2 : LimbVec(k)}:
  match k:
    case 0n:
      match v1 v2:
        case LVNil{} LVNil{}: {==}
    case 1n++p:
      match v1 v2:
        case LVCon{+d1, +t1} LVCon{+d2, +t2}:
          +hd = Equal.trans(Word(16n), d1,
            WP.word_lo(16n, mul16(p), WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1))), d2,
            Equal.sym(Word(16n), WP.word_lo(16n, mul16(p), WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1))), d1,
              WP.word_lo_cat(16n, mul16(p), d1, pack_limbs(p, t1))),
            Equal.trans(Word(16n),
              WP.word_lo(16n, mul16(p), WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1))),
              WP.word_lo(16n, mul16(p), WP.word_cat(16n, mul16(p), d2, pack_limbs(p, t2))), d2,
              Equal.cong(Word(Nat.add(16n, mul16(p))), Word(16n), z => WP.word_lo(16n, mul16(p), z),
                WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1)), WP.word_cat(16n, mul16(p), d2, pack_limbs(p, t2)), heq),
              WP.word_lo_cat(16n, mul16(p), d2, pack_limbs(p, t2))))
          +ht_pk = Equal.trans(Word(mul16(p)), pack_limbs(p, t1),
            WP.word_hi(16n, mul16(p), WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1))), pack_limbs(p, t2),
            Equal.sym(Word(mul16(p)), WP.word_hi(16n, mul16(p), WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1))), pack_limbs(p, t1),
              WP.word_hi_cat(16n, mul16(p), d1, pack_limbs(p, t1))),
            Equal.trans(Word(mul16(p)),
              WP.word_hi(16n, mul16(p), WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1))),
              WP.word_hi(16n, mul16(p), WP.word_cat(16n, mul16(p), d2, pack_limbs(p, t2))), pack_limbs(p, t2),
              Equal.cong(Word(Nat.add(16n, mul16(p))), Word(mul16(p)), z => WP.word_hi(16n, mul16(p), z),
                WP.word_cat(16n, mul16(p), d1, pack_limbs(p, t1)), WP.word_cat(16n, mul16(p), d2, pack_limbs(p, t2)), heq),
              WP.word_hi_cat(16n, mul16(p), d2, pack_limbs(p, t2))))
          +ht = pack_limbs_inj(p, t1, t2, ht_pk)
          Equal.trans(LimbVec(1n+p), LVCon{d1, t1}, LVCon{d2, t1}, LVCon{d2, t2},
            Equal.cong(Word(16n), LimbVec(1n+p), z => LVCon{z, t1}, d1, d2, hd),
            Equal.cong(LimbVec(p), LimbVec(1n+p), z => LVCon{d2, z}, t1, t2, ht))

def q_r2_lv16() -> LimbVec(16n):
  LVCon{u32_lo16(48832), LVCon{u32_lo16(12233), LVCon{u32_lo16(41331), LVCon{u32_lo16(16429),
  LVCon{u32_lo16(24516), LVCon{u32_lo16(20663), LVCon{u32_lo16(8985),  LVCon{u32_lo16(17745),
  LVCon{u32_lo16(1),     LVCon{Word.zero(16n),  LVCon{Word.zero(16n),  LVCon{Word.zero(16n),
  LVCon{Word.zero(16n),  LVCon{Word.zero(16n),  LVCon{Word.zero(16n),  LVCon{Word.zero(16n), LVNil{}}}}}}}}}}}}}}}}}

def q_r2_zext_eq() ->
  {WP.word_zext(144n, 656n, pack_limbs(9n, q_r2_lv9())) ==
    WP.word_zext(256n, 544n, scalar16_val256(q_r2_lv16())) : Word(800n)}:
  {==}

def word_zext_512_assoc(+m: Nat, +r: Nat, +x: Word(512n)) ->
  {WP.word_zext(Nat.add(512n, m), r, WP.word_zext(512n, m, x)) ==
    WP.word_zext(512n, Nat.add(m, r), x) : Word(Nat.add(512n, Nat.add(m, r)))}:
  +lo = WP.word_lo(256n, 256n, x)
  +hi = WP.word_hi(256n, 256n, x)
  +hcat = WP.word_cat_lo_hi(256n, 256n, x)
  +hinner = Equal.trans(Word(Nat.add(512n, Nat.add(m, r))),
    WP.word_zext(Nat.add(512n, m), r, WP.word_zext(512n, m, WP.word_cat(256n, 256n, lo, hi))),
    WP.word_zext(Nat.add(512n, m), r, WP.word_cat(256n, Nat.add(256n, m), lo, WP.word_zext(256n, m, hi))),
    WP.word_zext(512n, Nat.add(m, r), WP.word_cat(256n, 256n, lo, hi)),
    Equal.cong(Word(Nat.add(512n, m)), Word(Nat.add(512n, Nat.add(m, r))), z => WP.word_zext(Nat.add(512n, m), r, z),
      WP.word_zext(512n, m, WP.word_cat(256n, 256n, lo, hi)),
      WP.word_cat(256n, Nat.add(256n, m), lo, WP.word_zext(256n, m, hi)), word_zext_cat256(256n, m, lo, hi)),
    Equal.trans(Word(Nat.add(512n, Nat.add(m, r))),
      WP.word_zext(Nat.add(512n, m), r, WP.word_cat(256n, Nat.add(256n, m), lo, WP.word_zext(256n, m, hi))),
      WP.word_cat(256n, Nat.add(256n, Nat.add(m, r)), lo, WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, hi))),
      WP.word_zext(512n, Nat.add(m, r), WP.word_cat(256n, 256n, lo, hi)),
      word_zext_cat256(Nat.add(256n, m), r, lo, WP.word_zext(256n, m, hi)),
      Equal.trans(Word(Nat.add(512n, Nat.add(m, r))),
        WP.word_cat(256n, Nat.add(256n, Nat.add(m, r)), lo, WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, hi))),
        WP.word_cat(256n, Nat.add(256n, Nat.add(m, r)), lo, WP.word_zext(256n, Nat.add(m, r), hi)),
        WP.word_zext(512n, Nat.add(m, r), WP.word_cat(256n, 256n, lo, hi)),
        Equal.cong(Word(Nat.add(256n, Nat.add(m, r))), Word(Nat.add(512n, Nat.add(m, r))), z => WP.word_cat(256n, Nat.add(256n, Nat.add(m, r)), lo, z),
          WP.word_zext(Nat.add(256n, m), r, WP.word_zext(256n, m, hi)), WP.word_zext(256n, Nat.add(m, r), hi), word_zext_256_assoc(m, r, hi)),
        Equal.sym(Word(Nat.add(512n, Nat.add(m, r))),
          WP.word_zext(512n, Nat.add(m, r), WP.word_cat(256n, 256n, lo, hi)),
          WP.word_cat(256n, Nat.add(256n, Nat.add(m, r)), lo, WP.word_zext(256n, Nat.add(m, r), hi)),
          word_zext_cat256(256n, Nat.add(m, r), lo, hi)))))
  Equal.trans(Word(Nat.add(512n, Nat.add(m, r))),
    WP.word_zext(Nat.add(512n, m), r, WP.word_zext(512n, m, x)),
    WP.word_zext(Nat.add(512n, m), r, WP.word_zext(512n, m, WP.word_cat(256n, 256n, lo, hi))),
    WP.word_zext(512n, Nat.add(m, r), x),
    Equal.cong(Word(512n), Word(Nat.add(512n, Nat.add(m, r))), z => WP.word_zext(Nat.add(512n, m), r, WP.word_zext(512n, m, z)),
      x, WP.word_cat(256n, 256n, lo, hi), Equal.sym(Word(512n), WP.word_cat(256n, 256n, lo, hi), x, hcat)),
    Equal.trans(Word(Nat.add(512n, Nat.add(m, r))),
      WP.word_zext(Nat.add(512n, m), r, WP.word_zext(512n, m, WP.word_cat(256n, 256n, lo, hi))),
      WP.word_zext(512n, Nat.add(m, r), WP.word_cat(256n, 256n, lo, hi)),
      WP.word_zext(512n, Nat.add(m, r), x), hinner,
      Equal.cong(Word(512n), Word(Nat.add(512n, Nat.add(m, r))), z => WP.word_zext(512n, Nat.add(m, r), z),
        WP.word_cat(256n, 256n, lo, hi), x, hcat)))

def word_cat_assoc_256(+b: Nat, +c: Nat, +x: Word(256n), +y: Word(b), +z: Word(c)) ->
  {WP.word_cat(Nat.add(256n, b), c, WP.word_cat(256n, b, x, y), z) ==
    WP.word_cat(256n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)) : Word(Nat.add(256n, Nat.add(b, c)))}:
  +d = WP.word_lo(128n, 128n, x)
  +r = WP.word_hi(128n, 128n, x)
  +hx = WP.word_cat_lo_hi(128n, 128n, x)
  +w = Nat.add(256n, Nat.add(b, c))
  +s1 = Equal.cong(Word(256n), Word(w), u => WP.word_cat(Nat.add(256n, b), c, WP.word_cat(256n, b, u, y), z), x, WP.word_cat(128n, 128n, d, r), Equal.sym(Word(256n), WP.word_cat(128n, 128n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(256n, b)), Word(w), u => WP.word_cat(Nat.add(256n, b), c, u, z), WP.word_cat(256n, b, WP.word_cat(128n, 128n, d, r), y), WP.word_cat(128n, Nat.add(128n, b), d, WP.word_cat(128n, b, r, y)), word_cat_assoc_128(128n, b, d, r, y))
  +s3 = word_cat_assoc_128(Nat.add(128n, b), c, d, WP.word_cat(128n, b, r, y), z)
  +s4 = Equal.cong(Word(Nat.add(128n, Nat.add(b, c))), Word(w), u => WP.word_cat(128n, Nat.add(128n, Nat.add(b, c)), d, u),
    WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, r, y), z), WP.word_cat(128n, Nat.add(b, c), r, WP.word_cat(b, c, y, z)), word_cat_assoc_128(b, c, r, y, z))
  +s5 = Equal.sym(Word(w), WP.word_cat(256n, Nat.add(b, c), WP.word_cat(128n, 128n, d, r), WP.word_cat(b, c, y, z)),
    WP.word_cat(128n, Nat.add(128n, Nat.add(b, c)), d, WP.word_cat(128n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), word_cat_assoc_128(128n, Nat.add(b, c), d, r, WP.word_cat(b, c, y, z)))
  +s6 = Equal.cong(Word(256n), Word(w), u => WP.word_cat(256n, Nat.add(b, c), u, WP.word_cat(b, c, y, z)), WP.word_cat(128n, 128n, d, r), x, hx)
  Equal.trans(Word(w), WP.word_cat(Nat.add(256n, b), c, WP.word_cat(256n, b, x, y), z), WP.word_cat(Nat.add(256n, b), c, WP.word_cat(256n, b, WP.word_cat(128n, 128n, d, r), y), z), WP.word_cat(256n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s1,
    Equal.trans(Word(w), WP.word_cat(Nat.add(256n, b), c, WP.word_cat(256n, b, WP.word_cat(128n, 128n, d, r), y), z), WP.word_cat(Nat.add(256n, b), c, WP.word_cat(128n, Nat.add(128n, b), d, WP.word_cat(128n, b, r, y)), z), WP.word_cat(256n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s2,
      Equal.trans(Word(w), WP.word_cat(Nat.add(256n, b), c, WP.word_cat(128n, Nat.add(128n, b), d, WP.word_cat(128n, b, r, y)), z), WP.word_cat(128n, Nat.add(128n, Nat.add(b, c)), d, WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, r, y), z)), WP.word_cat(256n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s3,
        Equal.trans(Word(w), WP.word_cat(128n, Nat.add(128n, Nat.add(b, c)), d, WP.word_cat(Nat.add(128n, b), c, WP.word_cat(128n, b, r, y), z)), WP.word_cat(128n, Nat.add(128n, Nat.add(b, c)), d, WP.word_cat(128n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(256n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s4,
          Equal.trans(Word(w), WP.word_cat(128n, Nat.add(128n, Nat.add(b, c)), d, WP.word_cat(128n, Nat.add(b, c), r, WP.word_cat(b, c, y, z))), WP.word_cat(256n, Nat.add(b, c), WP.word_cat(128n, 128n, d, r), WP.word_cat(b, c, y, z)), WP.word_cat(256n, Nat.add(b, c), x, WP.word_cat(b, c, y, z)), s5, s6)))))

def word_snoc_cat_16(+m: Nat, x: Word(16n), +y: Word(m), +bit: Bool) ->
  {word_snoc(Nat.add(16n, m), WP.word_cat(16n, m, x, y), bit) ==
    WP.word_cat(16n, 1n+m, x, word_snoc(m, y, bit)) : Word(1n+Nat.add(16n, m))}:
  match x:
    case WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7,
         WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def word_snoc_cat_32(+m: Nat, +x: Word(32n), +y: Word(m), +bit: Bool) ->
  {word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, x, y), bit) ==
    WP.word_cat(32n, 1n+m, x, word_snoc(m, y, bit)) : Word(1n+Nat.add(32n, m))}:
  +d = WP.word_lo(16n, 16n, x)
  +r = WP.word_hi(16n, 16n, x)
  +hx = WP.word_cat_lo_hi(16n, 16n, x)
  +w = Nat.add(33n, m)
  +s1 = Equal.cong(Word(32n), Word(w), u => word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, u, y), bit), x, WP.word_cat(16n, 16n, d, r), Equal.sym(Word(32n), WP.word_cat(16n, 16n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(32n, m)), Word(w), u => word_snoc(Nat.add(32n, m), u, bit), WP.word_cat(32n, m, WP.word_cat(16n, 16n, d, r), y), WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, r, y)), word_cat_assoc_16(16n, m, d, r, y))
  +s3 = Equal.trans(Word(w), word_snoc(Nat.add(32n, m), WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, r, y)), bit),
    WP.word_cat(16n, 1n+Nat.add(16n, m), d, word_snoc(Nat.add(16n, m), WP.word_cat(16n, m, r, y), bit)),
    WP.word_cat(16n, 1n+Nat.add(16n, m), d, WP.word_cat(16n, 1n+m, r, word_snoc(m, y, bit))),
    word_snoc_cat_16(Nat.add(16n, m), d, WP.word_cat(16n, m, r, y), bit),
    Equal.cong(Word(1n+Nat.add(16n, m)), Word(w), u => WP.word_cat(16n, 1n+Nat.add(16n, m), d, u),
      word_snoc(Nat.add(16n, m), WP.word_cat(16n, m, r, y), bit), WP.word_cat(16n, 1n+m, r, word_snoc(m, y, bit)), word_snoc_cat_16(m, r, y, bit)))
  +s4 = Equal.sym(Word(w), WP.word_cat(32n, 1n+m, WP.word_cat(16n, 16n, d, r), word_snoc(m, y, bit)),
    WP.word_cat(16n, 1n+Nat.add(16n, m), d, WP.word_cat(16n, 1n+m, r, word_snoc(m, y, bit))), word_cat_assoc_16(16n, 1n+m, d, r, word_snoc(m, y, bit)))
  +s5 = Equal.cong(Word(32n), Word(w), u => WP.word_cat(32n, 1n+m, u, word_snoc(m, y, bit)), WP.word_cat(16n, 16n, d, r), x, hx)
  Equal.trans(Word(w), word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, x, y), bit), word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, WP.word_cat(16n, 16n, d, r), y), bit), WP.word_cat(32n, 1n+m, x, word_snoc(m, y, bit)), s1,
    Equal.trans(Word(w), word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, WP.word_cat(16n, 16n, d, r), y), bit), word_snoc(Nat.add(32n, m), WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, r, y)), bit), WP.word_cat(32n, 1n+m, x, word_snoc(m, y, bit)), s2,
      Equal.trans(Word(w), word_snoc(Nat.add(32n, m), WP.word_cat(16n, Nat.add(16n, m), d, WP.word_cat(16n, m, r, y)), bit), WP.word_cat(16n, 1n+Nat.add(16n, m), d, WP.word_cat(16n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(32n, 1n+m, x, word_snoc(m, y, bit)), s3,
        Equal.trans(Word(w), WP.word_cat(16n, 1n+Nat.add(16n, m), d, WP.word_cat(16n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(32n, 1n+m, WP.word_cat(16n, 16n, d, r), word_snoc(m, y, bit)), WP.word_cat(32n, 1n+m, x, word_snoc(m, y, bit)), s4, s5))))

def word_snoc_cat_64(+m: Nat, +x: Word(64n), +y: Word(m), +bit: Bool) ->
  {word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, x, y), bit) ==
    WP.word_cat(64n, 1n+m, x, word_snoc(m, y, bit)) : Word(1n+Nat.add(64n, m))}:
  +d = WP.word_lo(32n, 32n, x)
  +r = WP.word_hi(32n, 32n, x)
  +hx = WP.word_cat_lo_hi(32n, 32n, x)
  +w = Nat.add(65n, m)
  +s1 = Equal.cong(Word(64n), Word(w), u => word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, u, y), bit), x, WP.word_cat(32n, 32n, d, r), Equal.sym(Word(64n), WP.word_cat(32n, 32n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(64n, m)), Word(w), u => word_snoc(Nat.add(64n, m), u, bit), WP.word_cat(64n, m, WP.word_cat(32n, 32n, d, r), y), WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, r, y)), word_cat_assoc_32(32n, m, d, r, y))
  +s3 = Equal.trans(Word(w), word_snoc(Nat.add(64n, m), WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, r, y)), bit),
    WP.word_cat(32n, 1n+Nat.add(32n, m), d, word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, r, y), bit)),
    WP.word_cat(32n, 1n+Nat.add(32n, m), d, WP.word_cat(32n, 1n+m, r, word_snoc(m, y, bit))),
    word_snoc_cat_32(Nat.add(32n, m), d, WP.word_cat(32n, m, r, y), bit),
    Equal.cong(Word(1n+Nat.add(32n, m)), Word(w), u => WP.word_cat(32n, 1n+Nat.add(32n, m), d, u),
      word_snoc(Nat.add(32n, m), WP.word_cat(32n, m, r, y), bit), WP.word_cat(32n, 1n+m, r, word_snoc(m, y, bit)), word_snoc_cat_32(m, r, y, bit)))
  +s4 = Equal.sym(Word(w), WP.word_cat(64n, 1n+m, WP.word_cat(32n, 32n, d, r), word_snoc(m, y, bit)),
    WP.word_cat(32n, 1n+Nat.add(32n, m), d, WP.word_cat(32n, 1n+m, r, word_snoc(m, y, bit))), word_cat_assoc_32(32n, 1n+m, d, r, word_snoc(m, y, bit)))
  +s5 = Equal.cong(Word(64n), Word(w), u => WP.word_cat(64n, 1n+m, u, word_snoc(m, y, bit)), WP.word_cat(32n, 32n, d, r), x, hx)
  Equal.trans(Word(w), word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, x, y), bit), word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, WP.word_cat(32n, 32n, d, r), y), bit), WP.word_cat(64n, 1n+m, x, word_snoc(m, y, bit)), s1,
    Equal.trans(Word(w), word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, WP.word_cat(32n, 32n, d, r), y), bit), word_snoc(Nat.add(64n, m), WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, r, y)), bit), WP.word_cat(64n, 1n+m, x, word_snoc(m, y, bit)), s2,
      Equal.trans(Word(w), word_snoc(Nat.add(64n, m), WP.word_cat(32n, Nat.add(32n, m), d, WP.word_cat(32n, m, r, y)), bit), WP.word_cat(32n, 1n+Nat.add(32n, m), d, WP.word_cat(32n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(64n, 1n+m, x, word_snoc(m, y, bit)), s3,
        Equal.trans(Word(w), WP.word_cat(32n, 1n+Nat.add(32n, m), d, WP.word_cat(32n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(64n, 1n+m, WP.word_cat(32n, 32n, d, r), word_snoc(m, y, bit)), WP.word_cat(64n, 1n+m, x, word_snoc(m, y, bit)), s4, s5))))

def word_snoc_cat_128(+m: Nat, +x: Word(128n), +y: Word(m), +bit: Bool) ->
  {word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, x, y), bit) ==
    WP.word_cat(128n, 1n+m, x, word_snoc(m, y, bit)) : Word(1n+Nat.add(128n, m))}:
  +d = WP.word_lo(64n, 64n, x)
  +r = WP.word_hi(64n, 64n, x)
  +hx = WP.word_cat_lo_hi(64n, 64n, x)
  +w = Nat.add(129n, m)
  +s1 = Equal.cong(Word(128n), Word(w), u => word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, u, y), bit), x, WP.word_cat(64n, 64n, d, r), Equal.sym(Word(128n), WP.word_cat(64n, 64n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(128n, m)), Word(w), u => word_snoc(Nat.add(128n, m), u, bit), WP.word_cat(128n, m, WP.word_cat(64n, 64n, d, r), y), WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, r, y)), word_cat_assoc_64(64n, m, d, r, y))
  +s3 = Equal.trans(Word(w), word_snoc(Nat.add(128n, m), WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, r, y)), bit),
    WP.word_cat(64n, 1n+Nat.add(64n, m), d, word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, r, y), bit)),
    WP.word_cat(64n, 1n+Nat.add(64n, m), d, WP.word_cat(64n, 1n+m, r, word_snoc(m, y, bit))),
    word_snoc_cat_64(Nat.add(64n, m), d, WP.word_cat(64n, m, r, y), bit),
    Equal.cong(Word(1n+Nat.add(64n, m)), Word(w), u => WP.word_cat(64n, 1n+Nat.add(64n, m), d, u),
      word_snoc(Nat.add(64n, m), WP.word_cat(64n, m, r, y), bit), WP.word_cat(64n, 1n+m, r, word_snoc(m, y, bit)), word_snoc_cat_64(m, r, y, bit)))
  +s4 = Equal.sym(Word(w), WP.word_cat(128n, 1n+m, WP.word_cat(64n, 64n, d, r), word_snoc(m, y, bit)),
    WP.word_cat(64n, 1n+Nat.add(64n, m), d, WP.word_cat(64n, 1n+m, r, word_snoc(m, y, bit))), word_cat_assoc_64(64n, 1n+m, d, r, word_snoc(m, y, bit)))
  +s5 = Equal.cong(Word(128n), Word(w), u => WP.word_cat(128n, 1n+m, u, word_snoc(m, y, bit)), WP.word_cat(64n, 64n, d, r), x, hx)
  Equal.trans(Word(w), word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, x, y), bit), word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, WP.word_cat(64n, 64n, d, r), y), bit), WP.word_cat(128n, 1n+m, x, word_snoc(m, y, bit)), s1,
    Equal.trans(Word(w), word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, WP.word_cat(64n, 64n, d, r), y), bit), word_snoc(Nat.add(128n, m), WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, r, y)), bit), WP.word_cat(128n, 1n+m, x, word_snoc(m, y, bit)), s2,
      Equal.trans(Word(w), word_snoc(Nat.add(128n, m), WP.word_cat(64n, Nat.add(64n, m), d, WP.word_cat(64n, m, r, y)), bit), WP.word_cat(64n, 1n+Nat.add(64n, m), d, WP.word_cat(64n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(128n, 1n+m, x, word_snoc(m, y, bit)), s3,
        Equal.trans(Word(w), WP.word_cat(64n, 1n+Nat.add(64n, m), d, WP.word_cat(64n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(128n, 1n+m, WP.word_cat(64n, 64n, d, r), word_snoc(m, y, bit)), WP.word_cat(128n, 1n+m, x, word_snoc(m, y, bit)), s4, s5))))

def word_snoc_cat_256(+m: Nat, +x: Word(256n), +y: Word(m), +bit: Bool) ->
  {word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, x, y), bit) ==
    WP.word_cat(256n, 1n+m, x, word_snoc(m, y, bit)) : Word(1n+Nat.add(256n, m))}:
  +d = WP.word_lo(128n, 128n, x)
  +r = WP.word_hi(128n, 128n, x)
  +hx = WP.word_cat_lo_hi(128n, 128n, x)
  +w = Nat.add(257n, m)
  +s1 = Equal.cong(Word(256n), Word(w), u => word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, u, y), bit), x, WP.word_cat(128n, 128n, d, r), Equal.sym(Word(256n), WP.word_cat(128n, 128n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(256n, m)), Word(w), u => word_snoc(Nat.add(256n, m), u, bit), WP.word_cat(256n, m, WP.word_cat(128n, 128n, d, r), y), WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, r, y)), word_cat_assoc_128(128n, m, d, r, y))
  +s3 = Equal.trans(Word(w), word_snoc(Nat.add(256n, m), WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, r, y)), bit),
    WP.word_cat(128n, 1n+Nat.add(128n, m), d, word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, r, y), bit)),
    WP.word_cat(128n, 1n+Nat.add(128n, m), d, WP.word_cat(128n, 1n+m, r, word_snoc(m, y, bit))),
    word_snoc_cat_128(Nat.add(128n, m), d, WP.word_cat(128n, m, r, y), bit),
    Equal.cong(Word(1n+Nat.add(128n, m)), Word(w), u => WP.word_cat(128n, 1n+Nat.add(128n, m), d, u),
      word_snoc(Nat.add(128n, m), WP.word_cat(128n, m, r, y), bit), WP.word_cat(128n, 1n+m, r, word_snoc(m, y, bit)), word_snoc_cat_128(m, r, y, bit)))
  +s4 = Equal.sym(Word(w), WP.word_cat(256n, 1n+m, WP.word_cat(128n, 128n, d, r), word_snoc(m, y, bit)),
    WP.word_cat(128n, 1n+Nat.add(128n, m), d, WP.word_cat(128n, 1n+m, r, word_snoc(m, y, bit))), word_cat_assoc_128(128n, 1n+m, d, r, word_snoc(m, y, bit)))
  +s5 = Equal.cong(Word(256n), Word(w), u => WP.word_cat(256n, 1n+m, u, word_snoc(m, y, bit)), WP.word_cat(128n, 128n, d, r), x, hx)
  Equal.trans(Word(w), word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, x, y), bit), word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, WP.word_cat(128n, 128n, d, r), y), bit), WP.word_cat(256n, 1n+m, x, word_snoc(m, y, bit)), s1,
    Equal.trans(Word(w), word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, WP.word_cat(128n, 128n, d, r), y), bit), word_snoc(Nat.add(256n, m), WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, r, y)), bit), WP.word_cat(256n, 1n+m, x, word_snoc(m, y, bit)), s2,
      Equal.trans(Word(w), word_snoc(Nat.add(256n, m), WP.word_cat(128n, Nat.add(128n, m), d, WP.word_cat(128n, m, r, y)), bit), WP.word_cat(128n, 1n+Nat.add(128n, m), d, WP.word_cat(128n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(256n, 1n+m, x, word_snoc(m, y, bit)), s3,
        Equal.trans(Word(w), WP.word_cat(128n, 1n+Nat.add(128n, m), d, WP.word_cat(128n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(256n, 1n+m, WP.word_cat(128n, 128n, d, r), word_snoc(m, y, bit)), WP.word_cat(256n, 1n+m, x, word_snoc(m, y, bit)), s4, s5))))

def word_snoc_cat_512(+m: Nat, +x: Word(512n), +y: Word(m), +bit: Bool) ->
  {word_snoc(Nat.add(512n, m), WP.word_cat(512n, m, x, y), bit) ==
    WP.word_cat(512n, 1n+m, x, word_snoc(m, y, bit)) : Word(1n+Nat.add(512n, m))}:
  +d = WP.word_lo(256n, 256n, x)
  +r = WP.word_hi(256n, 256n, x)
  +hx = WP.word_cat_lo_hi(256n, 256n, x)
  +w = Nat.add(513n, m)
  +s1 = Equal.cong(Word(512n), Word(w), u => word_snoc(Nat.add(512n, m), WP.word_cat(512n, m, u, y), bit), x, WP.word_cat(256n, 256n, d, r), Equal.sym(Word(512n), WP.word_cat(256n, 256n, d, r), x, hx))
  +s2 = Equal.cong(Word(Nat.add(512n, m)), Word(w), u => word_snoc(Nat.add(512n, m), u, bit), WP.word_cat(512n, m, WP.word_cat(256n, 256n, d, r), y), WP.word_cat(256n, Nat.add(256n, m), d, WP.word_cat(256n, m, r, y)), word_cat_assoc_256(256n, m, d, r, y))
  +s3 = Equal.trans(Word(w), word_snoc(Nat.add(512n, m), WP.word_cat(256n, Nat.add(256n, m), d, WP.word_cat(256n, m, r, y)), bit),
    WP.word_cat(256n, 1n+Nat.add(256n, m), d, word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, r, y), bit)),
    WP.word_cat(256n, 1n+Nat.add(256n, m), d, WP.word_cat(256n, 1n+m, r, word_snoc(m, y, bit))),
    word_snoc_cat_256(Nat.add(256n, m), d, WP.word_cat(256n, m, r, y), bit),
    Equal.cong(Word(1n+Nat.add(256n, m)), Word(w), u => WP.word_cat(256n, 1n+Nat.add(256n, m), d, u),
      word_snoc(Nat.add(256n, m), WP.word_cat(256n, m, r, y), bit), WP.word_cat(256n, 1n+m, r, word_snoc(m, y, bit)), word_snoc_cat_256(m, r, y, bit)))
  +s4 = Equal.sym(Word(w), WP.word_cat(512n, 1n+m, WP.word_cat(256n, 256n, d, r), word_snoc(m, y, bit)),
    WP.word_cat(256n, 1n+Nat.add(256n, m), d, WP.word_cat(256n, 1n+m, r, word_snoc(m, y, bit))), word_cat_assoc_256(256n, 1n+m, d, r, word_snoc(m, y, bit)))
  +s5 = Equal.cong(Word(512n), Word(w), u => WP.word_cat(512n, 1n+m, u, word_snoc(m, y, bit)), WP.word_cat(256n, 256n, d, r), x, hx)
  Equal.trans(Word(w), word_snoc(Nat.add(512n, m), WP.word_cat(512n, m, x, y), bit), word_snoc(Nat.add(512n, m), WP.word_cat(512n, m, WP.word_cat(256n, 256n, d, r), y), bit), WP.word_cat(512n, 1n+m, x, word_snoc(m, y, bit)), s1,
    Equal.trans(Word(w), word_snoc(Nat.add(512n, m), WP.word_cat(512n, m, WP.word_cat(256n, 256n, d, r), y), bit), word_snoc(Nat.add(512n, m), WP.word_cat(256n, Nat.add(256n, m), d, WP.word_cat(256n, m, r, y)), bit), WP.word_cat(512n, 1n+m, x, word_snoc(m, y, bit)), s2,
      Equal.trans(Word(w), word_snoc(Nat.add(512n, m), WP.word_cat(256n, Nat.add(256n, m), d, WP.word_cat(256n, m, r, y)), bit), WP.word_cat(256n, 1n+Nat.add(256n, m), d, WP.word_cat(256n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(512n, 1n+m, x, word_snoc(m, y, bit)), s3,
        Equal.trans(Word(w), WP.word_cat(256n, 1n+Nat.add(256n, m), d, WP.word_cat(256n, 1n+m, r, word_snoc(m, y, bit))), WP.word_cat(512n, 1n+m, WP.word_cat(256n, 256n, d, r), word_snoc(m, y, bit)), WP.word_cat(512n, 1n+m, x, word_snoc(m, y, bit)), s4, s5))))

def word_snoc_eq_cat1_16(x: Word(16n), +bit: Bool) ->
  {word_snoc(16n, x, bit) == WP.word_cat(16n, 1n, x, WCon{bit, WNil{}}) : Word(17n)}:
  match x:
    case WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7,
         WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def word_snoc_eq_cat1_32(+x: Word(32n), +bit: Bool) ->
  {word_snoc(32n, x, bit) == WP.word_cat(32n, 1n, x, WCon{bit, WNil{}}) : Word(33n)}:
  +d = WP.word_lo(16n, 16n, x)
  +r = WP.word_hi(16n, 16n, x)
  +hx = WP.word_cat_lo_hi(16n, 16n, x)
  Equal.trans(Word(33n), word_snoc(32n, x, bit), word_snoc(32n, WP.word_cat(16n, 16n, d, r), bit), WP.word_cat(32n, 1n, x, WCon{bit, WNil{}}),
    Equal.cong(Word(32n), Word(33n), u => word_snoc(32n, u, bit), x, WP.word_cat(16n, 16n, d, r), Equal.sym(Word(32n), WP.word_cat(16n, 16n, d, r), x, hx)),
    Equal.trans(Word(33n), word_snoc(32n, WP.word_cat(16n, 16n, d, r), bit), WP.word_cat(16n, 17n, d, word_snoc(16n, r, bit)), WP.word_cat(32n, 1n, x, WCon{bit, WNil{}}),
      word_snoc_cat_16(16n, d, r, bit),
      Equal.trans(Word(33n), WP.word_cat(16n, 17n, d, word_snoc(16n, r, bit)), WP.word_cat(16n, 17n, d, WP.word_cat(16n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(32n, 1n, x, WCon{bit, WNil{}}),
        Equal.cong(Word(17n), Word(33n), u => WP.word_cat(16n, 17n, d, u), word_snoc(16n, r, bit), WP.word_cat(16n, 1n, r, WCon{bit, WNil{}}), word_snoc_eq_cat1_16(r, bit)),
        Equal.trans(Word(33n), WP.word_cat(16n, 17n, d, WP.word_cat(16n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(32n, 1n, WP.word_cat(16n, 16n, d, r), WCon{bit, WNil{}}), WP.word_cat(32n, 1n, x, WCon{bit, WNil{}}),
          Equal.sym(Word(33n), WP.word_cat(32n, 1n, WP.word_cat(16n, 16n, d, r), WCon{bit, WNil{}}), WP.word_cat(16n, 17n, d, WP.word_cat(16n, 1n, r, WCon{bit, WNil{}})), word_cat_assoc_16(16n, 1n, d, r, WCon{bit, WNil{}})),
          Equal.cong(Word(32n), Word(33n), u => WP.word_cat(32n, 1n, u, WCon{bit, WNil{}}), WP.word_cat(16n, 16n, d, r), x, hx)))))

def word_snoc_eq_cat1_64(+x: Word(64n), +bit: Bool) ->
  {word_snoc(64n, x, bit) == WP.word_cat(64n, 1n, x, WCon{bit, WNil{}}) : Word(65n)}:
  +d = WP.word_lo(32n, 32n, x)
  +r = WP.word_hi(32n, 32n, x)
  +hx = WP.word_cat_lo_hi(32n, 32n, x)
  Equal.trans(Word(65n), word_snoc(64n, x, bit), word_snoc(64n, WP.word_cat(32n, 32n, d, r), bit), WP.word_cat(64n, 1n, x, WCon{bit, WNil{}}),
    Equal.cong(Word(64n), Word(65n), u => word_snoc(64n, u, bit), x, WP.word_cat(32n, 32n, d, r), Equal.sym(Word(64n), WP.word_cat(32n, 32n, d, r), x, hx)),
    Equal.trans(Word(65n), word_snoc(64n, WP.word_cat(32n, 32n, d, r), bit), WP.word_cat(32n, 33n, d, word_snoc(32n, r, bit)), WP.word_cat(64n, 1n, x, WCon{bit, WNil{}}),
      word_snoc_cat_32(32n, d, r, bit),
      Equal.trans(Word(65n), WP.word_cat(32n, 33n, d, word_snoc(32n, r, bit)), WP.word_cat(32n, 33n, d, WP.word_cat(32n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(64n, 1n, x, WCon{bit, WNil{}}),
        Equal.cong(Word(33n), Word(65n), u => WP.word_cat(32n, 33n, d, u), word_snoc(32n, r, bit), WP.word_cat(32n, 1n, r, WCon{bit, WNil{}}), word_snoc_eq_cat1_32(r, bit)),
        Equal.trans(Word(65n), WP.word_cat(32n, 33n, d, WP.word_cat(32n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(64n, 1n, WP.word_cat(32n, 32n, d, r), WCon{bit, WNil{}}), WP.word_cat(64n, 1n, x, WCon{bit, WNil{}}),
          Equal.sym(Word(65n), WP.word_cat(64n, 1n, WP.word_cat(32n, 32n, d, r), WCon{bit, WNil{}}), WP.word_cat(32n, 33n, d, WP.word_cat(32n, 1n, r, WCon{bit, WNil{}})), word_cat_assoc_32(32n, 1n, d, r, WCon{bit, WNil{}})),
          Equal.cong(Word(64n), Word(65n), u => WP.word_cat(64n, 1n, u, WCon{bit, WNil{}}), WP.word_cat(32n, 32n, d, r), x, hx)))))

def word_snoc_eq_cat1_128(+x: Word(128n), +bit: Bool) ->
  {word_snoc(128n, x, bit) == WP.word_cat(128n, 1n, x, WCon{bit, WNil{}}) : Word(129n)}:
  +d = WP.word_lo(64n, 64n, x)
  +r = WP.word_hi(64n, 64n, x)
  +hx = WP.word_cat_lo_hi(64n, 64n, x)
  Equal.trans(Word(129n), word_snoc(128n, x, bit), word_snoc(128n, WP.word_cat(64n, 64n, d, r), bit), WP.word_cat(128n, 1n, x, WCon{bit, WNil{}}),
    Equal.cong(Word(128n), Word(129n), u => word_snoc(128n, u, bit), x, WP.word_cat(64n, 64n, d, r), Equal.sym(Word(128n), WP.word_cat(64n, 64n, d, r), x, hx)),
    Equal.trans(Word(129n), word_snoc(128n, WP.word_cat(64n, 64n, d, r), bit), WP.word_cat(64n, 65n, d, word_snoc(64n, r, bit)), WP.word_cat(128n, 1n, x, WCon{bit, WNil{}}),
      word_snoc_cat_64(64n, d, r, bit),
      Equal.trans(Word(129n), WP.word_cat(64n, 65n, d, word_snoc(64n, r, bit)), WP.word_cat(64n, 65n, d, WP.word_cat(64n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(128n, 1n, x, WCon{bit, WNil{}}),
        Equal.cong(Word(65n), Word(129n), u => WP.word_cat(64n, 65n, d, u), word_snoc(64n, r, bit), WP.word_cat(64n, 1n, r, WCon{bit, WNil{}}), word_snoc_eq_cat1_64(r, bit)),
        Equal.trans(Word(129n), WP.word_cat(64n, 65n, d, WP.word_cat(64n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(128n, 1n, WP.word_cat(64n, 64n, d, r), WCon{bit, WNil{}}), WP.word_cat(128n, 1n, x, WCon{bit, WNil{}}),
          Equal.sym(Word(129n), WP.word_cat(128n, 1n, WP.word_cat(64n, 64n, d, r), WCon{bit, WNil{}}), WP.word_cat(64n, 65n, d, WP.word_cat(64n, 1n, r, WCon{bit, WNil{}})), word_cat_assoc_64(64n, 1n, d, r, WCon{bit, WNil{}})),
          Equal.cong(Word(128n), Word(129n), u => WP.word_cat(128n, 1n, u, WCon{bit, WNil{}}), WP.word_cat(64n, 64n, d, r), x, hx)))))

def word_snoc_eq_cat1_256(+x: Word(256n), +bit: Bool) ->
  {word_snoc(256n, x, bit) == WP.word_cat(256n, 1n, x, WCon{bit, WNil{}}) : Word(257n)}:
  +d = WP.word_lo(128n, 128n, x)
  +r = WP.word_hi(128n, 128n, x)
  +hx = WP.word_cat_lo_hi(128n, 128n, x)
  Equal.trans(Word(257n), word_snoc(256n, x, bit), word_snoc(256n, WP.word_cat(128n, 128n, d, r), bit), WP.word_cat(256n, 1n, x, WCon{bit, WNil{}}),
    Equal.cong(Word(256n), Word(257n), u => word_snoc(256n, u, bit), x, WP.word_cat(128n, 128n, d, r), Equal.sym(Word(256n), WP.word_cat(128n, 128n, d, r), x, hx)),
    Equal.trans(Word(257n), word_snoc(256n, WP.word_cat(128n, 128n, d, r), bit), WP.word_cat(128n, 129n, d, word_snoc(128n, r, bit)), WP.word_cat(256n, 1n, x, WCon{bit, WNil{}}),
      word_snoc_cat_128(128n, d, r, bit),
      Equal.trans(Word(257n), WP.word_cat(128n, 129n, d, word_snoc(128n, r, bit)), WP.word_cat(128n, 129n, d, WP.word_cat(128n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(256n, 1n, x, WCon{bit, WNil{}}),
        Equal.cong(Word(129n), Word(257n), u => WP.word_cat(128n, 129n, d, u), word_snoc(128n, r, bit), WP.word_cat(128n, 1n, r, WCon{bit, WNil{}}), word_snoc_eq_cat1_128(r, bit)),
        Equal.trans(Word(257n), WP.word_cat(128n, 129n, d, WP.word_cat(128n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(256n, 1n, WP.word_cat(128n, 128n, d, r), WCon{bit, WNil{}}), WP.word_cat(256n, 1n, x, WCon{bit, WNil{}}),
          Equal.sym(Word(257n), WP.word_cat(256n, 1n, WP.word_cat(128n, 128n, d, r), WCon{bit, WNil{}}), WP.word_cat(128n, 129n, d, WP.word_cat(128n, 1n, r, WCon{bit, WNil{}})), word_cat_assoc_128(128n, 1n, d, r, WCon{bit, WNil{}})),
          Equal.cong(Word(256n), Word(257n), u => WP.word_cat(256n, 1n, u, WCon{bit, WNil{}}), WP.word_cat(128n, 128n, d, r), x, hx)))))

def word_snoc_eq_cat1_512(+x: Word(512n), +bit: Bool) ->
  {word_snoc(512n, x, bit) == WP.word_cat(512n, 1n, x, WCon{bit, WNil{}}) : Word(513n)}:
  +d = WP.word_lo(256n, 256n, x)
  +r = WP.word_hi(256n, 256n, x)
  +hx = WP.word_cat_lo_hi(256n, 256n, x)
  Equal.trans(Word(513n), word_snoc(512n, x, bit), word_snoc(512n, WP.word_cat(256n, 256n, d, r), bit), WP.word_cat(512n, 1n, x, WCon{bit, WNil{}}),
    Equal.cong(Word(512n), Word(513n), u => word_snoc(512n, u, bit), x, WP.word_cat(256n, 256n, d, r), Equal.sym(Word(512n), WP.word_cat(256n, 256n, d, r), x, hx)),
    Equal.trans(Word(513n), word_snoc(512n, WP.word_cat(256n, 256n, d, r), bit), WP.word_cat(256n, 257n, d, word_snoc(256n, r, bit)), WP.word_cat(512n, 1n, x, WCon{bit, WNil{}}),
      word_snoc_cat_256(256n, d, r, bit),
      Equal.trans(Word(513n), WP.word_cat(256n, 257n, d, word_snoc(256n, r, bit)), WP.word_cat(256n, 257n, d, WP.word_cat(256n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(512n, 1n, x, WCon{bit, WNil{}}),
        Equal.cong(Word(257n), Word(513n), u => WP.word_cat(256n, 257n, d, u), word_snoc(256n, r, bit), WP.word_cat(256n, 1n, r, WCon{bit, WNil{}}), word_snoc_eq_cat1_256(r, bit)),
        Equal.trans(Word(513n), WP.word_cat(256n, 257n, d, WP.word_cat(256n, 1n, r, WCon{bit, WNil{}})), WP.word_cat(512n, 1n, WP.word_cat(256n, 256n, d, r), WCon{bit, WNil{}}), WP.word_cat(512n, 1n, x, WCon{bit, WNil{}}),
          Equal.sym(Word(513n), WP.word_cat(512n, 1n, WP.word_cat(256n, 256n, d, r), WCon{bit, WNil{}}), WP.word_cat(256n, 257n, d, WP.word_cat(256n, 1n, r, WCon{bit, WNil{}})), word_cat_assoc_256(256n, 1n, d, r, WCon{bit, WNil{}})),
          Equal.cong(Word(512n), Word(513n), u => WP.word_cat(512n, 1n, u, WCon{bit, WNil{}}), WP.word_cat(256n, 256n, d, r), x, hx)))))

def word_snoc_zext_512(+m: Nat, +x: Word(512n)) ->
  {word_snoc(Nat.add(512n, m), WP.word_zext(512n, m, x), False{}) == WP.word_zext(512n, 1n+m, x) : Word(1n+Nat.add(512n, m))}:
  Equal.trans(Word(1n+Nat.add(512n, m)),
    word_snoc(Nat.add(512n, m), WP.word_zext(512n, m, x), False{}),
    WP.word_cat(512n, 1n+m, x, word_snoc(m, Word.zero(m), False{})),
    WP.word_zext(512n, 1n+m, x),
    word_snoc_cat_512(m, x, Word.zero(m), False{}),
    Equal.cong(Word(1n+m), Word(1n+Nat.add(512n, m)), z => WP.word_cat(512n, 1n+m, x, z),
      word_snoc(m, Word.zero(m), False{}), Word.zero(1n+m), word_snoc_zero_false(m)))

def word_snoc_zext_512_step(+m: Nat, +x: Word(512n), +u: Word(Nat.add(512n, m)),
  +hu: {u == WP.word_zext(512n, m, x) : Word(Nat.add(512n, m))}) ->
  {word_snoc(Nat.add(512n, m), u, False{}) == WP.word_zext(512n, 1n+m, x) : Word(1n+Nat.add(512n, m))}:
  Equal.trans(Word(1n+Nat.add(512n, m)),
    word_snoc(Nat.add(512n, m), u, False{}),
    word_snoc(Nat.add(512n, m), WP.word_zext(512n, m, x), False{}),
    WP.word_zext(512n, 1n+m, x),
    Equal.cong(Word(Nat.add(512n, m)), Word(1n+Nat.add(512n, m)), z => word_snoc(Nat.add(512n, m), z, False{}), u, WP.word_zext(512n, m, x), hu),
    word_snoc_zext_512(m, x))

def word_shr_16_cat(lo: Word(16n), +hi: Word(512n)) ->
  {word_shr_iter(16n, 527n, WP.word_cat(16n, 512n, lo, hi)) == WP.word_zext(512n, 16n, hi) : Word(528n)}:
  match lo:
    case WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7,
         WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}:
      +u1  = word_snoc(512n, hi, False{})
      +h1  = word_snoc_eq_cat1_512(hi, False{})
      +u2  = word_snoc(513n, u1, False{})
      +h2  = word_snoc_zext_512_step(1n, hi, u1, h1)
      +u3  = word_snoc(514n, u2, False{})
      +h3  = word_snoc_zext_512_step(2n, hi, u2, h2)
      +u4  = word_snoc(515n, u3, False{})
      +h4  = word_snoc_zext_512_step(3n, hi, u3, h3)
      +u5  = word_snoc(516n, u4, False{})
      +h5  = word_snoc_zext_512_step(4n, hi, u4, h4)
      +u6  = word_snoc(517n, u5, False{})
      +h6  = word_snoc_zext_512_step(5n, hi, u5, h5)
      +u7  = word_snoc(518n, u6, False{})
      +h7  = word_snoc_zext_512_step(6n, hi, u6, h6)
      +u8  = word_snoc(519n, u7, False{})
      +h8  = word_snoc_zext_512_step(7n, hi, u7, h7)
      +u9  = word_snoc(520n, u8, False{})
      +h9  = word_snoc_zext_512_step(8n, hi, u8, h8)
      +u10 = word_snoc(521n, u9, False{})
      +h10 = word_snoc_zext_512_step(9n, hi, u9, h9)
      +u11 = word_snoc(522n, u10, False{})
      +h11 = word_snoc_zext_512_step(10n, hi, u10, h10)
      +u12 = word_snoc(523n, u11, False{})
      +h12 = word_snoc_zext_512_step(11n, hi, u11, h11)
      +u13 = word_snoc(524n, u12, False{})
      +h13 = word_snoc_zext_512_step(12n, hi, u12, h12)
      +u14 = word_snoc(525n, u13, False{})
      +h14 = word_snoc_zext_512_step(13n, hi, u13, h13)
      +u15 = word_snoc(526n, u14, False{})
      +h15 = word_snoc_zext_512_step(14n, hi, u14, h14)
      word_snoc_zext_512_step(15n, hi, u15, h15)

def word_shr_iter_add(a: Nat, +b: Nat, +p: Nat, +w: Word(1n+p)) ->
  {word_shr_iter(Nat.add(a, b), p, w) == word_shr_iter(b, p, word_shr_iter(a, p, w)) : Word(1n+p)}:
  match a:
    case 0n: {==}
    case 1n+ap: word_shr_iter_add(ap, b, p, word_shr(p, w))

def word_shr_256_to_513(+c: Word(528n)) -> Word(513n):
  WP.word_zext(512n, 1n, WP.word_hi(16n, 512n, word_shr_iter(240n, 527n, c)))

def word_shr_256_eq_zext513(+c: Word(528n)) ->
  {word_shr_iter(256n, 527n, c) == WP.word_zext(513n, 15n, word_shr_256_to_513(c)) : Word(528n)}:
  +u = word_shr_iter(240n, 527n, c)
  +lo = WP.word_lo(16n, 512n, u)
  +hi = WP.word_hi(16n, 512n, u)
  +hcat = WP.word_cat_lo_hi(16n, 512n, u)
  Equal.trans(Word(528n),
    word_shr_iter(256n, 527n, c),
    word_shr_iter(16n, 527n, u),
    WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, hi)),
    word_shr_iter_add(240n, 16n, 527n, c),
    Equal.trans(Word(528n),
      word_shr_iter(16n, 527n, u),
      word_shr_iter(16n, 527n, WP.word_cat(16n, 512n, lo, hi)),
      WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, hi)),
      Equal.cong(Word(528n), Word(528n), z => word_shr_iter(16n, 527n, z), u, WP.word_cat(16n, 512n, lo, hi),
        Equal.sym(Word(528n), WP.word_cat(16n, 512n, lo, hi), u, hcat)),
      Equal.trans(Word(528n),
        word_shr_iter(16n, 527n, WP.word_cat(16n, 512n, lo, hi)),
        WP.word_zext(512n, 16n, hi),
        WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, hi)),
        word_shr_16_cat(lo, hi),
        Equal.sym(Word(528n), WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, hi)), WP.word_zext(512n, 16n, hi),
          word_zext_512_assoc(1n, 15n, hi)))))

# Safe addition of two Word(513n)-backed coefficients in Word(800n)
def word_mul_add_coeff_800(+c1: Word(528n), +c2: Word(528n), +c1_513: Word(513n), +c2_513: Word(513n), +N: Word(800n),
  +h1: {c1 == WP.word_zext(513n, 15n, c1_513) : Word(528n)},
  +h2: {c2 == WP.word_zext(513n, 15n, c2_513) : Word(528n)}) ->
  {Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)) ==
    Word.mul(800n, WP.word_zext(528n, 272n, Word.add(528n, c1, c2)), N) : Word(800n)}:
  +hnc = Equal.trans(Bool, WP.word_add_carry(528n, c1, c2),
    WP.word_add_carry(528n, WP.word_zext(513n, 15n, c1_513), WP.word_zext(513n, 15n, c2_513)), False{},
    Equal.trans(Bool, WP.word_add_carry(528n, c1, c2),
      WP.word_add_carry(528n, WP.word_zext(513n, 15n, c1_513), c2),
      WP.word_add_carry(528n, WP.word_zext(513n, 15n, c1_513), WP.word_zext(513n, 15n, c2_513)),
      Equal.cong(Word(528n), Bool, z => WP.word_add_carry(528n, z, c2), c1, WP.word_zext(513n, 15n, c1_513), h1),
      Equal.cong(Word(528n), Bool, z => WP.word_add_carry(528n, WP.word_zext(513n, 15n, c1_513), z), c2, WP.word_zext(513n, 15n, c2_513), h2)),
    word_add_carry_zext_false(513n, 14n, c1_513, c2_513))
  Equal.trans(Word(800n),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
    Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(528n, 272n, c2)), N),
    Word.mul(800n, WP.word_zext(528n, 272n, Word.add(528n, c1, c2)), N),
    Equal.sym(Word(800n), Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(528n, 272n, c2)), N),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1), N), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
      WP.word_mul_distrib_l(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(528n, 272n, c2), N)),
    Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
      Word.add(800n, WP.word_zext(528n, 272n, c1), WP.word_zext(528n, 272n, c2)),
      WP.word_zext(528n, 272n, Word.add(528n, c1, c2)),
      WP.word_add_zext_no_carry(528n, 272n, c1, c2, hnc)))

# General shl_iter(256n, 800n, zext(x)) == shl_k(256n, 544n, zext(x)) and zext(528, 272, shl_k(256, 272, zext(x)))
def word_shl_iter_256_eq_shl_k(+x: Word(256n)) ->
  {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, x)) ==
    WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)) : Word(800n)}:
  Equal.trans(Word(800n),
    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, x)),
    Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, x)),
    WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)),
    Equal.sym(Word(800n), Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, x)),
      WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, x)),
      word_mul_shl_k_one(256n, 543n, WP.word_zext(256n, 544n, x))),
    Equal.trans(Word(800n),
      Word.mul(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, x)),
      Word.mul(800n, WP.word_zext(256n, 544n, x), WP.word_shl_k(256n, 544n, WP.word_one(544n))),
      WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)),
      WP.word_mul_comm(800n, WP.word_shl_k(256n, 544n, WP.word_one(544n)), WP.word_zext(256n, 544n, x)),
      Equal.trans(Word(800n),
        Word.mul(800n, WP.word_zext(256n, 544n, x), WP.word_shl_k(256n, 544n, WP.word_one(544n))),
        Word.mul.go(800n, 256n, x, WP.word_shl_k(256n, 544n, WP.word_one(544n)), Word.zero(800n)),
        WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)),
        WP.word_mul_go_zext_a(256n, 544n, 800n, x, WP.word_shl_k(256n, 544n, WP.word_one(544n))),
        Equal.trans(Word(800n),
          Word.mul.go(800n, 256n, x, WP.word_shl_k(256n, 544n, WP.word_one(544n)), Word.zero(800n)),
          WP.word_shl_k(256n, 544n, Word.mul.go(544n, 256n, x, WP.word_one(544n), Word.zero(544n))),
          WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)),
          WP.word_mul_go_shl_k(256n, 544n, 256n, x, WP.word_one(544n)),
          Equal.cong(Word(544n), Word(800n), z => WP.word_shl_k(256n, 544n, z),
            Word.mul.go(544n, 256n, x, WP.word_one(544n), Word.zero(544n)), WP.word_zext(256n, 288n, x),
            Equal.trans(Word(544n), Word.mul.go(544n, 256n, x, WP.word_one(544n), Word.zero(544n)),
              Word.mul(544n, WP.word_zext(256n, 288n, x), WP.word_one(544n)), WP.word_zext(256n, 288n, x),
              Equal.sym(Word(544n), Word.mul(544n, WP.word_zext(256n, 288n, x), WP.word_one(544n)),
                Word.mul.go(544n, 256n, x, WP.word_one(544n), Word.zero(544n)),
                WP.word_mul_go_zext_a(256n, 288n, 544n, x, WP.word_one(544n))),
              WP.word_mul_one_r(544n, WP.word_zext(256n, 288n, x))))))))

def word_shl_iter_256_eq_zext528(+x: Word(256n)) ->
  {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, x)) ==
    WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, x))) : Word(800n)}:
  Equal.trans(Word(800n),
    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, x)),
    WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)),
    WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, x))),
    word_shl_iter_256_eq_shl_k(x),
    Equal.trans(Word(800n),
      WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, x)),
      WP.word_shl_k(256n, 544n, WP.word_zext(272n, 272n, WP.word_zext(256n, 16n, x))),
      WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, x))),
      Equal.cong(Word(544n), Word(800n), z => WP.word_shl_k(256n, 544n, z),
        WP.word_zext(256n, 288n, x), WP.word_zext(272n, 272n, WP.word_zext(256n, 16n, x)),
        Equal.sym(Word(544n), WP.word_zext(272n, 272n, WP.word_zext(256n, 16n, x)), WP.word_zext(256n, 288n, x),
          word_zext_256_assoc(16n, 272n, x))),
      Equal.sym(Word(800n),
        WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, x))),
        WP.word_shl_k(256n, 544n, WP.word_zext(272n, 272n, WP.word_zext(256n, 16n, x))),
        word_zext_cat256(272n, 272n, Word.zero(256n), WP.word_zext(256n, 16n, x)))))

def word_shl_256_lt_of_lt(+a: Word(256n), +b: Word(256n),
  +hlt: {WP.word_lt(256n, a, b) == True{} : Bool}) ->
  {WP.word_lt(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a)),
                    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, b))) == True{} : Bool}:
  +ha = word_shl_iter_256_eq_shl_k(a)
  +hb = word_shl_iter_256_eq_shl_k(b)
  +hcmp_cat = WP.word_cmp_cat(256n, 544n, Word.zero(256n), WP.word_zext(256n, 288n, a), Word.zero(256n), WP.word_zext(256n, 288n, b))
  +hcmp_hi = WP.word_cmp_zext(256n, 288n, a, b)
  +hlex_lt = Equal.trans(Bool,
    WP.cmp_is_lt(WP.cmp_lex(Word.cmp(544n, WP.word_zext(256n, 288n, a), WP.word_zext(256n, 288n, b)), Word.cmp(256n, Word.zero(256n), Word.zero(256n)))),
    WP.cmp_is_lt(WP.cmp_lex(Word.cmp(256n, a, b), EQ{})), True{},
    Equal.trans(Bool,
      WP.cmp_is_lt(WP.cmp_lex(Word.cmp(544n, WP.word_zext(256n, 288n, a), WP.word_zext(256n, 288n, b)), Word.cmp(256n, Word.zero(256n), Word.zero(256n)))),
      WP.cmp_is_lt(WP.cmp_lex(Word.cmp(256n, a, b), Word.cmp(256n, Word.zero(256n), Word.zero(256n)))),
      WP.cmp_is_lt(WP.cmp_lex(Word.cmp(256n, a, b), EQ{})),
      Equal.cong(Cmp, Bool, c => WP.cmp_is_lt(WP.cmp_lex(c, Word.cmp(256n, Word.zero(256n), Word.zero(256n)))),
        Word.cmp(544n, WP.word_zext(256n, 288n, a), WP.word_zext(256n, 288n, b)), Word.cmp(256n, a, b), hcmp_hi),
      Equal.cong(Cmp, Bool, c => WP.cmp_is_lt(WP.cmp_lex(Word.cmp(256n, a, b), c)),
        Word.cmp(256n, Word.zero(256n), Word.zero(256n)), EQ{}, WP.word_cmp_refl(256n, Word.zero(256n)))),
    Equal.trans(Bool,
      WP.cmp_is_lt(WP.cmp_lex(Word.cmp(256n, a, b), EQ{})),
      WP.word_lt(256n, a, b), True{},
      Equal.cong(Cmp, Bool, WP.cmp_is_lt, WP.cmp_lex(Word.cmp(256n, a, b), EQ{}), Word.cmp(256n, a, b),
        WP.cmp_lex_eq_r(Word.cmp(256n, a, b))), hlt))
  Equal.trans(Bool,
    WP.word_lt(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, b))),
    WP.word_lt(800n, WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, b))), True{},
    Equal.trans(Bool,
      WP.word_lt(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, b))),
      WP.word_lt(800n, WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, b))),
      WP.word_lt(800n, WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, b))),
      Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, z, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, b))),
        WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a)), WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), ha),
      Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), z),
        WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, b)), WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, b)), hb)),
    Equal.trans(Bool,
      WP.word_lt(800n, WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, b))),
      WP.cmp_is_lt(WP.cmp_lex(Word.cmp(544n, WP.word_zext(256n, 288n, a), WP.word_zext(256n, 288n, b)), Word.cmp(256n, Word.zero(256n), Word.zero(256n)))), True{},
      Equal.cong(Cmp, Bool, WP.cmp_is_lt,
        Word.cmp(800n, WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, a)), WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, b))),
        WP.cmp_lex(Word.cmp(544n, WP.word_zext(256n, 288n, a), WP.word_zext(256n, 288n, b)), Word.cmp(256n, Word.zero(256n), Word.zero(256n))), hcmp_cat),
      hlex_lt))

def word_lt_add_pos_800.go(ord: Cmp, +x: Word(800n), +y: Word(800n),
  +eord: {Word.cmp(800n, x, Word.add(800n, x, y)) == ord : Cmp},
  +hnc: {WP.word_add_carry(800n, x, y) == False{} : Bool},
  +hy: {WP.word_le(800n, WP.word_one(800n), y) == True{} : Bool}) ->
  {WP.word_lt(800n, x, Word.add(800n, x, y)) == True{} : Bool}:
  match ord:
    case LT{}: Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, x, Word.add(800n, x, y)), LT{}, eord)
    case EQ{}:
      +heq_xy = WP.word_cmp_eq_eq(800n, x, Word.add(800n, x, y), eord)
      +h0_y = word_add_cancel_r(800n, Word.zero(800n), y, x,
        Equal.trans(Word(800n), Word.add(800n, Word.zero(800n), x), x, Word.add(800n, y, x),
          WP.word_add_zero_l(800n, x),
          Equal.trans(Word(800n), x, Word.add(800n, x, y), Word.add(800n, y, x), heq_xy, Word.add_comm(800n, x, y))))
      +h1_le_0 = Equal.trans(Bool, WP.word_le(800n, WP.word_one(800n), Word.zero(800n)),
        WP.word_le(800n, WP.word_one(800n), y), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, WP.word_one(800n), z), Word.zero(800n), y, h0_y), hy)
      WP.absurd_false_eq_true({WP.word_lt(800n, x, Word.add(800n, x, y)) == True{} : Bool}, h1_le_0)
    case GT{}:
      +hbad = Equal.trans(Bool, False{}, WP.word_le(800n, x, Word.add(800n, x, y)), True{},
        Equal.sym(Bool, WP.word_le(800n, x, Word.add(800n, x, y)), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(800n, x, Word.add(800n, x, y)), GT{}, eord)),
        WP.word_le_add_r(800n, x, y, hnc))
      WP.absurd_false_eq_true({WP.word_lt(800n, x, Word.add(800n, x, y)) == True{} : Bool}, hbad)

def word_lt_add_pos_800(+x: Word(800n), +y: Word(800n),
  +hnc: {WP.word_add_carry(800n, x, y) == False{} : Bool},
  +hy: {WP.word_le(800n, WP.word_one(800n), y) == True{} : Bool}) ->
  {WP.word_lt(800n, x, Word.add(800n, x, y)) == True{} : Bool}:
  word_lt_add_pos_800.go(Word.cmp(800n, x, Word.add(800n, x, y)), x, y, {==}, hnc, hy)

def word_zext256_lt_r528(+x: Word(256n)) ->
  {WP.word_lt(528n, WP.word_zext(256n, 272n, x), WP.word_shl_k(256n, 272n, WP.word_one(272n))) == True{} : Bool}:
  +hcmp = WP.word_cmp_cat(256n, 272n, x, Word.zero(272n), Word.zero(256n), WP.word_one(272n))
  +h01 = Equal.trans(Cmp, Word.cmp(272n, Word.zero(272n), WP.word_one(272n)),
    Word.cmp.fin(False{}, True{}, Word.cmp(271n, Word.zero(271n), Word.zero(271n))), LT{}, {==},
    Equal.cong(Cmp, Cmp, c => Word.cmp.fin(False{}, True{}, c), Word.cmp(271n, Word.zero(271n), Word.zero(271n)), EQ{}, WP.word_cmp_refl(271n, Word.zero(271n))))
  Equal.trans(Bool,
    WP.word_lt(528n, WP.word_zext(256n, 272n, x), WP.word_shl_k(256n, 272n, WP.word_one(272n))),
    WP.cmp_is_lt(WP.cmp_lex(Word.cmp(272n, Word.zero(272n), WP.word_one(272n)), Word.cmp(256n, x, Word.zero(256n)))), True{},
    Equal.cong(Cmp, Bool, WP.cmp_is_lt,
      Word.cmp(528n, WP.word_zext(256n, 272n, x), WP.word_shl_k(256n, 272n, WP.word_one(272n))),
      WP.cmp_lex(Word.cmp(272n, Word.zero(272n), WP.word_one(272n)), Word.cmp(256n, x, Word.zero(256n))), hcmp),
    Equal.cong(Cmp, Bool, c => WP.cmp_is_lt(WP.cmp_lex(c, Word.cmp(256n, x, Word.zero(256n)))),
      Word.cmp(272n, Word.zero(272n), WP.word_one(272n)), LT{}, h01))

def n_ge_one_800() -> {WP.word_le(800n, WP.word_one(800n), WP.word_zext(256n, 544n, n_val256())) == True{} : Bool}:
  {==}

# --- Theorem 1: mont256s_from_rows_correct (pre-sub < 2n, canonical well-formed < n, Word(544n) eq) ---

def mont256s_from_rows_pre_sub_lt_2n.unpack(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +heb: {b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256},
  pf: MontLiftProof<256n, scalar_to_lv16(a), scalar_to_lv16(b)>) ->
  {WP.word_lt(272n, row16_val272(mont_pre_row(scalar_to_lv16(a), scalar_to_lv16(b))), two_n_val272()) == True{} : Bool}:
  match pf:
    case MontLiftOk{_, +hlt2n, _, _, _, _}: hlt2n

def mont256s_from_rows_pre_sub_lt_2n.go2(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +hlta: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool},
  pb: ({b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(b)), n_val256()) == True{} : Bool})) ->
  {WP.word_lt(272n, row16_val272(mont_pre_row(scalar_to_lv16(a), scalar_to_lv16(b))), two_n_val272()) == True{} : Bool}:
  match pb:
    case (+heb, _):
      mont256s_from_rows_pre_sub_lt_2n.unpack(a, b, hea, heb, mont256s_from_rows_lift_correct(256n, scalar_to_lv16(a), scalar_to_lv16(b), hlta))

def mont256s_from_rows_pre_sub_lt_2n.go1(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  pa: ({a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool}),
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {WP.word_lt(272n, row16_val272(mont_pre_row(scalar_to_lv16(a), scalar_to_lv16(b))), two_n_val272()) == True{} : Bool}:
  match pa:
    case (+hea, +hlta):
      mont256s_from_rows_pre_sub_lt_2n.go2(a, b, hea, hlta, scalar_wf_unpack(b, hb))

def mont256s_from_rows_pre_sub_lt_2n(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +ha: {Scalar.is_well_formed(a) == True{} : Bool},
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {WP.word_lt(272n, row16_val272(mont_pre_row(scalar_to_lv16(a), scalar_to_lv16(b))), two_n_val272()) == True{} : Bool}:
  mont256s_from_rows_pre_sub_lt_2n.go1(a, b, scalar_wf_unpack(a, ha), hb)

def mont256s_from_rows_wf.unpack(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +heb: {b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256},
  pf: MontLiftProof<256n, scalar_to_lv16(a), scalar_to_lv16(b)>) ->
  {Scalar.is_well_formed(mont256s_from_rows(a, b)) == True{} : Bool}:
  match pf:
    case MontLiftOk{_, _, _, +hwf, _, _}:
      +la = scalar_to_lv16(a)
      +lb = scalar_to_lv16(b)
      Equal.trans(Bool,
        Scalar.is_well_formed(mont256s_from_rows(a, b)),
        Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(lb))), True{},
        Equal.trans(Bool,
          Scalar.is_well_formed(mont256s_from_rows(a, b)),
          Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), b)),
          Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(lb))),
          Equal.cong(Scalar.Scalar256, Bool, z => Scalar.is_well_formed(mont256s_from_rows(z, b)), a, lv16_to_scalar(la), hea),
          Equal.cong(Scalar.Scalar256, Bool, z => Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), z)), b, lv16_to_scalar(lb), heb)),
        hwf)

def mont256s_from_rows_wf.go2(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +hlta: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool},
  pb: ({b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(b)), n_val256()) == True{} : Bool})) ->
  {Scalar.is_well_formed(mont256s_from_rows(a, b)) == True{} : Bool}:
  match pb:
    case (+heb, _):
      mont256s_from_rows_wf.unpack(a, b, hea, heb, mont256s_from_rows_lift_correct(256n, scalar_to_lv16(a), scalar_to_lv16(b), hlta))

def mont256s_from_rows_wf.go1(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  pa: ({a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool}),
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {Scalar.is_well_formed(mont256s_from_rows(a, b)) == True{} : Bool}:
  match pa:
    case (+hea, +hlta):
      mont256s_from_rows_wf.go2(a, b, hea, hlta, scalar_wf_unpack(b, hb))

def mont256s_from_rows_wf(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +ha: {Scalar.is_well_formed(a) == True{} : Bool},
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {Scalar.is_well_formed(mont256s_from_rows(a, b)) == True{} : Bool}:
  mont256s_from_rows_wf.go1(a, b, scalar_wf_unpack(a, ha), hb)

# --- Theorem 2: to_mont_lv_correct & to_mont256_from_rows_correct ---

def to_mont_lv_res(+a: LimbVec(16n)) -> LimbVec(16n):
  mont_res_lv(a, r2_mod_n_lv16())

def to_mont_lv_c1_pre(+a: LimbVec(16n)) -> Word(528n):
  Word.add(528n, mont_q_c(a, r2_mod_n_lv16()),
    WP.word_zext(513n, 15n, word_mul_256_256_513(scalar16_val256(a), scalar16_val256(q_r2_lv16()))))

def to_mont_lv_c1_post(+a: LimbVec(16n)) -> Word(528n):
  Word.add(528n, word_shr_iter(256n, 527n, to_mont_lv_c1_pre(a)), WP.word_zext(256n, 272n, scalar16_val256(a)))

def to_mont_lv_c2_post(+a: LimbVec(16n)) -> Word(528n):
  word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, scalar16_val256(mont_m_limbs(a, r2_mod_n_lv16()))))

def to_mont_lv_q256(+a: LimbVec(16n)) -> Word(256n):
  WP.word_lo(256n, 272n, Word.sub(528n, to_mont_lv_c1_post(a), to_mont_lv_c2_post(a)))

def to_mont_lv_eq800(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
     Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), WP.word_zext(256n, 544n, n_val256()))) ==
   Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))),
     Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)}:
  +a256 = scalar16_val256(a)
  +t256 = scalar16_val256(to_mont_lv_res(a))
  +m256 = scalar16_val256(mont_m_limbs(a, r2_mod_n_lv16()))
  +r2_256 = scalar16_val256(r2_mod_n_lv16())
  +rm_256 = scalar16_val256(r_mod_n_lv16())
  +qr_256 = scalar16_val256(q_r2_lv16())
  +A = WP.word_zext(256n, 544n, a256)
  +T = WP.word_zext(256n, 544n, t256)
  +N = WP.word_zext(256n, 544n, n_val256())
  +R2 = WP.word_zext(256n, 544n, r2_256)
  +RM = WP.word_zext(256n, 544n, rm_256)
  +QR = WP.word_zext(256n, 544n, qr_256)
  +qc = mont_q_c(a, r2_mod_n_lv16())
  +mc = WP.word_zext(256n, 272n, m256)
  +aq_513 = word_mul_256_256_513(a256, qr_256)
  +aq_528 = WP.word_zext(513n, 15n, aq_513)
  +arm_513 = word_mul_256_256_513(a256, rm_256)
  +hmont = mont256s_800_eq(a, r2_mod_n_lv16(), ha)
  # Add (A * QR) * N to both sides
  +hadd_both = Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, Word.mul(800n, A, QR), N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
    Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), hmont)
  # Simplify LHS: R*T + qc*N + (A*QR)*N == R*T + (qc + aq_528)*N
  +haq_eq = word_mul_256_256_zext_528(a256, qr_256)
  +hqc_513 = mont_q_c_eq_zext513.go(WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, r2_mod_n_lv16()))))
  +hcomb_l = Equal.trans(Word(800n),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qc), N), Word.mul(800n, Word.mul(800n, A, QR), N)),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qc), N), Word.mul(800n, WP.word_zext(528n, 272n, aq_528), N)),
    Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qc), N), Word.mul(800n, z, N)),
      Word.mul(800n, A, QR), WP.word_zext(528n, 272n, aq_528), haq_eq),
    word_mul_add_coeff_800(qc, aq_528, mont_q_c_513(a, r2_mod_n_lv16()), aq_513, N, hqc_513, {==}))
  +hlhs1 = Equal.trans(Word(800n),
    Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qc), N), Word.mul(800n, Word.mul(800n, A, QR), N))),
    Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)),
    WP.word_add_assoc(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, qc), N), Word.mul(800n, Word.mul(800n, A, QR), N)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, T), z),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qc), N), Word.mul(800n, Word.mul(800n, A, QR), N)),
      Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N), hcomb_l))
  # Simplify RHS: (A*R2 + mc*N) + (A*QR)*N == (A*R2 + A*(QR*N)) + mc*N == A*(R2 + QR*N) + mc*N == A*(R*RM) + mc*N == R*(A*RM) + mc*N
  +hr2_eq = Equal.trans(Word(800n),
    WP.word_shl_iter(256n, 800n, RM),
    Word.add(800n, R2, Word.mul(800n, WP.word_zext(144n, 656n, pack_limbs(9n, q_r2_lv9())), N)),
    Word.add(800n, R2, Word.mul(800n, QR, N)),
    r_times_rmodn_800_eq(),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, R2, Word.mul(800n, z, N)),
      WP.word_zext(144n, 656n, pack_limbs(9n, q_r2_lv9())), QR, q_r2_zext_eq()))
  +ha_r_rm = Equal.trans(Word(800n),
    Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N)),
    Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, A, Word.mul(800n, QR, N))),
    WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, A, R2), z),
      Word.mul(800n, Word.mul(800n, A, QR), N), Word.mul(800n, A, Word.mul(800n, QR, N)), WP.word_mul_assoc(800n, A, QR, N)),
    Equal.trans(Word(800n),
      Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, A, Word.mul(800n, QR, N))),
      Word.mul(800n, A, Word.add(800n, R2, Word.mul(800n, QR, N))),
      WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)),
      Equal.sym(Word(800n), Word.mul(800n, A, Word.add(800n, R2, Word.mul(800n, QR, N))),
        Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, A, Word.mul(800n, QR, N))),
        WP.word_mul_distrib_r(800n, A, R2, Word.mul(800n, QR, N))),
      Equal.trans(Word(800n),
        Word.mul(800n, A, Word.add(800n, R2, Word.mul(800n, QR, N))),
        Word.mul(800n, A, WP.word_shl_iter(256n, 800n, RM)),
        WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)),
        Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, A, z), Word.add(800n, R2, Word.mul(800n, QR, N)), WP.word_shl_iter(256n, 800n, RM),
          Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, RM), Word.add(800n, R2, Word.mul(800n, QR, N)), hr2_eq)),
        Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)), Word.mul(800n, A, WP.word_shl_iter(256n, 800n, RM)),
          word_shl_iter_mul_r(256n, 800n, A, RM)))))
  +hrhs1 = Equal.trans(Word(800n),
    Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
    Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
    Equal.trans(Word(800n),
      Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
      Word.add(800n, Word.mul(800n, A, R2), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), Word.mul(800n, Word.mul(800n, A, QR), N))),
      Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
      WP.word_add_assoc(800n, Word.mul(800n, A, R2), Word.mul(800n, WP.word_zext(528n, 272n, mc), N), Word.mul(800n, Word.mul(800n, A, QR), N)),
      Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, A, R2), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), Word.mul(800n, Word.mul(800n, A, QR), N))),
        Word.add(800n, Word.mul(800n, A, R2), Word.add(800n, Word.mul(800n, Word.mul(800n, A, QR), N), Word.mul(800n, WP.word_zext(528n, 272n, mc), N))),
        Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, A, R2), z),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), Word.mul(800n, Word.mul(800n, A, QR), N)),
          Word.add(800n, Word.mul(800n, Word.mul(800n, A, QR), N), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          Word.add_comm(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), Word.mul(800n, Word.mul(800n, A, QR), N))),
        Equal.sym(Word(800n), Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          Word.add(800n, Word.mul(800n, A, R2), Word.add(800n, Word.mul(800n, Word.mul(800n, A, QR), N), Word.mul(800n, WP.word_zext(528n, 272n, mc), N))),
          WP.word_add_assoc(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N), Word.mul(800n, WP.word_zext(528n, 272n, mc), N))))),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
      Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, Word.mul(800n, A, QR), N)),
      WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)), ha_r_rm))
  # Express T and A*RM as zext(785n, 15n, _) for odd_cancel_shl_k
  +t785 = WP.word_zext(256n, 529n, t256)
  +arm785 = WP.word_zext(513n, 272n, arm_513)
  +ht785 = Equal.sym(Word(800n), WP.word_zext(785n, 15n, t785), T, word_zext_256_assoc(529n, 15n, t256))
  +harm785 = Equal.trans(Word(800n), Word.mul(800n, A, RM), WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, arm_513)), WP.word_zext(785n, 15n, arm785),
    word_mul_256_256_zext_528(a256, rm_256),
    Equal.trans(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, arm_513)), WP.word_zext(513n, 287n, arm_513), WP.word_zext(785n, 15n, arm785),
      word_zext_513_assoc(15n, 272n, arm_513),
      Equal.sym(Word(800n), WP.word_zext(785n, 15n, arm785), WP.word_zext(513n, 287n, arm_513), word_zext_513_assoc(272n, 15n, arm_513))))
  +hpre_cancel = Equal.trans(Word(800n),
    Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, t785)), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, arm785)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)),
      WP.word_zext(785n, 15n, t785), T, word_zext_256_assoc(529n, 15n, t256)),
    Equal.trans(Word(800n),
      Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)),
      Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
      Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, arm785)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
      Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)),
        Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        Equal.sym(Word(800n),
          Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_pre(a)), N)), hlhs1),
        Equal.trans(Word(800n),
          Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, T), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
          Word.add(800n, Word.add(800n, Word.mul(800n, A, R2), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, Word.mul(800n, A, QR), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, RM)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          hadd_both, hrhs1)),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        Word.mul(800n, A, RM), WP.word_zext(785n, 15n, arm785), harm785)))
  # Cancel 2^256!
  +hcancelled = odd_cancel_shl_k_256_513(256n, t256, arm_513, to_mont_lv_c1_pre(a), mc, n_val256(), n_lsb_true(),
    {==}, {==}, hpre_cancel)
  +c1s = word_shr_iter(256n, 527n, to_mont_lv_c1_pre(a))
  +c2s = to_mont_lv_c2_post(a)
  +hpost_eq = Equal.trans(Word(800n),
    Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)),
    Word.add(800n, WP.word_zext(785n, 15n, t785), Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)),
    Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)), T, WP.word_zext(785n, 15n, t785), ht785),
    Equal.trans(Word(800n),
      Word.add(800n, WP.word_zext(785n, 15n, t785), Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)),
      Word.add(800n, WP.word_zext(785n, 15n, arm785), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
      Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
      hcancelled,
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
        WP.word_zext(785n, 15n, arm785), Word.mul(800n, A, RM), Equal.sym(Word(800n), Word.mul(800n, A, RM), WP.word_zext(785n, 15n, arm785), harm785))))
  # Add A * N to both sides: T + (c1s + A)*N == (A*RM + A*N) + c2s*N == R*A + c2s*N
  +a528 = WP.word_zext(256n, 272n, a256)
  +ha_513 = Equal.sym(Word(528n), WP.word_zext(513n, 15n, WP.word_zext(256n, 257n, a256)), a528, word_zext_256_assoc(257n, 15n, a256))
  +ha_800 = Equal.sym(Word(800n), WP.word_zext(528n, 272n, a528), A, word_zext_256_assoc(272n, 272n, a256))
  +hadd_an = Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, A, N)),
    Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)),
    Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)), hpost_eq)
  +hcomb_l2 = Equal.trans(Word(800n),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N), Word.mul(800n, A, N)),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N), Word.mul(800n, WP.word_zext(528n, 272n, a528), N)),
    Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), N),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N), Word.mul(800n, z, N)),
      A, WP.word_zext(528n, 272n, a528), ha_800),
    word_mul_add_coeff_800(c1s, a528, word_shr_256_to_513(to_mont_lv_c1_pre(a)), WP.word_zext(256n, 257n, a256), N,
      word_shr_256_eq_zext513(to_mont_lv_c1_pre(a)), ha_513))
  +hlhs2 = Equal.trans(Word(800n),
    Word.add(800n, Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)), Word.mul(800n, A, N)),
    Word.add(800n, T, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N), Word.mul(800n, A, N))),
    Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), N)),
    WP.word_add_assoc(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N), Word.mul(800n, A, N)),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, T, z),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N), Word.mul(800n, A, N)),
      Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), N), hcomb_l2))
  +harm_an = Equal.trans(Word(800n),
    Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)),
    Word.add(800n, Word.mul(800n, RM, A), Word.mul(800n, N, A)),
    WP.word_shl_iter(256n, 800n, A),
    Equal.trans(Word(800n),
      Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)),
      Word.add(800n, Word.mul(800n, RM, A), Word.mul(800n, A, N)),
      Word.add(800n, Word.mul(800n, RM, A), Word.mul(800n, N, A)),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, A, N)), Word.mul(800n, A, RM), Word.mul(800n, RM, A), WP.word_mul_comm(800n, A, RM)),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, RM, A), z), Word.mul(800n, A, N), Word.mul(800n, N, A), WP.word_mul_comm(800n, A, N))),
    Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, A), Word.add(800n, Word.mul(800n, RM, A), Word.mul(800n, N, A)), shl256_800_eq_rmodn_plus_n(A)))
  +hrhs2 = Equal.trans(Word(800n),
    Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)), Word.mul(800n, A, N)),
    Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, A), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
    Equal.trans(Word(800n),
      Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)), Word.mul(800n, A, N)),
      Word.add(800n, Word.mul(800n, A, RM), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c2s), N), Word.mul(800n, A, N))),
      Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
      WP.word_add_assoc(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N), Word.mul(800n, A, N)),
      Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, A, RM), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c2s), N), Word.mul(800n, A, N))),
        Word.add(800n, Word.mul(800n, A, RM), Word.add(800n, Word.mul(800n, A, N), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N))),
        Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, A, RM), z),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, c2s), N), Word.mul(800n, A, N)),
          Word.add(800n, Word.mul(800n, A, N), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
          Word.add_comm(800n, Word.mul(800n, WP.word_zext(528n, 272n, c2s), N), Word.mul(800n, A, N))),
        Equal.sym(Word(800n), Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
          Word.add(800n, Word.mul(800n, A, RM), Word.add(800n, Word.mul(800n, A, N), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N))),
          WP.word_add_assoc(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N))))),
    Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
      Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, A, N)), WP.word_shl_iter(256n, 800n, A), harm_an))
  Equal.trans(Word(800n),
    Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), N)),
    Word.add(800n, Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)), Word.mul(800n, A, N)),
    Word.add(800n, WP.word_shl_iter(256n, 800n, A), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
    Equal.sym(Word(800n), Word.add(800n, Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)), Word.mul(800n, A, N)),
      Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), N)), hlhs2),
    Equal.trans(Word(800n),
      Word.add(800n, Word.add(800n, T, Word.mul(800n, WP.word_zext(528n, 272n, c1s), N)), Word.mul(800n, A, N)),
      Word.add(800n, Word.add(800n, Word.mul(800n, A, RM), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)), Word.mul(800n, A, N)),
      Word.add(800n, WP.word_shl_iter(256n, 800n, A), Word.mul(800n, WP.word_zext(528n, 272n, c2s), N)),
      hadd_an, hrhs2))

def to_mont_lv_euclid_800.unpack(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf: MontLiftProof<512n, a, r2_mod_n_lv16()>) ->
  ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool} &
   {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
      Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)}):
  match pf:
    case MontLiftOk{_, _, _, _, +ht_lt, _}:
      +a256 = scalar16_val256(a)
      +t256 = scalar16_val256(to_mont_lv_res(a))
      +y528 = WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, a256))
      +hshl_eq = word_shl_iter_256_eq_zext528(a256)
      +heq_y = Equal.trans(Word(800n),
        Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), WP.word_zext(256n, 544n, n_val256()))),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))),
        Word.add(800n, WP.word_zext(528n, 272n, y528), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))),
        to_mont_lv_eq800(a, ha),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))),
          WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_zext(528n, 272n, y528), hshl_eq))
      +q528 = Word.sub(528n, to_mont_lv_c1_post(a), to_mont_lv_c2_post(a))
      +hsub = mod_n_eq_sub(t256, y528, to_mont_lv_c1_post(a), to_mont_lv_c2_post(a), n_val256(), ht_lt, heq_y)
      +hy_lt = Equal.trans(Bool,
        WP.word_lt(800n, WP.word_zext(528n, 272n, y528), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))),
        WP.word_lt(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, z, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))),
          WP.word_zext(528n, 272n, y528), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)),
          Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_zext(528n, 272n, y528), hshl_eq)),
        word_shl_256_lt_of_lt(a256, n_val256(), ha))
      +hq_lt = mod_n_euclid_544.q_lt_r(Word.cmp(528n, q528, WP.word_shl_k(256n, 272n, WP.word_one(272n))), t256, y528, q528, n_val256(), {==}, hy_lt, hsub)
      +hq_eq = word_lt_r256_imp_hi_zero.go(Word.cmp(272n, WP.word_hi(256n, 272n, q528), WP.word_one(272n)), q528, {==}, hq_lt)
      +hq_800 = Equal.trans(Word(800n), WP.word_zext(528n, 272n, q528),
        WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, to_mont_lv_q256(a))), WP.word_zext(256n, 544n, to_mont_lv_q256(a)),
        Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), q528, WP.word_zext(256n, 272n, to_mont_lv_q256(a)), hq_eq),
        word_zext_256_assoc(272n, 272n, to_mont_lv_q256(a)))
      +heq800 = Equal.trans(Word(800n),
        Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))),
        Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(528n, 272n, q528), WP.word_zext(256n, 544n, n_val256()))),
        WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, z, WP.word_zext(256n, 544n, n_val256()))),
          WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(528n, 272n, q528),
          Equal.sym(Word(800n), WP.word_zext(528n, 272n, q528), WP.word_zext(256n, 544n, to_mont_lv_q256(a)), hq_800)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(528n, 272n, q528), WP.word_zext(256n, 544n, n_val256()))),
          WP.word_zext(528n, 272n, y528), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)),
          hsub, Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_zext(528n, 272n, y528), hshl_eq)))
      (ht_lt, heq800)

def to_mont_lv_euclid_800(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool} &
   {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
      Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)}):
  to_mont_lv_euclid_800.unpack(a, ha, mont256s_from_rows_lift_correct(512n, a, r2_mod_n_lv16(), ha))

def to_mont_lv_euclid_544.unpack(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf: MontLiftProof<512n, a, r2_mod_n_lv16()>) ->
  {Word.add(544n, WP.word_zext(256n, 288n, scalar16_val256(to_mont_lv_res(a))),
     Word.mul(544n, WP.word_zext(256n, 288n, to_mont_lv_q256(a)), WP.word_zext(256n, 288n, n_val256()))) ==
   WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, scalar16_val256(a))) : Word(544n)}:
  match pf:
    case MontLiftOk{_, _, _, _, +ht_lt, _}:
      +a256 = scalar16_val256(a)
      +t256 = scalar16_val256(to_mont_lv_res(a))
      +y528 = WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, a256))
      +hshl_eq = word_shl_iter_256_eq_zext528(a256)
      +heq_y = Equal.trans(Word(800n),
        Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c1_post(a)), WP.word_zext(256n, 544n, n_val256()))),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))),
        Word.add(800n, WP.word_zext(528n, 272n, y528), Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))),
        to_mont_lv_eq800(a, ha),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, to_mont_lv_c2_post(a)), WP.word_zext(256n, 544n, n_val256()))),
          WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_zext(528n, 272n, y528), hshl_eq))
      +hy_lt = Equal.trans(Bool,
        WP.word_lt(800n, WP.word_zext(528n, 272n, y528), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))),
        WP.word_lt(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, z, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))),
          WP.word_zext(528n, 272n, y528), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)),
          Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), WP.word_zext(528n, 272n, y528), hshl_eq)),
        word_shl_256_lt_of_lt(a256, n_val256(), ha))
      +h544 = mod_n_euclid_544(t256, y528, to_mont_lv_c1_post(a), to_mont_lv_c2_post(a), n_val256(), ht_lt, hy_lt, heq_y)
      +hy544 = Equal.trans(Word(544n),
        WP.word_zext(528n, 16n, y528),
        WP.word_shl_k(256n, 288n, WP.word_zext(272n, 16n, WP.word_zext(256n, 16n, a256))),
        WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, a256)),
        word_zext_cat256(272n, 16n, Word.zero(256n), WP.word_zext(256n, 16n, a256)),
        Equal.cong(Word(288n), Word(544n), z => WP.word_shl_k(256n, 288n, z),
          WP.word_zext(272n, 16n, WP.word_zext(256n, 16n, a256)), WP.word_zext(256n, 32n, a256), word_zext_256_assoc(16n, 16n, a256)))
      Equal.trans(Word(544n),
        Word.add(544n, WP.word_zext(256n, 288n, t256), Word.mul(544n, WP.word_zext(256n, 288n, to_mont_lv_q256(a)), WP.word_zext(256n, 288n, n_val256()))),
        WP.word_zext(528n, 16n, y528),
        WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, a256)), h544, hy544)

def to_mont_lv_euclid_544(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Word.add(544n, WP.word_zext(256n, 288n, scalar16_val256(to_mont_lv_res(a))),
     Word.mul(544n, WP.word_zext(256n, 288n, to_mont_lv_q256(a)), WP.word_zext(256n, 288n, n_val256()))) ==
   WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, scalar16_val256(a))) : Word(544n)}:
  to_mont_lv_euclid_544.unpack(a, ha, mont256s_from_rows_lift_correct(512n, a, r2_mod_n_lv16(), ha))

def to_mont256_from_rows_eq_lv.unpack(+a: LimbVec(16n),
  pf: MontLiftProof<256n, a, r2_mod_n_lv16()>) ->
  {to_mont256_from_rows(lv16_to_scalar(a)) == lv16_to_scalar(to_mont_lv_res(a)) : Scalar.Scalar256}:
  match pf:
    case MontLiftOk{_, _, +hres_eq, _, _, _}:
      Equal.trans(Scalar.Scalar256,
        mont256s_from_rows(lv16_to_scalar(a), Scalar.r2_mod_n256()),
        mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(r2_mod_n_lv16())),
        lv16_to_scalar(to_mont_lv_res(a)),
        Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => mont256s_from_rows(lv16_to_scalar(a), z),
          Scalar.r2_mod_n256(), lv16_to_scalar(r2_mod_n_lv16()),
          Equal.sym(Scalar.Scalar256, lv16_to_scalar(r2_mod_n_lv16()), Scalar.r2_mod_n256(), lv16_r2_mod_n_eq())),
        hres_eq)

def to_mont256_from_rows_eq_lv(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {to_mont256_from_rows(lv16_to_scalar(a)) == lv16_to_scalar(to_mont_lv_res(a)) : Scalar.Scalar256}:
  to_mont256_from_rows_eq_lv.unpack(a, mont256s_from_rows_lift_correct(256n, a, r2_mod_n_lv16(), ha))

def to_mont256_from_rows_wf.unpack(+a: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  pf: MontLiftProof<256n, scalar_to_lv16(a), r2_mod_n_lv16()>) ->
  {Scalar.is_well_formed(to_mont256_from_rows(a)) == True{} : Bool}:
  match pf:
    case MontLiftOk{_, _, _, +hwf, _, _}:
      +la = scalar_to_lv16(a)
      Equal.trans(Bool,
        Scalar.is_well_formed(to_mont256_from_rows(a)),
        Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(r2_mod_n_lv16()))), True{},
        Equal.trans(Bool,
          Scalar.is_well_formed(mont256s_from_rows(a, Scalar.r2_mod_n256())),
          Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), Scalar.r2_mod_n256())),
          Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(r2_mod_n_lv16()))),
          Equal.cong(Scalar.Scalar256, Bool, z => Scalar.is_well_formed(mont256s_from_rows(z, Scalar.r2_mod_n256())), a, lv16_to_scalar(la), hea),
          Equal.cong(Scalar.Scalar256, Bool, z => Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), z)),
            Scalar.r2_mod_n256(), lv16_to_scalar(r2_mod_n_lv16()),
            Equal.sym(Scalar.Scalar256, lv16_to_scalar(r2_mod_n_lv16()), Scalar.r2_mod_n256(), lv16_r2_mod_n_eq()))),
        hwf)

def to_mont256_from_rows_wf.go(+a: Scalar.Scalar256,
  pa: ({a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool})) ->
  {Scalar.is_well_formed(to_mont256_from_rows(a)) == True{} : Bool}:
  match pa:
    case (+hea, +hlta):
      to_mont256_from_rows_wf.unpack(a, hea, mont256s_from_rows_lift_correct(256n, scalar_to_lv16(a), r2_mod_n_lv16(), hlta))

def to_mont256_from_rows_wf(+a: Scalar.Scalar256,
  +ha: {Scalar.is_well_formed(a) == True{} : Bool}) ->
  {Scalar.is_well_formed(to_mont256_from_rows(a)) == True{} : Bool}:
  to_mont256_from_rows_wf.go(a, scalar_wf_unpack(a, ha))

# --- Theorem 3: from_mont_lv_correct & from_mont256_from_rows_correct ---

def from_mont_lv_res(+a: LimbVec(16n)) -> LimbVec(16n):
  mont_res_lv(a, one_lv16())

def from_mont_lv_m256(+a: LimbVec(16n)) -> Word(256n):
  scalar16_val256(mont_m_limbs(a, one_lv16()))

def from_mont_lv_no_sub.go(ge: Bool, +a: LimbVec(16n),
  +ege: {WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, one_lv16()))) == ge : Bool},
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {mont_q_c(a, one_lv16()) == Word.zero(528n) : Word(528n)}:
  match ge:
    case False{}:
      Equal.cong(Bool, Word(528n), b => Bool.pick(Word(528n), b, WP.word_shl_k(256n, 272n, WP.word_one(272n)), Word.zero(528n)),
        WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, one_lv16()))), False{}, ege)
    case True{}:
      # Contradiction: R*f + R*n == a + m*n < R*n, yet R*f + R*n >= R*n!
      +a256 = scalar16_val256(a)
      +f256 = scalar16_val256(from_mont_lv_res(a))
      +m256 = from_mont_lv_m256(a)
      +A = WP.word_zext(256n, 544n, a256)
      +F = WP.word_zext(256n, 544n, f256)
      +N = WP.word_zext(256n, 544n, n_val256())
      +R528 = WP.word_shl_k(256n, 272n, WP.word_one(272n))
      +mc = WP.word_zext(256n, 272n, m256)
      +hqc_r = Equal.cong(Bool, Word(528n), b => Bool.pick(Word(528n), b, R528, Word.zero(528n)),
        WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, one_lv16()))), True{}, ege)
      +hmont = mont256s_800_eq(a, one_lv16(), ha)
      +ha1 = WP.word_mul_one_r(800n, A)
      +heq = Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N)),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        Equal.cong(Word(528n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, z), N)),
          R528, mont_q_c(a, one_lv16()), Equal.sym(Word(528n), mont_q_c(a, one_lv16()), R528, hqc_r)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N)),
          Word.add(800n, Word.mul(800n, A, WP.word_one(800n)), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          hmont,
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
            Word.mul(800n, A, WP.word_one(800n)), A, ha1)))
      # LHS >= R*N:
      +rf528 = WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, f256))
      +hrf = word_shl_iter_256_eq_zext528(f256)
      +hRN_le_lhs = Equal.trans(Bool,
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, R528), N))),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.add(800n, WP.word_zext(528n, 272n, rf528), Word.mul(800n, WP.word_zext(528n, 272n, R528), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, R528), N))),
          WP.word_shl_iter(256n, 800n, F), WP.word_zext(528n, 272n, rf528), hrf),
        word_add_zext528_mul_ge_r(rf528, R528, n_val256()))
      # RHS = A + mc*N < R*N: write d = R528 - mc >= 1, so d*N >= N > A, hence d*N - A >= 1 and (A + mc*N) + (d*N - A) == R*N!
      +hm_lt_r = word_zext256_lt_r528(m256)
      +hm_le_r = WP.word_lt_imp_le(528n, mc, R528, hm_lt_r)
      +d = Word.sub(528n, R528, mc)
      +hd_ge1 = word_lt_imp_sub_ge_one(528n, mc, R528, hm_lt_r)
      +h1N = Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N),
        Word.mul(800n, N, WP.word_one(800n)), N, WP.word_mul_comm(800n, WP.word_one(800n), N), WP.word_mul_one_r(800n, N))
      +hN_le_dN = Equal.trans(Bool, WP.word_le(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          N, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), N, h1N)),
        word_mul_ge_sub_800(d, WP.word_one(528n), n_val256(), hd_ge1))
      +hA_lt_N = Equal.trans(Bool, WP.word_lt(800n, A, N), WP.word_lt(256n, a256, n_val256()), True{},
        Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, A, N), Word.cmp(256n, a256, n_val256()), WP.word_cmp_zext(256n, 544n, a256, n_val256())), ha)
      +hA_lt_dN = Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, d), N)), LT{},
        WP.word_lt_le_trans.go(Word.cmp(800n, A, N), Word.cmp(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          800n, A, N, Word.mul(800n, WP.word_zext(528n, 272n, d), N), {==}, {==}, hA_lt_N, hN_le_dN))
      +rem = Word.sub(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), A)
      +hrem_ge1 = word_lt_imp_sub_ge_one(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, d), N), hA_lt_dN)
      +hrem_le_dN = WP.word_le_trans(800n, rem, Word.add(800n, rem, A), Word.mul(800n, WP.word_zext(528n, 272n, d), N),
        WP.word_le_add_r(800n, rem, A, word_sub_add_no_carry(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), A, WP.word_lt_imp_le(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, d), N), hA_lt_dN))),
        Equal.trans(Bool, WP.word_le(800n, Word.add(800n, rem, A), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)), True{},
          Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
            Word.add(800n, rem, A), Word.mul(800n, WP.word_zext(528n, 272n, d), N), WP.word_sub_add_cancel(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), A)),
          Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)), EQ{},
            WP.word_cmp_refl(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N)))))
      # R*N == mc*N + d*N == (A + mc*N) + rem
      +hnc_dm = word_sub_add_no_carry(528n, R528, mc, hm_le_r)
      +hRN_split = Equal.trans(Word(800n),
        Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
        Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, mc)), N),
        Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem),
        Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
          WP.word_zext(528n, 272n, R528), Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, mc)),
          Equal.trans(Word(800n), WP.word_zext(528n, 272n, R528), WP.word_zext(528n, 272n, Word.add(528n, d, mc)),
            Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, mc)),
            Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), R528, Word.add(528n, d, mc), Equal.sym(Word(528n), Word.add(528n, d, mc), R528, WP.word_sub_add_cancel(528n, R528, mc))),
            Equal.sym(Word(800n), Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, mc)),
              WP.word_zext(528n, 272n, Word.add(528n, d, mc)), WP.word_add_zext_no_carry(528n, 272n, d, mc, hnc_dm)))),
        Equal.trans(Word(800n),
          Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, mc)), N),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem),
          WP.word_mul_distrib_l(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, mc), N),
          Equal.trans(Word(800n),
            Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
            Word.add(800n, Word.add(800n, A, rem), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
            Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
              Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.add(800n, A, rem),
              Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.add(800n, rem, A), Word.add(800n, A, rem),
                Equal.sym(Word(800n), Word.add(800n, rem, A), Word.mul(800n, WP.word_zext(528n, 272n, d), N), WP.word_sub_add_cancel(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), A)),
                Word.add_comm(800n, rem, A))),
            Equal.trans(Word(800n),
              Word.add(800n, Word.add(800n, A, rem), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
              Word.add(800n, A, Word.add(800n, rem, Word.mul(800n, WP.word_zext(528n, 272n, mc), N))),
              Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem),
              WP.word_add_assoc(800n, A, rem, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
              Equal.trans(Word(800n),
                Word.add(800n, A, Word.add(800n, rem, Word.mul(800n, WP.word_zext(528n, 272n, mc), N))),
                Word.add(800n, A, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), rem)),
                Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem),
                Equal.cong(Word(800n), Word(800n), z => Word.add(800n, A, z),
                  Word.add(800n, rem, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
                  Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), rem),
                  Word.add_comm(800n, rem, Word.mul(800n, WP.word_zext(528n, 272n, mc), N))),
                Equal.sym(Word(800n), Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem),
                  Word.add(800n, A, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), rem)),
                  WP.word_add_assoc(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N), rem)))))))
      # No-carry for (A + mc*N) + rem: A + mc*N fits in Word(528n) -> Word(785n), and d*N fits in Word(785n)!
      +mn513 = word_mul_256_256_513(m256, n_val256())
      +a528 = WP.word_zext(256n, 272n, a256)
      +mn528 = WP.word_zext(513n, 15n, mn513)
      +am528 = Word.add(528n, a528, mn528)
      +hnc_am528 = Equal.trans(Bool, WP.word_add_carry(528n, a528, mn528),
        WP.word_add_carry(528n, WP.word_zext(513n, 15n, WP.word_zext(256n, 257n, a256)), mn528), False{},
        Equal.cong(Word(528n), Bool, z => WP.word_add_carry(528n, z, mn528),
          a528, WP.word_zext(513n, 15n, WP.word_zext(256n, 257n, a256)),
          Equal.sym(Word(528n), WP.word_zext(513n, 15n, WP.word_zext(256n, 257n, a256)), a528, word_zext_256_assoc(257n, 15n, a256))),
        word_add_carry_zext_false(513n, 14n, WP.word_zext(256n, 257n, a256), mn513))
      +hmN_eq_528 = Equal.trans(Word(800n),
        Word.mul(800n, WP.word_zext(528n, 272n, mc), N),
        Word.mul(800n, WP.word_zext(256n, 544n, m256), N),
        WP.word_zext(528n, 272n, mn528),
        Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
          WP.word_zext(528n, 272n, mc), WP.word_zext(256n, 544n, m256), word_zext_256_assoc(272n, 272n, m256)),
        word_mul_256_256_zext_528(m256, n_val256()))
      +ham_eq_785 = Equal.trans(Word(800n),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        WP.word_zext(528n, 272n, am528),
        WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)),
        Equal.trans(Word(800n),
          Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          Word.add(800n, WP.word_zext(528n, 272n, a528), WP.word_zext(528n, 272n, mn528)),
          WP.word_zext(528n, 272n, am528),
          Equal.trans(Word(800n),
            Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
            Word.add(800n, WP.word_zext(528n, 272n, a528), Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
            Word.add(800n, WP.word_zext(528n, 272n, a528), WP.word_zext(528n, 272n, mn528)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
              A, WP.word_zext(528n, 272n, a528), Equal.sym(Word(800n), WP.word_zext(528n, 272n, a528), A, word_zext_256_assoc(272n, 272n, a256))),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_zext(528n, 272n, a528), z),
              Word.mul(800n, WP.word_zext(528n, 272n, mc), N), WP.word_zext(528n, 272n, mn528), hmN_eq_528)),
          WP.word_add_zext_no_carry(528n, 272n, a528, mn528, hnc_am528)),
        Equal.sym(Word(800n), WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)), WP.word_zext(528n, 272n, am528),
          word_zext_528_assoc(257n, 15n, am528)))
      +pd785 = Word.mul.go(785n, 528n, d, WP.word_zext(256n, 529n, n_val256()), Word.zero(785n))
      +hnc_top = Equal.trans(Bool,
        WP.word_add_carry(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
        WP.word_add_carry(800n, WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)), WP.word_zext(785n, 15n, pd785)), False{},
        Equal.trans(Bool,
          WP.word_add_carry(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          WP.word_add_carry(800n, WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
          WP.word_add_carry(800n, WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)), WP.word_zext(785n, 15n, pd785)),
          Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
            Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)), ham_eq_785),
          Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, WP.word_zext(785n, 15n, WP.word_zext(528n, 257n, am528)), z),
            Word.mul(800n, WP.word_zext(528n, 272n, d), N), WP.word_zext(785n, 15n, pd785), word_mul_528_256_zext_785(d, n_val256()))),
        word_add_carry_zext_false(785n, 14n, WP.word_zext(528n, 257n, am528), pd785))
      +hnc_rem = WP.word_add_carry_mono(800n,
        Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
        rem, Word.mul(800n, WP.word_zext(528n, 272n, d), N),
        Equal.cong(Cmp, Bool, WP.cmp_is_le, Word.cmp(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N))), EQ{},
          WP.word_cmp_refl(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)))),
        hrem_le_dN, hnc_top)
      +hrhs_lt_RN = Equal.trans(Bool,
        WP.word_lt(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)),
        WP.word_lt(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), z),
          Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.add(800n, Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem), hRN_split),
        word_lt_add_pos_800(Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), rem, hnc_rem, hrem_ge1))
      +hRN_le_rhs = Equal.trans(Bool,
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N))),
        WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, R528), N))), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), z),
          Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)),
          Equal.sym(Word(800n), Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)),
            Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), heq)), hRN_le_lhs)
      +hloop = WP.word_le_lt_trans(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, mc), N)), Word.mul(800n, WP.word_zext(528n, 272n, R528), N), hRN_le_rhs, hrhs_lt_RN)
      +hbad = Equal.trans(Bool, False{}, WP.word_lt(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)), True{},
        Equal.sym(Bool, WP.word_lt(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)), False{},
          Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N), Word.mul(800n, WP.word_zext(528n, 272n, R528), N)), EQ{},
            WP.word_cmp_refl(800n, Word.mul(800n, WP.word_zext(528n, 272n, R528), N)))), hloop)
      WP.absurd_false_eq_true({mont_q_c(a, one_lv16()) == Word.zero(528n) : Word(528n)}, hbad)

def from_mont_lv_euclid_800.unpack(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf: MontLiftProof<512n, a, one_lv16()>) ->
  ({WP.word_lt(256n, scalar16_val256(from_mont_lv_res(a)), n_val256()) == True{} : Bool} &
   {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(a)))) ==
    Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(a)),
      Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(a)), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)}):
  match pf:
    case MontLiftOk{_, _, _, _, +hf_lt, _}:
      +a256 = scalar16_val256(a)
      +f256 = scalar16_val256(from_mont_lv_res(a))
      +m256 = from_mont_lv_m256(a)
      +A = WP.word_zext(256n, 544n, a256)
      +F = WP.word_zext(256n, 544n, f256)
      +N = WP.word_zext(256n, 544n, n_val256())
      +hqc0 = from_mont_lv_no_sub.go(WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, one_lv16()))), a, {==}, ha)
      +hmont = mont256s_800_eq(a, one_lv16(), ha)
      +hlhs_z = Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.zero(800n)),
        WP.word_shl_iter(256n, 800n, F),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, F), z),
          Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N), Word.zero(800n),
          Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N),
            Word.mul(800n, Word.zero(800n), N), Word.zero(800n),
            Equal.cong(Word(528n), Word(800n), z => Word.mul(800n, WP.word_zext(528n, 272n, z), N), mont_q_c(a, one_lv16()), Word.zero(528n), hqc0),
            WP.word_mul_zero_l(800n, N))),
        WP.word_add_zero_r(800n, WP.word_shl_iter(256n, 800n, F)))
      +hrhs_clean = Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, A, WP.word_one(800n)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, m256)), N)),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, m256)), N)),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(256n, 544n, m256), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, m256)), N)),
          Word.mul(800n, A, WP.word_one(800n)), A, WP.word_mul_one_r(800n, A)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, A, Word.mul(800n, z, N)),
          WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, m256)), WP.word_zext(256n, 544n, m256), word_zext_256_assoc(272n, 272n, m256)))
      +heq800 = Equal.trans(Word(800n),
        WP.word_shl_iter(256n, 800n, F),
        Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N)),
        Word.add(800n, A, Word.mul(800n, WP.word_zext(256n, 544n, m256), N)),
        Equal.sym(Word(800n), Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N)),
          WP.word_shl_iter(256n, 800n, F), hlhs_z),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, F), Word.mul(800n, WP.word_zext(528n, 272n, mont_q_c(a, one_lv16())), N)),
          Word.add(800n, Word.mul(800n, A, WP.word_one(800n)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, m256)), N)),
          Word.add(800n, A, Word.mul(800n, WP.word_zext(256n, 544n, m256), N)), hmont, hrhs_clean))
      (hf_lt, heq800)

def from_mont_lv_euclid_800(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  ({WP.word_lt(256n, scalar16_val256(from_mont_lv_res(a)), n_val256()) == True{} : Bool} &
   {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(a)))) ==
    Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(a)),
      Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(a)), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)}):
  from_mont_lv_euclid_800.unpack(a, ha, mont256s_from_rows_lift_correct(512n, a, one_lv16(), ha))

def from_mont_lv_euclid_544.unpack(+a: LimbVec(16n),
  pf: ({WP.word_lt(256n, scalar16_val256(from_mont_lv_res(a)), n_val256()) == True{} : Bool} &
       {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(a)))) ==
        Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(a)),
          Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(a)), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)})) ->
  {WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, scalar16_val256(from_mont_lv_res(a)))) ==
   Word.add(544n, WP.word_zext(256n, 288n, scalar16_val256(a)),
     Word.mul(544n, WP.word_zext(256n, 288n, from_mont_lv_m256(a)), WP.word_zext(256n, 288n, n_val256()))) : Word(544n)}:
  match pf:
    case (_, +heq800):
      +a256 = scalar16_val256(a)
      +f256 = scalar16_val256(from_mont_lv_res(a))
      +m256 = from_mont_lv_m256(a)
      +n256 = n_val256()
      +hlo = Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z),
        WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256)),
        Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256))), heq800)
      +hlo_f = Equal.trans(Word(544n),
        WP.word_lo(544n, 256n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256))),
        WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256)))),
        WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256)),
        Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z),
          WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256)),
          WP.word_zext(544n, 256n, WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256))),
          Equal.trans(Word(800n),
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256)),
            WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, f256)),
            WP.word_zext(544n, 256n, WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256))),
            word_shl_iter_256_eq_shl_k(f256),
            Equal.trans(Word(800n),
              WP.word_shl_k(256n, 544n, WP.word_zext(256n, 288n, f256)),
              WP.word_shl_k(256n, 544n, WP.word_zext(288n, 256n, WP.word_zext(256n, 32n, f256))),
              WP.word_zext(544n, 256n, WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256))),
              Equal.cong(Word(544n), Word(800n), z => WP.word_shl_k(256n, 544n, z),
                WP.word_zext(256n, 288n, f256), WP.word_zext(288n, 256n, WP.word_zext(256n, 32n, f256)),
                Equal.sym(Word(544n), WP.word_zext(288n, 256n, WP.word_zext(256n, 32n, f256)), WP.word_zext(256n, 288n, f256),
                  word_zext_256_assoc(32n, 256n, f256))),
              Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256))),
                WP.word_shl_k(256n, 544n, WP.word_zext(288n, 256n, WP.word_zext(256n, 32n, f256))),
                word_zext_cat256(288n, 256n, Word.zero(256n), WP.word_zext(256n, 32n, f256)))))),
        word_lo_zext(544n, 256n, WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256))))
      +hlo_a = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, a256)),
        WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, a256))), WP.word_zext(256n, 288n, a256),
        Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, a256), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, a256)),
          Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, a256)), WP.word_zext(256n, 544n, a256), word_zext_256_assoc(288n, 256n, a256))),
        word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, a256)))
      +hlo_m = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, m256)),
        WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, m256))), WP.word_zext(256n, 288n, m256),
        Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, m256), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, m256)),
          Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, m256)), WP.word_zext(256n, 544n, m256), word_zext_256_assoc(288n, 256n, m256))),
        word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, m256)))
      +hlo_n = Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n256)),
        WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, n256))), WP.word_zext(256n, 288n, n256),
        Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, n256), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, n256)),
          Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, n256)), WP.word_zext(256n, 544n, n256), word_zext_256_assoc(288n, 256n, n256))),
        word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, n256)))
      +hlo_mul = Equal.trans(Word(544n),
        WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256))),
        Word.mul(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, m256)), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n256))),
        Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256)),
        WP.word_lo_mul(544n, 256n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)),
        Equal.trans(Word(544n),
          Word.mul(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, m256)), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n256))),
          Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n256))),
          Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256)),
          Equal.cong(Word(544n), Word(544n), z => Word.mul(544n, z, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n256))),
            WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, m256)), WP.word_zext(256n, 288n, m256), hlo_m),
          Equal.cong(Word(544n), Word(544n), z => Word.mul(544n, WP.word_zext(256n, 288n, m256), z),
            WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, n256)), WP.word_zext(256n, 288n, n256), hlo_n)))
      +hlo_rhs = Equal.trans(Word(544n),
        WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)))),
        Word.add(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, a256)), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)))),
        Word.add(544n, WP.word_zext(256n, 288n, a256), Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256))),
        word_lo_add(544n, 256n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256))),
        Equal.trans(Word(544n),
          Word.add(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, a256)), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)))),
          Word.add(544n, WP.word_zext(256n, 288n, a256), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)))),
          Word.add(544n, WP.word_zext(256n, 288n, a256), Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256))),
          Equal.cong(Word(544n), Word(544n), z => Word.add(544n, z, WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)))),
            WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, a256)), WP.word_zext(256n, 288n, a256), hlo_a),
          Equal.cong(Word(544n), Word(544n), z => Word.add(544n, WP.word_zext(256n, 288n, a256), z),
            WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256))),
            Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256)), hlo_mul)))
      Equal.trans(Word(544n),
        WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256)),
        WP.word_lo(544n, 256n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256))),
        Word.add(544n, WP.word_zext(256n, 288n, a256), Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256))),
        Equal.sym(Word(544n), WP.word_lo(544n, 256n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256))),
          WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, f256)), hlo_f),
        Equal.trans(Word(544n),
          WP.word_lo(544n, 256n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, f256))),
          WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(256n, 544n, m256), WP.word_zext(256n, 544n, n256)))),
          Word.add(544n, WP.word_zext(256n, 288n, a256), Word.mul(544n, WP.word_zext(256n, 288n, m256), WP.word_zext(256n, 288n, n256))),
          hlo, hlo_rhs))

def from_mont_lv_euclid_544(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {WP.word_shl_k(256n, 288n, WP.word_zext(256n, 32n, scalar16_val256(from_mont_lv_res(a)))) ==
   Word.add(544n, WP.word_zext(256n, 288n, scalar16_val256(a)),
     Word.mul(544n, WP.word_zext(256n, 288n, from_mont_lv_m256(a)), WP.word_zext(256n, 288n, n_val256()))) : Word(544n)}:
  from_mont_lv_euclid_544.unpack(a, from_mont_lv_euclid_800(a, ha))

def from_mont256_from_rows_eq_lv.unpack(+a: LimbVec(16n),
  pf: MontLiftProof<256n, a, one_lv16()>) ->
  {from_mont256_from_rows(lv16_to_scalar(a)) == lv16_to_scalar(from_mont_lv_res(a)) : Scalar.Scalar256}:
  match pf:
    case MontLiftOk{_, _, +hres_eq, _, _, _}:
      Equal.trans(Scalar.Scalar256,
        mont256s_from_rows(lv16_to_scalar(a), Scalar.one256()),
        mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(one_lv16())),
        lv16_to_scalar(from_mont_lv_res(a)),
        Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => mont256s_from_rows(lv16_to_scalar(a), z),
          Scalar.one256(), lv16_to_scalar(one_lv16()),
          Equal.sym(Scalar.Scalar256, lv16_to_scalar(one_lv16()), Scalar.one256(), lv16_one_eq())),
        hres_eq)

def from_mont256_from_rows_eq_lv(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {from_mont256_from_rows(lv16_to_scalar(a)) == lv16_to_scalar(from_mont_lv_res(a)) : Scalar.Scalar256}:
  from_mont256_from_rows_eq_lv.unpack(a, mont256s_from_rows_lift_correct(256n, a, one_lv16(), ha))

def from_mont256_from_rows_wf.unpack(+a: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  pf: MontLiftProof<256n, scalar_to_lv16(a), one_lv16()>) ->
  {Scalar.is_well_formed(from_mont256_from_rows(a)) == True{} : Bool}:
  match pf:
    case MontLiftOk{_, _, _, +hwf, _, _}:
      +la = scalar_to_lv16(a)
      Equal.trans(Bool,
        Scalar.is_well_formed(from_mont256_from_rows(a)),
        Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(one_lv16()))), True{},
        Equal.trans(Bool,
          Scalar.is_well_formed(mont256s_from_rows(a, Scalar.one256())),
          Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), Scalar.one256())),
          Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(one_lv16()))),
          Equal.cong(Scalar.Scalar256, Bool, z => Scalar.is_well_formed(mont256s_from_rows(z, Scalar.one256())), a, lv16_to_scalar(la), hea),
          Equal.cong(Scalar.Scalar256, Bool, z => Scalar.is_well_formed(mont256s_from_rows(lv16_to_scalar(la), z)),
            Scalar.one256(), lv16_to_scalar(one_lv16()),
            Equal.sym(Scalar.Scalar256, lv16_to_scalar(one_lv16()), Scalar.one256(), lv16_one_eq()))),
        hwf)

def from_mont256_from_rows_wf.go(+a: Scalar.Scalar256,
  pa: ({a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool})) ->
  {Scalar.is_well_formed(from_mont256_from_rows(a)) == True{} : Bool}:
  match pa:
    case (+hea, +hlta):
      from_mont256_from_rows_wf.unpack(a, hea, mont256s_from_rows_lift_correct(256n, scalar_to_lv16(a), one_lv16(), hlta))

def from_mont256_from_rows_wf(+a: Scalar.Scalar256,
  +ha: {Scalar.is_well_formed(a) == True{} : Bool}) ->
  {Scalar.is_well_formed(from_mont256_from_rows(a)) == True{} : Bool}:
  from_mont256_from_rows_wf.go(a, scalar_wf_unpack(a, ha))

# --- Theorems 4 & 5: from_to_mont256_roundtrip and to_from_mont256_roundtrip ---

def from_to_mont_lv_roundtrip.step2(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  +ht_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
             Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
           WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)},
  pf2: ({WP.word_lt(256n, scalar16_val256(from_mont_lv_res(to_mont_lv_res(a))), n_val256()) == True{} : Bool} &
        {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(to_mont_lv_res(a))))) ==
         Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
           Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(to_mont_lv_res(a))), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)})) ->
  {from_mont_lv_res(to_mont_lv_res(a)) == a : LimbVec(16n)}:
  match pf2:
    case (+hz_lt, +hz_eq):
      +t = to_mont_lv_res(a)
      +z = from_mont_lv_res(t)
      +a256 = scalar16_val256(a)
      +t256 = scalar16_val256(t)
      +z256 = scalar16_val256(z)
      +qa = to_mont_lv_q256(a)
      +mt = from_mont_lv_m256(t)
      +N = WP.word_zext(256n, 544n, n_val256())
      +z785 = WP.word_zext(256n, 529n, z256)
      +a785 = WP.word_zext(256n, 529n, a256)
      +heq_r = Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, z785)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qa)), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, a785)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, mt)), N)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, z785)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qa)), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qa)), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
          Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_shl_iter(256n, 800n, u), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qa)), N)),
            WP.word_zext(785n, 15n, z785), WP.word_zext(256n, 544n, z256), word_zext_256_assoc(529n, 15n, z256)),
          Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)), Word.mul(800n, u, N)),
            WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qa)), WP.word_zext(256n, 544n, qa), word_zext_256_assoc(272n, 272n, qa))),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, a785)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, mt)), N)),
          Equal.trans(Word(800n),
            Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
            Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
            Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
            Equal.cong(Word(800n), Word(800n), u => Word.add(800n, u, Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
              WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, z256)),
              Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)), hz_eq),
            Equal.trans(Word(800n),
              Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
              Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
              Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
              Equal.trans(Word(800n),
                Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
                Word.add(800n, WP.word_zext(256n, 544n, t256), Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, mt), N), Word.mul(800n, WP.word_zext(256n, 544n, qa), N))),
                Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
                WP.word_add_assoc(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, mt), N), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
                Equal.trans(Word(800n),
                  Word.add(800n, WP.word_zext(256n, 544n, t256), Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, mt), N), Word.mul(800n, WP.word_zext(256n, 544n, qa), N))),
                  Word.add(800n, WP.word_zext(256n, 544n, t256), Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qa), N), Word.mul(800n, WP.word_zext(256n, 544n, mt), N))),
                  Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
                  Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_zext(256n, 544n, t256), u),
                    Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, mt), N), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
                    Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qa), N), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
                    Word.add_comm(800n, Word.mul(800n, WP.word_zext(256n, 544n, mt), N), Word.mul(800n, WP.word_zext(256n, 544n, qa), N))),
                  Equal.sym(Word(800n), Word.add(800n, Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
                    Word.add(800n, WP.word_zext(256n, 544n, t256), Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qa), N), Word.mul(800n, WP.word_zext(256n, 544n, mt), N))),
                    WP.word_add_assoc(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, qa), N), Word.mul(800n, WP.word_zext(256n, 544n, mt), N))))),
              Equal.cong(Word(800n), Word(800n), u => Word.add(800n, u, Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
                Word.add(800n, WP.word_zext(256n, 544n, t256), Word.mul(800n, WP.word_zext(256n, 544n, qa), N)),
                WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), ht_eq))),
          Equal.trans(Word(800n),
            Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, a256)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
            Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, a785)), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
            Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, a785)), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, mt)), N)),
            Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_shl_iter(256n, 800n, u), Word.mul(800n, WP.word_zext(256n, 544n, mt), N)),
              WP.word_zext(256n, 544n, a256), WP.word_zext(785n, 15n, a785), Equal.sym(Word(800n), WP.word_zext(785n, 15n, a785), WP.word_zext(256n, 544n, a256), word_zext_256_assoc(529n, 15n, a256))),
            Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, a785)), Word.mul(800n, u, N)),
              WP.word_zext(256n, 544n, mt), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, mt)),
              Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, mt)), WP.word_zext(256n, 544n, mt), word_zext_256_assoc(272n, 272n, mt))))))
      +hcanc = odd_cancel_shl_k_256_256(256n, z256, a256, WP.word_zext(256n, 272n, qa), WP.word_zext(256n, 272n, mt), n_val256(), n_lsb_true(),
        {==}, {==}, heq_r)
      +hmod = Equal.trans(Word(800n),
        Word.add(800n, WP.word_zext(256n, 544n, z256), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, qa))), N)),
        Word.add(800n, WP.word_zext(785n, 15n, z785), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, qa))), N)),
        Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, mt))), N)),
        Equal.cong(Word(800n), Word(800n), u => Word.add(800n, u, Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, qa))), N)),
          WP.word_zext(256n, 544n, z256), WP.word_zext(785n, 15n, z785), Equal.sym(Word(800n), WP.word_zext(785n, 15n, z785), WP.word_zext(256n, 544n, z256), word_zext_256_assoc(529n, 15n, z256))),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_zext(785n, 15n, z785), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, qa))), N)),
          Word.add(800n, WP.word_zext(785n, 15n, a785), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, mt))), N)),
          Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, mt))), N)),
          hcanc,
          Equal.cong(Word(800n), Word(800n), u => Word.add(800n, u, Word.mul(800n, WP.word_zext(528n, 272n, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, mt))), N)),
            WP.word_zext(785n, 15n, a785), WP.word_zext(256n, 544n, a256), word_zext_256_assoc(529n, 15n, a256))))
      +hz_eq_a = mod_n_unique_lt_n(z256, a256, word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, qa)),
        word_shr_iter(256n, 527n, WP.word_zext(256n, 272n, mt)), n_val256(), hz_lt, ha, hmod)
      pack_limbs_inj(16n, z, a, hz_eq_a)

def from_to_mont_lv_roundtrip.step1(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf1: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool} &
        {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
           Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
         WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)})) ->
  {from_mont_lv_res(to_mont_lv_res(a)) == a : LimbVec(16n)}:
  match pf1:
    case (+ht_lt, +ht_eq):
      from_to_mont_lv_roundtrip.step2(a, ha, ht_eq, from_mont_lv_euclid_800(to_mont_lv_res(a), ht_lt))

def from_to_mont_lv_roundtrip(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {from_mont_lv_res(to_mont_lv_res(a)) == a : LimbVec(16n)}:
  from_to_mont_lv_roundtrip.step1(a, ha, to_mont_lv_euclid_800(a, ha))

def from_to_mont256_roundtrip.step2(+s: Scalar.Scalar256,
  +hes: {s == lv16_to_scalar(scalar_to_lv16(s)) : Scalar.Scalar256},
  +hlts: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(s)), n_val256()) == True{} : Bool},
  pf1: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(scalar_to_lv16(s))), n_val256()) == True{} : Bool} &
        {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(scalar_to_lv16(s)))),
           Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(scalar_to_lv16(s))), WP.word_zext(256n, 544n, n_val256()))) ==
         WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(scalar_to_lv16(s)))) : Word(800n)})) ->
  {from_mont256_from_rows(to_mont256_from_rows(s)) == s : Scalar.Scalar256}:
  match pf1:
    case (+ht_lt, _):
      +a = scalar_to_lv16(s)
      +t = to_mont_lv_res(a)
      Equal.trans(Scalar.Scalar256,
        from_mont256_from_rows(to_mont256_from_rows(s)),
        from_mont256_from_rows(lv16_to_scalar(t)), s,
        Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => from_mont256_from_rows(z),
          to_mont256_from_rows(s), lv16_to_scalar(t),
          Equal.trans(Scalar.Scalar256, to_mont256_from_rows(s), to_mont256_from_rows(lv16_to_scalar(a)), lv16_to_scalar(t),
            Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => to_mont256_from_rows(z), s, lv16_to_scalar(a), hes),
            to_mont256_from_rows_eq_lv(a, hlts))),
        Equal.trans(Scalar.Scalar256,
          from_mont256_from_rows(lv16_to_scalar(t)),
          lv16_to_scalar(from_mont_lv_res(t)), s,
          from_mont256_from_rows_eq_lv(t, ht_lt),
          Equal.trans(Scalar.Scalar256, lv16_to_scalar(from_mont_lv_res(t)), lv16_to_scalar(a), s,
            Equal.cong(LimbVec(16n), Scalar.Scalar256, z => lv16_to_scalar(z), from_mont_lv_res(t), a, from_to_mont_lv_roundtrip(a, hlts)),
            Equal.sym(Scalar.Scalar256, s, lv16_to_scalar(a), hes))))

def from_to_mont256_roundtrip.go(+s: Scalar.Scalar256,
  ps: ({s == lv16_to_scalar(scalar_to_lv16(s)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(s)), n_val256()) == True{} : Bool})) ->
  {from_mont256_from_rows(to_mont256_from_rows(s)) == s : Scalar.Scalar256}:
  match ps:
    case (+hes, +hlts):
      from_to_mont256_roundtrip.step2(s, hes, hlts, to_mont_lv_euclid_800(scalar_to_lv16(s), hlts))

def from_to_mont256_roundtrip(+s: Scalar.Scalar256,
  +hs: {Scalar.is_well_formed(s) == True{} : Bool}) ->
  {from_mont256_from_rows(to_mont256_from_rows(s)) == s : Scalar.Scalar256}:
  from_to_mont256_roundtrip.go(s, scalar_wf_unpack(s, hs))

def to_from_mont_lv_roundtrip.step2(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  +hf_eq: {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(a)))) ==
           Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(a)),
             Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(a)), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)},
  pf2: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(from_mont_lv_res(a))), n_val256()) == True{} : Bool} &
        {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(from_mont_lv_res(a)))),
           Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(from_mont_lv_res(a))), WP.word_zext(256n, 544n, n_val256()))) ==
         WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(a)))) : Word(800n)})) ->
  {to_mont_lv_res(from_mont_lv_res(a)) == a : LimbVec(16n)}:
  match pf2:
    case (+hw_lt, +hw_eq):
      +f = from_mont_lv_res(a)
      +w = to_mont_lv_res(f)
      +a256 = scalar16_val256(a)
      +w256 = scalar16_val256(w)
      +qf = to_mont_lv_q256(f)
      +ma = from_mont_lv_m256(a)
      +N = WP.word_zext(256n, 544n, n_val256())
      +heq = Equal.trans(Word(800n),
        Word.add(800n, WP.word_zext(256n, 544n, w256), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qf)), N)),
        Word.add(800n, WP.word_zext(256n, 544n, w256), Word.mul(800n, WP.word_zext(256n, 544n, qf), N)),
        Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, ma)), N)),
        Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_zext(256n, 544n, w256), Word.mul(800n, u, N)),
          WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, qf)), WP.word_zext(256n, 544n, qf), word_zext_256_assoc(272n, 272n, qf)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_zext(256n, 544n, w256), Word.mul(800n, WP.word_zext(256n, 544n, qf), N)),
          WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(f))),
          Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, ma)), N)),
          hw_eq,
          Equal.trans(Word(800n),
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(f))),
            Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(256n, 544n, ma), N)),
            Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, ma)), N)),
            hf_eq,
            Equal.cong(Word(800n), Word(800n), u => Word.add(800n, WP.word_zext(256n, 544n, a256), Word.mul(800n, u, N)),
              WP.word_zext(256n, 544n, ma), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, ma)),
              Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, ma)), WP.word_zext(256n, 544n, ma), word_zext_256_assoc(272n, 272n, ma))))))
      +hw_eq_a = mod_n_unique_lt_n(w256, a256, WP.word_zext(256n, 272n, qf), WP.word_zext(256n, 272n, ma), n_val256(), hw_lt, ha, heq)
      pack_limbs_inj(16n, w, a, hw_eq_a)

def to_from_mont_lv_roundtrip.step1(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf1: ({WP.word_lt(256n, scalar16_val256(from_mont_lv_res(a)), n_val256()) == True{} : Bool} &
        {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(a)))) ==
         Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(a)),
           Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(a)), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)})) ->
  {to_mont_lv_res(from_mont_lv_res(a)) == a : LimbVec(16n)}:
  match pf1:
    case (+hf_lt, +hf_eq):
      to_from_mont_lv_roundtrip.step2(a, ha, hf_eq, to_mont_lv_euclid_800(from_mont_lv_res(a), hf_lt))

def to_from_mont_lv_roundtrip(+a: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {to_mont_lv_res(from_mont_lv_res(a)) == a : LimbVec(16n)}:
  to_from_mont_lv_roundtrip.step1(a, ha, from_mont_lv_euclid_800(a, ha))

def to_from_mont256_roundtrip.step2(+s: Scalar.Scalar256,
  +hes: {s == lv16_to_scalar(scalar_to_lv16(s)) : Scalar.Scalar256},
  +hlts: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(s)), n_val256()) == True{} : Bool},
  pf1: ({WP.word_lt(256n, scalar16_val256(from_mont_lv_res(scalar_to_lv16(s))), n_val256()) == True{} : Bool} &
        {WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(from_mont_lv_res(scalar_to_lv16(s))))) ==
         Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(scalar_to_lv16(s))),
           Word.mul(800n, WP.word_zext(256n, 544n, from_mont_lv_m256(scalar_to_lv16(s))), WP.word_zext(256n, 544n, n_val256()))) : Word(800n)})) ->
  {to_mont256_from_rows(from_mont256_from_rows(s)) == s : Scalar.Scalar256}:
  match pf1:
    case (+hf_lt, _):
      +a = scalar_to_lv16(s)
      +f = from_mont_lv_res(a)
      Equal.trans(Scalar.Scalar256,
        to_mont256_from_rows(from_mont256_from_rows(s)),
        to_mont256_from_rows(lv16_to_scalar(f)), s,
        Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => to_mont256_from_rows(z),
          from_mont256_from_rows(s), lv16_to_scalar(f),
          Equal.trans(Scalar.Scalar256, from_mont256_from_rows(s), from_mont256_from_rows(lv16_to_scalar(a)), lv16_to_scalar(f),
            Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => from_mont256_from_rows(z), s, lv16_to_scalar(a), hes),
            from_mont256_from_rows_eq_lv(a, hlts))),
        Equal.trans(Scalar.Scalar256,
          to_mont256_from_rows(lv16_to_scalar(f)),
          lv16_to_scalar(to_mont_lv_res(f)), s,
          to_mont256_from_rows_eq_lv(f, hf_lt),
          Equal.trans(Scalar.Scalar256, lv16_to_scalar(to_mont_lv_res(f)), lv16_to_scalar(a), s,
            Equal.cong(LimbVec(16n), Scalar.Scalar256, z => lv16_to_scalar(z), to_mont_lv_res(f), a, to_from_mont_lv_roundtrip(a, hlts)),
            Equal.sym(Scalar.Scalar256, s, lv16_to_scalar(a), hes))))

def to_from_mont256_roundtrip.go(+s: Scalar.Scalar256,
  ps: ({s == lv16_to_scalar(scalar_to_lv16(s)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(s)), n_val256()) == True{} : Bool})) ->
  {to_mont256_from_rows(from_mont256_from_rows(s)) == s : Scalar.Scalar256}:
  match ps:
    case (+hes, +hlts):
      to_from_mont256_roundtrip.step2(s, hes, hlts, from_mont_lv_euclid_800(scalar_to_lv16(s), hlts))

def to_from_mont256_roundtrip(+s: Scalar.Scalar256,
  +hs: {Scalar.is_well_formed(s) == True{} : Bool}) ->
  {to_mont256_from_rows(from_mont256_from_rows(s)) == s : Scalar.Scalar256}:
  to_from_mont256_roundtrip.go(s, scalar_wf_unpack(s, hs))


# --- Theorem 6: mul256s_from_rows (canonical well-formed & Euclidean mod-n equation in Word(544n)) ---

def word_mul_256_lt_rn(+a: Word(256n), +b: Word(256n),
  +ha: {WP.word_lt(256n, a, n_val256()) == True{} : Bool}) ->
  {WP.word_lt(800n, Word.mul(800n, WP.word_zext(256n, 544n, a), WP.word_zext(256n, 544n, b)),
                    WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, n_val256()))) == True{} : Bool}:
  +A = WP.word_zext(256n, 544n, a)
  +B = WP.word_zext(256n, 544n, b)
  +N = WP.word_zext(256n, 544n, n_val256())
  +a528 = WP.word_zext(256n, 272n, a)
  +b528 = WP.word_zext(256n, 272n, b)
  +n528 = WP.word_zext(256n, 272n, n_val256())
  +R528 = WP.word_shl_k(256n, 272n, WP.word_one(272n))
  # Step 1: A * B <= N * B
  +ha_le_n528 = WP.word_lt_imp_le(528n, a528, n528,
    Equal.trans(Bool, WP.word_lt(528n, a528, n528), WP.word_lt(256n, a, n_val256()), True{},
      Equal.cong(Cmp, Bool, WP.cmp_is_lt, Word.cmp(528n, a528, n528), Word.cmp(256n, a, n_val256()), WP.word_cmp_zext(256n, 272n, a, n_val256())), ha))
  +hAB_le_NB = Equal.trans(Bool,
    WP.word_le(800n, Word.mul(800n, A, B), Word.mul(800n, N, B)),
    WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, a528), B), Word.mul(800n, WP.word_zext(528n, 272n, n528), B)), True{},
    Equal.trans(Bool,
      WP.word_le(800n, Word.mul(800n, A, B), Word.mul(800n, N, B)),
      WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, a528), B), Word.mul(800n, N, B)),
      WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, a528), B), Word.mul(800n, WP.word_zext(528n, 272n, n528), B)),
      Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, z, B), Word.mul(800n, N, B)),
        A, WP.word_zext(528n, 272n, a528), Equal.sym(Word(800n), WP.word_zext(528n, 272n, a528), A, word_zext_256_assoc(272n, 272n, a))),
      Equal.cong(Word(800n), Bool, z => WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, a528), B), Word.mul(800n, z, B)),
        N, WP.word_zext(528n, 272n, n528), Equal.sym(Word(800n), WP.word_zext(528n, 272n, n528), N, word_zext_256_assoc(272n, 272n, n_val256())))),
    word_mul_ge_sub_800(n528, a528, b, ha_le_n528))
  # Step 2: N * B == b528 * N < b528 * N + d * N == R * N == shl_iter(256n, 800n, N)
  +hb_lt_r = word_zext256_lt_r528(b)
  +hb_le_r = WP.word_lt_imp_le(528n, b528, R528, hb_lt_r)
  +d = Word.sub(528n, R528, b528)
  +hd_ge1 = word_lt_imp_sub_ge_one(528n, b528, R528, hb_lt_r)
  +h1N = Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N),
    Word.mul(800n, N, WP.word_one(800n)), N, WP.word_mul_comm(800n, WP.word_one(800n), N), WP.word_mul_one_r(800n, N))
  +hdN_ge1 = WP.word_le_trans(800n, WP.word_one(800n), N, Word.mul(800n, WP.word_zext(528n, 272n, d), N),
    n_ge_one_800(),
    Equal.trans(Bool, WP.word_le(800n, N, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
      WP.word_le(800n, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)), True{},
      Equal.cong(Word(800n), Bool, z => WP.word_le(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
        N, Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, WP.word_one(528n)), N), N, h1N)),
      word_mul_ge_sub_800(d, WP.word_one(528n), n_val256(), hd_ge1)))
  +pb785 = Word.mul.go(785n, 528n, b528, WP.word_zext(256n, 529n, n_val256()), Word.zero(785n))
  +pd785 = Word.mul.go(785n, 528n, d, WP.word_zext(256n, 529n, n_val256()), Word.zero(785n))
  +hnc = Equal.trans(Bool,
    WP.word_add_carry(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
    WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), WP.word_zext(785n, 15n, pd785)), False{},
    Equal.trans(Bool,
      WP.word_add_carry(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
      WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
      WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), WP.word_zext(785n, 15n, pd785)),
      Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
        Word.mul(800n, WP.word_zext(528n, 272n, b528), N), WP.word_zext(785n, 15n, pb785), word_mul_528_256_zext_785(b528, n_val256())),
      Equal.cong(Word(800n), Bool, z => WP.word_add_carry(800n, WP.word_zext(785n, 15n, pb785), z),
        Word.mul(800n, WP.word_zext(528n, 272n, d), N), WP.word_zext(785n, 15n, pd785), word_mul_528_256_zext_785(d, n_val256()))),
    word_add_carry_zext_false(785n, 14n, pb785, pd785))
  +hnc_db = word_sub_add_no_carry(528n, R528, b528, hb_le_r)
  +hRN_eq = Equal.trans(Word(800n),
    Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
    Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
    WP.word_shl_iter(256n, 800n, N),
    Equal.trans(Word(800n),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
      Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, b528), N)),
      Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
      Word.add_comm(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
      Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, b528), N)),
        Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, b528)), N),
        Word.mul(800n, WP.word_zext(528n, 272n, R528), N),
        Equal.sym(Word(800n), Word.mul(800n, Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, b528)), N),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, d), N), Word.mul(800n, WP.word_zext(528n, 272n, b528), N)),
          WP.word_mul_distrib_l(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, b528), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
          Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, b528)), WP.word_zext(528n, 272n, R528),
          Equal.trans(Word(800n), Word.add(800n, WP.word_zext(528n, 272n, d), WP.word_zext(528n, 272n, b528)),
            WP.word_zext(528n, 272n, Word.add(528n, d, b528)), WP.word_zext(528n, 272n, R528),
            WP.word_add_zext_no_carry(528n, 272n, d, b528, hnc_db),
            Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), Word.add(528n, d, b528), R528, WP.word_sub_add_cancel(528n, R528, b528)))))),
    word_mul_shl_k_one(256n, 543n, N))
  +hbN_eq_NB = Equal.trans(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, B, N), Word.mul(800n, N, B),
    Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N), WP.word_zext(528n, 272n, b528), B, word_zext_256_assoc(272n, 272n, b)),
    WP.word_mul_comm(800n, B, N))
  +hNB_lt_RN = Equal.trans(Bool,
    WP.word_lt(800n, Word.mul(800n, N, B), WP.word_shl_iter(256n, 800n, N)),
    WP.word_lt(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N))), True{},
    Equal.trans(Bool,
      WP.word_lt(800n, Word.mul(800n, N, B), WP.word_shl_iter(256n, 800n, N)),
      WP.word_lt(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), WP.word_shl_iter(256n, 800n, N)),
      WP.word_lt(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N))),
      Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, z, WP.word_shl_iter(256n, 800n, N)), Word.mul(800n, N, B), Word.mul(800n, WP.word_zext(528n, 272n, b528), N),
        Equal.sym(Word(800n), Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, N, B), hbN_eq_NB)),
      Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), z), WP.word_shl_iter(256n, 800n, N),
        Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)),
        Equal.sym(Word(800n), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N)), WP.word_shl_iter(256n, 800n, N), hRN_eq))),
    word_lt_add_pos_800(Word.mul(800n, WP.word_zext(528n, 272n, b528), N), Word.mul(800n, WP.word_zext(528n, 272n, d), N), hnc, hdN_ge1))
  WP.word_le_lt_trans(800n, Word.mul(800n, A, B), Word.mul(800n, N, B), WP.word_shl_iter(256n, 800n, N), hAB_le_NB, hNB_lt_RN)

def mul256s_lv_res(+a: LimbVec(16n), +b: LimbVec(16n)) -> LimbVec(16n):
  to_mont_lv_res(mont_res_lv(a, b))

def mul256s_lv_c1(+a: LimbVec(16n), +b: LimbVec(16n)) -> Word(528n):
  Word.add(528n, WP.word_zext(256n, 272n, to_mont_lv_q256(mont_res_lv(a, b))), mont_q_c(a, b))

def mul256s_lv_c2(+a: LimbVec(16n), +b: LimbVec(16n)) -> Word(528n):
  WP.word_zext(256n, 272n, scalar16_val256(mont_m_limbs(a, b)))

def mul256s_lv_q256(+a: LimbVec(16n), +b: LimbVec(16n)) -> Word(256n):
  WP.word_lo(256n, 272n, Word.sub(528n, mul256s_lv_c1(a, b), mul256s_lv_c2(a, b)))

def mul256s_lv_euclid_800.step2(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf_v: ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(a, b)), n_val256()) == True{} : Bool} &
         {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
            Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(mont_res_lv(a, b))), WP.word_zext(256n, 544n, n_val256()))) ==
          WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(mont_res_lv(a, b)))) : Word(800n)})) ->
  ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(a, b)), n_val256()) == True{} : Bool} &
   {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
      Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
    Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)}):
  match pf_v:
    case (+hv_lt, +hv_eq):
      +a256 = scalar16_val256(a)
      +b256 = scalar16_val256(b)
      +u = mont_res_lv(a, b)
      +u256 = scalar16_val256(u)
      +v256 = scalar16_val256(mul256s_lv_res(a, b))
      +qu = to_mont_lv_q256(u)
      +qu528 = WP.word_zext(256n, 272n, qu)
      +qc = mont_q_c(a, b)
      +c1 = mul256s_lv_c1(a, b)
      +c2 = mul256s_lv_c2(a, b)
      +A = WP.word_zext(256n, 544n, a256)
      +B = WP.word_zext(256n, 544n, b256)
      +V = WP.word_zext(256n, 544n, v256)
      +N = WP.word_zext(256n, 544n, n_val256())
      +hmont = mont256s_800_eq(a, b, ha)
      +hqu_513 = Equal.sym(Word(528n), WP.word_zext(513n, 15n, WP.word_zext(256n, 257n, qu)), qu528, word_zext_256_assoc(257n, 15n, qu))
      +hqc_513 = mont_q_c_eq_zext513.go(WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(a, b))))
      +hcomb = Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qu), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
        Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qu528), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
        Word.mul(800n, WP.word_zext(528n, 272n, c1), N),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, z, N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
          WP.word_zext(256n, 544n, qu), WP.word_zext(528n, 272n, qu528), Equal.sym(Word(800n), WP.word_zext(528n, 272n, qu528), WP.word_zext(256n, 544n, qu), word_zext_256_assoc(272n, 272n, qu))),
        word_mul_add_coeff_800(qu528, qc, WP.word_zext(256n, 257n, qu), mont_q_c_513(a, b), N, hqu_513, hqc_513))
      +y528 = WP.word_zext(513n, 15n, word_mul_256_256_513(a256, b256))
      +hab_y = word_mul_256_256_zext_528(a256, b256)
      +heq_y = Equal.trans(Word(800n),
        Word.add(800n, V, Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
        Word.add(800n, Word.mul(800n, A, B), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
        Word.add(800n, WP.word_zext(528n, 272n, y528), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
        Equal.trans(Word(800n),
          Word.add(800n, V, Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
          Word.add(800n, Word.add(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, qu), N)), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
          Word.add(800n, Word.mul(800n, A, B), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
          Equal.trans(Word(800n),
            Word.add(800n, V, Word.mul(800n, WP.word_zext(528n, 272n, c1), N)),
            Word.add(800n, V, Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qu), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N))),
            Word.add(800n, Word.add(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, qu), N)), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, V, z), Word.mul(800n, WP.word_zext(528n, 272n, c1), N),
              Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qu), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
              Equal.sym(Word(800n), Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qu), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
                Word.mul(800n, WP.word_zext(528n, 272n, c1), N), hcomb)),
            Equal.sym(Word(800n), Word.add(800n, Word.add(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, qu), N)), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
              Word.add(800n, V, Word.add(800n, Word.mul(800n, WP.word_zext(256n, 544n, qu), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N))),
              WP.word_add_assoc(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, qu), N), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)))),
          Equal.trans(Word(800n),
            Word.add(800n, Word.add(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, qu), N)), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
            Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, u256)), Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
            Word.add(800n, Word.mul(800n, A, B), Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, qc), N)),
              Word.add(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, qu), N)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, u256)), hv_eq),
            hmont)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, c2), N)),
          Word.mul(800n, A, B), WP.word_zext(528n, 272n, y528), hab_y))
      +q528 = Word.sub(528n, c1, c2)
      +hsub = mod_n_eq_sub(v256, y528, c1, c2, n_val256(), hv_lt, heq_y)
      +hy_lt = Equal.trans(Bool,
        WP.word_lt(800n, WP.word_zext(528n, 272n, y528), WP.word_shl_iter(256n, 800n, N)),
        WP.word_lt(800n, Word.mul(800n, A, B), WP.word_shl_iter(256n, 800n, N)), True{},
        Equal.cong(Word(800n), Bool, z => WP.word_lt(800n, z, WP.word_shl_iter(256n, 800n, N)),
          WP.word_zext(528n, 272n, y528), Word.mul(800n, A, B), Equal.sym(Word(800n), Word.mul(800n, A, B), WP.word_zext(528n, 272n, y528), hab_y)),
        word_mul_256_lt_rn(a256, b256, ha))
      +hq_lt = mod_n_euclid_544.q_lt_r(Word.cmp(528n, q528, WP.word_shl_k(256n, 272n, WP.word_one(272n))), v256, y528, q528, n_val256(), {==}, hy_lt, hsub)
      +hq_eq = word_lt_r256_imp_hi_zero.go(Word.cmp(272n, WP.word_hi(256n, 272n, q528), WP.word_one(272n)), q528, {==}, hq_lt)
      +hq_800 = Equal.trans(Word(800n), WP.word_zext(528n, 272n, q528),
        WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, mul256s_lv_q256(a, b))), WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)),
        Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z), q528, WP.word_zext(256n, 272n, mul256s_lv_q256(a, b)), hq_eq),
        word_zext_256_assoc(272n, 272n, mul256s_lv_q256(a, b)))
      +heq800 = Equal.trans(Word(800n),
        Word.add(800n, V, Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), N)),
        Word.add(800n, V, Word.mul(800n, WP.word_zext(528n, 272n, q528), N)),
        Word.mul(800n, A, B),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, V, Word.mul(800n, z, N)),
          WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(528n, 272n, q528),
          Equal.sym(Word(800n), WP.word_zext(528n, 272n, q528), WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), hq_800)),
        Equal.trans(Word(800n), Word.add(800n, V, Word.mul(800n, WP.word_zext(528n, 272n, q528), N)),
          WP.word_zext(528n, 272n, y528), Word.mul(800n, A, B), hsub,
          Equal.sym(Word(800n), Word.mul(800n, A, B), WP.word_zext(528n, 272n, y528), hab_y)))
      (hv_lt, heq800)

def mul256s_lv_euclid_800.step1(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  pf_u: MontLiftProof<512n, a, b>) ->
  ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(a, b)), n_val256()) == True{} : Bool} &
   {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
      Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
    Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)}):
  match pf_u:
    case MontLiftOk{_, _, _, _, +hu_lt, _}:
      mul256s_lv_euclid_800.step2(a, b, ha, to_mont_lv_euclid_800(mont_res_lv(a, b), hu_lt))

def mul256s_lv_euclid_800(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(a, b)), n_val256()) == True{} : Bool} &
   {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
      Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
    Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)}):
  mul256s_lv_euclid_800.step1(a, b, ha, mont256s_from_rows_lift_correct(512n, a, b, ha))

def word_lo_544_zext256(+x: Word(256n)) ->
  {WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)) == WP.word_zext(256n, 288n, x) : Word(544n)}:
  Equal.trans(Word(544n), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)),
    WP.word_lo(544n, 256n, WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, x))), WP.word_zext(256n, 288n, x),
    Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z), WP.word_zext(256n, 544n, x), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, x)),
      Equal.sym(Word(800n), WP.word_zext(544n, 256n, WP.word_zext(256n, 288n, x)), WP.word_zext(256n, 544n, x), word_zext_256_assoc(288n, 256n, x))),
    word_lo_zext(544n, 256n, WP.word_zext(256n, 288n, x)))

def word_lo_544_mul256(+x: Word(256n), +y: Word(256n)) ->
  {WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, x), WP.word_zext(256n, 544n, y))) ==
    Word.mul(544n, WP.word_zext(256n, 288n, x), WP.word_zext(256n, 288n, y)) : Word(544n)}:
  Equal.trans(Word(544n),
    WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, x), WP.word_zext(256n, 544n, y))),
    Word.mul(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, y))),
    Word.mul(544n, WP.word_zext(256n, 288n, x), WP.word_zext(256n, 288n, y)),
    WP.word_lo_mul(544n, 256n, WP.word_zext(256n, 544n, x), WP.word_zext(256n, 544n, y)),
    Equal.trans(Word(544n),
      Word.mul(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, y))),
      Word.mul(544n, WP.word_zext(256n, 288n, x), WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, y))),
      Word.mul(544n, WP.word_zext(256n, 288n, x), WP.word_zext(256n, 288n, y)),
      Equal.cong(Word(544n), Word(544n), z => Word.mul(544n, z, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, y))),
        WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, x)), WP.word_zext(256n, 288n, x), word_lo_544_zext256(x)),
      Equal.cong(Word(544n), Word(544n), z => Word.mul(544n, WP.word_zext(256n, 288n, x), z),
        WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, y)), WP.word_zext(256n, 288n, y), word_lo_544_zext256(y))))

def mul256s_lv_euclid_544.unpack(+a: LimbVec(16n), +b: LimbVec(16n),
  pf: ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(a, b)), n_val256()) == True{} : Bool} &
       {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
          Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
        Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)})) ->
  {Word.add(544n, WP.word_zext(256n, 288n, scalar16_val256(mul256s_lv_res(a, b))),
     Word.mul(544n, WP.word_zext(256n, 288n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 288n, n_val256()))) ==
   Word.mul(544n, WP.word_zext(256n, 288n, scalar16_val256(a)), WP.word_zext(256n, 288n, scalar16_val256(b))) : Word(544n)}:
  match pf:
    case (_, +heq800):
      +a256 = scalar16_val256(a)
      +b256 = scalar16_val256(b)
      +v256 = scalar16_val256(mul256s_lv_res(a, b))
      +q256 = mul256s_lv_q256(a, b)
      +n256 = n_val256()
      +hlo = Equal.cong(Word(800n), Word(544n), z => WP.word_lo(544n, 256n, z),
        Word.add(800n, WP.word_zext(256n, 544n, v256), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256))),
        Word.mul(800n, WP.word_zext(256n, 544n, a256), WP.word_zext(256n, 544n, b256)), heq800)
      +hlo_lhs = Equal.trans(Word(544n),
        WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, v256), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
        Word.add(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, v256)), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
        Word.add(544n, WP.word_zext(256n, 288n, v256), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n256))),
        word_lo_add(544n, 256n, WP.word_zext(256n, 544n, v256), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256))),
        Equal.trans(Word(544n),
          Word.add(544n, WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, v256)), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
          Word.add(544n, WP.word_zext(256n, 288n, v256), WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
          Word.add(544n, WP.word_zext(256n, 288n, v256), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n256))),
          Equal.cong(Word(544n), Word(544n), z => Word.add(544n, z, WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
            WP.word_lo(544n, 256n, WP.word_zext(256n, 544n, v256)), WP.word_zext(256n, 288n, v256), word_lo_544_zext256(v256)),
          Equal.cong(Word(544n), Word(544n), z => Word.add(544n, WP.word_zext(256n, 288n, v256), z),
            WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256))),
            Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n256)), word_lo_544_mul256(q256, n256))))
      Equal.trans(Word(544n),
        Word.add(544n, WP.word_zext(256n, 288n, v256), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n256))),
        WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, v256), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
        Word.mul(544n, WP.word_zext(256n, 288n, a256), WP.word_zext(256n, 288n, b256)),
        Equal.sym(Word(544n),
          WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, v256), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
          Word.add(544n, WP.word_zext(256n, 288n, v256), Word.mul(544n, WP.word_zext(256n, 288n, q256), WP.word_zext(256n, 288n, n256))), hlo_lhs),
        Equal.trans(Word(544n),
          WP.word_lo(544n, 256n, Word.add(800n, WP.word_zext(256n, 544n, v256), Word.mul(800n, WP.word_zext(256n, 544n, q256), WP.word_zext(256n, 544n, n256)))),
          WP.word_lo(544n, 256n, Word.mul(800n, WP.word_zext(256n, 544n, a256), WP.word_zext(256n, 544n, b256))),
          Word.mul(544n, WP.word_zext(256n, 288n, a256), WP.word_zext(256n, 288n, b256)), hlo, word_lo_544_mul256(a256, b256)))

def mul256s_lv_euclid_544(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Word.add(544n, WP.word_zext(256n, 288n, scalar16_val256(mul256s_lv_res(a, b))),
     Word.mul(544n, WP.word_zext(256n, 288n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 288n, n_val256()))) ==
   Word.mul(544n, WP.word_zext(256n, 288n, scalar16_val256(a)), WP.word_zext(256n, 288n, scalar16_val256(b))) : Word(544n)}:
  mul256s_lv_euclid_544.unpack(a, b, mul256s_lv_euclid_800(a, b, ha))

def mul256s_from_rows_eq_lv.unpack(+a: LimbVec(16n), +b: LimbVec(16n),
  pf: MontLiftProof<256n, a, b>) ->
  {mul256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)) == lv16_to_scalar(mul256s_lv_res(a, b)) : Scalar.Scalar256}:
  match pf:
    case MontLiftOk{_, _, +hu_eq, _, +hu_lt, _}:
      Equal.trans(Scalar.Scalar256,
        to_mont256_from_rows(mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b))),
        to_mont256_from_rows(lv16_to_scalar(mont_res_lv(a, b))),
        lv16_to_scalar(mul256s_lv_res(a, b)),
        Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => to_mont256_from_rows(z),
          mont256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)), lv16_to_scalar(mont_res_lv(a, b)), hu_eq),
        to_mont256_from_rows_eq_lv(mont_res_lv(a, b), hu_lt))

def mul256s_from_rows_eq_lv(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {mul256s_from_rows(lv16_to_scalar(a), lv16_to_scalar(b)) == lv16_to_scalar(mul256s_lv_res(a, b)) : Scalar.Scalar256}:
  mul256s_from_rows_eq_lv.unpack(a, b, mont256s_from_rows_lift_correct(256n, a, b, ha))

def mul256s_from_rows_wf(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +ha: {Scalar.is_well_formed(a) == True{} : Bool},
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {Scalar.is_well_formed(mul256s_from_rows(a, b)) == True{} : Bool}:
  to_mont256_from_rows_wf(mont256s_from_rows(a, b), mont256s_from_rows_wf(a, b, ha, hb))

# --- Theorem 7: Montgomery Homomorphism: to_mont(mul256s(a, b)) == mont256s(to_mont(a), to_mont(b)) ---

def word_add_zext_shl_256_528(+lo: Word(256n), +hi: Word(256n)) ->
  {Word.add(528n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi))) ==
    WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi))) : Word(528n)}:
  +hcat_add = WP.word_adc_cat(256n, 272n, lo, Word.zero(272n), Word.zero(256n), WP.word_zext(256n, 16n, hi), False{})
  +hsum = Equal.trans(Word(528n),
    Word.add(528n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi))),
    WP.word_cat(256n, 272n, Word.add(256n, lo, Word.zero(256n)), Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, WP.word_adc_carry(256n, lo, Word.zero(256n), False{}))),
    WP.word_cat(256n, 272n, lo, WP.word_zext(256n, 16n, hi)),
    hcat_add,
    Equal.trans(Word(528n),
      WP.word_cat(256n, 272n, Word.add(256n, lo, Word.zero(256n)), Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, WP.word_adc_carry(256n, lo, Word.zero(256n), False{}))),
      WP.word_cat(256n, 272n, lo, Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, False{})),
      WP.word_cat(256n, 272n, lo, WP.word_zext(256n, 16n, hi)),
      Equal.trans(Word(528n),
        WP.word_cat(256n, 272n, Word.add(256n, lo, Word.zero(256n)), Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, WP.word_adc_carry(256n, lo, Word.zero(256n), False{}))),
        WP.word_cat(256n, 272n, lo, Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, WP.word_adc_carry(256n, lo, Word.zero(256n), False{}))),
        WP.word_cat(256n, 272n, lo, Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, False{})),
        Equal.cong(Word(256n), Word(528n), z => WP.word_cat(256n, 272n, z, Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, WP.word_adc_carry(256n, lo, Word.zero(256n), False{}))),
          Word.add(256n, lo, Word.zero(256n)), lo, WP.word_add_zero_r(256n, lo)),
        Equal.cong(Bool, Word(528n), cb => WP.word_cat(256n, 272n, lo, Word.adc(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}, cb)),
          WP.word_adc_carry(256n, lo, Word.zero(256n), False{}), False{}, WP.word_adc_carry_zero_r(256n, lo))),
      Equal.cong(Word(272n), Word(528n), z => WP.word_cat(256n, 272n, lo, z),
        Word.add(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi)), WP.word_zext(256n, 16n, hi), WP.word_add_zero_l(272n, WP.word_zext(256n, 16n, hi)))))
  Equal.trans(Word(528n),
    Word.add(528n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi))),
    WP.word_cat(256n, 272n, lo, WP.word_zext(256n, 16n, hi)),
    WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi))),
    hsum,
    Equal.trans(Word(528n),
      WP.word_cat(256n, 272n, lo, WP.word_zext(256n, 16n, hi)),
      WP.word_zext(512n, 16n, WP.word_cat(256n, 256n, lo, hi)),
      WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi))),
      Equal.sym(Word(528n), WP.word_zext(512n, 16n, WP.word_cat(256n, 256n, lo, hi)), WP.word_cat(256n, 272n, lo, WP.word_zext(256n, 16n, hi)),
        word_zext_cat256(256n, 16n, lo, hi)),
      Equal.sym(Word(528n), WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi))),
        WP.word_zext(512n, 16n, WP.word_cat(256n, 256n, lo, hi)), word_zext_512_assoc(1n, 15n, WP.word_cat(256n, 256n, lo, hi)))))

def word_add_zext_shl_256_800(+lo: Word(256n), +hi: Word(256n)) ->
  {Word.add(800n, WP.word_zext(256n, 544n, lo), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, hi))) ==
    WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi)))) : Word(800n)}:
  +hnc = Equal.trans(Bool,
    WP.word_add_carry(528n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi))),
    WP.word_adc_carry(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), WP.word_adc_carry(256n, lo, Word.zero(256n), False{})), False{},
    WP.word_adc_carry_cat(256n, 272n, lo, Word.zero(272n), Word.zero(256n), WP.word_zext(256n, 16n, hi), False{}),
    Equal.trans(Bool,
      WP.word_adc_carry(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), WP.word_adc_carry(256n, lo, Word.zero(256n), False{})),
      WP.word_adc_carry(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), False{}), False{},
      Equal.cong(Bool, Bool, cb => WP.word_adc_carry(272n, Word.zero(272n), WP.word_zext(256n, 16n, hi), cb),
        WP.word_adc_carry(256n, lo, Word.zero(256n), False{}), False{}, WP.word_adc_carry_zero_r(256n, lo)),
      WP.word_adc_carry_zero_l(272n, WP.word_zext(256n, 16n, hi))))
  Equal.trans(Word(800n),
    Word.add(800n, WP.word_zext(256n, 544n, lo), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, hi))),
    Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)), WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi)))),
    WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi)))),
    Equal.trans(Word(800n),
      Word.add(800n, WP.word_zext(256n, 544n, lo), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, hi))),
      Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)), WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, hi))),
      Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)), WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi)))),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, hi))),
        WP.word_zext(256n, 544n, lo), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)),
        Equal.sym(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)), WP.word_zext(256n, 544n, lo), word_zext_256_assoc(272n, 272n, lo))),
      Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)), z),
        WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, hi)), WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi))),
        word_shl_iter_256_eq_zext528(hi))),
    Equal.trans(Word(800n),
      Word.add(800n, WP.word_zext(528n, 272n, WP.word_zext(256n, 272n, lo)), WP.word_zext(528n, 272n, WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi)))),
      WP.word_zext(528n, 272n, Word.add(528n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi)))),
      WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi)))),
      WP.word_add_zext_no_carry(528n, 272n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi)), hnc),
      Equal.cong(Word(528n), Word(800n), z => WP.word_zext(528n, 272n, z),
        Word.add(528n, WP.word_zext(256n, 272n, lo), WP.word_shl_k(256n, 272n, WP.word_zext(256n, 16n, hi))),
        WP.word_zext(513n, 15n, WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, lo, hi))),
        word_add_zext_shl_256_528(lo, hi))))

def to_mont_lv_mul_hom.step5(+a: LimbVec(16n), +b: LimbVec(16n),
  +hta_lt: {WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool},
  +hta_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)},
  +htb_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(b))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(b)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)},
  +hv_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
             Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
           Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)},
  +hlhs_lt: {WP.word_lt(256n, scalar16_val256(to_mont_lv_res(mul256s_lv_res(a, b))), n_val256()) == True{} : Bool},
  +hlhs_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(mul256s_lv_res(a, b)))),
               Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(mul256s_lv_res(a, b))), WP.word_zext(256n, 544n, n_val256()))) ==
             WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b)))) : Word(800n)},
  pf_m: MontLiftProof<512n, to_mont_lv_res(a), to_mont_lv_res(b)>) ->
  {to_mont_lv_res(mul256s_lv_res(a, b)) == mont_res_lv(to_mont_lv_res(a), to_mont_lv_res(b)) : LimbVec(16n)}:
  match pf_m:
    case MontLiftOk{_, _, _, _, +hm_lt, _}:
      +ta = to_mont_lv_res(a)
      +tb = to_mont_lv_res(b)
      +v = mul256s_lv_res(a, b)
      +lhs = to_mont_lv_res(v)
      +m = mont_res_lv(ta, tb)
      +a256 = scalar16_val256(a)
      +b256 = scalar16_val256(b)
      +ta256 = scalar16_val256(ta)
      +tb256 = scalar16_val256(tb)
      +v256 = scalar16_val256(v)
      +lhs256 = scalar16_val256(lhs)
      +m256 = scalar16_val256(m)
      +qa = to_mont_lv_q256(a)
      +qb = to_mont_lv_q256(b)
      +qv = mul256s_lv_q256(a, b)
      +ql = to_mont_lv_q256(v)
      +A = WP.word_zext(256n, 544n, a256)
      +B = WP.word_zext(256n, 544n, b256)
      +TA = WP.word_zext(256n, 544n, ta256)
      +TB = WP.word_zext(256n, 544n, tb256)
      +V = WP.word_zext(256n, 544n, v256)
      +LHS = WP.word_zext(256n, 544n, lhs256)
      +M = WP.word_zext(256n, 544n, m256)
      +N = WP.word_zext(256n, 544n, n_val256())
      +QA = WP.word_zext(256n, 544n, qa)
      +QB = WP.word_zext(256n, 544n, qb)
      +QV = WP.word_zext(256n, 544n, qv)
      +QL = WP.word_zext(256n, 544n, ql)
      +qm = mont_q_c(ta, tb)
      +mm = WP.word_zext(256n, 272n, scalar16_val256(mont_m_limbs(ta, tb)))
      # Step 1: R*M + qm*N == TA*TB + mm*N; add (QA*TB)*N to both sides
      +hmont = mont256s_800_eq(ta, tb, hta_lt)
      +qatb_513 = word_mul_256_256_513(qa, tb256)
      +qatb_528 = WP.word_zext(513n, 15n, qatb_513)
      +c1_s1 = Word.add(528n, qm, qatb_528)
      +hqm_513 = mont_q_c_eq_zext513.go(WP.word_le(272n, n_val272(), row16_val272(mont_pre_row(ta, tb))))
      +hadd_s1 = Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, Word.mul(800n, QA, TB), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, qm), N)),
        Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)), hmont)
      +hlhs_s1 = Equal.trans(Word(800n),
        Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, qm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qm), N), Word.mul(800n, Word.mul(800n, QA, TB), N))),
        Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)),
        WP.word_add_assoc(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, qm), N), Word.mul(800n, Word.mul(800n, QA, TB), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, M), z),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qm), N), Word.mul(800n, Word.mul(800n, QA, TB), N)),
          Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N),
          Equal.trans(Word(800n),
            Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qm), N), Word.mul(800n, Word.mul(800n, QA, TB), N)),
            Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qm), N), Word.mul(800n, WP.word_zext(528n, 272n, qatb_528), N)),
            Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, qm), N), Word.mul(800n, z, N)),
              Word.mul(800n, QA, TB), WP.word_zext(528n, 272n, qatb_528), word_mul_256_256_zext_528(qa, tb256)),
            word_mul_add_coeff_800(qm, qatb_528, mont_q_c_513(ta, tb), qatb_513, N, hqm_513, {==}))))
      +hqatb_n = Equal.trans(Word(800n),
        Word.mul(800n, Word.mul(800n, QA, TB), N),
        Word.mul(800n, QA, Word.mul(800n, TB, N)),
        Word.mul(800n, Word.mul(800n, QA, N), TB),
        WP.word_mul_assoc(800n, QA, TB, N),
        Equal.trans(Word(800n), Word.mul(800n, QA, Word.mul(800n, TB, N)), Word.mul(800n, QA, Word.mul(800n, N, TB)), Word.mul(800n, Word.mul(800n, QA, N), TB),
          Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, QA, z), Word.mul(800n, TB, N), Word.mul(800n, N, TB), WP.word_mul_comm(800n, TB, N)),
          Equal.sym(Word(800n), Word.mul(800n, Word.mul(800n, QA, N), TB), Word.mul(800n, QA, Word.mul(800n, N, TB)), WP.word_mul_assoc(800n, QA, N, TB))))
      +htatb_eq = Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)),
        Word.mul(800n, Word.add(800n, TA, Word.mul(800n, QA, N)), TB),
        WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)),
        Equal.trans(Word(800n),
          Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)),
          Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, N), TB)),
          Word.mul(800n, Word.add(800n, TA, Word.mul(800n, QA, N)), TB),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, TA, TB), z), Word.mul(800n, Word.mul(800n, QA, TB), N), Word.mul(800n, Word.mul(800n, QA, N), TB), hqatb_n),
          Equal.sym(Word(800n), Word.mul(800n, Word.add(800n, TA, Word.mul(800n, QA, N)), TB),
            Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, N), TB)),
            WP.word_mul_distrib_l(800n, TA, Word.mul(800n, QA, N), TB))),
        Equal.trans(Word(800n),
          Word.mul(800n, Word.add(800n, TA, Word.mul(800n, QA, N)), TB),
          Word.mul(800n, WP.word_shl_iter(256n, 800n, A), TB),
          WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)),
          Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, TB), Word.add(800n, TA, Word.mul(800n, QA, N)), WP.word_shl_iter(256n, 800n, A), hta_eq),
          Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)), Word.mul(800n, WP.word_shl_iter(256n, 800n, A), TB),
            word_shl_iter_mul_l(256n, 800n, A, TB))))
      +hrhs_s1 = Equal.trans(Word(800n),
        Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
        Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
        Equal.trans(Word(800n),
          Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
          Word.add(800n, Word.mul(800n, TA, TB), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mm), N), Word.mul(800n, Word.mul(800n, QA, TB), N))),
          Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
          WP.word_add_assoc(800n, Word.mul(800n, TA, TB), Word.mul(800n, WP.word_zext(528n, 272n, mm), N), Word.mul(800n, Word.mul(800n, QA, TB), N)),
          Equal.trans(Word(800n),
            Word.add(800n, Word.mul(800n, TA, TB), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mm), N), Word.mul(800n, Word.mul(800n, QA, TB), N))),
            Word.add(800n, Word.mul(800n, TA, TB), Word.add(800n, Word.mul(800n, Word.mul(800n, QA, TB), N), Word.mul(800n, WP.word_zext(528n, 272n, mm), N))),
            Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, TA, TB), z),
              Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, mm), N), Word.mul(800n, Word.mul(800n, QA, TB), N)),
              Word.add(800n, Word.mul(800n, Word.mul(800n, QA, TB), N), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
              Word.add_comm(800n, Word.mul(800n, WP.word_zext(528n, 272n, mm), N), Word.mul(800n, Word.mul(800n, QA, TB), N))),
            Equal.sym(Word(800n), Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
              Word.add(800n, Word.mul(800n, TA, TB), Word.add(800n, Word.mul(800n, Word.mul(800n, QA, TB), N), Word.mul(800n, WP.word_zext(528n, 272n, mm), N))),
              WP.word_add_assoc(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N), Word.mul(800n, WP.word_zext(528n, 272n, mm), N))))),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
          Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, Word.mul(800n, QA, TB), N)),
          WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)), htatb_eq))
      # Step 2: Cancel R = 2^256!
      +atb_513 = word_mul_256_256_513(a256, tb256)
      +m785 = WP.word_zext(256n, 529n, m256)
      +atb785 = WP.word_zext(513n, 272n, atb_513)
      +hm785 = Equal.sym(Word(800n), WP.word_zext(785n, 15n, m785), M, word_zext_256_assoc(529n, 15n, m256))
      +hatb785 = Equal.trans(Word(800n), Word.mul(800n, A, TB), WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, atb_513)), WP.word_zext(785n, 15n, atb785),
        word_mul_256_256_zext_528(a256, tb256),
        Equal.trans(Word(800n), WP.word_zext(528n, 272n, WP.word_zext(513n, 15n, atb_513)), WP.word_zext(513n, 287n, atb_513), WP.word_zext(785n, 15n, atb785),
          word_zext_513_assoc(15n, 272n, atb_513),
          Equal.sym(Word(800n), WP.word_zext(785n, 15n, atb785), WP.word_zext(513n, 287n, atb_513), word_zext_513_assoc(272n, 15n, atb_513))))
      +hpre_c = Equal.trans(Word(800n),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, m785)), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, atb785)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)),
          WP.word_zext(785n, 15n, m785), M, word_zext_256_assoc(529n, 15n, m256)),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, WP.word_zext(785n, 15n, atb785)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
          Equal.trans(Word(800n),
            Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)),
            Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, qm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
            Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
            Equal.sym(Word(800n), Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, qm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
              Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, c1_s1), N)), hlhs_s1),
            Equal.trans(Word(800n),
              Word.add(800n, Word.add(800n, WP.word_shl_iter(256n, 800n, M), Word.mul(800n, WP.word_zext(528n, 272n, qm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
              Word.add(800n, Word.add(800n, Word.mul(800n, TA, TB), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)), Word.mul(800n, Word.mul(800n, QA, TB), N)),
              Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, TB)), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)), hadd_s1, hrhs_s1)),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, z), Word.mul(800n, WP.word_zext(528n, 272n, mm), N)),
            Word.mul(800n, A, TB), WP.word_zext(785n, 15n, atb785), hatb785)))
      +hcanc = odd_cancel_shl_k_256_513(256n, m256, atb_513, c1_s1, mm, n_val256(), n_lsb_true(),
        {==}, {==}, hpre_c)
      +e1 = word_shr_iter(256n, 527n, c1_s1)
      +e2 = word_shr_iter(256n, 527n, mm)
      +hstep2 = Equal.trans(Word(800n),
        Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)),
        Word.add(800n, WP.word_zext(785n, 15n, m785), Word.mul(800n, WP.word_zext(528n, 272n, e1), N)),
        Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)), M, WP.word_zext(785n, 15n, m785), hm785),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_zext(785n, 15n, m785), Word.mul(800n, WP.word_zext(528n, 272n, e1), N)),
          Word.add(800n, WP.word_zext(785n, 15n, atb785), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
          Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
          hcanc,
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
            WP.word_zext(785n, 15n, atb785), Word.mul(800n, A, TB), Equal.sym(Word(800n), Word.mul(800n, A, TB), WP.word_zext(785n, 15n, atb785), hatb785))))
      # Step 3: Add (A*QB)*N to both sides: M + (e1 + a_qb)*N == R*(A*B) + e2*N
      +aqb_513 = word_mul_256_256_513(a256, qb)
      +aqb_528 = WP.word_zext(513n, 15n, aqb_513)
      +c1_fin = Word.add(528n, e1, aqb_528)
      +hadd_s3 = Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, Word.mul(800n, A, QB), N)),
        Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)),
        Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)), hstep2)
      +hlhs_s3 = Equal.trans(Word(800n),
        Word.add(800n, Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
        Word.add(800n, M, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e1), N), Word.mul(800n, Word.mul(800n, A, QB), N))),
        Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, c1_fin), N)),
        WP.word_add_assoc(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N), Word.mul(800n, Word.mul(800n, A, QB), N)),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, M, z),
          Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e1), N), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Word.mul(800n, WP.word_zext(528n, 272n, c1_fin), N),
          Equal.trans(Word(800n),
            Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e1), N), Word.mul(800n, Word.mul(800n, A, QB), N)),
            Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e1), N), Word.mul(800n, WP.word_zext(528n, 272n, aqb_528), N)),
            Word.mul(800n, WP.word_zext(528n, 272n, c1_fin), N),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e1), N), Word.mul(800n, z, N)),
              Word.mul(800n, A, QB), WP.word_zext(528n, 272n, aqb_528), word_mul_256_256_zext_528(a256, qb)),
            word_mul_add_coeff_800(e1, aqb_528, word_shr_256_to_513(c1_s1), aqb_513, N, word_shr_256_eq_zext513(c1_s1), {==}))))
      +ha_tb_qb = Equal.trans(Word(800n),
        Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)),
        Word.mul(800n, A, Word.add(800n, TB, Word.mul(800n, QB, N))),
        WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)),
        Equal.trans(Word(800n),
          Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, A, Word.mul(800n, QB, N))),
          Word.mul(800n, A, Word.add(800n, TB, Word.mul(800n, QB, N))),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, A, TB), z),
            Word.mul(800n, Word.mul(800n, A, QB), N), Word.mul(800n, A, Word.mul(800n, QB, N)), WP.word_mul_assoc(800n, A, QB, N)),
          Equal.sym(Word(800n), Word.mul(800n, A, Word.add(800n, TB, Word.mul(800n, QB, N))),
            Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, A, Word.mul(800n, QB, N))),
            WP.word_mul_distrib_r(800n, A, TB, Word.mul(800n, QB, N)))),
        Equal.trans(Word(800n),
          Word.mul(800n, A, Word.add(800n, TB, Word.mul(800n, QB, N))),
          Word.mul(800n, A, WP.word_shl_iter(256n, 800n, B)),
          WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)),
          Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, A, z), Word.add(800n, TB, Word.mul(800n, QB, N)), WP.word_shl_iter(256n, 800n, B), htb_eq),
          Equal.sym(Word(800n), WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.mul(800n, A, WP.word_shl_iter(256n, 800n, B)),
            word_shl_iter_mul_r(256n, 800n, A, B))))
      +hrhs_s3 = Equal.trans(Word(800n),
        Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
        Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
        Equal.trans(Word(800n),
          Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Word.add(800n, Word.mul(800n, A, TB), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e2), N), Word.mul(800n, Word.mul(800n, A, QB), N))),
          Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
          WP.word_add_assoc(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Equal.trans(Word(800n),
            Word.add(800n, Word.mul(800n, A, TB), Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e2), N), Word.mul(800n, Word.mul(800n, A, QB), N))),
            Word.add(800n, Word.mul(800n, A, TB), Word.add(800n, Word.mul(800n, Word.mul(800n, A, QB), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N))),
            Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, Word.mul(800n, A, TB), z),
              Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, e2), N), Word.mul(800n, Word.mul(800n, A, QB), N)),
              Word.add(800n, Word.mul(800n, Word.mul(800n, A, QB), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
              Word.add_comm(800n, Word.mul(800n, WP.word_zext(528n, 272n, e2), N), Word.mul(800n, Word.mul(800n, A, QB), N))),
            Equal.sym(Word(800n), Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
              Word.add(800n, Word.mul(800n, A, TB), Word.add(800n, Word.mul(800n, Word.mul(800n, A, QB), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N))),
              WP.word_add_assoc(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N))))),
        Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
          Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, Word.mul(800n, A, QB), N)),
          WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), ha_tb_qb))
      +hstep3 = Equal.trans(Word(800n),
        Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, c1_fin), N)),
        Word.add(800n, Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
        Equal.sym(Word(800n), Word.add(800n, Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, c1_fin), N)), hlhs_s3),
        Equal.trans(Word(800n),
          Word.add(800n, Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, e1), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Word.add(800n, Word.add(800n, Word.mul(800n, A, TB), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)), Word.mul(800n, Word.mul(800n, A, QB), N)),
          Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)), hadd_s3, hrhs_s3))
      # Step 4: R*(A*B) == LHS + ql_rqv*N
      +ql_rqv_513 = WP.word_zext(512n, 1n, WP.word_cat(256n, 256n, ql, qv))
      +ql_rqv_528 = WP.word_zext(513n, 15n, ql_rqv_513)
      +hR_ab = Equal.trans(Word(800n),
        WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, V), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
        Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N)),
        Equal.trans(Word(800n),
          WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)),
          WP.word_shl_iter(256n, 800n, Word.add(800n, V, Word.mul(800n, QV, N))),
          Word.add(800n, WP.word_shl_iter(256n, 800n, V), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
          Equal.cong(Word(800n), Word(800n), z => WP.word_shl_iter(256n, 800n, z), Word.mul(800n, A, B), Word.add(800n, V, Word.mul(800n, QV, N)),
            Equal.sym(Word(800n), Word.add(800n, V, Word.mul(800n, QV, N)), Word.mul(800n, A, B), hv_eq)),
          Equal.trans(Word(800n),
            WP.word_shl_iter(256n, 800n, Word.add(800n, V, Word.mul(800n, QV, N))),
            Word.add(800n, WP.word_shl_iter(256n, 800n, V), WP.word_shl_iter(256n, 800n, Word.mul(800n, QV, N))),
            Word.add(800n, WP.word_shl_iter(256n, 800n, V), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
            word_shl_iter_add(256n, 800n, V, Word.mul(800n, QV, N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, WP.word_shl_iter(256n, 800n, V), z),
              WP.word_shl_iter(256n, 800n, Word.mul(800n, QV, N)), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N),
              word_shl_iter_mul_l(256n, 800n, QV, N)))),
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, V), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
          Word.add(800n, Word.add(800n, LHS, Word.mul(800n, QL, N)), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
          Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N)),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
            WP.word_shl_iter(256n, 800n, V), Word.add(800n, LHS, Word.mul(800n, QL, N)),
            Equal.sym(Word(800n), Word.add(800n, LHS, Word.mul(800n, QL, N)), WP.word_shl_iter(256n, 800n, V), hlhs_eq)),
          Equal.trans(Word(800n),
            Word.add(800n, Word.add(800n, LHS, Word.mul(800n, QL, N)), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
            Word.add(800n, LHS, Word.add(800n, Word.mul(800n, QL, N), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N))),
            Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N)),
            WP.word_add_assoc(800n, LHS, Word.mul(800n, QL, N), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, LHS, z),
              Word.add(800n, Word.mul(800n, QL, N), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
              Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N),
              Equal.trans(Word(800n),
                Word.add(800n, Word.mul(800n, QL, N), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
                Word.mul(800n, Word.add(800n, QL, WP.word_shl_iter(256n, 800n, QV)), N),
                Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N),
                Equal.sym(Word(800n), Word.mul(800n, Word.add(800n, QL, WP.word_shl_iter(256n, 800n, QV)), N),
                  Word.add(800n, Word.mul(800n, QL, N), Word.mul(800n, WP.word_shl_iter(256n, 800n, QV), N)),
                  WP.word_mul_distrib_l(800n, QL, WP.word_shl_iter(256n, 800n, QV), N)),
                Equal.cong(Word(800n), Word(800n), z => Word.mul(800n, z, N),
                  Word.add(800n, QL, WP.word_shl_iter(256n, 800n, QV)), WP.word_zext(528n, 272n, ql_rqv_528),
                  word_add_zext_shl_256_800(ql, qv)))))))
      # Step 5: Combine M + c1_fin*N == LHS + (ql_rqv_528 + e2)*N and apply mod_n_unique_lt_n!
      +c2_fin = Word.add(528n, ql_rqv_528, e2)
      +hfinal_eq = Equal.trans(Word(800n),
        Word.add(800n, M, Word.mul(800n, WP.word_zext(528n, 272n, c1_fin), N)),
        Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
        Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, c2_fin), N)),
        hstep3,
        Equal.trans(Word(800n),
          Word.add(800n, WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
          Word.add(800n, Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
          Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, c2_fin), N)),
          Equal.cong(Word(800n), Word(800n), z => Word.add(800n, z, Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
            WP.word_shl_iter(256n, 800n, Word.mul(800n, A, B)), Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N)), hR_ab),
          Equal.trans(Word(800n),
            Word.add(800n, Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N)), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
            Word.add(800n, LHS, Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N))),
            Word.add(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, c2_fin), N)),
            WP.word_add_assoc(800n, LHS, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
            Equal.cong(Word(800n), Word(800n), z => Word.add(800n, LHS, z),
              Word.add(800n, Word.mul(800n, WP.word_zext(528n, 272n, ql_rqv_528), N), Word.mul(800n, WP.word_zext(528n, 272n, e2), N)),
              Word.mul(800n, WP.word_zext(528n, 272n, c2_fin), N),
              word_mul_add_coeff_800(ql_rqv_528, e2, ql_rqv_513, word_shr_256_to_513(mm), N, {==}, word_shr_256_eq_zext513(mm))))))
      +hm_eq_lhs = mod_n_unique_lt_n(m256, lhs256, c1_fin, c2_fin, n_val256(), hm_lt, hlhs_lt, hfinal_eq)
      pack_limbs_inj(16n, lhs, m, Equal.sym(Word(256n), m256, lhs256, hm_eq_lhs))

def to_mont_lv_mul_hom.step4(+a: LimbVec(16n), +b: LimbVec(16n),
  +hta_lt: {WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool},
  +hta_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)},
  +htb_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(b))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(b)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)},
  +hv_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
             Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
           Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)},
  pf_lhs: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(mul256s_lv_res(a, b))), n_val256()) == True{} : Bool} &
           {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(mul256s_lv_res(a, b)))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(mul256s_lv_res(a, b))), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b)))) : Word(800n)})) ->
  {to_mont_lv_res(mul256s_lv_res(a, b)) == mont_res_lv(to_mont_lv_res(a), to_mont_lv_res(b)) : LimbVec(16n)}:
  match pf_lhs:
    case (+hlhs_lt, +hlhs_eq):
      to_mont_lv_mul_hom.step5(a, b, hta_lt, hta_eq, htb_eq, hv_eq, hlhs_lt, hlhs_eq,
        mont256s_from_rows_lift_correct(512n, to_mont_lv_res(a), to_mont_lv_res(b), hta_lt))

def to_mont_lv_mul_hom.step3(+a: LimbVec(16n), +b: LimbVec(16n),
  +hta_lt: {WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool},
  +hta_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)},
  +htb_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(b))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(b)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)},
  pf_v: ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(a, b)), n_val256()) == True{} : Bool} &
         {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(a, b))),
            Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(a, b)), WP.word_zext(256n, 544n, n_val256()))) ==
          Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(a)), WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)})) ->
  {to_mont_lv_res(mul256s_lv_res(a, b)) == mont_res_lv(to_mont_lv_res(a), to_mont_lv_res(b)) : LimbVec(16n)}:
  match pf_v:
    case (+hv_lt, +hv_eq):
      to_mont_lv_mul_hom.step4(a, b, hta_lt, hta_eq, htb_eq, hv_eq, to_mont_lv_euclid_800(mul256s_lv_res(a, b), hv_lt))

def to_mont_lv_mul_hom.step2(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  +hta_lt: {WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool},
  +hta_eq: {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
              Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
            WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)},
  pf_tb: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(b)), n_val256()) == True{} : Bool} &
          {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(b))),
             Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(b)), WP.word_zext(256n, 544n, n_val256()))) ==
           WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(b))) : Word(800n)})) ->
  {to_mont_lv_res(mul256s_lv_res(a, b)) == mont_res_lv(to_mont_lv_res(a), to_mont_lv_res(b)) : LimbVec(16n)}:
  match pf_tb:
    case (_, +htb_eq):
      to_mont_lv_mul_hom.step3(a, b, hta_lt, hta_eq, htb_eq, mul256s_lv_euclid_800(a, b, ha))

def to_mont_lv_mul_hom.step1(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  +hb: {WP.word_lt(256n, scalar16_val256(b), n_val256()) == True{} : Bool},
  pf_ta: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(a)), n_val256()) == True{} : Bool} &
          {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(a))),
             Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(a)), WP.word_zext(256n, 544n, n_val256()))) ==
           WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(a))) : Word(800n)})) ->
  {to_mont_lv_res(mul256s_lv_res(a, b)) == mont_res_lv(to_mont_lv_res(a), to_mont_lv_res(b)) : LimbVec(16n)}:
  match pf_ta:
    case (+hta_lt, +hta_eq):
      to_mont_lv_mul_hom.step2(a, b, ha, hta_lt, hta_eq, to_mont_lv_euclid_800(b, hb))

def to_mont_lv_mul_homomorphism(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool},
  +hb: {WP.word_lt(256n, scalar16_val256(b), n_val256()) == True{} : Bool}) ->
  {to_mont_lv_res(mul256s_lv_res(a, b)) == mont_res_lv(to_mont_lv_res(a), to_mont_lv_res(b)) : LimbVec(16n)}:
  to_mont_lv_mul_hom.step1(a, b, ha, hb, to_mont_lv_euclid_800(a, ha))

def to_mont256_mul_homomorphism.step4(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +hlta: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool},
  +heb: {b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256},
  +hltb: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(b)), n_val256()) == True{} : Bool},
  +hv_lt: {WP.word_lt(256n, scalar16_val256(mul256s_lv_res(scalar_to_lv16(a), scalar_to_lv16(b))), n_val256()) == True{} : Bool},
  pf_m: MontLiftProof<256n, to_mont_lv_res(scalar_to_lv16(a)), to_mont_lv_res(scalar_to_lv16(b))>) ->
  {to_mont256_from_rows(mul256s_from_rows(a, b)) ==
    mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)) : Scalar.Scalar256}:
  match pf_m:
    case MontLiftOk{_, _, +hm_eq, _, _, _}:
      +la = scalar_to_lv16(a)
      +lb = scalar_to_lv16(b)
      +ta = to_mont_lv_res(la)
      +tb = to_mont_lv_res(lb)
      +v = mul256s_lv_res(la, lb)
      +hlhs = Equal.trans(Scalar.Scalar256,
        to_mont256_from_rows(mul256s_from_rows(a, b)),
        to_mont256_from_rows(lv16_to_scalar(v)),
        lv16_to_scalar(to_mont_lv_res(v)),
        Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => to_mont256_from_rows(z),
          mul256s_from_rows(a, b), lv16_to_scalar(v),
          Equal.trans(Scalar.Scalar256, mul256s_from_rows(a, b), mul256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(lb)), lv16_to_scalar(v),
            Equal.trans(Scalar.Scalar256, mul256s_from_rows(a, b), mul256s_from_rows(lv16_to_scalar(la), b), mul256s_from_rows(lv16_to_scalar(la), lv16_to_scalar(lb)),
              Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => mul256s_from_rows(z, b), a, lv16_to_scalar(la), hea),
              Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => mul256s_from_rows(lv16_to_scalar(la), z), b, lv16_to_scalar(lb), heb)),
            mul256s_from_rows_eq_lv(la, lb, hlta))),
        to_mont256_from_rows_eq_lv(v, hv_lt))
      +hrhs = Equal.trans(Scalar.Scalar256,
        mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)),
        mont256s_from_rows(lv16_to_scalar(ta), lv16_to_scalar(tb)),
        lv16_to_scalar(mont_res_lv(ta, tb)),
        Equal.trans(Scalar.Scalar256,
          mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)),
          mont256s_from_rows(lv16_to_scalar(ta), to_mont256_from_rows(b)),
          mont256s_from_rows(lv16_to_scalar(ta), lv16_to_scalar(tb)),
          Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => mont256s_from_rows(z, to_mont256_from_rows(b)),
            to_mont256_from_rows(a), lv16_to_scalar(ta),
            Equal.trans(Scalar.Scalar256, to_mont256_from_rows(a), to_mont256_from_rows(lv16_to_scalar(la)), lv16_to_scalar(ta),
              Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => to_mont256_from_rows(z), a, lv16_to_scalar(la), hea),
              to_mont256_from_rows_eq_lv(la, hlta))),
          Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => mont256s_from_rows(lv16_to_scalar(ta), z),
            to_mont256_from_rows(b), lv16_to_scalar(tb),
            Equal.trans(Scalar.Scalar256, to_mont256_from_rows(b), to_mont256_from_rows(lv16_to_scalar(lb)), lv16_to_scalar(tb),
              Equal.cong(Scalar.Scalar256, Scalar.Scalar256, z => to_mont256_from_rows(z), b, lv16_to_scalar(lb), heb),
              to_mont256_from_rows_eq_lv(lb, hltb)))),
        hm_eq)
      Equal.trans(Scalar.Scalar256,
        to_mont256_from_rows(mul256s_from_rows(a, b)),
        lv16_to_scalar(to_mont_lv_res(v)),
        mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)),
        hlhs,
        Equal.trans(Scalar.Scalar256,
          lv16_to_scalar(to_mont_lv_res(v)),
          lv16_to_scalar(mont_res_lv(ta, tb)),
          mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)),
          Equal.cong(LimbVec(16n), Scalar.Scalar256, z => lv16_to_scalar(z), to_mont_lv_res(v), mont_res_lv(ta, tb),
            to_mont_lv_mul_homomorphism(la, lb, hlta, hltb)),
          Equal.sym(Scalar.Scalar256, mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)),
            lv16_to_scalar(mont_res_lv(ta, tb)), hrhs)))

def to_mont256_mul_homomorphism.step3(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +hlta: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool},
  +heb: {b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256},
  +hltb: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(b)), n_val256()) == True{} : Bool},
  +hv_lt: {WP.word_lt(256n, scalar16_val256(mul256s_lv_res(scalar_to_lv16(a), scalar_to_lv16(b))), n_val256()) == True{} : Bool},
  pf_ta: ({WP.word_lt(256n, scalar16_val256(to_mont_lv_res(scalar_to_lv16(a))), n_val256()) == True{} : Bool} &
          {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(to_mont_lv_res(scalar_to_lv16(a)))),
             Word.mul(800n, WP.word_zext(256n, 544n, to_mont_lv_q256(scalar_to_lv16(a))), WP.word_zext(256n, 544n, n_val256()))) ==
           WP.word_shl_iter(256n, 800n, WP.word_zext(256n, 544n, scalar16_val256(scalar_to_lv16(a)))) : Word(800n)})) ->
  {to_mont256_from_rows(mul256s_from_rows(a, b)) ==
    mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)) : Scalar.Scalar256}:
  match pf_ta:
    case (+hta_lt, _):
      to_mont256_mul_homomorphism.step4(a, b, hea, hlta, heb, hltb, hv_lt,
        mont256s_from_rows_lift_correct(256n, to_mont_lv_res(scalar_to_lv16(a)), to_mont_lv_res(scalar_to_lv16(b)), hta_lt))

def to_mont256_mul_homomorphism.step2(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +hlta: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool},
  +heb: {b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256},
  +hltb: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(b)), n_val256()) == True{} : Bool},
  pf_v: ({WP.word_lt(256n, scalar16_val256(mul256s_lv_res(scalar_to_lv16(a), scalar_to_lv16(b))), n_val256()) == True{} : Bool} &
         {Word.add(800n, WP.word_zext(256n, 544n, scalar16_val256(mul256s_lv_res(scalar_to_lv16(a), scalar_to_lv16(b)))),
            Word.mul(800n, WP.word_zext(256n, 544n, mul256s_lv_q256(scalar_to_lv16(a), scalar_to_lv16(b))), WP.word_zext(256n, 544n, n_val256()))) ==
          Word.mul(800n, WP.word_zext(256n, 544n, scalar16_val256(scalar_to_lv16(a))), WP.word_zext(256n, 544n, scalar16_val256(scalar_to_lv16(b)))) : Word(800n)})) ->
  {to_mont256_from_rows(mul256s_from_rows(a, b)) ==
    mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)) : Scalar.Scalar256}:
  match pf_v:
    case (+hv_lt, _):
      to_mont256_mul_homomorphism.step3(a, b, hea, hlta, heb, hltb, hv_lt, to_mont_lv_euclid_800(scalar_to_lv16(a), hlta))

def to_mont256_mul_homomorphism.go2(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +hea: {a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256},
  +hlta: {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool},
  pb: ({b == lv16_to_scalar(scalar_to_lv16(b)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(b)), n_val256()) == True{} : Bool})) ->
  {to_mont256_from_rows(mul256s_from_rows(a, b)) ==
    mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)) : Scalar.Scalar256}:
  match pb:
    case (+heb, +hltb):
      to_mont256_mul_homomorphism.step2(a, b, hea, hlta, heb, hltb, mul256s_lv_euclid_800(scalar_to_lv16(a), scalar_to_lv16(b), hlta))

def to_mont256_mul_homomorphism.go1(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  pa: ({a == lv16_to_scalar(scalar_to_lv16(a)) : Scalar.Scalar256} & {WP.word_lt(256n, scalar16_val256(scalar_to_lv16(a)), n_val256()) == True{} : Bool}),
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {to_mont256_from_rows(mul256s_from_rows(a, b)) ==
    mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)) : Scalar.Scalar256}:
  match pa:
    case (+hea, +hlta):
      to_mont256_mul_homomorphism.go2(a, b, hea, hlta, scalar_wf_unpack(b, hb))

def to_mont256_mul_homomorphism(+a: Scalar.Scalar256, +b: Scalar.Scalar256,
  +ha: {Scalar.is_well_formed(a) == True{} : Bool},
  +hb: {Scalar.is_well_formed(b) == True{} : Bool}) ->
  {to_mont256_from_rows(mul256s_from_rows(a, b)) ==
    mont256s_from_rows(to_mont256_from_rows(a), to_mont256_from_rows(b)) : Scalar.Scalar256}:
  to_mont256_mul_homomorphism.go1(a, b, scalar_wf_unpack(a, ha), hb)

# --- Clean direct-equality wrappers for LAWS.bend (all 4 acceptance items!) ---

def cond_sub_n_wf.unpack(+r: Row16, pf: CondSubProof<r>) ->
  {Scalar.is_well_formed(row_state_cond_sub_n(row16_to_state(r))) == True{} : Bool}:
  match pf:
    case CondSubOk{_, +hwf, _, _}: hwf

def cond_sub_n_wf(+r: Row16,
  +hlt2: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool}) ->
  {Scalar.is_well_formed(row_state_cond_sub_n(row16_to_state(r))) == True{} : Bool}:
  cond_sub_n_wf.unpack(r, cond_sub_n_correct(r, hlt2))

def cond_sub_n_sub_eq.unpack(+r: Row16, pf: CondSubProof<r>) ->
  {row16_val272(r) == Word.add(272n, pack_padded(16n, cond_sub_res16(r), Word.zero(16n)), cond_sub_n_term(r)) : Word(272n)}:
  match pf:
    case CondSubOk{_, _, _, +heq}: heq

def cond_sub_n_sub_eq(+r: Row16,
  +hlt2: {WP.word_lt(272n, row16_val272(r), two_n_val272()) == True{} : Bool}) ->
  {row16_val272(r) == Word.add(272n, pack_padded(16n, cond_sub_res16(r), Word.zero(16n)), cond_sub_n_term(r)) : Word(272n)}:
  cond_sub_n_sub_eq.unpack(r, cond_sub_n_correct(r, hlt2))

def mont256s_lv_eq544.unpack(+a: LimbVec(16n), +b: LimbVec(16n), pf: MontLiftProof<256n, a, b>) ->
  {Word.add(544n,
     Word.mul(544n, WP.word_zext(288n, 256n, scalar16_val288(a)), WP.word_zext(288n, 256n, scalar16_val288(b))),
     Word.mul(544n, WP.word_zext(288n, 256n, scalar16_val288(mont_m_limbs(a, b))), WP.word_zext(288n, 256n, n_val288()))) ==
   Word.add(544n,
     WP.word_shl_iter(256n, 544n, WP.word_zext(288n, 256n, scalar16_val288(mont_res_lv(a, b)))),
     WP.word_shl_iter(256n, 544n, cond_sub_n_term_ext(256n, mont_pre_row(a, b)))) : Word(544n)}:
  match pf:
    case MontLiftOk{_, _, _, _, _, +heq}: heq

def mont256s_lv_eq544(+a: LimbVec(16n), +b: LimbVec(16n),
  +ha: {WP.word_lt(256n, scalar16_val256(a), n_val256()) == True{} : Bool}) ->
  {Word.add(544n,
     Word.mul(544n, WP.word_zext(288n, 256n, scalar16_val288(a)), WP.word_zext(288n, 256n, scalar16_val288(b))),
     Word.mul(544n, WP.word_zext(288n, 256n, scalar16_val288(mont_m_limbs(a, b))), WP.word_zext(288n, 256n, n_val288()))) ==
   Word.add(544n,
     WP.word_shl_iter(256n, 544n, WP.word_zext(288n, 256n, scalar16_val288(mont_res_lv(a, b)))),
     WP.word_shl_iter(256n, 544n, cond_sub_n_term_ext(256n, mont_pre_row(a, b)))) : Word(544n)}:
  mont256s_lv_eq544.unpack(a, b, mont256s_from_rows_lift_correct(256n, a, b, ha))
