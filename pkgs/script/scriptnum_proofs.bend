import Base
import ../primitives/bytes.bend as Bytes
import ./number.bend as Num
import ./byte_ops.bend as ByteOps

# ==============================================================================
# Universal OP_SIZE / Num.encode_u32 minimal non-negativity proofs
# (bsv-plan-proof-spv-der-script-core)
#
# Proves universally over the live production Num.encode_u32 and ByteOps.op_size
# (pkgs/script/number.bend and pkgs/script/byte_ops.bend) that for EVERY u: U32
# (and hence for EVERY byte list item: +List<U32>):
#   1. Num.is_minimal(Num.encode_u32(u)) == True{}
#   2. Num.is_negative(Num.encode_u32(u)) == False{}
#   3. Num.is_minimal(ByteOps.op_size(item)) == True{}
#   4. Num.is_negative(ByteOps.op_size(item)) == False{}
#
# Proof structure: factors U32{Word(32n)} into four 8-bit octets (b0, b1, b2, b3)
# with upper 24 bits Word.zero(24n), proves one reusable LSB-first nonzero-byte
# minimality/non-negativity lemma (using Word.cmp(w, 0) != LT{} so bits above
# the first True bit stay symbolic), and dispatches sequentially across the 4
# octets. Zero numeric enumeration; zero Word.to_nat.
# ==============================================================================

def pad8_u32(b0: Bool, b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool, b7: Bool) -> U32:
  U32{WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}}}}

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case False{}: Unit
    case True{}: P

def absurd_false_eq_true(-P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

def bool_and_true_pf(b: Bool) -> {Bool.and(b, True{}) == b : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def bool_and_false_pf(b: Bool) -> {Bool.and(b, False{}) == False{} : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def word_and_zero_pf(+n: Nat, +w: Word(n)) -> {Word.and(n, w, Word.zero(n)) == Word.zero(n) : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{+b, +t}:
          +sym_e = Equal.sym(Bool, Bool.and(b, False{}), False{}, bool_and_false_pf(b))
          %sym_e
            : {WCon{_, Word.and(p, t, Word.zero(p))} == WCon{False{}, Word.zero(p)} : Word(1n+p)}
          Equal.cong(Word(p), Word(1n+p), c => WCon{False{}, c},
            Word.and(p, t, Word.zero(p)), Word.zero(p), word_and_zero_pf(p, t))

def u32_and_255_pad8_pf(+x0: Bool, +x1: Bool, +x2: Bool, +x3: Bool, +x4: Bool, +x5: Bool, +x6: Bool, +x7: Bool, +hi24: Word(24n)) ->
  {U32.and(U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, hi24}}}}}}}}}, 255) == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}:
  +e0 = Equal.sym(Bool, Bool.and(x0, True{}), x0, bool_and_true_pf(x0))
  +e1 = Equal.sym(Bool, Bool.and(x1, True{}), x1, bool_and_true_pf(x1))
  +e2 = Equal.sym(Bool, Bool.and(x2, True{}), x2, bool_and_true_pf(x2))
  +e3 = Equal.sym(Bool, Bool.and(x3, True{}), x3, bool_and_true_pf(x3))
  +e4 = Equal.sym(Bool, Bool.and(x4, True{}), x4, bool_and_true_pf(x4))
  +e5 = Equal.sym(Bool, Bool.and(x5, True{}), x5, bool_and_true_pf(x5))
  +e6 = Equal.sym(Bool, Bool.and(x6, True{}), x6, bool_and_true_pf(x6))
  +e7 = Equal.sym(Bool, Bool.and(x7, True{}), x7, bool_and_true_pf(x7))
  +eh = Equal.sym(Word(24n), Word.and(24n, hi24, Word.zero(24n)), Word.zero(24n), word_and_zero_pf(24n, hi24))
  %e0 : {U32{WCon{_, WCon{Bool.and(x1, True{}), WCon{Bool.and(x2, True{}), WCon{Bool.and(x3, True{}), WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e1 : {U32{WCon{x0, WCon{_, WCon{Bool.and(x2, True{}), WCon{Bool.and(x3, True{}), WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e2 : {U32{WCon{x0, WCon{x1, WCon{_, WCon{Bool.and(x3, True{}), WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e3 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{_, WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e4 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{_, WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e5 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{_, WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e6 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{_, WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e7 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{_, Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %eh : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, _}}}}}}}}} == pad8_u32(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  {==}

# --------------------------------------------------------------------------
# Binary word-vs-zero comparison lemmas (zero case blowup on upper bits)
# --------------------------------------------------------------------------

def cmp_not_lt_fin(+ab: Bool, +ord: Cmp, h: {Cmp.is_lt(ord) == False{} : Bool}) -> {Cmp.is_lt(Word.cmp.fin(ab, False{}, ord)) == False{} : Bool}:
  match ab ord:
    case False{} EQ{}: {==}
    case True{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} GT{}: {==}
    case False{} LT{}:
      h
    case True{} LT{}:
      h

def word_cmp_zero_not_lt(+n: Nat, +w: Word(n)) -> {Cmp.is_lt(Word.cmp(n, w, Word.zero(n))) == False{} : Bool}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{+ab, +at}:
          cmp_not_lt_fin(ab, Word.cmp(p, at, Word.zero(p)), word_cmp_zero_not_lt(p, at))

def cmp_true_head_gt_go(+ord: Cmp, h: {Cmp.is_lt(ord) == False{} : Bool}) -> {Word.cmp.fin(True{}, False{}, ord) == GT{} : Cmp}:
  match ord:
    case EQ{}: {==}
    case GT{}: {==}
    case LT{}:
      absurd_false_eq_true({LT{} == GT{} : Cmp}, Equal.sym(Bool, True{}, False{}, h))

def word_cmp_true_head_gt(+p: Nat, +t: Word(p)) -> {Word.cmp(1n+p, WCon{True{}, t}, Word.zero(1n+p)) == GT{} : Cmp}:
  cmp_true_head_gt_go(Word.cmp(p, t, Word.zero(p)), word_cmp_zero_not_lt(p, t))

def pad8_high_bit_false_pf(+b0: Bool, +b1: Bool, +b2: Bool, +b3: Bool, +b4: Bool, +b5: Bool, +b6: Bool) ->
  {Num.high_bit(pad8_u32(b0, b1, b2, b3, b4, b5, b6, False{})) == False{} : Bool}:
  +e0 = Equal.sym(Bool, Bool.and(b0, False{}), False{}, bool_and_false_pf(b0))
  +e1 = Equal.sym(Bool, Bool.and(b1, False{}), False{}, bool_and_false_pf(b1))
  +e2 = Equal.sym(Bool, Bool.and(b2, False{}), False{}, bool_and_false_pf(b2))
  +e3 = Equal.sym(Bool, Bool.and(b3, False{}), False{}, bool_and_false_pf(b3))
  +e4 = Equal.sym(Bool, Bool.and(b4, False{}), False{}, bool_and_false_pf(b4))
  +e5 = Equal.sym(Bool, Bool.and(b5, False{}), False{}, bool_and_false_pf(b5))
  +e6 = Equal.sym(Bool, Bool.and(b6, False{}), False{}, bool_and_false_pf(b6))
  %e0 : {Num.bool_not(U32.is_eq(U32{WCon{_, WCon{Bool.and(b1, False{}), WCon{Bool.and(b2, False{}), WCon{Bool.and(b3, False{}), WCon{Bool.and(b4, False{}), WCon{Bool.and(b5, False{}), WCon{Bool.and(b6, False{}), WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  %e1 : {Num.bool_not(U32.is_eq(U32{WCon{False{}, WCon{_, WCon{Bool.and(b2, False{}), WCon{Bool.and(b3, False{}), WCon{Bool.and(b4, False{}), WCon{Bool.and(b5, False{}), WCon{Bool.and(b6, False{}), WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  %e2 : {Num.bool_not(U32.is_eq(U32{WCon{False{}, WCon{False{}, WCon{_, WCon{Bool.and(b3, False{}), WCon{Bool.and(b4, False{}), WCon{Bool.and(b5, False{}), WCon{Bool.and(b6, False{}), WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  %e3 : {Num.bool_not(U32.is_eq(U32{WCon{False{}, WCon{False{}, WCon{False{}, WCon{_, WCon{Bool.and(b4, False{}), WCon{Bool.and(b5, False{}), WCon{Bool.and(b6, False{}), WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  %e4 : {Num.bool_not(U32.is_eq(U32{WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{_, WCon{Bool.and(b5, False{}), WCon{Bool.and(b6, False{}), WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  %e5 : {Num.bool_not(U32.is_eq(U32{WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{_, WCon{Bool.and(b6, False{}), WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  %e6 : {Num.bool_not(U32.is_eq(U32{WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{_, WCon{False{}, Word.zero(24n)}}}}}}}}}, 0)) == False{} : Bool}
  {==}

def pad8_low7_gt_zero_0(+a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool) ->
  {Num.u32_is_zero(U32.and(pad8_u32(True{}, a1, a2, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}:
  Equal.cong(Cmp, Bool, Cmp.is_eq,
    Word.cmp(32n, WCon{True{}, WCon{Bool.and(a1, True{}), WCon{Bool.and(a2, True{}), WCon{Bool.and(a3, True{}), WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}}}}, Word.zero(32n)),
    GT{},
    word_cmp_true_head_gt(31n, WCon{Bool.and(a1, True{}), WCon{Bool.and(a2, True{}), WCon{Bool.and(a3, True{}), WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}}}))

def pad8_low7_gt_zero_1(+a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool) ->
  {Num.u32_is_zero(U32.and(pad8_u32(False{}, True{}, a2, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}:
  Equal.cong(Cmp, Bool, c => Cmp.is_eq(Word.cmp.fin(False{}, False{}, c)),
    Word.cmp(31n, WCon{True{}, WCon{Bool.and(a2, True{}), WCon{Bool.and(a3, True{}), WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}}}, Word.zero(31n)),
    GT{},
    word_cmp_true_head_gt(30n, WCon{Bool.and(a2, True{}), WCon{Bool.and(a3, True{}), WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}}))

def pad8_low7_gt_zero_2(+a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool) ->
  {Num.u32_is_zero(U32.and(pad8_u32(False{}, False{}, True{}, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}:
  Equal.cong(Cmp, Bool, c => Cmp.is_eq(Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, c))),
    Word.cmp(30n, WCon{True{}, WCon{Bool.and(a3, True{}), WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}}, Word.zero(30n)),
    GT{},
    word_cmp_true_head_gt(29n, WCon{Bool.and(a3, True{}), WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}))

def pad8_low7_gt_zero_3(+a4: Bool, +a5: Bool, +a6: Bool) ->
  {Num.u32_is_zero(U32.and(pad8_u32(False{}, False{}, False{}, True{}, a4, a5, a6, False{}), 127)) == False{} : Bool}:
  Equal.cong(Cmp, Bool, c => Cmp.is_eq(Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, c)))),
    Word.cmp(29n, WCon{True{}, WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}}, Word.zero(29n)),
    GT{},
    word_cmp_true_head_gt(28n, WCon{Bool.and(a4, True{}), WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}))

def pad8_low7_gt_zero_4(+a5: Bool, +a6: Bool) ->
  {Num.u32_is_zero(U32.and(pad8_u32(False{}, False{}, False{}, False{}, True{}, a5, a6, False{}), 127)) == False{} : Bool}:
  Equal.cong(Cmp, Bool, c => Cmp.is_eq(Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, c))))),
    Word.cmp(28n, WCon{True{}, WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}}, Word.zero(28n)),
    GT{},
    word_cmp_true_head_gt(27n, WCon{Bool.and(a5, True{}), WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}))

def pad8_low7_gt_zero_5(+a6: Bool) ->
  {Num.u32_is_zero(U32.and(pad8_u32(False{}, False{}, False{}, False{}, False{}, True{}, a6, False{}), 127)) == False{} : Bool}:
  Equal.cong(Cmp, Bool, c => Cmp.is_eq(Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, Word.cmp.fin(False{}, False{}, c)))))),
    Word.cmp(27n, WCon{True{}, WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}}, Word.zero(27n)),
    GT{},
    word_cmp_true_head_gt(26n, WCon{Bool.and(a6, True{}), WCon{False{}, Word.zero(24n)}}))

def pad8_low7_gt_zero_6() ->
  {Num.u32_is_zero(U32.and(pad8_u32(False{}, False{}, False{}, False{}, False{}, False{}, True{}, False{}), 127)) == False{} : Bool}:
  {==}

# --------------------------------------------------------------------------
# Single-octet post-strip minimality & non-negativity helpers (for 1..4 bytes)
# --------------------------------------------------------------------------

def pos_min_1(+a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  h127: {Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.go([pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == True{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_minimal(Num.encode_mag.done([pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == True{} : Bool}
      Equal.cong(Bool, Bool, Num.bool_not, Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)), False{}, h127)

def pos_min_2(+p0: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  h127: {Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.go([p0, pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == True{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_minimal(Num.encode_mag.done([p0, pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == True{} : Bool}
      Equal.cong(Bool, Bool, z => Num.is_minimal.multi.go(z, p0), Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)), False{}, h127)

def pos_min_3(+p0: U32, +p1: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  h127: {Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.go([p0, p1, pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == True{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_minimal(Num.encode_mag.done([p0, p1, pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == True{} : Bool}
      Equal.cong(Bool, Bool, z => Num.is_minimal.multi.go(z, p1), Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)), False{}, h127)

def pos_min_4(+p0: U32, +p1: U32, +p2: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  h127: {Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)) == False{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.go([p0, p1, p2, pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == True{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_minimal(Num.encode_mag.done([p0, p1, p2, pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == True{} : Bool}
      Equal.cong(Bool, Bool, z => Num.is_minimal.multi.go(z, p2), Num.u32_is_zero(U32.and(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{}), 127)), False{}, h127)

def pos_nonneg_1(+a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool) ->
  {Num.is_negative(Num.encode_mag.go([pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == False{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_negative(Num.encode_mag.done([pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == False{} : Bool}
      pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6)

def pos_nonneg_2(+p0: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool) ->
  {Num.is_negative(Num.encode_mag.go([p0, pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == False{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_negative(Num.encode_mag.done([p0, pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == False{} : Bool}
      pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6)

def pos_nonneg_3(+p0: U32, +p1: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool) ->
  {Num.is_negative(Num.encode_mag.go([p0, p1, pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == False{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_negative(Num.encode_mag.done([p0, p1, pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == False{} : Bool}
      pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6)

def pos_nonneg_4(+p0: U32, +p1: U32, +p2: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool) ->
  {Num.is_negative(Num.encode_mag.go([p0, p1, p2, pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)], False{})) == False{} : Bool}:
  match a7:
    case True{}: {==}
    case False{}:
      +hb = Equal.sym(Bool, Num.high_bit(pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})), False{}, pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6))
      %hb : {Num.is_negative(Num.encode_mag.done([p0, p1, p2, pad8_u32(a0, a1, a2, a3, a4, a5, a6, False{})], _, False{})) == False{} : Bool}
      pad8_high_bit_false_pf(a0, a1, a2, a3, a4, a5, a6)

# --------------------------------------------------------------------------
# LSB-first 9-case dispatch per octet (matches Num.strip_be_zeros bit order)
# --------------------------------------------------------------------------

def enc_min_1(+a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool) ->
  {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(2n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)])), False{})) == True{} : Bool}:
  match a0:
    case True{}: pos_min_1(True{}, a1, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_0(a1, a2, a3, a4, a5, a6))
    case False{}:
      match a1:
        case True{}: pos_min_1(False{}, True{}, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_1(a2, a3, a4, a5, a6))
        case False{}:
          match a2:
            case True{}: pos_min_1(False{}, False{}, True{}, a3, a4, a5, a6, a7, pad8_low7_gt_zero_2(a3, a4, a5, a6))
            case False{}:
              match a3:
                case True{}: pos_min_1(False{}, False{}, False{}, True{}, a4, a5, a6, a7, pad8_low7_gt_zero_3(a4, a5, a6))
                case False{}:
                  match a4:
                    case True{}: pos_min_1(False{}, False{}, False{}, False{}, True{}, a5, a6, a7, pad8_low7_gt_zero_4(a5, a6))
                    case False{}:
                      match a5:
                        case True{}: pos_min_1(False{}, False{}, False{}, False{}, False{}, True{}, a6, a7, pad8_low7_gt_zero_5(a6))
                        case False{}:
                          match a6:
                            case True{}: pos_min_1(False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7, pad8_low7_gt_zero_6())
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: {==}

def enc_min_2(+p0: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  hnext: {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(2n, [p0])), False{})) == True{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(3n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7), p0])), False{})) == True{} : Bool}:
  match a0:
    case True{}: pos_min_2(p0, True{}, a1, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_0(a1, a2, a3, a4, a5, a6))
    case False{}:
      match a1:
        case True{}: pos_min_2(p0, False{}, True{}, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_1(a2, a3, a4, a5, a6))
        case False{}:
          match a2:
            case True{}: pos_min_2(p0, False{}, False{}, True{}, a3, a4, a5, a6, a7, pad8_low7_gt_zero_2(a3, a4, a5, a6))
            case False{}:
              match a3:
                case True{}: pos_min_2(p0, False{}, False{}, False{}, True{}, a4, a5, a6, a7, pad8_low7_gt_zero_3(a4, a5, a6))
                case False{}:
                  match a4:
                    case True{}: pos_min_2(p0, False{}, False{}, False{}, False{}, True{}, a5, a6, a7, pad8_low7_gt_zero_4(a5, a6))
                    case False{}:
                      match a5:
                        case True{}: pos_min_2(p0, False{}, False{}, False{}, False{}, False{}, True{}, a6, a7, pad8_low7_gt_zero_5(a6))
                        case False{}:
                          match a6:
                            case True{}: pos_min_2(p0, False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7, pad8_low7_gt_zero_6())
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: hnext

def enc_min_3(+p0: U32, +p1: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  hnext: {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(3n, [p1, p0])), False{})) == True{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(4n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7), p1, p0])), False{})) == True{} : Bool}:
  match a0:
    case True{}: pos_min_3(p0, p1, True{}, a1, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_0(a1, a2, a3, a4, a5, a6))
    case False{}:
      match a1:
        case True{}: pos_min_3(p0, p1, False{}, True{}, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_1(a2, a3, a4, a5, a6))
        case False{}:
          match a2:
            case True{}: pos_min_3(p0, p1, False{}, False{}, True{}, a3, a4, a5, a6, a7, pad8_low7_gt_zero_2(a3, a4, a5, a6))
            case False{}:
              match a3:
                case True{}: pos_min_3(p0, p1, False{}, False{}, False{}, True{}, a4, a5, a6, a7, pad8_low7_gt_zero_3(a4, a5, a6))
                case False{}:
                  match a4:
                    case True{}: pos_min_3(p0, p1, False{}, False{}, False{}, False{}, True{}, a5, a6, a7, pad8_low7_gt_zero_4(a5, a6))
                    case False{}:
                      match a5:
                        case True{}: pos_min_3(p0, p1, False{}, False{}, False{}, False{}, False{}, True{}, a6, a7, pad8_low7_gt_zero_5(a6))
                        case False{}:
                          match a6:
                            case True{}: pos_min_3(p0, p1, False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7, pad8_low7_gt_zero_6())
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: hnext

def enc_min_4(+p0: U32, +p1: U32, +p2: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  hnext: {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(4n, [p2, p1, p0])), False{})) == True{} : Bool}) ->
  {Num.is_minimal(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(5n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7), p2, p1, p0])), False{})) == True{} : Bool}:
  match a0:
    case True{}: pos_min_4(p0, p1, p2, True{}, a1, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_0(a1, a2, a3, a4, a5, a6))
    case False{}:
      match a1:
        case True{}: pos_min_4(p0, p1, p2, False{}, True{}, a2, a3, a4, a5, a6, a7, pad8_low7_gt_zero_1(a2, a3, a4, a5, a6))
        case False{}:
          match a2:
            case True{}: pos_min_4(p0, p1, p2, False{}, False{}, True{}, a3, a4, a5, a6, a7, pad8_low7_gt_zero_2(a3, a4, a5, a6))
            case False{}:
              match a3:
                case True{}: pos_min_4(p0, p1, p2, False{}, False{}, False{}, True{}, a4, a5, a6, a7, pad8_low7_gt_zero_3(a4, a5, a6))
                case False{}:
                  match a4:
                    case True{}: pos_min_4(p0, p1, p2, False{}, False{}, False{}, False{}, True{}, a5, a6, a7, pad8_low7_gt_zero_4(a5, a6))
                    case False{}:
                      match a5:
                        case True{}: pos_min_4(p0, p1, p2, False{}, False{}, False{}, False{}, False{}, True{}, a6, a7, pad8_low7_gt_zero_5(a6))
                        case False{}:
                          match a6:
                            case True{}: pos_min_4(p0, p1, p2, False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7, pad8_low7_gt_zero_6())
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: hnext

def enc_nonneg_1(+a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool) ->
  {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(2n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7)])), False{})) == False{} : Bool}:
  match a0:
    case True{}: pos_nonneg_1(True{}, a1, a2, a3, a4, a5, a6, a7)
    case False{}:
      match a1:
        case True{}: pos_nonneg_1(False{}, True{}, a2, a3, a4, a5, a6, a7)
        case False{}:
          match a2:
            case True{}: pos_nonneg_1(False{}, False{}, True{}, a3, a4, a5, a6, a7)
            case False{}:
              match a3:
                case True{}: pos_nonneg_1(False{}, False{}, False{}, True{}, a4, a5, a6, a7)
                case False{}:
                  match a4:
                    case True{}: pos_nonneg_1(False{}, False{}, False{}, False{}, True{}, a5, a6, a7)
                    case False{}:
                      match a5:
                        case True{}: pos_nonneg_1(False{}, False{}, False{}, False{}, False{}, True{}, a6, a7)
                        case False{}:
                          match a6:
                            case True{}: pos_nonneg_1(False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7)
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: {==}

def enc_nonneg_2(+p0: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  hnext: {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(2n, [p0])), False{})) == False{} : Bool}) ->
  {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(3n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7), p0])), False{})) == False{} : Bool}:
  match a0:
    case True{}: pos_nonneg_2(p0, True{}, a1, a2, a3, a4, a5, a6, a7)
    case False{}:
      match a1:
        case True{}: pos_nonneg_2(p0, False{}, True{}, a2, a3, a4, a5, a6, a7)
        case False{}:
          match a2:
            case True{}: pos_nonneg_2(p0, False{}, False{}, True{}, a3, a4, a5, a6, a7)
            case False{}:
              match a3:
                case True{}: pos_nonneg_2(p0, False{}, False{}, False{}, True{}, a4, a5, a6, a7)
                case False{}:
                  match a4:
                    case True{}: pos_nonneg_2(p0, False{}, False{}, False{}, False{}, True{}, a5, a6, a7)
                    case False{}:
                      match a5:
                        case True{}: pos_nonneg_2(p0, False{}, False{}, False{}, False{}, False{}, True{}, a6, a7)
                        case False{}:
                          match a6:
                            case True{}: pos_nonneg_2(p0, False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7)
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: hnext

def enc_nonneg_3(+p0: U32, +p1: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  hnext: {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(3n, [p1, p0])), False{})) == False{} : Bool}) ->
  {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(4n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7), p1, p0])), False{})) == False{} : Bool}:
  match a0:
    case True{}: pos_nonneg_3(p0, p1, True{}, a1, a2, a3, a4, a5, a6, a7)
    case False{}:
      match a1:
        case True{}: pos_nonneg_3(p0, p1, False{}, True{}, a2, a3, a4, a5, a6, a7)
        case False{}:
          match a2:
            case True{}: pos_nonneg_3(p0, p1, False{}, False{}, True{}, a3, a4, a5, a6, a7)
            case False{}:
              match a3:
                case True{}: pos_nonneg_3(p0, p1, False{}, False{}, False{}, True{}, a4, a5, a6, a7)
                case False{}:
                  match a4:
                    case True{}: pos_nonneg_3(p0, p1, False{}, False{}, False{}, False{}, True{}, a5, a6, a7)
                    case False{}:
                      match a5:
                        case True{}: pos_nonneg_3(p0, p1, False{}, False{}, False{}, False{}, False{}, True{}, a6, a7)
                        case False{}:
                          match a6:
                            case True{}: pos_nonneg_3(p0, p1, False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7)
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: hnext

def enc_nonneg_4(+p0: U32, +p1: U32, +p2: U32, +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  hnext: {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(4n, [p2, p1, p0])), False{})) == False{} : Bool}) ->
  {Num.is_negative(Num.encode_mag.branch(Bytes.reverse(Num.strip_be_zeros(5n, [pad8_u32(a0, a1, a2, a3, a4, a5, a6, a7), p2, p1, p0])), False{})) == False{} : Bool}:
  match a0:
    case True{}: pos_nonneg_4(p0, p1, p2, True{}, a1, a2, a3, a4, a5, a6, a7)
    case False{}:
      match a1:
        case True{}: pos_nonneg_4(p0, p1, p2, False{}, True{}, a2, a3, a4, a5, a6, a7)
        case False{}:
          match a2:
            case True{}: pos_nonneg_4(p0, p1, p2, False{}, False{}, True{}, a3, a4, a5, a6, a7)
            case False{}:
              match a3:
                case True{}: pos_nonneg_4(p0, p1, p2, False{}, False{}, False{}, True{}, a4, a5, a6, a7)
                case False{}:
                  match a4:
                    case True{}: pos_nonneg_4(p0, p1, p2, False{}, False{}, False{}, False{}, True{}, a5, a6, a7)
                    case False{}:
                      match a5:
                        case True{}: pos_nonneg_4(p0, p1, p2, False{}, False{}, False{}, False{}, False{}, True{}, a6, a7)
                        case False{}:
                          match a6:
                            case True{}: pos_nonneg_4(p0, p1, p2, False{}, False{}, False{}, False{}, False{}, False{}, True{}, a7)
                            case False{}:
                              match a7:
                                case True{}: {==}
                                case False{}: hnext

# --------------------------------------------------------------------------
# Main universal theorems over live Num.encode_u32 and ByteOps.op_size
# --------------------------------------------------------------------------

def w8(x0: Bool, x1: Bool, x2: Bool, x3: Bool, x4: Bool, x5: Bool, x6: Bool, x7: Bool, +n: Nat, t: Word(n)) -> Word((8n + n : Nat)):
  WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, t}}}}}}}}

def mk_u32(w: Word(32n)) -> U32:
  U32{w}

def encode_u32_is_minimal_pf(+u: U32) -> {Num.is_minimal(Num.encode_u32(u)) == True{} : Bool}:
  match u:
    case U32{x}:
      WCon{+b0, t1} = x
      WCon{+b1, t2} = t1
      WCon{+b2, t3} = t2
      WCon{+b3, t4} = t3
      WCon{+b4, t5} = t4
      WCon{+b5, t6} = t5
      WCon{+b6, t7} = t6
      WCon{+b7, t8} = t7
      WCon{+b8, t9} = t8
      WCon{+b9, t10} = t9
      WCon{+b10, t11} = t10
      WCon{+b11, t12} = t11
      WCon{+b12, t13} = t12
      WCon{+b13, t14} = t13
      WCon{+b14, t15} = t14
      WCon{+b15, t16} = t15
      WCon{+b16, t17} = t16
      WCon{+b17, t18} = t17
      WCon{+b18, t19} = t18
      WCon{+b19, t20} = t19
      WCon{+b20, t21} = t20
      WCon{+b21, t22} = t21
      WCon{+b22, t23} = t22
      WCon{+b23, t24} = t23
      WCon{+b24, t25} = t24
      WCon{+b25, t26} = t25
      WCon{+b26, t27} = t26
      WCon{+b27, t28} = t27
      WCon{+b28, t29} = t28
      WCon{+b29, t30} = t29
      WCon{+b30, t31} = t30
      WCon{+b31, t32} = t31
      match t32:
        case WNil{}:
          +w3 = w8(b24, b25, b26, b27, b28, b29, b30, b31, 0n, WNil{})
          +w23 = w8(b16, b17, b18, b19, b20, b21, b22, b23, 8n, w3)
          +w123 = w8(b8, b9, b10, b11, b12, b13, b14, b15, 16n, w23)
          +u_full = mk_u32(w8(b0, b1, b2, b3, b4, b5, b6, b7, 24n, w123))
          +p0 = pad8_u32(b0, b1, b2, b3, b4, b5, b6, b7)
          +p1 = pad8_u32(b8, b9, b10, b11, b12, b13, b14, b15)
          +p2 = pad8_u32(b16, b17, b18, b19, b20, b21, b22, b23)
          +p3 = pad8_u32(b24, b25, b26, b27, b28, b29, b30, b31)
          +e0 = Equal.sym(U32, U32.and(u_full, 255), p0, u32_and_255_pad8_pf(b0, b1, b2, b3, b4, b5, b6, b7, w123))
          +e1 = Equal.sym(U32, U32.and(U32.shrn(u_full, 8n), 255), p1, u32_and_255_pad8_pf(b8, b9, b10, b11, b12, b13, b14, b15, w8(b16, b17, b18, b19, b20, b21, b22, b23, 16n, w8(b24, b25, b26, b27, b28, b29, b30, b31, 8n, Word.zero(8n)))))
          +e2 = Equal.sym(U32, U32.and(U32.shrn(u_full, 16n), 255), p2, u32_and_255_pad8_pf(b16, b17, b18, b19, b20, b21, b22, b23, w8(b24, b25, b26, b27, b28, b29, b30, b31, 16n, Word.zero(16n))))
          %e0 : {Num.is_minimal(Num.encode_mag([_, U32.and(U32.shrn(u_full, 8n), 255), U32.and(U32.shrn(u_full, 16n), 255), p3], False{})) == True{} : Bool}
          %e1 : {Num.is_minimal(Num.encode_mag([p0, _, U32.and(U32.shrn(u_full, 16n), 255), p3], False{})) == True{} : Bool}
          %e2 : {Num.is_minimal(Num.encode_mag([p0, p1, _, p3], False{})) == True{} : Bool}
          +m1 = enc_min_1(b0, b1, b2, b3, b4, b5, b6, b7)
          +m2 = enc_min_2(p0, b8, b9, b10, b11, b12, b13, b14, b15, m1)
          +m3 = enc_min_3(p0, p1, b16, b17, b18, b19, b20, b21, b22, b23, m2)
          enc_min_4(p0, p1, p2, b24, b25, b26, b27, b28, b29, b30, b31, m3)

def encode_u32_is_nonneg_pf(+u: U32) -> {Num.is_negative(Num.encode_u32(u)) == False{} : Bool}:
  match u:
    case U32{x}:
      WCon{+b0, t1} = x
      WCon{+b1, t2} = t1
      WCon{+b2, t3} = t2
      WCon{+b3, t4} = t3
      WCon{+b4, t5} = t4
      WCon{+b5, t6} = t5
      WCon{+b6, t7} = t6
      WCon{+b7, t8} = t7
      WCon{+b8, t9} = t8
      WCon{+b9, t10} = t9
      WCon{+b10, t11} = t10
      WCon{+b11, t12} = t11
      WCon{+b12, t13} = t12
      WCon{+b13, t14} = t13
      WCon{+b14, t15} = t14
      WCon{+b15, t16} = t15
      WCon{+b16, t17} = t16
      WCon{+b17, t18} = t17
      WCon{+b18, t19} = t18
      WCon{+b19, t20} = t19
      WCon{+b20, t21} = t20
      WCon{+b21, t22} = t21
      WCon{+b22, t23} = t22
      WCon{+b23, t24} = t23
      WCon{+b24, t25} = t24
      WCon{+b25, t26} = t25
      WCon{+b26, t27} = t26
      WCon{+b27, t28} = t27
      WCon{+b28, t29} = t28
      WCon{+b29, t30} = t29
      WCon{+b30, t31} = t30
      WCon{+b31, t32} = t31
      match t32:
        case WNil{}:
          +w3 = w8(b24, b25, b26, b27, b28, b29, b30, b31, 0n, WNil{})
          +w23 = w8(b16, b17, b18, b19, b20, b21, b22, b23, 8n, w3)
          +w123 = w8(b8, b9, b10, b11, b12, b13, b14, b15, 16n, w23)
          +u_full = mk_u32(w8(b0, b1, b2, b3, b4, b5, b6, b7, 24n, w123))
          +p0 = pad8_u32(b0, b1, b2, b3, b4, b5, b6, b7)
          +p1 = pad8_u32(b8, b9, b10, b11, b12, b13, b14, b15)
          +p2 = pad8_u32(b16, b17, b18, b19, b20, b21, b22, b23)
          +p3 = pad8_u32(b24, b25, b26, b27, b28, b29, b30, b31)
          +e0 = Equal.sym(U32, U32.and(u_full, 255), p0, u32_and_255_pad8_pf(b0, b1, b2, b3, b4, b5, b6, b7, w123))
          +e1 = Equal.sym(U32, U32.and(U32.shrn(u_full, 8n), 255), p1, u32_and_255_pad8_pf(b8, b9, b10, b11, b12, b13, b14, b15, w8(b16, b17, b18, b19, b20, b21, b22, b23, 16n, w8(b24, b25, b26, b27, b28, b29, b30, b31, 8n, Word.zero(8n)))))
          +e2 = Equal.sym(U32, U32.and(U32.shrn(u_full, 16n), 255), p2, u32_and_255_pad8_pf(b16, b17, b18, b19, b20, b21, b22, b23, w8(b24, b25, b26, b27, b28, b29, b30, b31, 16n, Word.zero(16n))))
          %e0 : {Num.is_negative(Num.encode_mag([_, U32.and(U32.shrn(u_full, 8n), 255), U32.and(U32.shrn(u_full, 16n), 255), p3], False{})) == False{} : Bool}
          %e1 : {Num.is_negative(Num.encode_mag([p0, _, U32.and(U32.shrn(u_full, 16n), 255), p3], False{})) == False{} : Bool}
          %e2 : {Num.is_negative(Num.encode_mag([p0, p1, _, p3], False{})) == False{} : Bool}
          +n1 = enc_nonneg_1(b0, b1, b2, b3, b4, b5, b6, b7)
          +n2 = enc_nonneg_2(p0, b8, b9, b10, b11, b12, b13, b14, b15, n1)
          +n3 = enc_nonneg_3(p0, p1, b16, b17, b18, b19, b20, b21, b22, b23, n2)
          enc_nonneg_4(p0, p1, p2, b24, b25, b26, b27, b28, b29, b30, b31, n3)

def op_size_is_minimal_pf(+item: +List<U32>) -> {Num.is_minimal(ByteOps.op_size(item)) == True{} : Bool}:
  encode_u32_is_minimal_pf(U32.from_nat(ByteOps.bytes_len(item)))

def op_size_is_nonneg_pf(+item: +List<U32>) -> {Num.is_negative(ByteOps.op_size(item)) == False{} : Bool}:
  encode_u32_is_nonneg_pf(U32.from_nat(ByteOps.bytes_len(item)))
