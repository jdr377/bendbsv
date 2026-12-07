import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/bytes_proofs.bend as BytesProofs
import ../primitives/validated.bend as Validated
import ../primitives/validated_proofs.bend as ByteProofs
import ../primitives/u64.bend as U64
import ../primitives/u64_proofs.bend as U64Proofs
import ../primitives/cursor.bend as Cursor
import ../primitives/compactsize.bend as CompactSize
import ../primitives/hash.bend as Hash
import ../primitives/raw_cursor_proofs.bend as RawCursorProofs
import ./outpoint.bend as Prevout
import ./tx_bytes.bend as TxBytes
import ./raw_payload_spec.bend as RawPayloadSpec
import ./raw_length_proofs.bend as RawLength
import ./raw_output_proofs.bend as RawOutput
import ./raw_decoder_proofs.bend as RawDecoder

# ==============================================================================
# Checked raw transaction codec composition proofs (bsv-plan-proof-raw)
#
# Proves over live production TxBytes, CompactSize, Cursor, Hash, and U64:
#   1. Exact LE4 U32 roundtrip: Cursor.read_u32_le(Hash.put_u32_le(x) ++ rest)
#      == Done{CursorU32{x, Cursor{rest}}} for all x: U32.
#   2. Exact binary U32 div/mod by 2^8, 2^16, 2^24 (shift-register invariant
#      over U32.divmod.go; zero to_nat, zero case blowup).
#   3. Universal CompactSize roundtrip & byte validity for all x: U64.U64:
#      CompactSize.decode(CompactSize.encode(x) ++ rest) == Done{CompactOut{x, rest}}.
#   4. Exact Cursor.fits / Cursor.split_take / Cursor.read_exact on prefix ++ rest.
#   5. Full structural list induction over TxInBytes, TxOutBytes, and scripts:
#      - TxBytes.parse_prefix(TxBytes.serialize(tx) ++ rest) == Some{TransactionPrefix{tx, rest}}
#      - TxBytes.deserialize_checked(TxBytes.serialize(tx)) == Done{tx}
#      - TxBytes.deserialize_checked(TxBytes.serialize(tx) ++ (b <> rest)) == Fail{Trailing{}}
#      - TxBytes.deserialize_transaction(TxBytes.serialize(tx)) == Done{tx}
#        when valid_transaction(tx) == True{} (separating canonicality from syntax).
#   6. Arbitrary 64-bit U64 satoshi bridge (zero unary Nat conversion on amounts).
# ==============================================================================

# --------------------------------------------------------------------------
# 0. Basic Boolean, Nat, and List utilities
# --------------------------------------------------------------------------

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      P

def absurd_false_eq_true(P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

def and_intro(+a: Bool, +b: Bool, ha: {a == True{} : Bool}, hb: {b == True{} : Bool}) -> {Bool.and(a, b) == True{} : Bool}:
  %Equal.sym(Bool, a, True{}, ha) : {Bool.and(_, b) == True{} : Bool}
  hb

def and_left(+a: Bool, +b: Bool, hab: {Bool.and(a, b) == True{} : Bool}) -> {a == True{} : Bool}:
  match a:
    case True{}: {==}
    case False{}: absurd_false_eq_true({False{} == True{} : Bool}, hab)

def and_right(+a: Bool, +b: Bool, hab: {Bool.and(a, b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case True{}: hab
    case False{}: absurd_false_eq_true({b == True{} : Bool}, hab)

def nat_is_eq_sound(+a: Nat, +b: Nat, h: {Nat.is_eq(a, b) == True{} : Bool}) -> {a == b : Nat}:
  match a b:
    case 0n 0n: {==}
    case 0n 1n+bp: absurd_false_eq_true({0n == 1n+bp : Nat}, h)
    case 1n+ap 0n: absurd_false_eq_true({1n+ap == 0n : Nat}, h)
    case 1n+ap 1n+bp:
      Equal.cong(Nat, Nat, k => 1n+k, ap, bp, nat_is_eq_sound(ap, bp, h))

def list_append_nil_right(-A: Data, +xs: +List<A>) -> {List.append(&2, A, xs, Nil{}) == xs : +List<A>}:
  match xs:
    case Nil{}: {==}
    case h <> t:
      Equal.cong(+List<A>, +List<A>, r => h <> r, List.append(&2, A, t, Nil{}), t, list_append_nil_right(A, t))

def list_append_assoc(-A: Data, +xs: +List<A>, +ys: +List<A>, +zs: +List<A>) ->
  {List.append(&2, A, List.append(&2, A, xs, ys), zs) == List.append(&2, A, xs, List.append(&2, A, ys, zs)) : +List<A>}:
  match xs:
    case Nil{}: {==}
    case h <> t:
      Equal.cong(+List<A>, +List<A>, r => h <> r,
        List.append(&2, A, List.append(&2, A, t, ys), zs),
        List.append(&2, A, t, List.append(&2, A, ys, zs)),
        list_append_assoc(A, t, ys, zs))

def bytes_ok_append(+xs: +List<U32>, +ys: +List<U32>,
  +hx: {Validated.bytes_ok(xs) == True{} : Bool},
  hy: {Validated.bytes_ok(ys) == True{} : Bool}) ->
  {Validated.bytes_ok(List.append(&2, U32, xs, ys)) == True{} : Bool}:
  match xs:
    case Nil{}: hy
    case +h <> t:
      +both = ByteProofs.bytes_ok_as_and(h, t, hx)
      ByteProofs.bytes_ok_cons(h, List.append(&2, U32, t, ys),
        and_left(U32.is_lt(h, 256), Validated.bytes_ok(t), both),
        bytes_ok_append(t, ys, and_right(U32.is_lt(h, 256), Validated.bytes_ok(t), both), hy))

# --------------------------------------------------------------------------
# 1. Word(n) bit-lane arithmetic: put_u32_le <-> Cursor.read_u32_le
# --------------------------------------------------------------------------

def w8(x0: Bool, x1: Bool, x2: Bool, x3: Bool, x4: Bool, x5: Bool, x6: Bool, x7: Bool, +n: Nat, t: Word(n)) -> Word((8n + n : Nat)):
  WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, t}}}}}}}}

def mk_u32(w: Word(32n)) -> U32:
  U32{w}

def pad8_w(x0: Bool, x1: Bool, x2: Bool, x3: Bool, x4: Bool, x5: Bool, x6: Bool, x7: Bool) -> Word(32n):
  w8(x0, x1, x2, x3, x4, x5, x6, x7, 24n, Word.zero(24n))

def pad8(x0: Bool, x1: Bool, x2: Bool, x3: Bool, x4: Bool, x5: Bool, x6: Bool, x7: Bool) -> U32:
  U32{pad8_w(x0, x1, x2, x3, x4, x5, x6, x7)}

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
          Equal.trans(Word(1n+p),
            WCon{Bool.and(b, False{}), Word.and(p, t, Word.zero(p))},
            WCon{False{}, Word.and(p, t, Word.zero(p))},
            WCon{False{}, Word.zero(p)},
            Equal.cong(Bool, Word(1n+p), x => WCon{x, Word.and(p, t, Word.zero(p))}, Bool.and(b, False{}), False{}, bool_and_false_pf(b)),
            Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.and(p, t, Word.zero(p)), Word.zero(p), word_and_zero_pf(p, t)))

def u32_and_255_pad8_pf(+x0: Bool, +x1: Bool, +x2: Bool, +x3: Bool, +x4: Bool, +x5: Bool, +x6: Bool, +x7: Bool, +hi24: Word(24n)) ->
  {U32.and(U32{w8(x0, x1, x2, x3, x4, x5, x6, x7, 24n, hi24)}, 255) == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}:
  +e0 = Equal.sym(Bool, Bool.and(x0, True{}), x0, bool_and_true_pf(x0))
  +e1 = Equal.sym(Bool, Bool.and(x1, True{}), x1, bool_and_true_pf(x1))
  +e2 = Equal.sym(Bool, Bool.and(x2, True{}), x2, bool_and_true_pf(x2))
  +e3 = Equal.sym(Bool, Bool.and(x3, True{}), x3, bool_and_true_pf(x3))
  +e4 = Equal.sym(Bool, Bool.and(x4, True{}), x4, bool_and_true_pf(x4))
  +e5 = Equal.sym(Bool, Bool.and(x5, True{}), x5, bool_and_true_pf(x5))
  +e6 = Equal.sym(Bool, Bool.and(x6, True{}), x6, bool_and_true_pf(x6))
  +e7 = Equal.sym(Bool, Bool.and(x7, True{}), x7, bool_and_true_pf(x7))
  +eh = Equal.sym(Word(24n), Word.and(24n, hi24, Word.zero(24n)), Word.zero(24n), word_and_zero_pf(24n, hi24))
  %e0 : {U32{WCon{_, WCon{Bool.and(x1, True{}), WCon{Bool.and(x2, True{}), WCon{Bool.and(x3, True{}), WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e1 : {U32{WCon{x0, WCon{_, WCon{Bool.and(x2, True{}), WCon{Bool.and(x3, True{}), WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e2 : {U32{WCon{x0, WCon{x1, WCon{_, WCon{Bool.and(x3, True{}), WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e3 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{_, WCon{Bool.and(x4, True{}), WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e4 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{_, WCon{Bool.and(x5, True{}), WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e5 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{_, WCon{Bool.and(x6, True{}), WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e6 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{_, WCon{Bool.and(x7, True{}), Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %e7 : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{_, Word.and(24n, hi24, Word.zero(24n))}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  %eh : {U32{WCon{x0, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, _}}}}}}}}} == pad8(x0, x1, x2, x3, x4, x5, x6, x7) : U32}
  {==}

def cmp_lt_fin_false(+ab: Bool, +ord: Cmp, h: {Cmp.is_lt(ord) == True{} : Bool}) ->
  {Cmp.is_lt(Word.cmp.fin(ab, False{}, ord)) == True{} : Bool}:
  match ab ord:
    case False{} LT{}: {==}
    case True{} LT{}: {==}
    case False{} EQ{}: h
    case True{} EQ{}: h
    case False{} GT{}: h
    case True{} GT{}: h

def pad8_lt_256_pf(+x0: Bool, +x1: Bool, +x2: Bool, +x3: Bool, +x4: Bool, +x5: Bool, +x6: Bool, +x7: Bool) ->
  {U32.is_lt(pad8(x0, x1, x2, x3, x4, x5, x6, x7), 256) == True{} : Bool}:
  cmp_lt_fin_false(x0, Word.cmp(31n, WCon{x1, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, Word.zero(24n)}}}}}}}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, Word.zero(23n)}}}}}}}}),
  cmp_lt_fin_false(x1, Word.cmp(30n, WCon{x2, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, Word.zero(24n)}}}}}}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, Word.zero(23n)}}}}}}}),
  cmp_lt_fin_false(x2, Word.cmp(29n, WCon{x3, WCon{x4, WCon{x5, WCon{x6, WCon{x7, Word.zero(24n)}}}}}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, Word.zero(23n)}}}}}}),
  cmp_lt_fin_false(x3, Word.cmp(28n, WCon{x4, WCon{x5, WCon{x6, WCon{x7, Word.zero(24n)}}}}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, Word.zero(23n)}}}}}),
  cmp_lt_fin_false(x4, Word.cmp(27n, WCon{x5, WCon{x6, WCon{x7, Word.zero(24n)}}}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, Word.zero(23n)}}}}),
  cmp_lt_fin_false(x5, Word.cmp(26n, WCon{x6, WCon{x7, Word.zero(24n)}}, WCon{False{}, WCon{False{}, WCon{True{}, Word.zero(23n)}}}),
  cmp_lt_fin_false(x6, Word.cmp(25n, WCon{x7, Word.zero(24n)}, WCon{False{}, WCon{True{}, Word.zero(23n)}}),
  cmp_lt_fin_false(x7, LT{}, {==}))))))))

def u32_and_255_lt_256_pf(+x: U32) -> {U32.is_lt(U32.and(x, 255), 256) == True{} : Bool}:
  match x:
    case U32{w}:
      WCon{+b0, t1} = w
      WCon{+b1, t2} = t1
      WCon{+b2, t3} = t2
      WCon{+b3, t4} = t3
      WCon{+b4, t5} = t4
      WCon{+b5, t6} = t5
      WCon{+b6, t7} = t6
      WCon{+b7, +hi24} = t7
      +ep = u32_and_255_pad8_pf(b0, b1, b2, b3, b4, b5, b6, b7, hi24)
      Equal.trans(Bool,
        U32.is_lt(U32.and(U32{w8(b0, b1, b2, b3, b4, b5, b6, b7, 24n, hi24)}, 255), 256),
        U32.is_lt(pad8(b0, b1, b2, b3, b4, b5, b6, b7), 256),
        True{},
        Equal.cong(U32, Bool, z => U32.is_lt(z, 256), U32.and(U32{w8(b0, b1, b2, b3, b4, b5, b6, b7, 24n, hi24)}, 255), pad8(b0, b1, b2, b3, b4, b5, b6, b7), ep),
        pad8_lt_256_pf(b0, b1, b2, b3, b4, b5, b6, b7))

def put_u32_le_bytes_ok_pf(+x: U32) -> {Validated.bytes_ok(Hash.put_u32_le(x)) == True{} : Bool}:
  +b0 = U32.and(x, 255)
  +b1 = U32.and(U32.shrn(x, 8n), 255)
  +b2 = U32.and(U32.shrn(x, 16n), 255)
  +b3 = U32.and(U32.shrn(x, 24n), 255)
  ByteProofs.bytes_ok_cons(b0, [b1, b2, b3], u32_and_255_lt_256_pf(x),
    ByteProofs.bytes_ok_cons(b1, [b2, b3], u32_and_255_lt_256_pf(U32.shrn(x, 8n)),
      ByteProofs.bytes_ok_cons(b2, [b3], u32_and_255_lt_256_pf(U32.shrn(x, 16n)),
        ByteProofs.bytes_ok_cons(b3, Nil{}, u32_and_255_lt_256_pf(U32.shrn(x, 24n)), {==}))))

def low_two_bytes_ok(+x: U32) ->
  {Validated.bytes_ok([U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255)]) == True{} : Bool}:
  +hi = U32.shrn(x, 8n)
  +b1 = U32.and(hi, 255)
  ByteProofs.bytes_ok_cons(U32.and(x, 255), [b1], u32_and_255_lt_256_pf(x),
    ByteProofs.bytes_ok_cons(b1, Nil{}, u32_and_255_lt_256_pf(hi), {==}))

# Word addition with zero and disjoint-lane bit-setting lemmas
def word_adc_zero_right(+n: Nat, +w: Word(n)) -> {Word.adc(n, w, Word.zero(n), False{}, False{}) == w : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.adc(p, t, Word.zero(p), False{}, False{}), t, word_adc_zero_right(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.adc(p, t, Word.zero(p), False{}, False{}), t, word_adc_zero_right(p, t))

def word_adc_zero_left(+n: Nat, +w: Word(n)) -> {Word.adc(n, Word.zero(n), w, False{}, False{}) == w : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.adc(p, Word.zero(p), t, False{}, False{}), t, word_adc_zero_left(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.adc(p, Word.zero(p), t, False{}, False{}), t, word_adc_zero_left(p, t))

def word_adc_disjoint(+k: Nat, +r: Nat, +lo: Word(k), +hi: Word(r)) ->
  {Word.adc(Nat.add(k, r), U64Proofs.word_append(k, r, lo, Word.zero(r)), U64Proofs.word_append(k, r, Word.zero(k), hi), False{}, False{})
    == U64Proofs.word_append(k, r, lo, hi) : Word(Nat.add(k, r))}:
  match k:
    case 0n:
      word_adc_zero_left(r, hi)
    case 1n+p:
      match lo:
        case WCon{False{}, t}:
          Equal.cong(Word(Nat.add(p, r)), Word(1n+Nat.add(p, r)), z => WCon{False{}, z},
            Word.adc(Nat.add(p, r), U64Proofs.word_append(p, r, t, Word.zero(r)), U64Proofs.word_append(p, r, Word.zero(p), hi), False{}, False{}),
            U64Proofs.word_append(p, r, t, hi),
            word_adc_disjoint(p, r, t, hi))
        case WCon{True{}, t}:
          Equal.cong(Word(Nat.add(p, r)), Word(1n+Nat.add(p, r)), z => WCon{True{}, z},
            Word.adc(Nat.add(p, r), U64Proofs.word_append(p, r, t, Word.zero(r)), U64Proofs.word_append(p, r, Word.zero(p), hi), False{}, False{}),
            U64Proofs.word_append(p, r, t, hi),
            word_adc_disjoint(p, r, t, hi))

def word_add_set_bit(+k: Nat, +r: Nat, +lo: Word(k), +hi: Word(r)) ->
  {Word.adc(Nat.add(k, 1n+r), U64Proofs.word_append(k, 1n+r, lo, WCon{False{}, hi}), U64Proofs.word_append(k, 1n+r, Word.zero(k), WCon{True{}, Word.zero(r)}), False{}, False{})
    == U64Proofs.word_append(k, 1n+r, lo, WCon{True{}, hi}) : Word(Nat.add(k, 1n+r))}:
  match k:
    case 0n:
      Equal.cong(Word(r), Word(1n+r), z => WCon{True{}, z}, Word.adc(r, hi, Word.zero(r), False{}, False{}), hi, word_adc_zero_right(r, hi))
    case 1n+p:
      match lo:
        case WCon{False{}, t}:
          Equal.cong(Word(Nat.add(p, 1n+r)), Word(1n+Nat.add(p, 1n+r)), z => WCon{False{}, z},
            Word.adc(Nat.add(p, 1n+r), U64Proofs.word_append(p, 1n+r, t, WCon{False{}, hi}), U64Proofs.word_append(p, 1n+r, Word.zero(p), WCon{True{}, Word.zero(r)}), False{}, False{}),
            U64Proofs.word_append(p, 1n+r, t, WCon{True{}, hi}),
            word_add_set_bit(p, r, t, hi))
        case WCon{True{}, t}:
          Equal.cong(Word(Nat.add(p, 1n+r)), Word(1n+Nat.add(p, 1n+r)), z => WCon{True{}, z},
            Word.adc(Nat.add(p, 1n+r), U64Proofs.word_append(p, 1n+r, t, WCon{False{}, hi}), U64Proofs.word_append(p, 1n+r, Word.zero(p), WCon{True{}, Word.zero(r)}), False{}, False{}),
            U64Proofs.word_append(p, 1n+r, t, WCon{True{}, hi}),
            word_add_set_bit(p, r, t, hi))

def word_mul_go_zero(+n: Nat, +m: Nat, +b: Word(n), +acc: Word(n)) ->
  {Word.mul.go(n, m, Word.zero(m), b, acc) == acc : Word(n)}:
  match m:
    case 0n: {==}
    case 1n+p:
      word_mul_go_zero(n, p, Word.shl(n, b), acc)

# Multiply a low-k prefix (padded with zeros) by 2^s when s + k <= n:
# Specifically, for any bit b and acc with zeros from position s upward,
# one step of Word.mul.go with multiplier single_bit(s) writes b into position s.
def single_bit(+s: Nat, +r: Nat) -> Word(Nat.add(s, 1n+r)):
  U64Proofs.word_append(s, 1n+r, Word.zero(s), WCon{True{}, Word.zero(r)})

def mul_step_bit(+s: Nat, +r: Nat, +m: Nat, +bit: Bool, +at: Word(m), +lo: Word(s), +hi: Word(r)) ->
  {Word.mul.go(Nat.add(s, 1n+r), 1n+m, WCon{bit, at}, single_bit(s, r), U64Proofs.word_append(s, 1n+r, lo, WCon{False{}, hi}))
    == Word.mul.go(Nat.add(s, 1n+r), m, at, Word.shl(Nat.add(s, 1n+r), single_bit(s, r)), U64Proofs.word_append(s, 1n+r, lo, WCon{bit, hi}))
    : Word(Nat.add(s, 1n+r))}:
  match bit:
    case False{}: {==}
    case True{}:
      Equal.cong(Word(Nat.add(s, 1n+r)), Word(Nat.add(s, 1n+r)),
        acc => Word.mul.go(Nat.add(s, 1n+r), m, at, Word.shl(Nat.add(s, 1n+r), single_bit(s, r)), acc),
        Word.add(Nat.add(s, 1n+r), U64Proofs.word_append(s, 1n+r, lo, WCon{False{}, hi}), single_bit(s, r)),
        U64Proofs.word_append(s, 1n+r, lo, WCon{True{}, hi}),
        word_add_set_bit(s, r, lo, hi))

def chain_mul_step(+s: Nat, +r: Nat, +m: Nat, +bit: Bool, +at: Word(m), +lo: Word(s), +hi: Word(r), +rhs: Word(Nat.add(s, 1n+r)),
  rest_pf: {Word.mul.go(Nat.add(s, 1n+r), m, at, Word.shl(Nat.add(s, 1n+r), single_bit(s, r)), U64Proofs.word_append(s, 1n+r, lo, WCon{bit, hi})) == rhs : Word(Nat.add(s, 1n+r))}) ->
  {Word.mul.go(Nat.add(s, 1n+r), 1n+m, WCon{bit, at}, single_bit(s, r), U64Proofs.word_append(s, 1n+r, lo, WCon{False{}, hi})) == rhs : Word(Nat.add(s, 1n+r))}:
  Equal.trans(Word(Nat.add(s, 1n+r)),
    Word.mul.go(Nat.add(s, 1n+r), 1n+m, WCon{bit, at}, single_bit(s, r), U64Proofs.word_append(s, 1n+r, lo, WCon{False{}, hi})),
    Word.mul.go(Nat.add(s, 1n+r), m, at, Word.shl(Nat.add(s, 1n+r), single_bit(s, r)), U64Proofs.word_append(s, 1n+r, lo, WCon{bit, hi})),
    rhs,
    mul_step_bit(s, r, m, bit, at, lo, hi),
    rest_pf)

def mul_pad8_256_w(+b0: Bool, +b1: Bool, +b2: Bool, +b3: Bool, +b4: Bool, +b5: Bool, +b6: Bool, +b7: Bool) ->
  {Word.mul(32n, pad8_w(b0, b1, b2, b3, b4, b5, b6, b7), single_bit(8n, 23n))
    == U64Proofs.word_append(8n, 24n, Word.zero(8n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n))) : Word(32n)}:
  +rhs = U64Proofs.word_append(8n, 24n, Word.zero(8n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))
  chain_mul_step(8n, 23n, 31n, b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}}, Word.zero(8n), Word.zero(23n), rhs,
  chain_mul_step(9n, 22n, 30n, b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}, U64Proofs.word_append(8n, 1n, Word.zero(8n), WCon{b0, WNil{}}), Word.zero(22n), rhs,
  chain_mul_step(10n, 21n, 29n, b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}, U64Proofs.word_append(8n, 2n, Word.zero(8n), WCon{b0, WCon{b1, WNil{}}}), Word.zero(21n), rhs,
  chain_mul_step(11n, 20n, 28n, b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}, U64Proofs.word_append(8n, 3n, Word.zero(8n), WCon{b0, WCon{b1, WCon{b2, WNil{}}}}), Word.zero(20n), rhs,
  chain_mul_step(12n, 19n, 27n, b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}, U64Proofs.word_append(8n, 4n, Word.zero(8n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WNil{}}}}}), Word.zero(19n), rhs,
  chain_mul_step(13n, 18n, 26n, b5, WCon{b6, WCon{b7, Word.zero(24n)}}, U64Proofs.word_append(8n, 5n, Word.zero(8n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WNil{}}}}}}), Word.zero(18n), rhs,
  chain_mul_step(14n, 17n, 25n, b6, WCon{b7, Word.zero(24n)}, U64Proofs.word_append(8n, 6n, Word.zero(8n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WNil{}}}}}}}), Word.zero(17n), rhs,
  chain_mul_step(15n, 16n, 24n, b7, Word.zero(24n), U64Proofs.word_append(8n, 7n, Word.zero(8n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WNil{}}}}}}}}), Word.zero(16n), rhs,
    {==}))))))))

def mul_pad8_65536_w(+b0: Bool, +b1: Bool, +b2: Bool, +b3: Bool, +b4: Bool, +b5: Bool, +b6: Bool, +b7: Bool) ->
  {Word.mul(32n, pad8_w(b0, b1, b2, b3, b4, b5, b6, b7), single_bit(16n, 15n))
    == U64Proofs.word_append(16n, 16n, Word.zero(16n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 8n, Word.zero(8n))) : Word(32n)}:
  +rhs = U64Proofs.word_append(16n, 16n, Word.zero(16n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 8n, Word.zero(8n)))
  chain_mul_step(16n, 15n, 31n, b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}}, Word.zero(16n), Word.zero(15n), rhs,
  chain_mul_step(17n, 14n, 30n, b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}, U64Proofs.word_append(16n, 1n, Word.zero(16n), WCon{b0, WNil{}}), Word.zero(14n), rhs,
  chain_mul_step(18n, 13n, 29n, b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}, U64Proofs.word_append(16n, 2n, Word.zero(16n), WCon{b0, WCon{b1, WNil{}}}), Word.zero(13n), rhs,
  chain_mul_step(19n, 12n, 28n, b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}, U64Proofs.word_append(16n, 3n, Word.zero(16n), WCon{b0, WCon{b1, WCon{b2, WNil{}}}}), Word.zero(12n), rhs,
  chain_mul_step(20n, 11n, 27n, b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}, U64Proofs.word_append(16n, 4n, Word.zero(16n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WNil{}}}}}), Word.zero(11n), rhs,
  chain_mul_step(21n, 10n, 26n, b5, WCon{b6, WCon{b7, Word.zero(24n)}}, U64Proofs.word_append(16n, 5n, Word.zero(16n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WNil{}}}}}}), Word.zero(10n), rhs,
  chain_mul_step(22n, 9n, 25n, b6, WCon{b7, Word.zero(24n)}, U64Proofs.word_append(16n, 6n, Word.zero(16n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WNil{}}}}}}}), Word.zero(9n), rhs,
  chain_mul_step(23n, 8n, 24n, b7, Word.zero(24n), U64Proofs.word_append(16n, 7n, Word.zero(16n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WNil{}}}}}}}}), Word.zero(8n), rhs,
    {==}))))))))

def mul_pad8_16777216_w(+b0: Bool, +b1: Bool, +b2: Bool, +b3: Bool, +b4: Bool, +b5: Bool, +b6: Bool, +b7: Bool) ->
  {Word.mul(32n, pad8_w(b0, b1, b2, b3, b4, b5, b6, b7), single_bit(24n, 7n))
    == U64Proofs.word_append(24n, 8n, Word.zero(24n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 0n, WNil{})) : Word(32n)}:
  +rhs = U64Proofs.word_append(24n, 8n, Word.zero(24n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 0n, WNil{}))
  chain_mul_step(24n, 7n, 31n, b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}}, Word.zero(24n), Word.zero(7n), rhs,
  chain_mul_step(25n, 6n, 30n, b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}}, U64Proofs.word_append(24n, 1n, Word.zero(24n), WCon{b0, WNil{}}), Word.zero(6n), rhs,
  chain_mul_step(26n, 5n, 29n, b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}}, U64Proofs.word_append(24n, 2n, Word.zero(24n), WCon{b0, WCon{b1, WNil{}}}), Word.zero(5n), rhs,
  chain_mul_step(27n, 4n, 28n, b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}}, U64Proofs.word_append(24n, 3n, Word.zero(24n), WCon{b0, WCon{b1, WCon{b2, WNil{}}}}), Word.zero(4n), rhs,
  chain_mul_step(28n, 3n, 27n, b4, WCon{b5, WCon{b6, WCon{b7, Word.zero(24n)}}}, U64Proofs.word_append(24n, 4n, Word.zero(24n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WNil{}}}}}), Word.zero(3n), rhs,
  chain_mul_step(29n, 2n, 26n, b5, WCon{b6, WCon{b7, Word.zero(24n)}}, U64Proofs.word_append(24n, 5n, Word.zero(24n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WNil{}}}}}}), Word.zero(2n), rhs,
  chain_mul_step(30n, 1n, 25n, b6, WCon{b7, Word.zero(24n)}, U64Proofs.word_append(24n, 6n, Word.zero(24n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WNil{}}}}}}}), Word.zero(1n), rhs,
  chain_mul_step(31n, 0n, 24n, b7, Word.zero(24n), U64Proofs.word_append(24n, 7n, Word.zero(24n), WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WNil{}}}}}}}}), WNil{}, rhs,
    {==}))))))))

def reassemble_le4_pad8_pf(
  +a0: Bool, +a1: Bool, +a2: Bool, +a3: Bool, +a4: Bool, +a5: Bool, +a6: Bool, +a7: Bool,
  +b0: Bool, +b1: Bool, +b2: Bool, +b3: Bool, +b4: Bool, +b5: Bool, +b6: Bool, +b7: Bool,
  +c0: Bool, +c1: Bool, +c2: Bool, +c3: Bool, +c4: Bool, +c5: Bool, +c6: Bool, +c7: Bool,
  +d0: Bool, +d1: Bool, +d2: Bool, +d3: Bool, +d4: Bool, +d5: Bool, +d6: Bool, +d7: Bool) ->
  {(pad8(a0, a1, a2, a3, a4, a5, a6, a7)
    + pad8(b0, b1, b2, b3, b4, b5, b6, b7) * 256
    + pad8(c0, c1, c2, c3, c4, c5, c6, c7) * 65536
    + pad8(d0, d1, d2, d3, d4, d5, d6, d7) * 16777216 : U32)
    == mk_u32(w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n,
         w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n,
           w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n,
             w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))) : U32}:
  +pa = pad8_w(a0, a1, a2, a3, a4, a5, a6, a7)
  +pb = pad8_w(b0, b1, b2, b3, b4, b5, b6, b7)
  +pc = pad8_w(c0, c1, c2, c3, c4, c5, c6, c7)
  +pd = pad8_w(d0, d1, d2, d3, d4, d5, d6, d7)
  +w_b = U64Proofs.word_append(8n, 24n, Word.zero(8n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))
  +w_c = U64Proofs.word_append(16n, 16n, Word.zero(16n), w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, Word.zero(8n)))
  +w_d = U64Proofs.word_append(24n, 8n, Word.zero(24n), w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))
  +w_ab = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))
  +w_abc = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, Word.zero(8n))))
  +w_abcd = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))
  +mb = mul_pad8_256_w(b0, b1, b2, b3, b4, b5, b6, b7)
  +mc = mul_pad8_65536_w(c0, c1, c2, c3, c4, c5, c6, c7)
  +md = mul_pad8_16777216_w(d0, d1, d2, d3, d4, d5, d6, d7)
  +eab = Equal.trans(Word(32n),
    Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))),
    Word.add(32n, pa, w_b),
    w_ab,
    Equal.cong(Word(32n), Word(32n), z => Word.add(32n, pa, z), Word.mul(32n, pb, single_bit(8n, 23n)), w_b, mb),
    word_adc_disjoint(8n, 24n, w8(a0, a1, a2, a3, a4, a5, a6, a7, 0n, WNil{}), w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n))))
  +eabc = Equal.trans(Word(32n),
    Word.add(32n, Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), Word.mul(32n, pc, single_bit(16n, 15n))),
    Word.add(32n, w_ab, w_c),
    w_abc,
    Equal.trans(Word(32n),
      Word.add(32n, Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), Word.mul(32n, pc, single_bit(16n, 15n))),
      Word.add(32n, w_ab, Word.mul(32n, pc, single_bit(16n, 15n))),
      Word.add(32n, w_ab, w_c),
      Equal.cong(Word(32n), Word(32n), z => Word.add(32n, z, Word.mul(32n, pc, single_bit(16n, 15n))), Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), w_ab, eab),
      Equal.cong(Word(32n), Word(32n), z => Word.add(32n, w_ab, z), Word.mul(32n, pc, single_bit(16n, 15n)), w_c, mc)),
    word_adc_disjoint(16n, 16n, w8(a0, a1, a2, a3, a4, a5, a6, a7, 8n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 0n, WNil{})), w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, Word.zero(8n))))
  +eabcd = Equal.trans(Word(32n),
    Word.add(32n, Word.add(32n, Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), Word.mul(32n, pc, single_bit(16n, 15n))), Word.mul(32n, pd, single_bit(24n, 7n))),
    Word.add(32n, w_abc, w_d),
    w_abcd,
    Equal.trans(Word(32n),
      Word.add(32n, Word.add(32n, Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), Word.mul(32n, pc, single_bit(16n, 15n))), Word.mul(32n, pd, single_bit(24n, 7n))),
      Word.add(32n, w_abc, Word.mul(32n, pd, single_bit(24n, 7n))),
      Word.add(32n, w_abc, w_d),
      Equal.cong(Word(32n), Word(32n), z => Word.add(32n, z, Word.mul(32n, pd, single_bit(24n, 7n))), Word.add(32n, Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), Word.mul(32n, pc, single_bit(16n, 15n))), w_abc, eabc),
      Equal.cong(Word(32n), Word(32n), z => Word.add(32n, w_abc, z), Word.mul(32n, pd, single_bit(24n, 7n)), w_d, md)),
    word_adc_disjoint(24n, 8n, w8(a0, a1, a2, a3, a4, a5, a6, a7, 16n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 8n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 0n, WNil{}))), w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{})))
  Equal.cong(Word(32n), U32, w => U32{w},
    Word.add(32n, Word.add(32n, Word.add(32n, pa, Word.mul(32n, pb, single_bit(8n, 23n))), Word.mul(32n, pc, single_bit(16n, 15n))), Word.mul(32n, pd, single_bit(24n, 7n))),
    w_abcd, eabcd)

def reassemble_le4_pf(+x: U32) ->
  {(U32.and(x, 255)
    + U32.and(U32.shrn(x, 8n), 255) * 256
    + U32.and(U32.shrn(x, 16n), 255) * 65536
    + U32.and(U32.shrn(x, 24n), 255) * 16777216 : U32) == x : U32}:
  match x:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, t8} = t7
      WCon{+b0, t9} = t8
      WCon{+b1, t10} = t9
      WCon{+b2, t11} = t10
      WCon{+b3, t12} = t11
      WCon{+b4, t13} = t12
      WCon{+b5, t14} = t13
      WCon{+b6, t15} = t14
      WCon{+b7, t16} = t15
      WCon{+c0, t17} = t16
      WCon{+c1, t18} = t17
      WCon{+c2, t19} = t18
      WCon{+c3, t20} = t19
      WCon{+c4, t21} = t20
      WCon{+c5, t22} = t21
      WCon{+c6, t23} = t22
      WCon{+c7, t24} = t23
      WCon{+d0, t25} = t24
      WCon{+d1, t26} = t25
      WCon{+d2, t27} = t26
      WCon{+d3, t28} = t27
      WCon{+d4, t29} = t28
      WCon{+d5, t30} = t29
      WCon{+d6, t31} = t30
      WCon{+d7, t32} = t31
      match t32:
        case WNil{}:
          +w_d = w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{})
          +w_cd = w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, w_d)
          +w_bcd = w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w_cd)
          +u = mk_u32(w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w_bcd))
          +pa = pad8(a0, a1, a2, a3, a4, a5, a6, a7)
          +pb = pad8(b0, b1, b2, b3, b4, b5, b6, b7)
          +pc = pad8(c0, c1, c2, c3, c4, c5, c6, c7)
          +pd = pad8(d0, d1, d2, d3, d4, d5, d6, d7)
          +ea = Equal.sym(U32, U32.and(u, 255), pa, u32_and_255_pad8_pf(a0, a1, a2, a3, a4, a5, a6, a7, w_bcd))
          +eb = Equal.sym(U32, U32.and(U32.shrn(u, 8n), 255), pb, u32_and_255_pad8_pf(b0, b1, b2, b3, b4, b5, b6, b7, w8(c0, c1, c2, c3, c4, c5, c6, c7, 16n, w8(d0, d1, d2, d3, d4, d5, d6, d7, 8n, Word.zero(8n)))))
          +ec = Equal.sym(U32, U32.and(U32.shrn(u, 16n), 255), pc, u32_and_255_pad8_pf(c0, c1, c2, c3, c4, c5, c6, c7, w8(d0, d1, d2, d3, d4, d5, d6, d7, 16n, Word.zero(16n))))
          +ed = Equal.sym(U32, U32.and(U32.shrn(u, 24n), 255), pd, u32_and_255_pad8_pf(d0, d1, d2, d3, d4, d5, d6, d7, Word.zero(24n)))
          %ea : {(_ + U32.and(U32.shrn(u, 8n), 255) * 256 + U32.and(U32.shrn(u, 16n), 255) * 65536 + U32.and(U32.shrn(u, 24n), 255) * 16777216 : U32) == u : U32}
          %eb : {(pa + _ * 256 + U32.and(U32.shrn(u, 16n), 255) * 65536 + U32.and(U32.shrn(u, 24n), 255) * 16777216 : U32) == u : U32}
          %ec : {(pa + pb * 256 + _ * 65536 + U32.and(U32.shrn(u, 24n), 255) * 16777216 : U32) == u : U32}
          %ed : {(pa + pb * 256 + pc * 65536 + _ * 16777216 : U32) == u : U32}
          reassemble_le4_pad8_pf(a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3, c4, c5, c6, c7, d0, d1, d2, d3, d4, d5, d6, d7)

def read_u32_le_put_pf(+x: U32, +rest: +List<U32>) ->
  {Cursor.read_u32_le(Cursor.Cursor{List.append(&2, U32, Hash.put_u32_le(x), rest)})
    == Done{Cursor.CursorU32{x, Cursor.Cursor{rest}}}
    : Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>}:
  match rest:
    case Nil{}:
      +hok = Equal.sym(Bool, Validated.bytes_ok(Hash.put_u32_le(x)), True{}, put_u32_le_bytes_ok_pf(x))
      %hok : {Cursor.read_u32_compose_checked(_, Hash.put_u32_le(x), Nil{}) == Done{Cursor.CursorU32{x, Cursor.Cursor{Nil{}}}} : Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>}
      Equal.cong(U32, Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>,
        v => Done{Cursor.CursorU32{v, Cursor.Cursor{Nil{}}}},
        (U32.and(x, 255) + U32.and(U32.shrn(x, 8n), 255) * 256 + U32.and(U32.shrn(x, 16n), 255) * 65536 + U32.and(U32.shrn(x, 24n), 255) * 16777216 : U32),
        x, reassemble_le4_pf(x))
    case h <> t:
      +hok = Equal.sym(Bool, Validated.bytes_ok(Hash.put_u32_le(x)), True{}, put_u32_le_bytes_ok_pf(x))
      %hok : {Cursor.read_u32_compose_checked(_, Hash.put_u32_le(x), h <> t) == Done{Cursor.CursorU32{x, Cursor.Cursor{h <> t}}} : Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>}
      Equal.cong(U32, Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>,
        v => Done{Cursor.CursorU32{v, Cursor.Cursor{h <> t}}},
        (U32.and(x, 255) + U32.and(U32.shrn(x, 8n), 255) * 256 + U32.and(U32.shrn(x, 16n), 255) * 65536 + U32.and(U32.shrn(x, 24n), 255) * 16777216 : U32),
        x, reassemble_le4_pf(x))

def read_fixed_u32_put_pf(+x: U32, +rest: +List<U32>) ->
  {TxBytes.read_fixed_u32(Cursor.Cursor{List.append(&2, U32, Hash.put_u32_le(x), rest)})
    == Done{Cursor.CursorU32{x, Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>}:
  Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>,
    TxBytes.read_fixed_u32.go,
    Cursor.read_u32_le(Cursor.Cursor{List.append(&2, U32, Hash.put_u32_le(x), rest)}),
    Done{Cursor.CursorU32{x, Cursor.Cursor{rest}}},
    read_u32_le_put_pf(x, rest))

# --------------------------------------------------------------------------
# 2. Exact U32.divmod by 2^k (k = 8, 16, 24) and Universal CompactSize roundtrip
# --------------------------------------------------------------------------

def pow2_word(+k: Nat, +r_hi: Nat) -> Word(Nat.add(k, 2n+r_hi)):
  U64Proofs.word_append(k, 2n+r_hi, Word.zero(k), WCon{False{}, WCon{True{}, Word.zero(r_hi)}})

def shl_reg_rhs(+k: Nat, +r_hi: Nat, +a0: Bool, +rlo: Word(k), +rtop: Bool) -> Word(Nat.add(k, 2n+r_hi)):
  match k:
    case 0n:
      WCon{a0, WCon{rtop, Word.zero(r_hi)}}
    case 1n+kp:
      match rlo:
        case WCon{rb, rt}:
          WCon{a0, shl_reg_rhs(kp, r_hi, rb, rt, rtop)}

def word_shl_out_zero(+r: Nat, +c: Bool) ->
  {Word.shl.out(1n+r, c, Word.zero(1n+r)) == (False{}, WCon{c, Word.zero(r)}) : (Bool & Word(1n+r))}:
  match r:
    case 0n: {==}
    case 1n+q:
      Equal.cong((Bool & Word(1n+q)), (Bool & Word(2n+q)), z => Word.shl.out.con(1n+q, c, z),
        Word.shl.out(1n+q, False{}, Word.zero(1n+q)), (False{}, WCon{False{}, Word.zero(q)}),
        word_shl_out_zero(q, False{}))

def word_shl_out_reg(+k: Nat, +r_hi: Nat, +a0: Bool, +rlo: Word(k), +rtop: Bool) ->
  {Word.shl.out(Nat.add(k, 2n+r_hi), a0, U64Proofs.word_append(k, 2n+r_hi, rlo, WCon{rtop, Word.zero(1n+r_hi)}))
    == (False{}, shl_reg_rhs(k, r_hi, a0, rlo, rtop))
    : (Bool & Word(Nat.add(k, 2n+r_hi)))}:
  match k:
    case 0n:
      match rlo:
        case WNil{}:
          Equal.cong((Bool & Word(1n+r_hi)), (Bool & Word(2n+r_hi)), z => Word.shl.out.con(1n+r_hi, a0, z),
            Word.shl.out(1n+r_hi, rtop, Word.zero(1n+r_hi)),
            (False{}, WCon{rtop, Word.zero(r_hi)}),
            word_shl_out_zero(r_hi, rtop))
    case 1n+kp:
      match rlo:
        case WCon{+rb, +rt}:
          Equal.cong((Bool & Word(Nat.add(kp, 2n+r_hi))), (Bool & Word(1n+Nat.add(kp, 2n+r_hi))),
            z => Word.shl.out.con(Nat.add(kp, 2n+r_hi), a0, z),
            Word.shl.out(Nat.add(kp, 2n+r_hi), rb, U64Proofs.word_append(kp, 2n+r_hi, rt, WCon{rtop, Word.zero(1n+r_hi)})),
            (False{}, shl_reg_rhs(kp, r_hi, rb, rt, rtop)),
            word_shl_out_reg(kp, r_hi, rb, rt, rtop))

def cmp_zero_self(+n: Nat) -> {Word.cmp(n, Word.zero(n), Word.zero(n)) == EQ{} : Cmp}:
  match n:
    case 0n: {==}
    case 1n+p:
      Equal.cong(Cmp, Cmp, c => Word.cmp.fin(False{}, False{}, c), Word.cmp(p, Word.zero(p), Word.zero(p)), EQ{}, cmp_zero_self(p))

def cmp_fin_ge_false(+a: Bool, +c: Cmp, h: {Cmp.is_ge(c) == True{} : Bool}) ->
  {Cmp.is_ge(Word.cmp.fin(a, False{}, c)) == True{} : Bool}:
  match a c:
    case False{} EQ{}: {==}
    case True{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} GT{}: {==}
    case False{} LT{}: h
    case True{} LT{}: h

def cmp_fin_lt_false_lit(a: Bool) -> {Word.cmp.fin(a, False{}, LT{}) == LT{} : Cmp}:
  match a:
    case False{}: {==}
    case True{}: {==}

def cmp_fin_lt_false(+a: Bool, +c: Cmp, h: {c == LT{} : Cmp}) ->
  {Word.cmp.fin(a, False{}, c) == LT{} : Cmp}:
  Equal.trans(Cmp, Word.cmp.fin(a, False{}, c), Word.cmp.fin(a, False{}, LT{}), LT{},
    Equal.cong(Cmp, Cmp, z => Word.cmp.fin(a, False{}, z), c, LT{}, h),
    cmp_fin_lt_false_lit(a))

def cmp_shl_reg_false(+k: Nat, +r_hi: Nat, +a0: Bool, +rlo: Word(k)) ->
  {Word.cmp(Nat.add(k, 2n+r_hi), shl_reg_rhs(k, r_hi, a0, rlo, False{}), pow2_word(k, r_hi)) == LT{} : Cmp}:
  match k:
    case 0n:
      +hz = cmp_zero_self(r_hi)
      +h1 = Equal.cong(Cmp, Cmp, z => Word.cmp.fin(False{}, True{}, z), Word.cmp(r_hi, Word.zero(r_hi), Word.zero(r_hi)), EQ{}, hz)
      cmp_fin_lt_false(a0, Word.cmp(1n+r_hi, WCon{False{}, Word.zero(r_hi)}, WCon{True{}, Word.zero(r_hi)}), h1)
    case 1n+kp:
      match rlo:
        case WCon{+rb, +rt}:
          cmp_fin_lt_false(a0, Word.cmp(Nat.add(kp, 2n+r_hi), shl_reg_rhs(kp, r_hi, rb, rt, False{}), pow2_word(kp, r_hi)),
            cmp_shl_reg_false(kp, r_hi, rb, rt))

def cmp_shl_reg_true(+k: Nat, +r_hi: Nat, +a0: Bool, +rlo: Word(k)) ->
  {Cmp.is_ge(Word.cmp(Nat.add(k, 2n+r_hi), shl_reg_rhs(k, r_hi, a0, rlo, True{}), pow2_word(k, r_hi))) == True{} : Bool}:
  match k:
    case 0n:
      +hz = cmp_zero_self(r_hi)
      +h1 = Equal.cong(Cmp, Bool, z => Cmp.is_ge(Word.cmp.fin(True{}, True{}, z)), Word.cmp(r_hi, Word.zero(r_hi), Word.zero(r_hi)), EQ{}, hz)
      cmp_fin_ge_false(a0, Word.cmp(1n+r_hi, WCon{True{}, Word.zero(r_hi)}, WCon{True{}, Word.zero(r_hi)}), h1)
    case 1n+kp:
      match rlo:
        case WCon{+rb, +rt}:
          cmp_fin_ge_false(a0, Word.cmp(Nat.add(kp, 2n+r_hi), shl_reg_rhs(kp, r_hi, rb, rt, True{}), pow2_word(kp, r_hi)),
            cmp_shl_reg_true(kp, r_hi, rb, rt))

def sub_shl_reg_true(+k: Nat, +r_hi: Nat, +a0: Bool, +rlo: Word(k)) ->
  {Word.sub(Nat.add(k, 2n+r_hi), shl_reg_rhs(k, r_hi, a0, rlo, True{}), pow2_word(k, r_hi))
    == shl_reg_rhs(k, r_hi, a0, rlo, False{}) : Word(Nat.add(k, 2n+r_hi))}:
  match k:
    case 0n:
      match a0:
        case False{}:
          Equal.cong(Word(r_hi), Word(2n+r_hi), z => WCon{False{}, WCon{False{}, z}},
            Word.adc(r_hi, Word.zero(r_hi), Word.zero(r_hi), True{}, True{}), Word.zero(r_hi),
            RawOutput.adc_sub_zero(r_hi, Word.zero(r_hi)))
        case True{}:
          Equal.cong(Word(r_hi), Word(2n+r_hi), z => WCon{True{}, WCon{False{}, z}},
            Word.adc(r_hi, Word.zero(r_hi), Word.zero(r_hi), True{}, True{}), Word.zero(r_hi),
            RawOutput.adc_sub_zero(r_hi, Word.zero(r_hi)))
    case 1n+kp:
      match a0 rlo:
        case False{} WCon{+rb, +rt}:
          Equal.cong(Word(Nat.add(kp, 2n+r_hi)), Word(1n+Nat.add(kp, 2n+r_hi)), z => WCon{False{}, z},
            Word.sub(Nat.add(kp, 2n+r_hi), shl_reg_rhs(kp, r_hi, rb, rt, True{}), pow2_word(kp, r_hi)),
            shl_reg_rhs(kp, r_hi, rb, rt, False{}),
            sub_shl_reg_true(kp, r_hi, rb, rt))
        case True{} WCon{+rb, +rt}:
          Equal.cong(Word(Nat.add(kp, 2n+r_hi)), Word(1n+Nat.add(kp, 2n+r_hi)), z => WCon{True{}, z},
            Word.sub(Nat.add(kp, 2n+r_hi), shl_reg_rhs(kp, r_hi, rb, rt, True{}), pow2_word(kp, r_hi)),
            shl_reg_rhs(kp, r_hi, rb, rt, False{}),
            sub_shl_reg_true(kp, r_hi, rb, rt))

# Generic 1-bit divmod step for divisor 2^(k+1) where (k + 2 + r_hi) == 32:
def divmod_256_step(+p: Nat, +a0: Bool, +q: Word(p), +rlo: Word(7n), +rtop: Bool) ->
  {U32.divmod.go.rec(p, a0, 256, (q, U32{U64Proofs.word_append(7n, 25n, rlo, WCon{rtop, Word.zero(24n)})}))
    == (WCon{rtop, q}, U32{shl_reg_rhs(7n, 23n, a0, rlo, False{})}) : (Word(1n+p) & U32)}:
  match rtop:
    case False{}:
      +hshl = word_shl_out_reg(7n, 23n, a0, rlo, False{})
      +e1 = Equal.cong((Bool & Word(32n)), (Word(1n+p) & U32),
        ts => U32.divmod.go.shl(p, q, 256, ts),
        Word.shl.out(32n, a0, U64Proofs.word_append(7n, 25n, rlo, WCon{False{}, Word.zero(24n)})),
        (False{}, shl_reg_rhs(7n, 23n, a0, rlo, False{})), hshl)
      +hge = Equal.cong(Cmp, Bool, Cmp.is_ge,
        Word.cmp(32n, shl_reg_rhs(7n, 23n, a0, rlo, False{}), pow2_word(7n, 23n)), LT{},
        cmp_shl_reg_false(7n, 23n, a0, rlo))
      +e2 = Equal.cong(Bool, (Word(1n+p) & U32),
        g => U32.divmod.go.fin(p, q, U32{shl_reg_rhs(7n, 23n, a0, rlo, False{})}, 256, g),
        Cmp.is_ge(Word.cmp(32n, shl_reg_rhs(7n, 23n, a0, rlo, False{}), pow2_word(7n, 23n))), False{}, hge)
      Equal.trans((Word(1n+p) & U32),
        U32.divmod.go.rec(p, a0, 256, (q, U32{U64Proofs.word_append(7n, 25n, rlo, WCon{False{}, Word.zero(24n)})})),
        U32.divmod.go.shl(p, q, 256, (False{}, shl_reg_rhs(7n, 23n, a0, rlo, False{}))),
        (WCon{False{}, q}, U32{shl_reg_rhs(7n, 23n, a0, rlo, False{})}),
        e1, e2)
    case True{}:
      +hshl = word_shl_out_reg(7n, 23n, a0, rlo, True{})
      +e1 = Equal.cong((Bool & Word(32n)), (Word(1n+p) & U32),
        ts => U32.divmod.go.shl(p, q, 256, ts),
        Word.shl.out(32n, a0, U64Proofs.word_append(7n, 25n, rlo, WCon{True{}, Word.zero(24n)})),
        (False{}, shl_reg_rhs(7n, 23n, a0, rlo, True{})), hshl)
      +hge = cmp_shl_reg_true(7n, 23n, a0, rlo)
      +e2 = Equal.cong(Bool, (Word(1n+p) & U32),
        g => U32.divmod.go.fin(p, q, U32{shl_reg_rhs(7n, 23n, a0, rlo, True{})}, 256, g),
        Cmp.is_ge(Word.cmp(32n, shl_reg_rhs(7n, 23n, a0, rlo, True{}), pow2_word(7n, 23n))), True{}, hge)
      +e3 = Equal.cong(Word(32n), (Word(1n+p) & U32),
        rw => (WCon{True{}, q}, U32{rw}),
        Word.sub(32n, shl_reg_rhs(7n, 23n, a0, rlo, True{}), pow2_word(7n, 23n)),
        shl_reg_rhs(7n, 23n, a0, rlo, False{}),
        sub_shl_reg_true(7n, 23n, a0, rlo))
      Equal.trans((Word(1n+p) & U32),
        U32.divmod.go.rec(p, a0, 256, (q, U32{U64Proofs.word_append(7n, 25n, rlo, WCon{True{}, Word.zero(24n)})})),
        U32.divmod.go.shl(p, q, 256, (False{}, shl_reg_rhs(7n, 23n, a0, rlo, True{}))),
        (WCon{True{}, q}, U32{shl_reg_rhs(7n, 23n, a0, rlo, False{})}),
        e1, Equal.trans((Word(1n+p) & U32),
          U32.divmod.go.shl(p, q, 256, (False{}, shl_reg_rhs(7n, 23n, a0, rlo, True{}))),
          (WCon{True{}, q}, U32{Word.sub(32n, shl_reg_rhs(7n, 23n, a0, rlo, True{}), pow2_word(7n, 23n))}),
          (WCon{True{}, q}, U32{shl_reg_rhs(7n, 23n, a0, rlo, False{})}),
          e2, e3))

def divmod_65536_step(+p: Nat, +a0: Bool, +q: Word(p), +rlo: Word(15n), +rtop: Bool) ->
  {U32.divmod.go.rec(p, a0, 65536, (q, U32{U64Proofs.word_append(15n, 17n, rlo, WCon{rtop, Word.zero(16n)})}))
    == (WCon{rtop, q}, U32{shl_reg_rhs(15n, 15n, a0, rlo, False{})}) : (Word(1n+p) & U32)}:
  match rtop:
    case False{}:
      +hshl = word_shl_out_reg(15n, 15n, a0, rlo, False{})
      +e1 = Equal.cong((Bool & Word(32n)), (Word(1n+p) & U32),
        ts => U32.divmod.go.shl(p, q, 65536, ts),
        Word.shl.out(32n, a0, U64Proofs.word_append(15n, 17n, rlo, WCon{False{}, Word.zero(16n)})),
        (False{}, shl_reg_rhs(15n, 15n, a0, rlo, False{})), hshl)
      +hge = Equal.cong(Cmp, Bool, Cmp.is_ge,
        Word.cmp(32n, shl_reg_rhs(15n, 15n, a0, rlo, False{}), pow2_word(15n, 15n)), LT{},
        cmp_shl_reg_false(15n, 15n, a0, rlo))
      +e2 = Equal.cong(Bool, (Word(1n+p) & U32),
        g => U32.divmod.go.fin(p, q, U32{shl_reg_rhs(15n, 15n, a0, rlo, False{})}, 65536, g),
        Cmp.is_ge(Word.cmp(32n, shl_reg_rhs(15n, 15n, a0, rlo, False{}), pow2_word(15n, 15n))), False{}, hge)
      Equal.trans((Word(1n+p) & U32),
        U32.divmod.go.rec(p, a0, 65536, (q, U32{U64Proofs.word_append(15n, 17n, rlo, WCon{False{}, Word.zero(16n)})})),
        U32.divmod.go.shl(p, q, 65536, (False{}, shl_reg_rhs(15n, 15n, a0, rlo, False{}))),
        (WCon{False{}, q}, U32{shl_reg_rhs(15n, 15n, a0, rlo, False{})}),
        e1, e2)
    case True{}:
      +hshl = word_shl_out_reg(15n, 15n, a0, rlo, True{})
      +e1 = Equal.cong((Bool & Word(32n)), (Word(1n+p) & U32),
        ts => U32.divmod.go.shl(p, q, 65536, ts),
        Word.shl.out(32n, a0, U64Proofs.word_append(15n, 17n, rlo, WCon{True{}, Word.zero(16n)})),
        (False{}, shl_reg_rhs(15n, 15n, a0, rlo, True{})), hshl)
      +hge = cmp_shl_reg_true(15n, 15n, a0, rlo)
      +e2 = Equal.cong(Bool, (Word(1n+p) & U32),
        g => U32.divmod.go.fin(p, q, U32{shl_reg_rhs(15n, 15n, a0, rlo, True{})}, 65536, g),
        Cmp.is_ge(Word.cmp(32n, shl_reg_rhs(15n, 15n, a0, rlo, True{}), pow2_word(15n, 15n))), True{}, hge)
      +e3 = Equal.cong(Word(32n), (Word(1n+p) & U32),
        rw => (WCon{True{}, q}, U32{rw}),
        Word.sub(32n, shl_reg_rhs(15n, 15n, a0, rlo, True{}), pow2_word(15n, 15n)),
        shl_reg_rhs(15n, 15n, a0, rlo, False{}),
        sub_shl_reg_true(15n, 15n, a0, rlo))
      Equal.trans((Word(1n+p) & U32),
        U32.divmod.go.rec(p, a0, 65536, (q, U32{U64Proofs.word_append(15n, 17n, rlo, WCon{True{}, Word.zero(16n)})})),
        U32.divmod.go.shl(p, q, 65536, (False{}, shl_reg_rhs(15n, 15n, a0, rlo, True{}))),
        (WCon{True{}, q}, U32{shl_reg_rhs(15n, 15n, a0, rlo, False{})}),
        e1, Equal.trans((Word(1n+p) & U32),
          U32.divmod.go.shl(p, q, 65536, (False{}, shl_reg_rhs(15n, 15n, a0, rlo, True{}))),
          (WCon{True{}, q}, U32{Word.sub(32n, shl_reg_rhs(15n, 15n, a0, rlo, True{}), pow2_word(15n, 15n))}),
          (WCon{True{}, q}, U32{shl_reg_rhs(15n, 15n, a0, rlo, False{})}),
          e2, e3))

def divmod_16777216_step(+p: Nat, +a0: Bool, +q: Word(p), +rlo: Word(23n), +rtop: Bool) ->
  {U32.divmod.go.rec(p, a0, 16777216, (q, U32{U64Proofs.word_append(23n, 9n, rlo, WCon{rtop, Word.zero(8n)})}))
    == (WCon{rtop, q}, U32{shl_reg_rhs(23n, 7n, a0, rlo, False{})}) : (Word(1n+p) & U32)}:
  match rtop:
    case False{}:
      +hshl = word_shl_out_reg(23n, 7n, a0, rlo, False{})
      +e1 = Equal.cong((Bool & Word(32n)), (Word(1n+p) & U32),
        ts => U32.divmod.go.shl(p, q, 16777216, ts),
        Word.shl.out(32n, a0, U64Proofs.word_append(23n, 9n, rlo, WCon{False{}, Word.zero(8n)})),
        (False{}, shl_reg_rhs(23n, 7n, a0, rlo, False{})), hshl)
      +hge = Equal.cong(Cmp, Bool, Cmp.is_ge,
        Word.cmp(32n, shl_reg_rhs(23n, 7n, a0, rlo, False{}), pow2_word(23n, 7n)), LT{},
        cmp_shl_reg_false(23n, 7n, a0, rlo))
      +e2 = Equal.cong(Bool, (Word(1n+p) & U32),
        g => U32.divmod.go.fin(p, q, U32{shl_reg_rhs(23n, 7n, a0, rlo, False{})}, 16777216, g),
        Cmp.is_ge(Word.cmp(32n, shl_reg_rhs(23n, 7n, a0, rlo, False{}), pow2_word(23n, 7n))), False{}, hge)
      Equal.trans((Word(1n+p) & U32),
        U32.divmod.go.rec(p, a0, 16777216, (q, U32{U64Proofs.word_append(23n, 9n, rlo, WCon{False{}, Word.zero(8n)})})),
        U32.divmod.go.shl(p, q, 16777216, (False{}, shl_reg_rhs(23n, 7n, a0, rlo, False{}))),
        (WCon{False{}, q}, U32{shl_reg_rhs(23n, 7n, a0, rlo, False{})}),
        e1, e2)
    case True{}:
      +hshl = word_shl_out_reg(23n, 7n, a0, rlo, True{})
      +e1 = Equal.cong((Bool & Word(32n)), (Word(1n+p) & U32),
        ts => U32.divmod.go.shl(p, q, 16777216, ts),
        Word.shl.out(32n, a0, U64Proofs.word_append(23n, 9n, rlo, WCon{True{}, Word.zero(8n)})),
        (False{}, shl_reg_rhs(23n, 7n, a0, rlo, True{})), hshl)
      +hge = cmp_shl_reg_true(23n, 7n, a0, rlo)
      +e2 = Equal.cong(Bool, (Word(1n+p) & U32),
        g => U32.divmod.go.fin(p, q, U32{shl_reg_rhs(23n, 7n, a0, rlo, True{})}, 16777216, g),
        Cmp.is_ge(Word.cmp(32n, shl_reg_rhs(23n, 7n, a0, rlo, True{}), pow2_word(23n, 7n))), True{}, hge)
      +e3 = Equal.cong(Word(32n), (Word(1n+p) & U32),
        rw => (WCon{True{}, q}, U32{rw}),
        Word.sub(32n, shl_reg_rhs(23n, 7n, a0, rlo, True{}), pow2_word(23n, 7n)),
        shl_reg_rhs(23n, 7n, a0, rlo, False{}),
        sub_shl_reg_true(23n, 7n, a0, rlo))
      Equal.trans((Word(1n+p) & U32),
        U32.divmod.go.rec(p, a0, 16777216, (q, U32{U64Proofs.word_append(23n, 9n, rlo, WCon{True{}, Word.zero(8n)})})),
        U32.divmod.go.shl(p, q, 16777216, (False{}, shl_reg_rhs(23n, 7n, a0, rlo, True{}))),
        (WCon{True{}, q}, U32{shl_reg_rhs(23n, 7n, a0, rlo, False{})}),
        e1, Equal.trans((Word(1n+p) & U32),
          U32.divmod.go.shl(p, q, 16777216, (False{}, shl_reg_rhs(23n, 7n, a0, rlo, True{}))),
          (WCon{True{}, q}, U32{Word.sub(32n, shl_reg_rhs(23n, 7n, a0, rlo, True{}), pow2_word(23n, 7n))}),
          (WCon{True{}, q}, U32{shl_reg_rhs(23n, 7n, a0, rlo, False{})}),
          e2, e3))

# Shift-register specification of divmod by 2^k on arbitrary m-bit input word:
def split_msb.con(-kp: Nat, b: Bool, p: (Word(kp) & Bool)) -> (Word(1n+kp) & Bool):
  match p:
    case (lo, top): (WCon{b, lo}, top)

def split_msb(+k: Nat, w: Word(1n+k)) -> (Word(k) & Bool):
  match k:
    case 0n:
      match w:
        case WCon{b, WNil{}}: (WNil{}, b)
    case 1n+kp:
      match w:
        case WCon{b, t}:
          split_msb.con(kp, b, split_msb(kp, t))

def shl_reg_spec.fin(-k: Nat, -p: Nat, a0: Bool, q: Word(p), rt: (Word(k) & Bool)) -> (Word(1n+p) & Word(1n+k)):
  match rt:
    case (rlo, rtop):
      (WCon{rtop, q}, WCon{a0, rlo})

def shl_reg_spec.step(+k: Nat, -p: Nat, a0: Bool, qr: (Word(p) & Word(1n+k))) -> (Word(1n+p) & Word(1n+k)):
  match qr:
    case (q, r):
      shl_reg_spec.fin(k, p, a0, q, split_msb(k, r))

def shl_reg_spec(+k: Nat, +m: Nat, a: Word(m)) -> (Word(m) & Word(1n+k)):
  match m:
    case 0n:
      (WNil{}, Word.zero(1n+k))
    case 1n+p:
      match a:
        case WCon{a0, hi}:
          shl_reg_spec.step(k, p, a0, shl_reg_spec(k, p, hi))

def shl_reg_word_7(+a0: Bool, +rlo: Word(7n)) ->
  {shl_reg_rhs(7n, 23n, a0, rlo, False{}) == U64Proofs.word_append(8n, 24n, WCon{a0, rlo}, Word.zero(24n)) : Word(32n)}:
  WCon{x0, t1} = rlo
  WCon{x1, t2} = t1
  WCon{x2, t3} = t2
  WCon{x3, t4} = t3
  WCon{x4, t5} = t4
  WCon{x5, t6} = t5
  WCon{x6, t7} = t6
  match t7:
    case WNil{}: {==}

def shl_reg_word_15(+a0: Bool, +rlo: Word(15n)) ->
  {shl_reg_rhs(15n, 15n, a0, rlo, False{}) == U64Proofs.word_append(16n, 16n, WCon{a0, rlo}, Word.zero(16n)) : Word(32n)}:
  WCon{x0, t1} = rlo
  WCon{x1, t2} = t1
  WCon{x2, t3} = t2
  WCon{x3, t4} = t3
  WCon{x4, t5} = t4
  WCon{x5, t6} = t5
  WCon{x6, t7} = t6
  WCon{x7, t8} = t7
  WCon{x8, t9} = t8
  WCon{x9, t10} = t9
  WCon{x10, t11} = t10
  WCon{x11, t12} = t11
  WCon{x12, t13} = t12
  WCon{x13, t14} = t13
  WCon{x14, t15} = t14
  match t15:
    case WNil{}: {==}

def shl_reg_word_23(+a0: Bool, +rlo: Word(23n)) ->
  {shl_reg_rhs(23n, 7n, a0, rlo, False{}) == U64Proofs.word_append(24n, 8n, WCon{a0, rlo}, Word.zero(8n)) : Word(32n)}:
  WCon{x0, t1} = rlo
  WCon{x1, t2} = t1
  WCon{x2, t3} = t2
  WCon{x3, t4} = t3
  WCon{x4, t5} = t4
  WCon{x5, t6} = t5
  WCon{x6, t7} = t6
  WCon{x7, t8} = t7
  WCon{x8, t9} = t8
  WCon{x9, t10} = t9
  WCon{x10, t11} = t10
  WCon{x11, t12} = t11
  WCon{x12, t13} = t12
  WCon{x13, t14} = t13
  WCon{x14, t15} = t14
  WCon{x15, t16} = t15
  WCon{x16, t17} = t16
  WCon{x17, t18} = t17
  WCon{x18, t19} = t18
  WCon{x19, t20} = t19
  WCon{x20, t21} = t20
  WCon{x21, t22} = t21
  WCon{x22, t23} = t22
  match t23:
    case WNil{}: {==}

def lift_reg8(+m: Nat, qr: (Word(m) & Word(8n))) -> (Word(m) & U32):
  match qr:
    case (q, r): (q, U32{U64Proofs.word_append(8n, 24n, r, Word.zero(24n))})

def lift_reg16(+m: Nat, qr: (Word(m) & Word(16n))) -> (Word(m) & U32):
  match qr:
    case (q, r): (q, U32{U64Proofs.word_append(16n, 16n, r, Word.zero(16n))})

def lift_reg24(+m: Nat, qr: (Word(m) & Word(24n))) -> (Word(m) & U32):
  match qr:
    case (q, r): (q, U32{U64Proofs.word_append(24n, 8n, r, Word.zero(8n))})

def divmod_256_step_lift(+p: Nat, +a0: Bool, qr: (Word(p) & Word(8n))) ->
  {U32.divmod.go.rec(p, a0, 256, lift_reg8(p, qr)) == lift_reg8(1n+p, shl_reg_spec.step(7n, p, a0, qr)) : (Word(1n+p) & U32)}:
  match qr:
    case (+q, +r):
      WCon{+r0, t1} = r
      WCon{+r1, t2} = t1
      WCon{+r2, t3} = t2
      WCon{+r3, t4} = t3
      WCon{+r4, t5} = t4
      WCon{+r5, t6} = t5
      WCon{+r6, t7} = t6
      WCon{+r7, t8} = t7
      match t8:
        case WNil{}:
          +rlo : Word(7n) = WCon{r0, WCon{r1, WCon{r2, WCon{r3, WCon{r4, WCon{r5, WCon{r6, WNil{}}}}}}}}
          Equal.trans((Word(1n+p) & U32),
            U32.divmod.go.rec(p, a0, 256, (q, U32{U64Proofs.word_append(7n, 25n, rlo, WCon{r7, Word.zero(24n)})})),
            (WCon{r7, q}, U32{shl_reg_rhs(7n, 23n, a0, rlo, False{})}),
            (WCon{r7, q}, U32{U64Proofs.word_append(8n, 24n, WCon{a0, rlo}, Word.zero(24n))}),
            divmod_256_step(p, a0, q, rlo, r7),
            Equal.cong(Word(32n), (Word(1n+p) & U32), w => (WCon{r7, q}, U32{w}),
              shl_reg_rhs(7n, 23n, a0, rlo, False{}), U64Proofs.word_append(8n, 24n, WCon{a0, rlo}, Word.zero(24n)),
              shl_reg_word_7(a0, rlo)))

def divmod_256_eq_spec(+m: Nat, +a: Word(m)) ->
  {U32.divmod.go(m, a, 256) == lift_reg8(m, shl_reg_spec(7n, m, a)) : (Word(m) & U32)}:
  match m:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n+p:
      match a:
        case WCon{+a0, +hi}:
          Equal.trans((Word(1n+p) & U32),
            U32.divmod.go.rec(p, a0, 256, U32.divmod.go(p, hi, 256)),
            U32.divmod.go.rec(p, a0, 256, lift_reg8(p, shl_reg_spec(7n, p, hi))),
            lift_reg8(1n+p, shl_reg_spec.step(7n, p, a0, shl_reg_spec(7n, p, hi))),
            Equal.cong((Word(p) & U32), (Word(1n+p) & U32),
              z => U32.divmod.go.rec(p, a0, 256, z),
              U32.divmod.go(p, hi, 256), lift_reg8(p, shl_reg_spec(7n, p, hi)),
              divmod_256_eq_spec(p, hi)),
            divmod_256_step_lift(p, a0, shl_reg_spec(7n, p, hi)))

def divmod_65536_step_lift(+p: Nat, +a0: Bool, qr: (Word(p) & Word(16n))) ->
  {U32.divmod.go.rec(p, a0, 65536, lift_reg16(p, qr)) == lift_reg16(1n+p, shl_reg_spec.step(15n, p, a0, qr)) : (Word(1n+p) & U32)}:
  match qr:
    case (+q, +r):
      WCon{+r0, t1} = r
      WCon{+r1, t2} = t1
      WCon{+r2, t3} = t2
      WCon{+r3, t4} = t3
      WCon{+r4, t5} = t4
      WCon{+r5, t6} = t5
      WCon{+r6, t7} = t6
      WCon{+r7, t8} = t7
      WCon{+r8, t9} = t8
      WCon{+r9, t10} = t9
      WCon{+r10, t11} = t10
      WCon{+r11, t12} = t11
      WCon{+r12, t13} = t12
      WCon{+r13, t14} = t13
      WCon{+r14, t15} = t14
      WCon{+r15, t16} = t15
      match t16:
        case WNil{}:
          +rlo : Word(15n) = WCon{r0, WCon{r1, WCon{r2, WCon{r3, WCon{r4, WCon{r5, WCon{r6, WCon{r7, WCon{r8, WCon{r9, WCon{r10, WCon{r11, WCon{r12, WCon{r13, WCon{r14, WNil{}}}}}}}}}}}}}}}}
          Equal.trans((Word(1n+p) & U32),
            U32.divmod.go.rec(p, a0, 65536, (q, U32{U64Proofs.word_append(15n, 17n, rlo, WCon{r15, Word.zero(16n)})})),
            (WCon{r15, q}, U32{shl_reg_rhs(15n, 15n, a0, rlo, False{})}),
            (WCon{r15, q}, U32{U64Proofs.word_append(16n, 16n, WCon{a0, rlo}, Word.zero(16n))}),
            divmod_65536_step(p, a0, q, rlo, r15),
            Equal.cong(Word(32n), (Word(1n+p) & U32), w => (WCon{r15, q}, U32{w}),
              shl_reg_rhs(15n, 15n, a0, rlo, False{}), U64Proofs.word_append(16n, 16n, WCon{a0, rlo}, Word.zero(16n)),
              shl_reg_word_15(a0, rlo)))

def divmod_65536_eq_spec(+m: Nat, +a: Word(m)) ->
  {U32.divmod.go(m, a, 65536) == lift_reg16(m, shl_reg_spec(15n, m, a)) : (Word(m) & U32)}:
  match m:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n+p:
      match a:
        case WCon{+a0, +hi}:
          Equal.trans((Word(1n+p) & U32),
            U32.divmod.go.rec(p, a0, 65536, U32.divmod.go(p, hi, 65536)),
            U32.divmod.go.rec(p, a0, 65536, lift_reg16(p, shl_reg_spec(15n, p, hi))),
            lift_reg16(1n+p, shl_reg_spec.step(15n, p, a0, shl_reg_spec(15n, p, hi))),
            Equal.cong((Word(p) & U32), (Word(1n+p) & U32),
              z => U32.divmod.go.rec(p, a0, 65536, z),
              U32.divmod.go(p, hi, 65536), lift_reg16(p, shl_reg_spec(15n, p, hi)),
              divmod_65536_eq_spec(p, hi)),
            divmod_65536_step_lift(p, a0, shl_reg_spec(15n, p, hi)))

def divmod_16777216_step_lift(+p: Nat, +a0: Bool, qr: (Word(p) & Word(24n))) ->
  {U32.divmod.go.rec(p, a0, 16777216, lift_reg24(p, qr)) == lift_reg24(1n+p, shl_reg_spec.step(23n, p, a0, qr)) : (Word(1n+p) & U32)}:
  match qr:
    case (+q, +r):
      WCon{+r0, t1} = r
      WCon{+r1, t2} = t1
      WCon{+r2, t3} = t2
      WCon{+r3, t4} = t3
      WCon{+r4, t5} = t4
      WCon{+r5, t6} = t5
      WCon{+r6, t7} = t6
      WCon{+r7, t8} = t7
      WCon{+r8, t9} = t8
      WCon{+r9, t10} = t9
      WCon{+r10, t11} = t10
      WCon{+r11, t12} = t11
      WCon{+r12, t13} = t12
      WCon{+r13, t14} = t13
      WCon{+r14, t15} = t14
      WCon{+r15, t16} = t15
      WCon{+r16, t17} = t16
      WCon{+r17, t18} = t17
      WCon{+r18, t19} = t18
      WCon{+r19, t20} = t19
      WCon{+r20, t21} = t20
      WCon{+r21, t22} = t21
      WCon{+r22, t23} = t22
      WCon{+r23, t24} = t23
      match t24:
        case WNil{}:
          +rlo : Word(23n) = WCon{r0, WCon{r1, WCon{r2, WCon{r3, WCon{r4, WCon{r5, WCon{r6, WCon{r7, WCon{r8, WCon{r9, WCon{r10, WCon{r11, WCon{r12, WCon{r13, WCon{r14, WCon{r15, WCon{r16, WCon{r17, WCon{r18, WCon{r19, WCon{r20, WCon{r21, WCon{r22, WNil{}}}}}}}}}}}}}}}}}}}}}}}}
          Equal.trans((Word(1n+p) & U32),
            U32.divmod.go.rec(p, a0, 16777216, (q, U32{U64Proofs.word_append(23n, 9n, rlo, WCon{r23, Word.zero(8n)})})),
            (WCon{r23, q}, U32{shl_reg_rhs(23n, 7n, a0, rlo, False{})}),
            (WCon{r23, q}, U32{U64Proofs.word_append(24n, 8n, WCon{a0, rlo}, Word.zero(8n))}),
            divmod_16777216_step(p, a0, q, rlo, r23),
            Equal.cong(Word(32n), (Word(1n+p) & U32), w => (WCon{r23, q}, U32{w}),
              shl_reg_rhs(23n, 7n, a0, rlo, False{}), U64Proofs.word_append(24n, 8n, WCon{a0, rlo}, Word.zero(8n)),
              shl_reg_word_23(a0, rlo)))

def divmod_16777216_eq_spec(+m: Nat, +a: Word(m)) ->
  {U32.divmod.go(m, a, 16777216) == lift_reg24(m, shl_reg_spec(23n, m, a)) : (Word(m) & U32)}:
  match m:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n+p:
      match a:
        case WCon{+a0, +hi}:
          Equal.trans((Word(1n+p) & U32),
            U32.divmod.go.rec(p, a0, 16777216, U32.divmod.go(p, hi, 16777216)),
            U32.divmod.go.rec(p, a0, 16777216, lift_reg24(p, shl_reg_spec(23n, p, hi))),
            lift_reg24(1n+p, shl_reg_spec.step(23n, p, a0, shl_reg_spec(23n, p, hi))),
            Equal.cong((Word(p) & U32), (Word(1n+p) & U32),
              z => U32.divmod.go.rec(p, a0, 16777216, z),
              U32.divmod.go(p, hi, 16777216), lift_reg24(p, shl_reg_spec(23n, p, hi)),
              divmod_16777216_eq_spec(p, hi)),
            divmod_16777216_step_lift(p, a0, shl_reg_spec(23n, p, hi)))

def u32_mod_256_eq_and_pf(+x: U32) -> {(x % 256 : U32) == U32.and(x, 255) : U32}:
  match x:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, hi24} = t7
      WCon{+b0, u1} = hi24
      WCon{+b1, u2} = u1
      WCon{+b2, u3} = u2
      WCon{+b3, u4} = u3
      WCon{+b4, u5} = u4
      WCon{+b5, u6} = u5
      WCon{+b6, u7} = u6
      WCon{+b7, u8} = u7
      WCon{+c0, u9} = u8
      WCon{+c1, u10} = u9
      WCon{+c2, u11} = u10
      WCon{+c3, u12} = u11
      WCon{+c4, u13} = u12
      WCon{+c5, u14} = u13
      WCon{+c6, u15} = u14
      WCon{+c7, u16} = u15
      WCon{+d0, u17} = u16
      WCon{+d1, u18} = u17
      WCon{+d2, u19} = u18
      WCon{+d3, u20} = u19
      WCon{+d4, u21} = u20
      WCon{+d5, u22} = u21
      WCon{+d6, u23} = u22
      WCon{+d7, u24} = u23
      match u24:
        case WNil{}:
          +hi = w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{})))
          +wf = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, hi)
          Equal.trans(U32,
            U32.mod.fin(U32.divmod.go(32n, wf, 256)),
            pad8(a0, a1, a2, a3, a4, a5, a6, a7),
            U32.and(U32{wf}, 255),
            Equal.cong((Word(32n) & U32), U32, U32.mod.fin,
              U32.divmod.go(32n, wf, 256), lift_reg8(32n, shl_reg_spec(7n, 32n, wf)),
              divmod_256_eq_spec(32n, wf)),
            Equal.sym(U32, U32.and(U32{wf}, 255), pad8(a0, a1, a2, a3, a4, a5, a6, a7),
              u32_and_255_pad8_pf(a0, a1, a2, a3, a4, a5, a6, a7, hi)))

def u32_div_256_eq_shr8_pf(+x: U32) -> {(x / 256 : U32) == U32.shrn(x, 8n) : U32}:
  match x:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, t8} = t7
      WCon{+b0, t9} = t8
      WCon{+b1, t10} = t9
      WCon{+b2, t11} = t10
      WCon{+b3, t12} = t11
      WCon{+b4, t13} = t12
      WCon{+b5, t14} = t13
      WCon{+b6, t15} = t14
      WCon{+b7, t16} = t15
      WCon{+c0, t17} = t16
      WCon{+c1, t18} = t17
      WCon{+c2, t19} = t18
      WCon{+c3, t20} = t19
      WCon{+c4, t21} = t20
      WCon{+c5, t22} = t21
      WCon{+c6, t23} = t22
      WCon{+c7, t24} = t23
      WCon{+d0, t25} = t24
      WCon{+d1, t26} = t25
      WCon{+d2, t27} = t26
      WCon{+d3, t28} = t27
      WCon{+d4, t29} = t28
      WCon{+d5, t30} = t29
      WCon{+d6, t31} = t30
      WCon{+d7, t32} = t31
      match t32:
        case WNil{}:
          +wf = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))
          Equal.cong((Word(32n) & U32), U32, U32.div.fin,
            U32.divmod.go(32n, wf, 256), lift_reg8(32n, shl_reg_spec(7n, 32n, wf)),
            divmod_256_eq_spec(32n, wf))

def u32_div_65536_eq_shr16_pf(+x: U32) -> {(x / 65536 : U32) == U32.shrn(x, 16n) : U32}:
  match x:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, t8} = t7
      WCon{+b0, t9} = t8
      WCon{+b1, t10} = t9
      WCon{+b2, t11} = t10
      WCon{+b3, t12} = t11
      WCon{+b4, t13} = t12
      WCon{+b5, t14} = t13
      WCon{+b6, t15} = t14
      WCon{+b7, t16} = t15
      WCon{+c0, t17} = t16
      WCon{+c1, t18} = t17
      WCon{+c2, t19} = t18
      WCon{+c3, t20} = t19
      WCon{+c4, t21} = t20
      WCon{+c5, t22} = t21
      WCon{+c6, t23} = t22
      WCon{+c7, t24} = t23
      WCon{+d0, t25} = t24
      WCon{+d1, t26} = t25
      WCon{+d2, t27} = t26
      WCon{+d3, t28} = t27
      WCon{+d4, t29} = t28
      WCon{+d5, t30} = t29
      WCon{+d6, t31} = t30
      WCon{+d7, t32} = t31
      match t32:
        case WNil{}:
          +wf = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))
          Equal.cong((Word(32n) & U32), U32, U32.div.fin,
            U32.divmod.go(32n, wf, 65536), lift_reg16(32n, shl_reg_spec(15n, 32n, wf)),
            divmod_65536_eq_spec(32n, wf))

def u32_div_16777216_eq_shr24_pf(+x: U32) -> {(x / 16777216 : U32) == U32.shrn(x, 24n) : U32}:
  match x:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, t8} = t7
      WCon{+b0, t9} = t8
      WCon{+b1, t10} = t9
      WCon{+b2, t11} = t10
      WCon{+b3, t12} = t11
      WCon{+b4, t13} = t12
      WCon{+b5, t14} = t13
      WCon{+b6, t15} = t14
      WCon{+b7, t16} = t15
      WCon{+c0, t17} = t16
      WCon{+c1, t18} = t17
      WCon{+c2, t19} = t18
      WCon{+c3, t20} = t19
      WCon{+c4, t21} = t20
      WCon{+c5, t22} = t21
      WCon{+c6, t23} = t22
      WCon{+c7, t24} = t23
      WCon{+d0, t25} = t24
      WCon{+d1, t26} = t25
      WCon{+d2, t27} = t26
      WCon{+d3, t28} = t27
      WCon{+d4, t29} = t28
      WCon{+d5, t30} = t29
      WCon{+d6, t31} = t30
      WCon{+d7, t32} = t31
      match t32:
        case WNil{}:
          +wf = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))
          Equal.cong((Word(32n) & U32), U32, U32.div.fin,
            U32.divmod.go(32n, wf, 16777216), lift_reg24(32n, shl_reg_spec(23n, 32n, wf)),
            divmod_16777216_eq_spec(32n, wf))

# --------------------------------------------------------------------------
# 3. Universal CompactSize roundtrip & byte validity (for all U32 counts/lengths)
# --------------------------------------------------------------------------

def word_cmp_gt_zero_if_not_zero_go(+b: Bool, +c: Cmp, hb: {b == True{} : Bool}, hc: {Cmp.is_lt(c) == False{} : Bool}) ->
  {Word.cmp.fin(b, False{}, c) == GT{} : Cmp}:
  match b c:
    case True{} EQ{}: {==}
    case True{} GT{}: {==}
    case True{} LT{}: absurd_false_eq_true({LT{} == GT{} : Cmp}, Equal.sym(Bool, True{}, False{}, hc))
    case False{} _: absurd_false_eq_true({Word.cmp.fin(False{}, False{}, c) == GT{} : Cmp}, hb)

def cmp_not_lt_fin(+a: Bool, +c: Cmp, h: {Cmp.is_lt(c) == False{} : Bool}) ->
  {Cmp.is_lt(Word.cmp.fin(a, False{}, c)) == False{} : Bool}:
  match a c:
    case False{} EQ{}: {==}
    case True{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} GT{}: {==}
    case False{} LT{}: h
    case True{} LT{}: h

def word_cmp_zero_not_lt(+n: Nat, +w: Word(n)) -> {Cmp.is_lt(Word.cmp(n, w, Word.zero(n))) == False{} : Bool}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{+b, +t}:
          cmp_not_lt_fin(b, Word.cmp(p, t, Word.zero(p)), word_cmp_zero_not_lt(p, t))

def cmp_fin_is_gt_same(+b: Bool, +c: Cmp) -> {Cmp.is_gt(Word.cmp.fin(b, b, c)) == Cmp.is_gt(c) : Bool}:
  match b c:
    case False{} LT{}: {==}
    case False{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} LT{}: {==}
    case True{} EQ{}: {==}
    case True{} GT{}: {==}

def word_cmp_zero_not_gt_implies_zero(+n: Nat, +w: Word(n), h: {Cmp.is_gt(Word.cmp(n, w, Word.zero(n))) == False{} : Bool}) ->
  {w == Word.zero(n) : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{False{}, +t}:
          +h1 = Equal.trans(Bool, Cmp.is_gt(Word.cmp(p, t, Word.zero(p))), Cmp.is_gt(Word.cmp.fin(False{}, False{}, Word.cmp(p, t, Word.zero(p)))), False{},
            Equal.sym(Bool, Cmp.is_gt(Word.cmp.fin(False{}, False{}, Word.cmp(p, t, Word.zero(p)))), Cmp.is_gt(Word.cmp(p, t, Word.zero(p))),
              cmp_fin_is_gt_same(False{}, Word.cmp(p, t, Word.zero(p)))), h)
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, t, Word.zero(p), word_cmp_zero_not_gt_implies_zero(p, t, h1))
        case WCon{True{}, +t}:
          +hgt = word_cmp_gt_zero_if_not_zero_go(True{}, Word.cmp(p, t, Word.zero(p)), {==}, word_cmp_zero_not_lt(p, t))
          +hc = Equal.trans(Bool, True{}, Cmp.is_gt(Word.cmp.fin(True{}, False{}, Word.cmp(p, t, Word.zero(p)))), False{},
            Equal.sym(Bool, Cmp.is_gt(Word.cmp.fin(True{}, False{}, Word.cmp(p, t, Word.zero(p)))), True{},
              Equal.cong(Cmp, Bool, Cmp.is_gt, Word.cmp.fin(True{}, False{}, Word.cmp(p, t, Word.zero(p))), GT{}, hgt)), h)
          absurd_false_eq_true({WCon{True{}, t} == WCon{False{}, Word.zero(p)} : Word(1n+p)}, Equal.sym(Bool, True{}, False{}, hc))

def cmp_fin_not_gt_tail(+a: Bool, +b: Bool, +c: Cmp, h: {Cmp.is_gt(Word.cmp.fin(a, b, c)) == False{} : Bool}) ->
  {Cmp.is_gt(c) == False{} : Bool}:
  match a b c:
    case False{} False{} LT{}: {==}
    case False{} False{} EQ{}: {==}
    case False{} False{} GT{}: h
    case False{} True{} LT{}: {==}
    case False{} True{} EQ{}: {==}
    case False{} True{} GT{}: h
    case True{} False{} LT{}: {==}
    case True{} False{} EQ{}: {==}
    case True{} False{} GT{}: h
    case True{} True{} LT{}: {==}
    case True{} True{} EQ{}: {==}
    case True{} True{} GT{}: h

def cmp_append_not_gt_hi(+k: Nat, +m: Nat, +lo: Word(k), +hi: Word(m), +t_lo: Word(k), +t_hi: Word(m),
  h: {Cmp.is_gt(Word.cmp(Nat.add(k, m), U64Proofs.word_append(k, m, lo, hi), U64Proofs.word_append(k, m, t_lo, t_hi))) == False{} : Bool}) ->
  {Cmp.is_gt(Word.cmp(m, hi, t_hi)) == False{} : Bool}:
  match k:
    case 0n:
      match lo t_lo:
        case WNil{} WNil{}: h
    case 1n+kp:
      match lo t_lo:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          cmp_append_not_gt_hi(kp, m, at, hi, bt, t_hi,
            cmp_fin_not_gt_tail(ab, bb, Word.cmp(Nat.add(kp, m), U64Proofs.word_append(kp, m, at, hi), U64Proofs.word_append(kp, m, bt, t_hi)), h))

def u32_le_252_lt_256_pf(+lo: U32, h: {Cmp.is_gt(U32.cmp(lo, 252)) == False{} : Bool}) ->
  {U32.is_lt(lo, 256) == True{} : Bool}:
  match lo:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, +hi24} = t7
      +hhi = cmp_append_not_gt_hi(8n, 24n, w8(a0, a1, a2, a3, a4, a5, a6, a7, 0n, WNil{}), hi24,
        WCon{False{}, WCon{False{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{True{}, WNil{}}}}}}}}}, Word.zero(24n), h)
      +hzero = word_cmp_zero_not_gt_implies_zero(24n, hi24, hhi)
      Equal.trans(Bool,
        U32.is_lt(U32{w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, hi24)}, 256),
        U32.is_lt(pad8(a0, a1, a2, a3, a4, a5, a6, a7), 256),
        True{},
        Equal.cong(Word(24n), Bool, z => U32.is_lt(U32{w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, z)}, 256), hi24, Word.zero(24n), hzero),
        pad8_lt_256_pf(a0, a1, a2, a3, a4, a5, a6, a7))

def cmp_is_lt_true_implies_lt(+c: Cmp, h: {Cmp.is_lt(c) == True{} : Bool}) -> {c == LT{} : Cmp}:
  match c:
    case LT{}: {==}
    case EQ{}: absurd_false_eq_true({EQ{} == LT{} : Cmp}, h)
    case GT{}: absurd_false_eq_true({GT{} == LT{} : Cmp}, h)

def u32_le_252_lt_253_pf(+lo: U32, h: {Cmp.is_gt(U32.cmp(lo, 252)) == False{} : Bool}) ->
  {U32.cmp(lo, 253) == LT{} : Cmp}:
  +hrev = RawLength.cmp_reverse_u32(252, lo)
  +h252 = Equal.trans(Bool, U32.is_lt(252, lo), Cmp.is_gt(U32.cmp(lo, 252)), False{},
    Equal.trans(Bool, Cmp.is_lt(U32.cmp(252, lo)), Cmp.is_lt(RawLength.reverse_cmp(U32.cmp(lo, 252))), Cmp.is_gt(U32.cmp(lo, 252)),
      Equal.cong(Cmp, Bool, Cmp.is_lt, U32.cmp(252, lo), RawLength.reverse_cmp(U32.cmp(lo, 252)), hrev),
      RawLength.lt_reverse_gt(U32.cmp(lo, 252))), h)
  +hnot = Equal.trans(Bool, Bool.not(Cmp.is_lt(U32.cmp(lo, 253))), U32.is_lt(252, lo), False{},
    Equal.sym(Bool, U32.is_lt(252, lo), Bool.not(Cmp.is_lt(U32.cmp(lo, 253))), RawLength.threshold16(lo)), h252)
  +hlt = Equal.trans(Bool, Cmp.is_lt(U32.cmp(lo, 253)), Bool.not(Bool.not(Cmp.is_lt(U32.cmp(lo, 253)))), True{},
    Equal.sym(Bool, Bool.not(Bool.not(Cmp.is_lt(U32.cmp(lo, 253)))), Cmp.is_lt(U32.cmp(lo, 253)), RawLength.not_involutive(Cmp.is_lt(U32.cmp(lo, 253)))),
    Equal.cong(Bool, Bool, Bool.not, Bool.not(Cmp.is_lt(U32.cmp(lo, 253))), False{}, hnot))
  cmp_is_lt_true_implies_lt(U32.cmp(lo, 253), hlt)

def u32_gt_252_not_lt_253_pf(+lo: U32, h: {U32.cmp(lo, 252) == GT{} : Cmp}) ->
  {Cmp.is_lt(U32.cmp(lo, 253)) == False{} : Bool}:
  +hrev = RawLength.cmp_reverse_u32(252, lo)
  +h252 = Equal.trans(Bool, U32.is_lt(252, lo), Cmp.is_gt(U32.cmp(lo, 252)), True{},
    Equal.trans(Bool, Cmp.is_lt(U32.cmp(252, lo)), Cmp.is_lt(RawLength.reverse_cmp(U32.cmp(lo, 252))), Cmp.is_gt(U32.cmp(lo, 252)),
      Equal.cong(Cmp, Bool, Cmp.is_lt, U32.cmp(252, lo), RawLength.reverse_cmp(U32.cmp(lo, 252)), hrev),
      RawLength.lt_reverse_gt(U32.cmp(lo, 252))),
    Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 252), GT{}, h))
  +hnot = Equal.trans(Bool, Bool.not(Cmp.is_lt(U32.cmp(lo, 253))), U32.is_lt(252, lo), True{},
    Equal.sym(Bool, U32.is_lt(252, lo), Bool.not(Cmp.is_lt(U32.cmp(lo, 253))), RawLength.threshold16(lo)), h252)
  Equal.trans(Bool, Cmp.is_lt(U32.cmp(lo, 253)), Bool.not(Bool.not(Cmp.is_lt(U32.cmp(lo, 253)))), False{},
    Equal.sym(Bool, Bool.not(Bool.not(Cmp.is_lt(U32.cmp(lo, 253)))), Cmp.is_lt(U32.cmp(lo, 253)), RawLength.not_involutive(Cmp.is_lt(U32.cmp(lo, 253)))),
    Equal.cong(Bool, Bool, Bool.not, Bool.not(Cmp.is_lt(U32.cmp(lo, 253))), True{}, hnot))

def decode_u16_canon_not_lt(+c: Cmp, +lo: U32, +rest: Cursor.Cursor, h: {Cmp.is_lt(c) == False{} : Bool}) ->
  {CompactSize.decode_u16_canon(c, lo, rest) == Done{CompactSize.CompactOut{U64.U64{lo, 0}, rest}} : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match c:
    case EQ{}: {==}
    case GT{}: {==}
    case LT{}: absurd_false_eq_true({Fail{CompactSize.NonMinimal{}} == Done{CompactSize.CompactOut{U64.U64{lo, 0}, rest}} : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}, Equal.sym(Bool, True{}, False{}, h))

def reassemble_le2_pf(+lo: U32, h: {Cmp.is_gt(U32.cmp(lo, 65535)) == False{} : Bool}) ->
  {(U32.and(lo, 255) + U32.and(U32.shrn(lo, 8n), 255) * 256 : U32) == lo : U32}:
  match lo:
    case U32{w}:
      WCon{+a0, t1} = w
      WCon{+a1, t2} = t1
      WCon{+a2, t3} = t2
      WCon{+a3, t4} = t3
      WCon{+a4, t5} = t4
      WCon{+a5, t6} = t5
      WCon{+a6, t7} = t6
      WCon{+a7, t8} = t7
      WCon{+b0, t9} = t8
      WCon{+b1, t10} = t9
      WCon{+b2, t11} = t10
      WCon{+b3, t12} = t11
      WCon{+b4, t13} = t12
      WCon{+b5, t14} = t13
      WCon{+b6, t15} = t14
      WCon{+b7, +hi16} = t15
      +hhi = cmp_append_not_gt_hi(16n, 16n,
        w8(a0, a1, a2, a3, a4, a5, a6, a7, 8n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 0n, WNil{})), hi16,
        RawLength.ones(16n), Word.zero(16n), h)
      +hz = word_cmp_zero_not_gt_implies_zero(16n, hi16, hhi)
      +u_z = mk_u32(w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n))))
      +u_orig = mk_u32(w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, hi16)))
      +eu = Equal.cong(Word(16n), U32, z => mk_u32(w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, z))), hi16, Word.zero(16n), hz)
      +pa = pad8(a0, a1, a2, a3, a4, a5, a6, a7)
      +pb = pad8(b0, b1, b2, b3, b4, b5, b6, b7)
      +ea = u32_and_255_pad8_pf(a0, a1, a2, a3, a4, a5, a6, a7, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))
      +eb = u32_and_255_pad8_pf(b0, b1, b2, b3, b4, b5, b6, b7, Word.zero(24n))
      +mb = mul_pad8_256_w(b0, b1, b2, b3, b4, b5, b6, b7)
      +w_b = U64Proofs.word_append(8n, 24n, Word.zero(8n), w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))
      +w_ab = w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))
      +eab = Equal.cong(Word(32n), U32, r => U32{r},
        Word.add(32n, pad8_w(a0, a1, a2, a3, a4, a5, a6, a7), Word.mul(32n, pad8_w(b0, b1, b2, b3, b4, b5, b6, b7), single_bit(8n, 23n))),
        w_ab,
        Equal.trans(Word(32n),
          Word.add(32n, pad8_w(a0, a1, a2, a3, a4, a5, a6, a7), Word.mul(32n, pad8_w(b0, b1, b2, b3, b4, b5, b6, b7), single_bit(8n, 23n))),
          Word.add(32n, pad8_w(a0, a1, a2, a3, a4, a5, a6, a7), w_b),
          w_ab,
          Equal.cong(Word(32n), Word(32n), z => Word.add(32n, pad8_w(a0, a1, a2, a3, a4, a5, a6, a7), z),
            Word.mul(32n, pad8_w(b0, b1, b2, b3, b4, b5, b6, b7), single_bit(8n, 23n)), w_b, mb),
          word_adc_disjoint(8n, 24n, w8(a0, a1, a2, a3, a4, a5, a6, a7, 0n, WNil{}), w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, Word.zero(16n)))))
      +e_uz = Equal.trans(U32,
        (U32.and(u_z, 255) + U32.and(U32.shrn(u_z, 8n), 255) * 256 : U32),
        (pa + pb * 256 : U32),
        u_z,
        Equal.trans(U32,
          (U32.and(u_z, 255) + U32.and(U32.shrn(u_z, 8n), 255) * 256 : U32),
          (pa + U32.and(U32.shrn(u_z, 8n), 255) * 256 : U32),
          (pa + pb * 256 : U32),
          Equal.cong(U32, U32, z => (z + U32.and(U32.shrn(u_z, 8n), 255) * 256 : U32), U32.and(u_z, 255), pa, ea),
          Equal.cong(U32, U32, z => (pa + z * 256 : U32), U32.and(U32.shrn(u_z, 8n), 255), pb, eb)),
        eab)
      Equal.trans(U32,
        (U32.and(u_orig, 255) + U32.and(U32.shrn(u_orig, 8n), 255) * 256 : U32),
        (U32.and(u_z, 255) + U32.and(U32.shrn(u_z, 8n), 255) * 256 : U32),
        u_orig,
        Equal.cong(U32, U32, z => (U32.and(z, 255) + U32.and(U32.shrn(z, 8n), 255) * 256 : U32), u_orig, u_z, eu),
        Equal.trans(U32, (U32.and(u_z, 255) + U32.and(U32.shrn(u_z, 8n), 255) * 256 : U32), u_z, u_orig, e_uz, Equal.sym(U32, u_orig, u_z, eu)))

def u32_shr24_eq_and255_pf(+x: U32) -> {U32.shrn(x, 24n) == U32.and(U32.shrn(x, 24n), 255) : U32}:
  match x:
    case U32{w}:
      WCon{a0, t1} = w
      WCon{a1, t2} = t1
      WCon{a2, t3} = t2
      WCon{a3, t4} = t3
      WCon{a4, t5} = t4
      WCon{a5, t6} = t5
      WCon{a6, t7} = t6
      WCon{a7, t8} = t7
      WCon{b0, t9} = t8
      WCon{b1, t10} = t9
      WCon{b2, t11} = t10
      WCon{b3, t12} = t11
      WCon{b4, t13} = t12
      WCon{b5, t14} = t13
      WCon{b6, t15} = t14
      WCon{b7, t16} = t15
      WCon{c0, t17} = t16
      WCon{c1, t18} = t17
      WCon{c2, t19} = t18
      WCon{c3, t20} = t19
      WCon{c4, t21} = t20
      WCon{c5, t22} = t21
      WCon{c6, t23} = t22
      WCon{c7, t24} = t23
      WCon{+d0, t25} = t24
      WCon{+d1, t26} = t25
      WCon{+d2, t27} = t26
      WCon{+d3, t28} = t27
      WCon{+d4, t29} = t28
      WCon{+d5, t30} = t29
      WCon{+d6, t31} = t30
      WCon{+d7, t32} = t31
      match t32:
        case WNil{}:
          Equal.sym(U32, U32.and(pad8(d0, d1, d2, d3, d4, d5, d6, d7), 255), pad8(d0, d1, d2, d3, d4, d5, d6, d7),
            u32_and_255_pad8_pf(d0, d1, d2, d3, d4, d5, d6, d7, Word.zero(24n)))

def compact_enc_u16_bytes_eq(+lo: U32) ->
  {[(lo % 256 : U32), ((lo / 256) % 256 : U32)] == [U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)] : +List<U32>}:
  +e0 = u32_mod_256_eq_and_pf(lo)
  +e1 = Equal.trans(U32, ((lo / 256) % 256 : U32), U32.and((lo / 256 : U32), 255), U32.and(U32.shrn(lo, 8n), 255),
    u32_mod_256_eq_and_pf((lo / 256 : U32)),
    Equal.cong(U32, U32, z => U32.and(z, 255), (lo / 256 : U32), U32.shrn(lo, 8n), u32_div_256_eq_shr8_pf(lo)))
  Equal.trans(+List<U32>,
    [(lo % 256 : U32), ((lo / 256) % 256 : U32)],
    [U32.and(lo, 255), ((lo / 256) % 256 : U32)],
    [U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)],
    Equal.cong(U32, +List<U32>, z => [z, ((lo / 256) % 256 : U32)], (lo % 256 : U32), U32.and(lo, 255), e0),
    Equal.cong(U32, +List<U32>, z => [U32.and(lo, 255), z], ((lo / 256) % 256 : U32), U32.and(U32.shrn(lo, 8n), 255), e1))

def compact_enc_u32_bytes_eq(+lo: U32) ->
  {[(lo % 256 : U32), ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)]
    == Hash.put_u32_le(lo) : +List<U32>}:
  +e0 = u32_mod_256_eq_and_pf(lo)
  +e1 = Equal.trans(U32, ((lo / 256) % 256 : U32), U32.and((lo / 256 : U32), 255), U32.and(U32.shrn(lo, 8n), 255),
    u32_mod_256_eq_and_pf((lo / 256 : U32)),
    Equal.cong(U32, U32, z => U32.and(z, 255), (lo / 256 : U32), U32.shrn(lo, 8n), u32_div_256_eq_shr8_pf(lo)))
  +e2 = Equal.trans(U32, ((lo / 65536) % 256 : U32), U32.and((lo / 65536 : U32), 255), U32.and(U32.shrn(lo, 16n), 255),
    u32_mod_256_eq_and_pf((lo / 65536 : U32)),
    Equal.cong(U32, U32, z => U32.and(z, 255), (lo / 65536 : U32), U32.shrn(lo, 16n), u32_div_65536_eq_shr16_pf(lo)))
  +e3 = Equal.trans(U32, (lo / 16777216 : U32), U32.shrn(lo, 24n), U32.and(U32.shrn(lo, 24n), 255),
    u32_div_16777216_eq_shr24_pf(lo), u32_shr24_eq_and255_pf(lo))
  +b0 = U32.and(lo, 255)
  +b1 = U32.and(U32.shrn(lo, 8n), 255)
  +b2 = U32.and(U32.shrn(lo, 16n), 255)
  +b3 = U32.and(U32.shrn(lo, 24n), 255)
  Equal.trans(+List<U32>,
    [(lo % 256 : U32), ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
    [b0, ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
    [b0, b1, b2, b3],
    Equal.cong(U32, +List<U32>, z => [z, ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)], (lo % 256 : U32), b0, e0),
    Equal.trans(+List<U32>,
      [b0, ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
      [b0, b1, ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
      [b0, b1, b2, b3],
      Equal.cong(U32, +List<U32>, z => [b0, z, ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)], ((lo / 256) % 256 : U32), b1, e1),
      Equal.trans(+List<U32>,
        [b0, b1, ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
        [b0, b1, b2, (lo / 16777216 : U32)],
        [b0, b1, b2, b3],
        Equal.cong(U32, +List<U32>, z => [b0, b1, z, (lo / 16777216 : U32)], ((lo / 65536) % 256 : U32), b2, e2),
        Equal.cong(U32, +List<U32>, z => [b0, b1, b2, z], (lo / 16777216 : U32), b3, e3))))

def word_cmp_not_gt_ones.fin(+b: Bool, +c: Cmp, h: {Cmp.is_gt(c) == False{} : Bool}) ->
  {Cmp.is_gt(Word.cmp.fin(b, True{}, c)) == False{} : Bool}:
  match b c:
    case False{} LT{}: {==}
    case False{} EQ{}: {==}
    case False{} GT{}: h
    case True{} LT{}: {==}
    case True{} EQ{}: {==}
    case True{} GT{}: h

def word_cmp_not_gt_ones(+n: Nat, +w: Word(n)) -> {Cmp.is_gt(Word.cmp(n, w, RawLength.ones(n))) == False{} : Bool}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{+b, +t}:
          word_cmp_not_gt_ones.fin(b, Word.cmp(p, t, RawLength.ones(p)), word_cmp_not_gt_ones(p, t))

def u32_cmp_not_gt_max(+lo: U32) -> {Cmp.is_gt(U32.cmp(lo, 4294967295)) == False{} : Bool}:
  match lo:
    case U32{w}:
      word_cmp_not_gt_ones(32n, w)

def u32_not_lt_max(+lo: U32) -> {U32.is_lt(4294967295, lo) == False{} : Bool}:
  +hrev = RawLength.cmp_reverse_u32(4294967295, lo)
  Equal.trans(Bool, U32.is_lt(4294967295, lo), Cmp.is_gt(U32.cmp(lo, 4294967295)), False{},
    Equal.trans(Bool, Cmp.is_lt(U32.cmp(4294967295, lo)), Cmp.is_lt(RawLength.reverse_cmp(U32.cmp(lo, 4294967295))), Cmp.is_gt(U32.cmp(lo, 4294967295)),
      Equal.cong(Cmp, Bool, Cmp.is_lt, U32.cmp(4294967295, lo), RawLength.reverse_cmp(U32.cmp(lo, 4294967295)), hrev),
      RawLength.lt_reverse_gt(U32.cmp(lo, 4294967295))),
    u32_cmp_not_gt_max(lo))

def encode_gt4294967295_u32_eq(+c: Cmp, +lo: U32, h: {Cmp.is_gt(c) == False{} : Bool}) ->
  {CompactSize.encode_gt4294967295(c, U64.U64{lo, 0}) == 254 <> Hash.put_u32_le(lo) : +List<U32>}:
  match c:
    case LT{}:
      Equal.cong(+List<U32>, +List<U32>, xs => 254 <> xs,
        [(lo % 256 : U32), ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
        Hash.put_u32_le(lo), compact_enc_u32_bytes_eq(lo))
    case EQ{}:
      Equal.cong(+List<U32>, +List<U32>, xs => 254 <> xs,
        [(lo % 256 : U32), ((lo / 256) % 256 : U32), ((lo / 65536) % 256 : U32), (lo / 16777216 : U32)],
        Hash.put_u32_le(lo), compact_enc_u32_bytes_eq(lo))
    case GT{}:
      absurd_false_eq_true({CompactSize.encode_gt4294967295(GT{}, U64.U64{lo, 0}) == 254 <> Hash.put_u32_le(lo) : +List<U32>}, Equal.sym(Bool, True{}, False{}, h))

def compact_encode_u32_bytes_ok_go(+c252: Cmp, +c65535: Cmp, +lo: U32,
  h252: {U32.cmp(lo, 252) == c252 : Cmp},
  +h65535: {U32.cmp(lo, 65535) == c65535 : Cmp}) ->
  {Validated.bytes_ok(CompactSize.encode_gt252(c252, U64.U64{lo, 0})) == True{} : Bool}:
  match c252:
    case LT{}:
      ByteProofs.bytes_ok_cons(lo, Nil{}, u32_le_252_lt_256_pf(lo, Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 252), LT{}, h252)), {==})
    case EQ{}:
      ByteProofs.bytes_ok_cons(lo, Nil{}, u32_le_252_lt_256_pf(lo, Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 252), EQ{}, h252)), {==})
    case GT{}:
      match c65535:
        case LT{}:
          +hstep = Equal.cong(Cmp, +List<U32>, c => CompactSize.encode_gt65535(c, U64.U64{lo, 0}), U32.cmp(lo, 65535), LT{}, h65535)
          +eb = compact_enc_u16_bytes_eq(lo)
          +eq_list = Equal.trans(+List<U32>,
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}),
            253 <> [(lo % 256 : U32), ((lo / 256) % 256 : U32)],
            [253, U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)],
            hstep, Equal.cong(+List<U32>, +List<U32>, xs => 253 <> xs, [(lo % 256 : U32), ((lo / 256) % 256 : U32)], [U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)], eb))
          Equal.trans(Bool,
            Validated.bytes_ok(CompactSize.encode_gt252(GT{}, U64.U64{lo, 0})),
            Validated.bytes_ok([253, U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)]),
            True{},
            Equal.cong(+List<U32>, Bool, xs => Validated.bytes_ok(xs), CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), [253, U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)], eq_list),
            low_two_bytes_ok(lo))
        case EQ{}:
          +hstep = Equal.cong(Cmp, +List<U32>, c => CompactSize.encode_gt65535(c, U64.U64{lo, 0}), U32.cmp(lo, 65535), EQ{}, h65535)
          +eb = compact_enc_u16_bytes_eq(lo)
          +eq_list = Equal.trans(+List<U32>,
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}),
            253 <> [(lo % 256 : U32), ((lo / 256) % 256 : U32)],
            [253, U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)],
            hstep, Equal.cong(+List<U32>, +List<U32>, xs => 253 <> xs, [(lo % 256 : U32), ((lo / 256) % 256 : U32)], [U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)], eb))
          Equal.trans(Bool,
            Validated.bytes_ok(CompactSize.encode_gt252(GT{}, U64.U64{lo, 0})),
            Validated.bytes_ok([253, U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)]),
            True{},
            Equal.cong(+List<U32>, Bool, xs => Validated.bytes_ok(xs), CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), [253, U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255)], eq_list),
            low_two_bytes_ok(lo))
        case GT{}:
          +hstep = Equal.cong(Cmp, +List<U32>, c => CompactSize.encode_gt65535(c, U64.U64{lo, 0}), U32.cmp(lo, 65535), GT{}, h65535)
          +eq_list = Equal.trans(+List<U32>,
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}),
            CompactSize.encode_gt4294967295(U32.cmp(lo, 4294967295), U64.U64{lo, 0}),
            254 <> Hash.put_u32_le(lo),
            hstep, encode_gt4294967295_u32_eq(U32.cmp(lo, 4294967295), lo, u32_cmp_not_gt_max(lo)))
          Equal.trans(Bool,
            Validated.bytes_ok(CompactSize.encode_gt252(GT{}, U64.U64{lo, 0})),
            Validated.bytes_ok(254 <> Hash.put_u32_le(lo)),
            True{},
            Equal.cong(+List<U32>, Bool, xs => Validated.bytes_ok(xs), CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), 254 <> Hash.put_u32_le(lo), eq_list),
            put_u32_le_bytes_ok_pf(lo))

def compact_encode_u32_bytes_ok_pf(+lo: U32) ->
  {Validated.bytes_ok(CompactSize.encode(U64.U64{lo, 0})) == True{} : Bool}:
  compact_encode_u32_bytes_ok_go(U32.cmp(lo, 252), U32.cmp(lo, 65535), lo, {==}, {==})

def compact_decode_253_rest(+b0: U32, +b1: U32, +rest: +List<U32>,
  +hok: {Validated.bytes_ok([b0, b1]) == True{} : Bool}) ->
  {CompactSize.decode(Cursor.Cursor{253 <> b0 <> b1 <> rest})
    == CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{rest})
    : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match rest:
    case Nil{}:
      +hsym = Equal.sym(Bool, Validated.bytes_ok([b0, b1]), True{}, hok)
      %hsym : {CompactSize.read16_go(CompactSize.read_rest_exact_go(Cursor.read_exact_emit_checked(_, [b0, b1], Nil{}))) == CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{Nil{}}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      %hsym : {CompactSize.decode_u16_checked(_, [b0, b1], Cursor.Cursor{Nil{}}) == CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{Nil{}}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      {==}
    case h <> t:
      +hsym = Equal.sym(Bool, Validated.bytes_ok([b0, b1]), True{}, hok)
      %hsym : {CompactSize.read16_go(CompactSize.read_rest_exact_go(Cursor.read_exact_emit_checked(_, [b0, b1], h <> t))) == CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{h <> t}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      %hsym : {CompactSize.decode_u16_checked(_, [b0, b1], Cursor.Cursor{h <> t}) == CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{h <> t}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      {==}

def compact_decode_254_rest(+b0: U32, +b1: U32, +b2: U32, +b3: U32, +rest: +List<U32>,
  +hok: {Validated.bytes_ok([b0, b1, b2, b3]) == True{} : Bool}) ->
  {CompactSize.decode(Cursor.Cursor{254 <> b0 <> b1 <> b2 <> b3 <> rest})
    == CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{rest})
    : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match rest:
    case Nil{}:
      +hsym = Equal.sym(Bool, Validated.bytes_ok([b0, b1, b2, b3]), True{}, hok)
      %hsym : {CompactSize.read32_go(CompactSize.read_rest_exact_go(Cursor.read_exact_emit_checked(_, [b0, b1, b2, b3], Nil{}))) == CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{Nil{}}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      %hsym : {CompactSize.read32_compose_checked(_, [b0, b1, b2, b3], Cursor.Cursor{Nil{}}) == CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{Nil{}}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      {==}
    case h <> t:
      +hsym = Equal.sym(Bool, Validated.bytes_ok([b0, b1, b2, b3]), True{}, hok)
      %hsym : {CompactSize.read32_go(CompactSize.read_rest_exact_go(Cursor.read_exact_emit_checked(_, [b0, b1, b2, b3], h <> t))) == CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{h <> t}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      %hsym : {CompactSize.read32_compose_checked(_, [b0, b1, b2, b3], Cursor.Cursor{h <> t}) == CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{h <> t}) : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}
      {==}

def compact_roundtrip_u32_go(+c252: Cmp, +c65535: Cmp, +lo: U32, +rest: +List<U32>,
  h252: {U32.cmp(lo, 252) == c252 : Cmp},
  +h65535: {U32.cmp(lo, 65535) == c65535 : Cmp}) ->
  {CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode_gt252(c252, U64.U64{lo, 0}), rest)})
    == Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}}
    : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  match c252:
    case LT{}:
      +h253 = u32_le_252_lt_253_pf(lo, Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 252), LT{}, h252))
      Equal.cong(Cmp, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
        c => CompactSize.decode_small(c, lo, Cursor.Cursor{rest}), U32.cmp(lo, 253), LT{}, h253)
    case EQ{}:
      +h253 = u32_le_252_lt_253_pf(lo, Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 252), EQ{}, h252))
      Equal.cong(Cmp, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
        c => CompactSize.decode_small(c, lo, Cursor.Cursor{rest}), U32.cmp(lo, 253), LT{}, h253)
    case GT{}:
      match c65535:
        case LT{}:
          +hstep = Equal.cong(Cmp, +List<U32>, c => CompactSize.encode_gt65535(c, U64.U64{lo, 0}), U32.cmp(lo, 65535), LT{}, h65535)
          +b0 = U32.and(lo, 255)
          +b1 = U32.and(U32.shrn(lo, 8n), 255)
          +eq_list = Equal.trans(+List<U32>,
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}),
            253 <> [(lo % 256 : U32), ((lo / 256) % 256 : U32)],
            [253, b0, b1],
            hstep, Equal.cong(+List<U32>, +List<U32>, xs => 253 <> xs, [(lo % 256 : U32), ((lo / 256) % 256 : U32)], [b0, b1], compact_enc_u16_bytes_eq(lo)))
          +e1 = Equal.cong(+List<U32>, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            xs => CompactSize.decode(Cursor.Cursor{List.append(&2, U32, xs, rest)}),
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), [253, b0, b1], eq_list)
          +hok = low_two_bytes_ok(lo)
          +e2 = compact_decode_253_rest(b0, b1, rest, hok)
          +er = reassemble_le2_pf(lo, Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 65535), LT{}, h65535))
          +e3 = Equal.cong(U32, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            v => CompactSize.decode_u16_canon(U32.cmp(v, 253), v, Cursor.Cursor{rest}),
            (b0 + b1 * 256 : U32), lo, er)
          +e4 = decode_u16_canon_not_lt(U32.cmp(lo, 253), lo, Cursor.Cursor{rest}, u32_gt_252_not_lt_253_pf(lo, h252))
          Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), rest)}),
            CompactSize.decode(Cursor.Cursor{253 <> b0 <> b1 <> rest}),
            Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
            e1, Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
              CompactSize.decode(Cursor.Cursor{253 <> b0 <> b1 <> rest}),
              CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{rest}),
              Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
              e2, Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
                CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{rest}),
                CompactSize.decode_u16_canon(U32.cmp(lo, 253), lo, Cursor.Cursor{rest}),
                Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
                e3, e4)))
        case EQ{}:
          +hstep = Equal.cong(Cmp, +List<U32>, c => CompactSize.encode_gt65535(c, U64.U64{lo, 0}), U32.cmp(lo, 65535), EQ{}, h65535)
          +b0 = U32.and(lo, 255)
          +b1 = U32.and(U32.shrn(lo, 8n), 255)
          +eq_list = Equal.trans(+List<U32>,
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}),
            253 <> [(lo % 256 : U32), ((lo / 256) % 256 : U32)],
            [253, b0, b1],
            hstep, Equal.cong(+List<U32>, +List<U32>, xs => 253 <> xs, [(lo % 256 : U32), ((lo / 256) % 256 : U32)], [b0, b1], compact_enc_u16_bytes_eq(lo)))
          +e1 = Equal.cong(+List<U32>, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            xs => CompactSize.decode(Cursor.Cursor{List.append(&2, U32, xs, rest)}),
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), [253, b0, b1], eq_list)
          +hok = low_two_bytes_ok(lo)
          +e2 = compact_decode_253_rest(b0, b1, rest, hok)
          +er = reassemble_le2_pf(lo, Equal.cong(Cmp, Bool, Cmp.is_gt, U32.cmp(lo, 65535), EQ{}, h65535))
          +e3 = Equal.cong(U32, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            v => CompactSize.decode_u16_canon(U32.cmp(v, 253), v, Cursor.Cursor{rest}),
            (b0 + b1 * 256 : U32), lo, er)
          +e4 = decode_u16_canon_not_lt(U32.cmp(lo, 253), lo, Cursor.Cursor{rest}, u32_gt_252_not_lt_253_pf(lo, h252))
          Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), rest)}),
            CompactSize.decode(Cursor.Cursor{253 <> b0 <> b1 <> rest}),
            Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
            e1, Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
              CompactSize.decode(Cursor.Cursor{253 <> b0 <> b1 <> rest}),
              CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{rest}),
              Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
              e2, Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
                CompactSize.decode_u16_canon(U32.cmp((b0 + b1 * 256 : U32), 253), (b0 + b1 * 256 : U32), Cursor.Cursor{rest}),
                CompactSize.decode_u16_canon(U32.cmp(lo, 253), lo, Cursor.Cursor{rest}),
                Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
                e3, e4)))
        case GT{}:
          +hstep = Equal.cong(Cmp, +List<U32>, c => CompactSize.encode_gt65535(c, U64.U64{lo, 0}), U32.cmp(lo, 65535), GT{}, h65535)
          +b0 = U32.and(lo, 255)
          +b1 = U32.and(U32.shrn(lo, 8n), 255)
          +b2 = U32.and(U32.shrn(lo, 16n), 255)
          +b3 = U32.and(U32.shrn(lo, 24n), 255)
          +eq_list = Equal.trans(+List<U32>,
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}),
            CompactSize.encode_gt4294967295(U32.cmp(lo, 4294967295), U64.U64{lo, 0}),
            254 <> Hash.put_u32_le(lo),
            hstep, encode_gt4294967295_u32_eq(U32.cmp(lo, 4294967295), lo, u32_cmp_not_gt_max(lo)))
          +e1 = Equal.cong(+List<U32>, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            xs => CompactSize.decode(Cursor.Cursor{List.append(&2, U32, xs, rest)}),
            CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), 254 <> Hash.put_u32_le(lo), eq_list)
          +e2 = compact_decode_254_rest(b0, b1, b2, b3, rest, put_u32_le_bytes_ok_pf(lo))
          +er = reassemble_le4_pf(lo)
          +e3 = Equal.cong(U32, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            v => CompactSize.decode_u32_canon(U64.cmp_u64(U64.U64{v, 0}, U64.U64{65535, 0}), U64.U64{v, 0}, Cursor.Cursor{rest}),
            (b0 + b1 * 256 + b2 * 65536 + b3 * 16777216 : U32), lo, er)
          +e4 = Equal.cong(Cmp, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            c => CompactSize.decode_u32_canon(c, U64.U64{lo, 0}, Cursor.Cursor{rest}),
            U32.cmp(lo, 65535), GT{}, h65535)
          Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
            CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode_gt252(GT{}, U64.U64{lo, 0}), rest)}),
            CompactSize.decode(Cursor.Cursor{254 <> b0 <> b1 <> b2 <> b3 <> rest}),
            Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
            e1, Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
              CompactSize.decode(Cursor.Cursor{254 <> b0 <> b1 <> b2 <> b3 <> rest}),
              CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{rest}),
              Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
              e2, Equal.trans(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
                CompactSize.decode_u32_canon(U64.cmp_u64(CompactSize.make_u64_lo(b0, b1, b2, b3), U64.U64{65535, 0}), CompactSize.make_u64_lo(b0, b1, b2, b3), Cursor.Cursor{rest}),
                CompactSize.decode_u32_canon(U32.cmp(lo, 65535), U64.U64{lo, 0}, Cursor.Cursor{rest}),
                Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}},
                e3, e4)))

def compact_roundtrip_u32_pf(+lo: U32, +rest: +List<U32>) ->
  {CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{lo, 0}), rest)})
    == Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{rest}}}
    : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>}:
  compact_roundtrip_u32_go(U32.cmp(lo, 252), U32.cmp(lo, 65535), lo, rest, {==}, {==})

# --------------------------------------------------------------------------
# 4. Cursor.fits, Cursor.split_take, Cursor.read_exact on prefix ++ rest
# --------------------------------------------------------------------------

def width_matches_from_len(+xs: +List<U32>, +n: U32,
  hexact: {List.length(&2, U32, xs) == U32.to_nat(n) : Nat}) ->
  {RawCursorProofs.width_matches(xs, n, U32.is_eq(n, 0)) == True{} : Bool}:
  Equal.trans(Bool,
    RawCursorProofs.width_matches(xs, n, U32.is_eq(n, 0)),
    RawPayloadSpec.has_count_go(U32, xs, n, U32.is_eq(n, 0)),
    True{},
    Equal.sym(Bool,
      RawPayloadSpec.has_count_go(U32, xs, n, U32.is_eq(n, 0)),
      RawCursorProofs.width_matches(xs, n, U32.is_eq(n, 0)),
      RawOutput.count_agrees(xs, n, U32.is_eq(n, 0))),
    RawDecoder.count_model(U32, xs, n, hexact))

def fits_zero_true(+ys: +List<U32>, +n: U32) -> {Cursor.fits_go(ys, n, True{}) == True{} : Bool}:
  match ys:
    case Nil{}: {==}
    case _ <> _: {==}

def cursor_fits_append(+xs: +List<U32>, +rest: +List<U32>, +n: U32, +z: Bool,
  hw: {RawCursorProofs.width_matches(xs, n, z) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, xs, rest), n, z) == True{} : Bool}:
  match xs z:
    case Nil{} True{}:
      fits_zero_true(rest, n)
    case Nil{} False{}:
      absurd_false_eq_true({Cursor.fits_go(rest, n, False{}) == True{} : Bool}, hw)
    case h <> t True{}:
      absurd_false_eq_true({Cursor.fits_go(h <> List.append(&2, U32, t, rest), n, True{}) == True{} : Bool}, hw)
    case h <> t False{}:
      +next = (n - 1 : U32)
      cursor_fits_append(t, rest, next, U32.is_eq(next, 0), hw)

def cursor_split_nil_true(+rest: +List<U32>, +rev: +List<U32>, +n: U32) ->
  {Cursor.split_go(rest, True{}, rev, n) == (List.append(&2, U32, Bytes.reverse(rev), Nil{}), rest) : (+List<U32> & +List<U32>)}:
  match rest:
    case Nil{}:
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), p => (p, Nil{}),
        Bytes.reverse(rev), List.append(&2, U32, Bytes.reverse(rev), Nil{}),
        Equal.sym(+List<U32>, List.append(&2, U32, Bytes.reverse(rev), Nil{}), Bytes.reverse(rev), list_append_nil_right(U32, Bytes.reverse(rev))))
    case h <> t:
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), p => (p, h <> t),
        Bytes.reverse(rev), List.append(&2, U32, Bytes.reverse(rev), Nil{}),
        Equal.sym(+List<U32>, List.append(&2, U32, Bytes.reverse(rev), Nil{}), Bytes.reverse(rev), list_append_nil_right(U32, Bytes.reverse(rev))))

def cursor_split_go_append(+xs: +List<U32>, +rest: +List<U32>, +rev: +List<U32>, +n: U32, +z: Bool,
  hw: {RawCursorProofs.width_matches(xs, n, z) == True{} : Bool}) ->
  {Cursor.split_go(List.append(&2, U32, xs, rest), z, rev, n) == (List.append(&2, U32, Bytes.reverse(rev), xs), rest) : (+List<U32> & +List<U32>)}:
  match xs z:
    case Nil{} True{}:
      cursor_split_nil_true(rest, rev, n)
    case Nil{} False{}:
      absurd_false_eq_true({Cursor.split_go(rest, False{}, rev, n) == (List.append(&2, U32, Bytes.reverse(rev), Nil{}), rest) : (+List<U32> & +List<U32>)}, hw)
    case h <> t True{}:
      absurd_false_eq_true({Cursor.split_go(h <> List.append(&2, U32, t, rest), True{}, rev, n) == (List.append(&2, U32, Bytes.reverse(rev), h <> t), rest) : (+List<U32> & +List<U32>)}, hw)
    case +h <> +t False{}:
      +next = (n - 1 : U32)
      +ih = cursor_split_go_append(t, rest, h <> rev, next, U32.is_eq(next, 0), hw)
      Equal.trans((+List<U32> & +List<U32>),
        Cursor.split_go(List.append(&2, U32, t, rest), U32.is_eq(next, 0), h <> rev, next),
        (List.append(&2, U32, Bytes.reverse(h <> rev), t), rest),
        (List.append(&2, U32, Bytes.reverse(rev), h <> t), rest),
        ih,
        Equal.cong(+List<U32>, (+List<U32> & +List<U32>), p => (p, rest),
          List.append(&2, U32, Bytes.reverse(h <> rev), t),
          List.append(&2, U32, Bytes.reverse(rev), h <> t),
          BytesProofs.reverse_extend(h, rev, t)))

def cursor_read_exact_append_pf(+limit: U32, +xs: +List<U32>, +rest: +List<U32>, +n: U32,
  hlim: {U32.is_lt(limit, n) == False{} : Bool},
  +hw: {RawCursorProofs.width_matches(xs, n, U32.is_eq(n, 0)) == True{} : Bool},
  hok: {Validated.bytes_ok(xs) == True{} : Bool}) ->
  {Cursor.read_exact(limit, n, Cursor.Cursor{List.append(&2, U32, xs, rest)})
    == Done{Cursor.CursorExact{xs, Cursor.Cursor{rest}}}
    : Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>}:
  +buf = List.append(&2, U32, xs, rest)
  +e1 = Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    tb => Cursor.read_exact_limit_go(tb, n, Cursor.Cursor{buf}),
    U32.is_lt(limit, n), False{}, hlim)
  +e2 = Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    ok => Cursor.read_exact_fits(n, buf, ok),
    Cursor.fits(buf, n), True{}, cursor_fits_append(xs, rest, n, U32.is_eq(n, 0), hw))
  +e3 = Equal.cong((+List<U32> & +List<U32>), Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    Cursor.read_exact_emit,
    Cursor.split_take(n, buf), (xs, rest), cursor_split_go_append(xs, rest, Nil{}, n, U32.is_eq(n, 0), hw))
  +e4 = Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    ok => Cursor.read_exact_emit_checked(ok, xs, rest),
    Validated.bytes_ok(xs), True{}, hok)
  Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    Cursor.read_exact(limit, n, Cursor.Cursor{buf}),
    Cursor.read_exact_fits(n, buf, Cursor.fits(buf, n)),
    Done{Cursor.CursorExact{xs, Cursor.Cursor{rest}}},
    e1, Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
      Cursor.read_exact_fits(n, buf, Cursor.fits(buf, n)),
      Cursor.read_exact_emit(Cursor.split_take(n, buf)),
      Done{Cursor.CursorExact{xs, Cursor.Cursor{rest}}},
      e2, Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
        Cursor.read_exact_emit(Cursor.split_take(n, buf)),
        Cursor.read_exact_emit_checked(Validated.bytes_ok(xs), xs, rest),
        Done{Cursor.CursorExact{xs, Cursor.Cursor{rest}}},
        e3, e4)))

def fits_prepend_one(+ys: +List<U32>, +b: U32, +n: U32, +z: Bool,
  hf: {Cursor.fits_go(ys, n, z) == True{} : Bool}) ->
  {Cursor.fits_go(b <> ys, n, z) == True{} : Bool}:
  match ys z:
    case _ True{}: {==}
    case Nil{} False{}:
      absurd_false_eq_true({Cursor.fits_go(Nil{}, (n - 1 : U32), U32.is_eq((n - 1 : U32), 0)) == True{} : Bool}, hf)
    case +y0 <> +yt False{}:
      +next = (n - 1 : U32)
      fits_prepend_one(yt, y0, next, U32.is_eq(next, 0), hf)

def fits_prepend_list(+pre: +List<U32>, +ys: +List<U32>, +n: U32, +z: Bool,
  hf: {Cursor.fits_go(ys, n, z) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, pre, ys), n, z) == True{} : Bool}:
  match pre:
    case Nil{}: hf
    case +b <> +pt:
      fits_prepend_one(List.append(&2, U32, pt, ys), b, n, z, fits_prepend_list(pt, ys, n, z, hf))

# --------------------------------------------------------------------------
# 5. Well-formedness predicates and TxBytes serialize-parse roundtrip proofs
# --------------------------------------------------------------------------

def nat_fits_u32(+n: Nat) -> Bool:
  Nat.is_eq(U32.to_nat(U32.from_nat(n)), n)

def wf_input(inp: TxBytes.TxInBytes) -> Bool:
  match inp:
    case TxBytes.TxInBytes{Prevout.Outpoint{+txid, _}, +script, _}:
      Nat.is_eq(List.length(&2, U32, txid), 32n)
        && Validated.bytes_ok(txid)
        && Validated.bytes_ok(script)
        && nat_fits_u32(List.length(&2, U32, script))

def wf_inputs(xs: +List<TxBytes.TxInBytes>) -> Bool:
  match xs:
    case Nil{}: True{}
    case h <> t: wf_input(h) && wf_inputs(t)

def wf_output(out: TxBytes.TxOutBytes) -> Bool:
  match out:
    case TxBytes.TxOutBytes{+satoshis, +script}:
      Nat.is_eq(List.length(&2, U32, satoshis), 8n)
        && Validated.bytes_ok(satoshis)
        && Validated.bytes_ok(script)
        && nat_fits_u32(List.length(&2, U32, script))

def wf_outputs(xs: +List<TxBytes.TxOutBytes>) -> Bool:
  match xs:
    case Nil{}: True{}
    case h <> t: wf_output(h) && wf_outputs(t)

def wf_tx(tx: TxBytes.TransactionBytes) -> Bool:
  match tx:
    case TxBytes.TransactionBytes{_, +inputs, +outputs, _}:
      wf_inputs(inputs)
        && wf_outputs(outputs)
        && nat_fits_u32(List.length(&2, TxBytes.TxInBytes, inputs))
        && nat_fits_u32(List.length(&2, TxBytes.TxOutBytes, outputs))

# --- Stack-safe serializer equations (bsv-6x1q) ---
# The serializer uses tail-recursive counting, double reversal and reversed
# record emission. These lemmas restate it as the recursive List.length /
# List.append form that the roundtrip proofs below reason about.

def ser_nat_add_zero_r(a: Nat) -> {Nat.add(a, 0n) == a : Nat}:
  match a:
    case 0n: {==}
    case 1n+p:
      Equal.cong(Nat, Nat, x => 1n+x, Nat.add(p, 0n), p, ser_nat_add_zero_r(p))

def ser_nat_add_succ_r(a: Nat, b: Nat) -> {Nat.add(a, 1n+b) == 1n+Nat.add(a, b) : Nat}:
  match a:
    case 0n: {==}
    case 1n+p:
      Equal.cong(Nat, Nat, x => 1n+x, Nat.add(p, 1n+b), 1n+Nat.add(p, b), ser_nat_add_succ_r(p, b))

def count_go_length(-A: Data, +xs: +List<A>, +n: Nat) ->
  {TxBytes.count.go(A, xs, n) == Nat.add(List.length(&2, A, xs), n) : Nat}:
  match xs:
    case Nil{}: {==}
    case h <> +t:
      Equal.trans(Nat,
        TxBytes.count.go(A, t, 1n+n),
        Nat.add(List.length(&2, A, t), 1n+n),
        1n+Nat.add(List.length(&2, A, t), n),
        count_go_length(A, t, 1n+n),
        ser_nat_add_succ_r(List.length(&2, A, t), n))

def count_length(-A: Data, +xs: +List<A>) -> {TxBytes.count(A, xs) == List.length(&2, A, xs) : Nat}:
  Equal.trans(Nat,
    TxBytes.count.go(A, xs, 0n),
    Nat.add(List.length(&2, A, xs), 0n),
    List.length(&2, A, xs),
    count_go_length(A, xs, 0n),
    ser_nat_add_zero_r(List.length(&2, A, xs)))

def reverse_go_twice(xs: +List<U32>, +acc: +List<U32>, +ys: +List<U32>) ->
  {List.reverse.go(&2, U32, List.reverse.go(&2, U32, xs, acc), ys)
    == List.reverse.go(&2, U32, acc, List.append(&2, U32, xs, ys)) : +List<U32>}:
  match xs:
    case Nil{}: {==}
    case h <> t: reverse_go_twice(t, h <> acc, ys)

def prepend_append(+xs: +List<U32>, +ys: +List<U32>) ->
  {TxBytes.prepend(xs, ys) == List.append(&2, U32, xs, ys) : +List<U32>}:
  reverse_go_twice(xs, Nil{}, ys)

def inputs_onto_reverse(ins: +List<TxBytes.TxInBytes>, +racc: +List<TxBytes.TxInBytes>, +s: +List<U32>) ->
  {TxBytes.serialize_inputs.onto(List.reverse.go(&2, TxBytes.TxInBytes, ins, racc), s)
    == TxBytes.serialize_inputs.onto(racc, TxBytes.serialize_inputs.onto(List.reverse.go(&2, TxBytes.TxInBytes, ins, Nil{}), s)) : +List<U32>}:
  match ins:
    case Nil{}: {==}
    case +h <> +t:
      +g = TxBytes.serialize_inputs.onto(List.reverse.go(&2, TxBytes.TxInBytes, t, Nil{}), s)
      +one = TxBytes.serialize_inputs.onto(List.reverse.go(&2, TxBytes.TxInBytes, t, [h]), s)
      Equal.trans(+List<U32>,
        TxBytes.serialize_inputs.onto(List.reverse.go(&2, TxBytes.TxInBytes, t, h <> racc), s),
        TxBytes.serialize_inputs.onto(racc, TxBytes.prepend(TxBytes.serialize_input(h), g)),
        TxBytes.serialize_inputs.onto(racc, one),
        inputs_onto_reverse(t, h <> racc, s),
        Equal.cong(+List<U32>, +List<U32>, z => TxBytes.serialize_inputs.onto(racc, z),
          TxBytes.prepend(TxBytes.serialize_input(h), g), one,
          Equal.sym(+List<U32>, one, TxBytes.prepend(TxBytes.serialize_input(h), g), inputs_onto_reverse(t, [h], s))))

def outputs_onto_reverse(outs: +List<TxBytes.TxOutBytes>, +racc: +List<TxBytes.TxOutBytes>, +s: +List<U32>) ->
  {TxBytes.serialize_outputs.onto(List.reverse.go(&2, TxBytes.TxOutBytes, outs, racc), s)
    == TxBytes.serialize_outputs.onto(racc, TxBytes.serialize_outputs.onto(List.reverse.go(&2, TxBytes.TxOutBytes, outs, Nil{}), s)) : +List<U32>}:
  match outs:
    case Nil{}: {==}
    case +h <> +t:
      +g = TxBytes.serialize_outputs.onto(List.reverse.go(&2, TxBytes.TxOutBytes, t, Nil{}), s)
      +one = TxBytes.serialize_outputs.onto(List.reverse.go(&2, TxBytes.TxOutBytes, t, [h]), s)
      Equal.trans(+List<U32>,
        TxBytes.serialize_outputs.onto(List.reverse.go(&2, TxBytes.TxOutBytes, t, h <> racc), s),
        TxBytes.serialize_outputs.onto(racc, TxBytes.prepend(TxBytes.serialize_output(h), g)),
        TxBytes.serialize_outputs.onto(racc, one),
        outputs_onto_reverse(t, h <> racc, s),
        Equal.cong(+List<U32>, +List<U32>, z => TxBytes.serialize_outputs.onto(racc, z),
          TxBytes.prepend(TxBytes.serialize_output(h), g), one,
          Equal.sym(+List<U32>, one, TxBytes.prepend(TxBytes.serialize_output(h), g), outputs_onto_reverse(t, [h], s))))

# serialize_inputs.go / serialize_outputs.go satisfy the recursive record equation.
def serialize_inputs_cons(+h: TxBytes.TxInBytes, +t: +List<TxBytes.TxInBytes>) ->
  {TxBytes.serialize_inputs.go(h <> t)
    == List.append(&2, U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)) : +List<U32>}:
  Equal.trans(+List<U32>,
    TxBytes.serialize_inputs.onto(List.reverse.go(&2, TxBytes.TxInBytes, t, [h]), Nil{}),
    TxBytes.prepend(TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)),
    List.append(&2, U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)),
    inputs_onto_reverse(t, [h], Nil{}),
    prepend_append(TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)))

def serialize_outputs_cons(+h: TxBytes.TxOutBytes, +t: +List<TxBytes.TxOutBytes>) ->
  {TxBytes.serialize_outputs.go(h <> t)
    == List.append(&2, U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)) : +List<U32>}:
  Equal.trans(+List<U32>,
    TxBytes.serialize_outputs.onto(List.reverse.go(&2, TxBytes.TxOutBytes, t, [h]), Nil{}),
    TxBytes.prepend(TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)),
    List.append(&2, U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)),
    outputs_onto_reverse(t, [h], Nil{}),
    prepend_append(TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)))

# One input record is txid | vout | CompactSize(script length) | script | sequence.
def serialize_input_unfold(+txid: +List<U32>, +vout: U32, +script: +List<U32>, +seq: U32) ->
  {TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq})
    == List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))))
    : +List<U32>}:
  +vout_bytes = Hash.put_u32_le(vout)
  +sequence_bytes = Hash.put_u32_le(seq)
  +count = TxBytes.count(U32, script)
  +length = List.length(&2, U32, script)
  +count_bytes = CompactSize.encode(U64.U64{U32.from_nat(count), 0})
  +length_bytes = CompactSize.encode(U64.U64{U32.from_nat(length), 0})
  +script_sequence = List.append(&2, U32, script, sequence_bytes)
  +encoded = List.append(&2, U32, vout_bytes, List.append(&2, U32, count_bytes, TxBytes.prepend(script, sequence_bytes)))
  +appended = List.append(&2, U32, txid, encoded)
  +script_appended = List.append(&2, U32, txid, List.append(&2, U32, vout_bytes, List.append(&2, U32, count_bytes, script_sequence)))
  +wire = List.append(&2, U32, txid, List.append(&2, U32, vout_bytes, List.append(&2, U32, length_bytes, script_sequence)))
  Equal.trans(+List<U32>, TxBytes.prepend(txid, encoded), appended, wire, prepend_append(txid, encoded),
    Equal.trans(+List<U32>, appended, script_appended, wire,
      Equal.cong(+List<U32>, +List<U32>,
        tail => List.append(&2, U32, txid, List.append(&2, U32, vout_bytes, List.append(&2, U32, count_bytes, tail))),
        TxBytes.prepend(script, sequence_bytes), script_sequence, prepend_append(script, sequence_bytes)),
      Equal.cong(Nat, +List<U32>,
        n => List.append(&2, U32, txid, List.append(&2, U32, vout_bytes, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(n), 0}), script_sequence))),
        count, length, count_length(U32, script))))

# One output record is satoshis | CompactSize(script length) | script.
def serialize_output_unfold(+sat: +List<U32>, +script: +List<U32>) ->
  {TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script})
    == List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script))
    : +List<U32>}:
  +encoded = List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(TxBytes.count(U32, script)), 0}), script)
  +wire = List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script))
  Equal.trans(+List<U32>, TxBytes.prepend(sat, encoded), List.append(&2, U32, sat, encoded), wire,
    prepend_append(sat, encoded),
    Equal.cong(Nat, +List<U32>,
      n => List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(n), 0}), script)),
      TxBytes.count(U32, script), List.length(&2, U32, script), count_length(U32, script)))

def serialize_inputs_cons_wire(+txid: +List<U32>, +vout: U32, +script: +List<U32>, +seq: U32, +t: +List<TxBytes.TxInBytes>) ->
  {TxBytes.serialize_inputs.go(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq} <> t)
    == List.append(&2, U32, List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))))), TxBytes.serialize_inputs.go(t))
    : +List<U32>}:
  +inp : TxBytes.TxInBytes = TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}
  +wire = List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))))
  Equal.trans(+List<U32>,
    TxBytes.serialize_inputs.go(inp <> t),
    List.append(&2, U32, TxBytes.serialize_input(inp), TxBytes.serialize_inputs.go(t)),
    List.append(&2, U32, wire, TxBytes.serialize_inputs.go(t)),
    serialize_inputs_cons(inp, t),
    Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, TxBytes.serialize_inputs.go(t)),
      TxBytes.serialize_input(inp), wire, serialize_input_unfold(txid, vout, script, seq)))

def serialize_outputs_cons_wire(+sat: +List<U32>, +script: +List<U32>, +t: +List<TxBytes.TxOutBytes>) ->
  {TxBytes.serialize_outputs.go(TxBytes.TxOutBytes{sat, script} <> t)
    == List.append(&2, U32, List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script)), TxBytes.serialize_outputs.go(t))
    : +List<U32>}:
  +out : TxBytes.TxOutBytes = TxBytes.TxOutBytes{sat, script}
  +wire = List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script))
  Equal.trans(+List<U32>,
    TxBytes.serialize_outputs.go(out <> t),
    List.append(&2, U32, TxBytes.serialize_output(out), TxBytes.serialize_outputs.go(t)),
    List.append(&2, U32, wire, TxBytes.serialize_outputs.go(t)),
    serialize_outputs_cons(out, t),
    Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, TxBytes.serialize_outputs.go(t)),
      TxBytes.serialize_output(out), wire, serialize_output_unfold(sat, script)))

# A transaction is version | CompactSize(n_in) | inputs | CompactSize(n_out) | outputs | locktime.
def serialize_unfold(+ver: U32, +ins: +List<TxBytes.TxInBytes>, +outs: +List<TxBytes.TxOutBytes>, +lock: U32) ->
  {TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock})
    == List.append(&2, U32, Hash.put_u32_le(ver),
         List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0}),
           List.append(&2, U32, TxBytes.serialize_inputs.go(ins),
             List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
               List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock))))))
    : +List<U32>}:
  +pv = Hash.put_u32_le(ver)
  +pl = Hash.put_u32_le(lock)
  +si = TxBytes.serialize_inputs.go(ins)
  +so = TxBytes.serialize_outputs.go(outs)
  +ni = TxBytes.count(TxBytes.TxInBytes, ins)
  +no = TxBytes.count(TxBytes.TxOutBytes, outs)
  +li = List.length(&2, TxBytes.TxInBytes, ins)
  +lo = List.length(&2, TxBytes.TxOutBytes, outs)
  +a0 = List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), TxBytes.prepend(si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(no), 0}), TxBytes.prepend(so, pl)))))
  +a1 = List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), TxBytes.prepend(si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(no), 0}), List.append(&2, U32, so, pl)))))
  +a2 = List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), List.append(&2, U32, si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(no), 0}), List.append(&2, U32, so, pl)))))
  +a3 = List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), List.append(&2, U32, si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(lo), 0}), List.append(&2, U32, so, pl)))))
  +a4 = List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(li), 0}), List.append(&2, U32, si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(lo), 0}), List.append(&2, U32, so, pl)))))
  +y = List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(no), 0}), List.append(&2, U32, so, pl))
  +e1 = Equal.cong(+List<U32>, +List<U32>,
    z => List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), TxBytes.prepend(si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(no), 0}), z)))),
    TxBytes.prepend(so, pl), List.append(&2, U32, so, pl), prepend_append(so, pl))
  +e2 = Equal.cong(+List<U32>, +List<U32>,
    z => List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), z)),
    TxBytes.prepend(si, y), List.append(&2, U32, si, y), prepend_append(si, y))
  +e3 = Equal.cong(Nat, +List<U32>,
    k => List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(ni), 0}), List.append(&2, U32, si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(k), 0}), List.append(&2, U32, so, pl))))),
    no, lo, count_length(TxBytes.TxOutBytes, outs))
  +e4 = Equal.cong(Nat, +List<U32>,
    k => List.append(&2, U32, pv, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(k), 0}), List.append(&2, U32, si, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(lo), 0}), List.append(&2, U32, so, pl))))),
    ni, li, count_length(TxBytes.TxInBytes, ins))
  Equal.trans(+List<U32>, a0, a1, a4, e1,
    Equal.trans(+List<U32>, a1, a2, a4, e2,
      Equal.trans(+List<U32>, a2, a3, a4, e3, e4)))

def read_script_serialize_pf(+script: +List<U32>, +rest: +List<U32>,
  hok: {Validated.bytes_ok(script) == True{} : Bool},
  hfit: {nat_fits_u32(List.length(&2, U32, script)) == True{} : Bool}) ->
  {TxBytes.read_script(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, rest))})
    == Done{Cursor.CursorExact{script, Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, Cursor.CursorExact>}:
  +n = U32.from_nat(List.length(&2, U32, script))
  +after = List.append(&2, U32, script, rest)
  +e1 = Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TxBytes.TxWireError, Cursor.CursorExact>,
    TxBytes.read_script.go,
    CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{n, 0}), after)}),
    Done{CompactSize.CompactOut{U64.U64{n, 0}, Cursor.Cursor{after}}},
    compact_roundtrip_u32_pf(n, after))
  +hexact = Equal.sym(Nat, U32.to_nat(n), List.length(&2, U32, script), nat_is_eq_sound(U32.to_nat(n), List.length(&2, U32, script), hfit))
  +hw = width_matches_from_len(script, n, hexact)
  +e2 = Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, Result<&2, &2, TxBytes.TxWireError, Cursor.CursorExact>,
    TxBytes.read_script.exact.go,
    Cursor.read_exact(4294967295, n, Cursor.Cursor{after}),
    Done{Cursor.CursorExact{script, Cursor.Cursor{rest}}},
    cursor_read_exact_append_pf(4294967295, script, rest, n, u32_not_lt_max(n), hw, hok))
  Equal.trans(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorExact>,
    TxBytes.read_script(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{n, 0}), after)}),
    TxBytes.read_script.exact.go(Cursor.read_exact(4294967295, n, Cursor.Cursor{after})),
    Done{Cursor.CursorExact{script, Cursor.Cursor{rest}}},
    e1, e2)

def parse_input_serialize_pf(+inp: TxBytes.TxInBytes, +rest: +List<U32>,
  +hwf: {wf_input(inp) == True{} : Bool}) ->
  {TxBytes.parse_input(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_input(inp), rest)})
    == Done{TxBytes.TxInOut{inp, Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>}:
  match inp:
    case TxBytes.TxInBytes{Prevout.Outpoint{+txid, +vout}, +script, +seq}:
      +p1 = Nat.is_eq(List.length(&2, U32, txid), 32n)
      +p2 = Validated.bytes_ok(txid)
      +p3 = Validated.bytes_ok(script)
      +p4 = nat_fits_u32(List.length(&2, U32, script))
      +h123 = and_left(p1 && p2 && p3, p4, hwf)
      +h4 = and_right(p1 && p2 && p3, p4, hwf)
      +h12 = and_left(p1 && p2, p3, h123)
      +h3 = and_right(p1 && p2, p3, h123)
      +h1 = and_left(p1, p2, h12)
      +h2 = and_right(p1, p2, h12)
      +s_seq = List.append(&2, U32, Hash.put_u32_le(seq), rest)
      +s_scr_body = List.append(&2, U32, script, s_seq)
      +s_scr = List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), s_scr_body)
      +s_vout = List.append(&2, U32, Hash.put_u32_le(vout), s_scr)
      +s_all = List.append(&2, U32, txid, s_vout)
      +wire = List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))))
      +e_wire = Equal.trans(+List<U32>,
        List.append(&2, U32, wire, rest),
        List.append(&2, U32, txid, List.append(&2, U32, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))), rest)),
        s_all,
        list_append_assoc(U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))), rest),
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, txid, z),
          List.append(&2, U32, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))), rest),
          s_vout,
          Equal.trans(+List<U32>,
            List.append(&2, U32, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))), rest),
            List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))), rest)),
            s_vout,
            list_append_assoc(U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))), rest),
            Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, Hash.put_u32_le(vout), z),
              List.append(&2, U32, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))), rest),
              s_scr,
              Equal.trans(+List<U32>,
                List.append(&2, U32, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))), rest),
                List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, List.append(&2, U32, script, Hash.put_u32_le(seq)), rest)),
                s_scr,
                list_append_assoc(U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)), rest),
                Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), z),
                  List.append(&2, U32, List.append(&2, U32, script, Hash.put_u32_le(seq)), rest),
                  s_scr_body,
                  list_append_assoc(U32, script, Hash.put_u32_le(seq), rest)))))))
      +e_assoc = Equal.trans(+List<U32>,
        List.append(&2, U32, TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}), rest),
        List.append(&2, U32, wire, rest),
        s_all,
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, rest),
          TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}), wire,
          serialize_input_unfold(txid, vout, script, seq)),
        e_wire)
      +e0 = Equal.cong(+List<U32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        buf => TxBytes.parse_input(Cursor.Cursor{buf}),
        List.append(&2, U32, TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}), rest),
        s_all, e_assoc)
      +hw32 = width_matches_from_len(txid, 32, nat_is_eq_sound(List.length(&2, U32, txid), 32n, h1))
      +etxid = Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        r => TxBytes.parse_input.txid_go(TxBytes.read_txid_exact.go(r)),
        Cursor.read_exact(32, 32, Cursor.Cursor{s_all}),
        Done{Cursor.CursorExact{txid, Cursor.Cursor{s_vout}}},
        cursor_read_exact_append_pf(32, txid, s_vout, 32, {==}, hw32, h2))
      +evout = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        r => TxBytes.parse_input.vout(txid, r),
        TxBytes.read_fixed_u32(Cursor.Cursor{s_vout}),
        Done{Cursor.CursorU32{vout, Cursor.Cursor{s_scr}}},
        read_fixed_u32_put_pf(vout, s_scr))
      +escr = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorExact>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        r => TxBytes.parse_input.script(txid, vout, r),
        TxBytes.read_script(Cursor.Cursor{s_scr}),
        Done{Cursor.CursorExact{script, Cursor.Cursor{s_seq}}},
        read_script_serialize_pf(script, s_seq, h3, h4))
      +eseq = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        r => TxBytes.parse_input.seq(txid, vout, script, r),
        TxBytes.read_fixed_u32(Cursor.Cursor{s_seq}),
        Done{Cursor.CursorU32{seq, Cursor.Cursor{rest}}},
        read_fixed_u32_put_pf(seq, rest))
      Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        TxBytes.parse_input(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}), rest)}),
        TxBytes.parse_input(Cursor.Cursor{s_all}),
        Done{TxBytes.TxInOut{TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}, Cursor.Cursor{rest}}},
        e0, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
          TxBytes.parse_input(Cursor.Cursor{s_all}),
          TxBytes.parse_input.vout(txid, TxBytes.read_fixed_u32(Cursor.Cursor{s_vout})),
          Done{TxBytes.TxInOut{TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}, Cursor.Cursor{rest}}},
          etxid, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
            TxBytes.parse_input.vout(txid, TxBytes.read_fixed_u32(Cursor.Cursor{s_vout})),
            TxBytes.parse_input.script(txid, vout, TxBytes.read_script(Cursor.Cursor{s_scr})),
            Done{TxBytes.TxInOut{TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}, Cursor.Cursor{rest}}},
            evout, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
              TxBytes.parse_input.script(txid, vout, TxBytes.read_script(Cursor.Cursor{s_scr})),
              TxBytes.parse_input.seq(txid, vout, script, TxBytes.read_fixed_u32(Cursor.Cursor{s_seq})),
              Done{TxBytes.TxInOut{TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}, Cursor.Cursor{rest}}},
              escr, eseq))))

def parse_output_serialize_pf(+out: TxBytes.TxOutBytes, +rest: +List<U32>,
  +hwf: {wf_output(out) == True{} : Bool}) ->
  {TxBytes.parse_output(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_output(out), rest)})
    == Done{TxBytes.TxOutOut{out, Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>}:
  match out:
    case TxBytes.TxOutBytes{+sat, +script}:
      +p1 = Nat.is_eq(List.length(&2, U32, sat), 8n)
      +p2 = Validated.bytes_ok(sat)
      +p3 = Validated.bytes_ok(script)
      +p4 = nat_fits_u32(List.length(&2, U32, script))
      +h123 = and_left(p1 && p2 && p3, p4, hwf)
      +h4 = and_right(p1 && p2 && p3, p4, hwf)
      +h12 = and_left(p1 && p2, p3, h123)
      +h3 = and_right(p1 && p2, p3, h123)
      +h1 = and_left(p1, p2, h12)
      +h2 = and_right(p1, p2, h12)
      +s_scr_body = List.append(&2, U32, script, rest)
      +s_scr = List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), s_scr_body)
      +s_all = List.append(&2, U32, sat, s_scr)
      +wire = List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script))
      +e_wire = Equal.trans(+List<U32>,
        List.append(&2, U32, wire, rest),
        List.append(&2, U32, sat, List.append(&2, U32, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script), rest)),
        s_all,
        list_append_assoc(U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script), rest),
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, sat, z),
          List.append(&2, U32, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script), rest),
          s_scr,
          list_append_assoc(U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script, rest)))
      +e_assoc = Equal.trans(+List<U32>,
        List.append(&2, U32, TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script}), rest),
        List.append(&2, U32, wire, rest),
        s_all,
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, rest),
          TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script}), wire,
          serialize_output_unfold(sat, script)),
        e_wire)
      +e0 = Equal.cong(+List<U32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>,
        buf => TxBytes.parse_output(Cursor.Cursor{buf}),
        List.append(&2, U32, TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script}), rest),
        s_all, e_assoc)
      +hw8 = width_matches_from_len(sat, 8, nat_is_eq_sound(List.length(&2, U32, sat), 8n, h1))
      +esat = Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>,
        r => TxBytes.parse_output.sat_go(TxBytes.read_fixed_exact8.go(r)),
        Cursor.read_exact(8, 8, Cursor.Cursor{s_all}),
        Done{Cursor.CursorExact{sat, Cursor.Cursor{s_scr}}},
        cursor_read_exact_append_pf(8, sat, s_scr, 8, {==}, hw8, h2))
      +escr = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorExact>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>,
        r => TxBytes.parse_output.done(sat, r),
        TxBytes.read_script(Cursor.Cursor{s_scr}),
        Done{Cursor.CursorExact{script, Cursor.Cursor{rest}}},
        read_script_serialize_pf(script, rest, h3, h4))
      Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>,
        TxBytes.parse_output(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script}), rest)}),
        TxBytes.parse_output(Cursor.Cursor{s_all}),
        Done{TxBytes.TxOutOut{TxBytes.TxOutBytes{sat, script}, Cursor.Cursor{rest}}},
        e0, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>,
          TxBytes.parse_output(Cursor.Cursor{s_all}),
          TxBytes.parse_output.done(sat, TxBytes.read_script(Cursor.Cursor{s_scr})),
          Done{TxBytes.TxOutOut{TxBytes.TxOutBytes{sat, script}, Cursor.Cursor{rest}}},
          esat, escr))

def parse_inputs_go_serialize_pf(+ins: +List<TxBytes.TxInBytes>, +rest: +List<U32>, +acc: +List<TxBytes.TxInBytes>,
  +hwf: {wf_inputs(ins) == True{} : Bool}) ->
  {TxBytes.parse_inputs.go(List.length(&2, TxBytes.TxInBytes, ins),
      Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_inputs.go(ins), rest)},
      acc,
      TxBytes.parse_inputs.step_of(TxBytes.parse_input(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_inputs.go(ins), rest)})))
    == Done{TxBytes.InputsOut{List.reverse.go(&2, TxBytes.TxInBytes, acc, ins), Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.InputsOut>}:
  match ins:
    case Nil{}: {==}
    case +h <> +t:
      +hwf_h = and_left(wf_input(h), wf_inputs(t), hwf)
      +hwf_t = and_right(wf_input(h), wf_inputs(t), hwf)
      +tail_buf = List.append(&2, U32, TxBytes.serialize_inputs.go(t), rest)
      +full_buf = List.append(&2, U32, TxBytes.serialize_inputs.go(h <> t), rest)
      +split_buf = List.append(&2, U32, TxBytes.serialize_input(h), tail_buf)
      +e_assoc = Equal.trans(+List<U32>, full_buf,
        List.append(&2, U32, List.append(&2, U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)), rest),
        split_buf,
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, rest),
          TxBytes.serialize_inputs.go(h <> t), List.append(&2, U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)),
          serialize_inputs_cons(h, t)),
        list_append_assoc(U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t), rest))
      +eparse = Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>,
        TxBytes.parse_input(Cursor.Cursor{full_buf}),
        TxBytes.parse_input(Cursor.Cursor{split_buf}),
        Done{TxBytes.TxInOut{h, Cursor.Cursor{tail_buf}}},
        Equal.cong(+List<U32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>, buf => TxBytes.parse_input(Cursor.Cursor{buf}), full_buf, split_buf, e_assoc),
        parse_input_serialize_pf(h, tail_buf, hwf_h))
      +e_step = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxInOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.InputsOut>,
        r => TxBytes.parse_inputs.go(1n+List.length(&2, TxBytes.TxInBytes, t), Cursor.Cursor{full_buf}, acc, TxBytes.parse_inputs.step_of(r)),
        TxBytes.parse_input(Cursor.Cursor{full_buf}),
        Done{TxBytes.TxInOut{h, Cursor.Cursor{tail_buf}}},
        eparse)
      Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.InputsOut>,
        TxBytes.parse_inputs.go(1n+List.length(&2, TxBytes.TxInBytes, t), Cursor.Cursor{full_buf}, acc, TxBytes.parse_inputs.step_of(TxBytes.parse_input(Cursor.Cursor{full_buf}))),
        TxBytes.parse_inputs.go(List.length(&2, TxBytes.TxInBytes, t), Cursor.Cursor{tail_buf}, h <> acc, TxBytes.parse_inputs.step_of(TxBytes.parse_input(Cursor.Cursor{tail_buf}))),
        Done{TxBytes.InputsOut{List.reverse.go(&2, TxBytes.TxInBytes, acc, h <> t), Cursor.Cursor{rest}}},
        e_step,
        parse_inputs_go_serialize_pf(t, rest, h <> acc, hwf_t))

def parse_inputs_serialize_pf(+ins: +List<TxBytes.TxInBytes>, +rest: +List<U32>,
  +hwf: {wf_inputs(ins) == True{} : Bool}) ->
  {TxBytes.parse_inputs(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_inputs.go(ins), rest)}, List.length(&2, TxBytes.TxInBytes, ins))
    == Done{TxBytes.InputsOut{ins, Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.InputsOut>}:
  parse_inputs_go_serialize_pf(ins, rest, Nil{}, hwf)

def parse_outputs_go_serialize_pf(+outs: +List<TxBytes.TxOutBytes>, +rest: +List<U32>, +acc: +List<TxBytes.TxOutBytes>,
  +hwf: {wf_outputs(outs) == True{} : Bool}) ->
  {TxBytes.parse_outputs.go(List.length(&2, TxBytes.TxOutBytes, outs),
      Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_outputs.go(outs), rest)},
      acc,
      TxBytes.parse_outputs.step_of(TxBytes.parse_output(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_outputs.go(outs), rest)})))
    == Done{TxBytes.OutputsOut{List.reverse.go(&2, TxBytes.TxOutBytes, acc, outs), Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.OutputsOut>}:
  match outs:
    case Nil{}: {==}
    case +h <> +t:
      +hwf_h = and_left(wf_output(h), wf_outputs(t), hwf)
      +hwf_t = and_right(wf_output(h), wf_outputs(t), hwf)
      +tail_buf = List.append(&2, U32, TxBytes.serialize_outputs.go(t), rest)
      +full_buf = List.append(&2, U32, TxBytes.serialize_outputs.go(h <> t), rest)
      +split_buf = List.append(&2, U32, TxBytes.serialize_output(h), tail_buf)
      +e_assoc = Equal.trans(+List<U32>, full_buf,
        List.append(&2, U32, List.append(&2, U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)), rest),
        split_buf,
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, rest),
          TxBytes.serialize_outputs.go(h <> t), List.append(&2, U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)),
          serialize_outputs_cons(h, t)),
        list_append_assoc(U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t), rest))
      +eparse = Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>,
        TxBytes.parse_output(Cursor.Cursor{full_buf}),
        TxBytes.parse_output(Cursor.Cursor{split_buf}),
        Done{TxBytes.TxOutOut{h, Cursor.Cursor{tail_buf}}},
        Equal.cong(+List<U32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>, buf => TxBytes.parse_output(Cursor.Cursor{buf}), full_buf, split_buf, e_assoc),
        parse_output_serialize_pf(h, tail_buf, hwf_h))
      +e_step = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.TxOutOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.OutputsOut>,
        r => TxBytes.parse_outputs.go(1n+List.length(&2, TxBytes.TxOutBytes, t), Cursor.Cursor{full_buf}, acc, TxBytes.parse_outputs.step_of(r)),
        TxBytes.parse_output(Cursor.Cursor{full_buf}),
        Done{TxBytes.TxOutOut{h, Cursor.Cursor{tail_buf}}},
        eparse)
      Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.OutputsOut>,
        TxBytes.parse_outputs.go(1n+List.length(&2, TxBytes.TxOutBytes, t), Cursor.Cursor{full_buf}, acc, TxBytes.parse_outputs.step_of(TxBytes.parse_output(Cursor.Cursor{full_buf}))),
        TxBytes.parse_outputs.go(List.length(&2, TxBytes.TxOutBytes, t), Cursor.Cursor{tail_buf}, h <> acc, TxBytes.parse_outputs.step_of(TxBytes.parse_output(Cursor.Cursor{tail_buf}))),
        Done{TxBytes.OutputsOut{List.reverse.go(&2, TxBytes.TxOutBytes, acc, h <> t), Cursor.Cursor{rest}}},
        e_step,
        parse_outputs_go_serialize_pf(t, rest, h <> acc, hwf_t))

def parse_outputs_serialize_pf(+outs: +List<TxBytes.TxOutBytes>, +rest: +List<U32>,
  +hwf: {wf_outputs(outs) == True{} : Bool}) ->
  {TxBytes.parse_outputs(Cursor.Cursor{List.append(&2, U32, TxBytes.serialize_outputs.go(outs), rest)}, List.length(&2, TxBytes.TxOutBytes, outs))
    == Done{TxBytes.OutputsOut{outs, Cursor.Cursor{rest}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.OutputsOut>}:
  parse_outputs_go_serialize_pf(outs, rest, Nil{}, hwf)

def fits_input_txid_step(+txid: +List<U32>, +vout: U32, +script: +List<U32>, +seq: U32, +t: +List<TxBytes.TxInBytes>, +tail: +List<U32>, +n: U32,
  h1: {Nat.is_eq(List.length(&2, U32, txid), 32n) == True{} : Bool},
  ih: {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_inputs.go(t), tail), (n - 1 : U32), U32.is_eq((n - 1 : U32), 0)) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))))), TxBytes.serialize_inputs.go(t)), tail), n, False{}) == True{} : Bool}:
  match txid:
    case Nil{}:
      absurd_false_eq_true({Cursor.fits_go(List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Nil{}, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))))), TxBytes.serialize_inputs.go(t)), tail), n, False{}) == True{} : Bool}, h1)
    case +b0 <> +tx_rest:
      +next = (n - 1 : U32)
      +rest_inp = List.append(&2, U32, tx_rest, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))))
      +tail_buf = List.append(&2, U32, TxBytes.serialize_inputs.go(t), tail)
      +e_assoc = list_append_assoc(U32, rest_inp, TxBytes.serialize_inputs.go(t), tail)
      Equal.trans(Bool,
        Cursor.fits_go(List.append(&2, U32, List.append(&2, U32, rest_inp, TxBytes.serialize_inputs.go(t)), tail), next, U32.is_eq(next, 0)),
        Cursor.fits_go(List.append(&2, U32, rest_inp, tail_buf), next, U32.is_eq(next, 0)),
        True{},
        Equal.cong(+List<U32>, Bool, buf => Cursor.fits_go(buf, next, U32.is_eq(next, 0)),
          List.append(&2, U32, List.append(&2, U32, rest_inp, TxBytes.serialize_inputs.go(t)), tail),
          List.append(&2, U32, rest_inp, tail_buf), e_assoc),
        fits_prepend_list(rest_inp, tail_buf, next, U32.is_eq(next, 0), ih))

def fits_input_step(+h: TxBytes.TxInBytes, +t: +List<TxBytes.TxInBytes>, +tail: +List<U32>, +n: U32,
  +hwf_h: {wf_input(h) == True{} : Bool},
  ih: {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_inputs.go(t), tail), (n - 1 : U32), U32.is_eq((n - 1 : U32), 0)) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_inputs.go(h <> t), tail), n, False{}) == True{} : Bool}:
  match h:
    case TxBytes.TxInBytes{Prevout.Outpoint{+txid, +vout}, +script, +seq}:
      +p1 = Nat.is_eq(List.length(&2, U32, txid), 32n)
      +p2 = Validated.bytes_ok(txid)
      +p3 = Validated.bytes_ok(script)
      +p4 = nat_fits_u32(List.length(&2, U32, script))
      +h1 = and_left(p1, p2, and_left(p1 && p2, p3, and_left(p1 && p2 && p3, p4, hwf_h)))
      +inp : TxBytes.TxInBytes = TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}
      +wire_buf = List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))))), TxBytes.serialize_inputs.go(t)), tail)
      Equal.trans(Bool,
        Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_inputs.go(inp <> t), tail), n, False{}),
        Cursor.fits_go(wire_buf, n, False{}),
        True{},
        Equal.cong(+List<U32>, Bool, buf => Cursor.fits_go(List.append(&2, U32, buf, tail), n, False{}),
          TxBytes.serialize_inputs.go(inp <> t),
          List.append(&2, U32, List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))))), TxBytes.serialize_inputs.go(t)),
          serialize_inputs_cons_wire(txid, vout, script, seq, t)),
        fits_input_txid_step(txid, vout, script, seq, t, tail, n, h1, ih))

def fits_inputs_go(+ins: +List<TxBytes.TxInBytes>, +tail: +List<U32>, +n: U32, +z: Bool,
  +hwf: {wf_inputs(ins) == True{} : Bool},
  hcnt: {RawPayloadSpec.has_count_go(TxBytes.TxInBytes, ins, n, z) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_inputs.go(ins), tail), n, z) == True{} : Bool}:
  match ins z:
    case Nil{} True{}:
      fits_zero_true(tail, n)
    case Nil{} False{}:
      absurd_false_eq_true({Cursor.fits_go(tail, n, False{}) == True{} : Bool}, hcnt)
    case _ <> _ True{}:
      absurd_false_eq_true({Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_inputs.go(ins), tail), n, True{}) == True{} : Bool}, hcnt)
    case +h <> +t False{}:
      +hwf_h = and_left(wf_input(h), wf_inputs(t), hwf)
      +hwf_t = and_right(wf_input(h), wf_inputs(t), hwf)
      +next = (n - 1 : U32)
      +hcnt_next = Equal.trans(Bool,
        RawPayloadSpec.has_count_go(TxBytes.TxInBytes, t, next, U32.is_eq(next, 0)),
        RawPayloadSpec.has_count_go(TxBytes.TxInBytes, t, next, U32.is_eq(n, 1)),
        True{},
        Equal.cong(Bool, Bool, eq => RawPayloadSpec.has_count_go(TxBytes.TxInBytes, t, next, eq),
          U32.is_eq(next, 0), U32.is_eq(n, 1), RawOutput.decrement_zero(n)),
        hcnt)
      +ih = fits_inputs_go(t, tail, next, U32.is_eq(next, 0), hwf_t, hcnt_next)
      fits_input_step(h, t, tail, n, hwf_h, ih)

def fits_output_sat_step(+sat: +List<U32>, +script: +List<U32>, +t: +List<TxBytes.TxOutBytes>, +tail: +List<U32>, +n: U32,
  h1: {Nat.is_eq(List.length(&2, U32, sat), 8n) == True{} : Bool},
  ih: {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_outputs.go(t), tail), (n - 1 : U32), U32.is_eq((n - 1 : U32), 0)) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script)), TxBytes.serialize_outputs.go(t)), tail), n, False{}) == True{} : Bool}:
  match sat:
    case Nil{}:
      absurd_false_eq_true({Cursor.fits_go(List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Nil{}, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script)), TxBytes.serialize_outputs.go(t)), tail), n, False{}) == True{} : Bool}, h1)
    case +b0 <> +sat_rest:
      +next = (n - 1 : U32)
      +rest_out = List.append(&2, U32, sat_rest, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script))
      +tail_buf = List.append(&2, U32, TxBytes.serialize_outputs.go(t), tail)
      +e_assoc = list_append_assoc(U32, rest_out, TxBytes.serialize_outputs.go(t), tail)
      Equal.trans(Bool,
        Cursor.fits_go(List.append(&2, U32, List.append(&2, U32, rest_out, TxBytes.serialize_outputs.go(t)), tail), next, U32.is_eq(next, 0)),
        Cursor.fits_go(List.append(&2, U32, rest_out, tail_buf), next, U32.is_eq(next, 0)),
        True{},
        Equal.cong(+List<U32>, Bool, buf => Cursor.fits_go(buf, next, U32.is_eq(next, 0)),
          List.append(&2, U32, List.append(&2, U32, rest_out, TxBytes.serialize_outputs.go(t)), tail),
          List.append(&2, U32, rest_out, tail_buf), e_assoc),
        fits_prepend_list(rest_out, tail_buf, next, U32.is_eq(next, 0), ih))

def fits_output_step(+h: TxBytes.TxOutBytes, +t: +List<TxBytes.TxOutBytes>, +tail: +List<U32>, +n: U32,
  +hwf_h: {wf_output(h) == True{} : Bool},
  ih: {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_outputs.go(t), tail), (n - 1 : U32), U32.is_eq((n - 1 : U32), 0)) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_outputs.go(h <> t), tail), n, False{}) == True{} : Bool}:
  match h:
    case TxBytes.TxOutBytes{+sat, +script}:
      +p1 = Nat.is_eq(List.length(&2, U32, sat), 8n)
      +p2 = Validated.bytes_ok(sat)
      +p3 = Validated.bytes_ok(script)
      +p4 = nat_fits_u32(List.length(&2, U32, script))
      +h1 = and_left(p1, p2, and_left(p1 && p2, p3, and_left(p1 && p2 && p3, p4, hwf_h)))
      +out : TxBytes.TxOutBytes = TxBytes.TxOutBytes{sat, script}
      +wire_buf = List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script)), TxBytes.serialize_outputs.go(t)), tail)
      Equal.trans(Bool,
        Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_outputs.go(out <> t), tail), n, False{}),
        Cursor.fits_go(wire_buf, n, False{}),
        True{},
        Equal.cong(+List<U32>, Bool, buf => Cursor.fits_go(List.append(&2, U32, buf, tail), n, False{}),
          TxBytes.serialize_outputs.go(out <> t),
          List.append(&2, U32, List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script)), TxBytes.serialize_outputs.go(t)),
          serialize_outputs_cons_wire(sat, script, t)),
        fits_output_sat_step(sat, script, t, tail, n, h1, ih))

def fits_outputs_go(+outs: +List<TxBytes.TxOutBytes>, +tail: +List<U32>, +n: U32, +z: Bool,
  +hwf: {wf_outputs(outs) == True{} : Bool},
  hcnt: {RawPayloadSpec.has_count_go(TxBytes.TxOutBytes, outs, n, z) == True{} : Bool}) ->
  {Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_outputs.go(outs), tail), n, z) == True{} : Bool}:
  match outs z:
    case Nil{} True{}:
      fits_zero_true(tail, n)
    case Nil{} False{}:
      absurd_false_eq_true({Cursor.fits_go(tail, n, False{}) == True{} : Bool}, hcnt)
    case _ <> _ True{}:
      absurd_false_eq_true({Cursor.fits_go(List.append(&2, U32, TxBytes.serialize_outputs.go(outs), tail), n, True{}) == True{} : Bool}, hcnt)
    case +h <> +t False{}:
      +hwf_h = and_left(wf_output(h), wf_outputs(t), hwf)
      +hwf_t = and_right(wf_output(h), wf_outputs(t), hwf)
      +next = (n - 1 : U32)
      +hcnt_next = Equal.trans(Bool,
        RawPayloadSpec.has_count_go(TxBytes.TxOutBytes, t, next, U32.is_eq(next, 0)),
        RawPayloadSpec.has_count_go(TxBytes.TxOutBytes, t, next, U32.is_eq(n, 1)),
        True{},
        Equal.cong(Bool, Bool, eq => RawPayloadSpec.has_count_go(TxBytes.TxOutBytes, t, next, eq),
          U32.is_eq(next, 0), U32.is_eq(n, 1), RawOutput.decrement_zero(n)),
        hcnt)
      +ih = fits_outputs_go(t, tail, next, U32.is_eq(next, 0), hwf_t, hcnt_next)
      fits_output_step(h, t, tail, n, hwf_h, ih)

def read_count_serialize_pf(+n: U32, +k: Nat, +after: +List<U32>,
  hfit: {Cursor.fits(after, n) == True{} : Bool},
  hnat: {U32.to_nat(n) == k : Nat}) ->
  {TxBytes.read_count(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{n, 0}), after)})
    == Done{TxBytes.CountOut{k, Cursor.Cursor{after}}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>}:
  +e1 = Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>,
    TxBytes.read_count.go,
    CompactSize.decode(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{n, 0}), after)}),
    Done{CompactSize.CompactOut{U64.U64{n, 0}, Cursor.Cursor{after}}},
    compact_roundtrip_u32_pf(n, after))
  +e2 = Equal.cong(Bool, Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>,
    ok => TxBytes.read_count.narrow.go(True{}, ok, U64.U64{n, 0}, Cursor.Cursor{after}),
    Cursor.fits(after, n), True{}, hfit)
  +e3 = Equal.cong(Nat, Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>,
    v => Done{TxBytes.CountOut{v, Cursor.Cursor{after}}},
    U32.to_nat(n), k, hnat)
  Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>,
    TxBytes.read_count(Cursor.Cursor{List.append(&2, U32, CompactSize.encode(U64.U64{n, 0}), after)}),
    TxBytes.read_count.narrow.go(True{}, Cursor.fits(after, n), U64.U64{n, 0}, Cursor.Cursor{after}),
    Done{TxBytes.CountOut{k, Cursor.Cursor{after}}},
    e1, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>,
      TxBytes.read_count.narrow.go(True{}, Cursor.fits(after, n), U64.U64{n, 0}, Cursor.Cursor{after}),
      Done{TxBytes.CountOut{U32.to_nat(n), Cursor.Cursor{after}}},
      Done{TxBytes.CountOut{k, Cursor.Cursor{after}}},
      e2, e3))

# Serialized byte-domain validity for well-formed inputs, outputs, and transactions
def serialize_input_bytes_ok_pf(+inp: TxBytes.TxInBytes, +hwf: {wf_input(inp) == True{} : Bool}) ->
  {Validated.bytes_ok(TxBytes.serialize_input(inp)) == True{} : Bool}:
  match inp:
    case TxBytes.TxInBytes{Prevout.Outpoint{+txid, +vout}, +script, +seq}:
      +p1 = Nat.is_eq(List.length(&2, U32, txid), 32n)
      +p2 = Validated.bytes_ok(txid)
      +p3 = Validated.bytes_ok(script)
      +p4 = nat_fits_u32(List.length(&2, U32, script))
      +h123 = and_left(p1 && p2 && p3, p4, hwf)
      +h3 = and_right(p1 && p2, p3, h123)
      +h2 = and_right(p1, p2, and_left(p1 && p2, p3, h123))
      +wire = List.append(&2, U32, txid, List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))))
      Equal.trans(Bool,
        Validated.bytes_ok(TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq})),
        Validated.bytes_ok(wire),
        True{},
        Equal.cong(+List<U32>, Bool, z => Validated.bytes_ok(z),
          TxBytes.serialize_input(TxBytes.TxInBytes{Prevout.Outpoint{txid, vout}, script, seq}), wire,
          serialize_input_unfold(txid, vout, script, seq)),
       bytes_ok_append(txid,
        List.append(&2, U32, Hash.put_u32_le(vout), List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq)))),
        h2,
        bytes_ok_append(Hash.put_u32_le(vout),
          List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), List.append(&2, U32, script, Hash.put_u32_le(seq))),
          put_u32_le_bytes_ok_pf(vout),
          bytes_ok_append(CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}),
            List.append(&2, U32, script, Hash.put_u32_le(seq)),
            compact_encode_u32_bytes_ok_pf(U32.from_nat(List.length(&2, U32, script))),
            bytes_ok_append(script, Hash.put_u32_le(seq), h3, put_u32_le_bytes_ok_pf(seq))))))

def serialize_inputs_bytes_ok_pf(+ins: +List<TxBytes.TxInBytes>, +hwf: {wf_inputs(ins) == True{} : Bool}) ->
  {Validated.bytes_ok(TxBytes.serialize_inputs.go(ins)) == True{} : Bool}:
  match ins:
    case Nil{}: {==}
    case +h <> +t:
      Equal.trans(Bool,
        Validated.bytes_ok(TxBytes.serialize_inputs.go(h <> t)),
        Validated.bytes_ok(List.append(&2, U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t))),
        True{},
        Equal.cong(+List<U32>, Bool, z => Validated.bytes_ok(z),
          TxBytes.serialize_inputs.go(h <> t), List.append(&2, U32, TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t)),
          serialize_inputs_cons(h, t)),
        bytes_ok_append(TxBytes.serialize_input(h), TxBytes.serialize_inputs.go(t),
          serialize_input_bytes_ok_pf(h, and_left(wf_input(h), wf_inputs(t), hwf)),
          serialize_inputs_bytes_ok_pf(t, and_right(wf_input(h), wf_inputs(t), hwf))))

def serialize_output_bytes_ok_pf(+out: TxBytes.TxOutBytes, +hwf: {wf_output(out) == True{} : Bool}) ->
  {Validated.bytes_ok(TxBytes.serialize_output(out)) == True{} : Bool}:
  match out:
    case TxBytes.TxOutBytes{+sat, +script}:
      +p1 = Nat.is_eq(List.length(&2, U32, sat), 8n)
      +p2 = Validated.bytes_ok(sat)
      +p3 = Validated.bytes_ok(script)
      +p4 = nat_fits_u32(List.length(&2, U32, script))
      +h123 = and_left(p1 && p2 && p3, p4, hwf)
      +h3 = and_right(p1 && p2, p3, h123)
      +h2 = and_right(p1, p2, and_left(p1 && p2, p3, h123))
      +wire = List.append(&2, U32, sat, List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script))
      Equal.trans(Bool,
        Validated.bytes_ok(TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script})),
        Validated.bytes_ok(wire),
        True{},
        Equal.cong(+List<U32>, Bool, z => Validated.bytes_ok(z),
          TxBytes.serialize_output(TxBytes.TxOutBytes{sat, script}), wire,
          serialize_output_unfold(sat, script)),
        bytes_ok_append(sat,
          List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script),
          h2,
          bytes_ok_append(CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, script)), 0}), script,
            compact_encode_u32_bytes_ok_pf(U32.from_nat(List.length(&2, U32, script))), h3)))

def serialize_outputs_bytes_ok_pf(+outs: +List<TxBytes.TxOutBytes>, +hwf: {wf_outputs(outs) == True{} : Bool}) ->
  {Validated.bytes_ok(TxBytes.serialize_outputs.go(outs)) == True{} : Bool}:
  match outs:
    case Nil{}: {==}
    case +h <> +t:
      Equal.trans(Bool,
        Validated.bytes_ok(TxBytes.serialize_outputs.go(h <> t)),
        Validated.bytes_ok(List.append(&2, U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t))),
        True{},
        Equal.cong(+List<U32>, Bool, z => Validated.bytes_ok(z),
          TxBytes.serialize_outputs.go(h <> t), List.append(&2, U32, TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t)),
          serialize_outputs_cons(h, t)),
        bytes_ok_append(TxBytes.serialize_output(h), TxBytes.serialize_outputs.go(t),
          serialize_output_bytes_ok_pf(h, and_left(wf_output(h), wf_outputs(t), hwf)),
          serialize_outputs_bytes_ok_pf(t, and_right(wf_output(h), wf_outputs(t), hwf))))

def serialize_tx_bytes_ok_pf(+tx: TxBytes.TransactionBytes, +hwf: {wf_tx(tx) == True{} : Bool}) ->
  {Validated.bytes_ok(TxBytes.serialize(tx)) == True{} : Bool}:
  match tx:
    case TxBytes.TransactionBytes{+ver, +ins, +outs, +lock}:
      +p1 = wf_inputs(ins)
      +p2 = wf_outputs(outs)
      +p3 = nat_fits_u32(List.length(&2, TxBytes.TxInBytes, ins))
      +p4 = nat_fits_u32(List.length(&2, TxBytes.TxOutBytes, outs))
      +h12 = and_left(p1 && p2, p3, and_left(p1 && p2 && p3, p4, hwf))
      +h1 = and_left(p1, p2, h12)
      +h2 = and_right(p1, p2, h12)
      +wire = List.append(&2, U32, Hash.put_u32_le(ver),
          List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0}),
            List.append(&2, U32, TxBytes.serialize_inputs.go(ins),
              List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
                List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock))))))
      Equal.trans(Bool,
        Validated.bytes_ok(TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock})),
        Validated.bytes_ok(wire),
        True{},
        Equal.cong(+List<U32>, Bool, z => Validated.bytes_ok(z),
          TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), wire,
          serialize_unfold(ver, ins, outs, lock)),
       bytes_ok_append(Hash.put_u32_le(ver),
        List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0}),
          List.append(&2, U32, TxBytes.serialize_inputs.go(ins),
            List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
              List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock))))),
        put_u32_le_bytes_ok_pf(ver),
        bytes_ok_append(CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0}),
          List.append(&2, U32, TxBytes.serialize_inputs.go(ins),
            List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
              List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock)))),
          compact_encode_u32_bytes_ok_pf(U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins))),
          bytes_ok_append(TxBytes.serialize_inputs.go(ins),
            List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
              List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock))),
            serialize_inputs_bytes_ok_pf(ins, h1),
            bytes_ok_append(CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
              List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock)),
              compact_encode_u32_bytes_ok_pf(U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs))),
              bytes_ok_append(TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock),
                serialize_outputs_bytes_ok_pf(outs, h2), put_u32_le_bytes_ok_pf(lock)))))))

# Helper: right-associate TxBytes.serialize(tx) ++ rest
def serialize_append_assoc(+ver: U32, +ins: +List<TxBytes.TxInBytes>, +outs: +List<TxBytes.TxOutBytes>, +lock: U32, +rest: +List<U32>) ->
  {List.append(&2, U32, TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), rest)
    == List.append(&2, U32, Hash.put_u32_le(ver),
         List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0}),
           List.append(&2, U32, TxBytes.serialize_inputs.go(ins),
             List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}),
               List.append(&2, U32, TxBytes.serialize_outputs.go(outs),
                 List.append(&2, U32, Hash.put_u32_le(lock), rest)))))) : +List<U32>}:
  +s_lock = List.append(&2, U32, Hash.put_u32_le(lock), rest)
  +s_outs = List.append(&2, U32, TxBytes.serialize_outputs.go(outs), s_lock)
  +s_no = List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0}), s_outs)
  +s_ins = List.append(&2, U32, TxBytes.serialize_inputs.go(ins), s_no)
  +s_ni = List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0}), s_ins)
  +s_all = List.append(&2, U32, Hash.put_u32_le(ver), s_ni)
  +c_ni = CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins)), 0})
  +c_no = CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs)), 0})
  +tail_no = List.append(&2, U32, c_no, List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock)))
  +tail_ins = List.append(&2, U32, TxBytes.serialize_inputs.go(ins), tail_no)
  +tail_ni = List.append(&2, U32, c_ni, tail_ins)
  +wire = List.append(&2, U32, Hash.put_u32_le(ver), tail_ni)
  Equal.trans(+List<U32>,
    List.append(&2, U32, TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), rest),
    List.append(&2, U32, wire, rest),
    s_all,
    Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, z, rest),
      TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), wire,
      serialize_unfold(ver, ins, outs, lock)),
   Equal.trans(+List<U32>,
    List.append(&2, U32, wire, rest),
    List.append(&2, U32, Hash.put_u32_le(ver), List.append(&2, U32, tail_ni, rest)),
    s_all,
    list_append_assoc(U32, Hash.put_u32_le(ver), tail_ni, rest),
    Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, Hash.put_u32_le(ver), z),
      List.append(&2, U32, tail_ni, rest), s_ni,
      Equal.trans(+List<U32>,
        List.append(&2, U32, tail_ni, rest),
        List.append(&2, U32, c_ni, List.append(&2, U32, tail_ins, rest)),
        s_ni,
        list_append_assoc(U32, c_ni, tail_ins, rest),
        Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, c_ni, z),
          List.append(&2, U32, tail_ins, rest), s_ins,
          Equal.trans(+List<U32>,
            List.append(&2, U32, tail_ins, rest),
            List.append(&2, U32, TxBytes.serialize_inputs.go(ins), List.append(&2, U32, tail_no, rest)),
            s_ins,
            list_append_assoc(U32, TxBytes.serialize_inputs.go(ins), tail_no, rest),
            Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, TxBytes.serialize_inputs.go(ins), z),
              List.append(&2, U32, tail_no, rest), s_no,
              Equal.trans(+List<U32>,
                List.append(&2, U32, tail_no, rest),
                List.append(&2, U32, c_no, List.append(&2, U32, List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock)), rest)),
                s_no,
                list_append_assoc(U32, c_no, List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock)), rest),
                Equal.cong(+List<U32>, +List<U32>, z => List.append(&2, U32, c_no, z),
                  List.append(&2, U32, List.append(&2, U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock)), rest),
                  s_outs,
                  list_append_assoc(U32, TxBytes.serialize_outputs.go(outs), Hash.put_u32_le(lock), rest))))))))))

# Main theorem 1: parse_prefix(serialize(tx) ++ rest) == Some{TransactionPrefix{tx, rest}}
def parse_prefix_roundtrip_pf(+tx: TxBytes.TransactionBytes, +rest: +List<U32>,
  +hwf: {wf_tx(tx) == True{} : Bool},
  +hrest: {Validated.bytes_ok(rest) == True{} : Bool}) ->
  {TxBytes.parse_prefix(List.append(&2, U32, TxBytes.serialize(tx), rest))
    == Some{TxBytes.TransactionPrefix{tx, rest}}
    : Maybe<TxBytes.TransactionPrefix>}:
  match tx:
    case TxBytes.TransactionBytes{+ver, +ins, +outs, +lock}:
      +p1 = wf_inputs(ins)
      +p2 = wf_outputs(outs)
      +p3 = nat_fits_u32(List.length(&2, TxBytes.TxInBytes, ins))
      +p4 = nat_fits_u32(List.length(&2, TxBytes.TxOutBytes, outs))
      +h123 = and_left(p1 && p2 && p3, p4, hwf)
      +h4 = and_right(p1 && p2 && p3, p4, hwf)
      +h12 = and_left(p1 && p2, p3, h123)
      +h3 = and_right(p1 && p2, p3, h123)
      +h1 = and_left(p1, p2, h12)
      +h2 = and_right(p1, p2, h12)
      +ni = U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins))
      +no = U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs))
      +s_lock = List.append(&2, U32, Hash.put_u32_le(lock), rest)
      +s_outs = List.append(&2, U32, TxBytes.serialize_outputs.go(outs), s_lock)
      +s_no = List.append(&2, U32, CompactSize.encode(U64.U64{no, 0}), s_outs)
      +s_ins = List.append(&2, U32, TxBytes.serialize_inputs.go(ins), s_no)
      +s_ni = List.append(&2, U32, CompactSize.encode(U64.U64{ni, 0}), s_ins)
      +s_all = List.append(&2, U32, Hash.put_u32_le(ver), s_ni)
      +full = List.append(&2, U32, TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), rest)
      +hok_full = bytes_ok_append(TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), rest,
        serialize_tx_bytes_ok_pf(TxBytes.TransactionBytes{ver, ins, outs, lock}, hwf), hrest)
      +e_new = Equal.cong(Bool, Maybe<TxBytes.TransactionPrefix>,
        ok => TxBytes.parse_prefix.start(Cursor.new_cursor_go(full, ok)),
        Validated.bytes_ok(full), True{}, hok_full)
      +e_assoc = Equal.cong(+List<U32>, Maybe<TxBytes.TransactionPrefix>,
        buf => TxBytes.parse_prefix.version(TxBytes.read_fixed_u32(Cursor.Cursor{buf})),
        full, s_all, serialize_append_assoc(ver, ins, outs, lock, rest))
      +e_ver = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>, Maybe<TxBytes.TransactionPrefix>,
        TxBytes.parse_prefix.version,
        TxBytes.read_fixed_u32(Cursor.Cursor{s_all}),
        Done{Cursor.CursorU32{ver, Cursor.Cursor{s_ni}}},
        read_fixed_u32_put_pf(ver, s_ni))
      +hnat_ni = nat_is_eq_sound(U32.to_nat(ni), List.length(&2, TxBytes.TxInBytes, ins), h3)
      +hcnt_ni = RawDecoder.count_model(TxBytes.TxInBytes, ins, ni, Equal.sym(Nat, U32.to_nat(ni), List.length(&2, TxBytes.TxInBytes, ins), hnat_ni))
      +hfits_ni = fits_inputs_go(ins, s_no, ni, U32.is_eq(ni, 0), h1, hcnt_ni)
      +e_ni = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>, Maybe<TxBytes.TransactionPrefix>,
        r => TxBytes.parse_prefix.input_count(ver, r),
        TxBytes.read_count(Cursor.Cursor{s_ni}),
        Done{TxBytes.CountOut{List.length(&2, TxBytes.TxInBytes, ins), Cursor.Cursor{s_ins}}},
        read_count_serialize_pf(ni, List.length(&2, TxBytes.TxInBytes, ins), s_ins, hfits_ni, hnat_ni))
      +e_ins = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.InputsOut>, Maybe<TxBytes.TransactionPrefix>,
        r => TxBytes.parse_prefix.inputs(ver, r),
        TxBytes.parse_inputs(Cursor.Cursor{s_ins}, List.length(&2, TxBytes.TxInBytes, ins)),
        Done{TxBytes.InputsOut{ins, Cursor.Cursor{s_no}}},
        parse_inputs_serialize_pf(ins, s_no, h1))
      +hnat_no = nat_is_eq_sound(U32.to_nat(no), List.length(&2, TxBytes.TxOutBytes, outs), h4)
      +hcnt_no = RawDecoder.count_model(TxBytes.TxOutBytes, outs, no, Equal.sym(Nat, U32.to_nat(no), List.length(&2, TxBytes.TxOutBytes, outs), hnat_no))
      +hfits_no = fits_outputs_go(outs, s_lock, no, U32.is_eq(no, 0), h2, hcnt_no)
      +e_no = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>, Maybe<TxBytes.TransactionPrefix>,
        r => TxBytes.parse_prefix.output_count(ver, ins, r),
        TxBytes.read_count(Cursor.Cursor{s_no}),
        Done{TxBytes.CountOut{List.length(&2, TxBytes.TxOutBytes, outs), Cursor.Cursor{s_outs}}},
        read_count_serialize_pf(no, List.length(&2, TxBytes.TxOutBytes, outs), s_outs, hfits_no, hnat_no))
      +e_outs = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.OutputsOut>, Maybe<TxBytes.TransactionPrefix>,
        r => TxBytes.parse_prefix.outputs(ver, ins, r),
        TxBytes.parse_outputs(Cursor.Cursor{s_outs}, List.length(&2, TxBytes.TxOutBytes, outs)),
        Done{TxBytes.OutputsOut{outs, Cursor.Cursor{s_lock}}},
        parse_outputs_serialize_pf(outs, s_lock, h2))
      +e_lock = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>, Maybe<TxBytes.TransactionPrefix>,
        r => TxBytes.parse_prefix.locktime(ver, ins, outs, r),
        TxBytes.read_fixed_u32(Cursor.Cursor{s_lock}),
        Done{Cursor.CursorU32{lock, Cursor.Cursor{rest}}},
        read_fixed_u32_put_pf(lock, rest))
      Equal.trans(Maybe<TxBytes.TransactionPrefix>,
        TxBytes.parse_prefix(full),
        TxBytes.parse_prefix.version(TxBytes.read_fixed_u32(Cursor.Cursor{full})),
        Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
        e_new, Equal.trans(Maybe<TxBytes.TransactionPrefix>,
          TxBytes.parse_prefix.version(TxBytes.read_fixed_u32(Cursor.Cursor{full})),
          TxBytes.parse_prefix.version(TxBytes.read_fixed_u32(Cursor.Cursor{s_all})),
          Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
          e_assoc, Equal.trans(Maybe<TxBytes.TransactionPrefix>,
            TxBytes.parse_prefix.version(TxBytes.read_fixed_u32(Cursor.Cursor{s_all})),
            TxBytes.parse_prefix.input_count(ver, TxBytes.read_count(Cursor.Cursor{s_ni})),
            Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
            e_ver, Equal.trans(Maybe<TxBytes.TransactionPrefix>,
              TxBytes.parse_prefix.input_count(ver, TxBytes.read_count(Cursor.Cursor{s_ni})),
              TxBytes.parse_prefix.inputs(ver, TxBytes.parse_inputs(Cursor.Cursor{s_ins}, List.length(&2, TxBytes.TxInBytes, ins))),
              Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
              e_ni, Equal.trans(Maybe<TxBytes.TransactionPrefix>,
                TxBytes.parse_prefix.inputs(ver, TxBytes.parse_inputs(Cursor.Cursor{s_ins}, List.length(&2, TxBytes.TxInBytes, ins))),
                TxBytes.parse_prefix.output_count(ver, ins, TxBytes.read_count(Cursor.Cursor{s_no})),
                Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
                e_ins, Equal.trans(Maybe<TxBytes.TransactionPrefix>,
                  TxBytes.parse_prefix.output_count(ver, ins, TxBytes.read_count(Cursor.Cursor{s_no})),
                  TxBytes.parse_prefix.outputs(ver, ins, TxBytes.parse_outputs(Cursor.Cursor{s_outs}, List.length(&2, TxBytes.TxOutBytes, outs))),
                  Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
                  e_no, Equal.trans(Maybe<TxBytes.TransactionPrefix>,
                    TxBytes.parse_prefix.outputs(ver, ins, TxBytes.parse_outputs(Cursor.Cursor{s_outs}, List.length(&2, TxBytes.TxOutBytes, outs))),
                    TxBytes.parse_prefix.locktime(ver, ins, outs, TxBytes.read_fixed_u32(Cursor.Cursor{s_lock})),
                    Some{TxBytes.TransactionPrefix{TxBytes.TransactionBytes{ver, ins, outs, lock}, rest}},
                    e_outs, e_lock)))))))

def tx_done_result(tx: TxBytes.TransactionBytes, is_nil: Bool) -> Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>:
  match is_nil:
    case True{}:
      Done{tx}
    case False{}:
      Fail{TxBytes.Trailing{}}

def tx_done_eq_done_go(+ver: U32, +ins: +List<TxBytes.TxInBytes>, +outs: +List<TxBytes.TxOutBytes>, +lock: U32, is_nil: Bool) ->
  {TxBytes.deserialize_checked.done_go(ver, ins, outs, lock, is_nil) == tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, is_nil)
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>}:
  match is_nil:
    case True{}: {==}
    case False{}: {==}

def deserialize_checked_append_pf(+tx: TxBytes.TransactionBytes, +rest: +List<U32>,
  +hwf: {wf_tx(tx) == True{} : Bool},
  +hrest: {Validated.bytes_ok(rest) == True{} : Bool}) ->
  {TxBytes.deserialize_checked(List.append(&2, U32, TxBytes.serialize(tx), rest))
    == tx_done_result(tx, Nat.is_eq(List.length(&2, U32, rest), 0n))
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>}:
  match tx:
    case TxBytes.TransactionBytes{+ver, +ins, +outs, +lock}:
      +p1 = wf_inputs(ins)
      +p2 = wf_outputs(outs)
      +p3 = nat_fits_u32(List.length(&2, TxBytes.TxInBytes, ins))
      +p4 = nat_fits_u32(List.length(&2, TxBytes.TxOutBytes, outs))
      +h123 = and_left(p1 && p2 && p3, p4, hwf)
      +h4 = and_right(p1 && p2 && p3, p4, hwf)
      +h12 = and_left(p1 && p2, p3, h123)
      +h3 = and_right(p1 && p2, p3, h123)
      +h1 = and_left(p1, p2, h12)
      +h2 = and_right(p1, p2, h12)
      +ni = U32.from_nat(List.length(&2, TxBytes.TxInBytes, ins))
      +no = U32.from_nat(List.length(&2, TxBytes.TxOutBytes, outs))
      +s_lock = List.append(&2, U32, Hash.put_u32_le(lock), rest)
      +s_outs = List.append(&2, U32, TxBytes.serialize_outputs.go(outs), s_lock)
      +s_no = List.append(&2, U32, CompactSize.encode(U64.U64{no, 0}), s_outs)
      +s_ins = List.append(&2, U32, TxBytes.serialize_inputs.go(ins), s_no)
      +s_ni = List.append(&2, U32, CompactSize.encode(U64.U64{ni, 0}), s_ins)
      +s_all = List.append(&2, U32, Hash.put_u32_le(ver), s_ni)
      +full = List.append(&2, U32, TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), rest)
      +hok_full = bytes_ok_append(TxBytes.serialize(TxBytes.TransactionBytes{ver, ins, outs, lock}), rest,
        serialize_tx_bytes_ok_pf(TxBytes.TransactionBytes{ver, ins, outs, lock}, hwf), hrest)
      +e_new = Equal.cong(Bool, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        ok => TxBytes.deserialize_checked.new(Cursor.new_cursor_go(full, ok)),
        Validated.bytes_ok(full), True{}, hok_full)
      +e_assoc = Equal.cong(+List<U32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        buf => TxBytes.deserialize_checked.version(TxBytes.read_fixed_u32(Cursor.Cursor{buf})),
        full, s_all, serialize_append_assoc(ver, ins, outs, lock, rest))
      +e_ver = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        TxBytes.deserialize_checked.version,
        TxBytes.read_fixed_u32(Cursor.Cursor{s_all}),
        Done{Cursor.CursorU32{ver, Cursor.Cursor{s_ni}}},
        read_fixed_u32_put_pf(ver, s_ni))
      +hnat_ni = nat_is_eq_sound(U32.to_nat(ni), List.length(&2, TxBytes.TxInBytes, ins), h3)
      +hcnt_ni = RawDecoder.count_model(TxBytes.TxInBytes, ins, ni, Equal.sym(Nat, U32.to_nat(ni), List.length(&2, TxBytes.TxInBytes, ins), hnat_ni))
      +hfits_ni = fits_inputs_go(ins, s_no, ni, U32.is_eq(ni, 0), h1, hcnt_ni)
      +e_ni = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        r => TxBytes.deserialize_checked.n_in_go(ver, r),
        TxBytes.read_count(Cursor.Cursor{s_ni}),
        Done{TxBytes.CountOut{List.length(&2, TxBytes.TxInBytes, ins), Cursor.Cursor{s_ins}}},
        read_count_serialize_pf(ni, List.length(&2, TxBytes.TxInBytes, ins), s_ins, hfits_ni, hnat_ni))
      +e_ins = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.InputsOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        r => TxBytes.deserialize_checked.inputs_go(ver, r),
        TxBytes.parse_inputs(Cursor.Cursor{s_ins}, List.length(&2, TxBytes.TxInBytes, ins)),
        Done{TxBytes.InputsOut{ins, Cursor.Cursor{s_no}}},
        parse_inputs_serialize_pf(ins, s_no, h1))
      +hnat_no = nat_is_eq_sound(U32.to_nat(no), List.length(&2, TxBytes.TxOutBytes, outs), h4)
      +hcnt_no = RawDecoder.count_model(TxBytes.TxOutBytes, outs, no, Equal.sym(Nat, U32.to_nat(no), List.length(&2, TxBytes.TxOutBytes, outs), hnat_no))
      +hfits_no = fits_outputs_go(outs, s_lock, no, U32.is_eq(no, 0), h2, hcnt_no)
      +e_no = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.CountOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        r => TxBytes.deserialize_checked.step_n_out(ver, ins, r),
        TxBytes.read_count(Cursor.Cursor{s_no}),
        Done{TxBytes.CountOut{List.length(&2, TxBytes.TxOutBytes, outs), Cursor.Cursor{s_outs}}},
        read_count_serialize_pf(no, List.length(&2, TxBytes.TxOutBytes, outs), s_outs, hfits_no, hnat_no))
      +e_outs = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.OutputsOut>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        r => TxBytes.deserialize_checked.outputs_go(ver, ins, r),
        TxBytes.parse_outputs(Cursor.Cursor{s_outs}, List.length(&2, TxBytes.TxOutBytes, outs)),
        Done{TxBytes.OutputsOut{outs, Cursor.Cursor{s_lock}}},
        parse_outputs_serialize_pf(outs, s_lock, h2))
      +e_lock = Equal.cong(Result<&2, &2, TxBytes.TxWireError, Cursor.CursorU32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        r => TxBytes.deserialize_checked.locktime(ver, ins, outs, r),
        TxBytes.read_fixed_u32(Cursor.Cursor{s_lock}),
        Done{Cursor.CursorU32{lock, Cursor.Cursor{rest}}},
        read_fixed_u32_put_pf(lock, rest))
      +e_done = tx_done_eq_done_go(ver, ins, outs, lock, Nat.is_eq(List.length(&2, U32, rest), 0n))
      Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
        TxBytes.deserialize_checked(full),
        TxBytes.deserialize_checked.version(TxBytes.read_fixed_u32(Cursor.Cursor{full})),
        tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
        e_new, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
          TxBytes.deserialize_checked.version(TxBytes.read_fixed_u32(Cursor.Cursor{full})),
          TxBytes.deserialize_checked.version(TxBytes.read_fixed_u32(Cursor.Cursor{s_all})),
          tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
          e_assoc, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
            TxBytes.deserialize_checked.version(TxBytes.read_fixed_u32(Cursor.Cursor{s_all})),
            TxBytes.deserialize_checked.n_in_go(ver, TxBytes.read_count(Cursor.Cursor{s_ni})),
            tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
            e_ver, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
              TxBytes.deserialize_checked.n_in_go(ver, TxBytes.read_count(Cursor.Cursor{s_ni})),
              TxBytes.deserialize_checked.inputs_go(ver, TxBytes.parse_inputs(Cursor.Cursor{s_ins}, List.length(&2, TxBytes.TxInBytes, ins))),
              tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
              e_ni, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
                TxBytes.deserialize_checked.inputs_go(ver, TxBytes.parse_inputs(Cursor.Cursor{s_ins}, List.length(&2, TxBytes.TxInBytes, ins))),
                TxBytes.deserialize_checked.step_n_out(ver, ins, TxBytes.read_count(Cursor.Cursor{s_no})),
                tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
                e_ins, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
                  TxBytes.deserialize_checked.step_n_out(ver, ins, TxBytes.read_count(Cursor.Cursor{s_no})),
                  TxBytes.deserialize_checked.outputs_go(ver, ins, TxBytes.parse_outputs(Cursor.Cursor{s_outs}, List.length(&2, TxBytes.TxOutBytes, outs))),
                  tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
                  e_no, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
                    TxBytes.deserialize_checked.outputs_go(ver, ins, TxBytes.parse_outputs(Cursor.Cursor{s_outs}, List.length(&2, TxBytes.TxOutBytes, outs))),
                    TxBytes.deserialize_checked.locktime(ver, ins, outs, TxBytes.read_fixed_u32(Cursor.Cursor{s_lock})),
                    tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
                    e_outs, Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
                      TxBytes.deserialize_checked.locktime(ver, ins, outs, TxBytes.read_fixed_u32(Cursor.Cursor{s_lock})),
                      TxBytes.deserialize_checked.done_go(ver, ins, outs, lock, Nat.is_eq(List.length(&2, U32, rest), 0n)),
                      tx_done_result(TxBytes.TransactionBytes{ver, ins, outs, lock}, Nat.is_eq(List.length(&2, U32, rest), 0n)),
                      e_lock, e_done))))))))

# Main theorem 2: deserialize_checked(serialize(tx)) == Done{tx}
def deserialize_checked_roundtrip_pf(+tx: TxBytes.TransactionBytes,
  +hwf: {wf_tx(tx) == True{} : Bool}) ->
  {TxBytes.deserialize_checked(TxBytes.serialize(tx)) == Done{tx}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>}:
  Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
    TxBytes.deserialize_checked(TxBytes.serialize(tx)),
    TxBytes.deserialize_checked(List.append(&2, U32, TxBytes.serialize(tx), Nil{})),
    Done{tx},
    Equal.cong(+List<U32>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
      bs => TxBytes.deserialize_checked(bs),
      TxBytes.serialize(tx), List.append(&2, U32, TxBytes.serialize(tx), Nil{}),
      Equal.sym(+List<U32>, List.append(&2, U32, TxBytes.serialize(tx), Nil{}), TxBytes.serialize(tx), list_append_nil_right(U32, TxBytes.serialize(tx)))),
    deserialize_checked_append_pf(tx, Nil{}, hwf, {==}))

# Main theorem 3: deserialize_checked(serialize(tx) ++ (b <> rest)) == Fail{Trailing{}}
def deserialize_checked_rejects_trailing_pf(+tx: TxBytes.TransactionBytes, +b: U32, +rest: +List<U32>,
  +hwf: {wf_tx(tx) == True{} : Bool},
  hb: {U32.is_lt(b, 256) == True{} : Bool},
  hrest: {Validated.bytes_ok(rest) == True{} : Bool}) ->
  {TxBytes.deserialize_checked(List.append(&2, U32, TxBytes.serialize(tx), b <> rest))
    == Fail{TxBytes.Trailing{}}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>}:
  deserialize_checked_append_pf(tx, b <> rest, hwf, ByteProofs.bytes_ok_cons(b, rest, hb, hrest))

# Main theorem 4: Canonical transaction separation — deserialize_transaction(serialize(tx)) == Done{tx}
# when tx is syntactically well-formed AND satisfies valid_transaction(tx) == True{}.
def deserialize_transaction_valid_roundtrip_pf(+tx: TxBytes.TransactionBytes,
  +hwf: {wf_tx(tx) == True{} : Bool},
  hvalid: {TxBytes.valid_transaction(tx) == True{} : Bool}) ->
  {TxBytes.deserialize_transaction(TxBytes.serialize(tx)) == Done{tx}
    : Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>}:
  +e1 = Equal.cong(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
    TxBytes.deserialize_transaction.result,
    TxBytes.deserialize_checked(TxBytes.serialize(tx)), Done{tx},
    deserialize_checked_roundtrip_pf(tx, hwf))
  +e2 = Equal.cong(Bool, Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
    ok => TxBytes.deserialize_transaction.shape(tx, ok),
    TxBytes.valid_transaction(tx), True{}, hvalid)
  Equal.trans(Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>,
    TxBytes.deserialize_transaction(TxBytes.serialize(tx)),
    TxBytes.deserialize_transaction.shape(tx, TxBytes.valid_transaction(tx)),
    Done{tx}, e1, e2)

# Main theorem 5: Arbitrary 64-bit U64 satoshi output well-formedness bridge (zero Nat on amounts)
def u64_to_le_bytes_ok_pf(+amount: U64.U64) -> {Validated.bytes_ok(U64.to_le_bytes(amount)) == True{} : Bool}:
  match amount:
    case U64.U64{+lo, +hi}:
      bytes_ok_append(Hash.put_u32_le(lo), Hash.put_u32_le(hi), put_u32_le_bytes_ok_pf(lo), put_u32_le_bytes_ok_pf(hi))

def u64_to_le_wf_output_pf(+amount: U64.U64, +script: +List<U32>,
  hok: {Validated.bytes_ok(script) == True{} : Bool},
  hfit: {nat_fits_u32(List.length(&2, U32, script)) == True{} : Bool}) ->
  {wf_output(TxBytes.TxOutBytes{U64.to_le_bytes(amount), script}) == True{} : Bool}:
  match amount:
    case U64.U64{+lo, +hi}:
      and_intro(Validated.bytes_ok(U64.to_le_bytes(U64.U64{lo, hi})) && Validated.bytes_ok(script),
        nat_fits_u32(List.length(&2, U32, script)),
        and_intro(Validated.bytes_ok(U64.to_le_bytes(U64.U64{lo, hi})), Validated.bytes_ok(script),
          u64_to_le_bytes_ok_pf(U64.U64{lo, hi}), hok),
        hfit)


