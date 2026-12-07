import Base
import ./der.bend as Der
import ../primitives/bytes.bend as Bytes
import ../primitives/bytes_proofs.bend as BytesProofs

# ==============================================================================
# Universal 33-byte DER sign-pad canonicality proofs
# (bsv-plan-proof-spv-der-script-core)
#
# Proves over the live production Der.parse_int (pkgs/crypto/der.bend) that for
# every leading byte b0: U32, every 32-byte payload tail bs = b1 <> bs31
# (List.length(bs31) == 31n), and every trailing suffix rest: +List<U32>:
#   1. If b0 != 0, Der.parse_int([2, 33, b0, b1] ++ bs31 ++ rest) returns
#      Fail{Der.OutOfRange{}} (making 33-byte truncation regressions impossible).
#   2. If b0 == 0 and high_bit(b1) == False{}, Der.parse_int returns
#      Fail{Der.RedundantZero{}}.
#   3. Consequently, Der.parse_int returns Done{out} ONLY IF b0 == 0 and
#      Der.high_bit(b1) == True{}.
# ==============================================================================

# --------------------------------------------------------------------------
# Discrimination and Word/U32 equality helpers
# --------------------------------------------------------------------------

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      P

def absurd_false_eq_true(-P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

def is_done_scalar(r: Result<&2, &2, Der.DerError, Der.ScalarOut>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def is_eq_cmp(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case LT{}:
      False{}
    case GT{}:
      False{}

def bool_cmp_eq_implies_eq(+a: Bool, +b: Bool, h: {Bool.cmp(a, b) == EQ{} : Cmp}) -> {a == b : Bool}:
  match a b:
    case False{} False{}:
      {==}
    case True{} True{}:
      {==}
    case False{} True{}:
      absurd_false_eq_true({False{} == True{} : Bool}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case True{} False{}:
      absurd_false_eq_true({True{} == False{} : Bool}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def cmp_fin_eq_tail(+ab: Bool, +bb: Bool, +ord: Cmp, h: {Word.cmp.fin(ab, bb, ord) == EQ{} : Cmp}) -> {ord == EQ{} : Cmp}:
  match ord:
    case EQ{}:
      {==}
    case LT{}:
      absurd_false_eq_true({LT{} == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case GT{}:
      absurd_false_eq_true({GT{} == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def cmp_fin_eq_head(+ab: Bool, +bb: Bool, +ord: Cmp, h: {Word.cmp.fin(ab, bb, ord) == EQ{} : Cmp}) -> {Bool.cmp(ab, bb) == EQ{} : Cmp}:
  match ord:
    case EQ{}:
      h
    case LT{}:
      absurd_false_eq_true({Bool.cmp(ab, bb) == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case GT{}:
      absurd_false_eq_true({Bool.cmp(ab, bb) == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def wcon_eq(+p: Nat, +h1: Bool, +h2: Bool, +t1: Word(p), +t2: Word(p), ph: {h1 == h2 : Bool}, pt: {t1 == t2 : Word(p)}) -> {WCon{h1, t1} == WCon{h2, t2} : Word(1n+p)}:
  Equal.trans(Word(1n+p),
    WCon{h1, t1},
    WCon{h2, t1},
    WCon{h2, t2},
    Equal.cong(Bool, Word(1n+p), h => WCon{h, t1}, h1, h2, ph),
    Equal.cong(Word(p), Word(1n+p), t => WCon{h2, t}, t1, t2, pt))

def word_cmp_eq_implies_eq(+n: Nat, +a: Word(n), +b: Word(n), +h: {Word.cmp(n, a, b) == EQ{} : Cmp}) -> {a == b : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}:
          {==}
    case 1n+p:
      match a b:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          +ht = cmp_fin_eq_tail(ab, bb, Word.cmp(p, at, bt), h)
          +hh = cmp_fin_eq_head(ab, bb, Word.cmp(p, at, bt), h)
          wcon_eq(p, ab, bb, at, bt, bool_cmp_eq_implies_eq(ab, bb, hh), word_cmp_eq_implies_eq(p, at, bt, ht))

def cmp_is_eq_true_implies_eq(+c: Cmp, h: {Cmp.is_eq(c) == True{} : Bool}) -> {c == EQ{} : Cmp}:
  match c:
    case EQ{}:
      {==}
    case LT{}:
      absurd_false_eq_true({LT{} == EQ{} : Cmp}, h)
    case GT{}:
      absurd_false_eq_true({GT{} == EQ{} : Cmp}, h)

def u32_is_eq_true_implies_eq(+a: U32, +b: U32, h: {U32.is_eq(a, b) == True{} : Bool}) -> {a == b : U32}:
  match a b:
    case U32{+aw} U32{+bw}:
      Equal.cong(Word(32n), U32, w => U32{w}, aw, bw,
        word_cmp_eq_implies_eq(32n, aw, bw, cmp_is_eq_true_implies_eq(Word.cmp(32n, aw, bw), h)))

# --------------------------------------------------------------------------
# List / Bytes.reverse / Der.take_exact bridge for arbitrary 33-byte payloads
# --------------------------------------------------------------------------

def add_u32_nat(n: Nat, +alen: U32) -> U32:
  match n:
    case 0n:
      alen
    case 1n+p:
      add_u32_nat(p, U32.add(alen, 1))

def list_append_nil_right(+xs: +List<U32>) -> {List.append(&2, U32, xs, Nil{}) == xs : +List<U32>}:
  match xs:
    case Nil{}:
      {==}
    case Con{+h, +t}:
      Equal.cong(+List<U32>, +List<U32>, r => h <> r, List.append(&2, U32, t, Nil{}), t, list_append_nil_right(t))

def list_append_assoc(+xs: +List<U32>, +ys: +List<U32>, +zs: +List<U32>) -> {List.append(&2, U32, List.append(&2, U32, xs, ys), zs) == List.append(&2, U32, xs, List.append(&2, U32, ys, zs)) : +List<U32>}:
  match xs:
    case Nil{}:
      {==}
    case Con{+h, +t}:
      Equal.cong(+List<U32>, +List<U32>, r => h <> r,
        List.append(&2, U32, List.append(&2, U32, t, ys), zs),
        List.append(&2, U32, t, List.append(&2, U32, ys, zs)),
        list_append_assoc(t, ys, zs))

def take_exact_go_append(+ys: +List<U32>, +rest: +List<U32>, +acc: +List<U32>, +alen: U32) ->
  {Der.take_exact.go(List.length(&2, U32, ys), List.append(&2, U32, ys, rest), acc, alen)
   == Some{Der.IntOut{List.append(&2, U32, Bytes.reverse(acc), ys), rest, add_u32_nat(List.length(&2, U32, ys), alen)}} : Maybe<&2, Der.IntOut>}:
  match ys:
    case Nil{}:
      Equal.cong(+List<U32>, Maybe<&2, Der.IntOut>, bs => Some{Der.IntOut{bs, rest, alen}},
        Bytes.reverse(acc),
        List.append(&2, U32, Bytes.reverse(acc), Nil{}),
        Equal.sym(+List<U32>, List.append(&2, U32, Bytes.reverse(acc), Nil{}), Bytes.reverse(acc), list_append_nil_right(Bytes.reverse(acc))))
    case Con{+h, +t}:
      +ih = take_exact_go_append(t, rest, h <> acc, U32.add(alen, 1))
      +assoc = Equal.cong(+List<U32>, Maybe<&2, Der.IntOut>, bs => Some{Der.IntOut{bs, rest, add_u32_nat(List.length(&2, U32, t), U32.add(alen, 1))}},
        List.append(&2, U32, Bytes.reverse(h <> acc), t),
        List.append(&2, U32, Bytes.reverse(acc), h <> t),
        BytesProofs.reverse_extend(h, acc, t))
      Equal.trans(Maybe<&2, Der.IntOut>,
        Der.take_exact.go(List.length(&2, U32, t), List.append(&2, U32, t, rest), h <> acc, U32.add(alen, 1)),
        Some{Der.IntOut{List.append(&2, U32, Bytes.reverse(h <> acc), t), rest, add_u32_nat(List.length(&2, U32, t), U32.add(alen, 1))}},
        Some{Der.IntOut{List.append(&2, U32, Bytes.reverse(acc), h <> t), rest, add_u32_nat(List.length(&2, U32, t), U32.add(alen, 1))}},
        ih, assoc)

def take_exact_exact_len(+ys: +List<U32>, +rest: +List<U32>, +n: Nat, hlen: {List.length(&2, U32, ys) == n : Nat}) ->
  {Der.take_exact(n, List.append(&2, U32, ys, rest)) == Some{Der.IntOut{ys, rest, add_u32_nat(n, 0)}} : Maybe<&2, Der.IntOut>}:
  +p1 = take_exact_go_append(ys, rest, Nil{}, 0)
  %hlen
    : {Der.take_exact(_, List.append(&2, U32, ys, rest)) == Some{Der.IntOut{ys, rest, add_u32_nat(_, 0)}} : Maybe<&2, Der.IntOut>}
  p1

# --------------------------------------------------------------------------
# Core 33-byte DER parse_int theorems over live Der.parse_int
# --------------------------------------------------------------------------

def parse_int_33_unfold(+b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>, hlen: {List.length(&2, U32, bs31) == 31n : Nat}) ->
  {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest))
   == Der.parse_int.check(Der.IntOut{b0 <> b1 <> bs31, rest, 33}) : Result<&2, &2, Der.DerError, Der.ScalarOut>}:
  +hlen33 = Equal.cong(Nat, Nat, k => 2n+k, List.length(&2, U32, bs31), 31n, hlen)
  +tk = take_exact_exact_len(b0 <> b1 <> bs31, rest, 33n, hlen33)
  Equal.cong(Maybe<&2, Der.IntOut>, Result<&2, &2, Der.DerError, Der.ScalarOut>, m => Der.parse_int.taken(m),
    Der.take_exact(33n, List.append(&2, U32, b0 <> b1 <> bs31, rest)),
    Some{Der.IntOut{b0 <> b1 <> bs31, rest, 33}},
    tk)

def parse_int_33_nonzero_b0_pf(+b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>,
  hlen: {List.length(&2, U32, bs31) == 31n : Nat},
  hnz: {U32.is_eq(b0, 0) == False{} : Bool}) ->
  {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)) == Fail{Der.OutOfRange{}} : Result<&2, &2, Der.DerError, Der.ScalarOut>}:
  +u = parse_int_33_unfold(b0, b1, bs31, rest, hlen)
  +c = Equal.cong(Bool, Result<&2, &2, Der.DerError, Der.ScalarOut>,
    eq0 => Der.parse_int.check.width(Bool.not(eq0), b0, b1 <> bs31, rest, 33),
    U32.is_eq(b0, 0), False{}, hnz)
  Equal.trans(Result<&2, &2, Der.DerError, Der.ScalarOut>,
    Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
    Der.parse_int.check(Der.IntOut{b0 <> b1 <> bs31, rest, 33}),
    Fail{Der.OutOfRange{}},
    u, c)

def parse_int_33_low_b1_pf(+b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>,
  hlen: {List.length(&2, U32, bs31) == 31n : Nat},
  hz: {U32.is_eq(b0, 0) == True{} : Bool},
  hlo: {Der.high_bit(b1) == False{} : Bool}) ->
  {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)) == Fail{Der.RedundantZero{}} : Result<&2, &2, Der.DerError, Der.ScalarOut>}:
  +u = parse_int_33_unfold(b0, b1, bs31, rest, hlen)
  +eb0 = u32_is_eq_true_implies_eq(b0, 0, hz)
  +c1 = Equal.cong(U32, Result<&2, &2, Der.DerError, Der.ScalarOut>,
    x => Der.parse_int.check(Der.IntOut{x <> b1 <> bs31, rest, 33}),
    b0, 0, eb0)
  +c2 = Equal.cong(Bool, Result<&2, &2, Der.DerError, Der.ScalarOut>,
    hi => Der.parse_int.second(0, b1 <> bs31, rest, Der.bool_not(hi), 33n),
    Der.high_bit(b1), False{}, hlo)
  Equal.trans(Result<&2, &2, Der.DerError, Der.ScalarOut>,
    Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
    Der.parse_int.check(Der.IntOut{0 <> b1 <> bs31, rest, 33}),
    Fail{Der.RedundantZero{}},
    Equal.trans(Result<&2, &2, Der.DerError, Der.ScalarOut>,
      Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
      Der.parse_int.check(Der.IntOut{b0 <> b1 <> bs31, rest, 33}),
      Der.parse_int.check(Der.IntOut{0 <> b1 <> bs31, rest, 33}),
      u, c1),
    c2)

def parse_int_33_done_b0_zero_go(+eq0: Bool, +b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>, +out: Der.ScalarOut,
  heq: {U32.is_eq(b0, 0) == eq0 : Bool},
  hlen: {List.length(&2, U32, bs31) == 31n : Nat},
  hdone: {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)) == Done{out} : Result<&2, &2, Der.DerError, Der.ScalarOut>}) ->
  {U32.is_eq(b0, 0) == True{} : Bool}:
  match eq0:
    case True{}:
      heq
    case False{}:
      +hfail = parse_int_33_nonzero_b0_pf(b0, b1, bs31, rest, hlen, heq)
      +contra = Equal.trans(Result<&2, &2, Der.DerError, Der.ScalarOut>,
        Fail{Der.OutOfRange{}},
        Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
        Done{out},
        Equal.sym(Result<&2, &2, Der.DerError, Der.ScalarOut>,
          Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
          Fail{Der.OutOfRange{}}, hfail),
        hdone)
      absurd_false_eq_true({U32.is_eq(b0, 0) == True{} : Bool},
        Equal.cong(Result<&2, &2, Der.DerError, Der.ScalarOut>, Bool, is_done_scalar, Fail{Der.OutOfRange{}}, Done{out}, contra))

def parse_int_33_done_hi_b1_go(+hi: Bool, +b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>, +out: Der.ScalarOut,
  hhi: {Der.high_bit(b1) == hi : Bool},
  hz: {U32.is_eq(b0, 0) == True{} : Bool},
  hlen: {List.length(&2, U32, bs31) == 31n : Nat},
  hdone: {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)) == Done{out} : Result<&2, &2, Der.DerError, Der.ScalarOut>}) ->
  {Der.high_bit(b1) == True{} : Bool}:
  match hi:
    case True{}:
      hhi
    case False{}:
      +hfail = parse_int_33_low_b1_pf(b0, b1, bs31, rest, hlen, hz, hhi)
      +contra = Equal.trans(Result<&2, &2, Der.DerError, Der.ScalarOut>,
        Fail{Der.RedundantZero{}},
        Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
        Done{out},
        Equal.sym(Result<&2, &2, Der.DerError, Der.ScalarOut>,
          Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)),
          Fail{Der.RedundantZero{}}, hfail),
        hdone)
      absurd_false_eq_true({Der.high_bit(b1) == True{} : Bool},
        Equal.cong(Result<&2, &2, Der.DerError, Der.ScalarOut>, Bool, is_done_scalar, Fail{Der.RedundantZero{}}, Done{out}, contra))

def parse_int_33_done_implies_b0_zero_pf(+b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>, +out: Der.ScalarOut,
  hlen: {List.length(&2, U32, bs31) == 31n : Nat},
  hdone: {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)) == Done{out} : Result<&2, &2, Der.DerError, Der.ScalarOut>}) ->
  {b0 == 0 : U32}:
  u32_is_eq_true_implies_eq(b0, 0, parse_int_33_done_b0_zero_go(U32.is_eq(b0, 0), b0, b1, bs31, rest, out, {==}, hlen, hdone))

def parse_int_33_done_implies_high_bit_pf(+b0: U32, +b1: U32, +bs31: +List<U32>, +rest: +List<U32>, +out: Der.ScalarOut,
  +hlen: {List.length(&2, U32, bs31) == 31n : Nat},
  +hdone: {Der.parse_int(2 <> 33 <> List.append(&2, U32, b0 <> b1 <> bs31, rest)) == Done{out} : Result<&2, &2, Der.DerError, Der.ScalarOut>}) ->
  {Der.high_bit(b1) == True{} : Bool}:
  +hz = parse_int_33_done_b0_zero_go(U32.is_eq(b0, 0), b0, b1, bs31, rest, out, {==}, hlen, hdone)
  parse_int_33_done_hi_b1_go(Der.high_bit(b1), b0, b1, bs31, rest, out, {==}, hz, hlen, hdone)
