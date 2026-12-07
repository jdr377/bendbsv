import Base
import ./bump_validate.bend as BumpValidate
import ../primitives/u64.bend as U64

# ==============================================================================
# Universal BUMP marked_all_present & root slot-0 uniqueness proofs
# (bsv-plan-proof-spv-der-script-core)
#
# Proves over live production BumpValidate (pkgs/merkle/bump_validate.bend):
#   1. Structural list induction over marked: +List<U64.U64> showing that
#      BumpValidate.marked_all_present(marked, nodes, h) == Done{True{}}
#      implies EVERY element m in marked — including the final / sole element —
#      satisfies is_some_node_hash(find_node(nodes, shr_repeated(h, m))) == True{}.
#   2. At the root level (h == th), whenever reduce_tree.slot0(nodes, bh, th32)
#      succeeds AND marked_all_present(marked, nodes, th) == Done{True{}},
#      every marked element m reduces to offset U64{0, 0}:
#      BumpValidate.shr_repeated(th, m) == U64.U64{0, 0}.
#   3. reduce_tree.slot0 rejects empty maps, multi-entry maps, and NodeDup
#      entries, and succeeds ONLY when current is a singleton NodeHash at
#      offset U64{0, 0}.
# ==============================================================================

# --------------------------------------------------------------------------
# Predicates & discrimination helpers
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

def is_done_bool(r: Result<&2, &2, BumpValidate.BumpValidateError, Bool>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def is_done_ok(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>) -> Bool:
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

def is_some_node_hash(r: Maybe<BumpValidate.Node>) -> Bool:
  match r:
    case Some{BumpValidate.NodeHash{_, _, _}}:
      True{}
    case _:
      False{}

def is_singleton_zero_hash(xs: +List<BumpValidate.Node>) -> Bool:
  match xs:
    case BumpValidate.NodeHash{U64.U64{0, 0}, _, _} <> Nil{}:
      True{}
    case _:
      False{}

def mem_u64_go(c: Cmp, tail_res: Bool) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      tail_res

# Membership of a U64 offset in a marked list (structural on the list).
def mem_u64(+m: U64.U64, +xs: +List<U64.U64>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{+h, +t}:
      mem_u64_go(U64.cmp_u64(m, h), mem_u64(m, t))

# --------------------------------------------------------------------------
# Word / U32 / U64 comparison-EQ implies structural equality
# --------------------------------------------------------------------------

def bool_cmp_eq_implies_eq(+a: Bool, +b: Bool, h: {Bool.cmp(a, b) == EQ{} : Cmp}) -> {a == b : Bool}:
  match a b:
    case False{} False{}: {==}
    case True{} True{}: {==}
    case False{} True{}:
      absurd_false_eq_true({False{} == True{} : Bool}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case True{} False{}:
      absurd_false_eq_true({True{} == False{} : Bool}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def cmp_fin_eq_tail(+ab: Bool, +bb: Bool, +ord: Cmp, h: {Word.cmp.fin(ab, bb, ord) == EQ{} : Cmp}) -> {ord == EQ{} : Cmp}:
  match ord:
    case EQ{}: {==}
    case LT{}:
      absurd_false_eq_true({LT{} == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case GT{}:
      absurd_false_eq_true({GT{} == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def cmp_fin_eq_head(+ab: Bool, +bb: Bool, +ord: Cmp, h: {Word.cmp.fin(ab, bb, ord) == EQ{} : Cmp}) -> {Bool.cmp(ab, bb) == EQ{} : Cmp}:
  match ord:
    case EQ{}: h
    case LT{}:
      absurd_false_eq_true({Bool.cmp(ab, bb) == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case GT{}:
      absurd_false_eq_true({Bool.cmp(ab, bb) == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def wcon_eq(+p: Nat, +h1: Bool, +h2: Bool, +t1: Word(p), +t2: Word(p), ph: {h1 == h2 : Bool}, pt: {t1 == t2 : Word(p)}) -> {WCon{h1, t1} == WCon{h2, t2} : Word(1n+p)}:
  Equal.trans(Word(1n+p),
    WCon{h1, t1}, WCon{h2, t1}, WCon{h2, t2},
    Equal.cong(Bool, Word(1n+p), h => WCon{h, t1}, h1, h2, ph),
    Equal.cong(Word(p), Word(1n+p), t => WCon{h2, t}, t1, t2, pt))

def word_cmp_eq_implies_eq(+n: Nat, +a: Word(n), +b: Word(n), +h: {Word.cmp(n, a, b) == EQ{} : Cmp}) -> {a == b : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n+p:
      match a b:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          +ht = cmp_fin_eq_tail(ab, bb, Word.cmp(p, at, bt), h)
          +hh = cmp_fin_eq_head(ab, bb, Word.cmp(p, at, bt), h)
          wcon_eq(p, ab, bb, at, bt, bool_cmp_eq_implies_eq(ab, bb, hh), word_cmp_eq_implies_eq(p, at, bt, ht))

def u32_cmp_eq_implies_eq(+a: U32, +b: U32, h: {U32.cmp(a, b) == EQ{} : Cmp}) -> {a == b : U32}:
  match a b:
    case U32{+aw} U32{+bw}:
      Equal.cong(Word(32n), U32, w => U32{w}, aw, bw, word_cmp_eq_implies_eq(32n, aw, bw, h))

def cmp_lo_go_eq_hi(+c_hi: Cmp, +lx: U32, +ly: U32, h: {U64.cmp_lo_go(c_hi, lx, ly) == EQ{} : Cmp}) -> {c_hi == EQ{} : Cmp}:
  match c_hi:
    case EQ{}: {==}
    case LT{}:
      absurd_false_eq_true({LT{} == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case GT{}:
      absurd_false_eq_true({GT{} == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def cmp_lo_go_eq_lo(+c_hi: Cmp, +lx: U32, +ly: U32, h: {U64.cmp_lo_go(c_hi, lx, ly) == EQ{} : Cmp}) -> {U32.cmp(lx, ly) == EQ{} : Cmp}:
  match c_hi:
    case EQ{}: h
    case LT{}:
      absurd_false_eq_true({U32.cmp(lx, ly) == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, LT{}, EQ{}, h))
    case GT{}:
      absurd_false_eq_true({U32.cmp(lx, ly) == EQ{} : Cmp}, Equal.cong(Cmp, Bool, is_eq_cmp, GT{}, EQ{}, h))

def u64_cmp_eq_implies_eq(+x: U64.U64, +y: U64.U64, +h: {U64.cmp_u64(x, y) == EQ{} : Cmp}) -> {x == y : U64.U64}:
  match x y:
    case U64.U64{+lx, +hx} U64.U64{+ly, +hy}:
      +ehi = u32_cmp_eq_implies_eq(hx, hy, cmp_lo_go_eq_hi(U32.cmp(hx, hy), lx, ly, h))
      +elo = u32_cmp_eq_implies_eq(lx, ly, cmp_lo_go_eq_lo(U32.cmp(hx, hy), lx, ly, h))
      Equal.trans(U64.U64,
        U64.U64{lx, hx}, U64.U64{ly, hx}, U64.U64{ly, hy},
        Equal.cong(U32, U64.U64, l => U64.U64{l, hx}, lx, ly, elo),
        Equal.cong(U32, U64.U64, hh => U64.U64{ly, hh}, hx, hy, ehi))

# --------------------------------------------------------------------------
# 1. Structural list induction for BumpValidate.marked_all_present
# --------------------------------------------------------------------------

def marked_go_found_hash_pf(+rest: +List<U64.U64>, +current: +List<BumpValidate.Node>, +h: Nat, found: Maybe<BumpValidate.Node>,
  hok: {BumpValidate.marked_all_present.go(rest, current, h, found) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>}) ->
  {is_some_node_hash(found) == True{} : Bool}:
  match rest found:
    case Nil{} Some{BumpValidate.NodeHash{_, _, _}}:
      {==}
    case Con{_, _} Some{BumpValidate.NodeHash{_, _, _}}:
      {==}
    case Nil{} None{}:
      absurd_false_eq_true({False{} == True{} : Bool},
        Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, Bool>, Bool, is_done_bool, Fail{BumpValidate.MissingSibling{}}, Done{True{}}, hok))
    case Nil{} Some{BumpValidate.NodeDup{_}}:
      absurd_false_eq_true({False{} == True{} : Bool},
        Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, Bool>, Bool, is_done_bool, Fail{BumpValidate.MissingSibling{}}, Done{True{}}, hok))
    case Con{_, _} None{}:
      absurd_false_eq_true({False{} == True{} : Bool},
        Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, Bool>, Bool, is_done_bool, Fail{BumpValidate.MissingSibling{}}, Done{True{}}, hok))
    case Con{_, _} Some{BumpValidate.NodeDup{_}}:
      absurd_false_eq_true({False{} == True{} : Bool},
        Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, Bool>, Bool, is_done_bool, Fail{BumpValidate.MissingSibling{}}, Done{True{}}, hok))

def marked_go_tail_ok_pf(+m0: U64.U64, +tail: +List<U64.U64>, +current: +List<BumpValidate.Node>, +h: Nat, found: Maybe<BumpValidate.Node>,
  hok: {BumpValidate.marked_all_present.go(Con{m0, tail}, current, h, found) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>}) ->
  {BumpValidate.marked_all_present.go(tail, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m0))) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>}:
  match found:
    case Some{BumpValidate.NodeHash{_, _, _}}:
      hok
    case None{}:
      absurd_false_eq_true(
        {BumpValidate.marked_all_present.go(tail, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m0))) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>},
        Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, Bool>, Bool, is_done_bool, Fail{BumpValidate.MissingSibling{}}, Done{True{}}, hok))
    case Some{BumpValidate.NodeDup{_}}:
      absurd_false_eq_true(
        {BumpValidate.marked_all_present.go(tail, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m0))) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>},
        Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, Bool>, Bool, is_done_bool, Fail{BumpValidate.MissingSibling{}}, Done{True{}}, hok))

def mem_head_split(+c: Cmp, +m: U64.U64, +h0: U64.U64, +tail: +List<U64.U64>, +current: +List<BumpValidate.Node>, +h: Nat,
  hc: {U64.cmp_u64(m, h0) == c : Cmp},
  hmem: {mem_u64(m, Con{h0, tail}) == True{} : Bool},
  hhead: {is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, h0))) == True{} : Bool},
  htail: {mem_u64(m, tail) == True{} : Bool} -> {is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}) ->
  {is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}:
  match c:
    case EQ{}:
      +eqm = u64_cmp_eq_implies_eq(m, h0, hc)
      Equal.trans(Bool,
        is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))),
        is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, h0))),
        True{},
        Equal.cong(U64.U64, Bool, x => is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, x))), m, h0, eqm),
        hhead)
    case LT{}:
      +hmem2 = Equal.trans(Bool,
        mem_u64(m, tail),
        mem_u64(m, Con{h0, tail}),
        True{},
        Equal.sym(Bool,
          mem_u64(m, Con{h0, tail}),
          mem_u64(m, tail),
          Equal.cong(Cmp, Bool, ord => mem_u64_go(ord, mem_u64(m, tail)), U64.cmp_u64(m, h0), LT{}, hc)),
        hmem)
      htail(hmem2)
    case GT{}:
      +hmem2 = Equal.trans(Bool,
        mem_u64(m, tail),
        mem_u64(m, Con{h0, tail}),
        True{},
        Equal.sym(Bool,
          mem_u64(m, Con{h0, tail}),
          mem_u64(m, tail),
          Equal.cong(Cmp, Bool, ord => mem_u64_go(ord, mem_u64(m, tail)), U64.cmp_u64(m, h0), GT{}, hc)),
        hmem)
      htail(hmem2)

def marked_go_mem_pf(+rest: +List<U64.U64>, +current: +List<BumpValidate.Node>, +h: Nat, found: Maybe<BumpValidate.Node>, +m: U64.U64,
  +hok: {BumpValidate.marked_all_present.go(rest, current, h, found) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>},
  +hmem: {mem_u64(m, rest) == True{} : Bool}) ->
  {is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}:
  match rest:
    case Nil{}:
      absurd_false_eq_true({is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}, hmem)
    case Con{+h0, +tail}:
      +htail_ok = marked_go_tail_ok_pf(h0, tail, current, h, found, hok)
      +hhead = marked_go_found_hash_pf(tail, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, h0)), htail_ok)
      mem_head_split(U64.cmp_u64(m, h0), m, h0, tail, current, h, {==}, hmem, hhead,
        hm => marked_go_mem_pf(tail, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, h0)), m, htail_ok, hm))

def marked_all_present_sound_pf(+marked: +List<U64.U64>, +current: +List<BumpValidate.Node>, +h: Nat, +m: U64.U64,
  +hok: {BumpValidate.marked_all_present(marked, current, h) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>},
  +hmem: {mem_u64(m, marked) == True{} : Bool}) ->
  {is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}:
  match marked:
    case Nil{}:
      absurd_false_eq_true({is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}, hmem)
    case Con{+h0, +rest}:
      +hhead = marked_go_found_hash_pf(rest, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, h0)), hok)
      mem_head_split(U64.cmp_u64(m, h0), m, h0, rest, current, h, {==}, hmem, hhead,
        hm => marked_go_mem_pf(rest, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, h0)), m, hok, hm))

def marked_sole_present_pf(+m: U64.U64, +current: +List<BumpValidate.Node>, +h: Nat,
  hok: {BumpValidate.marked_all_present([m], current, h) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>}) ->
  {is_some_node_hash(BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m))) == True{} : Bool}:
  marked_go_found_hash_pf(Nil{}, current, h, BumpValidate.find_node(current, BumpValidate.shr_repeated(h, m)), hok)

# --------------------------------------------------------------------------
# 2. Root-level slot0 uniqueness & offset-0 reduction for every marked txid
# --------------------------------------------------------------------------

def find_node_singleton_zero_go(+c: Cmp, +off: U64.U64, +mk: Bool, +hash: +List<U32>,
  hc: {U64.cmp_u64(U64.U64{0, 0}, off) == c : Cmp},
  hfound: {is_some_node_hash(BumpValidate.find_node([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off)) == True{} : Bool}) ->
  {off == U64.U64{0, 0} : U64.U64}:
  match c:
    case EQ{}:
      Equal.sym(U64.U64, U64.U64{0, 0}, off, u64_cmp_eq_implies_eq(U64.U64{0, 0}, off, hc))
    case LT{}:
      +c_f = Equal.cong(Cmp, Bool, ord => is_some_node_hash(BumpValidate.find_node.go([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off, ord)),
        U64.cmp_u64(U64.U64{0, 0}, off), LT{}, hc)
      absurd_false_eq_true({off == U64.U64{0, 0} : U64.U64},
        Equal.trans(Bool, False{}, is_some_node_hash(BumpValidate.find_node([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off)), True{},
          Equal.sym(Bool, is_some_node_hash(BumpValidate.find_node([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off)), False{}, c_f),
          hfound))
    case GT{}:
      +c_f = Equal.cong(Cmp, Bool, ord => is_some_node_hash(BumpValidate.find_node.go([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off, ord)),
        U64.cmp_u64(U64.U64{0, 0}, off), GT{}, hc)
      absurd_false_eq_true({off == U64.U64{0, 0} : U64.U64},
        Equal.trans(Bool, False{}, is_some_node_hash(BumpValidate.find_node([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off)), True{},
          Equal.sym(Bool, is_some_node_hash(BumpValidate.find_node([BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], off)), False{}, c_f),
          hfound))

def slot0_done_absurd(R: Type, +current: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32, +ok: BumpValidate.ValidateOk,
  hf: {BumpValidate.reduce_tree.slot0(current, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>},
  hslot: {BumpValidate.reduce_tree.slot0(current, bh, th) == Done{ok} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}) -> R:
  +hfd = Equal.trans(Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
    Fail{BumpValidate.BadOffset{}}, BumpValidate.reduce_tree.slot0(current, bh, th), Done{ok},
    Equal.sym(Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
      BumpValidate.reduce_tree.slot0(current, bh, th), Fail{BumpValidate.BadOffset{}}, hf),
    hslot)
  +hd = Equal.cong(Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, Bool, is_done_ok,
    Fail{BumpValidate.BadOffset{}}, Done{ok}, hfd)
  absurd_false_eq_true(R, hd)

def slot0_nonzero_hi(+w: Word(32n), +mk: Bool, +hash: +List<U32>, +tail: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32) ->
  {U32.is_eq(U32{w}, 0) == False{} : Bool} ->
    {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, U32{w}}, mk, hash} <> tail, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}:
  WCon{+b0, t1} = w
  match b0:
    case True{}: _h => {==}
    case False{}:
      WCon{+b1, t2} = t1
      match b1:
        case True{}: _h => {==}
        case False{}:
          WCon{+b2, t3} = t2
          match b2:
            case True{}: _h => {==}
            case False{}:
              WCon{+b3, t4} = t3
              match b3:
                case True{}: _h => {==}
                case False{}:
                  WCon{+b4, t5} = t4
                  match b4:
                    case True{}: _h => {==}
                    case False{}:
                      WCon{+b5, t6} = t5
                      match b5:
                        case True{}: _h => {==}
                        case False{}:
                          WCon{+b6, t7} = t6
                          match b6:
                            case True{}: _h => {==}
                            case False{}:
                              WCon{+b7, t8} = t7
                              match b7:
                                case True{}: _h => {==}
                                case False{}:
                                  WCon{+b8, t9} = t8
                                  match b8:
                                    case True{}: _h => {==}
                                    case False{}:
                                      WCon{+b9, t10} = t9
                                      match b9:
                                        case True{}: _h => {==}
                                        case False{}:
                                          WCon{+b10, t11} = t10
                                          match b10:
                                            case True{}: _h => {==}
                                            case False{}:
                                              WCon{+b11, t12} = t11
                                              match b11:
                                                case True{}: _h => {==}
                                                case False{}:
                                                  WCon{+b12, t13} = t12
                                                  match b12:
                                                    case True{}: _h => {==}
                                                    case False{}:
                                                      WCon{+b13, t14} = t13
                                                      match b13:
                                                        case True{}: _h => {==}
                                                        case False{}:
                                                          WCon{+b14, t15} = t14
                                                          match b14:
                                                            case True{}: _h => {==}
                                                            case False{}:
                                                              WCon{+b15, t16} = t15
                                                              match b15:
                                                                case True{}: _h => {==}
                                                                case False{}:
                                                                  WCon{+b16, t17} = t16
                                                                  match b16:
                                                                    case True{}: _h => {==}
                                                                    case False{}:
                                                                      WCon{+b17, t18} = t17
                                                                      match b17:
                                                                        case True{}: _h => {==}
                                                                        case False{}:
                                                                          WCon{+b18, t19} = t18
                                                                          match b18:
                                                                            case True{}: _h => {==}
                                                                            case False{}:
                                                                              WCon{+b19, t20} = t19
                                                                              match b19:
                                                                                case True{}: _h => {==}
                                                                                case False{}:
                                                                                  WCon{+b20, t21} = t20
                                                                                  match b20:
                                                                                    case True{}: _h => {==}
                                                                                    case False{}:
                                                                                      WCon{+b21, t22} = t21
                                                                                      match b21:
                                                                                        case True{}: _h => {==}
                                                                                        case False{}:
                                                                                          WCon{+b22, t23} = t22
                                                                                          match b22:
                                                                                            case True{}: _h => {==}
                                                                                            case False{}:
                                                                                              WCon{+b23, t24} = t23
                                                                                              match b23:
                                                                                                case True{}: _h => {==}
                                                                                                case False{}:
                                                                                                  WCon{+b24, t25} = t24
                                                                                                  match b24:
                                                                                                    case True{}: _h => {==}
                                                                                                    case False{}:
                                                                                                      WCon{+b25, t26} = t25
                                                                                                      match b25:
                                                                                                        case True{}: _h => {==}
                                                                                                        case False{}:
                                                                                                          WCon{+b26, t27} = t26
                                                                                                          match b26:
                                                                                                            case True{}: _h => {==}
                                                                                                            case False{}:
                                                                                                              WCon{+b27, t28} = t27
                                                                                                              match b27:
                                                                                                                case True{}: _h => {==}
                                                                                                                case False{}:
                                                                                                                  WCon{+b28, t29} = t28
                                                                                                                  match b28:
                                                                                                                    case True{}: _h => {==}
                                                                                                                    case False{}:
                                                                                                                      WCon{+b29, t30} = t29
                                                                                                                      match b29:
                                                                                                                        case True{}: _h => {==}
                                                                                                                        case False{}:
                                                                                                                          WCon{+b30, t31} = t30
                                                                                                                          match b30:
                                                                                                                            case True{}: _h => {==}
                                                                                                                            case False{}:
                                                                                                                              WCon{+b31, t32} = t31
                                                                                                                              match b31:
                                                                                                                                case True{}: _h => {==}
                                                                                                                                case False{}:
                                                                                                                                  match t32:
                                                                                                                                    case WNil{}:
                                                                                                                                      h => absurd_false_eq_true({BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash} <> tail, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}, Equal.sym(Bool, True{}, False{}, h))

def slot0_nonzero_lo(+w: Word(32n), +hi: U32, +mk: Bool, +hash: +List<U32>, +tail: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32) ->
  {U32.is_eq(U32{w}, 0) == False{} : Bool} ->
    {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{U32{w}, hi}, mk, hash} <> tail, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}:
  WCon{+b0, t1} = w
  match b0:
    case True{}: _h => {==}
    case False{}:
      WCon{+b1, t2} = t1
      match b1:
        case True{}: _h => {==}
        case False{}:
          WCon{+b2, t3} = t2
          match b2:
            case True{}: _h => {==}
            case False{}:
              WCon{+b3, t4} = t3
              match b3:
                case True{}: _h => {==}
                case False{}:
                  WCon{+b4, t5} = t4
                  match b4:
                    case True{}: _h => {==}
                    case False{}:
                      WCon{+b5, t6} = t5
                      match b5:
                        case True{}: _h => {==}
                        case False{}:
                          WCon{+b6, t7} = t6
                          match b6:
                            case True{}: _h => {==}
                            case False{}:
                              WCon{+b7, t8} = t7
                              match b7:
                                case True{}: _h => {==}
                                case False{}:
                                  WCon{+b8, t9} = t8
                                  match b8:
                                    case True{}: _h => {==}
                                    case False{}:
                                      WCon{+b9, t10} = t9
                                      match b9:
                                        case True{}: _h => {==}
                                        case False{}:
                                          WCon{+b10, t11} = t10
                                          match b10:
                                            case True{}: _h => {==}
                                            case False{}:
                                              WCon{+b11, t12} = t11
                                              match b11:
                                                case True{}: _h => {==}
                                                case False{}:
                                                  WCon{+b12, t13} = t12
                                                  match b12:
                                                    case True{}: _h => {==}
                                                    case False{}:
                                                      WCon{+b13, t14} = t13
                                                      match b13:
                                                        case True{}: _h => {==}
                                                        case False{}:
                                                          WCon{+b14, t15} = t14
                                                          match b14:
                                                            case True{}: _h => {==}
                                                            case False{}:
                                                              WCon{+b15, t16} = t15
                                                              match b15:
                                                                case True{}: _h => {==}
                                                                case False{}:
                                                                  WCon{+b16, t17} = t16
                                                                  match b16:
                                                                    case True{}: _h => {==}
                                                                    case False{}:
                                                                      WCon{+b17, t18} = t17
                                                                      match b17:
                                                                        case True{}: _h => {==}
                                                                        case False{}:
                                                                          WCon{+b18, t19} = t18
                                                                          match b18:
                                                                            case True{}: _h => {==}
                                                                            case False{}:
                                                                              WCon{+b19, t20} = t19
                                                                              match b19:
                                                                                case True{}: _h => {==}
                                                                                case False{}:
                                                                                  WCon{+b20, t21} = t20
                                                                                  match b20:
                                                                                    case True{}: _h => {==}
                                                                                    case False{}:
                                                                                      WCon{+b21, t22} = t21
                                                                                      match b21:
                                                                                        case True{}: _h => {==}
                                                                                        case False{}:
                                                                                          WCon{+b22, t23} = t22
                                                                                          match b22:
                                                                                            case True{}: _h => {==}
                                                                                            case False{}:
                                                                                              WCon{+b23, t24} = t23
                                                                                              match b23:
                                                                                                case True{}: _h => {==}
                                                                                                case False{}:
                                                                                                  WCon{+b24, t25} = t24
                                                                                                  match b24:
                                                                                                    case True{}: _h => {==}
                                                                                                    case False{}:
                                                                                                      WCon{+b25, t26} = t25
                                                                                                      match b25:
                                                                                                        case True{}: _h => {==}
                                                                                                        case False{}:
                                                                                                          WCon{+b26, t27} = t26
                                                                                                          match b26:
                                                                                                            case True{}: _h => {==}
                                                                                                            case False{}:
                                                                                                              WCon{+b27, t28} = t27
                                                                                                              match b27:
                                                                                                                case True{}: _h => {==}
                                                                                                                case False{}:
                                                                                                                  WCon{+b28, t29} = t28
                                                                                                                  match b28:
                                                                                                                    case True{}: _h => {==}
                                                                                                                    case False{}:
                                                                                                                      WCon{+b29, t30} = t29
                                                                                                                      match b29:
                                                                                                                        case True{}: _h => {==}
                                                                                                                        case False{}:
                                                                                                                          WCon{+b30, t31} = t30
                                                                                                                          match b30:
                                                                                                                            case True{}: _h => {==}
                                                                                                                            case False{}:
                                                                                                                              WCon{+b31, t32} = t31
                                                                                                                              match b31:
                                                                                                                                case True{}: _h => {==}
                                                                                                                                case False{}:
                                                                                                                                  match t32:
                                                                                                                                    case WNil{}:
                                                                                                                                      h => absurd_false_eq_true({BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}, Equal.sym(Bool, True{}, False{}, h))

def cmp_is_eq_true_implies_eq(+c: Cmp, h: {Cmp.is_eq(c) == True{} : Bool}) -> {c == EQ{} : Cmp}:
  match c:
    case EQ{}: {==}
    case LT{}: absurd_false_eq_true({LT{} == EQ{} : Cmp}, h)
    case GT{}: absurd_false_eq_true({GT{} == EQ{} : Cmp}, h)

def u32_is_zero_eq_pf(+u: U32, h: {U32.is_eq(u, 0) == True{} : Bool}) -> {u == 0 : U32}:
  u32_cmp_eq_implies_eq(u, 0, cmp_is_eq_true_implies_eq(U32.cmp(u, 0), h))

def slot0_done_tail_nil(+tail: +List<BumpValidate.Node>, +mk: Bool, +hash: +List<U32>, +bh: U64.U64, +th: U32, +ok: BumpValidate.ValidateOk,
  hslot0: {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash} <> tail, bh, th) == Done{ok} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}) ->
  {tail == Nil{} : +List<BumpValidate.Node>}:
  match tail:
    case Nil{}:
      {==}
    case n2 <> rest:
      slot0_done_absurd({n2 <> rest == Nil{} : +List<BumpValidate.Node>},
        BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash} <> n2 <> rest, bh, th, ok, {==}, hslot0)

def slot0_done_hi_go(+eq_hi: Bool, +hi: U32, +mk: Bool, +hash: +List<U32>, +tail: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32, +ok: BumpValidate.ValidateOk,
  heq: {U32.is_eq(hi, 0) == eq_hi : Bool},
  hslot: {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail, bh, th) == Done{ok} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}) ->
  {BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail == [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}] : +List<BumpValidate.Node>}:
  match eq_hi:
    case True{}:
      +hhi0 = u32_is_zero_eq_pf(hi, heq)
      +hslot0 = Equal.trans(Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
        BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash} <> tail, bh, th),
        BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail, bh, th),
        Done{ok},
        Equal.cong(U32, Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
          z => BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, z}, mk, hash} <> tail, bh, th),
          0, hi, Equal.sym(U32, hi, 0, hhi0)),
        hslot)
      +htail0 = slot0_done_tail_nil(tail, mk, hash, bh, th, ok, hslot0)
      Equal.trans(+List<BumpValidate.Node>,
        BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail,
        BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash} <> tail,
        [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}],
        Equal.cong(U32, +List<BumpValidate.Node>, z => BumpValidate.NodeHash{U64.U64{0, z}, mk, hash} <> tail, hi, 0, hhi0),
        Equal.cong(+List<BumpValidate.Node>, +List<BumpValidate.Node>, z => BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash} <> z, tail, Nil{}, htail0))
    case False{}:
      match hi:
        case U32{hw}:
          slot0_done_absurd({BumpValidate.NodeHash{U64.U64{0, U32{hw}}, mk, hash} <> tail == [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}] : +List<BumpValidate.Node>},
            BumpValidate.NodeHash{U64.U64{0, U32{hw}}, mk, hash} <> tail, bh, th, ok,
            slot0_nonzero_hi(hw, mk, hash, tail, bh, th, heq), hslot)

def slot0_done_lo_go(+eq_lo: Bool, +lo: U32, +hi: U32, +mk: Bool, +hash: +List<U32>, +tail: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32, +ok: BumpValidate.ValidateOk,
  heq: {U32.is_eq(lo, 0) == eq_lo : Bool},
  hslot: {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail, bh, th) == Done{ok} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}) ->
  {BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail == [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}] : +List<BumpValidate.Node>}:
  match eq_lo:
    case True{}:
      +hlo0 = u32_is_zero_eq_pf(lo, heq)
      +hslot0 = Equal.trans(Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
        BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail, bh, th),
        BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail, bh, th),
        Done{ok},
        Equal.cong(U32, Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
          z => BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{z, hi}, mk, hash} <> tail, bh, th),
          0, lo, Equal.sym(U32, lo, 0, hlo0)),
        hslot)
      Equal.trans(+List<BumpValidate.Node>,
        BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail,
        BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> tail,
        [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}],
        Equal.cong(U32, +List<BumpValidate.Node>, z => BumpValidate.NodeHash{U64.U64{z, hi}, mk, hash} <> tail, lo, 0, hlo0),
        slot0_done_hi_go(U32.is_eq(hi, 0), hi, mk, hash, tail, bh, th, ok, {==}, hslot0))
    case False{}:
      match lo:
        case U32{lw}:
          slot0_done_absurd({BumpValidate.NodeHash{U64.U64{U32{lw}, hi}, mk, hash} <> tail == [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}] : +List<BumpValidate.Node>},
            BumpValidate.NodeHash{U64.U64{U32{lw}, hi}, mk, hash} <> tail, bh, th, ok,
            slot0_nonzero_lo(lw, hi, mk, hash, tail, bh, th, heq), hslot)

def slot0_only_singleton_zero_pf(+current: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32, +ok: BumpValidate.ValidateOk,
  hslot: {BumpValidate.reduce_tree.slot0(current, bh, th) == Done{ok} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}) ->
  {is_singleton_zero_hash(current) == True{} : Bool}:
  match current:
    case Nil{}:
      slot0_done_absurd({False{} == True{} : Bool}, Nil{}, bh, th, ok, {==}, hslot)
    case BumpValidate.NodeDup{+off} <> tail:
      slot0_done_absurd({False{} == True{} : Bool}, BumpValidate.NodeDup{off} <> tail, bh, th, ok, {==}, hslot)
    case BumpValidate.NodeHash{U64.U64{+lo, +hi}, +mk, +hash} <> tail:
      +hcur = slot0_done_lo_go(U32.is_eq(lo, 0), lo, hi, mk, hash, tail, bh, th, ok, {==}, hslot)
      Equal.cong(+List<BumpValidate.Node>, Bool, is_singleton_zero_hash,
        BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail,
        [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], hcur)

def slot0_rejects_empty_pf(+bh: U64.U64, +th: U32) ->
  {BumpValidate.reduce_tree.slot0(Nil{}, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}:
  {==}

def slot0_multi_hi_go(+eq_hi: Bool, +hi: U32, +mk: Bool, +hash: +List<U32>, +n2: BumpValidate.Node, +rest: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32,
  heq: {U32.is_eq(hi, 0) == eq_hi : Bool}) ->
  {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> n2 <> rest, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}:
  match eq_hi:
    case True{}:
      +hhi0 = u32_is_zero_eq_pf(hi, heq)
      Equal.cong(U32, Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
        z => BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, z}, mk, hash} <> n2 <> rest, bh, th),
        hi, 0, hhi0)
    case False{}:
      match hi:
        case U32{hw}:
          slot0_nonzero_hi(hw, mk, hash, n2 <> rest, bh, th, heq)

def slot0_multi_lo_go(+eq_lo: Bool, +lo: U32, +hi: U32, +mk: Bool, +hash: +List<U32>, +n2: BumpValidate.Node, +rest: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32,
  heq: {U32.is_eq(lo, 0) == eq_lo : Bool}) ->
  {BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> n2 <> rest, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}:
  match eq_lo:
    case True{}:
      +hlo0 = u32_is_zero_eq_pf(lo, heq)
      Equal.trans(Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
        BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> n2 <> rest, bh, th),
        BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{0, hi}, mk, hash} <> n2 <> rest, bh, th),
        Fail{BumpValidate.BadOffset{}},
        Equal.cong(U32, Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>,
          z => BumpValidate.reduce_tree.slot0(BumpValidate.NodeHash{U64.U64{z, hi}, mk, hash} <> n2 <> rest, bh, th),
          lo, 0, hlo0),
        slot0_multi_hi_go(U32.is_eq(hi, 0), hi, mk, hash, n2, rest, bh, th, {==}))
    case False{}:
      match lo:
        case U32{lw}:
          slot0_nonzero_lo(lw, hi, mk, hash, n2 <> rest, bh, th, heq)

def slot0_rejects_multi_pf(+n1: BumpValidate.Node, +n2: BumpValidate.Node, +rest: +List<BumpValidate.Node>, +bh: U64.U64, +th: U32) ->
  {BumpValidate.reduce_tree.slot0(n1 <> n2 <> rest, bh, th) == Fail{BumpValidate.BadOffset{}} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>}:
  match n1:
    case BumpValidate.NodeDup{_}:
      {==}
    case BumpValidate.NodeHash{U64.U64{+lo, +hi}, +mk, +hash}:
      slot0_multi_lo_go(U32.is_eq(lo, 0), lo, hi, mk, hash, n2, rest, bh, th, {==})

def marked_at_root_offset_zero_pf(+marked: +List<U64.U64>, +current: +List<BumpValidate.Node>, +th: Nat, +bh: U64.U64, +th32: U32, +ok: BumpValidate.ValidateOk, +m: U64.U64,
  hslot: {BumpValidate.reduce_tree.slot0(current, bh, th32) == Done{ok} : Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>},
  hmark: {BumpValidate.marked_all_present(marked, current, th) == Done{True{}} : Result<&2, &2, BumpValidate.BumpValidateError, Bool>},
  hmem: {mem_u64(m, marked) == True{} : Bool}) ->
  {BumpValidate.shr_repeated(th, m) == U64.U64{0, 0} : U64.U64}:
  match current:
    case Nil{}:
      slot0_done_absurd({BumpValidate.shr_repeated(th, m) == U64.U64{0, 0} : U64.U64}, Nil{}, bh, th32, ok, {==}, hslot)
    case BumpValidate.NodeDup{+off} <> tail:
      slot0_done_absurd({BumpValidate.shr_repeated(th, m) == U64.U64{0, 0} : U64.U64}, BumpValidate.NodeDup{off} <> tail, bh, th32, ok, {==}, hslot)
    case BumpValidate.NodeHash{U64.U64{+lo, +hi}, +mk, +hash} <> tail:
      +hcur = slot0_done_lo_go(U32.is_eq(lo, 0), lo, hi, mk, hash, tail, bh, th32, ok, {==}, hslot)
      +hmark0 = Equal.trans(Result<&2, &2, BumpValidate.BumpValidateError, Bool>,
        BumpValidate.marked_all_present(marked, [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], th),
        BumpValidate.marked_all_present(marked, BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail, th),
        Done{True{}},
        Equal.cong(+List<BumpValidate.Node>, Result<&2, &2, BumpValidate.BumpValidateError, Bool>,
          z => BumpValidate.marked_all_present(marked, z, th),
          [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}],
          BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail,
          Equal.sym(+List<BumpValidate.Node>, BumpValidate.NodeHash{U64.U64{lo, hi}, mk, hash} <> tail, [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], hcur)),
        hmark)
      +hfound = marked_all_present_sound_pf(marked, [BumpValidate.NodeHash{U64.U64{0, 0}, mk, hash}], th, m, hmark0, hmem)
      find_node_singleton_zero_go(U64.cmp_u64(U64.U64{0, 0}, BumpValidate.shr_repeated(th, m)), BumpValidate.shr_repeated(th, m), mk, hash, {==}, hfound)
