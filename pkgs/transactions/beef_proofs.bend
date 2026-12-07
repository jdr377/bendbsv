import Base
import ../primitives/hash.bend as Hash
import ./outpoint.bend as Prevout
import ./tx_bytes.bend as TBytes
import ./beef_wire.bend as BeefWire
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ../merkle/spv.bend as Spv
import ./beef_validate.bend as GraphValidate

# ==============================================================================
# BEEF source resolution, membership, and spent-set proofs
# (bsv-plan-beef-resolution-proof)
#
# Proves over live production GraphValidate (pkgs/transactions/beef_validate.bend):
#   1. Exactness of GraphValidate.hash_eq / list_eq:
#        - Reflexive for all byte lists.
#        - Sound: hash_eq(xs, ys, True{}) == True{} implies xs == ys.
#   2. Constructive structural list membership for GraphValidate.list_contains
#      and GraphValidate.known_contains:
#        - Completeness: any split pre ++ (x <> post) yields True{}.
#        - Soundness: True{} yields an explicit BytesSplit{pre, post} with
#          pre ++ (x <> post) == xs.
#        - Monotonicity under Cons and Append.
#   3. Complete structural characterization of GraphValidate.seen_find:
#        - SeenRawFound{n_outputs} implies an explicit SeenSplit{pre, post}
#          with pre ++ (SeenRaw{find, n_outputs} <> post) == seen (exact txid
#          and exact n_outputs).
#        - SeenAgreementFound{} implies pre ++ (SeenAgreement{find} <> post)
#          == seen (exact txid; carries no output data).
#        - SeenMissing{} implies seen_contains(seen, find) == False{} (no
#          matching entry anywhere in seen).
#   4. GraphValidate.inputs_spend:
#        - Rejects any already-spent key (for any split pre ++ (key <> post)
#          or list_contains == True{}) with ConflictingOutpoint{}.
#        - Success (InputsOk{spent_out}) implies spent_out == key <> spent
#          (preserves prior spent verbatim) and list_contains(key, spent) ==
#          False{}.
#   5. GraphValidate.inputs_resolve:
#        - Unified constructive witness extraction (verify_resolution_witness
#          == True{}) without branching assumptions: every InputsOk{spent_out}
#          yields either (a) a matching SeenRaw{ptxid, n_outputs} in seen with
#          outputs_in_range(vout, n_outputs) == True{}, (b) a matching
#          SeenAgreement{ptxid} in seen, or (c) seen_contains(seen, ptxid) ==
#          False{} and a matching ptxid in known.
#        - Branch-specific propositional witnesses for raw, seen-agreement,
#          and known-agreement resolutions.
#        - Exact spent-set extension (spent_out == spend_key(ptxid, vout) <>
#          spent) and prior-absence freshness.
#        - Agreement vout-independence: on both seen-agreement and
#          known-agreement paths, inputs_resolve reduces directly to
#          inputs_spend for every vout: U32 (no fabricated output count,
#          satoshis, or script).
#        - Negative soundness: missing from both seen and known rejects with
#          MissingDependency{}; raw out-of-range rejects with OutOfRangeVout{};
#          already-spent key never succeeds.
#   6. Arbitrary multi-input list induction for GraphValidate.resolve_inputs
#      and GraphValidate.inputs_go:
#        - Success implies spent_out == spend_keys_rev(inputs, Nil{}) ++ spent,
#          preserving every prior spent entry.
#        - Any input whose spend_key is already in spent rejects (never
#          InputsOk).
#        - Any duplicate outpoint within the same input list rejects (never
#          InputsOk).
#        - Every input in an accepted resolve_inputs carries a valid
#          resolution witness and appears in spent_out.
#
# No transaction hashes are computed and no graphs or numeric domains are
# enumerated. Remaining full-graph (multi-record BeefV2 + SPV anchor)
# obligations belong to bsv-plan-proof-beef.
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Discrimination & absurdity helpers
# ------------------------------------------------------------------------------

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      P

def absurd_false_eq_true(-P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

def is_eq_cmp(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case LT{}:
      False{}
    case GT{}:
      False{}

def is_inputs_ok(r: GraphValidate.InputsOut) -> Bool:
  match r:
    case GraphValidate.InputsOk{_}:
      True{}
    case GraphValidate.InputsFail{_}:
      False{}

def is_seen_raw_found(f: GraphValidate.SeenFind) -> Bool:
  match f:
    case GraphValidate.SeenRawFound{_}:
      True{}
    case _:
      False{}

def is_seen_agr_found(f: GraphValidate.SeenFind) -> Bool:
  match f:
    case GraphValidate.SeenAgreementFound{}:
      True{}
    case _:
      False{}

def is_seen_missing(f: GraphValidate.SeenFind) -> Bool:
  match f:
    case GraphValidate.SeenMissing{}:
      True{}
    case _:
      False{}

def seen_raw_n_outputs(f: GraphValidate.SeenFind) -> Nat:
  match f:
    case GraphValidate.SeenRawFound{n}:
      n
    case _:
      0n

def inputs_ok_spent(r: GraphValidate.InputsOut) -> +List<+List<U32>>:
  match r:
    case GraphValidate.InputsOk{spent}:
      spent
    case GraphValidate.InputsFail{_}:
      Nil{}

def inputs_fail_absurd(-P: Type, +e: GraphValidate.GraphError, +spent_out: +List<+List<U32>>,
  h: {GraphValidate.InputsFail{e} == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) -> P:
  absurd_false_eq_true(P,
    Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
      GraphValidate.InputsFail{e}, GraphValidate.InputsOk{spent_out}, h))

def inputs_ok_inj(+s1: +List<+List<U32>>, +s2: +List<+List<U32>>,
  h: {GraphValidate.InputsOk{s1} == GraphValidate.InputsOk{s2} : GraphValidate.InputsOut}) ->
  {s1 == s2 : +List<+List<U32>>}:
  Equal.cong(GraphValidate.InputsOut, +List<+List<U32>>, inputs_ok_spent,
    GraphValidate.InputsOk{s1}, GraphValidate.InputsOk{s2}, h)

# ------------------------------------------------------------------------------
# 2. Word / U32 / Nat equality reflexivity & soundness
# ------------------------------------------------------------------------------

def bool_cmp_refl(+b: Bool) -> {Bool.cmp(b, b) == EQ{} : Cmp}:
  match b:
    case False{}: {==}
    case True{}: {==}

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

def word_cmp_refl(+n: Nat, +w: Word(n)) -> {Word.cmp(n, w, w) == EQ{} : Cmp}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+p:
      match w:
        case WCon{+b, +t}:
          Equal.trans(Cmp,
            Word.cmp.fin(b, b, Word.cmp(p, t, t)),
            Word.cmp.fin(b, b, EQ{}),
            EQ{},
            Equal.cong(Cmp, Cmp, ord => Word.cmp.fin(b, b, ord), Word.cmp(p, t, t), EQ{}, word_cmp_refl(p, t)),
            bool_cmp_refl(b))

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

def cmp_is_eq_true_implies_eq(+c: Cmp, h: {Cmp.is_eq(c) == True{} : Bool}) -> {c == EQ{} : Cmp}:
  match c:
    case EQ{}: {==}
    case LT{}: absurd_false_eq_true({LT{} == EQ{} : Cmp}, h)
    case GT{}: absurd_false_eq_true({GT{} == EQ{} : Cmp}, h)

def u32_is_eq_refl(+a: U32) -> {U32.is_eq(a, a) == True{} : Bool}:
  match a:
    case U32{+aw}:
      Equal.cong(Cmp, Bool, Cmp.is_eq, Word.cmp(32n, aw, aw), EQ{}, word_cmp_refl(32n, aw))

def u32_is_eq_sound(+a: U32, +b: U32, h: {U32.is_eq(a, b) == True{} : Bool}) -> {a == b : U32}:
  match a b:
    case U32{+aw} U32{+bw}:
      +hc = cmp_is_eq_true_implies_eq(Word.cmp(32n, aw, bw), h)
      Equal.cong(Word(32n), U32, w => U32{w}, aw, bw, word_cmp_eq_implies_eq(32n, aw, bw, hc))

def nat_is_eq_refl(+n: Nat) -> {Nat.is_eq(n, n) == True{} : Bool}:
  match n:
    case 0n: {==}
    case 1n+p: nat_is_eq_refl(p)

def nat_is_eq_sound(+a: Nat, +b: Nat, h: {Nat.is_eq(a, b) == True{} : Bool}) -> {a == b : Nat}:
  match a b:
    case 0n 0n: {==}
    case 0n 1n+bp: absurd_false_eq_true({0n == 1n+bp : Nat}, h)
    case 1n+ap 0n: absurd_false_eq_true({1n+ap == 0n : Nat}, h)
    case 1n+ap 1n+bp:
      Equal.cong(Nat, Nat, k => 1n+k, ap, bp, nat_is_eq_sound(ap, bp, h))

# ------------------------------------------------------------------------------
# 3. GraphValidate.hash_eq / list_eq: reflexivity & soundness
# ------------------------------------------------------------------------------

def hash_eq_false_acc(+xs: +List<U32>, +ys: +List<U32>) -> {GraphValidate.hash_eq(xs, ys, False{}) == False{} : Bool}:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}: {==}
        case Con{_, _}: {==}
    case Con{_, t}:
      match ys:
        case Nil{}: {==}
        case Con{_, t2}:
          hash_eq_false_acc(t, t2)

def hash_eq_refl_pf(+xs: +List<U32>) -> {GraphValidate.hash_eq(xs, xs, True{}) == True{} : Bool}:
  match xs:
    case Nil{}: {==}
    case Con{+h, +t}:
      Equal.trans(Bool,
        GraphValidate.hash_eq(t, t, U32.is_eq(h, h)),
        GraphValidate.hash_eq(t, t, True{}),
        True{},
        Equal.cong(Bool, Bool, b => GraphValidate.hash_eq(t, t, b), U32.is_eq(h, h), True{}, u32_is_eq_refl(h)),
        hash_eq_refl_pf(t))

def hash_eq_sound_step(+eq: Bool, +h: U32, +h2: U32, +t: +List<U32>, +t2: +List<U32>,
  +heq: {U32.is_eq(h, h2) == eq : Bool},
  hrest: {GraphValidate.hash_eq(t, t2, U32.is_eq(h, h2)) == True{} : Bool},
  ih: {GraphValidate.hash_eq(t, t2, True{}) == True{} : Bool} -> {t == t2 : +List<U32>}) ->
  {Con{h, t} == Con{h2, t2} : +List<U32>}:
  match eq:
    case False{}:
      +hf = Equal.trans(Bool,
        False{},
        GraphValidate.hash_eq(t, t2, False{}),
        True{},
        Equal.sym(Bool, GraphValidate.hash_eq(t, t2, False{}), False{}, hash_eq_false_acc(t, t2)),
        Equal.trans(Bool,
          GraphValidate.hash_eq(t, t2, False{}),
          GraphValidate.hash_eq(t, t2, U32.is_eq(h, h2)),
          True{},
          Equal.cong(Bool, Bool, b => GraphValidate.hash_eq(t, t2, b), False{}, U32.is_eq(h, h2),
            Equal.sym(Bool, U32.is_eq(h, h2), False{}, heq)),
          hrest))
      absurd_false_eq_true({Con{h, t} == Con{h2, t2} : +List<U32>}, hf)
    case True{}:
      +hh = u32_is_eq_sound(h, h2, heq)
      +ht_ok = Equal.trans(Bool,
        GraphValidate.hash_eq(t, t2, True{}),
        GraphValidate.hash_eq(t, t2, U32.is_eq(h, h2)),
        True{},
        Equal.cong(Bool, Bool, b => GraphValidate.hash_eq(t, t2, b), True{}, U32.is_eq(h, h2),
          Equal.sym(Bool, U32.is_eq(h, h2), True{}, heq)),
        hrest)
      +ht = ih(ht_ok)
      Equal.trans(+List<U32>,
        Con{h, t}, Con{h2, t}, Con{h2, t2},
        Equal.cong(U32, +List<U32>, x => Con{x, t}, h, h2, hh),
        Equal.cong(+List<U32>, +List<U32>, xs => Con{h2, xs}, t, t2, ht))

def hash_eq_sound_pf(+xs: +List<U32>, +ys: +List<U32>,
  h: {GraphValidate.hash_eq(xs, ys, True{}) == True{} : Bool}) -> {xs == ys : +List<U32>}:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}: {==}
        case Con{h2, t2}:
          absurd_false_eq_true({Nil{} == Con{h2, t2} : +List<U32>}, h)
    case Con{+h0, +t}:
      match ys:
        case Nil{}:
          absurd_false_eq_true({Con{h0, t} == Nil{} : +List<U32>}, h)
        case Con{+h2, +t2}:
          hash_eq_sound_step(U32.is_eq(h0, h2), h0, h2, t, t2, {==}, h,
            ht => hash_eq_sound_pf(t, t2, ht))

# ------------------------------------------------------------------------------
# 4. Structural equality checkers for SeenEntry lists & bytes lists
#    (used for unified witness checking; both proved reflexive and sound)
# ------------------------------------------------------------------------------

def seen_entry_eq(+a: GraphValidate.SeenEntry, +b: GraphValidate.SeenEntry) -> Bool:
  match a:
    case GraphValidate.SeenRaw{id1, n1}:
      match b:
        case GraphValidate.SeenRaw{id2, n2}:
          Bool.and(GraphValidate.hash_eq(id1, id2, True{}), Nat.is_eq(n1, n2))
        case GraphValidate.SeenAgreement{_}:
          False{}
    case GraphValidate.SeenAgreement{id1}:
      match b:
        case GraphValidate.SeenRaw{_, _}:
          False{}
        case GraphValidate.SeenAgreement{id2}:
          GraphValidate.hash_eq(id1, id2, True{})

def seen_list_eq(+xs: +List<GraphValidate.SeenEntry>, +ys: +List<GraphValidate.SeenEntry>) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}: True{}
        case Con{_, _}: False{}
    case Con{h, t}:
      match ys:
        case Nil{}: False{}
        case Con{h2, t2}:
          Bool.and(seen_entry_eq(h, h2), seen_list_eq(t, t2))

def bytes_list_eq(+xs: +List<+List<U32>>, +ys: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}: True{}
        case Con{_, _}: False{}
    case Con{h, t}:
      match ys:
        case Nil{}: False{}
        case Con{h2, t2}:
          Bool.and(GraphValidate.hash_eq(h, h2, True{}), bytes_list_eq(t, t2))

def bool_and_left(+a: Bool, +b: Bool, h: {Bool.and(a, b) == True{} : Bool}) -> {a == True{} : Bool}:
  match a:
    case True{}: {==}
    case False{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def bool_and_right(+a: Bool, +b: Bool, h: {Bool.and(a, b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case True{}: h
    case False{}: absurd_false_eq_true({b == True{} : Bool}, h)

def bool_and_intro(+a: Bool, +b: Bool, ha: {a == True{} : Bool}, hb: {b == True{} : Bool}) -> {Bool.and(a, b) == True{} : Bool}:
  Equal.trans(Bool,
    Bool.and(a, b),
    Bool.and(True{}, b),
    True{},
    Equal.cong(Bool, Bool, x => Bool.and(x, b), a, True{}, ha),
    hb)

def seen_entry_eq_refl(+e: GraphValidate.SeenEntry) -> {seen_entry_eq(e, e) == True{} : Bool}:
  match e:
    case GraphValidate.SeenRaw{+id, +n}:
      bool_and_intro(GraphValidate.hash_eq(id, id, True{}), Nat.is_eq(n, n),
        hash_eq_refl_pf(id), nat_is_eq_refl(n))
    case GraphValidate.SeenAgreement{+id}:
      hash_eq_refl_pf(id)

def seen_entry_eq_sound(+a: GraphValidate.SeenEntry, +b: GraphValidate.SeenEntry,
  +h: {seen_entry_eq(a, b) == True{} : Bool}) -> {a == b : GraphValidate.SeenEntry}:
  match a:
    case GraphValidate.SeenRaw{+id1, +n1}:
      match b:
        case GraphValidate.SeenRaw{+id2, +n2}:
          +hid = hash_eq_sound_pf(id1, id2, bool_and_left(GraphValidate.hash_eq(id1, id2, True{}), Nat.is_eq(n1, n2), h))
          +hn = nat_is_eq_sound(n1, n2, bool_and_right(GraphValidate.hash_eq(id1, id2, True{}), Nat.is_eq(n1, n2), h))
          Equal.trans(GraphValidate.SeenEntry,
            GraphValidate.SeenRaw{id1, n1}, GraphValidate.SeenRaw{id2, n1}, GraphValidate.SeenRaw{id2, n2},
            Equal.cong(+List<U32>, GraphValidate.SeenEntry, x => GraphValidate.SeenRaw{x, n1}, id1, id2, hid),
            Equal.cong(Nat, GraphValidate.SeenEntry, k => GraphValidate.SeenRaw{id2, k}, n1, n2, hn))
        case GraphValidate.SeenAgreement{id2}:
          absurd_false_eq_true({GraphValidate.SeenRaw{id1, n1} == GraphValidate.SeenAgreement{id2} : GraphValidate.SeenEntry}, h)
    case GraphValidate.SeenAgreement{+id1}:
      match b:
        case GraphValidate.SeenRaw{id2, n2}:
          absurd_false_eq_true({GraphValidate.SeenAgreement{id1} == GraphValidate.SeenRaw{id2, n2} : GraphValidate.SeenEntry}, h)
        case GraphValidate.SeenAgreement{+id2}:
          Equal.cong(+List<U32>, GraphValidate.SeenEntry, x => GraphValidate.SeenAgreement{x}, id1, id2, hash_eq_sound_pf(id1, id2, h))

def seen_list_eq_refl(+xs: +List<GraphValidate.SeenEntry>) -> {seen_list_eq(xs, xs) == True{} : Bool}:
  match xs:
    case Nil{}: {==}
    case Con{+h, +t}:
      bool_and_intro(seen_entry_eq(h, h), seen_list_eq(t, t), seen_entry_eq_refl(h), seen_list_eq_refl(t))

def seen_list_eq_sound(+xs: +List<GraphValidate.SeenEntry>, +ys: +List<GraphValidate.SeenEntry>,
  +h: {seen_list_eq(xs, ys) == True{} : Bool}) -> {xs == ys : +List<GraphValidate.SeenEntry>}:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}: {==}
        case Con{h2, t2}: absurd_false_eq_true({Nil{} == Con{h2, t2} : +List<GraphValidate.SeenEntry>}, h)
    case Con{+h0, +t}:
      match ys:
        case Nil{}: absurd_false_eq_true({Con{h0, t} == Nil{} : +List<GraphValidate.SeenEntry>}, h)
        case Con{+h2, +t2}:
          +hh = seen_entry_eq_sound(h0, h2, bool_and_left(seen_entry_eq(h0, h2), seen_list_eq(t, t2), h))
          +ht = seen_list_eq_sound(t, t2, bool_and_right(seen_entry_eq(h0, h2), seen_list_eq(t, t2), h))
          Equal.trans(+List<GraphValidate.SeenEntry>,
            Con{h0, t}, Con{h2, t}, Con{h2, t2},
            Equal.cong(GraphValidate.SeenEntry, +List<GraphValidate.SeenEntry>, x => Con{x, t}, h0, h2, hh),
            Equal.cong(+List<GraphValidate.SeenEntry>, +List<GraphValidate.SeenEntry>, z => Con{h2, z}, t, t2, ht))

def bytes_list_eq_refl(+xs: +List<+List<U32>>) -> {bytes_list_eq(xs, xs) == True{} : Bool}:
  match xs:
    case Nil{}: {==}
    case Con{+h, +t}:
      bool_and_intro(GraphValidate.hash_eq(h, h, True{}), bytes_list_eq(t, t), hash_eq_refl_pf(h), bytes_list_eq_refl(t))

def bytes_list_eq_sound(+xs: +List<+List<U32>>, +ys: +List<+List<U32>>,
  +h: {bytes_list_eq(xs, ys) == True{} : Bool}) -> {xs == ys : +List<+List<U32>>}:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}: {==}
        case Con{h2, t2}: absurd_false_eq_true({Nil{} == Con{h2, t2} : +List<+List<U32>>}, h)
    case Con{+h0, +t}:
      match ys:
        case Nil{}: absurd_false_eq_true({Con{h0, t} == Nil{} : +List<+List<U32>>}, h)
        case Con{+h2, +t2}:
          +hh = hash_eq_sound_pf(h0, h2, bool_and_left(GraphValidate.hash_eq(h0, h2, True{}), bytes_list_eq(t, t2), h))
          +ht = bytes_list_eq_sound(t, t2, bool_and_right(GraphValidate.hash_eq(h0, h2, True{}), bytes_list_eq(t, t2), h))
          Equal.trans(+List<+List<U32>>,
            Con{h0, t}, Con{h2, t}, Con{h2, t2},
            Equal.cong(+List<U32>, +List<+List<U32>>, x => Con{x, t}, h0, h2, hh),
            Equal.cong(+List<+List<U32>>, +List<+List<U32>>, z => Con{h2, z}, t, t2, ht))

# ------------------------------------------------------------------------------
# 5. Constructive structural membership for list_contains & known_contains
# ------------------------------------------------------------------------------

type BytesSplit is Data:
  BytesSplit{pre: +List<+List<U32>>, post: +List<+List<U32>>}

def reconstruct_bytes(+x: +List<U32>, +s: BytesSplit) -> +List<+List<U32>>:
  match s:
    case BytesSplit{pre, post}:
      List.append(&2, +List<U32>, pre, Con{x, post})

def split_bytes_at.cons(+h: +List<U32>, +s: BytesSplit) -> BytesSplit:
  match s:
    case BytesSplit{pre, post}:
      BytesSplit{Con{h, pre}, post}

def split_bytes_at.step(eq: Bool, +h: +List<U32>, +t: +List<+List<U32>>, +rest_split: BytesSplit) -> BytesSplit:
  match eq:
    case True{}:
      BytesSplit{Nil{}, t}
    case False{}:
      split_bytes_at.cons(h, rest_split)

def split_bytes_at(+key: +List<U32>, +xs: +List<+List<U32>>) -> BytesSplit:
  match xs:
    case Nil{}:
      BytesSplit{Nil{}, Nil{}}
    case Con{h, t}:
      split_bytes_at.step(GraphValidate.hash_eq(h, key, True{}), h, t, split_bytes_at(key, t))

def reconstruct_bytes_cons(+x: +List<U32>, +h: +List<U32>, +s: BytesSplit) ->
  {reconstruct_bytes(x, split_bytes_at.cons(h, s)) == Con{h, reconstruct_bytes(x, s)} : +List<+List<U32>>}:
  match s:
    case BytesSplit{pre, post}:
      {==}

def list_contains_go_true(+xs: +List<+List<U32>>, +key: +List<U32>) ->
  {GraphValidate.list_contains.go(key, xs, True{}) == True{} : Bool}:
  match xs:
    case Nil{}: {==}
    case Con{_, t}:
      list_contains_go_true(t, key)

def list_contains_go_mono(+xs: +List<+List<U32>>, +key: +List<U32>, +acc: Bool,
  h: {GraphValidate.list_contains.go(key, xs, False{}) == True{} : Bool}) ->
  {GraphValidate.list_contains.go(key, xs, acc) == True{} : Bool}:
  match acc:
    case False{}: h
    case True{}: list_contains_go_true(xs, key)

def list_contains_cons_mono(+h: +List<U32>, +xs: +List<+List<U32>>, +key: +List<U32>,
  htail: {GraphValidate.list_contains(key, xs) == True{} : Bool}) ->
  {GraphValidate.list_contains(key, Con{h, xs}) == True{} : Bool}:
  list_contains_go_mono(xs, key, GraphValidate.hash_eq(h, key, True{}), htail)

def list_contains_append_mono(+prefix: +List<+List<U32>>, +xs: +List<+List<U32>>, +key: +List<U32>,
  htail: {GraphValidate.list_contains(key, xs) == True{} : Bool}) ->
  {GraphValidate.list_contains(key, List.append(&2, +List<U32>, prefix, xs)) == True{} : Bool}:
  match prefix:
    case Nil{}: htail
    case Con{h, t}:
      list_contains_cons_mono(h, List.append(&2, +List<U32>, t, xs), key,
        list_contains_append_mono(t, xs, key, htail))

def list_contains_head_pf(+key: +List<U32>, +post: +List<+List<U32>>) ->
  {GraphValidate.list_contains(key, Con{key, post}) == True{} : Bool}:
  Equal.trans(Bool,
    GraphValidate.list_contains.go(key, post, GraphValidate.hash_eq(key, key, True{})),
    GraphValidate.list_contains.go(key, post, True{}),
    True{},
    Equal.cong(Bool, Bool, b => GraphValidate.list_contains.go(key, post, b),
      GraphValidate.hash_eq(key, key, True{}), True{}, hash_eq_refl_pf(key)),
    list_contains_go_true(post, key))

def list_contains_split_complete_pf(+pre: +List<+List<U32>>, +key: +List<U32>, +post: +List<+List<U32>>) ->
  {GraphValidate.list_contains(key, List.append(&2, +List<U32>, pre, Con{key, post})) == True{} : Bool}:
  list_contains_append_mono(pre, Con{key, post}, key, list_contains_head_pf(key, post))

def list_contains_sound_step(+eq: Bool, +h0: +List<U32>, +t: +List<+List<U32>>, +key: +List<U32>,
  +heq: {GraphValidate.hash_eq(h0, key, True{}) == eq : Bool},
  hmem: {GraphValidate.list_contains.go(key, t, GraphValidate.hash_eq(h0, key, True{})) == True{} : Bool},
  ih: {GraphValidate.list_contains(key, t) == True{} : Bool} ->
    {reconstruct_bytes(key, split_bytes_at(key, t)) == t : +List<+List<U32>>}) ->
  {reconstruct_bytes(key, split_bytes_at.step(GraphValidate.hash_eq(h0, key, True{}), h0, t, split_bytes_at(key, t))) == Con{h0, t} : +List<+List<U32>>}:
  match eq:
    case True{}:
      +heq_h = Equal.sym(+List<U32>, h0, key, hash_eq_sound_pf(h0, key, heq))
      Equal.trans(+List<+List<U32>>,
        reconstruct_bytes(key, split_bytes_at.step(GraphValidate.hash_eq(h0, key, True{}), h0, t, split_bytes_at(key, t))),
        Con{key, t},
        Con{h0, t},
        Equal.cong(Bool, +List<+List<U32>>, b => reconstruct_bytes(key, split_bytes_at.step(b, h0, t, split_bytes_at(key, t))),
          GraphValidate.hash_eq(h0, key, True{}), True{}, heq),
        Equal.cong(+List<U32>, +List<+List<U32>>, x => Con{x, t}, key, h0, heq_h))
    case False{}:
      +ht_mem = Equal.trans(Bool,
        GraphValidate.list_contains(key, t),
        GraphValidate.list_contains.go(key, t, GraphValidate.hash_eq(h0, key, True{})),
        True{},
        Equal.cong(Bool, Bool, b => GraphValidate.list_contains.go(key, t, b),
          False{}, GraphValidate.hash_eq(h0, key, True{}),
          Equal.sym(Bool, GraphValidate.hash_eq(h0, key, True{}), False{}, heq)),
        hmem)
      +ht_rec = ih(ht_mem)
      +step_eq = Equal.cong(Bool, +List<+List<U32>>,
        b => reconstruct_bytes(key, split_bytes_at.step(b, h0, t, split_bytes_at(key, t))),
        GraphValidate.hash_eq(h0, key, True{}), False{}, heq)
      Equal.trans(+List<+List<U32>>,
        reconstruct_bytes(key, split_bytes_at.step(GraphValidate.hash_eq(h0, key, True{}), h0, t, split_bytes_at(key, t))),
        Con{h0, reconstruct_bytes(key, split_bytes_at(key, t))},
        Con{h0, t},
        Equal.trans(+List<+List<U32>>,
          reconstruct_bytes(key, split_bytes_at.step(GraphValidate.hash_eq(h0, key, True{}), h0, t, split_bytes_at(key, t))),
          reconstruct_bytes(key, split_bytes_at.cons(h0, split_bytes_at(key, t))),
          Con{h0, reconstruct_bytes(key, split_bytes_at(key, t))},
          step_eq,
          reconstruct_bytes_cons(key, h0, split_bytes_at(key, t))),
        Equal.cong(+List<+List<U32>>, +List<+List<U32>>, z => Con{h0, z},
          reconstruct_bytes(key, split_bytes_at(key, t)), t, ht_rec))

def list_contains_sound_pf(+xs: +List<+List<U32>>, +key: +List<U32>,
  hmem: {GraphValidate.list_contains(key, xs) == True{} : Bool}) ->
  {reconstruct_bytes(key, split_bytes_at(key, xs)) == xs : +List<+List<U32>>}:
  match xs:
    case Nil{}:
      absurd_false_eq_true({reconstruct_bytes(key, split_bytes_at(key, Nil{})) == Nil{} : +List<+List<U32>>}, hmem)
    case Con{+h0, +t}:
      list_contains_sound_step(GraphValidate.hash_eq(h0, key, True{}), h0, t, key, {==}, hmem,
        ht => list_contains_sound_pf(t, key, ht))

# Exact identity between known_contains.loop and list_contains.go
def known_eq_list_contains_go(+xs: +List<+List<U32>>, +txid: +List<U32>, acc: Bool) ->
  {GraphValidate.known_contains.loop(xs, acc, txid) == GraphValidate.list_contains.go(txid, xs, acc) : Bool}:
  match xs:
    case Nil{}: {==}
    case Con{h, t}:
      known_eq_list_contains_go(t, txid, GraphValidate.known_contains.or(acc, GraphValidate.list_eq(h, txid, True{})))

def known_eq_list_contains(+txid: +List<U32>, +known: +List<+List<U32>>) ->
  {GraphValidate.known_contains(txid, known) == GraphValidate.list_contains(txid, known) : Bool}:
  known_eq_list_contains_go(known, txid, False{})

def known_contains_split_complete_pf(+pre: +List<+List<U32>>, +txid: +List<U32>, +post: +List<+List<U32>>) ->
  {GraphValidate.known_contains(txid, List.append(&2, +List<U32>, pre, Con{txid, post})) == True{} : Bool}:
  Equal.trans(Bool,
    GraphValidate.known_contains(txid, List.append(&2, +List<U32>, pre, Con{txid, post})),
    GraphValidate.list_contains(txid, List.append(&2, +List<U32>, pre, Con{txid, post})),
    True{},
    known_eq_list_contains(txid, List.append(&2, +List<U32>, pre, Con{txid, post})),
    list_contains_split_complete_pf(pre, txid, post))

def known_contains_sound_pf(+txid: +List<U32>, +known: +List<+List<U32>>,
  hmem: {GraphValidate.known_contains(txid, known) == True{} : Bool}) ->
  {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}:
  list_contains_sound_pf(known, txid,
    Equal.trans(Bool,
      GraphValidate.list_contains(txid, known),
      GraphValidate.known_contains(txid, known),
      True{},
      Equal.sym(Bool, GraphValidate.known_contains(txid, known), GraphValidate.list_contains(txid, known),
        known_eq_list_contains(txid, known)),
      hmem))

# ------------------------------------------------------------------------------
# 6. Complete structural characterization of GraphValidate.seen_find
# ------------------------------------------------------------------------------

type SeenSplit is Data:
  SeenSplit{pre: +List<GraphValidate.SeenEntry>, entry: GraphValidate.SeenEntry, post: +List<GraphValidate.SeenEntry>}

type MaybeSeenSplit is Data:
  NoSeenSplit{}
  YesSeenSplit{split: SeenSplit}

def reconstruct_seen(+e: GraphValidate.SeenEntry, +s: SeenSplit) -> +List<GraphValidate.SeenEntry>:
  match s:
    case SeenSplit{pre, _, post}:
      List.append(&2, GraphValidate.SeenEntry, pre, Con{e, post})

def entry_to_find(+e: GraphValidate.SeenEntry) -> GraphValidate.SeenFind:
  match e:
    case GraphValidate.SeenRaw{_, n_outputs}:
      GraphValidate.SeenRawFound{n_outputs}
    case GraphValidate.SeenAgreement{_}:
      GraphValidate.SeenAgreementFound{}

def find_last_seen.here(eq: Bool, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>) -> MaybeSeenSplit:
  match eq:
    case True{}:
      YesSeenSplit{SeenSplit{Nil{}, h, t}}
    case False{}:
      NoSeenSplit{}

def find_last_seen.step(tail_res: MaybeSeenSplit, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>) -> MaybeSeenSplit:
  match tail_res:
    case YesSeenSplit{SeenSplit{pre, entry, post}}:
      YesSeenSplit{SeenSplit{Con{h, pre}, entry, post}}
    case NoSeenSplit{}:
      find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t)

def find_last_seen(+find: +List<U32>, +seen: +List<GraphValidate.SeenEntry>) -> MaybeSeenSplit:
  match seen:
    case Nil{}:
      NoSeenSplit{}
    case Con{h, t}:
      find_last_seen.step(find_last_seen(find, t), h, t, find)

def split_entry(+s: SeenSplit) -> GraphValidate.SeenEntry:
  match s:
    case SeenSplit{_, e, _}: e

def split_seen_last.go(m: MaybeSeenSplit, +find: +List<U32>) -> SeenSplit:
  match m:
    case YesSeenSplit{s}:
      s
    case NoSeenSplit{}:
      SeenSplit{Nil{}, GraphValidate.SeenAgreement{find}, Nil{}}

def split_seen_last(+find: +List<U32>, +seen: +List<GraphValidate.SeenEntry>) -> SeenSplit:
  split_seen_last.go(find_last_seen(find, seen), find)

def seen_pick_true(+e: GraphValidate.SeenEntry, +find: +List<U32>, +acc: GraphValidate.SeenFind,
  heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(e), find, True{}) == True{} : Bool}) ->
  {GraphValidate.seen_pick(e, find, acc) == entry_to_find(e) : GraphValidate.SeenFind}:
  match e:
    case GraphValidate.SeenRaw{+txid, +n_outputs}:
      Equal.cong(Bool, GraphValidate.SeenFind, b => GraphValidate.seen_pick.raw(n_outputs, acc, b),
        GraphValidate.hash_eq(txid, find, True{}), True{}, heq)
    case GraphValidate.SeenAgreement{+txid}:
      Equal.cong(Bool, GraphValidate.SeenFind, b => GraphValidate.seen_pick.agr(acc, b),
        GraphValidate.hash_eq(txid, find, True{}), True{}, heq)

def seen_pick_false(+e: GraphValidate.SeenEntry, +find: +List<U32>, +acc: GraphValidate.SeenFind,
  heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(e), find, True{}) == False{} : Bool}) ->
  {GraphValidate.seen_pick(e, find, acc) == acc : GraphValidate.SeenFind}:
  match e:
    case GraphValidate.SeenRaw{+txid, +n_outputs}:
      Equal.cong(Bool, GraphValidate.SeenFind, b => GraphValidate.seen_pick.raw(n_outputs, acc, b),
        GraphValidate.hash_eq(txid, find, True{}), False{}, heq)
    case GraphValidate.SeenAgreement{+txid}:
      Equal.cong(Bool, GraphValidate.SeenFind, b => GraphValidate.seen_pick.agr(acc, b),
        GraphValidate.hash_eq(txid, find, True{}), False{}, heq)

def is_some_seen_split(m: MaybeSeenSplit) -> Bool:
  match m:
    case YesSeenSplit{_}: True{}
    case NoSeenSplit{}: False{}

def unwrap_seen_split(m: MaybeSeenSplit, +fallback: SeenSplit) -> SeenSplit:
  match m:
    case YesSeenSplit{x}: x
    case NoSeenSplit{}: fallback

def some_seen_split_inj(+s1: SeenSplit, +s2: SeenSplit, h: {YesSeenSplit{s1} == YesSeenSplit{s2} : MaybeSeenSplit}) ->
  {s1 == s2 : SeenSplit}:
  Equal.cong(MaybeSeenSplit, SeenSplit,
    m => unwrap_seen_split(m, s1),
    YesSeenSplit{s1}, YesSeenSplit{s2}, h)

def seen_find_none_here(+eq: Bool, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>,
  +find: +List<U32>, +acc: GraphValidate.SeenFind,
  heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}) == eq : Bool},
  htr: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit},
  hnone: {find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t) == NoSeenSplit{} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit} -> {GraphValidate.seen_find.go(t, find, acc) == acc : GraphValidate.SeenFind}) ->
  {GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == acc : GraphValidate.SeenFind}:
  match eq:
    case True{}:
      +hbad = Equal.trans(MaybeSeenSplit,
        YesSeenSplit{SeenSplit{Nil{}, h, t}},
        find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
        NoSeenSplit{},
        Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
          True{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
          Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), True{}, heq)),
        hnone)
      absurd_false_eq_true({GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == acc : GraphValidate.SeenFind},
        Equal.sym(Bool, True{}, False{},
          Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, YesSeenSplit{SeenSplit{Nil{}, h, t}}, NoSeenSplit{}, hbad)))
    case False{}:
      Equal.trans(GraphValidate.SeenFind,
        GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)),
        GraphValidate.seen_find.go(t, find, acc),
        acc,
        Equal.cong(GraphValidate.SeenFind, GraphValidate.SeenFind,
          a => GraphValidate.seen_find.go(t, find, a),
          GraphValidate.seen_pick(h, find, acc), acc, seen_pick_false(h, find, acc, heq)),
        ih(htr))

def seen_find_none_step(+tr: MaybeSeenSplit, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>,
  +find: +List<U32>, +acc: GraphValidate.SeenFind,
  htr: {find_last_seen(find, t) == tr : MaybeSeenSplit},
  hnone: {find_last_seen.step(tr, h, t, find) == NoSeenSplit{} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit} -> {GraphValidate.seen_find.go(t, find, acc) == acc : GraphValidate.SeenFind}) ->
  {GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == acc : GraphValidate.SeenFind}:
  match tr:
    case YesSeenSplit{SeenSplit{pre, entry, post}}:
      absurd_false_eq_true({GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == acc : GraphValidate.SeenFind},
        Equal.sym(Bool, True{}, False{},
          Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split,
            YesSeenSplit{SeenSplit{Con{h, pre}, entry, post}}, NoSeenSplit{}, hnone)))
    case NoSeenSplit{}:
      seen_find_none_here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t, find, acc, {==}, htr, hnone, ih)

def seen_find_when_none(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +acc: GraphValidate.SeenFind,
  hnone: {find_last_seen(find, seen) == NoSeenSplit{} : MaybeSeenSplit}) ->
  {GraphValidate.seen_find.go(seen, find, acc) == acc : GraphValidate.SeenFind}:
  match seen:
    case Nil{}: {==}
    case Con{+h, +t}:
      +hstep = Equal.trans(MaybeSeenSplit,
        find_last_seen.step(find_last_seen(find, t), h, t, find),
        find_last_seen(find, Con{h, t}),
        NoSeenSplit{},
        {==},
        hnone)
      seen_find_none_step(find_last_seen(find, t), h, t, find, acc, {==}, hstep,
        ht => seen_find_when_none(t, find, acc, ht))

# Also prove seen_contains == False{} whenever find_last_seen == NoSeenSplit{}
def seen_contains_none_here(+eq: Bool, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}) == eq : Bool},
  htr: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit},
  hnone: {find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t) == NoSeenSplit{} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit} -> {GraphValidate.seen_contains(t, find) == False{} : Bool}) ->
  {GraphValidate.seen_contains.go(find, t, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{})) == False{} : Bool}:
  match eq:
    case True{}:
      +hbad = Equal.trans(MaybeSeenSplit,
        YesSeenSplit{SeenSplit{Nil{}, h, t}},
        find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
        NoSeenSplit{},
        Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
          True{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
          Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), True{}, heq)),
        hnone)
      absurd_false_eq_true(
        {GraphValidate.seen_contains.go(find, t, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{})) == False{} : Bool},
        Equal.sym(Bool, True{}, False{},
          Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, YesSeenSplit{SeenSplit{Nil{}, h, t}}, NoSeenSplit{}, hbad)))
    case False{}:
      Equal.trans(Bool,
        GraphValidate.seen_contains.go(find, t, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{})),
        GraphValidate.seen_contains(t, find),
        False{},
        Equal.cong(Bool, Bool, b => GraphValidate.seen_contains.go(find, t, b),
          GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), False{}, heq),
        ih(htr))

def seen_contains_none_step(+tr: MaybeSeenSplit, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  htr: {find_last_seen(find, t) == tr : MaybeSeenSplit},
  hnone: {find_last_seen.step(tr, h, t, find) == NoSeenSplit{} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit} -> {GraphValidate.seen_contains(t, find) == False{} : Bool}) ->
  {GraphValidate.seen_contains.go(find, t, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{})) == False{} : Bool}:
  match tr:
    case YesSeenSplit{SeenSplit{pre, entry, post}}:
      absurd_false_eq_true(
        {GraphValidate.seen_contains.go(find, t, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{})) == False{} : Bool},
        Equal.sym(Bool, True{}, False{},
          Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split,
            YesSeenSplit{SeenSplit{Con{h, pre}, entry, post}}, NoSeenSplit{}, hnone)))
    case NoSeenSplit{}:
      seen_contains_none_here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t, find, {==}, htr, hnone, ih)

def seen_contains_when_none(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hnone: {find_last_seen(find, seen) == NoSeenSplit{} : MaybeSeenSplit}) ->
  {GraphValidate.seen_contains(seen, find) == False{} : Bool}:
  match seen:
    case Nil{}: {==}
    case Con{+h, +t}:
      seen_contains_none_step(find_last_seen(find, t), h, t, find, {==}, hnone,
        ht => seen_contains_when_none(t, find, ht))

# When find_last_seen returns YesSeenSplit{SeenSplit{pre, entry, post}}, prove:
#   (a) pre ++ (entry <> post) == seen
#   (b) seen_entry_id(entry) == find
#   (c) seen_find.go(seen, find, acc) == entry_to_find(entry)

def reconstruct_split(+s: SeenSplit) -> +List<GraphValidate.SeenEntry>:
  reconstruct_seen(split_entry(s), s)

def seen_some_rec_here(+eq: Bool, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +s: SeenSplit,
  heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}) == eq : Bool},
  hsome: {find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t) == YesSeenSplit{s} : MaybeSeenSplit}) ->
  {reconstruct_split(s) == Con{h, t} : +List<GraphValidate.SeenEntry>}:
  match eq:
    case False{}:
      +hbad = Equal.trans(MaybeSeenSplit,
        NoSeenSplit{},
        find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
        YesSeenSplit{s},
        Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
          False{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
          Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), False{}, heq)),
        hsome)
      absurd_false_eq_true(
        {reconstruct_split(s) == Con{h, t} : +List<GraphValidate.SeenEntry>},
        Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, NoSeenSplit{}, YesSeenSplit{s}, hbad))
    case True{}:
      +hseq = some_seen_split_inj(SeenSplit{Nil{}, h, t}, s,
        Equal.trans(MaybeSeenSplit,
          YesSeenSplit{SeenSplit{Nil{}, h, t}},
          find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
          YesSeenSplit{s},
          Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
            True{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
            Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), True{}, heq)),
          hsome))
      Equal.cong(SeenSplit, +List<GraphValidate.SeenEntry>,
        x => reconstruct_split(x),
        s, SeenSplit{Nil{}, h, t}, Equal.sym(SeenSplit, SeenSplit{Nil{}, h, t}, s, hseq))

def seen_some_rec_step(+tr: MaybeSeenSplit, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +s: SeenSplit,
  htr: {find_last_seen(find, t) == tr : MaybeSeenSplit},
  hsome: {find_last_seen.step(tr, h, t, find) == YesSeenSplit{s} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == YesSeenSplit{unwrap_seen_split(tr, s)} : MaybeSeenSplit} ->
    {reconstruct_split(unwrap_seen_split(tr, s)) == t : +List<GraphValidate.SeenEntry>}) ->
  {reconstruct_split(s) == Con{h, t} : +List<GraphValidate.SeenEntry>}:
  match tr:
    case NoSeenSplit{}:
      seen_some_rec_here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t, find, s, {==}, hsome)
    case YesSeenSplit{+st}:
      match st:
        case SeenSplit{+pre, +entry, +post}:
          +hseq = some_seen_split_inj(SeenSplit{Con{h, pre}, entry, post}, s, hsome)
          +htrec = ih(htr)
          Equal.trans(+List<GraphValidate.SeenEntry>,
            reconstruct_split(s),
            Con{h, List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post})},
            Con{h, t},
            Equal.cong(SeenSplit, +List<GraphValidate.SeenEntry>,
              x => reconstruct_split(x),
              s, SeenSplit{Con{h, pre}, entry, post}, Equal.sym(SeenSplit, SeenSplit{Con{h, pre}, entry, post}, s, hseq)),
            Equal.cong(+List<GraphValidate.SeenEntry>, +List<GraphValidate.SeenEntry>,
              z => Con{h, z}, List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}), t, htrec))

def seen_some_reconstruct(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +s: SeenSplit,
  hsome: {find_last_seen(find, seen) == YesSeenSplit{s} : MaybeSeenSplit}) ->
  {reconstruct_split(s) == seen : +List<GraphValidate.SeenEntry>}:
  match seen:
    case Nil{}:
      absurd_false_eq_true(
        {reconstruct_split(s) == Nil{} : +List<GraphValidate.SeenEntry>},
        Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, NoSeenSplit{}, YesSeenSplit{s}, hsome))
    case Con{+h, +t}:
      seen_some_rec_step(find_last_seen(find, t), h, t, find, s, {==}, hsome,
        ht => seen_some_reconstruct(t, find, unwrap_seen_split(find_last_seen(find, t), s), ht))

def seen_some_id_here(+eq: Bool, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +s: SeenSplit,
  +heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}) == eq : Bool},
  hsome: {find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t) == YesSeenSplit{s} : MaybeSeenSplit}) ->
  {GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>}:
  match eq:
    case False{}:
      +hbad = Equal.trans(MaybeSeenSplit,
        NoSeenSplit{},
        find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
        YesSeenSplit{s},
        Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
          False{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
          Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), False{}, heq)),
        hsome)
      absurd_false_eq_true({GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>},
        Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, NoSeenSplit{}, YesSeenSplit{s}, hbad))
    case True{}:
      +hseq = some_seen_split_inj(SeenSplit{Nil{}, h, t}, s,
        Equal.trans(MaybeSeenSplit,
          YesSeenSplit{SeenSplit{Nil{}, h, t}},
          find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
          YesSeenSplit{s},
          Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
            True{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
            Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), True{}, heq)),
          hsome))
      Equal.trans(+List<U32>,
        GraphValidate.seen_entry_id(split_entry(s)),
        GraphValidate.seen_entry_id(h),
        find,
        Equal.cong(SeenSplit, +List<U32>, x => GraphValidate.seen_entry_id(split_entry(x)),
          s, SeenSplit{Nil{}, h, t}, Equal.sym(SeenSplit, SeenSplit{Nil{}, h, t}, s, hseq)),
        hash_eq_sound_pf(GraphValidate.seen_entry_id(h), find, heq))

def seen_some_id_step(+tr: MaybeSeenSplit, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +s: SeenSplit,
  htr: {find_last_seen(find, t) == tr : MaybeSeenSplit},
  hsome: {find_last_seen.step(tr, h, t, find) == YesSeenSplit{s} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == YesSeenSplit{unwrap_seen_split(tr, s)} : MaybeSeenSplit} ->
    {GraphValidate.seen_entry_id(split_entry(unwrap_seen_split(tr, s))) == find : +List<U32>}) ->
  {GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>}:
  match tr:
    case NoSeenSplit{}:
      seen_some_id_here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t, find, s, {==}, hsome)
    case YesSeenSplit{+st}:
      match st:
        case SeenSplit{+pre, +entry, +post}:
          +hseq = some_seen_split_inj(SeenSplit{Con{h, pre}, entry, post}, s, hsome)
          Equal.trans(+List<U32>,
            GraphValidate.seen_entry_id(split_entry(s)),
            GraphValidate.seen_entry_id(entry),
            find,
            Equal.cong(SeenSplit, +List<U32>, x => GraphValidate.seen_entry_id(split_entry(x)),
              s, SeenSplit{Con{h, pre}, entry, post}, Equal.sym(SeenSplit, SeenSplit{Con{h, pre}, entry, post}, s, hseq)),
            ih(htr))

def seen_some_id(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +s: SeenSplit,
  hsome: {find_last_seen(find, seen) == YesSeenSplit{s} : MaybeSeenSplit}) ->
  {GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>}:
  match seen:
    case Nil{}:
      absurd_false_eq_true({GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>},
        Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, NoSeenSplit{}, YesSeenSplit{s}, hsome))
    case Con{+h, +t}:
      seen_some_id_step(find_last_seen(find, t), h, t, find, s, {==}, hsome,
        ht => seen_some_id(t, find, unwrap_seen_split(find_last_seen(find, t), s), ht))

def seen_some_find_here(+eq: Bool, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>,
  +find: +List<U32>, +acc: GraphValidate.SeenFind, +s: SeenSplit,
  +heq: {GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}) == eq : Bool},
  htr: {find_last_seen(find, t) == NoSeenSplit{} : MaybeSeenSplit},
  hsome: {find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t) == YesSeenSplit{s} : MaybeSeenSplit}) ->
  {GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == entry_to_find(split_entry(s)) : GraphValidate.SeenFind}:
  match eq:
    case False{}:
      +hbad = Equal.trans(MaybeSeenSplit,
        NoSeenSplit{},
        find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
        YesSeenSplit{s},
        Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
          False{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
          Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), False{}, heq)),
        hsome)
      absurd_false_eq_true(
        {GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == entry_to_find(split_entry(s)) : GraphValidate.SeenFind},
        Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, NoSeenSplit{}, YesSeenSplit{s}, hbad))
    case True{}:
      +hseq = some_seen_split_inj(SeenSplit{Nil{}, h, t}, s,
        Equal.trans(MaybeSeenSplit,
          YesSeenSplit{SeenSplit{Nil{}, h, t}},
          find_last_seen.here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t),
          YesSeenSplit{s},
          Equal.cong(Bool, MaybeSeenSplit, b => find_last_seen.here(b, h, t),
            True{}, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}),
            Equal.sym(Bool, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), True{}, heq)),
          hsome))
      +hpick = seen_pick_true(h, find, acc, heq)
      +hgo = Equal.trans(GraphValidate.SeenFind,
        GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)),
        GraphValidate.seen_find.go(t, find, entry_to_find(h)),
        entry_to_find(h),
        Equal.cong(GraphValidate.SeenFind, GraphValidate.SeenFind,
          a => GraphValidate.seen_find.go(t, find, a),
          GraphValidate.seen_pick(h, find, acc), entry_to_find(h), hpick),
        seen_find_when_none(t, find, entry_to_find(h), htr))
      Equal.trans(GraphValidate.SeenFind,
        GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)),
        entry_to_find(h),
        entry_to_find(split_entry(s)),
        hgo,
        Equal.cong(SeenSplit, GraphValidate.SeenFind, x => entry_to_find(split_entry(x)),
          SeenSplit{Nil{}, h, t}, s, hseq))

def seen_some_find_step(+tr: MaybeSeenSplit, +h: GraphValidate.SeenEntry, +t: +List<GraphValidate.SeenEntry>,
  +find: +List<U32>, +acc: GraphValidate.SeenFind, +s: SeenSplit,
  htr: {find_last_seen(find, t) == tr : MaybeSeenSplit},
  hsome: {find_last_seen.step(tr, h, t, find) == YesSeenSplit{s} : MaybeSeenSplit},
  ih: {find_last_seen(find, t) == YesSeenSplit{unwrap_seen_split(tr, s)} : MaybeSeenSplit} ->
    {GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == entry_to_find(split_entry(unwrap_seen_split(tr, s))) : GraphValidate.SeenFind}) ->
  {GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)) == entry_to_find(split_entry(s)) : GraphValidate.SeenFind}:
  match tr:
    case NoSeenSplit{}:
      seen_some_find_here(GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), h, t, find, acc, s, {==}, htr, hsome)
    case YesSeenSplit{+st}:
      match st:
        case SeenSplit{+pre, +entry, +post}:
          +hseq = some_seen_split_inj(SeenSplit{Con{h, pre}, entry, post}, s, hsome)
          Equal.trans(GraphValidate.SeenFind,
            GraphValidate.seen_find.go(t, find, GraphValidate.seen_pick(h, find, acc)),
            entry_to_find(entry),
            entry_to_find(split_entry(s)),
            ih(htr),
            Equal.cong(SeenSplit, GraphValidate.SeenFind, x => entry_to_find(split_entry(x)),
              SeenSplit{Con{h, pre}, entry, post}, s, hseq))

def seen_some_find(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +acc: GraphValidate.SeenFind, +s: SeenSplit,
  hsome: {find_last_seen(find, seen) == YesSeenSplit{s} : MaybeSeenSplit}) ->
  {GraphValidate.seen_find.go(seen, find, acc) == entry_to_find(split_entry(s)) : GraphValidate.SeenFind}:
  match seen:
    case Nil{}:
      absurd_false_eq_true(
        {acc == entry_to_find(split_entry(s)) : GraphValidate.SeenFind},
        Equal.cong(MaybeSeenSplit, Bool, is_some_seen_split, NoSeenSplit{}, YesSeenSplit{s}, hsome))
    case Con{+h, +t}:
      seen_some_find_step(find_last_seen(find, t), h, t, find, acc, s, {==}, hsome,
        ht => seen_some_find(t, find, GraphValidate.seen_pick(h, find, acc), unwrap_seen_split(find_last_seen(find, t), s), ht))

# Corollaries on GraphValidate.seen_find(seen, find):

def seen_find_raw_witness_some(+s: SeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +n_outputs: Nat,
  hfind: {entry_to_find(split_entry(s)) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hid: {GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>},
  hrec: {reconstruct_split(s) == seen : +List<GraphValidate.SeenEntry>},
  hsplit_eq: {split_seen_last(find, seen) == s : SeenSplit}) ->
  {reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>}:
  match s:
    case SeenSplit{+pre, +entry, +post}:
      match entry:
        case GraphValidate.SeenAgreement{txid}:
          +hbad = Equal.cong(GraphValidate.SeenFind, Bool, is_seen_raw_found,
            GraphValidate.SeenAgreementFound{}, GraphValidate.SeenRawFound{n_outputs}, hfind)
          absurd_false_eq_true(
            {reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>},
            hbad)
        case GraphValidate.SeenRaw{+txid, +n2}:
          +hn = Equal.cong(GraphValidate.SeenFind, Nat, seen_raw_n_outputs,
            GraphValidate.SeenRawFound{n2}, GraphValidate.SeenRawFound{n_outputs}, hfind)
          +he_eq = Equal.trans(GraphValidate.SeenEntry,
            GraphValidate.SeenRaw{find, n_outputs},
            GraphValidate.SeenRaw{txid, n_outputs},
            GraphValidate.SeenRaw{txid, n2},
            Equal.cong(+List<U32>, GraphValidate.SeenEntry, x => GraphValidate.SeenRaw{x, n_outputs},
              find, txid, Equal.sym(+List<U32>, txid, find, hid)),
            Equal.cong(Nat, GraphValidate.SeenEntry, k => GraphValidate.SeenRaw{txid, k},
              n_outputs, n2, Equal.sym(Nat, n2, n_outputs, hn)))
          Equal.trans(+List<GraphValidate.SeenEntry>,
            reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, split_seen_last(find, seen)),
            reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, SeenSplit{pre, GraphValidate.SeenRaw{txid, n2}, post}),
            seen,
            Equal.cong(SeenSplit, +List<GraphValidate.SeenEntry>,
              x => reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, x),
              split_seen_last(find, seen), SeenSplit{pre, GraphValidate.SeenRaw{txid, n2}, post}, hsplit_eq),
            Equal.trans(+List<GraphValidate.SeenEntry>,
              reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, SeenSplit{pre, GraphValidate.SeenRaw{txid, n2}, post}),
              reconstruct_seen(GraphValidate.SeenRaw{txid, n2}, SeenSplit{pre, GraphValidate.SeenRaw{txid, n2}, post}),
              seen,
              Equal.cong(GraphValidate.SeenEntry, +List<GraphValidate.SeenEntry>,
                e => reconstruct_seen(e, SeenSplit{pre, GraphValidate.SeenRaw{txid, n2}, post}),
                GraphValidate.SeenRaw{find, n_outputs}, GraphValidate.SeenRaw{txid, n2}, he_eq),
              hrec))

def seen_find_raw_witness_go(+m: MaybeSeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +n_outputs: Nat,
  +hm: {find_last_seen(find, seen) == m : MaybeSeenSplit},
  hraw: {GraphValidate.seen_find(seen, find) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind}) ->
  {reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>}:
  match m:
    case NoSeenSplit{}:
      +hmiss = Equal.trans(GraphValidate.SeenFind,
        GraphValidate.SeenMissing{},
        GraphValidate.seen_find(seen, find),
        GraphValidate.SeenRawFound{n_outputs},
        Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, find), GraphValidate.SeenMissing{},
          seen_find_when_none(seen, find, GraphValidate.SeenMissing{}, hm)),
        hraw)
      absurd_false_eq_true(
        {reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>},
        Equal.cong(GraphValidate.SeenFind, Bool, is_seen_raw_found,
          GraphValidate.SeenMissing{}, GraphValidate.SeenRawFound{n_outputs}, hmiss))
    case YesSeenSplit{+s}:
      +hfind = Equal.trans(GraphValidate.SeenFind,
        entry_to_find(split_entry(s)),
        GraphValidate.seen_find(seen, find),
        GraphValidate.SeenRawFound{n_outputs},
        Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, find), entry_to_find(split_entry(s)),
          seen_some_find(seen, find, GraphValidate.SeenMissing{}, s, hm)),
        hraw)
      +hid = seen_some_id(seen, find, s, hm)
      +hrec = seen_some_reconstruct(seen, find, s, hm)
      +hsplit_eq = Equal.cong(MaybeSeenSplit, SeenSplit,
        x => split_seen_last.go(x, find),
        find_last_seen(find, seen), YesSeenSplit{s}, hm)
      seen_find_raw_witness_some(s, seen, find, n_outputs, hfind, hid, hrec, hsplit_eq)

def seen_find_raw_witness_pf(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +n_outputs: Nat,
  hraw: {GraphValidate.seen_find(seen, find) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind}) ->
  {reconstruct_seen(GraphValidate.SeenRaw{find, n_outputs}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>}:
  seen_find_raw_witness_go(find_last_seen(find, seen), seen, find, n_outputs, {==}, hraw)

def seen_find_agr_witness_some(+s: SeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hfind: {entry_to_find(split_entry(s)) == GraphValidate.SeenAgreementFound{} : GraphValidate.SeenFind},
  hid: {GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>},
  hrec: {reconstruct_split(s) == seen : +List<GraphValidate.SeenEntry>},
  hsplit_eq: {split_seen_last(find, seen) == s : SeenSplit}) ->
  {reconstruct_seen(GraphValidate.SeenAgreement{find}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>}:
  match s:
    case SeenSplit{+pre, +entry, +post}:
      match entry:
        case GraphValidate.SeenRaw{txid, n2}:
          +hbad = Equal.cong(GraphValidate.SeenFind, Bool, is_seen_agr_found,
            GraphValidate.SeenRawFound{n2}, GraphValidate.SeenAgreementFound{}, hfind)
          absurd_false_eq_true(
            {reconstruct_seen(GraphValidate.SeenAgreement{find}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>},
            hbad)
        case GraphValidate.SeenAgreement{+txid}:
          +he_eq = Equal.cong(+List<U32>, GraphValidate.SeenEntry, x => GraphValidate.SeenAgreement{x},
            find, txid, Equal.sym(+List<U32>, txid, find, hid))
          Equal.trans(+List<GraphValidate.SeenEntry>,
            reconstruct_seen(GraphValidate.SeenAgreement{find}, split_seen_last(find, seen)),
            reconstruct_seen(GraphValidate.SeenAgreement{find}, SeenSplit{pre, GraphValidate.SeenAgreement{txid}, post}),
            seen,
            Equal.cong(SeenSplit, +List<GraphValidate.SeenEntry>,
              x => reconstruct_seen(GraphValidate.SeenAgreement{find}, x),
              split_seen_last(find, seen), SeenSplit{pre, GraphValidate.SeenAgreement{txid}, post}, hsplit_eq),
            Equal.trans(+List<GraphValidate.SeenEntry>,
              reconstruct_seen(GraphValidate.SeenAgreement{find}, SeenSplit{pre, GraphValidate.SeenAgreement{txid}, post}),
              reconstruct_seen(GraphValidate.SeenAgreement{txid}, SeenSplit{pre, GraphValidate.SeenAgreement{txid}, post}),
              seen,
              Equal.cong(GraphValidate.SeenEntry, +List<GraphValidate.SeenEntry>,
                e => reconstruct_seen(e, SeenSplit{pre, GraphValidate.SeenAgreement{txid}, post}),
                GraphValidate.SeenAgreement{find}, GraphValidate.SeenAgreement{txid}, he_eq),
              hrec))

def seen_find_agr_witness_go(+m: MaybeSeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  +hm: {find_last_seen(find, seen) == m : MaybeSeenSplit},
  hagr: {GraphValidate.seen_find(seen, find) == GraphValidate.SeenAgreementFound{} : GraphValidate.SeenFind}) ->
  {reconstruct_seen(GraphValidate.SeenAgreement{find}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>}:
  match m:
    case NoSeenSplit{}:
      +hmiss = Equal.trans(GraphValidate.SeenFind,
        GraphValidate.SeenMissing{},
        GraphValidate.seen_find(seen, find),
        GraphValidate.SeenAgreementFound{},
        Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, find), GraphValidate.SeenMissing{},
          seen_find_when_none(seen, find, GraphValidate.SeenMissing{}, hm)),
        hagr)
      absurd_false_eq_true(
        {reconstruct_seen(GraphValidate.SeenAgreement{find}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>},
        Equal.cong(GraphValidate.SeenFind, Bool, is_seen_agr_found,
          GraphValidate.SeenMissing{}, GraphValidate.SeenAgreementFound{}, hmiss))
    case YesSeenSplit{+s}:
      +hfind = Equal.trans(GraphValidate.SeenFind,
        entry_to_find(split_entry(s)),
        GraphValidate.seen_find(seen, find),
        GraphValidate.SeenAgreementFound{},
        Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, find), entry_to_find(split_entry(s)),
          seen_some_find(seen, find, GraphValidate.SeenMissing{}, s, hm)),
        hagr)
      +hid = seen_some_id(seen, find, s, hm)
      +hrec = seen_some_reconstruct(seen, find, s, hm)
      +hsplit_eq = Equal.cong(MaybeSeenSplit, SeenSplit,
        x => split_seen_last.go(x, find),
        find_last_seen(find, seen), YesSeenSplit{s}, hm)
      seen_find_agr_witness_some(s, seen, find, hfind, hid, hrec, hsplit_eq)

def seen_find_agr_witness_pf(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hagr: {GraphValidate.seen_find(seen, find) == GraphValidate.SeenAgreementFound{} : GraphValidate.SeenFind}) ->
  {reconstruct_seen(GraphValidate.SeenAgreement{find}, split_seen_last(find, seen)) == seen : +List<GraphValidate.SeenEntry>}:
  seen_find_agr_witness_go(find_last_seen(find, seen), seen, find, {==}, hagr)

def seen_find_missing_some(+s: SeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hfind: {entry_to_find(split_entry(s)) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}) ->
  {GraphValidate.seen_contains(seen, find) == False{} : Bool}:
  match s:
    case SeenSplit{_, entry, _}:
      match entry:
        case GraphValidate.SeenRaw{_, n2}:
          absurd_false_eq_true({GraphValidate.seen_contains(seen, find) == False{} : Bool},
            Equal.cong(GraphValidate.SeenFind, Bool, is_seen_missing,
              GraphValidate.SeenRawFound{n2}, GraphValidate.SeenMissing{}, hfind))
        case GraphValidate.SeenAgreement{_}:
          absurd_false_eq_true({GraphValidate.seen_contains(seen, find) == False{} : Bool},
            Equal.cong(GraphValidate.SeenFind, Bool, is_seen_missing,
              GraphValidate.SeenAgreementFound{}, GraphValidate.SeenMissing{}, hfind))

def seen_find_missing_not_contained_go(+m: MaybeSeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hm: {find_last_seen(find, seen) == m : MaybeSeenSplit},
  hmiss: {GraphValidate.seen_find(seen, find) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}) ->
  {GraphValidate.seen_contains(seen, find) == False{} : Bool}:
  match m:
    case NoSeenSplit{}:
      seen_contains_when_none(seen, find, hm)
    case YesSeenSplit{+s}:
      +hfind = Equal.trans(GraphValidate.SeenFind,
        entry_to_find(split_entry(s)),
        GraphValidate.seen_find(seen, find),
        GraphValidate.SeenMissing{},
        Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, find), entry_to_find(split_entry(s)),
          seen_some_find(seen, find, GraphValidate.SeenMissing{}, s, hm)),
        hmiss)
      seen_find_missing_some(s, seen, find, hfind)

def seen_find_missing_not_contained_pf(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hmiss: {GraphValidate.seen_find(seen, find) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}) ->
  {GraphValidate.seen_contains(seen, find) == False{} : Bool}:
  seen_find_missing_not_contained_go(find_last_seen(find, seen), seen, find, {==}, hmiss)

# ------------------------------------------------------------------------------
# 7. GraphValidate.inputs_spend: exact extension, freshness, duplicate rejection
# ------------------------------------------------------------------------------

def inputs_spend_rejects_contained_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32,
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == True{} : Bool}) ->
  {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}} : GraphValidate.InputsOut}:
  Equal.cong(Bool, GraphValidate.InputsOut,
    b => GraphValidate.inputs_spend.go(seen, known, spent, GraphValidate.spend_key(ptxid, vout), b),
    GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent), True{}, hmem)

def inputs_spend_rejects_split_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +pre: +List<+List<U32>>, +post: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32) ->
  {GraphValidate.inputs_spend(seen, known, List.append(&2, +List<U32>, pre, Con{GraphValidate.spend_key(ptxid, vout), post}), ptxid, vout)
    == GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}} : GraphValidate.InputsOut}:
  inputs_spend_rejects_contained_pf(seen, known,
    List.append(&2, +List<U32>, pre, Con{GraphValidate.spend_key(ptxid, vout), post}), ptxid, vout,
    list_contains_split_complete_pf(pre, GraphValidate.spend_key(ptxid, vout), post))

def inputs_spend_ok_exact_go(+mem: Bool, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == mem : Bool},
  hok: {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == Con{GraphValidate.spend_key(ptxid, vout), spent} : +List<+List<U32>>}:
  match mem:
    case True{}:
      +hfail = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}},
        GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
          GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}},
          inputs_spend_rejects_contained_pf(seen, known, spent, ptxid, vout, hmem)),
        hok)
      inputs_fail_absurd({spent_out == Con{GraphValidate.spend_key(ptxid, vout), spent} : +List<+List<U32>>},
        GraphValidate.ConflictingOutpoint{}, spent_out, hfail)
    case False{}:
      +hstep = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsOk{Con{GraphValidate.spend_key(ptxid, vout), spent}},
        GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
          GraphValidate.InputsOk{Con{GraphValidate.spend_key(ptxid, vout), spent}},
          Equal.cong(Bool, GraphValidate.InputsOut,
            b => GraphValidate.inputs_spend.go(seen, known, spent, GraphValidate.spend_key(ptxid, vout), b),
            GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent), False{}, hmem)),
        hok)
      Equal.sym(+List<+List<U32>>, Con{GraphValidate.spend_key(ptxid, vout), spent}, spent_out,
        inputs_ok_inj(Con{GraphValidate.spend_key(ptxid, vout), spent}, spent_out, hstep))

def inputs_spend_ok_exact_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == Con{GraphValidate.spend_key(ptxid, vout), spent} : +List<+List<U32>>}:
  inputs_spend_ok_exact_go(GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent),
    seen, known, spent, ptxid, vout, spent_out, {==}, hok)

def inputs_spend_ok_fresh_go(+mem: Bool, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == mem : Bool},
  hok: {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == False{} : Bool}:
  match mem:
    case False{}: hmem
    case True{}:
      +hfail = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}},
        GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
          GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}},
          inputs_spend_rejects_contained_pf(seen, known, spent, ptxid, vout, hmem)),
        hok)
      inputs_fail_absurd({GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == False{} : Bool},
        GraphValidate.ConflictingOutpoint{}, spent_out, hfail)

def inputs_spend_ok_fresh_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == False{} : Bool}:
  inputs_spend_ok_fresh_go(GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent),
    seen, known, spent, ptxid, vout, spent_out, {==}, hok)

# ------------------------------------------------------------------------------
# 8. GraphValidate.inputs_resolve: unified witness, branch witnesses, spent-set
#    exactness, agreement vout-independence, and negative soundness
# ------------------------------------------------------------------------------

# Constructive resolution source witness.
# Agreement constructors carry ONLY structural membership splits — zero
# source-output counts, satoshi amounts, or scripts.
type ResolutionSource is Data:
  NoResolutionWitness{}
  RawSourceWitness{pre: +List<GraphValidate.SeenEntry>, post: +List<GraphValidate.SeenEntry>, n_outputs: Nat}
  SeenAgreementWitness{pre: +List<GraphValidate.SeenEntry>, post: +List<GraphValidate.SeenEntry>}
  KnownAgreementWitness{pre: +List<+List<U32>>, post: +List<+List<U32>>}

def bytes_split_to_known(+bs: BytesSplit) -> ResolutionSource:
  match bs:
    case BytesSplit{pre, post}:
      KnownAgreementWitness{pre, post}

def extract_resolution_witness.known(ok: Bool, +known: +List<+List<U32>>, +ptxid: +List<U32>) -> ResolutionSource:
  match ok:
    case True{}:
      bytes_split_to_known(split_bytes_at(ptxid, known))
    case False{}:
      NoResolutionWitness{}

def extract_resolution_witness.seen(+m: MaybeSeenSplit, +known: +List<+List<U32>>, +ptxid: +List<U32>) -> ResolutionSource:
  match m:
    case YesSeenSplit{SeenSplit{pre, GraphValidate.SeenRaw{_, n_outputs}, post}}:
      RawSourceWitness{pre, post, n_outputs}
    case YesSeenSplit{SeenSplit{pre, GraphValidate.SeenAgreement{_}, post}}:
      SeenAgreementWitness{pre, post}
    case NoSeenSplit{}:
      extract_resolution_witness.known(GraphValidate.known_contains(ptxid, known), known, ptxid)

def extract_resolution_witness(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>, +ptxid: +List<U32>) -> ResolutionSource:
  extract_resolution_witness.seen(find_last_seen(ptxid, seen), known, ptxid)

def verify_resolution_witness(+w: ResolutionSource, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32) -> Bool:
  match w:
    case NoResolutionWitness{}:
      False{}
    case RawSourceWitness{pre, post, n_outputs}:
      Bool.and(
        seen_list_eq(List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{ptxid, n_outputs}, post}), seen),
        GraphValidate.outputs_in_range(vout, n_outputs))
    case SeenAgreementWitness{pre, post}:
      seen_list_eq(List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenAgreement{ptxid}, post}), seen)
    case KnownAgreementWitness{pre, post}:
      Bool.and(
        Bool.not(GraphValidate.seen_contains(seen, ptxid)),
        bytes_list_eq(List.append(&2, +List<U32>, pre, Con{ptxid, post}), known))

# Helper: inputs_range == InputsOk implies outputs_in_range == True{} and inputs_spend == InputsOk
def inputs_range_ok_in_range_go(+ok: Bool, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +n_outputs: Nat, +spent_out: +List<+List<U32>>,
  h_in: {GraphValidate.outputs_in_range(vout, n_outputs) == ok : Bool},
  hres: {GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  match ok:
    case True{}: h_in
    case False{}:
      +hfail = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{GraphValidate.OutOfRangeVout{}},
        GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)),
          GraphValidate.InputsFail{GraphValidate.OutOfRangeVout{}},
          Equal.cong(Bool, GraphValidate.InputsOut,
            b => GraphValidate.inputs_range(seen, known, spent, ptxid, vout, b),
            GraphValidate.outputs_in_range(vout, n_outputs), False{}, h_in)),
        hres)
      inputs_fail_absurd({GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool},
        GraphValidate.OutOfRangeVout{}, spent_out, hfail)

def inputs_range_ok_spend_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +n_outputs: Nat, +spent_out: +List<+List<U32>>,
  +hres: {GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}:
  +h_in = inputs_range_ok_in_range_go(GraphValidate.outputs_in_range(vout, n_outputs),
    seen, known, spent, ptxid, vout, n_outputs, spent_out, {==}, hres)
  Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
    GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)),
    GraphValidate.InputsOk{spent_out},
    Equal.sym(GraphValidate.InputsOut,
      GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)),
      GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
      Equal.cong(Bool, GraphValidate.InputsOut,
        b => GraphValidate.inputs_range(seen, known, spent, ptxid, vout, b),
        GraphValidate.outputs_in_range(vout, n_outputs), True{}, h_in)),
    hres)

# Helper: inputs_known == InputsOk implies known_contains == True{} and inputs_spend == InputsOk
def inputs_known_ok_mem_go(+ok: Bool, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  h_in: {GraphValidate.known_contains(ptxid, known) == ok : Bool},
  hres: {GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.known_contains(ptxid, known) == True{} : Bool}:
  match ok:
    case True{}: h_in
    case False{}:
      +hfail = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{GraphValidate.MissingDependency{}},
        GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
          GraphValidate.InputsFail{GraphValidate.MissingDependency{}},
          Equal.cong(Bool, GraphValidate.InputsOut,
            b => GraphValidate.inputs_known(seen, known, spent, ptxid, vout, b),
            GraphValidate.known_contains(ptxid, known), False{}, h_in)),
        hres)
      inputs_fail_absurd({GraphValidate.known_contains(ptxid, known) == True{} : Bool},
        GraphValidate.MissingDependency{}, spent_out, hfail)

def inputs_known_ok_spend_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  +hres: {GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}:
  +h_in = inputs_known_ok_mem_go(GraphValidate.known_contains(ptxid, known),
    seen, known, spent, ptxid, vout, spent_out, {==}, hres)
  Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
    GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
    GraphValidate.InputsOk{spent_out},
    Equal.sym(GraphValidate.InputsOut,
      GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
      GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
      Equal.cong(Bool, GraphValidate.InputsOut,
        b => GraphValidate.inputs_known(seen, known, spent, ptxid, vout, b),
        GraphValidate.known_contains(ptxid, known), True{}, h_in)),
    hres)

# inputs_resolve == InputsOk{spent_out} implies inputs_spend == InputsOk{spent_out}
def inputs_resolve_ok_to_spend_go(+f: GraphValidate.SeenFind, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hf: {GraphValidate.seen_find(seen, ptxid) == f : GraphValidate.SeenFind},
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}:
  match f:
    case GraphValidate.SeenRawFound{+n_outputs}:
      +hfound = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_found(seen, known, spent, ptxid, vout, GraphValidate.SeenRawFound{n_outputs}),
        GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
          x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
          GraphValidate.SeenRawFound{n_outputs}, GraphValidate.seen_find(seen, ptxid),
          Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenRawFound{n_outputs}, hf)),
        hok)
      inputs_range_ok_spend_pf(seen, known, spent, ptxid, vout, n_outputs, spent_out, hfound)
    case GraphValidate.SeenAgreementFound{}:
      Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_found(seen, known, spent, ptxid, vout, GraphValidate.SeenAgreementFound{}),
        GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
          x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
          GraphValidate.SeenAgreementFound{}, GraphValidate.seen_find(seen, ptxid),
          Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenAgreementFound{}, hf)),
        hok)
    case GraphValidate.SeenMissing{}:
      +hfound = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_found(seen, known, spent, ptxid, vout, GraphValidate.SeenMissing{}),
        GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
          x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
          GraphValidate.SeenMissing{}, GraphValidate.seen_find(seen, ptxid),
          Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenMissing{}, hf)),
        hok)
      inputs_known_ok_spend_pf(seen, known, spent, ptxid, vout, spent_out, hfound)

def inputs_resolve_ok_to_spend(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}:
  inputs_resolve_ok_to_spend_go(GraphValidate.seen_find(seen, ptxid), seen, known, spent, ptxid, vout, spent_out, {==}, hok)

def inputs_resolve_ok_spent_exact_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == Con{GraphValidate.spend_key(ptxid, vout), spent} : +List<+List<U32>>}:
  inputs_spend_ok_exact_pf(seen, known, spent, ptxid, vout, spent_out,
    inputs_resolve_ok_to_spend(seen, known, spent, ptxid, vout, spent_out, hok))

def inputs_resolve_ok_fresh_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == False{} : Bool}:
  inputs_spend_ok_fresh_pf(seen, known, spent, ptxid, vout, spent_out,
    inputs_resolve_ok_to_spend(seen, known, spent, ptxid, vout, spent_out, hok))

# Duplicate rejection at inputs_resolve level: if spend_key is already in spent,
# inputs_resolve NEVER returns InputsOk (returns InputsFail{_}).
def inputs_resolve_rejects_spent_go(+r: GraphValidate.InputsOut, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32,
  hr: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == r : GraphValidate.InputsOut},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == True{} : Bool}) ->
  {is_inputs_ok(GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout)) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{e}:
      Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
        GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
        GraphValidate.InputsFail{e}, hr)
    case GraphValidate.InputsOk{spent_out}:
      +hfresh = inputs_resolve_ok_fresh_pf(seen, known, spent, ptxid, vout, spent_out, hr)
      +hbad = Equal.trans(Bool,
        False{},
        GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent),
        True{},
        Equal.sym(Bool, GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent), False{}, hfresh),
        hmem)
      absurd_false_eq_true({is_inputs_ok(GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout)) == False{} : Bool}, hbad)

def inputs_resolve_rejects_prior_spent_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32,
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(ptxid, vout), spent) == True{} : Bool}) ->
  {is_inputs_ok(GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout)) == False{} : Bool}:
  inputs_resolve_rejects_spent_go(GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    seen, known, spent, ptxid, vout, {==}, hmem)

# Branch-specific resolution witness theorems:

def inputs_resolve_raw_in_range_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +n_outputs: Nat, +spent_out: +List<+List<U32>>,
  hraw: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  +hfound = Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)),
    GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    GraphValidate.InputsOk{spent_out},
    Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
      x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
      GraphValidate.SeenRawFound{n_outputs}, GraphValidate.seen_find(seen, ptxid),
      Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenRawFound{n_outputs}, hraw)),
    hok)
  inputs_range_ok_in_range_go(GraphValidate.outputs_in_range(vout, n_outputs),
    seen, known, spent, ptxid, vout, n_outputs, spent_out, {==}, hfound)

def inputs_resolve_known_witness_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hmiss: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {reconstruct_bytes(ptxid, split_bytes_at(ptxid, known)) == known : +List<+List<U32>>}:
  +hfound = Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
    GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    GraphValidate.InputsOk{spent_out},
    Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
      x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
      GraphValidate.SeenMissing{}, GraphValidate.seen_find(seen, ptxid),
      Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenMissing{}, hmiss)),
    hok)
  +hmem = inputs_known_ok_mem_go(GraphValidate.known_contains(ptxid, known),
    seen, known, spent, ptxid, vout, spent_out, {==}, hfound)
  known_contains_sound_pf(ptxid, known, hmem)

# Agreement vout-independence (no fabricated output bounds, amounts, or scripts):
def inputs_resolve_seen_agr_vout_indep_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32,
  hagr: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenAgreementFound{} : GraphValidate.SeenFind}) ->
  {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) : GraphValidate.InputsOut}:
  Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
    x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
    GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenAgreementFound{}, hagr)

def inputs_resolve_known_agr_vout_indep_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32,
  hmiss: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hmem: {GraphValidate.known_contains(ptxid, known) == True{} : Bool}) ->
  {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.inputs_spend(seen, known, spent, ptxid, vout) : GraphValidate.InputsOut}:
  Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
    GraphValidate.inputs_spend(seen, known, spent, ptxid, vout),
    Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
      x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
      GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenMissing{}, hmiss),
    Equal.cong(Bool, GraphValidate.InputsOut,
      b => GraphValidate.inputs_known(seen, known, spent, ptxid, vout, b),
      GraphValidate.known_contains(ptxid, known), True{}, hmem))

# Negative soundness: absent source rejects with MissingDependency{}, raw OOR rejects with OutOfRangeVout{}
def inputs_resolve_absent_missing_dep_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32,
  hmiss: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hnot: {GraphValidate.known_contains(ptxid, known) == False{} : Bool}) ->
  {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsFail{GraphValidate.MissingDependency{}} : GraphValidate.InputsOut}:
  Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
    GraphValidate.InputsFail{GraphValidate.MissingDependency{}},
    Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
      x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
      GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenMissing{}, hmiss),
    Equal.cong(Bool, GraphValidate.InputsOut,
      b => GraphValidate.inputs_known(seen, known, spent, ptxid, vout, b),
      GraphValidate.known_contains(ptxid, known), False{}, hnot))

def inputs_resolve_raw_oor_rejects_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +n_outputs: Nat,
  hraw: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hoor: {GraphValidate.outputs_in_range(vout, n_outputs) == False{} : Bool}) ->
  {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsFail{GraphValidate.OutOfRangeVout{}} : GraphValidate.InputsOut}:
  Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    GraphValidate.inputs_range(seen, known, spent, ptxid, vout, GraphValidate.outputs_in_range(vout, n_outputs)),
    GraphValidate.InputsFail{GraphValidate.OutOfRangeVout{}},
    Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
      x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
      GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenRawFound{n_outputs}, hraw),
    Equal.cong(Bool, GraphValidate.InputsOut,
      b => GraphValidate.inputs_range(seen, known, spent, ptxid, vout, b),
      GraphValidate.outputs_in_range(vout, n_outputs), False{}, hoor))

# Unified witness soundness (NO branch pre-condition!):
def extract_known_witness_valid(+bs: BytesSplit, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +ptxid: +List<U32>, +vout: U32,
  hbs: {split_bytes_at(ptxid, known) == bs : BytesSplit},
  hnotseen: {GraphValidate.seen_contains(seen, ptxid) == False{} : Bool},
  hrec: {reconstruct_bytes(ptxid, bs) == known : +List<+List<U32>>}) ->
  {verify_resolution_witness(bytes_split_to_known(bs), seen, known, ptxid, vout) == True{} : Bool}:
  match bs:
    case BytesSplit{+pre, +post}:
      +h1 = Equal.cong(Bool, Bool, Bool.not, GraphValidate.seen_contains(seen, ptxid), False{}, hnotseen)
      +h2 = Equal.trans(Bool,
        bytes_list_eq(List.append(&2, +List<U32>, pre, Con{ptxid, post}), known),
        bytes_list_eq(known, known),
        True{},
        Equal.cong(+List<+List<U32>>, Bool, xs => bytes_list_eq(xs, known),
          List.append(&2, +List<U32>, pre, Con{ptxid, post}), known, hrec),
        bytes_list_eq_refl(known))
      bool_and_intro(Bool.not(GraphValidate.seen_contains(seen, ptxid)),
        bytes_list_eq(List.append(&2, +List<U32>, pre, Con{ptxid, post}), known), h1, h2)

def resolve_witness_valid_known_branch(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  +hm: {find_last_seen(ptxid, seen) == NoSeenSplit{} : MaybeSeenSplit},
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {verify_resolution_witness(extract_resolution_witness.seen(NoSeenSplit{}, known, ptxid), seen, known, ptxid, vout) == True{} : Bool}:
  +hmiss = seen_find_when_none(seen, ptxid, GraphValidate.SeenMissing{}, hm)
  +hnotseen = seen_contains_when_none(seen, ptxid, hm)
  +hfound = Equal.trans(GraphValidate.InputsOut,
    GraphValidate.inputs_known(seen, known, spent, ptxid, vout, GraphValidate.known_contains(ptxid, known)),
    GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
    GraphValidate.InputsOk{spent_out},
    Equal.cong(GraphValidate.SeenFind, GraphValidate.InputsOut,
      x => GraphValidate.inputs_found(seen, known, spent, ptxid, vout, x),
      GraphValidate.SeenMissing{}, GraphValidate.seen_find(seen, ptxid),
      Equal.sym(GraphValidate.SeenFind, GraphValidate.seen_find(seen, ptxid), GraphValidate.SeenMissing{}, hmiss)),
    hok)
  +hmem = inputs_known_ok_mem_go(GraphValidate.known_contains(ptxid, known),
    seen, known, spent, ptxid, vout, spent_out, {==}, hfound)
  +hrec = known_contains_sound_pf(ptxid, known, hmem)
  +hstep = Equal.cong(Bool, Bool,
    b => verify_resolution_witness(extract_resolution_witness.known(b, known, ptxid), seen, known, ptxid, vout),
    GraphValidate.known_contains(ptxid, known), True{}, hmem)
  Equal.trans(Bool,
    verify_resolution_witness(extract_resolution_witness.seen(NoSeenSplit{}, known, ptxid), seen, known, ptxid, vout),
    verify_resolution_witness(bytes_split_to_known(split_bytes_at(ptxid, known)), seen, known, ptxid, vout),
    True{},
    hstep,
    extract_known_witness_valid(split_bytes_at(ptxid, known), seen, known, ptxid, vout, {==}, hnotseen, hrec))

def resolve_witness_valid_some(+s: SeenSplit, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hrew: {verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout)
    == verify_resolution_witness(extract_resolution_witness.seen(YesSeenSplit{s}, known, ptxid), seen, known, ptxid, vout) : Bool},
  hrec: {reconstruct_split(s) == seen : +List<GraphValidate.SeenEntry>},
  hid: {GraphValidate.seen_entry_id(split_entry(s)) == ptxid : +List<U32>},
  hfind: {GraphValidate.seen_find(seen, ptxid) == entry_to_find(split_entry(s)) : GraphValidate.SeenFind},
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout) == True{} : Bool}:
  match s:
    case SeenSplit{+pre, +entry, +post}:
      match entry:
        case GraphValidate.SeenRaw{+txid, +n_outputs}:
          +h_in = inputs_resolve_raw_in_range_pf(seen, known, spent, ptxid, vout, n_outputs, spent_out, hfind, hok)
          +hraw_rec = Equal.trans(+List<GraphValidate.SeenEntry>,
            List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{ptxid, n_outputs}, post}),
            List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{txid, n_outputs}, post}),
            seen,
            Equal.cong(+List<U32>, +List<GraphValidate.SeenEntry>,
              x => List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{x, n_outputs}, post}),
              ptxid, txid, Equal.sym(+List<U32>, txid, ptxid, hid)),
            hrec)
          +hlist_ok = Equal.trans(Bool,
            seen_list_eq(List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{ptxid, n_outputs}, post}), seen),
            seen_list_eq(seen, seen),
            True{},
            Equal.cong(+List<GraphValidate.SeenEntry>, Bool, xs => seen_list_eq(xs, seen),
              List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{ptxid, n_outputs}, post}), seen, hraw_rec),
            seen_list_eq_refl(seen))
          Equal.trans(Bool,
            verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout),
            verify_resolution_witness(RawSourceWitness{pre, post, n_outputs}, seen, known, ptxid, vout),
            True{},
            hrew,
            bool_and_intro(
              seen_list_eq(List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenRaw{ptxid, n_outputs}, post}), seen),
              GraphValidate.outputs_in_range(vout, n_outputs),
              hlist_ok, h_in))
        case GraphValidate.SeenAgreement{+txid}:
          +hagr_rec = Equal.trans(+List<GraphValidate.SeenEntry>,
            List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenAgreement{ptxid}, post}),
            List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenAgreement{txid}, post}),
            seen,
            Equal.cong(+List<U32>, +List<GraphValidate.SeenEntry>,
              x => List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenAgreement{x}, post}),
              ptxid, txid, Equal.sym(+List<U32>, txid, ptxid, hid)),
            hrec)
          +hlist_ok = Equal.trans(Bool,
            seen_list_eq(List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenAgreement{ptxid}, post}), seen),
            seen_list_eq(seen, seen),
            True{},
            Equal.cong(+List<GraphValidate.SeenEntry>, Bool, xs => seen_list_eq(xs, seen),
              List.append(&2, GraphValidate.SeenEntry, pre, Con{GraphValidate.SeenAgreement{ptxid}, post}), seen, hagr_rec),
            seen_list_eq_refl(seen))
          Equal.trans(Bool,
            verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout),
            verify_resolution_witness(SeenAgreementWitness{pre, post}, seen, known, ptxid, vout),
            True{},
            hrew,
            hlist_ok)

def resolve_witness_valid_go(+m: MaybeSeenSplit, +seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  +hm: {find_last_seen(ptxid, seen) == m : MaybeSeenSplit},
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout) == True{} : Bool}:
  match m:
    case NoSeenSplit{}:
      +hrew = Equal.cong(MaybeSeenSplit, Bool,
        x => verify_resolution_witness(extract_resolution_witness.seen(x, known, ptxid), seen, known, ptxid, vout),
        find_last_seen(ptxid, seen), NoSeenSplit{}, hm)
      Equal.trans(Bool,
        verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout),
        verify_resolution_witness(extract_resolution_witness.seen(NoSeenSplit{}, known, ptxid), seen, known, ptxid, vout),
        True{},
        hrew,
        resolve_witness_valid_known_branch(seen, known, spent, ptxid, vout, spent_out, hm, hok))
    case YesSeenSplit{+s}:
      +hrew = Equal.cong(MaybeSeenSplit, Bool,
        x => verify_resolution_witness(extract_resolution_witness.seen(x, known, ptxid), seen, known, ptxid, vout),
        find_last_seen(ptxid, seen), YesSeenSplit{s}, hm)
      +hrec = seen_some_reconstruct(seen, ptxid, s, hm)
      +hid = seen_some_id(seen, ptxid, s, hm)
      +hfind = seen_some_find(seen, ptxid, GraphValidate.SeenMissing{}, s, hm)
      resolve_witness_valid_some(s, seen, known, spent, ptxid, vout, spent_out, hrew, hrec, hid, hfind, hok)

def inputs_resolve_ok_witness_valid_pf(+seen: +List<GraphValidate.SeenEntry>, +known: +List<+List<U32>>,
  +spent: +List<+List<U32>>, +ptxid: +List<U32>, +vout: U32, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, known, ptxid), seen, known, ptxid, vout) == True{} : Bool}:
  resolve_witness_valid_go(find_last_seen(ptxid, seen), seen, known, spent, ptxid, vout, spent_out, {==}, hok)

# ------------------------------------------------------------------------------
# 9. Multi-input list induction: GraphValidate.inputs_go & resolve_inputs
# ------------------------------------------------------------------------------

def inputs_go_fail_all(+inputs: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>,
  +known: +List<+List<U32>>, +error: GraphValidate.GraphError) ->
  {GraphValidate.inputs_go(inputs, seen, known, GraphValidate.InputsFail{error}) == GraphValidate.InputsFail{error} : GraphValidate.InputsOut}:
  match inputs:
    case Nil{}: {==}
    case Con{TBytes.TxInBytes{_, _, _}, _}: {==}

def spend_keys_rev(+inputs: +List<TBytes.TxInBytes>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match inputs:
    case Nil{}:
      acc
    case Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, _, _}, t}:
      spend_keys_rev(t, Con{GraphValidate.spend_key(txid, vout), acc})

def list_append_bytes_assoc(+xs: +List<+List<U32>>, +ys: +List<+List<U32>>, +zs: +List<+List<U32>>) ->
  {List.append(&2, +List<U32>, List.append(&2, +List<U32>, xs, ys), zs)
    == List.append(&2, +List<U32>, xs, List.append(&2, +List<U32>, ys, zs)) : +List<+List<U32>>}:
  match xs:
    case Nil{}: {==}
    case Con{h, t}:
      Equal.cong(+List<+List<U32>>, +List<+List<U32>>, r => Con{h, r},
        List.append(&2, +List<U32>, List.append(&2, +List<U32>, t, ys), zs),
        List.append(&2, +List<U32>, t, List.append(&2, +List<U32>, ys, zs)),
        list_append_bytes_assoc(t, ys, zs))

def spend_keys_rev_acc_pf(+inputs: +List<TBytes.TxInBytes>, +acc: +List<+List<U32>>, +tail: +List<+List<U32>>) ->
  {spend_keys_rev(inputs, List.append(&2, +List<U32>, acc, tail))
    == List.append(&2, +List<U32>, spend_keys_rev(inputs, acc), tail) : +List<+List<U32>>}:
  match inputs:
    case Nil{}: {==}
    case Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, _, _}, t}:
      spend_keys_rev_acc_pf(t, Con{GraphValidate.spend_key(txid, vout), acc}, tail)

def spend_keys_rev_split_pf(+inputs: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>) ->
  {spend_keys_rev(inputs, spent) == List.append(&2, +List<U32>, spend_keys_rev(inputs, Nil{}), spent) : +List<+List<U32>>}:
  spend_keys_rev_acc_pf(inputs, Nil{}, spent)

def resolve_inputs_exact_step(+r: GraphValidate.InputsOut, +txid: +List<U32>, +vout: U32,
  +t: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +known: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, txid, vout) == r : GraphValidate.InputsOut},
  hok: {GraphValidate.inputs_go(t, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut},
  ih: {GraphValidate.resolve_inputs(t, seen, inputs_ok_spent(r), known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut} ->
    {spent_out == spend_keys_rev(t, inputs_ok_spent(r)) : +List<+List<U32>>}) ->
  {spent_out == spend_keys_rev(t, Con{GraphValidate.spend_key(txid, vout), spent}) : +List<+List<U32>>}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(t, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.inputs_go(t, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(t, seen, known, st),
          GraphValidate.InputsFail{e}, GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, txid, vout), GraphValidate.InputsFail{e}, hr)),
        hok)
      +hbad = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{e},
        GraphValidate.inputs_go(t, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_go(t, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(t, seen, known, e)),
        hgo)
      inputs_fail_absurd({spent_out == spend_keys_rev(t, Con{GraphValidate.spend_key(txid, vout), spent}) : +List<+List<U32>>},
        e, spent_out, hbad)
    case GraphValidate.InputsOk{+s1}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(t, seen, known, GraphValidate.InputsOk{s1}),
        GraphValidate.inputs_go(t, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(t, seen, known, st),
          GraphValidate.InputsOk{s1}, GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, txid, vout), GraphValidate.InputsOk{s1}, hr)),
        hok)
      +hs1 = inputs_resolve_ok_spent_exact_pf(seen, known, spent, txid, vout, s1, hr)
      Equal.trans(+List<+List<U32>>,
        spent_out,
        spend_keys_rev(t, s1),
        spend_keys_rev(t, Con{GraphValidate.spend_key(txid, vout), spent}),
        ih(hgo),
        Equal.cong(+List<+List<U32>>, +List<+List<U32>>, s => spend_keys_rev(t, s),
          s1, Con{GraphValidate.spend_key(txid, vout), spent}, hs1))

def resolve_inputs_ok_rev_pf(+inputs: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>,
  +spent: +List<+List<U32>>, +known: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.resolve_inputs(inputs, seen, spent, known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == spend_keys_rev(inputs, spent) : +List<+List<U32>>}:
  match inputs:
    case Nil{}:
      Equal.sym(+List<+List<U32>>, spent, spent_out, inputs_ok_inj(spent, spent_out, hok))
    case Con{TBytes.TxInBytes{Prevout.Outpoint{+txid, +vout}, _, _}, +t}:
      resolve_inputs_exact_step(GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
        txid, vout, t, seen, spent, known, spent_out, {==}, hok,
        hs1 => resolve_inputs_ok_rev_pf(t, seen, inputs_ok_spent(GraphValidate.inputs_resolve(seen, known, spent, txid, vout)), known, spent_out, hs1))

def resolve_inputs_spent_exact_pf(+inputs: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>,
  +spent: +List<+List<U32>>, +known: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.resolve_inputs(inputs, seen, spent, known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == List.append(&2, +List<U32>, spend_keys_rev(inputs, Nil{}), spent) : +List<+List<U32>>}:
  Equal.trans(+List<+List<U32>>,
    spent_out,
    spend_keys_rev(inputs, spent),
    List.append(&2, +List<U32>, spend_keys_rev(inputs, Nil{}), spent),
    resolve_inputs_ok_rev_pf(inputs, seen, spent, known, spent_out, hok),
    spend_keys_rev_split_pf(inputs, spent))

def resolve_inputs_preserves_spent_pf(+inputs: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>,
  +spent: +List<+List<U32>>, +known: +List<+List<U32>>, +spent_out: +List<+List<U32>>, +old_key: +List<U32>,
  hok: {GraphValidate.resolve_inputs(inputs, seen, spent, known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut},
  hmem: {GraphValidate.list_contains(old_key, spent) == True{} : Bool}) ->
  {GraphValidate.list_contains(old_key, spent_out) == True{} : Bool}:
  +heq = resolve_inputs_spent_exact_pf(inputs, seen, spent, known, spent_out, hok)
  Equal.trans(Bool,
    GraphValidate.list_contains(old_key, spent_out),
    GraphValidate.list_contains(old_key, List.append(&2, +List<U32>, spend_keys_rev(inputs, Nil{}), spent)),
    True{},
    Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(old_key, xs),
      spent_out, List.append(&2, +List<U32>, spend_keys_rev(inputs, Nil{}), spent), heq),
    list_contains_append_mono(spend_keys_rev(inputs, Nil{}), spent, old_key, hmem))

# Multi-input duplicate rejection: any input already in prior `spent` never succeeds
def resolve_inputs_prior_head_step(+r: GraphValidate.InputsOut, +txid: +List<U32>, +vout: U32,
  +post_in: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +known: +List<+List<U32>>,
  hr: {GraphValidate.inputs_resolve(seen, known, spent, txid, vout) == r : GraphValidate.InputsOut},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool}) ->
  {is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout))),
        is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, txid, vout), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(post_in, seen, known, e)))
    case GraphValidate.InputsOk{+s1}:
      +hfresh = inputs_resolve_ok_fresh_pf(seen, known, spent, txid, vout, s1, hr)
      +hbad = Equal.trans(Bool,
        False{},
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent),
        True{},
        Equal.sym(Bool, GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent), False{}, hfresh),
        hmem)
      absurd_false_eq_true(
        {is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout))) == False{} : Bool},
        hbad)

def resolve_inputs_prior_cons_step(+r: GraphValidate.InputsOut, +h_txid: +List<U32>, +h_vout: U32,
  +t_pre: +List<TBytes.TxInBytes>, +inp: TBytes.TxInBytes, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +txid: +List<U32>, +vout: U32,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout) == r : GraphValidate.InputsOut},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool},
  ih: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), inputs_ok_spent(r)) == True{} : Bool} ->
    {is_inputs_ok(GraphValidate.resolve_inputs(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, inputs_ok_spent(r), known)) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))),
        is_inputs_ok(GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, e)))
    case GraphValidate.InputsOk{+s1}:
      +hs1 = inputs_resolve_ok_spent_exact_pf(seen, known, spent, h_txid, h_vout, s1, hr)
      +hmem1 = Equal.trans(Bool,
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), s1),
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), Con{GraphValidate.spend_key(h_txid, h_vout), spent}),
        True{},
        Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), xs),
          s1, Con{GraphValidate.spend_key(h_txid, h_vout), spent}, hs1),
        list_contains_cons_mono(GraphValidate.spend_key(h_txid, h_vout), spent, GraphValidate.spend_key(txid, vout), hmem))
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))),
        is_inputs_ok(GraphValidate.resolve_inputs(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, s1, known)),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(List.append(&2, TBytes.TxInBytes, t_pre, Con{inp, post_in}), seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsOk{s1}, hr),
        ih(hmem1))

def resolve_inputs_rejects_prior_spent_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool}) ->
  {is_inputs_ok(GraphValidate.resolve_inputs(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    seen, spent, known)) == False{} : Bool}:
  match pre_in:
    case Nil{}:
      resolve_inputs_prior_head_step(GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
        txid, vout, post_in, seen, spent, known, {==}, hmem)
    case Con{TBytes.TxInBytes{Prevout.Outpoint{+h_txid, +h_vout}, _, _}, +t_pre}:
      resolve_inputs_prior_cons_step(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
        h_txid, h_vout, t_pre, TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in,
        seen, spent, known, txid, vout, {==}, hmem,
        hm1 => resolve_inputs_rejects_prior_spent_pf(t_pre, txid, vout, sig, seq, post_in, seen, inputs_ok_spent(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)), known, hm1))

# Intra-transaction duplicate outpoints within the same input list never succeed
def resolve_inputs_dup_head_step(+r: GraphValidate.InputsOut, +txid: +List<U32>, +vout: U32,
  +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, txid, vout) == r : GraphValidate.InputsOut}) ->
  {is_inputs_ok(GraphValidate.inputs_go(
    List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in}),
    seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +tail_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(tail_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout))),
        is_inputs_ok(GraphValidate.inputs_go(tail_in, seen, known, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(tail_in, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, txid, vout), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.inputs_go(tail_in, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(tail_in, seen, known, e)))
    case GraphValidate.InputsOk{+s1}:
      +tail_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})
      +hs1 = inputs_resolve_ok_spent_exact_pf(seen, known, spent, txid, vout, s1, hr)
      +hmem1 = Equal.trans(Bool,
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), s1),
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), Con{GraphValidate.spend_key(txid, vout), spent}),
        True{},
        Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), xs),
          s1, Con{GraphValidate.spend_key(txid, vout), spent}, hs1),
        list_contains_head_pf(GraphValidate.spend_key(txid, vout), spent))
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(tail_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout))),
        is_inputs_ok(GraphValidate.resolve_inputs(tail_in, seen, s1, known)),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(tail_in, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, txid, vout), GraphValidate.InputsOk{s1}, hr),
        resolve_inputs_rejects_prior_spent_pf(mid_in, txid, vout, sig2, seq2, post_in, seen, s1, known, hmem1))

def resolve_inputs_dup_cons_step(+r: GraphValidate.InputsOut, +h_txid: +List<U32>, +h_vout: U32,
  +rest: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  hr: {GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout) == r : GraphValidate.InputsOut},
  ih: {is_inputs_ok(GraphValidate.resolve_inputs(rest, seen, inputs_ok_spent(r), known)) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))),
        is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(rest, seen, known, e)))
    case GraphValidate.InputsOk{+s1}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))),
        is_inputs_ok(GraphValidate.resolve_inputs(rest, seen, s1, known)),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsOk{s1}, hr),
        ih)

def resolve_inputs_rejects_dup_inputs_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig1: +List<U32>, +seq1: U32, +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32,
  +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>) ->
  {is_inputs_ok(GraphValidate.resolve_inputs(
    List.append(&2, TBytes.TxInBytes, pre_in,
      Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
        List.append(&2, TBytes.TxInBytes, mid_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
    seen, spent, known)) == False{} : Bool}:
  match pre_in:
    case Nil{}:
      resolve_inputs_dup_head_step(GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
        txid, vout, mid_in, sig2, seq2, post_in, seen, spent, known, {==})
    case Con{TBytes.TxInBytes{Prevout.Outpoint{+h_txid, +h_vout}, _, _}, +t_pre}:
      +rest_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, t_pre,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
          List.append(&2, TBytes.TxInBytes, mid_in,
            Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})})
      resolve_inputs_dup_cons_step(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
        h_txid, h_vout, rest_in, seen, spent, known, {==},
        resolve_inputs_rejects_dup_inputs_pf(t_pre, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, seen, inputs_ok_spent(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)), known))

# Every input in an accepted resolve_inputs carries a valid resolution witness
def resolve_inputs_witness_head_step(+r: GraphValidate.InputsOut, +txid: +List<U32>, +vout: U32,
  +post_in: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +known: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, txid, vout) == r : GraphValidate.InputsOut},
  hok: {GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, known, txid), seen, known, txid, vout) == True{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, txid, vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(post_in, seen, known, st),
          GraphValidate.InputsFail{e}, GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, txid, vout), GraphValidate.InputsFail{e}, hr)),
        hok)
      +hbad = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{e},
        GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(post_in, seen, known, e)),
        hgo)
      inputs_fail_absurd(
        {verify_resolution_witness(extract_resolution_witness(seen, known, txid), seen, known, txid, vout) == True{} : Bool},
        e, spent_out, hbad)
    case GraphValidate.InputsOk{+s1}:
      inputs_resolve_ok_witness_valid_pf(seen, known, spent, txid, vout, s1, hr)

def resolve_inputs_witness_cons_step(+r: GraphValidate.InputsOut, +h_txid: +List<U32>, +h_vout: U32,
  +rest: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +known: +List<+List<U32>>, +spent_out: +List<+List<U32>>, +txid: +List<U32>, +vout: U32,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout) == r : GraphValidate.InputsOut},
  hok: {GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut},
  ih: {GraphValidate.resolve_inputs(rest, seen, inputs_ok_spent(r), known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut} ->
    {verify_resolution_witness(extract_resolution_witness(seen, known, txid), seen, known, txid, vout) == True{} : Bool}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, known, txid), seen, known, txid, vout) == True{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(rest, seen, known, st),
          GraphValidate.InputsFail{e}, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsFail{e}, hr)),
        hok)
      +hbad = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{e},
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(rest, seen, known, e)),
        hgo)
      inputs_fail_absurd(
        {verify_resolution_witness(extract_resolution_witness(seen, known, txid), seen, known, txid, vout) == True{} : Bool},
        e, spent_out, hbad)
    case GraphValidate.InputsOk{+s1}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsOk{s1}),
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(rest, seen, known, st),
          GraphValidate.InputsOk{s1}, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsOk{s1}, hr)),
        hok)
      ih(hgo)

def resolve_inputs_all_witnessed_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.resolve_inputs(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    seen, spent, known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, known, txid), seen, known, txid, vout) == True{} : Bool}:
  match pre_in:
    case Nil{}:
      resolve_inputs_witness_head_step(GraphValidate.inputs_resolve(seen, known, spent, txid, vout),
        txid, vout, post_in, seen, spent, known, spent_out, {==}, hok)
    case Con{TBytes.TxInBytes{Prevout.Outpoint{+h_txid, +h_vout}, _, _}, +t_pre}:
      +rest_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, t_pre,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in})
      resolve_inputs_witness_cons_step(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
        h_txid, h_vout, rest_in, seen, spent, known, spent_out, txid, vout, {==}, hok,
        hs1 => resolve_inputs_all_witnessed_pf(t_pre, txid, vout, sig, seq, post_in, seen, inputs_ok_spent(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)), known, spent_out, hs1))

def spend_keys_rev_append_pf(+pre_in: +List<TBytes.TxInBytes>, +post_in: +List<TBytes.TxInBytes>, +acc: +List<+List<U32>>) ->
  {spend_keys_rev(List.append(&2, TBytes.TxInBytes, pre_in, post_in), acc)
    == spend_keys_rev(post_in, spend_keys_rev(pre_in, acc)) : +List<+List<U32>>}:
  match pre_in:
    case Nil{}: {==}
    case Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, _, _}, t}:
      spend_keys_rev_append_pf(t, post_in, Con{GraphValidate.spend_key(txid, vout), acc})

def resolve_inputs_records_input_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.resolve_inputs(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    seen, spent, known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent_out) == True{} : Bool}:
  +h1 = resolve_inputs_ok_rev_pf(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    seen, spent, known, spent_out, hok)
  +h2 = spend_keys_rev_append_pf(pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}, spent)
  +h3 = spend_keys_rev_split_pf(post_in, Con{GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)})
  +hsplit = Equal.trans(+List<+List<U32>>,
    spent_out,
    spend_keys_rev(post_in, Con{GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)}),
    List.append(&2, +List<U32>, spend_keys_rev(post_in, Nil{}), Con{GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)}),
    Equal.trans(+List<+List<U32>>,
      spent_out,
      spend_keys_rev(List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), spent),
      spend_keys_rev(post_in, Con{GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)}),
      h1, h2),
    h3)
  Equal.trans(Bool,
    GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent_out),
    GraphValidate.list_contains(GraphValidate.spend_key(txid, vout),
      List.append(&2, +List<U32>, spend_keys_rev(post_in, Nil{}), Con{GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)})),
    True{},
    Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), xs),
      spent_out,
      List.append(&2, +List<U32>, spend_keys_rev(post_in, Nil{}), Con{GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)}),
      hsplit),
    list_contains_split_complete_pf(spend_keys_rev(post_in, Nil{}), GraphValidate.spend_key(txid, vout), spend_keys_rev(pre_in, spent)))

def outputs_in_range_zero_false_pf(+vout: U32) -> {GraphValidate.outputs_in_range(vout, 0n) == False{} : Bool}:
  {==}

# ==============================================================================
# Accepted-prefix dependency safety, duplicate exclusion, anchor evidence, and
# explicit agreement accounting for GraphValidate.graph_verify (bsv-plan-proof-beef)
# ==============================================================================

# ------------------------------------------------------------------------------
# 10. seen_contains monotonicity, list_contains absence, and omitted_known
# ------------------------------------------------------------------------------

def seen_contains_go_true(+xs: +List<GraphValidate.SeenEntry>, +find: +List<U32>) ->
  {GraphValidate.seen_contains.go(find, xs, True{}) == True{} : Bool}:
  match xs:
    case Nil{}: {==}
    case Con{_, t}:
      seen_contains_go_true(t, find)

def seen_contains_go_mono(+xs: +List<GraphValidate.SeenEntry>, +find: +List<U32>, +acc: Bool,
  h: {GraphValidate.seen_contains.go(find, xs, False{}) == True{} : Bool}) ->
  {GraphValidate.seen_contains.go(find, xs, acc) == True{} : Bool}:
  match acc:
    case False{}: h
    case True{}: seen_contains_go_true(xs, find)

def seen_contains_cons_mono(+h: GraphValidate.SeenEntry, +xs: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  htail: {GraphValidate.seen_contains(xs, find) == True{} : Bool}) ->
  {GraphValidate.seen_contains(Con{h, xs}, find) == True{} : Bool}:
  seen_contains_go_mono(xs, find, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), find, True{}), htail)

def seen_contains_append_mono(+prefix: +List<GraphValidate.SeenEntry>, +xs: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  htail: {GraphValidate.seen_contains(xs, find) == True{} : Bool}) ->
  {GraphValidate.seen_contains(List.append(&2, GraphValidate.SeenEntry, prefix, xs), find) == True{} : Bool}:
  match prefix:
    case Nil{}: htail
    case Con{h, t}:
      seen_contains_cons_mono(h, List.append(&2, GraphValidate.SeenEntry, t, xs), find,
        seen_contains_append_mono(t, xs, find, htail))

def seen_contains_head_pf(+h: GraphValidate.SeenEntry, +post: +List<GraphValidate.SeenEntry>) ->
  {GraphValidate.seen_contains(Con{h, post}, GraphValidate.seen_entry_id(h)) == True{} : Bool}:
  Equal.trans(Bool,
    GraphValidate.seen_contains.go(GraphValidate.seen_entry_id(h), post, GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), GraphValidate.seen_entry_id(h), True{})),
    GraphValidate.seen_contains.go(GraphValidate.seen_entry_id(h), post, True{}),
    True{},
    Equal.cong(Bool, Bool, b => GraphValidate.seen_contains.go(GraphValidate.seen_entry_id(h), post, b),
      GraphValidate.hash_eq(GraphValidate.seen_entry_id(h), GraphValidate.seen_entry_id(h), True{}), True{},
      hash_eq_refl_pf(GraphValidate.seen_entry_id(h))),
    seen_contains_go_true(post, GraphValidate.seen_entry_id(h)))

def seen_contains_split_complete_pf(+pre: +List<GraphValidate.SeenEntry>, +e: GraphValidate.SeenEntry, +post: +List<GraphValidate.SeenEntry>) ->
  {GraphValidate.seen_contains(List.append(&2, GraphValidate.SeenEntry, pre, Con{e, post}), GraphValidate.seen_entry_id(e)) == True{} : Bool}:
  seen_contains_append_mono(pre, Con{e, post}, GraphValidate.seen_entry_id(e), seen_contains_head_pf(e, post))

def seen_contains_false_implies_find_missing_some(+s: SeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hrec: {reconstruct_split(s) == seen : +List<GraphValidate.SeenEntry>},
  hid: {GraphValidate.seen_entry_id(split_entry(s)) == find : +List<U32>},
  hnot: {GraphValidate.seen_contains(seen, find) == False{} : Bool}) ->
  {GraphValidate.seen_find(seen, find) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}:
  match s:
    case SeenSplit{+pre, +entry, +post}:
      +hmem_id = seen_contains_split_complete_pf(pre, entry, post)
      +hmem_find = Equal.trans(Bool,
        GraphValidate.seen_contains(seen, find),
        GraphValidate.seen_contains(List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}), GraphValidate.seen_entry_id(entry)),
        True{},
        Equal.trans(Bool,
          GraphValidate.seen_contains(seen, find),
          GraphValidate.seen_contains(List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}), find),
          GraphValidate.seen_contains(List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}), GraphValidate.seen_entry_id(entry)),
          Equal.cong(+List<GraphValidate.SeenEntry>, Bool, xs => GraphValidate.seen_contains(xs, find),
            seen, List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}),
            Equal.sym(+List<GraphValidate.SeenEntry>, List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}), seen, hrec)),
          Equal.cong(+List<U32>, Bool, x => GraphValidate.seen_contains(List.append(&2, GraphValidate.SeenEntry, pre, Con{entry, post}), x),
            find, GraphValidate.seen_entry_id(entry),
            Equal.sym(+List<U32>, GraphValidate.seen_entry_id(entry), find, hid))),
        hmem_id)
      +hbad = Equal.trans(Bool, False{}, GraphValidate.seen_contains(seen, find), True{},
        Equal.sym(Bool, GraphValidate.seen_contains(seen, find), False{}, hnot), hmem_find)
      absurd_false_eq_true({GraphValidate.seen_find(seen, find) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}, hbad)

def seen_contains_false_implies_find_missing_go(+m: MaybeSeenSplit, +seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  +hm: {find_last_seen(find, seen) == m : MaybeSeenSplit},
  hnot: {GraphValidate.seen_contains(seen, find) == False{} : Bool}) ->
  {GraphValidate.seen_find(seen, find) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}:
  match m:
    case NoSeenSplit{}:
      seen_find_when_none(seen, find, GraphValidate.SeenMissing{}, hm)
    case YesSeenSplit{+s}:
      seen_contains_false_implies_find_missing_some(s, seen, find,
        seen_some_reconstruct(seen, find, s, hm), seen_some_id(seen, find, s, hm), hnot)

def seen_contains_false_implies_find_missing(+seen: +List<GraphValidate.SeenEntry>, +find: +List<U32>,
  hnot: {GraphValidate.seen_contains(seen, find) == False{} : Bool}) ->
  {GraphValidate.seen_find(seen, find) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}:
  seen_contains_false_implies_find_missing_go(find_last_seen(find, seen), seen, find, {==}, hnot)

# remove_known & omitted_known absence lemmas

def list_contains_cons_false_head_go(+eq: Bool, +h: +List<U32>, +t: +List<+List<U32>>, +key: +List<U32>,
  heq: {GraphValidate.hash_eq(h, key, True{}) == eq : Bool},
  hfalse: {GraphValidate.list_contains.go(key, t, GraphValidate.hash_eq(h, key, True{})) == False{} : Bool}) ->
  {GraphValidate.hash_eq(h, key, True{}) == False{} : Bool}:
  match eq:
    case False{}: heq
    case True{}:
      +h1 = Equal.trans(Bool,
        True{},
        GraphValidate.list_contains.go(key, t, True{}),
        False{},
        Equal.sym(Bool, GraphValidate.list_contains.go(key, t, True{}), True{}, list_contains_go_true(t, key)),
        Equal.trans(Bool,
          GraphValidate.list_contains.go(key, t, True{}),
          GraphValidate.list_contains.go(key, t, GraphValidate.hash_eq(h, key, True{})),
          False{},
          Equal.cong(Bool, Bool, b => GraphValidate.list_contains.go(key, t, b),
            True{}, GraphValidate.hash_eq(h, key, True{}),
            Equal.sym(Bool, GraphValidate.hash_eq(h, key, True{}), True{}, heq)),
          hfalse))
      absurd_false_eq_true({GraphValidate.hash_eq(h, key, True{}) == False{} : Bool},
        Equal.sym(Bool, True{}, False{}, h1))

def list_contains_cons_false_head(+h: +List<U32>, +t: +List<+List<U32>>, +key: +List<U32>,
  hfalse: {GraphValidate.list_contains(key, Con{h, t}) == False{} : Bool}) ->
  {GraphValidate.hash_eq(h, key, True{}) == False{} : Bool}:
  list_contains_cons_false_head_go(GraphValidate.hash_eq(h, key, True{}), h, t, key, {==}, hfalse)

def list_contains_cons_false_tail(+h: +List<U32>, +t: +List<+List<U32>>, +key: +List<U32>,
  +hfalse: {GraphValidate.list_contains(key, Con{h, t}) == False{} : Bool}) ->
  {GraphValidate.list_contains(key, t) == False{} : Bool}:
  +hh = list_contains_cons_false_head(h, t, key, hfalse)
  Equal.trans(Bool,
    GraphValidate.list_contains(key, t),
    GraphValidate.list_contains.go(key, t, GraphValidate.hash_eq(h, key, True{})),
    False{},
    Equal.cong(Bool, Bool, b => GraphValidate.list_contains.go(key, t, b),
      False{}, GraphValidate.hash_eq(h, key, True{}),
      Equal.sym(Bool, GraphValidate.hash_eq(h, key, True{}), False{}, hh)),
    hfalse)

def remove_known_removes_step(+eq: Bool, +id: +List<U32>, +rest: +List<+List<U32>>, +target: +List<U32>,
  +heq: {GraphValidate.hash_eq(id, target, True{}) == eq : Bool},
  ih: {GraphValidate.list_contains(target, GraphValidate.remove_known(rest, target)) == False{} : Bool}) ->
  {GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, target), GraphValidate.hash_eq(id, target, True{}))) == False{} : Bool}:
  match eq:
    case True{}:
      Equal.trans(Bool,
        GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, target), GraphValidate.hash_eq(id, target, True{}))),
        GraphValidate.list_contains(target, GraphValidate.remove_known(rest, target)),
        False{},
        Equal.cong(Bool, Bool, b => GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, target), b)),
          GraphValidate.hash_eq(id, target, True{}), True{}, heq),
        ih)
    case False{}:
      Equal.trans(Bool,
        GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, target), GraphValidate.hash_eq(id, target, True{}))),
        GraphValidate.list_contains.go(target, GraphValidate.remove_known(rest, target), GraphValidate.hash_eq(id, target, True{})),
        False{},
        Equal.cong(Bool, Bool, b => GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, target), b)),
          GraphValidate.hash_eq(id, target, True{}), False{}, heq),
        Equal.trans(Bool,
          GraphValidate.list_contains.go(target, GraphValidate.remove_known(rest, target), GraphValidate.hash_eq(id, target, True{})),
          GraphValidate.list_contains(target, GraphValidate.remove_known(rest, target)),
          False{},
          Equal.cong(Bool, Bool, b => GraphValidate.list_contains.go(target, GraphValidate.remove_known(rest, target), b),
            GraphValidate.hash_eq(id, target, True{}), False{}, heq),
          ih))

def remove_known_removes_target(+known: +List<+List<U32>>, +target: +List<U32>) ->
  {GraphValidate.list_contains(target, GraphValidate.remove_known(known, target)) == False{} : Bool}:
  match known:
    case Nil{}: {==}
    case Con{+id, +rest}:
      remove_known_removes_step(GraphValidate.hash_eq(id, target, True{}), id, rest, target, {==},
        remove_known_removes_target(rest, target))

def remove_known_absent_step(+rem: Bool, +id: +List<U32>, +rest: +List<+List<U32>>, +x: +List<U32>, +target: +List<U32>,
  hrem: {GraphValidate.hash_eq(id, x, True{}) == rem : Bool},
  hh: {GraphValidate.hash_eq(id, target, True{}) == False{} : Bool},
  ih: {GraphValidate.list_contains(target, GraphValidate.remove_known(rest, x)) == False{} : Bool}) ->
  {GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, x), GraphValidate.hash_eq(id, x, True{}))) == False{} : Bool}:
  match rem:
    case True{}:
      Equal.trans(Bool,
        GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, x), GraphValidate.hash_eq(id, x, True{}))),
        GraphValidate.list_contains(target, GraphValidate.remove_known(rest, x)),
        False{},
        Equal.cong(Bool, Bool, b => GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, x), b)),
          GraphValidate.hash_eq(id, x, True{}), True{}, hrem),
        ih)
    case False{}:
      Equal.trans(Bool,
        GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, x), GraphValidate.hash_eq(id, x, True{}))),
        GraphValidate.list_contains.go(target, GraphValidate.remove_known(rest, x), GraphValidate.hash_eq(id, target, True{})),
        False{},
        Equal.cong(Bool, Bool, b => GraphValidate.list_contains(target, GraphValidate.remove_known.keep(id, GraphValidate.remove_known(rest, x), b)),
          GraphValidate.hash_eq(id, x, True{}), False{}, hrem),
        Equal.trans(Bool,
          GraphValidate.list_contains.go(target, GraphValidate.remove_known(rest, x), GraphValidate.hash_eq(id, target, True{})),
          GraphValidate.list_contains(target, GraphValidate.remove_known(rest, x)),
          False{},
          Equal.cong(Bool, Bool, b => GraphValidate.list_contains.go(target, GraphValidate.remove_known(rest, x), b),
            GraphValidate.hash_eq(id, target, True{}), False{}, hh),
          ih))

def remove_known_preserves_absent(+known: +List<+List<U32>>, +x: +List<U32>, +target: +List<U32>,
  +hnot: {GraphValidate.list_contains(target, known) == False{} : Bool}) ->
  {GraphValidate.list_contains(target, GraphValidate.remove_known(known, x)) == False{} : Bool}:
  match known:
    case Nil{}: {==}
    case Con{+id, +rest}:
      remove_known_absent_step(GraphValidate.hash_eq(id, x, True{}), id, rest, x, target, {==},
        list_contains_cons_false_head(id, rest, target, hnot),
        remove_known_preserves_absent(rest, x, target, list_contains_cons_false_tail(id, rest, target, hnot)))

def omitted_known_preserves_absent(+records: +List<BeefWire.BeefV2Record>, +known: +List<+List<U32>>, +target: +List<U32>,
  +hnot: {GraphValidate.list_contains(target, known) == False{} : Bool}) ->
  {GraphValidate.list_contains(target, GraphValidate.omitted_known(records, known)) == False{} : Bool}:
  match records:
    case Nil{}: hnot
    case Con{+rec, +rest}:
      match known:
        case Nil{}: {==}
        case Con{+k0, +kt}:
          omitted_known_preserves_absent(rest, GraphValidate.remove_known(Con{k0, kt}, GraphValidate.included_id(rec)), target,
            remove_known_preserves_absent(Con{k0, kt}, GraphValidate.included_id(rec), target, hnot))

def omitted_known_excludes_list(+pre: +List<BeefWire.BeefV2Record>, +rec: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>, +known: +List<+List<U32>>) ->
  {GraphValidate.list_contains(GraphValidate.included_id(rec), GraphValidate.omitted_known(List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post}), known)) == False{} : Bool}:
  match pre:
    case Nil{}:
      match known:
        case Nil{}: {==}
        case Con{+k0, +kt}:
          omitted_known_preserves_absent(post, GraphValidate.remove_known(Con{k0, kt}, GraphValidate.included_id(rec)), GraphValidate.included_id(rec),
            remove_known_removes_target(Con{k0, kt}, GraphValidate.included_id(rec)))
    case Con{+h, +t}:
      match known:
        case Nil{}: {==}
        case Con{+k0, +kt}:
          omitted_known_excludes_list(t, rec, post, GraphValidate.remove_known(Con{k0, kt}, GraphValidate.included_id(h)))

def omitted_known_excludes_included_pf(+pre: +List<BeefWire.BeefV2Record>, +rec: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>, +known: +List<+List<U32>>) ->
  {GraphValidate.known_contains(GraphValidate.included_id(rec), GraphValidate.omitted_known(List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post}), known)) == False{} : Bool}:
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  Equal.trans(Bool,
    GraphValidate.known_contains(GraphValidate.included_id(rec), GraphValidate.omitted_known(txs, known)),
    GraphValidate.list_contains(GraphValidate.included_id(rec), GraphValidate.omitted_known(txs, known)),
    False{},
    known_eq_list_contains(GraphValidate.included_id(rec), GraphValidate.omitted_known(txs, known)),
    omitted_known_excludes_list(pre, rec, post, known))

# ------------------------------------------------------------------------------
# 11. GraphValidate.track_outpoints (mined / BUMP-anchored spent tracking)
# ------------------------------------------------------------------------------

def track_outpoints_fail_all(+inputs: +List<TBytes.TxInBytes>, +error: GraphValidate.GraphError) ->
  {GraphValidate.track_outpoints(inputs, GraphValidate.InputsFail{error}) == GraphValidate.InputsFail{error} : GraphValidate.InputsOut}:
  match inputs:
    case Nil{}: {==}
    case Con{TBytes.TxInBytes{_, _, _}, _}: {==}

def track_key_step(is_cb: Bool, +prevout: Prevout.Outpoint, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match is_cb:
    case True{}:
      acc
    case False{}:
      match prevout:
        case Prevout.Outpoint{txid, vout}:
          Con{GraphValidate.spend_key(txid, vout), acc}

def track_keys_rev(+inputs: +List<TBytes.TxInBytes>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match inputs:
    case Nil{}:
      acc
    case Con{TBytes.TxInBytes{prevout, _, _}, t}:
      track_keys_rev(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, acc))

def track_key_step_append(is_cb: Bool, +prevout: Prevout.Outpoint, +acc: +List<+List<U32>>, +tail: +List<+List<U32>>) ->
  {track_key_step(is_cb, prevout, List.append(&2, +List<U32>, acc, tail))
    == List.append(&2, +List<U32>, track_key_step(is_cb, prevout, acc), tail) : +List<+List<U32>>}:
  match is_cb:
    case True{}: {==}
    case False{}:
      match prevout:
        case Prevout.Outpoint{_, _}: {==}

def track_keys_rev_acc_pf(+inputs: +List<TBytes.TxInBytes>, +acc: +List<+List<U32>>, +tail: +List<+List<U32>>) ->
  {track_keys_rev(inputs, List.append(&2, +List<U32>, acc, tail))
    == List.append(&2, +List<U32>, track_keys_rev(inputs, acc), tail) : +List<+List<U32>>}:
  match inputs:
    case Nil{}: {==}
    case Con{TBytes.TxInBytes{+prevout, _, _}, +t}:
      Equal.trans(+List<+List<U32>>,
        track_keys_rev(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, List.append(&2, +List<U32>, acc, tail))),
        track_keys_rev(t, List.append(&2, +List<U32>, track_key_step(TBytes.is_null_outpoint(prevout), prevout, acc), tail)),
        List.append(&2, +List<U32>, track_keys_rev(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, acc)), tail),
        Equal.cong(+List<+List<U32>>, +List<+List<U32>>, a => track_keys_rev(t, a),
          track_key_step(TBytes.is_null_outpoint(prevout), prevout, List.append(&2, +List<U32>, acc, tail)),
          List.append(&2, +List<U32>, track_key_step(TBytes.is_null_outpoint(prevout), prevout, acc), tail),
          track_key_step_append(TBytes.is_null_outpoint(prevout), prevout, acc, tail)),
        track_keys_rev_acc_pf(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, acc), tail))

def track_keys_rev_split_pf(+inputs: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>) ->
  {track_keys_rev(inputs, spent) == List.append(&2, +List<U32>, track_keys_rev(inputs, Nil{}), spent) : +List<+List<U32>>}:
  track_keys_rev_acc_pf(inputs, Nil{}, spent)

def track_keys_rev_append_pf(+pre_in: +List<TBytes.TxInBytes>, +post_in: +List<TBytes.TxInBytes>, +acc: +List<+List<U32>>) ->
  {track_keys_rev(List.append(&2, TBytes.TxInBytes, pre_in, post_in), acc)
    == track_keys_rev(post_in, track_keys_rev(pre_in, acc)) : +List<+List<U32>>}:
  match pre_in:
    case Nil{}: {==}
    case Con{TBytes.TxInBytes{prevout, _, _}, t}:
      track_keys_rev_append_pf(t, post_in, track_key_step(TBytes.is_null_outpoint(prevout), prevout, acc))

def track_outpoint_ok_exact_go(+cb: Bool, +prevout: Prevout.Outpoint, +spent: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  +hcb: {TBytes.is_null_outpoint(prevout) == cb : Bool},
  hok: {GraphValidate.track_outpoint(prevout, spent) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent) : +List<+List<U32>>}:
  match cb:
    case True{}:
      +hadd = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsOk{spent},
        GraphValidate.track_outpoint(prevout, spent),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(Bool, GraphValidate.InputsOut, b => GraphValidate.track_outpoint.add(b, prevout, spent),
          True{}, TBytes.is_null_outpoint(prevout), Equal.sym(Bool, TBytes.is_null_outpoint(prevout), True{}, hcb)),
        hok)
      Equal.trans(+List<+List<U32>>,
        spent_out,
        spent,
        track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent),
        Equal.sym(+List<+List<U32>>, spent, spent_out, inputs_ok_inj(spent, spent_out, hadd)),
        Equal.cong(Bool, +List<+List<U32>>, b => track_key_step(b, prevout, spent),
          True{}, TBytes.is_null_outpoint(prevout), Equal.sym(Bool, TBytes.is_null_outpoint(prevout), True{}, hcb)))
    case False{}:
      match prevout:
        case Prevout.Outpoint{+txid, +vout}:
          +hadd = Equal.trans(GraphValidate.InputsOut,
            GraphValidate.inputs_spend(Nil{}, Nil{}, spent, txid, vout),
            GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent),
            GraphValidate.InputsOk{spent_out},
            Equal.cong(Bool, GraphValidate.InputsOut, b => GraphValidate.track_outpoint.add(b, Prevout.Outpoint{txid, vout}, spent),
              False{}, TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}),
              Equal.sym(Bool, TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), False{}, hcb)),
            hok)
          Equal.trans(+List<+List<U32>>,
            spent_out,
            Con{GraphValidate.spend_key(txid, vout), spent},
            track_key_step(TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), Prevout.Outpoint{txid, vout}, spent),
            inputs_spend_ok_exact_pf(Nil{}, Nil{}, spent, txid, vout, spent_out, hadd),
            Equal.cong(Bool, +List<+List<U32>>, b => track_key_step(b, Prevout.Outpoint{txid, vout}, spent),
              False{}, TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}),
              Equal.sym(Bool, TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), False{}, hcb)))

def track_outpoint_ok_exact_pf(+prevout: Prevout.Outpoint, +spent: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.track_outpoint(prevout, spent) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent) : +List<+List<U32>>}:
  track_outpoint_ok_exact_go(TBytes.is_null_outpoint(prevout), prevout, spent, spent_out, {==}, hok)

def track_outpoints_exact_step(+r: GraphValidate.InputsOut, +prevout: Prevout.Outpoint, +t: +List<TBytes.TxInBytes>,
  +spent: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  +hr: {GraphValidate.track_outpoint(prevout, spent) == r : GraphValidate.InputsOut},
  hok: {GraphValidate.track_outpoints(t, GraphValidate.track_outpoint(prevout, spent)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut},
  ih: {GraphValidate.track_outpoints(t, GraphValidate.InputsOk{inputs_ok_spent(r)}) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut} ->
    {spent_out == track_keys_rev(t, inputs_ok_spent(r)) : +List<+List<U32>>}) ->
  {spent_out == track_keys_rev(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent)) : +List<+List<U32>>}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.track_outpoints(t, GraphValidate.InputsFail{e}),
        GraphValidate.track_outpoints(t, GraphValidate.track_outpoint(prevout, spent)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.track_outpoints(t, st),
          GraphValidate.InputsFail{e}, GraphValidate.track_outpoint(prevout, spent),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.track_outpoint(prevout, spent), GraphValidate.InputsFail{e}, hr)),
        hok)
      +hbad = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{e},
        GraphValidate.track_outpoints(t, GraphValidate.InputsFail{e}),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.track_outpoints(t, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          track_outpoints_fail_all(t, e)),
        hgo)
      inputs_fail_absurd({spent_out == track_keys_rev(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent)) : +List<+List<U32>>},
        e, spent_out, hbad)
    case GraphValidate.InputsOk{+s1}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.track_outpoints(t, GraphValidate.InputsOk{s1}),
        GraphValidate.track_outpoints(t, GraphValidate.track_outpoint(prevout, spent)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.track_outpoints(t, st),
          GraphValidate.InputsOk{s1}, GraphValidate.track_outpoint(prevout, spent),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.track_outpoint(prevout, spent), GraphValidate.InputsOk{s1}, hr)),
        hok)
      +hs1 = track_outpoint_ok_exact_pf(prevout, spent, s1, hr)
      Equal.trans(+List<+List<U32>>,
        spent_out,
        track_keys_rev(t, s1),
        track_keys_rev(t, track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent)),
        ih(hgo),
        Equal.cong(+List<+List<U32>>, +List<+List<U32>>, s => track_keys_rev(t, s),
          s1, track_key_step(TBytes.is_null_outpoint(prevout), prevout, spent), hs1))

def track_outpoints_ok_rev_pf(+inputs: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.track_outpoints(inputs, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == track_keys_rev(inputs, spent) : +List<+List<U32>>}:
  match inputs:
    case Nil{}:
      Equal.sym(+List<+List<U32>>, spent, spent_out, inputs_ok_inj(spent, spent_out, hok))
    case Con{TBytes.TxInBytes{+prevout, _, _}, +t}:
      track_outpoints_exact_step(GraphValidate.track_outpoint(prevout, spent), prevout, t, spent, spent_out, {==}, hok,
        hs1 => track_outpoints_ok_rev_pf(t, inputs_ok_spent(GraphValidate.track_outpoint(prevout, spent)), spent_out, hs1))

def track_outpoints_spent_exact_pf(+inputs: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  hok: {GraphValidate.track_outpoints(inputs, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {spent_out == List.append(&2, +List<U32>, track_keys_rev(inputs, Nil{}), spent) : +List<+List<U32>>}:
  Equal.trans(+List<+List<U32>>,
    spent_out,
    track_keys_rev(inputs, spent),
    List.append(&2, +List<U32>, track_keys_rev(inputs, Nil{}), spent),
    track_outpoints_ok_rev_pf(inputs, spent, spent_out, hok),
    track_keys_rev_split_pf(inputs, spent))

def track_outpoints_records_non_coinbase_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +spent: +List<+List<U32>>, +spent_out: +List<+List<U32>>,
  hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hok: {GraphValidate.track_outpoints(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent_out) == True{} : Bool}:
  +h1 = track_outpoints_ok_rev_pf(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    spent, spent_out, hok)
  +h2 = track_keys_rev_append_pf(pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}, spent)
  +hstep = Equal.cong(Bool, +List<+List<U32>>,
    b => track_keys_rev(post_in, track_key_step(b, Prevout.Outpoint{txid, vout}, track_keys_rev(pre_in, spent))),
    TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), False{}, hncb)
  +h3 = track_keys_rev_split_pf(post_in, Con{GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)})
  +hsplit = Equal.trans(+List<+List<U32>>,
    spent_out,
    track_keys_rev(post_in, Con{GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)}),
    List.append(&2, +List<U32>, track_keys_rev(post_in, Nil{}), Con{GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)}),
    Equal.trans(+List<+List<U32>>,
      spent_out,
      track_keys_rev(post_in, track_key_step(TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), Prevout.Outpoint{txid, vout}, track_keys_rev(pre_in, spent))),
      track_keys_rev(post_in, Con{GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)}),
      Equal.trans(+List<+List<U32>>,
        spent_out,
        track_keys_rev(List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), spent),
        track_keys_rev(post_in, track_key_step(TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), Prevout.Outpoint{txid, vout}, track_keys_rev(pre_in, spent))),
        h1, h2),
      hstep),
    h3)
  Equal.trans(Bool,
    GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent_out),
    GraphValidate.list_contains(GraphValidate.spend_key(txid, vout),
      List.append(&2, +List<U32>, track_keys_rev(post_in, Nil{}), Con{GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)})),
    True{},
    Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), xs),
      spent_out,
      List.append(&2, +List<U32>, track_keys_rev(post_in, Nil{}), Con{GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)}),
      hsplit),
    list_contains_split_complete_pf(track_keys_rev(post_in, Nil{}), GraphValidate.spend_key(txid, vout), track_keys_rev(pre_in, spent)))

def track_key_step_preserves_mem(+cb: Bool, +prevout: Prevout.Outpoint, +spent: +List<+List<U32>>, +key: +List<U32>,
  hmem: {GraphValidate.list_contains(key, spent) == True{} : Bool}) ->
  {GraphValidate.list_contains(key, track_key_step(cb, prevout, spent)) == True{} : Bool}:
  match cb:
    case True{}: hmem
    case False{}:
      match prevout:
        case Prevout.Outpoint{txid, vout}:
          list_contains_cons_mono(GraphValidate.spend_key(txid, vout), spent, key, hmem)

def track_outpoints_prior_cons_step(+r: GraphValidate.InputsOut, +h_prev: Prevout.Outpoint,
  +rest_in: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>, +txid: +List<U32>, +vout: U32,
  +hr: {GraphValidate.track_outpoint(h_prev, spent) == r : GraphValidate.InputsOut},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool},
  ih: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), inputs_ok_spent(r)) == True{} : Bool} ->
    {is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.InputsOk{inputs_ok_spent(r)})) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.track_outpoint(h_prev, spent))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.track_outpoint(h_prev, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(rest_in, st)),
          GraphValidate.track_outpoint(h_prev, spent), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.track_outpoints(rest_in, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          track_outpoints_fail_all(rest_in, e)))
    case GraphValidate.InputsOk{+s1}:
      +hs1 = track_outpoint_ok_exact_pf(h_prev, spent, s1, hr)
      +hmem1 = Equal.trans(Bool,
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), s1),
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), track_key_step(TBytes.is_null_outpoint(h_prev), h_prev, spent)),
        True{},
        Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), xs),
          s1, track_key_step(TBytes.is_null_outpoint(h_prev), h_prev, spent), hs1),
        track_key_step_preserves_mem(TBytes.is_null_outpoint(h_prev), h_prev, spent, GraphValidate.spend_key(txid, vout), hmem))
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.track_outpoint(h_prev, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.InputsOk{s1})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(rest_in, st)),
          GraphValidate.track_outpoint(h_prev, spent), GraphValidate.InputsOk{s1}, hr),
        ih(hmem1))

def track_outpoints_rejects_prior_spent_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>,
  hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool}) ->
  {is_inputs_ok(GraphValidate.track_outpoints(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    GraphValidate.InputsOk{spent})) == False{} : Bool}:
  match pre_in:
    case Nil{}:
      +hstep = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent),
        GraphValidate.inputs_spend(Nil{}, Nil{}, spent, txid, vout),
        GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}},
        Equal.cong(Bool, GraphValidate.InputsOut, b => GraphValidate.track_outpoint.add(b, Prevout.Outpoint{txid, vout}, spent),
          TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), False{}, hncb),
        inputs_spend_rejects_contained_pf(Nil{}, Nil{}, spent, txid, vout, hmem))
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(post_in, GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(post_in, GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(post_in, st)),
          GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent),
          GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}}, hstep),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.track_outpoints(post_in, GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}}),
          GraphValidate.InputsFail{GraphValidate.ConflictingOutpoint{}},
          track_outpoints_fail_all(post_in, GraphValidate.ConflictingOutpoint{})))
    case Con{TBytes.TxInBytes{+h_prev, _, _}, +t_pre}:
      +rest_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, t_pre,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in})
      track_outpoints_prior_cons_step(GraphValidate.track_outpoint(h_prev, spent), h_prev, rest_in, spent, txid, vout, {==}, hmem,
        hm1 => track_outpoints_rejects_prior_spent_pf(t_pre, txid, vout, sig, seq, post_in, inputs_ok_spent(GraphValidate.track_outpoint(h_prev, spent)), hncb, hm1))

def track_outpoints_dup_head_step(+r: GraphValidate.InputsOut, +txid: +List<U32>, +vout: U32,
  +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post_in: +List<TBytes.TxInBytes>,
  +spent: +List<+List<U32>>,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  +hr: {GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent) == r : GraphValidate.InputsOut}) ->
  {is_inputs_ok(GraphValidate.track_outpoints(
    List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in}),
    GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +tail_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(tail_in, GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(tail_in, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(tail_in, st)),
          GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.track_outpoints(tail_in, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          track_outpoints_fail_all(tail_in, e)))
    case GraphValidate.InputsOk{+s1}:
      +tail_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})
      +hs1 = Equal.trans(+List<+List<U32>>,
        s1,
        track_key_step(TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), Prevout.Outpoint{txid, vout}, spent),
        Con{GraphValidate.spend_key(txid, vout), spent},
        track_outpoint_ok_exact_pf(Prevout.Outpoint{txid, vout}, spent, s1, hr),
        Equal.cong(Bool, +List<+List<U32>>, b => track_key_step(b, Prevout.Outpoint{txid, vout}, spent),
          TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}), False{}, hncb))
      +hmem1 = Equal.trans(Bool,
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), s1),
        GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), Con{GraphValidate.spend_key(txid, vout), spent}),
        True{},
        Equal.cong(+List<+List<U32>>, Bool, xs => GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), xs),
          s1, Con{GraphValidate.spend_key(txid, vout), spent}, hs1),
        list_contains_head_pf(GraphValidate.spend_key(txid, vout), spent))
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(tail_in, GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(tail_in, GraphValidate.InputsOk{s1})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(tail_in, st)),
          GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent), GraphValidate.InputsOk{s1}, hr),
        track_outpoints_rejects_prior_spent_pf(mid_in, txid, vout, sig2, seq2, post_in, s1, hncb, hmem1))

def track_outpoints_dup_cons_step(+r: GraphValidate.InputsOut, +h_prev: Prevout.Outpoint, +rest_in: +List<TBytes.TxInBytes>,
  +spent: +List<+List<U32>>,
  hr: {GraphValidate.track_outpoint(h_prev, spent) == r : GraphValidate.InputsOut},
  ih: {is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.InputsOk{inputs_ok_spent(r)})) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.track_outpoint(h_prev, spent))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.track_outpoint(h_prev, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(rest_in, st)),
          GraphValidate.track_outpoint(h_prev, spent), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.track_outpoints(rest_in, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          track_outpoints_fail_all(rest_in, e)))
    case GraphValidate.InputsOk{+s1}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.track_outpoint(h_prev, spent))),
        is_inputs_ok(GraphValidate.track_outpoints(rest_in, GraphValidate.InputsOk{s1})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.track_outpoints(rest_in, st)),
          GraphValidate.track_outpoint(h_prev, spent), GraphValidate.InputsOk{s1}, hr),
        ih)

def track_outpoints_rejects_dup_non_coinbase_pf(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig1: +List<U32>, +seq1: U32, +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32,
  +post_in: +List<TBytes.TxInBytes>, +spent: +List<+List<U32>>,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.track_outpoints(
    List.append(&2, TBytes.TxInBytes, pre_in,
      Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
        List.append(&2, TBytes.TxInBytes, mid_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
    GraphValidate.InputsOk{spent})) == False{} : Bool}:
  match pre_in:
    case Nil{}:
      track_outpoints_dup_head_step(GraphValidate.track_outpoint(Prevout.Outpoint{txid, vout}, spent),
        txid, vout, mid_in, sig2, seq2, post_in, spent, hncb, {==})
    case Con{TBytes.TxInBytes{+h_prev, _, _}, +t_pre}:
      +rest_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, t_pre,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
          List.append(&2, TBytes.TxInBytes, mid_in,
            Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})})
      track_outpoints_dup_cons_step(GraphValidate.track_outpoint(h_prev, spent), h_prev, rest_in, spent, {==},
        track_outpoints_rejects_dup_non_coinbase_pf(t_pre, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in,
          inputs_ok_spent(GraphValidate.track_outpoint(h_prev, spent)), hncb))

# ------------------------------------------------------------------------------
# 12. GraphValidate.graph_bump_mode conditional anchor witness
# ------------------------------------------------------------------------------

def is_bump_ok(b: GraphValidate.BumpOutcome) -> Bool:
  match b:
    case GraphValidate.BumpOk{_, _}: True{}
    case GraphValidate.BumpFail{_}: False{}

def bump_ok_unv(b: GraphValidate.BumpOutcome) -> Bool:
  match b:
    case GraphValidate.BumpOk{_, u}: u
    case GraphValidate.BumpFail{_}: False{}

def bump_fail_absurd(-P: Type, +e: GraphValidate.GraphError, +n_anc: Nat, +unv: Bool,
  h: {GraphValidate.BumpFail{e} == GraphValidate.BumpOk{n_anc, unv} : GraphValidate.BumpOutcome}) -> P:
  absurd_false_eq_true(P,
    Equal.cong(GraphValidate.BumpOutcome, Bool, is_bump_ok,
      GraphValidate.BumpFail{e}, GraphValidate.BumpOk{n_anc, unv}, h))

def is_done_bump_validate(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def is_done_spv(r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def verify_bump_anchor_witness.go(m: Maybe<BumpWire.Bump>, +txid: +List<U32>, +view: Spv.ChainView, +strict: Bool) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{+bump}:
      Bool.and(
        GraphValidate.bump_has_txid(bump, txid),
        Bool.and(
          is_done_bump_validate(BumpValidate.validate_bump(bump)),
          is_done_spv(GraphValidate.spv_for_bump(bump, view, strict))))

def verify_bump_anchor_witness(+bumps: +List<BumpWire.Bump>, +index: Nat, +txid: +List<U32>, +view: Spv.ChainView, +strict: Bool) -> Bool:
  verify_bump_anchor_witness.go(GraphValidate.bumps_at(bumps, index), txid, view, strict)

def graph_bump_anchored_ok_spv_done(+view: Spv.ChainView, +n_anc: Nat, +unv: Bool,
  r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.anchored(view, n_anc, unv, r) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {is_done_spv(r) == True{} : Bool}:
  match r:
    case Done{_}: {==}
    case Fail{e}:
      bump_fail_absurd({False{} == True{} : Bool}, GraphValidate.Spv{e}, n_anc1, unv1, hok)

def graph_bump_verify_ok_pf(+bump: BumpWire.Bump, +view: Spv.ChainView, +n_anc: Nat, +unv: Bool, +strict: Bool,
  r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.verify(bump, view, n_anc, unv, strict, r) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {Bool.and(is_done_bump_validate(r), is_done_spv(GraphValidate.spv_for_bump(bump, view, strict))) == True{} : Bool}:
  match r:
    case Fail{e}:
      bump_fail_absurd({Bool.and(False{}, is_done_spv(GraphValidate.spv_for_bump(bump, view, strict))) == True{} : Bool},
        GraphValidate.Bump{e}, n_anc1, unv1, hok)
    case Done{_}:
      graph_bump_anchored_ok_spv_done(view, n_anc, unv, GraphValidate.spv_for_bump(bump, view, strict), n_anc1, unv1, hok)

def graph_bump_walk_ok_pf(+bump: BumpWire.Bump, +txid: +List<U32>, +view: Spv.ChainView, +n_anc: Nat, +unv: Bool, +strict: Bool,
  +has_txid: Bool, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.walk(bump, view, n_anc, unv, strict, has_txid) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {Bool.and(has_txid, Bool.and(is_done_bump_validate(BumpValidate.validate_bump(bump)), is_done_spv(GraphValidate.spv_for_bump(bump, view, strict)))) == True{} : Bool}:
  match has_txid:
    case False{}:
      bump_fail_absurd(
        {Bool.and(False{}, Bool.and(is_done_bump_validate(BumpValidate.validate_bump(bump)), is_done_spv(GraphValidate.spv_for_bump(bump, view, strict)))) == True{} : Bool},
        GraphValidate.BumpMissingTxid{}, n_anc1, unv1, hok)
    case True{}:
      graph_bump_verify_ok_pf(bump, view, n_anc, unv, strict, BumpValidate.validate_bump(bump), n_anc1, unv1, hok)

def graph_bump_find_ok_pf(found: Maybe<BumpWire.Bump>, +txid: +List<U32>, +view: Spv.ChainView, +n_anc: Nat, +unv: Bool, +strict: Bool,
  +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.find(found, txid, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {verify_bump_anchor_witness.go(found, txid, view, strict) == True{} : Bool}:
  match found:
    case None{}:
      bump_fail_absurd({False{} == True{} : Bool}, GraphValidate.BumpIndex{}, n_anc1, unv1, hok)
    case Some{+bump}:
      graph_bump_walk_ok_pf(bump, txid, view, n_anc, unv, strict, GraphValidate.bump_has_txid(bump, txid), n_anc1, unv1, hok)

def graph_bump_mode_ok_witness_pf(+index: Nat, +txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +n_anc: Nat, +unv: Bool, +strict: Bool, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump_mode(BeefWire.BumpAt{index}, txid, bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {verify_bump_anchor_witness(bumps, index, txid, view, strict) == True{} : Bool}:
  graph_bump_find_ok_pf(GraphValidate.bumps_at(bumps, index), txid, view, n_anc, unv, strict, n_anc1, unv1, hok)

# Monotonicity of any_unverified across graph_bump_mode
def graph_bump_anchored_unv_mono(+view: Spv.ChainView, +n_anc: Nat, r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.anchored(view, n_anc, True{}, r) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match r:
    case Fail{e}:
      bump_fail_absurd({unv1 == True{} : Bool}, GraphValidate.Spv{e}, n_anc1, unv1, hok)
    case Done{s}:
      match s:
        case Spv.VerifiedHeaderChain{_}:
          Equal.sym(Bool, True{}, unv1,
            Equal.cong(GraphValidate.BumpOutcome, Bool, bump_ok_unv,
              GraphValidate.BumpOk{(n_anc + 1n : Nat), True{}}, GraphValidate.BumpOk{n_anc1, unv1}, hok))
        case Spv.UntrustedAnchor{}:
          Equal.sym(Bool, True{}, unv1,
            Equal.cong(GraphValidate.BumpOutcome, Bool, bump_ok_unv,
              GraphValidate.BumpOk{n_anc, True{}}, GraphValidate.BumpOk{n_anc1, unv1}, hok))

def graph_bump_verify_unv_mono(+bump: BumpWire.Bump, +view: Spv.ChainView, +n_anc: Nat, +strict: Bool,
  r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.verify(bump, view, n_anc, True{}, strict, r) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match r:
    case Fail{e}:
      bump_fail_absurd({unv1 == True{} : Bool}, GraphValidate.Bump{e}, n_anc1, unv1, hok)
    case Done{_}:
      graph_bump_anchored_unv_mono(view, n_anc, GraphValidate.spv_for_bump(bump, view, strict), n_anc1, unv1, hok)

def graph_bump_walk_unv_mono(+bump: BumpWire.Bump, +view: Spv.ChainView, +n_anc: Nat, +strict: Bool,
  +has_txid: Bool, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.walk(bump, view, n_anc, True{}, strict, has_txid) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match has_txid:
    case False{}:
      bump_fail_absurd({unv1 == True{} : Bool}, GraphValidate.BumpMissingTxid{}, n_anc1, unv1, hok)
    case True{}:
      graph_bump_verify_unv_mono(bump, view, n_anc, strict, BumpValidate.validate_bump(bump), n_anc1, unv1, hok)

def graph_bump_find_unv_mono(found: Maybe<BumpWire.Bump>, +txid: +List<U32>, +view: Spv.ChainView, +n_anc: Nat, +strict: Bool,
  +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump.find(found, txid, view, n_anc, True{}, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match found:
    case None{}:
      bump_fail_absurd({unv1 == True{} : Bool}, GraphValidate.BumpIndex{}, n_anc1, unv1, hok)
    case Some{+bump}:
      graph_bump_walk_unv_mono(bump, view, n_anc, strict, GraphValidate.bump_has_txid(bump, txid), n_anc1, unv1, hok)

def graph_bump_mode_unv_mono(+bi: BeefWire.BumpIndex, +txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +n_anc: Nat, +strict: Bool, +n_anc1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_bump_mode(bi, txid, bumps, view, n_anc, True{}, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match bi:
    case BeefWire.NoBump{}:
      Equal.sym(Bool, True{}, unv1,
        Equal.cong(GraphValidate.BumpOutcome, Bool, bump_ok_unv,
          GraphValidate.BumpOk{n_anc, True{}}, GraphValidate.BumpOk{n_anc1, unv1}, hok))
    case BeefWire.BumpAt{index}:
      graph_bump_find_unv_mono(GraphValidate.bumps_at(bumps, index), txid, view, n_anc, strict, n_anc1, unv1, hok)

# UntrustedAnchor sets any_unverified = True{}
def graph_bump_verify_untrusted_unv(+bump: BumpWire.Bump, +view: Spv.ChainView, +n_anc: Nat, +unv: Bool, +strict: Bool,
  r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +n_anc1: Nat, +unv1: Bool,
  +huntr: {GraphValidate.spv_for_bump(bump, view, strict) == Done{Spv.UntrustedAnchor{}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
  hok: {GraphValidate.graph_bump.verify(bump, view, n_anc, unv, strict, r) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match r:
    case Fail{e}:
      bump_fail_absurd({unv1 == True{} : Bool}, GraphValidate.Bump{e}, n_anc1, unv1, hok)
    case Done{_}:
      +hanc = Equal.trans(GraphValidate.BumpOutcome,
        GraphValidate.BumpOk{n_anc, True{}},
        GraphValidate.graph_bump.anchored(view, n_anc, unv, GraphValidate.spv_for_bump(bump, view, strict)),
        GraphValidate.BumpOk{n_anc1, unv1},
        Equal.cong(Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, GraphValidate.BumpOutcome,
          res => GraphValidate.graph_bump.anchored(view, n_anc, unv, res),
          Done{Spv.UntrustedAnchor{}}, GraphValidate.spv_for_bump(bump, view, strict),
          Equal.sym(Result<&2, &2, Spv.SpvError, Spv.SpvStatus>, GraphValidate.spv_for_bump(bump, view, strict), Done{Spv.UntrustedAnchor{}}, huntr)),
        hok)
      Equal.sym(Bool, True{}, unv1,
        Equal.cong(GraphValidate.BumpOutcome, Bool, bump_ok_unv,
          GraphValidate.BumpOk{n_anc, True{}}, GraphValidate.BumpOk{n_anc1, unv1}, hanc))

def graph_bump_walk_untrusted_unv(+bump: BumpWire.Bump, +view: Spv.ChainView, +n_anc: Nat, +unv: Bool, +strict: Bool,
  +has_txid: Bool, +n_anc1: Nat, +unv1: Bool,
  +huntr: {GraphValidate.spv_for_bump(bump, view, strict) == Done{Spv.UntrustedAnchor{}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
  hok: {GraphValidate.graph_bump.walk(bump, view, n_anc, unv, strict, has_txid) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  match has_txid:
    case False{}:
      bump_fail_absurd({unv1 == True{} : Bool}, GraphValidate.BumpMissingTxid{}, n_anc1, unv1, hok)
    case True{}:
      graph_bump_verify_untrusted_unv(bump, view, n_anc, unv, strict, BumpValidate.validate_bump(bump), n_anc1, unv1, huntr, hok)

def graph_bump_mode_untrusted_sets_unv(+index: Nat, +bump: BumpWire.Bump, +txid: +List<U32>, +bumps: +List<BumpWire.Bump>,
  +view: Spv.ChainView, +n_anc: Nat, +unv: Bool, +strict: Bool, +n_anc1: Nat, +unv1: Bool,
  hbat: {GraphValidate.bumps_at(bumps, index) == Some{bump} : Maybe<BumpWire.Bump>},
  huntr: {GraphValidate.spv_for_bump(bump, view, strict) == Done{Spv.UntrustedAnchor{}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
  hok: {GraphValidate.graph_bump_mode(BeefWire.BumpAt{index}, txid, bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}) ->
  {unv1 == True{} : Bool}:
  +hwalk = Equal.trans(GraphValidate.BumpOutcome,
    GraphValidate.graph_bump.walk(bump, view, n_anc, unv, strict, GraphValidate.bump_has_txid(bump, txid)),
    GraphValidate.graph_bump_mode(BeefWire.BumpAt{index}, txid, bumps, view, n_anc, unv, strict),
    GraphValidate.BumpOk{n_anc1, unv1},
    Equal.cong(Maybe<BumpWire.Bump>, GraphValidate.BumpOutcome,
      m => GraphValidate.graph_bump.find(m, txid, view, n_anc, unv, strict),
      Some{bump}, GraphValidate.bumps_at(bumps, index),
      Equal.sym(Maybe<BumpWire.Bump>, GraphValidate.bumps_at(bumps, index), Some{bump}, hbat)),
    hok)
  graph_bump_walk_untrusted_unv(bump, view, n_anc, unv, strict, GraphValidate.bump_has_txid(bump, txid), n_anc1, unv1, huntr, hwalk)

# ------------------------------------------------------------------------------
# 13. Single-step GraphValidate.graph_step_of characterization
# ------------------------------------------------------------------------------

def is_graph_step_ok(st: GraphValidate.GraphStep) -> Bool:
  match st:
    case GraphValidate.GraphStepOk{_, _, _, _, _, _}: True{}
    case GraphValidate.GraphStepFail{_}: False{}

def is_graph_done(r: Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def is_graph_verified(s: GraphValidate.GraphStatus) -> Bool:
  match s:
    case GraphValidate.GraphVerified{}: True{}
    case _: False{}

def graph_step_seen(st: GraphValidate.GraphStep) -> +List<GraphValidate.SeenEntry>:
  match st:
    case GraphValidate.GraphStepOk{seen, _, _, _, _, _}: seen
    case GraphValidate.GraphStepFail{_}: Nil{}

def graph_step_spent(st: GraphValidate.GraphStep) -> +List<+List<U32>>:
  match st:
    case GraphValidate.GraphStepOk{_, spent, _, _, _, _}: spent
    case GraphValidate.GraphStepFail{_}: Nil{}

def graph_step_n_rec(st: GraphValidate.GraphStep) -> Nat:
  match st:
    case GraphValidate.GraphStepOk{_, _, n_rec, _, _, _}: n_rec
    case GraphValidate.GraphStepFail{_}: 0n

def graph_step_n_anc(st: GraphValidate.GraphStep) -> Nat:
  match st:
    case GraphValidate.GraphStepOk{_, _, _, n_anc, _, _}: n_anc
    case GraphValidate.GraphStepFail{_}: 0n

def graph_step_n_agr(st: GraphValidate.GraphStep) -> Nat:
  match st:
    case GraphValidate.GraphStepOk{_, _, _, _, n_agr, _}: n_agr
    case GraphValidate.GraphStepFail{_}: 0n

def graph_step_unv(st: GraphValidate.GraphStep) -> Bool:
  match st:
    case GraphValidate.GraphStepOk{_, _, _, _, _, unv}: unv
    case GraphValidate.GraphStepFail{_}: False{}

def graph_step_fail_absurd(-P: Type, +e: GraphValidate.GraphError,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  h: {GraphValidate.GraphStepFail{e} == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) -> P:
  absurd_false_eq_true(P,
    Equal.cong(GraphValidate.GraphStep, Bool, is_graph_step_ok,
      GraphValidate.GraphStepFail{e},
      GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, h))

def graph_done_fail_absurd(-P: Type, +e: GraphValidate.GraphError, +ok: GraphValidate.GraphOk,
  h: {Fail{e} == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  absurd_false_eq_true(P,
    Equal.cong(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>, Bool, is_graph_done,
      Fail{e}, Done{ok}, h))

def seen_entry_of(+rec: BeefWire.BeefV2Record) -> GraphValidate.SeenEntry:
  match rec:
    case BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, _}:
      GraphValidate.SeenRaw{Hash.hash256(TBytes.serialize(TBytes.TransactionBytes{ver, ins, outs, lt})), List.length(&2, TBytes.TxOutBytes, outs)}
    case BeefWire.TxidOnlyV2{txid}:
      GraphValidate.SeenAgreement{txid}

def seen_entry_of_id_pf(+rec: BeefWire.BeefV2Record) ->
  {GraphValidate.seen_entry_id(seen_entry_of(rec)) == GraphValidate.included_id(rec) : +List<U32>}:
  match rec:
    case BeefWire.RawBeefV2{TBytes.TransactionBytes{_, _, _, _}, _}: {==}
    case BeefWire.TxidOnlyV2{_}: {==}

def step_keys_rev(+rec: BeefWire.BeefV2Record) -> +List<+List<U32>>:
  match rec:
    case BeefWire.RawBeefV2{TBytes.TransactionBytes{_, ins, _, _}, BeefWire.NoBump{}}:
      spend_keys_rev(ins, Nil{})
    case BeefWire.RawBeefV2{TBytes.TransactionBytes{_, ins, _, _}, BeefWire.BumpAt{_}}:
      track_keys_rev(ins, Nil{})
    case BeefWire.TxidOnlyV2{_}:
      Nil{}

def prefix_seen(+records: +List<BeefWire.BeefV2Record>, +acc: +List<GraphValidate.SeenEntry>) -> +List<GraphValidate.SeenEntry>:
  match records:
    case Nil{}: acc
    case Con{h, t}: prefix_seen(t, Con{seen_entry_of(h), acc})

def prefix_spent(+records: +List<BeefWire.BeefV2Record>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match records:
    case Nil{}: acc
    case Con{h, t}: prefix_spent(t, List.append(&2, +List<U32>, step_keys_rev(h), acc))

def nat_add_nonzero_left(+a: Nat, +b: Nat, ha: {Nat.is_eq(a, 0n) == False{} : Bool}) ->
  {Nat.is_eq((a + b : Nat), 0n) == False{} : Bool}:
  match a:
    case 0n: absurd_false_eq_true({Nat.is_eq(b, 0n) == False{} : Bool}, Equal.sym(Bool, True{}, False{}, ha))
    case 1n+_: {==}

def nat_add_nonzero_right(+a: Nat, +b: Nat, hb: {Nat.is_eq(b, 0n) == False{} : Bool}) ->
  {Nat.is_eq((a + b : Nat), 0n) == False{} : Bool}:
  match a:
    case 0n: hb
    case 1n+_: {==}

def count_omitted_agreements_nonzero_mono(+inputs: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +n: Nat,
  hn: {Nat.is_eq(n, 0n) == False{} : Bool}) ->
  {Nat.is_eq(GraphValidate.count_omitted_agreements(inputs, seen, n), 0n) == False{} : Bool}:
  match inputs:
    case Nil{}: hn
    case Con{TBytes.TxInBytes{Prevout.Outpoint{txid, _}, _, _}, t}:
      count_omitted_agreements_nonzero_mono(t, seen,
        (n + GraphValidate.omitted_agreement(GraphValidate.seen_find(seen, txid)) : Nat),
        nat_add_nonzero_left(n, GraphValidate.omitted_agreement(GraphValidate.seen_find(seen, txid)), hn))

def count_omitted_agreements_missing_nonzero(+pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +n: Nat,
  hmiss: {GraphValidate.seen_find(seen, txid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind}) ->
  {Nat.is_eq(GraphValidate.count_omitted_agreements(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
    seen, n), 0n) == False{} : Bool}:
  match pre_in:
    case Nil{}:
      +hstep = Equal.cong(GraphValidate.SeenFind, Bool,
        f => Nat.is_eq(GraphValidate.count_omitted_agreements(post_in, seen, (n + GraphValidate.omitted_agreement(f) : Nat)), 0n),
        GraphValidate.seen_find(seen, txid), GraphValidate.SeenMissing{}, hmiss)
      Equal.trans(Bool,
        Nat.is_eq(GraphValidate.count_omitted_agreements(post_in, seen, (n + GraphValidate.omitted_agreement(GraphValidate.seen_find(seen, txid)) : Nat)), 0n),
        Nat.is_eq(GraphValidate.count_omitted_agreements(post_in, seen, (n + 1n : Nat)), 0n),
        False{},
        hstep,
        count_omitted_agreements_nonzero_mono(post_in, seen, (n + 1n : Nat), nat_add_nonzero_right(n, 1n, {==})))
    case Con{TBytes.TxInBytes{Prevout.Outpoint{h_txid, _}, _, _}, t}:
      count_omitted_agreements_missing_nonzero(t, txid, vout, sig, seq, post_in, seen,
        (n + GraphValidate.omitted_agreement(GraphValidate.seen_find(seen, h_txid)) : Nat), hmiss)

# graph_raw.finish inversions
def graph_raw_finish_ok_inputs(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +n_rec: Nat, +n_agr: Nat, +n_outs: Nat,
  +r: GraphValidate.InputsOut, +outcome: GraphValidate.BumpOutcome,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.finish(txid, seen, n_rec, n_agr, n_outs, r, outcome) == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {r == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  match r:
    case GraphValidate.InputsFail{e}:
      graph_step_fail_absurd({GraphValidate.InputsFail{e} == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut},
        e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case GraphValidate.InputsOk{+s}:
      match outcome:
        case GraphValidate.BumpFail{e}:
          graph_step_fail_absurd({GraphValidate.InputsOk{s} == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut},
            e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
        case GraphValidate.BumpOk{na, u}:
          Equal.cong(+List<+List<U32>>, GraphValidate.InputsOut, x => GraphValidate.InputsOk{x}, s, spent1,
            Equal.cong(GraphValidate.GraphStep, +List<+List<U32>>, graph_step_spent,
              GraphValidate.GraphStepOk{Con{GraphValidate.SeenRaw{txid, n_outs}, seen}, s, (n_rec + 1n : Nat), na, n_agr, u},
              GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))

def graph_raw_finish_ok_bump(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +n_rec: Nat, +n_agr: Nat, +n_outs: Nat,
  +r: GraphValidate.InputsOut, +outcome: GraphValidate.BumpOutcome,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hok: {GraphValidate.graph_raw.finish(txid, seen, n_rec, n_agr, n_outs, r, outcome) == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {outcome == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}:
  match r:
    case GraphValidate.InputsFail{e}:
      graph_step_fail_absurd({outcome == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome},
        e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case GraphValidate.InputsOk{+s}:
      match outcome:
        case GraphValidate.BumpFail{e}:
          graph_step_fail_absurd({GraphValidate.BumpFail{e} == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome},
            e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
        case GraphValidate.BumpOk{+na, +u}:
          +hna = Equal.cong(GraphValidate.GraphStep, Nat, graph_step_n_anc,
            GraphValidate.GraphStepOk{Con{GraphValidate.SeenRaw{txid, n_outs}, seen}, s, (n_rec + 1n : Nat), na, n_agr, u},
            GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok)
          +hu = Equal.cong(GraphValidate.GraphStep, Bool, graph_step_unv,
            GraphValidate.GraphStepOk{Con{GraphValidate.SeenRaw{txid, n_outs}, seen}, s, (n_rec + 1n : Nat), na, n_agr, u},
            GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok)
          Equal.trans(GraphValidate.BumpOutcome,
            GraphValidate.BumpOk{na, u}, GraphValidate.BumpOk{n_anc1, u}, GraphValidate.BumpOk{n_anc1, unv1},
            Equal.cong(Nat, GraphValidate.BumpOutcome, k => GraphValidate.BumpOk{k, u}, na, n_anc1, hna),
            Equal.cong(Bool, GraphValidate.BumpOutcome, b => GraphValidate.BumpOk{n_anc1, b}, u, unv1, hu))

def graph_raw_finish_ok_seen(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +n_rec: Nat, +n_agr: Nat, +n_outs: Nat,
  +r: GraphValidate.InputsOut, +outcome: GraphValidate.BumpOutcome,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.finish(txid, seen, n_rec, n_agr, n_outs, r, outcome) == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {seen1 == Con{GraphValidate.SeenRaw{txid, n_outs}, seen} : +List<GraphValidate.SeenEntry>}:
  match r:
    case GraphValidate.InputsFail{e}:
      graph_step_fail_absurd({seen1 == Con{GraphValidate.SeenRaw{txid, n_outs}, seen} : +List<GraphValidate.SeenEntry>},
        e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case GraphValidate.InputsOk{+s}:
      match outcome:
        case GraphValidate.BumpFail{e}:
          graph_step_fail_absurd({seen1 == Con{GraphValidate.SeenRaw{txid, n_outs}, seen} : +List<GraphValidate.SeenEntry>},
            e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
        case GraphValidate.BumpOk{na, u}:
          Equal.sym(+List<GraphValidate.SeenEntry>, Con{GraphValidate.SeenRaw{txid, n_outs}, seen}, seen1,
            Equal.cong(GraphValidate.GraphStep, +List<GraphValidate.SeenEntry>, graph_step_seen,
              GraphValidate.GraphStepOk{Con{GraphValidate.SeenRaw{txid, n_outs}, seen}, s, (n_rec + 1n : Nat), na, n_agr, u},
              GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))

def graph_raw_finish_ok_agr(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +n_rec: Nat, +n_agr: Nat, +n_outs: Nat,
  +r: GraphValidate.InputsOut, +outcome: GraphValidate.BumpOutcome,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.finish(txid, seen, n_rec, n_agr, n_outs, r, outcome) == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {n_agr1 == n_agr : Nat}:
  match r:
    case GraphValidate.InputsFail{e}:
      graph_step_fail_absurd({n_agr1 == n_agr : Nat}, e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case GraphValidate.InputsOk{+s}:
      match outcome:
        case GraphValidate.BumpFail{e}:
          graph_step_fail_absurd({n_agr1 == n_agr : Nat}, e, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
        case GraphValidate.BumpOk{na, u}:
          Equal.sym(Nat, n_agr, n_agr1,
            Equal.cong(GraphValidate.GraphStep, Nat, graph_step_n_agr,
              GraphValidate.GraphStepOk{Con{GraphValidate.SeenRaw{txid, n_outs}, seen}, s, (n_rec + 1n : Nat), na, n_agr, u},
              GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))

def tx_n_outputs(+tx: TBytes.TransactionBytes) -> Nat:
  match tx:
    case TBytes.TransactionBytes{_, _, outs, _}:
      List.length(&2, TBytes.TxOutBytes, outs)

# graph_raw.id / graph_raw.checked inversions
def graph_raw_checked_ok_seen(+dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {seen1 == Con{GraphValidate.SeenRaw{txid, tx_n_outputs(tx)}, seen} : +List<GraphValidate.SeenEntry>}:
  match dupe:
    case True{}:
      graph_step_fail_absurd(
        {seen1 == Con{GraphValidate.SeenRaw{txid, tx_n_outputs(tx)}, seen} : +List<GraphValidate.SeenEntry>},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, +ins, +outs, _}:
          match bi:
            case BeefWire.BumpAt{+idx}:
              graph_raw_finish_ok_seen(txid, seen, n_rec, n_agr, List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}),
                GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
            case BeefWire.NoBump{}:
              graph_raw_finish_ok_seen(txid, seen, n_rec, GraphValidate.count_omitted_agreements(ins, seen, n_agr), List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.resolve_inputs(ins, seen, spent, omitted),
                GraphValidate.graph_bump_mode(BeefWire.NoBump{}, txid, bumps, view, n_anc, unv, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_id_ok_seen(+shape: Bool, +tx: TBytes.TransactionBytes, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {seen1 == Con{seen_entry_of(BeefWire.RawBeefV2{tx, bi}), seen} : +List<GraphValidate.SeenEntry>}:
  match shape:
    case False{}:
      graph_step_fail_absurd({seen1 == Con{seen_entry_of(BeefWire.RawBeefV2{tx, bi}), seen} : +List<GraphValidate.SeenEntry>},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      match tx:
        case TBytes.TransactionBytes{+ver, +ins, +outs, +lt}:
          +tx0 : TBytes.TransactionBytes = TBytes.TransactionBytes{ver, ins, outs, lt}
          +txid = Hash.hash256(TBytes.serialize(tx0))
          graph_raw_checked_ok_seen(GraphValidate.seen_contains(seen, txid), tx0, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
            seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_txid_only3_ok_seen(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +ok: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only3(txid, seen, spent, n_rec, n_anc, n_agr, unv, ok)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {seen1 == Con{GraphValidate.SeenAgreement{txid}, seen} : +List<GraphValidate.SeenEntry>}:
  match ok:
    case False{}:
      graph_step_fail_absurd({seen1 == Con{GraphValidate.SeenAgreement{txid}, seen} : +List<GraphValidate.SeenEntry>},
        GraphValidate.MissingDependency{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      Equal.sym(+List<GraphValidate.SeenEntry>, Con{GraphValidate.SeenAgreement{txid}, seen}, seen1,
        Equal.cong(GraphValidate.GraphStep, +List<GraphValidate.SeenEntry>, graph_step_seen,
          GraphValidate.GraphStepOk{Con{GraphValidate.SeenAgreement{txid}, seen}, spent, (n_rec + 1n : Nat), n_anc, (n_agr + 1n : Nat), unv},
          GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))

def graph_txid_only2_ok_seen(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +dup: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only2(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, dup)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {seen1 == Con{GraphValidate.SeenAgreement{txid}, seen} : +List<GraphValidate.SeenEntry>}:
  match dup:
    case True{}:
      graph_step_fail_absurd({seen1 == Con{GraphValidate.SeenAgreement{txid}, seen} : +List<GraphValidate.SeenEntry>},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_txid_only3_ok_seen(txid, seen, spent, n_rec, n_anc, n_agr, unv, GraphValidate.known_contains(txid, known),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_ok_seen_exact_pf(+rec: BeefWire.BeefV2Record,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {seen1 == Con{seen_entry_of(rec), seen} : +List<GraphValidate.SeenEntry>}:
  match rec:
    case BeefWire.RawBeefV2{+tx, +bi}:
      graph_raw_id_ok_seen(TBytes.valid_transaction(tx), tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case BeefWire.TxidOnlyV2{+txid}:
      graph_txid_only2_ok_seen(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, GraphValidate.seen_contains(seen, txid),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

# graph_step_of == GraphStepOk implies seen_contains(seen, included_id(rec)) == False{}
def graph_raw_checked_ok_not_dup(+dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hdupe: {GraphValidate.seen_contains(seen, txid) == dupe : Bool},
  hok: {GraphValidate.graph_raw.checked(dupe, tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.seen_contains(seen, txid) == False{} : Bool}:
  match dupe:
    case False{}: hdupe
    case True{}:
      graph_step_fail_absurd({GraphValidate.seen_contains(seen, txid) == False{} : Bool},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_id_ok_not_dup(+tx: TBytes.TransactionBytes, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.seen_contains(seen, Hash.hash256(TBytes.serialize(tx))) == False{} : Bool}:
  match shape:
    case False{}:
      graph_step_fail_absurd({GraphValidate.seen_contains(seen, Hash.hash256(TBytes.serialize(tx))) == False{} : Bool},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_checked_ok_not_dup(GraphValidate.seen_contains(seen, txid), tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, {==}, hok)

def graph_txid_only2_ok_not_dup(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +dup: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hdup: {GraphValidate.seen_contains(seen, txid) == dup : Bool},
  hok: {GraphValidate.graph_txid_only2(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, dup)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.seen_contains(seen, txid) == False{} : Bool}:
  match dup:
    case False{}: hdup
    case True{}:
      graph_step_fail_absurd({GraphValidate.seen_contains(seen, txid) == False{} : Bool},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_ok_not_dup_pf(+rec: BeefWire.BeefV2Record,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.seen_contains(seen, GraphValidate.included_id(rec)) == False{} : Bool}:
  match rec:
    case BeefWire.RawBeefV2{+tx, +bi}:
      graph_raw_id_ok_not_dup(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, TBytes.valid_transaction(tx),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case BeefWire.TxidOnlyV2{+txid}:
      graph_txid_only2_ok_not_dup(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, GraphValidate.seen_contains(seen, txid),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, {==}, hok)

# graph_step_of == GraphStepOk implies spent1 == step_keys_rev(rec) ++ spent
def graph_raw_checked_ok_spent(+dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {spent1 == List.append(&2, +List<U32>, step_keys_rev(BeefWire.RawBeefV2{tx, bi}), spent) : +List<+List<U32>>}:
  match dupe:
    case True{}:
      graph_step_fail_absurd(
        {spent1 == List.append(&2, +List<U32>, step_keys_rev(BeefWire.RawBeefV2{tx, bi}), spent) : +List<+List<U32>>},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, +ins, +outs, _}:
          match bi:
            case BeefWire.BumpAt{+idx}:
              +hr = graph_raw_finish_ok_inputs(txid, seen, n_rec, n_agr, List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}),
                GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
              track_outpoints_spent_exact_pf(ins, spent, spent1, hr)
            case BeefWire.NoBump{}:
              +hr = graph_raw_finish_ok_inputs(txid, seen, n_rec, GraphValidate.count_omitted_agreements(ins, seen, n_agr), List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.resolve_inputs(ins, seen, spent, omitted),
                GraphValidate.graph_bump_mode(BeefWire.NoBump{}, txid, bumps, view, n_anc, unv, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
              resolve_inputs_spent_exact_pf(ins, seen, spent, omitted, spent1, hr)

def graph_raw_id_ok_spent(+tx: TBytes.TransactionBytes, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {spent1 == List.append(&2, +List<U32>, step_keys_rev(BeefWire.RawBeefV2{tx, bi}), spent) : +List<+List<U32>>}:
  match shape:
    case False{}:
      graph_step_fail_absurd({spent1 == List.append(&2, +List<U32>, step_keys_rev(BeefWire.RawBeefV2{tx, bi}), spent) : +List<+List<U32>>},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_checked_ok_spent(GraphValidate.seen_contains(seen, txid), tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_txid_only3_ok_spent(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +ok: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only3(txid, seen, spent, n_rec, n_anc, n_agr, unv, ok)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {spent1 == spent : +List<+List<U32>>}:
  match ok:
    case False{}:
      graph_step_fail_absurd({spent1 == spent : +List<+List<U32>>},
        GraphValidate.MissingDependency{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      Equal.sym(+List<+List<U32>>, spent, spent1,
        Equal.cong(GraphValidate.GraphStep, +List<+List<U32>>, graph_step_spent,
          GraphValidate.GraphStepOk{Con{GraphValidate.SeenAgreement{txid}, seen}, spent, (n_rec + 1n : Nat), n_anc, (n_agr + 1n : Nat), unv},
          GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))

def graph_txid_only2_ok_spent(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +dup: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only2(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, dup)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {spent1 == spent : +List<+List<U32>>}:
  match dup:
    case True{}:
      graph_step_fail_absurd({spent1 == spent : +List<+List<U32>>},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_txid_only3_ok_spent(txid, seen, spent, n_rec, n_anc, n_agr, unv, GraphValidate.known_contains(txid, known),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_ok_spent_exact_pf(+rec: BeefWire.BeefV2Record,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {spent1 == List.append(&2, +List<U32>, step_keys_rev(rec), spent) : +List<+List<U32>>}:
  match rec:
    case BeefWire.RawBeefV2{+tx, +bi}:
      graph_raw_id_ok_spent(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, TBytes.valid_transaction(tx),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case BeefWire.TxidOnlyV2{+txid}:
      graph_txid_only2_ok_spent(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, GraphValidate.seen_contains(seen, txid),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

# Monotonicity of n_agreement > 0 and any_unverified = True across graph_step_of
def graph_raw_checked_ok_agr_mono(+dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hnz: {Nat.is_eq(n_agr, 0n) == False{} : Bool},
  hok: {GraphValidate.graph_raw.checked(dupe, tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {Nat.is_eq(n_agr1, 0n) == False{} : Bool}:
  match dupe:
    case True{}:
      graph_step_fail_absurd({Nat.is_eq(n_agr1, 0n) == False{} : Bool},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, +ins, +outs, _}:
          match bi:
            case BeefWire.BumpAt{+idx}:
              +heq = graph_raw_finish_ok_agr(txid, seen, n_rec, n_agr, List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}),
                GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
              Equal.trans(Bool, Nat.is_eq(n_agr1, 0n), Nat.is_eq(n_agr, 0n), False{},
                Equal.cong(Nat, Bool, k => Nat.is_eq(k, 0n), n_agr1, n_agr, heq), hnz)
            case BeefWire.NoBump{}:
              +heq = graph_raw_finish_ok_agr(txid, seen, n_rec, GraphValidate.count_omitted_agreements(ins, seen, n_agr), List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.resolve_inputs(ins, seen, spent, omitted),
                GraphValidate.graph_bump_mode(BeefWire.NoBump{}, txid, bumps, view, n_anc, unv, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
              Equal.trans(Bool, Nat.is_eq(n_agr1, 0n), Nat.is_eq(GraphValidate.count_omitted_agreements(ins, seen, n_agr), 0n), False{},
                Equal.cong(Nat, Bool, k => Nat.is_eq(k, 0n), n_agr1, GraphValidate.count_omitted_agreements(ins, seen, n_agr), heq),
                count_omitted_agreements_nonzero_mono(ins, seen, n_agr, hnz))

def graph_raw_id_ok_agr_mono(+tx: TBytes.TransactionBytes, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hnz: {Nat.is_eq(n_agr, 0n) == False{} : Bool},
  hok: {GraphValidate.graph_raw.id(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {Nat.is_eq(n_agr1, 0n) == False{} : Bool}:
  match shape:
    case False{}:
      graph_step_fail_absurd({Nat.is_eq(n_agr1, 0n) == False{} : Bool},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_checked_ok_agr_mono(GraphValidate.seen_contains(seen, txid), tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hnz, hok)

def graph_txid_only3_ok_agr_nz(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +ok: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only3(txid, seen, spent, n_rec, n_anc, n_agr, unv, ok)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {Nat.is_eq(n_agr1, 0n) == False{} : Bool}:
  match ok:
    case False{}:
      graph_step_fail_absurd({Nat.is_eq(n_agr1, 0n) == False{} : Bool},
        GraphValidate.MissingDependency{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +heq = Equal.sym(Nat, (n_agr + 1n : Nat), n_agr1,
        Equal.cong(GraphValidate.GraphStep, Nat, graph_step_n_agr,
          GraphValidate.GraphStepOk{Con{GraphValidate.SeenAgreement{txid}, seen}, spent, (n_rec + 1n : Nat), n_anc, (n_agr + 1n : Nat), unv},
          GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))
      Equal.trans(Bool, Nat.is_eq(n_agr1, 0n), Nat.is_eq((n_agr + 1n : Nat), 0n), False{},
        Equal.cong(Nat, Bool, k => Nat.is_eq(k, 0n), n_agr1, (n_agr + 1n : Nat), heq),
        nat_add_nonzero_right(n_agr, 1n, {==}))

def graph_txid_only2_ok_agr_nz(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +dup: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only2(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, dup)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {Nat.is_eq(n_agr1, 0n) == False{} : Bool}:
  match dup:
    case True{}:
      graph_step_fail_absurd({Nat.is_eq(n_agr1, 0n) == False{} : Bool},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_txid_only3_ok_agr_nz(txid, seen, spent, n_rec, n_anc, n_agr, unv, GraphValidate.known_contains(txid, known),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_ok_agr_mono_pf(+rec: BeefWire.BeefV2Record,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hnz: {Nat.is_eq(n_agr, 0n) == False{} : Bool},
  hok: {GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {Nat.is_eq(n_agr1, 0n) == False{} : Bool}:
  match rec:
    case BeefWire.RawBeefV2{+tx, +bi}:
      graph_raw_id_ok_agr_mono(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, TBytes.valid_transaction(tx),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hnz, hok)
    case BeefWire.TxidOnlyV2{+txid}:
      graph_txid_only2_ok_agr_nz(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, GraphValidate.seen_contains(seen, txid),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_checked_ok_unv_mono(+dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, True{}, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {unv1 == True{} : Bool}:
  match dupe:
    case True{}:
      graph_step_fail_absurd({unv1 == True{} : Bool},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, +ins, +outs, _}:
          match bi:
            case BeefWire.BumpAt{+idx}:
              +hb = graph_raw_finish_ok_bump(txid, seen, n_rec, n_agr, List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}),
                GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, True{}, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
              graph_bump_mode_unv_mono(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, strict, n_anc1, unv1, hb)
            case BeefWire.NoBump{}:
              +hb = graph_raw_finish_ok_bump(txid, seen, n_rec, GraphValidate.count_omitted_agreements(ins, seen, n_agr), List.length(&2, TBytes.TxOutBytes, outs),
                GraphValidate.resolve_inputs(ins, seen, spent, omitted),
                GraphValidate.graph_bump_mode(BeefWire.NoBump{}, txid, bumps, view, n_anc, True{}, strict),
                seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
              graph_bump_mode_unv_mono(BeefWire.NoBump{}, txid, bumps, view, n_anc, strict, n_anc1, unv1, hb)

def graph_raw_id_ok_unv_mono(+tx: TBytes.TransactionBytes, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, True{}, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {unv1 == True{} : Bool}:
  match shape:
    case False{}:
      graph_step_fail_absurd({unv1 == True{} : Bool},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_checked_ok_unv_mono(GraphValidate.seen_contains(seen, txid), tx, txid, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_txid_only3_ok_unv_mono(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +ok: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only3(txid, seen, spent, n_rec, n_anc, n_agr, True{}, ok)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {unv1 == True{} : Bool}:
  match ok:
    case False{}:
      graph_step_fail_absurd({unv1 == True{} : Bool},
        GraphValidate.MissingDependency{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      Equal.sym(Bool, True{}, unv1,
        Equal.cong(GraphValidate.GraphStep, Bool, graph_step_unv,
          GraphValidate.GraphStepOk{Con{GraphValidate.SeenAgreement{txid}, seen}, spent, (n_rec + 1n : Nat), n_anc, (n_agr + 1n : Nat), True{}},
          GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1}, hok))

def graph_txid_only2_ok_unv_mono(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +dup: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only2(txid, seen, spent, known, n_rec, n_anc, n_agr, True{}, dup)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {unv1 == True{} : Bool}:
  match dup:
    case True{}:
      graph_step_fail_absurd({unv1 == True{} : Bool},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_txid_only3_ok_unv_mono(txid, seen, spent, n_rec, n_anc, n_agr, GraphValidate.known_contains(txid, known),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_ok_unv_mono_pf(+rec: BeefWire.BeefV2Record,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {unv1 == True{} : Bool}:
  match rec:
    case BeefWire.RawBeefV2{+tx, +bi}:
      graph_raw_id_ok_unv_mono(tx, bi, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, strict, TBytes.valid_transaction(tx),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case BeefWire.TxidOnlyV2{+txid}:
      graph_txid_only2_ok_unv_mono(txid, seen, spent, known, n_rec, n_anc, n_agr, GraphValidate.seen_contains(seen, txid),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

# Record-kind specific step inversions:

def graph_raw_nobump_checked_ok_inputs(+dupe: Bool, +ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +txid: +List<U32>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, TBytes.TransactionBytes{ver, ins, outs, lt}, txid, BeefWire.NoBump{}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.resolve_inputs(ins, seen, spent, omitted) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  match dupe:
    case True{}:
      graph_step_fail_absurd({GraphValidate.resolve_inputs(ins, seen, spent, omitted) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_raw_finish_ok_inputs(txid, seen, n_rec, GraphValidate.count_omitted_agreements(ins, seen, n_agr), List.length(&2, TBytes.TxOutBytes, outs),
        GraphValidate.resolve_inputs(ins, seen, spent, omitted),
        GraphValidate.graph_bump_mode(BeefWire.NoBump{}, txid, bumps, view, n_anc, unv, strict),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_nobump_id_ok_inputs(+ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.resolve_inputs(ins, seen, spent, omitted) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  match shape:
    case False{}:
      graph_step_fail_absurd({GraphValidate.resolve_inputs(ins, seen, spent, omitted) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{ver, ins, outs, lt}
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_nobump_checked_ok_inputs(GraphValidate.seen_contains(seen, txid), ver, ins, outs, lt, txid, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_raw_nobump_ok_inputs_pf(+ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.resolve_inputs(ins, seen, spent, omitted) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  graph_raw_nobump_id_ok_inputs(ver, ins, outs, lt, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
    TBytes.valid_transaction(TBytes.TransactionBytes{ver, ins, outs, lt}),
    seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_nobump_checked_ok_agr(+dupe: Bool, +ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +txid: +List<U32>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, TBytes.TransactionBytes{ver, ins, outs, lt}, txid, BeefWire.NoBump{}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {n_agr1 == GraphValidate.count_omitted_agreements(ins, seen, n_agr) : Nat}:
  match dupe:
    case True{}:
      graph_step_fail_absurd({n_agr1 == GraphValidate.count_omitted_agreements(ins, seen, n_agr) : Nat},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_raw_finish_ok_agr(txid, seen, n_rec, GraphValidate.count_omitted_agreements(ins, seen, n_agr), List.length(&2, TBytes.TxOutBytes, outs),
        GraphValidate.resolve_inputs(ins, seen, spent, omitted),
        GraphValidate.graph_bump_mode(BeefWire.NoBump{}, txid, bumps, view, n_anc, unv, strict),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_nobump_id_ok_agr(+ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {n_agr1 == GraphValidate.count_omitted_agreements(ins, seen, n_agr) : Nat}:
  match shape:
    case False{}:
      graph_step_fail_absurd({n_agr1 == GraphValidate.count_omitted_agreements(ins, seen, n_agr) : Nat},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{ver, ins, outs, lt}
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_nobump_checked_ok_agr(GraphValidate.seen_contains(seen, txid), ver, ins, outs, lt, txid, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_raw_nobump_ok_agr_pf(+ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {n_agr1 == GraphValidate.count_omitted_agreements(ins, seen, n_agr) : Nat}:
  graph_raw_nobump_id_ok_agr(ver, ins, outs, lt, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
    TBytes.valid_transaction(TBytes.TransactionBytes{ver, ins, outs, lt}),
    seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

# BUMP-anchored raw step inversions
def graph_raw_bump_checked_ok_track(+dupe: Bool, +ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +txid: +List<U32>, +idx: Nat,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, TBytes.TransactionBytes{ver, ins, outs, lt}, txid, BeefWire.BumpAt{idx}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  match dupe:
    case True{}:
      graph_step_fail_absurd({GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_raw_finish_ok_inputs(txid, seen, n_rec, n_agr, List.length(&2, TBytes.TxOutBytes, outs),
        GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}),
        GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict),
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_bump_id_ok_track(+ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +idx: Nat,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.BumpAt{idx}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  match shape:
    case False{}:
      graph_step_fail_absurd({GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{ver, ins, outs, lt}
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_bump_checked_ok_track(GraphValidate.seen_contains(seen, txid), ver, ins, outs, lt, txid, idx, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_raw_bump_ok_track_pf(+ver: U32, +ins: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +idx: Nat,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}) == GraphValidate.InputsOk{spent1} : GraphValidate.InputsOut}:
  graph_raw_bump_id_ok_track(ver, ins, outs, lt, idx, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
    TBytes.valid_transaction(TBytes.TransactionBytes{ver, ins, outs, lt}),
    seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_bump_checked_ok_anchor(+dupe: Bool, +tx: TBytes.TransactionBytes, +txid: +List<U32>, +idx: Nat,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.checked(dupe, tx, txid, BeefWire.BumpAt{idx}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}:
  match dupe:
    case True{}:
      graph_step_fail_absurd(
        {GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      match tx:
        case TBytes.TransactionBytes{_, +ins, +outs, _}:
          graph_raw_finish_ok_bump(txid, seen, n_rec, n_agr, List.length(&2, TBytes.TxOutBytes, outs),
            GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}),
            GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, txid, bumps, view, n_anc, unv, strict),
            seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_raw_bump_id_ok_anchor(+tx: TBytes.TransactionBytes, +idx: Nat,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool, +shape: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_raw.id(tx, BeefWire.BumpAt{idx}, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict, shape)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, Hash.hash256(TBytes.serialize(tx)), bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}:
  match shape:
    case False{}:
      graph_step_fail_absurd(
        {GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, Hash.hash256(TBytes.serialize(tx)), bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome},
        GraphValidate.BadTransaction{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      +txid = Hash.hash256(TBytes.serialize(tx))
      graph_raw_bump_checked_ok_anchor(GraphValidate.seen_contains(seen, txid), tx, txid, idx, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

def graph_step_raw_bump_ok_anchor_pf(+tx: TBytes.TransactionBytes, +idx: Nat,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.graph_bump_mode(BeefWire.BumpAt{idx}, Hash.hash256(TBytes.serialize(tx)), bumps, view, n_anc, unv, strict) == GraphValidate.BumpOk{n_anc1, unv1} : GraphValidate.BumpOutcome}:
  graph_raw_bump_id_ok_anchor(tx, idx, seen, spent, bumps, view, omitted, n_rec, n_anc, n_agr, unv, strict,
    TBytes.valid_transaction(tx), seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)

# TxidOnlyV2 step inversion (known membership witness)
def graph_txid_only3_ok_known_go(+ok: Bool, +txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hmem: {GraphValidate.known_contains(txid, known) == ok : Bool},
  hok: {GraphValidate.graph_txid_only3(txid, seen, spent, n_rec, n_anc, n_agr, unv, ok)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}:
  match ok:
    case False{}:
      graph_step_fail_absurd({reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>},
        GraphValidate.MissingDependency{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case True{}:
      known_contains_sound_pf(txid, known, hmem)

def graph_txid_only2_ok_known(+txid: +List<U32>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +dup: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  hok: {GraphValidate.graph_txid_only2(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, dup)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}:
  match dup:
    case True{}:
      graph_step_fail_absurd({reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>},
        GraphValidate.DuplicateTxid{}, seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
    case False{}:
      graph_txid_only3_ok_known_go(GraphValidate.known_contains(txid, known), txid, seen, spent, known, n_rec, n_anc, n_agr, unv,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, {==}, hok)

# Combined input-recording & prior-spent-rejection helpers for any RawBeefV2 (NoBump or BumpAt)
def graph_step_raw_ok_records_input_pf(+ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hok: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) ->
  {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent1) == True{} : Bool}:
  match bi:
    case BeefWire.NoBump{}:
      +hr = graph_step_raw_nobump_ok_inputs_pf(ver,
        List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
        outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
      resolve_inputs_records_input_pf(pre_in, txid, vout, sig, seq, post_in, seen, spent, omitted, spent1, hr)
    case BeefWire.BumpAt{+idx}:
      +hr = graph_step_raw_bump_ok_track_pf(ver,
        List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}),
        outs, lt, idx, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
      track_outpoints_records_non_coinbase_pf(pre_in, txid, vout, sig, seq, post_in, spent, spent1, hncb, hr)

def graph_step_raw_ok_prior_spent_absurd(-P: Type, +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>, +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool},
  hok: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) -> P:
  match bi:
    case BeefWire.NoBump{}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in})
      +hr = graph_step_raw_nobump_ok_inputs_pf(ver, ins, outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
      +hno = resolve_inputs_rejects_prior_spent_pf(pre_in, txid, vout, sig, seq, post_in, seen, spent, omitted, hmem)
      +hbad = Equal.trans(Bool, False{}, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), True{},
        Equal.sym(Bool, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), False{}, hno),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok, GraphValidate.resolve_inputs(ins, seen, spent, omitted), GraphValidate.InputsOk{spent1}, hr))
      absurd_false_eq_true(P, hbad)
    case BeefWire.BumpAt{+idx}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in})
      +hr = graph_step_raw_bump_ok_track_pf(ver, ins, outs, lt, idx, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
      +hno = track_outpoints_rejects_prior_spent_pf(pre_in, txid, vout, sig, seq, post_in, spent, hncb, hmem)
      +hbad = Equal.trans(Bool, False{}, is_inputs_ok(GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent})), True{},
        Equal.sym(Bool, is_inputs_ok(GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent})), False{}, hno),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok, GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}), GraphValidate.InputsOk{spent1}, hr))
      absurd_false_eq_true(P, hbad)

def graph_step_raw_ok_dup_inputs_absurd(-P: Type, +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig1: +List<U32>, +seq1: U32, +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +seen1: +List<GraphValidate.SeenEntry>, +spent1: +List<+List<U32>>, +n_rec1: Nat, +n_anc1: Nat, +n_agr1: Nat, +unv1: Bool,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hok: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
      List.append(&2, TBytes.TxInBytes, pre_in,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
          List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
      outs, lt}, bi},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
    == GraphValidate.GraphStepOk{seen1, spent1, n_rec1, n_anc1, n_agr1, unv1} : GraphValidate.GraphStep}) -> P:
  match bi:
    case BeefWire.NoBump{}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
          List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})})
      +hr = graph_step_raw_nobump_ok_inputs_pf(ver, ins, outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
      +hno = resolve_inputs_rejects_dup_inputs_pf(pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, seen, spent, omitted)
      +hbad = Equal.trans(Bool, False{}, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), True{},
        Equal.sym(Bool, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), False{}, hno),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok, GraphValidate.resolve_inputs(ins, seen, spent, omitted), GraphValidate.InputsOk{spent1}, hr))
      absurd_false_eq_true(P, hbad)
    case BeefWire.BumpAt{+idx}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
          List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})})
      +hr = graph_step_raw_bump_ok_track_pf(ver, ins, outs, lt, idx, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        seen1, spent1, n_rec1, n_anc1, n_agr1, unv1, hok)
      +hno = track_outpoints_rejects_dup_non_coinbase_pf(pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, spent, hncb)
      +hbad = Equal.trans(Bool, False{}, is_inputs_ok(GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent})), True{},
        Equal.sym(Bool, is_inputs_ok(GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent})), False{}, hno),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok, GraphValidate.track_outpoints(ins, GraphValidate.InputsOk{spent}), GraphValidate.InputsOk{spent1}, hr))
      absurd_false_eq_true(P, hbad)

# ------------------------------------------------------------------------------
# 14. Multi-record GraphValidate.graph.go prefix induction
# ------------------------------------------------------------------------------

def graph_go_fail_all(+rest: +List<BeefWire.BeefV2Record>, +error: GraphValidate.GraphError,
  +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +strict: Bool) ->
  {GraphValidate.graph.go(rest, GraphValidate.GraphStepFail{error}, bumps, view, known, omitted, strict)
    == Fail{error} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}:
  match rest:
    case Nil{}: {==}
    case Con{_, _}: {==}

def graph_ok_status(r: Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>) -> GraphValidate.GraphStatus:
  match r:
    case Done{GraphValidate.GraphOk{_, _, _, st}}: st
    case Fail{_}: GraphValidate.GraphStructural{}

def graph_status_agr_nonzero_not_verified(+unv: Bool, +n_anc: Nat, +n_agr: Nat,
  hnz: {Nat.is_eq(n_agr, 0n) == False{} : Bool}) ->
  {is_graph_verified(GraphValidate.graph_status(unv, n_anc, n_agr)) == False{} : Bool}:
  match unv:
    case True{}: {==}
    case False{}:
      Equal.cong(Bool, Bool, b => is_graph_verified(GraphValidate.graph_status.agreement(n_anc, Bool.not(b))),
        Nat.is_eq(n_agr, 0n), False{}, hnz)

# Helper: extract GraphStepOk from graph.go(Con{h, t}, GraphStepOk{...}) == Done{ok}
def graph_go_step_ok_split(+st: GraphValidate.GraphStep, +h: BeefWire.BeefV2Record, +t: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  hst: {GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(Con{h, t}, GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_step_ok(st) == True{} : Bool}:
  match st:
    case GraphValidate.GraphStepOk{_, _, _, _, _, _}: {==}
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(t, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(t, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({False{} == True{} : Bool}, e, ok, h1)

# 14a. Once n_agr > 0, graph.go == Done{GraphOk{..., st}} implies is_graph_verified(st) == False{}
def graph_go_agr_nz_step(+st: GraphValidate.GraphStep, +h: BeefWire.BeefV2Record, +t: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  +hst: {GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hnz: {Nat.is_eq(n_agr, 0n) == False{} : Bool},
  hgo: {GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>},
  ih: {Nat.is_eq(graph_step_n_agr(st), 0n) == False{} : Bool} ->
    {GraphValidate.graph.go(t, GraphValidate.GraphStepOk{graph_step_seen(st), graph_step_spent(st), graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st)}, bumps, view, known, omitted, strict)
      == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>} ->
    {is_graph_verified(status) == False{} : Bool}) ->
  {is_graph_verified(status) == False{} : Bool}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(t, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{GraphValidate.GraphOk{nr, na, nag, status}},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(t, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({is_graph_verified(status) == False{} : Bool}, e, GraphValidate.GraphOk{nr, na, nag, status}, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(t, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          x => GraphValidate.graph.go(t, x, bumps, view, known, omitted, strict),
          GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1},
          GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
          Equal.sym(GraphValidate.GraphStep,
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, hst)),
        hgo)
      +hnz1 = graph_step_ok_agr_mono_pf(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hnz, hst)
      ih(hnz1, hgo1)

def graph_go_agr_nz_not_verified(+rest: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hnz: {Nat.is_eq(n_agr, 0n) == False{} : Bool},
  hgo: {GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  match rest:
    case Nil{}:
      +hst = Equal.cong(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>, GraphValidate.GraphStatus, graph_ok_status,
        Done{GraphValidate.mk_graph_ok(n_rec, n_anc, n_agr, unv)},
        Done{GraphValidate.GraphOk{nr, na, nag, status}}, hgo)
      Equal.trans(Bool,
        is_graph_verified(status),
        is_graph_verified(GraphValidate.graph_status(unv, n_anc, n_agr)),
        False{},
        Equal.cong(GraphValidate.GraphStatus, Bool, is_graph_verified, status, GraphValidate.graph_status(unv, n_anc, n_agr),
          Equal.sym(GraphValidate.GraphStatus, GraphValidate.graph_status(unv, n_anc, n_agr), status, hst)),
        graph_status_agr_nonzero_not_verified(unv, n_anc, n_agr, hnz))
    case Con{+h, +t}:
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_agr_nz_step(st, h, t, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        nr, na, nag, status, {==}, hnz, hgo,
        hnz1 => hgo1 => graph_go_agr_nz_not_verified(t, graph_step_seen(st), graph_step_spent(st), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, nr, na, nag, status, hnz1, hgo1))

# 14b. Once any_unverified == True{}, graph.go == Done{GraphOk{..., st}} implies st == GraphUntrustedAnchor{}
def graph_go_unv_true_step(+st: GraphValidate.GraphStep, +h: BeefWire.BeefV2Record, +t: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  +hst: {GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict), bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>},
  ih: {GraphValidate.graph.go(t, GraphValidate.GraphStepOk{graph_step_seen(st), graph_step_spent(st), graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), True{}}, bumps, view, known, omitted, strict)
      == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>} ->
    {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}) ->
  {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(t, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict), bumps, view, known, omitted, strict),
          Done{GraphValidate.GraphOk{nr, na, nag, status}},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(t, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}, e, GraphValidate.GraphOk{nr, na, nag, status}, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hu1 = graph_step_ok_unv_mono_pf(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(t, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, True{}}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(t, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.cong(Bool, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          b => GraphValidate.graph.go(t, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, b}, bumps, view, known, omitted, strict),
          True{}, u1, Equal.sym(Bool, u1, True{}, hu1)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(t, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(t, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict), bumps, view, known, omitted, strict),
          Done{GraphValidate.GraphOk{nr, na, nag, status}},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(t, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1},
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict),
              GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, hst)),
          hgo))
      ih(hgo1)

def graph_go_unv_true_status(+rest: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hgo: {GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, True{}}, bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}:
  match rest:
    case Nil{}:
      Equal.sym(GraphValidate.GraphStatus, GraphValidate.GraphUntrustedAnchor{}, status,
        Equal.cong(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>, GraphValidate.GraphStatus, graph_ok_status,
          Done{GraphValidate.mk_graph_ok(n_rec, n_anc, n_agr, True{})},
          Done{GraphValidate.GraphOk{nr, na, nag, status}}, hgo))
    case Con{+h, +t}:
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, True{}, strict)
      graph_go_unv_true_step(st, h, t, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, strict,
        nr, na, nag, status, {==}, hgo,
        hgo1 => graph_go_unv_true_status(t, graph_step_seen(st), graph_step_spent(st), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), strict, nr, na, nag, status, hgo1))

# 14c. Generic prefix-walk descent: prove ANY property P of the step at rec in pre ++ (rec <> post)
# Given: if graph.go(pre ++ (rec <> post), GraphStepOk{seen0, spent0, ...}) == Done{ok},
# we walk pre while tracking the EXACT seen = prefix_seen(pre, seen0) and spent = prefix_spent(pre, spent0)!

def graph_go_split_cons(+st: GraphValidate.GraphStep, +h: BeefWire.BeefV2Record, +rest: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hst: {GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(rest, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>},
  cont: {GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st)}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>} -> P) -> P:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(rest, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(rest, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(rest, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(rest, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(rest, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(rest, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(P, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hs1 = graph_step_ok_seen_exact_pf(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hsp1 = graph_step_ok_spent_exact_pf(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), r1, a1, g1, u1}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), r1, a1, g1, u1}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{s1, List.append(&2, +List<U32>, step_keys_rev(h), spent), r1, a1, g1, u1}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
          Equal.cong(+List<GraphValidate.SeenEntry>, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            s => GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{s, List.append(&2, +List<U32>, step_keys_rev(h), spent), r1, a1, g1, u1}, bumps, view, known, omitted, strict),
            Con{seen_entry_of(h), seen}, s1, Equal.sym(+List<GraphValidate.SeenEntry>, s1, Con{seen_entry_of(h), seen}, hs1)),
          Equal.cong(+List<+List<U32>>, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            sp => GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{s1, sp, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
            List.append(&2, +List<U32>, step_keys_rev(h), spent), sp1,
            Equal.sym(+List<+List<U32>>, sp1, List.append(&2, +List<U32>, step_keys_rev(h), spent), hsp1))),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(rest, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(rest, GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(rest, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1},
            GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, hst)),
          hgo))
      cont(hgo1)

# Helper for head of Con{rec, post}: exposes GraphStepOk{s1, sp1, r1, a1, g1, u1} for rec
def graph_go_head_unmined_witness_step(+st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {verify_resolution_witness(extract_resolution_witness(seen, omitted, ptxid), seen, omitted, ptxid, vout) == True{} : Bool}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(
        {verify_resolution_witness(extract_resolution_witness(seen, omitted, ptxid), seen, omitted, ptxid, vout) == True{} : Bool},
        e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hr = graph_step_raw_nobump_ok_inputs_pf(ver,
        List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}),
        outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      resolve_inputs_all_witnessed_pf(pre_in, ptxid, vout, sig, seq, post_in, seen, spent, omitted, sp1, hr)

def graph_go_unmined_prefix_witness(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {verify_resolution_witness(extract_resolution_witness(prefix_seen(pre, seen), omitted, ptxid), prefix_seen(pre, seen), omitted, ptxid, vout) == True{} : Bool}:
  match pre:
    case Nil{}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      graph_go_head_unmined_witness_step(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, {==}, hgo)
    case Con{+h, +t}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok,
        {verify_resolution_witness(extract_resolution_witness(prefix_seen(t, Con{seen_entry_of(h), seen}), omitted, ptxid), prefix_seen(t, Con{seen_entry_of(h), seen}), omitted, ptxid, vout) == True{} : Bool},
        {==}, hgo,
        hgo1 => graph_go_unmined_prefix_witness(t, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, hgo1))

# Prefix helper: GraphValidate.graph_verify.mode on non-empty pre ++ (rec <> post) equals graph.go from initial GraphStepOk
def graph_verify_mode_eq_go(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>, +rec: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool) ->
  {GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})}, view, known, strict)
    == GraphValidate.graph.go(List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post}),
      GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}},
      bumps, view, known, GraphValidate.omitted_known(List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post}), known), strict)
    : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}:
  match pre:
    case Nil{}: {==}
    case Con{_, _}: {==}

# 15.1 THEOREM G1: Accepted-Prefix Dependency Safety for graph_verify.mode
def graph_verify_unmined_prefix_witness_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool, +ok: GraphValidate.GraphOk,
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post})},
    view, known, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {verify_resolution_witness(
    extract_resolution_witness(prefix_seen(pre, Nil{}),
      GraphValidate.omitted_known(List.append(&2, BeefWire.BeefV2Record, pre,
        Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post}), known),
      ptxid),
    prefix_seen(pre, Nil{}),
    GraphValidate.omitted_known(List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post}), known),
    ptxid, vout) == True{} : Bool}:
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{ok},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_unmined_prefix_witness(pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
    Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known), 0n, 0n, 0n, False{}, strict, ok, hgo)

# 15.2 Duplicate TXID rejection & no-self / no-forward edge theorems

def graph_go_head_dup_txid_absurd(+st: GraphValidate.GraphStep, +rec: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hst: {GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hmem: {GraphValidate.seen_contains(seen, GraphValidate.included_id(rec)) == True{} : Bool},
  hgo: {GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(P, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hnot = graph_step_ok_not_dup_pf(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hbad = Equal.trans(Bool, False{}, GraphValidate.seen_contains(seen, GraphValidate.included_id(rec)), True{},
        Equal.sym(Bool, GraphValidate.seen_contains(seen, GraphValidate.included_id(rec)), False{}, hnot), hmem)
      absurd_false_eq_true(P, hbad)

def graph_go_rejects_prior_seen_txid(+pre: +List<BeefWire.BeefV2Record>, +rec: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  hmem: {GraphValidate.seen_contains(seen, GraphValidate.included_id(rec)) == True{} : Bool},
  hgo: {GraphValidate.graph.go(List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      graph_go_head_dup_txid_absurd(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        rec, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hmem, hgo)
    case Con{+h, +t}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_prior_seen_txid(t, rec, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P,
          seen_contains_cons_mono(seen_entry_of(h), seen, GraphValidate.included_id(rec), hmem), hgo1))

def graph_go_rejects_dup_txid_pair(+pre: +List<BeefWire.BeefV2Record>, +r1: BeefWire.BeefV2Record, +mid: +List<BeefWire.BeefV2Record>,
  +r2: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  heq: {GraphValidate.included_id(r1) == GraphValidate.included_id(r2) : +List<U32>},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre, Con{r1, List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})
      +st = GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      +hmem1 = Equal.trans(Bool,
        GraphValidate.seen_contains(Con{seen_entry_of(r1), seen}, GraphValidate.included_id(r2)),
        GraphValidate.seen_contains(Con{seen_entry_of(r1), seen}, GraphValidate.seen_entry_id(seen_entry_of(r1))),
        True{},
        Equal.cong(+List<U32>, Bool, id => GraphValidate.seen_contains(Con{seen_entry_of(r1), seen}, id),
          GraphValidate.included_id(r2), GraphValidate.seen_entry_id(seen_entry_of(r1)),
          Equal.trans(+List<U32>, GraphValidate.included_id(r2), GraphValidate.included_id(r1), GraphValidate.seen_entry_id(seen_entry_of(r1)),
            Equal.sym(+List<U32>, GraphValidate.included_id(r1), GraphValidate.included_id(r2), heq),
            Equal.sym(+List<U32>, GraphValidate.seen_entry_id(seen_entry_of(r1)), GraphValidate.included_id(r1), seen_entry_of_id_pf(r1)))),
        seen_contains_head_pf(seen_entry_of(r1), seen))
      graph_go_split_cons(st, r1, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_prior_seen_txid(mid, r2, post,
          Con{seen_entry_of(r1), seen}, List.append(&2, +List<U32>, step_keys_rev(r1), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P, hmem1, hgo1))
    case Con{+h, +t}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{r1, List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_dup_txid_pair(t, r1, mid, r2, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P, heq, hgo1))

def unwrap_graph_ok(r: Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>) -> GraphValidate.GraphOk:
  match r:
    case Done{ok}: ok
    case Fail{_}: GraphValidate.GraphOk{0n, 0n, 0n, GraphValidate.GraphStructural{}}

def graph_result_false_step(res: Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
  -r: Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
  hr: {r == res : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>},
  hdone: {r == Done{unwrap_graph_ok(res)} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>} -> {is_graph_done(r) == False{} : Bool}) ->
  {is_graph_done(r) == False{} : Bool}:
  match res:
    case Fail{e}:
      Equal.cong(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>, Bool, is_graph_done, r, Fail{e}, hr)
    case Done{_}:
      hdone(hr)

# 15.2 THEOREM G2: Duplicate TXID exclusion in graph_verify.mode
def graph_verify_rejects_dup_txid_pf(+bumps: +List<BumpWire.Bump>,
  +pre: +List<BeefWire.BeefV2Record>, +r1: BeefWire.BeefV2Record, +mid: +List<BeefWire.BeefV2Record>,
  +r2: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  heq: {GraphValidate.included_id(r1) == GraphValidate.included_id(r2) : +List<U32>}) ->
  {is_graph_done(GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre, Con{r1, List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})})},
    view, known, strict)) == False{} : Bool}:
  +rest1 : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{r1, rest1})
  graph_result_false_step(
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict), {==},
    hacc =>
      +ok0 = unwrap_graph_ok(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict))
      +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
        GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
        Done{ok0},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
          GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
          graph_verify_mode_eq_go(bumps, pre, r1, rest1, view, known, strict)),
        hacc)
      graph_go_rejects_dup_txid_pair(pre, r1, mid, r2, post, Nil{}, Nil{}, bumps, view, known,
        GraphValidate.omitted_known(txs, known), 0n, 0n, 0n, False{}, strict, ok0,
        {is_graph_done(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict)) == False{} : Bool}, heq, hgo))

# 15.3 Helper: resolve_inputs rejects any absent input (neither in seen nor in known)
def resolve_inputs_absent_cons_step(+r: GraphValidate.InputsOut, +h_txid: +List<U32>, +h_vout: U32,
  +rest: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  hr: {GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout) == r : GraphValidate.InputsOut},
  ih: {is_inputs_ok(GraphValidate.resolve_inputs(rest, seen, inputs_ok_spent(r), known)) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))) == False{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))),
        is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsFail{e}, hr),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(rest, seen, known, e)))
    case GraphValidate.InputsOk{+s1}:
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout))),
        is_inputs_ok(GraphValidate.resolve_inputs(rest, seen, s1, known)),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(rest, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsOk{s1}, hr),
        ih)

def resolve_inputs_rejects_absent_pf(+pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  hmiss: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hnot: {GraphValidate.known_contains(ptxid, known) == False{} : Bool}) ->
  {is_inputs_ok(GraphValidate.resolve_inputs(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}),
    seen, spent, known)) == False{} : Bool}:
  match pre_in:
    case Nil{}:
      +hf = inputs_resolve_absent_missing_dep_pf(seen, known, spent, ptxid, vout, hmiss, hnot)
      Equal.trans(Bool,
        is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout))),
        is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{GraphValidate.MissingDependency{}})),
        False{},
        Equal.cong(GraphValidate.InputsOut, Bool,
          st => is_inputs_ok(GraphValidate.inputs_go(post_in, seen, known, st)),
          GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
          GraphValidate.InputsFail{GraphValidate.MissingDependency{}}, hf),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok,
          GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{GraphValidate.MissingDependency{}}),
          GraphValidate.InputsFail{GraphValidate.MissingDependency{}},
          inputs_go_fail_all(post_in, seen, known, GraphValidate.MissingDependency{})))
    case Con{TBytes.TxInBytes{Prevout.Outpoint{+h_txid, +h_vout}, _, _}, +t_pre}:
      +rest : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, t_pre, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      resolve_inputs_absent_cons_step(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
        h_txid, h_vout, rest, seen, spent, known, {==},
        resolve_inputs_rejects_absent_pf(t_pre, ptxid, vout, sig, seq, post_in, seen,
          inputs_ok_spent(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)), known, hmiss, hnot))

# 15.3 THEOREM G3: No self-edge in graph_verify.mode
def graph_go_head_self_edge_absurd(+st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hself: {ptxid == Hash.hash256(TBytes.serialize(TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt})) : +List<U32>},
  +hno_om: {GraphValidate.known_contains(ptxid, omitted) == False{} : Bool},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(P, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{ver, ins, outs, lt}
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.NoBump{}}
      +hnot_txid = graph_step_ok_not_dup_pf(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hnot_p = Equal.trans(Bool,
        GraphValidate.seen_contains(seen, ptxid),
        GraphValidate.seen_contains(seen, Hash.hash256(TBytes.serialize(tx))),
        False{},
        Equal.cong(+List<U32>, Bool, id => GraphValidate.seen_contains(seen, id), ptxid, Hash.hash256(TBytes.serialize(tx)), hself),
        hnot_txid)
      +hmiss = seen_contains_false_implies_find_missing(seen, ptxid, hnot_p)
      +hr = graph_step_raw_nobump_ok_inputs_pf(ver, ins, outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hno = resolve_inputs_rejects_absent_pf(pre_in, ptxid, vout, sig, seq, post_in, seen, spent, omitted, hmiss, hno_om)
      +hbad = Equal.trans(Bool, False{}, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), True{},
        Equal.sym(Bool, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), False{}, hno),
        Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok, GraphValidate.resolve_inputs(ins, seen, spent, omitted), GraphValidate.InputsOk{sp1}, hr))
      absurd_false_eq_true(P, hbad)

def graph_go_rejects_self_edge(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  hself: {ptxid == Hash.hash256(TBytes.serialize(TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt})) : +List<U32>},
  hno_om: {GraphValidate.known_contains(ptxid, omitted) == False{} : Bool},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      graph_go_head_self_edge_absurd(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        ok, P, {==}, hself, hno_om, hgo)
    case Con{+h, +t}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_self_edge(t, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P, hself, hno_om, hgo1))

def graph_verify_rejects_self_edge_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +hself: {ptxid == Hash.hash256(TBytes.serialize(TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt})) : +List<U32>}) ->
  {is_graph_done(GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post})},
    view, known, strict)) == False{} : Bool}:
  +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.NoBump{}}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +om = GraphValidate.omitted_known(txs, known)
  +hno_om = Equal.trans(Bool,
    GraphValidate.known_contains(ptxid, om),
    GraphValidate.known_contains(GraphValidate.included_id(rec), om),
    False{},
    Equal.cong(+List<U32>, Bool, id => GraphValidate.known_contains(id, om), ptxid, Hash.hash256(TBytes.serialize(tx)), hself),
    omitted_known_excludes_included_pf(pre, rec, post, known))
  graph_result_false_step(
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict), {==},
    hacc =>
      +ok0 = unwrap_graph_ok(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict))
      +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, om, strict),
        GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
        Done{ok0},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
          GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, om, strict),
          graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
        hacc)
      graph_go_rejects_self_edge(pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
        Nil{}, Nil{}, bumps, view, known, om, 0n, 0n, 0n, False{}, strict, ok0,
        {is_graph_done(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict)) == False{} : Bool}, hself, hno_om, hgo))

# 15.4 THEOREM G4: No forward edge in graph_verify.mode
def beef_list_append_assoc(+a: +List<BeefWire.BeefV2Record>, +b: +List<BeefWire.BeefV2Record>, +c: +List<BeefWire.BeefV2Record>) ->
  {List.append(&2, BeefWire.BeefV2Record, List.append(&2, BeefWire.BeefV2Record, a, b), c)
    == List.append(&2, BeefWire.BeefV2Record, a, List.append(&2, BeefWire.BeefV2Record, b, c)) : +List<BeefWire.BeefV2Record>}:
  match a:
    case Nil{}: {==}
    case Con{h, t}:
      Equal.cong(+List<BeefWire.BeefV2Record>, +List<BeefWire.BeefV2Record>, xs => Con{h, xs},
        List.append(&2, BeefWire.BeefV2Record, List.append(&2, BeefWire.BeefV2Record, t, b), c),
        List.append(&2, BeefWire.BeefV2Record, t, List.append(&2, BeefWire.BeefV2Record, b, c)),
        beef_list_append_assoc(t, b, c))

def graph_go_head_fwd_split(+in_seen: Bool, +st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +mid: +List<BeefWire.BeefV2Record>, +rj: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hin: {GraphValidate.seen_contains(seen, ptxid) == in_seen : Bool},
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hfwd: {ptxid == GraphValidate.included_id(rj) : +List<U32>},
  +hno_om: {GraphValidate.known_contains(ptxid, omitted) == False{} : Bool},
  hgo: {GraphValidate.graph.go(List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post}),
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match in_seen:
    case False{}:
      match st:
        case GraphValidate.GraphStepFail{+e}:
          +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
          +ri : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}}
          +tail_recs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post})
          +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            Fail{e},
            GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
            Done{ok},
            Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
              GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
              Fail{e}, graph_go_fail_all(tail_recs, e, bumps, view, known, omitted, strict)),
            Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
              GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
              GraphValidate.graph.go(tail_recs, GraphValidate.graph_step_of(ri, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
              Done{ok},
              Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
                x => GraphValidate.graph.go(tail_recs, x, bumps, view, known, omitted, strict),
                GraphValidate.GraphStepFail{e},
                GraphValidate.graph_step_of(ri, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
                Equal.sym(GraphValidate.GraphStep,
                  GraphValidate.graph_step_of(ri, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
                  GraphValidate.GraphStepFail{e}, hst)),
              hgo))
          graph_done_fail_absurd(P, e, ok, h1)
        case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
          +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
          +hmiss = seen_contains_false_implies_find_missing(seen, ptxid, hin)
          +hr = graph_step_raw_nobump_ok_inputs_pf(ver, ins, outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
            s1, sp1, r1, a1, g1, u1, hst)
          +hno = resolve_inputs_rejects_absent_pf(pre_in, ptxid, vout, sig, seq, post_in, seen, spent, omitted, hmiss, hno_om)
          +hbad = Equal.trans(Bool, False{}, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), True{},
            Equal.sym(Bool, is_inputs_ok(GraphValidate.resolve_inputs(ins, seen, spent, omitted)), False{}, hno),
            Equal.cong(GraphValidate.InputsOut, Bool, is_inputs_ok, GraphValidate.resolve_inputs(ins, seen, spent, omitted), GraphValidate.InputsOk{sp1}, hr))
          absurd_false_eq_true(P, hbad)
    case True{}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      +ri : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}}
      +tail_recs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post})
      +hmem_rj = Equal.trans(Bool,
        GraphValidate.seen_contains(seen, GraphValidate.included_id(rj)),
        GraphValidate.seen_contains(seen, ptxid),
        True{},
        Equal.cong(+List<U32>, Bool, id => GraphValidate.seen_contains(seen, id),
          GraphValidate.included_id(rj), ptxid, Equal.sym(+List<U32>, ptxid, GraphValidate.included_id(rj), hfwd)),
        hin)
      graph_go_split_cons(st, ri, tail_recs, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, hst, hgo,
        hgo1 => graph_go_rejects_prior_seen_txid(mid, rj, post,
          Con{seen_entry_of(ri), seen}, List.append(&2, +List<U32>, step_keys_rev(ri), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P,
          seen_contains_cons_mono(seen_entry_of(ri), seen, GraphValidate.included_id(rj), hmem_rj), hgo1))

def graph_go_rejects_fwd_edge(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +mid: +List<BeefWire.BeefV2Record>, +rj: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  hfwd: {ptxid == GraphValidate.included_id(rj) : +List<U32>},
  hno_om: {GraphValidate.known_contains(ptxid, omitted) == False{} : Bool},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
        List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post})}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      +ri : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      graph_go_head_fwd_split(GraphValidate.seen_contains(seen, ptxid),
        GraphValidate.graph_step_of(ri, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, mid, rj, post,
        seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, {==}, hfwd, hno_om, hgo)
    case Con{+h, +t}:
      +ri : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{ri, List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post})})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_fwd_edge(t, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, mid, rj, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P, hfwd, hno_om, hgo1))

def graph_verify_rejects_forward_edge_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +mid: +List<BeefWire.BeefV2Record>, +rj: BeefWire.BeefV2Record, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +hfwd: {ptxid == GraphValidate.included_id(rj) : +List<U32>}) ->
  {is_graph_done(GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
        List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post})})},
    view, known, strict)) == False{} : Bool}:
  +ri : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
  +rest1 : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{rj, post})
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{ri, rest1})
  +txs_alt : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, List.append(&2, BeefWire.BeefV2Record, pre, Con{ri, mid}), Con{rj, post})
  +hassoc = beef_list_append_assoc(pre, Con{ri, mid}, Con{rj, post})
  +om = GraphValidate.omitted_known(txs, known)
  +hno_om = Equal.trans(Bool,
    GraphValidate.known_contains(ptxid, om),
    GraphValidate.known_contains(GraphValidate.included_id(rj), GraphValidate.omitted_known(txs_alt, known)),
    False{},
    Equal.trans(Bool,
      GraphValidate.known_contains(ptxid, om),
      GraphValidate.known_contains(GraphValidate.included_id(rj), om),
      GraphValidate.known_contains(GraphValidate.included_id(rj), GraphValidate.omitted_known(txs_alt, known)),
      Equal.cong(+List<U32>, Bool, id => GraphValidate.known_contains(id, om), ptxid, GraphValidate.included_id(rj), hfwd),
      Equal.cong(+List<BeefWire.BeefV2Record>, Bool, xs => GraphValidate.known_contains(GraphValidate.included_id(rj), GraphValidate.omitted_known(xs, known)),
        txs, txs_alt, Equal.sym(+List<BeefWire.BeefV2Record>, txs_alt, txs, hassoc))),
    omitted_known_excludes_included_pf(List.append(&2, BeefWire.BeefV2Record, pre, Con{ri, mid}), rj, post, known))
  graph_result_false_step(
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict), {==},
    hacc =>
      +ok0 = unwrap_graph_ok(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict))
      +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, om, strict),
        GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
        Done{ok0},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
          GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, om, strict),
          graph_verify_mode_eq_go(bumps, pre, ri, rest1, view, known, strict)),
        hacc)
      graph_go_rejects_fwd_edge(pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, mid, rj, post,
        Nil{}, Nil{}, bumps, view, known, om, 0n, 0n, 0n, False{}, strict, ok0,
        {is_graph_done(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict)) == False{} : Bool}, hfwd, hno_om, hgo))

# 15.5 THEOREMS G5a & G5b: Cross-record and intra-record duplicate outpoint exclusion in graph_verify.mode

def graph_go_head_prior_spent_absurd(+st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  +hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(P, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      graph_step_raw_ok_prior_spent_absurd(P, ver, pre_in, txid, vout, sig, seq, post_in, outs, lt, bi,
        seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hncb, hmem, hst)

def graph_go_rejects_prior_spent(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hmem: {GraphValidate.list_contains(GraphValidate.spend_key(txid, vout), spent) == True{} : Bool},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi}
      graph_go_head_prior_spent_absurd(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, txid, vout, sig, seq, post_in, outs, lt, bi, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        ok, P, {==}, hncb, hmem, hgo)
    case Con{+h, +t}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig, seq}, post_in}), outs, lt}, bi}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_prior_spent(t, ver, pre_in, txid, vout, sig, seq, post_in, outs, lt, bi, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P,
          hncb, list_contains_append_mono(step_keys_rev(h), spent, GraphValidate.spend_key(txid, vout), hmem), hgo1))

def graph_go_head_cross_dup_absurd(+st: GraphValidate.GraphStep,
  +ver1: U32, +pre1: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32, +sig1: +List<U32>, +seq1: U32, +post1: +List<TBytes.TxInBytes>,
  +outs1: +List<TBytes.TxOutBytes>, +lt1: U32, +bi1: BeefWire.BumpIndex,
  +mid: +List<BeefWire.BeefV2Record>,
  +ver2: U32, +pre2: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post2: +List<TBytes.TxInBytes>,
  +outs2: +List<TBytes.TxOutBytes>, +lt2: U32, +bi2: BeefWire.BumpIndex,
  +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, mid,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}, post}),
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +r1 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1}
      +r2 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}
      +tail_recs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(tail_recs, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(tail_recs, GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(tail_recs, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(P, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +nr1, +na1, +ng1, +u1}:
      +r1 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1}
      +r2 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}
      +tail_recs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})
      +hmem = graph_step_raw_ok_records_input_pf(ver1, pre1, txid, vout, sig1, seq1, post1, outs1, lt1, bi1,
        seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, nr1, na1, ng1, u1, hncb, hst)
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(tail_recs, GraphValidate.GraphStepOk{s1, sp1, nr1, na1, ng1, u1}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(tail_recs, GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
        Done{ok},
        Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          x => GraphValidate.graph.go(tail_recs, x, bumps, view, known, omitted, strict),
          GraphValidate.GraphStepOk{s1, sp1, nr1, na1, ng1, u1},
          GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
          Equal.sym(GraphValidate.GraphStep,
            GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            GraphValidate.GraphStepOk{s1, sp1, nr1, na1, ng1, u1}, hst)),
        hgo)
      graph_go_rejects_prior_spent(mid, ver2, pre2, txid, vout, sig2, seq2, post2, outs2, lt2, bi2, post,
        s1, sp1, bumps, view, known, omitted, nr1, na1, ng1, u1, strict, ok, P, hncb, hmem, hgo1)

def graph_go_rejects_cross_dup(+pre: +List<BeefWire.BeefV2Record>,
  +ver1: U32, +pre1: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32, +sig1: +List<U32>, +seq1: U32, +post1: +List<TBytes.TxInBytes>,
  +outs1: +List<TBytes.TxOutBytes>, +lt1: U32, +bi1: BeefWire.BumpIndex,
  +mid: +List<BeefWire.BeefV2Record>,
  +ver2: U32, +pre2: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post2: +List<TBytes.TxInBytes>,
  +outs2: +List<TBytes.TxOutBytes>, +lt2: U32, +bi2: BeefWire.BumpIndex,
  +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1},
        List.append(&2, BeefWire.BeefV2Record, mid,
          Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}, post})}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      +r1 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1}
      graph_go_head_cross_dup_absurd(
        GraphValidate.graph_step_of(r1, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver1, pre1, txid, vout, sig1, seq1, post1, outs1, lt1, bi1, mid, ver2, pre2, sig2, seq2, post2, outs2, lt2, bi2, post,
        seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hncb, hgo)
    case Con{+h, +t}:
      +r1 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1}
      +r2 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{r1, List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_cross_dup(t, ver1, pre1, txid, vout, sig1, seq1, post1, outs1, lt1, bi1,
          mid, ver2, pre2, sig2, seq2, post2, outs2, lt2, bi2, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P, hncb, hgo1))

def graph_verify_rejects_dup_outpoint_cross_record_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver1: U32, +pre1: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32, +sig1: +List<U32>, +seq1: U32, +post1: +List<TBytes.TxInBytes>,
  +outs1: +List<TBytes.TxOutBytes>, +lt1: U32, +bi1: BeefWire.BumpIndex,
  +mid: +List<BeefWire.BeefV2Record>,
  +ver2: U32, +pre2: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post2: +List<TBytes.TxInBytes>,
  +outs2: +List<TBytes.TxOutBytes>, +lt2: U32, +bi2: BeefWire.BumpIndex,
  +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool}) ->
  {is_graph_done(GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1},
        List.append(&2, BeefWire.BeefV2Record, mid,
          Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}, post})})},
    view, known, strict)) == False{} : Bool}:
  +r1 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver1, List.append(&2, TBytes.TxInBytes, pre1, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1}, post1}), outs1, lt1}, bi1}
  +r2 : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver2, List.append(&2, TBytes.TxInBytes, pre2, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post2}), outs2, lt2}, bi2}
  +rest1 : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, mid, Con{r2, post})
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{r1, rest1})
  graph_result_false_step(
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict), {==},
    hacc =>
      +ok0 = unwrap_graph_ok(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict))
      +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
        GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
        Done{ok0},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
          GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
          graph_verify_mode_eq_go(bumps, pre, r1, rest1, view, known, strict)),
        hacc)
      graph_go_rejects_cross_dup(pre, ver1, pre1, txid, vout, sig1, seq1, post1, outs1, lt1, bi1,
        mid, ver2, pre2, sig2, seq2, post2, outs2, lt2, bi2, post,
        Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known), 0n, 0n, 0n, False{}, strict, ok0,
        {is_graph_done(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict)) == False{} : Bool}, hncb, hgo))

def graph_go_head_same_dup_absurd(+st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig1: +List<U32>, +seq1: U32, +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
      List.append(&2, TBytes.TxInBytes, pre_in,
        Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
          List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
      outs, lt}, bi},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
        List.append(&2, TBytes.TxInBytes, pre_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
            List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
        outs, lt}, bi},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
        List.append(&2, TBytes.TxInBytes, pre_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
            List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
        outs, lt}, bi}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd(P, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      graph_step_raw_ok_dup_inputs_absurd(P, ver, pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, outs, lt, bi,
        seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hncb, hst)

def graph_go_rejects_same_dup(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig1: +List<U32>, +seq1: U32, +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk, -P: Type,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
        List.append(&2, TBytes.TxInBytes, pre_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
            List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
        outs, lt}, bi}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) -> P:
  match pre:
    case Nil{}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
        List.append(&2, TBytes.TxInBytes, pre_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
            List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
        outs, lt}, bi}
      graph_go_head_same_dup_absurd(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, outs, lt, bi, post,
        seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hncb, hgo)
    case Con{+h, +t}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
        List.append(&2, TBytes.TxInBytes, pre_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
            List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
        outs, lt}, bi}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, P, {==}, hgo,
        hgo1 => graph_go_rejects_same_dup(t, ver, pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, outs, lt, bi, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, P, hncb, hgo1))

def graph_verify_rejects_dup_outpoint_same_record_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +txid: +List<U32>, +vout: U32,
  +sig1: +List<U32>, +seq1: U32, +mid_in: +List<TBytes.TxInBytes>, +sig2: +List<U32>, +seq2: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +bi: BeefWire.BumpIndex, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +hncb: {TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout}) == False{} : Bool}) ->
  {is_graph_done(GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
        List.append(&2, TBytes.TxInBytes, pre_in,
          Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
            List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
        outs, lt}, bi}, post})},
    view, known, strict)) == False{} : Bool}:
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver,
    List.append(&2, TBytes.TxInBytes, pre_in,
      Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig1, seq1},
        List.append(&2, TBytes.TxInBytes, mid_in, Con{TBytes.TxInBytes{Prevout.Outpoint{txid, vout}, sig2, seq2}, post_in})}),
    outs, lt}, bi}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  graph_result_false_step(
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict), {==},
    hacc =>
      +ok0 = unwrap_graph_ok(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict))
      +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
        GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
        Done{ok0},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
          GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
          graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
        hacc)
      graph_go_rejects_same_dup(pre, ver, pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, outs, lt, bi, post,
        Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known), 0n, 0n, 0n, False{}, strict, ok0,
        {is_graph_done(GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict)) == False{} : Bool}, hncb, hgo))

# 15.6 THEOREMS G6a & G6b: Conditional BUMP/SPV anchor witness & UntrustedAnchor status preservation

def graph_go_head_anchor_witness_step(+st: GraphValidate.GraphStep,
  +tx: TBytes.TransactionBytes, +idx: Nat, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  +hst: {GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {verify_bump_anchor_witness(bumps, idx, Hash.hash256(TBytes.serialize(tx)), view, strict) == True{} : Bool}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({verify_bump_anchor_witness(bumps, idx, Hash.hash256(TBytes.serialize(tx)), view, strict) == True{} : Bool}, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hb = graph_step_raw_bump_ok_anchor_pf(tx, idx, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      graph_bump_mode_ok_witness_pf(idx, Hash.hash256(TBytes.serialize(tx)), bumps, view, n_anc, unv, strict, a1, u1, hb)

def graph_go_bumped_anchor_witness(+pre: +List<BeefWire.BeefV2Record>,
  +tx: TBytes.TransactionBytes, +idx: Nat, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {verify_bump_anchor_witness(bumps, idx, Hash.hash256(TBytes.serialize(tx)), view, strict) == True{} : Bool}:
  match pre:
    case Nil{}:
      graph_go_head_anchor_witness_step(
        GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        tx, idx, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, {==}, hgo)
    case Con{+h, +t}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok,
        {verify_bump_anchor_witness(bumps, idx, Hash.hash256(TBytes.serialize(tx)), view, strict) == True{} : Bool},
        {==}, hgo,
        hgo1 => graph_go_bumped_anchor_witness(t, tx, idx, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, hgo1))

def graph_verify_bumped_anchor_witness_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +tx: TBytes.TransactionBytes, +idx: Nat, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool, +ok: GraphValidate.GraphOk,
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, post})},
    view, known, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {verify_bump_anchor_witness(bumps, idx, Hash.hash256(TBytes.serialize(tx)), view, strict) == True{} : Bool}:
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{ok},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_bumped_anchor_witness(pre, tx, idx, post, Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known),
    0n, 0n, 0n, False{}, strict, ok, hgo)

def graph_go_head_untrusted_status_step(+st: GraphValidate.GraphStep,
  +tx: TBytes.TransactionBytes, +idx: Nat, +bump: BumpWire.Bump, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  +hst: {GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hbat: {GraphValidate.bumps_at(bumps, idx) == Some{bump} : Maybe<BumpWire.Bump>},
  +huntr: {GraphValidate.spv_for_bump(bump, view, strict) == Done{Spv.UntrustedAnchor{}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{GraphValidate.GraphOk{nr, na, nag, status}},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}, e, GraphValidate.GraphOk{nr, na, nag, status}, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}
      +hb = graph_step_raw_bump_ok_anchor_pf(tx, idx, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hu1 = graph_bump_mode_untrusted_sets_unv(idx, bump, Hash.hash256(TBytes.serialize(tx)), bumps, view, n_anc, unv, strict, a1, u1, hbat, huntr, hb)
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(post, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, True{}}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, True{}}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Equal.cong(Bool, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            b => GraphValidate.graph.go(post, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, b}, bumps, view, known, omitted, strict),
            True{}, u1, Equal.sym(Bool, u1, True{}, hu1)),
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, hst))),
        hgo)
      graph_go_unv_true_status(post, s1, sp1, bumps, view, known, omitted, r1, a1, g1, strict, nr, na, nag, status, hgo1)

def graph_go_untrusted_status(+pre: +List<BeefWire.BeefV2Record>,
  +tx: TBytes.TransactionBytes, +idx: Nat, +bump: BumpWire.Bump, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hbat: {GraphValidate.bumps_at(bumps, idx) == Some{bump} : Maybe<BumpWire.Bump>},
  huntr: {GraphValidate.spv_for_bump(bump, view, strict) == Done{Spv.UntrustedAnchor{}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}:
  match pre:
    case Nil{}:
      graph_go_head_untrusted_status_step(
        GraphValidate.graph_step_of(BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        tx, idx, bump, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        nr, na, nag, status, {==}, hbat, huntr, hgo)
    case Con{+h, +t}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        GraphValidate.GraphOk{nr, na, nag, status},
        {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus},
        {==}, hgo,
        hgo1 => graph_go_untrusted_status(t, tx, idx, bump, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict,
          nr, na, nag, status, hbat, huntr, hgo1))

def graph_verify_untrusted_anchor_status_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +tx: TBytes.TransactionBytes, +idx: Nat, +bump: BumpWire.Bump, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hbat: {GraphValidate.bumps_at(bumps, idx) == Some{bump} : Maybe<BumpWire.Bump>},
  huntr: {GraphValidate.spv_for_bump(bump, view, strict) == Done{Spv.UntrustedAnchor{}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}, post})},
    view, known, strict) == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {status == GraphValidate.GraphUntrustedAnchor{} : GraphValidate.GraphStatus}:
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.BumpAt{idx}}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{GraphValidate.GraphOk{nr, na, nag, status}},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_untrusted_status(pre, tx, idx, bump, post, Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known),
    0n, 0n, 0n, False{}, strict, nr, na, nag, status, hbat, huntr, hgo)

# 15.7 THEOREMS G7a, G7b, G7c: Explicit txid-only & omitted-input agreement preservation

def graph_go_head_txid_only_known_step(+st: GraphValidate.GraphStep,
  +txid: +List<U32>, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  +hst: {GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      graph_txid_only2_ok_known(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, GraphValidate.seen_contains(seen, txid),
        s1, sp1, r1, a1, g1, u1, hst)

def graph_go_txid_only_known(+pre: +List<BeefWire.BeefV2Record>, +txid: +List<U32>, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +ok: GraphValidate.GraphOk,
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.TxidOnlyV2{txid}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}:
  match pre:
    case Nil{}:
      graph_go_head_txid_only_known_step(
        GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        txid, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok, {==}, hgo)
    case Con{+h, +t}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{BeefWire.TxidOnlyV2{txid}, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok,
        {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>},
        {==}, hgo,
        hgo1 => graph_go_txid_only_known(t, txid, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, ok, hgo1))

def graph_verify_txid_only_known_witness_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +txid: +List<U32>, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool, +ok: GraphValidate.GraphOk,
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.TxidOnlyV2{txid}, post})},
    view, known, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {reconstruct_bytes(txid, split_bytes_at(txid, known)) == known : +List<+List<U32>>}:
  +rec : BeefWire.BeefV2Record = BeefWire.TxidOnlyV2{txid}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{ok},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_txid_only_known(pre, txid, post, Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known),
    0n, 0n, 0n, False{}, strict, ok, hgo)

def graph_go_head_txid_only_not_ver_step(+st: GraphValidate.GraphStep,
  +txid: +List<U32>, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  +hst: {GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{GraphValidate.GraphOk{nr, na, nag, status}},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({is_graph_verified(status) == False{} : Bool}, e, GraphValidate.GraphOk{nr, na, nag, status}, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +hnz = graph_txid_only2_ok_agr_nz(txid, seen, spent, known, n_rec, n_anc, n_agr, unv, GraphValidate.seen_contains(seen, txid),
        s1, sp1, r1, a1, g1, u1, hst)
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(post, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(post, GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
          GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1},
          GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
          Equal.sym(GraphValidate.GraphStep,
            GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, hst)),
        hgo)
      graph_go_agr_nz_not_verified(post, s1, sp1, bumps, view, known, omitted, r1, a1, g1, u1, strict, nr, na, nag, status, hnz, hgo1)

def graph_go_txid_only_not_ver(+pre: +List<BeefWire.BeefV2Record>, +txid: +List<U32>, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.TxidOnlyV2{txid}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  match pre:
    case Nil{}:
      graph_go_head_txid_only_not_ver_step(
        GraphValidate.graph_step_of(BeefWire.TxidOnlyV2{txid}, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        txid, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, nr, na, nag, status, {==}, hgo)
    case Con{+h, +t}:
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{BeefWire.TxidOnlyV2{txid}, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        GraphValidate.GraphOk{nr, na, nag, status},
        {is_graph_verified(status) == False{} : Bool},
        {==}, hgo,
        hgo1 => graph_go_txid_only_not_ver(t, txid, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict,
          nr, na, nag, status, hgo1))

def graph_verify_txid_only_not_verified_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +txid: +List<U32>, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre, Con{BeefWire.TxidOnlyV2{txid}, post})},
    view, known, strict) == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  +rec : BeefWire.BeefV2Record = BeefWire.TxidOnlyV2{txid}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{GraphValidate.GraphOk{nr, na, nag, status}},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_txid_only_not_ver(pre, txid, post, Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known),
    0n, 0n, 0n, False{}, strict, nr, na, nag, status, hgo)

def graph_go_head_omitted_not_ver_step(+st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hmiss: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{GraphValidate.GraphOk{nr, na, nag, status}},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({is_graph_verified(status) == False{} : Bool}, e, GraphValidate.GraphOk{nr, na, nag, status}, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, ins, outs, lt}, BeefWire.NoBump{}}
      +hg1 = graph_step_raw_nobump_ok_agr_pf(ver, ins, outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      +hnz = Equal.trans(Bool,
        Nat.is_eq(g1, 0n),
        Nat.is_eq(GraphValidate.count_omitted_agreements(ins, seen, n_agr), 0n),
        False{},
        Equal.cong(Nat, Bool, k => Nat.is_eq(k, 0n), g1, GraphValidate.count_omitted_agreements(ins, seen, n_agr), hg1),
        count_omitted_agreements_missing_nonzero(pre_in, ptxid, vout, sig, seq, post_in, seen, n_agr, hmiss))
      +hgo1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        GraphValidate.graph.go(post, GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, bumps, view, known, omitted, strict),
        GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
        Done{GraphValidate.GraphOk{nr, na, nag, status}},
        Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
          GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1},
          GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
          Equal.sym(GraphValidate.GraphStep,
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            GraphValidate.GraphStepOk{s1, sp1, r1, a1, g1, u1}, hst)),
        hgo)
      graph_go_agr_nz_not_verified(post, s1, sp1, bumps, view, known, omitted, r1, a1, g1, u1, strict, nr, na, nag, status, hnz, hgo1)

def graph_go_omitted_not_ver(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hmiss: {GraphValidate.seen_find(prefix_seen(pre, seen), ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  match pre:
    case Nil{}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      graph_go_head_omitted_not_ver_step(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        nr, na, nag, status, {==}, hmiss, hgo)
    case Con{+h, +t}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        GraphValidate.GraphOk{nr, na, nag, status},
        {is_graph_verified(status) == False{} : Bool},
        {==}, hgo,
        hgo1 => graph_go_omitted_not_ver(t, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict,
          nr, na, nag, status, hmiss, hgo1))

def graph_verify_omitted_input_not_verified_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool,
  +nr: Nat, +na: Nat, +nag: Nat, +status: GraphValidate.GraphStatus,
  hmiss: {GraphValidate.seen_find(prefix_seen(pre, Nil{}), ptxid) == GraphValidate.SeenMissing{} : GraphValidate.SeenFind},
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post})},
    view, known, strict) == Done{GraphValidate.GraphOk{nr, na, nag, status}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {is_graph_verified(status) == False{} : Bool}:
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{GraphValidate.GraphOk{nr, na, nag, status}},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_omitted_not_ver(pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
    Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known), 0n, 0n, 0n, False{}, strict,
    nr, na, nag, status, hmiss, hgo)

# 15.8 THEOREM G8: Raw-source output bounds at graph_verify.mode level
def resolve_inputs_raw_in_range_head_step(+r: GraphValidate.InputsOut, +ptxid: +List<U32>, +vout: U32,
  +post_in: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +known: +List<+List<U32>>, +n_outputs: Nat, +spent_out: +List<+List<U32>>,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout) == r : GraphValidate.InputsOut},
  +hraw: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hok: {GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.inputs_go(post_in, seen, known, GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(post_in, seen, known, st),
          GraphValidate.InputsFail{e}, GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout), GraphValidate.InputsFail{e}, hr)),
        hok)
      +hbad = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{e},
        GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_go(post_in, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(post_in, seen, known, e)),
        hgo)
      inputs_fail_absurd({GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}, e, spent_out, hbad)
    case GraphValidate.InputsOk{+s1}:
      inputs_resolve_raw_in_range_pf(seen, known, spent, ptxid, vout, n_outputs, s1, hraw, hr)

def resolve_inputs_raw_in_range_cons_step(+r: GraphValidate.InputsOut, +h_txid: +List<U32>, +h_vout: U32,
  +rest: +List<TBytes.TxInBytes>, +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>,
  +known: +List<+List<U32>>, +vout: U32, +n_outputs: Nat, +spent_out: +List<+List<U32>>,
  +hr: {GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout) == r : GraphValidate.InputsOut},
  hok: {GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut},
  ih: {GraphValidate.resolve_inputs(rest, seen, inputs_ok_spent(r), known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut} ->
    {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  match r:
    case GraphValidate.InputsFail{+e}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(rest, seen, known, st),
          GraphValidate.InputsFail{e}, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsFail{e}, hr)),
        hok)
      +hbad = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.InputsFail{e},
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
        GraphValidate.InputsOk{spent_out},
        Equal.sym(GraphValidate.InputsOut,
          GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsFail{e}),
          GraphValidate.InputsFail{e},
          inputs_go_fail_all(rest, seen, known, e)),
        hgo)
      inputs_fail_absurd({GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}, e, spent_out, hbad)
    case GraphValidate.InputsOk{+s1}:
      +hgo = Equal.trans(GraphValidate.InputsOut,
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.InputsOk{s1}),
        GraphValidate.inputs_go(rest, seen, known, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)),
        GraphValidate.InputsOk{spent_out},
        Equal.cong(GraphValidate.InputsOut, GraphValidate.InputsOut,
          st => GraphValidate.inputs_go(rest, seen, known, st),
          GraphValidate.InputsOk{s1}, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
          Equal.sym(GraphValidate.InputsOut, GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout), GraphValidate.InputsOk{s1}, hr)),
        hok)
      ih(hgo)

def resolve_inputs_raw_in_range_pf(+pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32,
  +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +known: +List<+List<U32>>,
  +n_outputs: Nat, +spent_out: +List<+List<U32>>,
  hraw: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hok: {GraphValidate.resolve_inputs(
    List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}),
    seen, spent, known) == GraphValidate.InputsOk{spent_out} : GraphValidate.InputsOut}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  match pre_in:
    case Nil{}:
      resolve_inputs_raw_in_range_head_step(GraphValidate.inputs_resolve(seen, known, spent, ptxid, vout),
        ptxid, vout, post_in, seen, spent, known, n_outputs, spent_out, {==}, hraw, hok)
    case Con{TBytes.TxInBytes{Prevout.Outpoint{+h_txid, +h_vout}, _, _}, +t_pre}:
      +rest_in : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, t_pre, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      resolve_inputs_raw_in_range_cons_step(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout),
        h_txid, h_vout, rest_in, seen, spent, known, vout, n_outputs, spent_out, {==}, hok,
        hs1 => resolve_inputs_raw_in_range_pf(t_pre, ptxid, vout, sig, seq, post_in, seen,
          inputs_ok_spent(GraphValidate.inputs_resolve(seen, known, spent, h_txid, h_vout)), known, n_outputs, spent_out, hraw, hs1))

def graph_go_head_raw_in_range_step(+st: GraphValidate.GraphStep,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +n_outputs: Nat, +ok: GraphValidate.GraphOk,
  +hst: {GraphValidate.graph_step_of(
    BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
    seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict) == st : GraphValidate.GraphStep},
  +hraw: {GraphValidate.seen_find(seen, ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hgo: {GraphValidate.graph.go(post,
    GraphValidate.graph_step_of(
      BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}},
      seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
    bumps, view, known, omitted, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  match st:
    case GraphValidate.GraphStepFail{+e}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +h1 = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
        Fail{e},
        GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
        Done{ok},
        Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          Fail{e}, graph_go_fail_all(post, e, bumps, view, known, omitted, strict)),
        Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
          GraphValidate.graph.go(post, GraphValidate.GraphStepFail{e}, bumps, view, known, omitted, strict),
          GraphValidate.graph.go(post, GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict), bumps, view, known, omitted, strict),
          Done{ok},
          Equal.cong(GraphValidate.GraphStep, Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
            x => GraphValidate.graph.go(post, x, bumps, view, known, omitted, strict),
            GraphValidate.GraphStepFail{e},
            GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
            Equal.sym(GraphValidate.GraphStep,
              GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
              GraphValidate.GraphStepFail{e}, hst)),
          hgo))
      graph_done_fail_absurd({GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}, e, ok, h1)
    case GraphValidate.GraphStepOk{+s1, +sp1, +r1, +a1, +g1, +u1}:
      +ins : +List<TBytes.TxInBytes> = List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in})
      +hr = graph_step_raw_nobump_ok_inputs_pf(ver, ins, outs, lt, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        s1, sp1, r1, a1, g1, u1, hst)
      resolve_inputs_raw_in_range_pf(pre_in, ptxid, vout, sig, seq, post_in, seen, spent, omitted, n_outputs, sp1, hraw, hr)

def graph_go_raw_in_range(+pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +seen: +List<GraphValidate.SeenEntry>, +spent: +List<+List<U32>>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
  +known: +List<+List<U32>>, +omitted: +List<+List<U32>>, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +unv: Bool, +strict: Bool,
  +n_outputs: Nat, +ok: GraphValidate.GraphOk,
  hraw: {GraphValidate.seen_find(prefix_seen(pre, seen), ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hgo: {GraphValidate.graph.go(
    List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post}),
    GraphValidate.GraphStepOk{seen, spent, n_rec, n_anc, n_agr, unv}, bumps, view, known, omitted, strict)
    == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  match pre:
    case Nil{}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      graph_go_head_raw_in_range_step(
        GraphValidate.graph_step_of(rec, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict),
        ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict,
        n_outputs, ok, {==}, hraw, hgo)
    case Con{+h, +t}:
      +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
      +rest : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, t, Con{rec, post})
      +st = GraphValidate.graph_step_of(h, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict)
      graph_go_split_cons(st, h, rest, seen, spent, bumps, view, known, omitted, n_rec, n_anc, n_agr, unv, strict, ok,
        {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool},
        {==}, hgo,
        hgo1 => graph_go_raw_in_range(t, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
          Con{seen_entry_of(h), seen}, List.append(&2, +List<U32>, step_keys_rev(h), spent), bumps, view, known, omitted,
          graph_step_n_rec(st), graph_step_n_anc(st), graph_step_n_agr(st), graph_step_unv(st), strict, n_outputs, ok, hraw, hgo1))

def graph_verify_unmined_raw_source_in_range_pf(+bumps: +List<BumpWire.Bump>, +pre: +List<BeefWire.BeefV2Record>,
  +ver: U32, +pre_in: +List<TBytes.TxInBytes>, +ptxid: +List<U32>, +vout: U32, +sig: +List<U32>, +seq: U32, +post_in: +List<TBytes.TxInBytes>,
  +outs: +List<TBytes.TxOutBytes>, +lt: U32, +post: +List<BeefWire.BeefV2Record>,
  +view: Spv.ChainView, +known: +List<+List<U32>>, +strict: Bool, +n_outputs: Nat, +ok: GraphValidate.GraphOk,
  hraw: {GraphValidate.seen_find(prefix_seen(pre, Nil{}), ptxid) == GraphValidate.SeenRawFound{n_outputs} : GraphValidate.SeenFind},
  hacc: {GraphValidate.graph_verify.mode(
    BeefWire.BeefV2{bumps, List.append(&2, BeefWire.BeefV2Record, pre,
      Con{BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}, post})},
    view, known, strict) == Done{ok} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
  {GraphValidate.outputs_in_range(vout, n_outputs) == True{} : Bool}:
  +rec : BeefWire.BeefV2Record = BeefWire.RawBeefV2{TBytes.TransactionBytes{ver, List.append(&2, TBytes.TxInBytes, pre_in, Con{TBytes.TxInBytes{Prevout.Outpoint{ptxid, vout}, sig, seq}, post_in}), outs, lt}, BeefWire.NoBump{}}
  +txs : +List<BeefWire.BeefV2Record> = List.append(&2, BeefWire.BeefV2Record, pre, Con{rec, post})
  +hgo = Equal.trans(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
    GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
    GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
    Done{ok},
    Equal.sym(Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>,
      GraphValidate.graph_verify.mode(BeefWire.BeefV2{bumps, txs}, view, known, strict),
      GraphValidate.graph.go(txs, GraphValidate.GraphStepOk{Nil{}, Nil{}, 0n, 0n, 0n, False{}}, bumps, view, known, GraphValidate.omitted_known(txs, known), strict),
      graph_verify_mode_eq_go(bumps, pre, rec, post, view, known, strict)),
    hacc)
  graph_go_raw_in_range(pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post,
    Nil{}, Nil{}, bumps, view, known, GraphValidate.omitted_known(txs, known), 0n, 0n, 0n, False{}, strict, n_outputs, ok, hraw, hgo)




