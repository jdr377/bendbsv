import Base
import ../primitives/u64.bend as U64
import ../primitives/u64_proofs.bend as U64Proofs
import ../primitives/validated.bend as Validated
import ./spv.bend as Spv
import ./header_chain.bend as HC

# ==============================================================================
# Quantified proofs for pkgs/merkle/header_chain.bend (bsv-net-header-chain)
#
# Proves over live production HeaderChain (zero to_nat, zero enumeration):
#   1. Exact 256-bit binary word bridge (`u256_to_word256`) linking:
#      - `HC.cmp_u256`          == `Word.cmp(256n, ...)`
#      - `HC.add_u256_with_flags` == widened 256-bit ripple-carry `word_adc_carry`
#      - `HC.is_zero_u256`      == `word_is_zero(256n, ...)`
#   2. Universal U256 algebra:
#      - reflexivity & transitivity of `cmp_u256`
#      - left/right additive identity with `u256_zero()`
#      - strict monotonicity of checked `add_u256` for every nonzero addend
#      - universal LE32 and BE32 codec roundtrips & byte-validity (`Validated.bytes_ok`)
#   3. Protocol & consensus invariants:
#      - `block_work` rejects every invalid compact target (`compact_target == None`)
#      - `block_work` is strictly positive (`is_nonzero_u256 == True`) whenever it succeeds
#      - `decide_fork` exact trichotomy: `EQ`/`LT` keep current; `GT` switches to `ReorgTo`
#      - `extend_tip` fail-closed on invalid tip or empty header list
#      - `extend_step_trusted` rejects every broken `prev_block` link with `BrokenLink`
#      - `extend_many.go` propagates failure across arbitrary header lists
#      - `extend_tip` strictly increases `cumulative_work` for every accepted batch
#      - `compare_fork` rejects invalid ancestors and never reorgs on an empty candidate
# ==============================================================================

# ------------------------------------------------------------------------------
# Basic Boolean / Cmp / Result / Maybe discrimination helpers
# ------------------------------------------------------------------------------

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      P

def absurd_false_true(-P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

def absurd_true_false(-P: Type, e: {True{} == False{} : Bool}) -> P:
  absurd_false_true(P, Equal.sym(Bool, True{}, False{}, e))

def cmp_flip(c: Cmp) -> Cmp:
  match c:
    case LT{}: GT{}
    case EQ{}: EQ{}
    case GT{}: LT{}

def cmp_is_lt_fn(c: Cmp) -> Bool:
  match c:
    case LT{}: True{}
    case _: False{}

def cmp_is_eq_fn(c: Cmp) -> Bool:
  match c:
    case EQ{}: True{}
    case _: False{}

def cmp_is_gt_fn(c: Cmp) -> Bool:
  match c:
    case GT{}: True{}
    case _: False{}

def bool_not_false_implies_true(b: Bool, h: {Bool.not(b) == False{} : Bool}) -> {b == True{} : Bool}:
  match b h:
    case True{} _:
      {==}
    case False{} e:
      absurd_true_false({False{} == True{} : Bool}, e)

def bool_not_true_implies_false(b: Bool, h: {Bool.not(b) == True{} : Bool}) -> {b == False{} : Bool}:
  match b h:
    case False{} _:
      {==}
    case True{} e:
      absurd_false_true({True{} == False{} : Bool}, e)

def bool_and_true_l(a: Bool, b: Bool, h: {Bool.and(a, b) == True{} : Bool}) -> {a == True{} : Bool}:
  match a h:
    case True{} _:
      {==}
    case False{} e:
      absurd_false_true({False{} == True{} : Bool}, e)

def bool_and_true_r(a: Bool, b: Bool, h: {Bool.and(a, b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a h:
    case True{} e:
      e
    case False{} e:
      absurd_false_true({b == True{} : Bool}, e)

def bool_or_false_l(a: Bool, b: Bool, h: {Bool.or(a, b) == False{} : Bool}) -> {a == False{} : Bool}:
  match a h:
    case False{} _:
      {==}
    case True{} e:
      absurd_true_false({True{} == False{} : Bool}, e)

def bool_or_false_r(a: Bool, b: Bool, h: {Bool.or(a, b) == False{} : Bool}) -> {b == False{} : Bool}:
  match a h:
    case False{} e:
      e
    case True{} e:
      absurd_true_false({b == False{} : Bool}, e)

def res_is_done(r: Result<&2, &2, HC.HeaderChainError, HC.U256>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def res_extract_u256(fallback: HC.U256, r: Result<&2, &2, HC.HeaderChainError, HC.U256>) -> HC.U256:
  match r:
    case Done{v}: v
    case Fail{_}: fallback

def done_u256_inj(a: HC.U256, b: HC.U256, h: {Done{a} == Done{b} : Result<&2, &2, HC.HeaderChainError, HC.U256>}) -> {a == b : HC.U256}:
  Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.U256>, HC.U256, res_extract_u256(a), Done{a}, Done{b}, h)

def batch_extract(fallback: HC.BatchResult, r: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>) -> HC.BatchResult:
  match r:
    case Done{v}: v
    case Fail{_}: fallback

def done_batch_inj(a: HC.BatchResult, b: HC.BatchResult, h: {Done{a} == Done{b} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>}) -> {a == b : HC.BatchResult}:
  Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, HC.BatchResult, batch_extract(a), Done{a}, Done{b}, h)

def batch_is_done(r: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def step_is_done(r: Result<&2, &2, HC.HeaderChainError, HC.StepOk>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def u64_res_is_done(r: Result<&2, &2, HC.HeaderChainError, U64.U64>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def spv_res_is_done(r: Result<&2, &2, Spv.SpvError, +List<U32>>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

# ------------------------------------------------------------------------------
# Fixed-width Word(n) order & ripple-carry properties (zero to_nat)
# ------------------------------------------------------------------------------

def word_is_zero(n: Nat, w: Word(n)) -> Bool:
  match n:
    case 0n:
      True{}
    case 1n+p:
      match w:
        case WCon{b, t}:
          Bool.and(Bool.not(b), word_is_zero(p, t))

def word_cmp_fin_refl(b: Bool) -> {Word.cmp.fin(b, b, EQ{}) == EQ{} : Cmp}:
  match b:
    case False{}: {==}
    case True{}: {==}

def word_cmp_refl(+n: Nat, +a: Word(n)) -> {Word.cmp(n, a, a) == EQ{} : Cmp}:
  match n a:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      %Equal.sym(Cmp, Word.cmp(p, t, t), EQ{}, word_cmp_refl(p, t)) :
        {Word.cmp.fin(b, b, _) == EQ{} : Cmp}
      word_cmp_fin_refl(b)

def word_cmp_fin_gt(+ab: Bool, +bb: Bool) -> {Word.cmp.fin(ab, bb, GT{}) == GT{} : Cmp}:
  match ab bb:
    case False{} False{}: {==}
    case False{} True{}: {==}
    case True{} False{}: {==}
    case True{} True{}: {==}

def word_cmp_fin_lt(+ab: Bool, +bb: Bool) -> {Word.cmp.fin(ab, bb, LT{}) == LT{} : Cmp}:
  match ab bb:
    case False{} False{}: {==}
    case False{} True{}: {==}
    case True{} False{}: {==}
    case True{} True{}: {==}

def word_cmp_fin_not_gt_zero(+b: Bool, +tail: Cmp, nt: {cmp_is_gt_fn(tail) == False{} : Bool}) -> {cmp_is_gt_fn(Word.cmp.fin(False{}, b, tail)) == False{} : Bool}:
  match b tail nt:
    case _ LT{} _: {==}
    case False{} EQ{} _: {==}
    case True{} EQ{} _: {==}
    case _ GT{} e:
      absurd_true_false({cmp_is_gt_fn(Word.cmp.fin(False{}, b, GT{})) == False{} : Bool}, e)

def word_cmp_zero_not_gt(+n: Nat, +w: Word(n)) -> {cmp_is_gt_fn(Word.cmp(n, Word.zero(n), w)) == False{} : Bool}:
  match n w:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      word_cmp_fin_not_gt_zero(b, Word.cmp(p, Word.zero(p), t), word_cmp_zero_not_gt(p, t))

def word_cmp_eq_zero_fin(b: Bool, tail: Cmp) -> {Cmp.is_eq(Word.cmp.fin(b, False{}, tail)) == Bool.and(Bool.not(b), Cmp.is_eq(tail)) : Bool}:
  match b tail:
    case False{} LT{}: {==}
    case True{} LT{}: {==}
    case False{} EQ{}: {==}
    case True{} EQ{}: {==}
    case False{} GT{}: {==}
    case True{} GT{}: {==}

def word_cmp_eq_zero_is_zero.step(+b: Bool, +tail: Cmp, +z: Bool, ih: {Cmp.is_eq(tail) == z : Bool}) -> {Cmp.is_eq(Word.cmp.fin(b, False{}, tail)) == Bool.and(Bool.not(b), z) : Bool}:
  %ih :
    {Cmp.is_eq(Word.cmp.fin(b, False{}, tail)) == Bool.and(Bool.not(b), _) : Bool}
  word_cmp_eq_zero_fin(b, tail)

def word_cmp_eq_zero_is_zero(+n: Nat, +w: Word(n)) -> {Cmp.is_eq(Word.cmp(n, w, Word.zero(n))) == word_is_zero(n, w) : Bool}:
  match n w:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      word_cmp_eq_zero_is_zero.step(b, Word.cmp(p, t, Word.zero(p)), word_is_zero(p, t), word_cmp_eq_zero_is_zero(p, t))

def bool_and_assoc_not(b: Bool, x: Bool, y: Bool) -> {Bool.and(Bool.not(b), Bool.and(x, y)) == Bool.and(Bool.and(Bool.not(b), x), y) : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def word_is_zero_append(+n: Nat, +m: Nat, +lo: Word(n), +hi: Word(m)) -> {word_is_zero(Nat.add(n, m), U64Proofs.word_append(n, m, lo, hi)) == Bool.and(word_is_zero(n, lo), word_is_zero(m, hi)) : Bool}:
  match n lo:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      %Equal.sym(Bool, word_is_zero(Nat.add(p, m), U64Proofs.word_append(p, m, t, hi)), Bool.and(word_is_zero(p, t), word_is_zero(m, hi)), word_is_zero_append(p, m, t, hi)) :
        {Bool.and(Bool.not(b), _) == Bool.and(Bool.and(Bool.not(b), word_is_zero(p, t)), word_is_zero(m, hi)) : Bool}
      bool_and_assoc_not(b, word_is_zero(p, t), word_is_zero(m, hi))

def word_cmp_flip_fin(ab: Bool, bb: Bool, c1: Cmp) -> {cmp_flip(Word.cmp.fin(ab, bb, c1)) == Word.cmp.fin(bb, ab, cmp_flip(c1)) : Cmp}:
  match ab bb c1:
    case False{} False{} LT{}: {==}
    case False{} True{} LT{}: {==}
    case True{} False{} LT{}: {==}
    case True{} True{} LT{}: {==}
    case False{} False{} EQ{}: {==}
    case False{} True{} EQ{}: {==}
    case True{} False{} EQ{}: {==}
    case True{} True{} EQ{}: {==}
    case False{} False{} GT{}: {==}
    case False{} True{} GT{}: {==}
    case True{} False{} GT{}: {==}
    case True{} True{} GT{}: {==}

def word_cmp_antisym_gt_lt.step(+ab: Bool, +bb: Bool, +c1: Cmp, +c2: Cmp, h: {cmp_flip(c1) == c2 : Cmp}) -> {cmp_flip(Word.cmp.fin(ab, bb, c1)) == Word.cmp.fin(bb, ab, c2) : Cmp}:
  %h :
    {cmp_flip(Word.cmp.fin(ab, bb, c1)) == Word.cmp.fin(bb, ab, _) : Cmp}
  word_cmp_flip_fin(ab, bb, c1)

def word_cmp_flip(+n: Nat, +a: Word(n), +b: Word(n)) -> {cmp_flip(Word.cmp(n, a, b)) == Word.cmp(n, b, a) : Cmp}:
  match n a b:
    case 0n WNil{} WNil{}:
      {==}
    case 1n+p WCon{+ab, +at} WCon{+bb, +bt}:
      word_cmp_antisym_gt_lt.step(ab, bb, Word.cmp(p, at, bt), Word.cmp(p, bt, at), word_cmp_flip(p, at, bt))

def word_cmp_eq_implies_eq.step(+ab: Bool, +bb: Bool, +t: Cmp, h: {Word.cmp.fin(ab, bb, t) == EQ{} : Cmp}) -> ({ab == bb : Bool} & {t == EQ{} : Cmp}):
  match ab bb t h:
    case False{} False{} EQ{} _: ({==}, {==})
    case True{} True{} EQ{} _: ({==}, {==})
    case False{} True{} EQ{} e:
      absurd_false_true(({False{} == True{} : Bool} & {EQ{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, cmp_is_eq_fn, LT{}, EQ{}, e))
    case True{} False{} EQ{} e:
      absurd_false_true(({True{} == False{} : Bool} & {EQ{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, cmp_is_eq_fn, GT{}, EQ{}, e))
    case _ _ LT{} e:
      absurd_false_true(({ab == bb : Bool} & {LT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, cmp_is_eq_fn, LT{}, EQ{}, e))
    case _ _ GT{} e:
      absurd_false_true(({ab == bb : Bool} & {GT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, cmp_is_eq_fn, GT{}, EQ{}, e))

def word_cmp_eq_implies_eq.con(+p: Nat, +ab: Bool, +bb: Bool, +at: Word(p), +bt: Word(p),
  eb: {ab == bb : Bool}, et: {at == bt : Word(p)}) -> {WCon{ab, at} == WCon{bb, bt} : Word(1n+p)}:
  %Equal.sym(Bool, ab, bb, eb) : {WCon{_, at} == WCon{bb, bt} : Word(1n+p)}
  %Equal.sym(Word(p), at, bt, et) : {WCon{bb, _} == WCon{bb, bt} : Word(1n+p)}
  {==}

def word_cmp_eq_implies_eq.unpair(+p: Nat, +ab: Bool, +bb: Bool, +at: Word(p), +bt: Word(p),
  pair: ({ab == bb : Bool} & {Word.cmp(p, at, bt) == EQ{} : Cmp}),
  rec: ({Word.cmp(p, at, bt) == EQ{} : Cmp} -> {at == bt : Word(p)})) -> {WCon{ab, at} == WCon{bb, bt} : Word(1n+p)}:
  match pair:
    case (eb, et):
      word_cmp_eq_implies_eq.con(p, ab, bb, at, bt, eb, rec(et))

def word_cmp_eq_implies_eq(+n: Nat, +a: Word(n), +b: Word(n), h: {Word.cmp(n, a, b) == EQ{} : Cmp}) -> {a == b : Word(n)}:
  match n a b h:
    case 0n WNil{} WNil{} _:
      {==}
    case 1n+p WCon{+ab, +at} WCon{+bb, +bt} e:
      word_cmp_eq_implies_eq.unpair(p, ab, bb, at, bt, word_cmp_eq_implies_eq.step(ab, bb, Word.cmp(p, at, bt), e),
        et => word_cmp_eq_implies_eq(p, at, bt, et))

def bool_gt_trans_eq(ab: Bool, bb: Bool, cb: Bool,
  h1: {Word.cmp.fin(ab, bb, EQ{}) == GT{} : Cmp},
  h2: {Word.cmp.fin(bb, cb, EQ{}) == GT{} : Cmp}) -> {Word.cmp.fin(ab, cb, EQ{}) == GT{} : Cmp}:
  match ab bb cb h1 h2:
    case True{} False{} False{} _ e:
      absurd_false_true({Word.cmp.fin(True{}, False{}, EQ{}) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, EQ{}, GT{}, e))
    case True{} False{} True{} _ e:
      absurd_false_true({Word.cmp.fin(True{}, True{}, EQ{}) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, LT{}, GT{}, e))
    case False{} False{} _ e _:
      absurd_false_true({Word.cmp.fin(False{}, cb, EQ{}) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, EQ{}, GT{}, e))
    case False{} True{} _ e _:
      absurd_false_true({Word.cmp.fin(False{}, cb, EQ{}) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, LT{}, GT{}, e))
    case True{} True{} _ e _:
      absurd_false_true({Word.cmp.fin(True{}, cb, EQ{}) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, EQ{}, GT{}, e))

def word_cmp_gt_trans.step(+p: Nat, +ab: Bool, +bb: Bool, +cb: Bool,
  +at: Word(p), +bt: Word(p), +ct: Word(p),
  +cab: Cmp, +cbc: Cmp,
  eq_cab: {Word.cmp(p, at, bt) == cab : Cmp},
  eq_cbc: {Word.cmp(p, bt, ct) == cbc : Cmp},
  hab: {Word.cmp.fin(ab, bb, cab) == GT{} : Cmp},
  hbc: {Word.cmp.fin(bb, cb, cbc) == GT{} : Cmp},
  ih: ({Word.cmp(p, at, bt) == GT{} : Cmp} -> {Word.cmp(p, bt, ct) == GT{} : Cmp} -> {Word.cmp(p, at, ct) == GT{} : Cmp}))
  -> {Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)) == GT{} : Cmp}:
  match cab cbc eq_cab eq_cbc hab hbc:
    case GT{} GT{} e1 e2 _ _:
      %Equal.sym(Cmp, Word.cmp(p, at, ct), GT{}, ih(e1, e2)) :
        {Word.cmp.fin(ab, cb, _) == GT{} : Cmp}
      word_cmp_fin_gt(ab, cb)
    case GT{} EQ{} e1 e2 _ _:
      +ebt = word_cmp_eq_implies_eq(p, bt, ct, e2)
      %ebt :
        {Word.cmp.fin(ab, cb, Word.cmp(p, at, _)) == GT{} : Cmp}
      %Equal.sym(Cmp, Word.cmp(p, at, bt), GT{}, e1) :
        {Word.cmp.fin(ab, cb, _) == GT{} : Cmp}
      word_cmp_fin_gt(ab, cb)
    case EQ{} GT{} e1 e2 _ _:
      +eab = word_cmp_eq_implies_eq(p, at, bt, e1)
      %Equal.sym(Word(p), at, bt, eab) :
        {Word.cmp.fin(ab, cb, Word.cmp(p, _, ct)) == GT{} : Cmp}
      %Equal.sym(Cmp, Word.cmp(p, bt, ct), GT{}, e2) :
        {Word.cmp.fin(ab, cb, _) == GT{} : Cmp}
      word_cmp_fin_gt(ab, cb)
    case EQ{} EQ{} e1 e2 h1 h2:
      +eab = word_cmp_eq_implies_eq(p, at, bt, e1)
      +ebt = word_cmp_eq_implies_eq(p, bt, ct, e2)
      %Equal.sym(Word(p), at, bt, eab) :
        {Word.cmp.fin(ab, cb, Word.cmp(p, _, ct)) == GT{} : Cmp}
      %Equal.sym(Word(p), bt, ct, ebt) :
        {Word.cmp.fin(ab, cb, Word.cmp(p, _, ct)) == GT{} : Cmp}
      %Equal.sym(Cmp, Word.cmp(p, ct, ct), EQ{}, word_cmp_refl(p, ct)) :
        {Word.cmp.fin(ab, cb, _) == GT{} : Cmp}
      bool_gt_trans_eq(ab, bb, cb, h1, h2)
    case LT{} _ _ _ e _:
      absurd_false_true({Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, LT{}, GT{}, e))
    case _ LT{} _ _ _ e:
      absurd_false_true({Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)) == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, LT{}, GT{}, e))

def word_cmp_gt_trans(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  hab: {Word.cmp(n, a, b) == GT{} : Cmp}, hbc: {Word.cmp(n, b, c) == GT{} : Cmp}) -> {Word.cmp(n, a, c) == GT{} : Cmp}:
  match n a b c hab hbc:
    case 0n WNil{} WNil{} WNil{} e _:
      absurd_false_true({EQ{} == GT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_gt_fn, EQ{}, GT{}, e))
    case 1n+p WCon{+ab, +at} WCon{+bb, +bt} WCon{+cb, +ct} e1 e2:
      word_cmp_gt_trans.step(p, ab, bb, cb, at, bt, ct, Word.cmp(p, at, bt), Word.cmp(p, bt, ct), {==}, {==}, e1, e2,
        h1 => h2 => word_cmp_gt_trans(p, at, bt, ct, h1, h2))

# ------------------------------------------------------------------------------
# Word(n) ripple-carry zero identities & strict monotonicity
# ------------------------------------------------------------------------------

def word_adc_zero_right(+n: Nat, +a: Word(n)) -> {U64Proofs.word_adc_carry(n, a, Word.zero(n), False{}) == (a, False{}) : (Word(n) & Bool)}:
  match n a:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      match b:
        case False{}:
          %Equal.sym((Word(p) & Bool), U64Proofs.word_adc_carry(p, t, Word.zero(p), False{}), (t, False{}), word_adc_zero_right(p, t)) :
            {U64Proofs.adc_con(p, False{}, _) == (WCon{False{}, t}, False{}) : (Word(1n+p) & Bool)}
          {==}
        case True{}:
          %Equal.sym((Word(p) & Bool), U64Proofs.word_adc_carry(p, t, Word.zero(p), False{}), (t, False{}), word_adc_zero_right(p, t)) :
            {U64Proofs.adc_con(p, True{}, _) == (WCon{True{}, t}, False{}) : (Word(1n+p) & Bool)}
          {==}

def word_adc_zero_left(+n: Nat, +a: Word(n)) -> {U64Proofs.word_adc_carry(n, Word.zero(n), a, False{}) == (a, False{}) : (Word(n) & Bool)}:
  match n a:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      match b:
        case False{}:
          %Equal.sym((Word(p) & Bool), U64Proofs.word_adc_carry(p, Word.zero(p), t, False{}), (t, False{}), word_adc_zero_left(p, t)) :
            {U64Proofs.adc_con(p, False{}, _) == (WCon{False{}, t}, False{}) : (Word(1n+p) & Bool)}
          {==}
        case True{}:
          %Equal.sym((Word(p) & Bool), U64Proofs.word_adc_carry(p, Word.zero(p), t, False{}), (t, False{}), word_adc_zero_left(p, t)) :
            {U64Proofs.adc_con(p, True{}, _) == (WCon{True{}, t}, False{}) : (Word(1n+p) & Bool)}
          {==}

def word_adc_zero_eq.step(+p: Nat, +ab: Bool, +at: Word(p), +bt: Word(p),
  ih: {U64Proofs.word_adc_carry(p, at, bt, False{}) == (at, False{}) : (Word(p) & Bool)})
  -> {U64Proofs.adc_con(p, ab, U64Proofs.word_adc_carry(p, at, bt, False{})) == (WCon{ab, at}, False{}) : (Word(1n+p) & Bool)}:
  %Equal.sym((Word(p) & Bool), U64Proofs.word_adc_carry(p, at, bt, False{}), (at, False{}), ih) :
    {U64Proofs.adc_con(p, ab, _) == (WCon{ab, at}, False{}) : (Word(1n+p) & Bool)}
  {==}

def word_adc_zero_eq(+n: Nat, +a: Word(n), +b: Word(n), z: {word_is_zero(n, b) == True{} : Bool}) -> {U64Proofs.word_adc_carry(n, a, b, False{}) == (a, False{}) : (Word(n) & Bool)}:
  match n a b z:
    case 0n WNil{} WNil{} _:
      {==}
    case 1n+p WCon{+ab, +at} WCon{True{}, +bt} e:
      absurd_false_true({U64Proofs.word_adc_carry(1n+p, WCon{ab, at}, WCon{True{}, bt}, False{}) == (WCon{ab, at}, False{}) : (Word(1n+p) & Bool)}, e)
    case 1n+p WCon{False{}, +at} WCon{False{}, +bt} ezt:
      word_adc_zero_eq.step(p, False{}, at, bt, word_adc_zero_eq(p, at, bt, ezt))
    case 1n+p WCon{True{}, +at} WCon{False{}, +bt} ezt:
      word_adc_zero_eq.step(p, True{}, at, bt, word_adc_zero_eq(p, at, bt, ezt))

def full_add_no_carry_pos(ab: Bool, bb: Bool, c: Bool,
  ek: {U64Proofs.snd_bb(Bool.full_add(ab, bb, c)) == False{} : Bool},
  epos: {Bool.or(c, Bool.not(Bool.and(Bool.not(bb), True{}))) == True{} : Bool})
  -> {Word.cmp.fin(U64Proofs.fst_bb(Bool.full_add(ab, bb, c)), ab, EQ{}) == GT{} : Cmp}:
  match ab bb c ek epos:
    case False{} False{} False{} _ e:
      absurd_false_true({Word.cmp.fin(False{}, False{}, EQ{}) == GT{} : Cmp}, e)
    case False{} False{} True{} _ _:
      {==}
    case False{} True{} False{} _ _:
      {==}
    case False{} True{} True{} e _:
      absurd_true_false({Word.cmp.fin(False{}, False{}, EQ{}) == GT{} : Cmp}, e)
    case True{} False{} False{} _ e:
      absurd_false_true({Word.cmp.fin(True{}, True{}, EQ{}) == GT{} : Cmp}, e)
    case True{} False{} True{} e _:
      absurd_true_false({Word.cmp.fin(False{}, True{}, EQ{}) == GT{} : Cmp}, e)
    case True{} True{} False{} e _:
      absurd_true_false({Word.cmp.fin(False{}, True{}, EQ{}) == GT{} : Cmp}, e)
    case True{} True{} True{} e _:
      absurd_true_false({Word.cmp.fin(True{}, True{}, EQ{}) == GT{} : Cmp}, e)

# Strict monotonicity for fixed-width ripple-carry addition:
# if `c || not(word_is_zero(b))` and carry-out is `False`, then `s > a`.
def word_adc_gt.step(+p: Nat, +ab: Bool, +bb: Bool, +c: Bool, +at: Word(p), +bt: Word(p),
  +zt: Bool, eq_zt: {word_is_zero(p, bt) == zt : Bool},
  +s_bit: Bool, +k: Bool,
  eq_sb: {U64Proofs.fst_bb(Bool.full_add(ab, bb, c)) == s_bit : Bool},
  eq_k: {U64Proofs.snd_bb(Bool.full_add(ab, bb, c)) == k : Bool},
  pos: {Bool.or(c, Bool.not(Bool.and(Bool.not(bb), zt))) == True{} : Bool},
  no_ov: {U64Proofs.snd_w(p, U64Proofs.word_adc_carry(p, at, bt, k)) == False{} : Bool},
  ih: ({Bool.or(k, Bool.not(zt)) == True{} : Bool} -> {U64Proofs.snd_w(p, U64Proofs.word_adc_carry(p, at, bt, k)) == False{} : Bool} -> {Word.cmp(p, U64Proofs.fst_w(p, U64Proofs.word_adc_carry(p, at, bt, k)), at) == GT{} : Cmp}))
  -> {Word.cmp.fin(s_bit, ab, Word.cmp(p, U64Proofs.fst_w(p, U64Proofs.word_adc_carry(p, at, bt, k)), at)) == GT{} : Cmp}:
  match zt eq_zt k eq_k pos no_ov ih:
    case _ _ True{} _ _ hno ih1:
      %Equal.sym(Cmp, Word.cmp(p, U64Proofs.fst_w(p, U64Proofs.word_adc_carry(p, at, bt, True{})), at), GT{}, ih1({==}, hno)) :
        {Word.cmp.fin(s_bit, ab, _) == GT{} : Cmp}
      word_cmp_fin_gt(s_bit, ab)
    case False{} _ False{} _ _ hno ih1:
      %Equal.sym(Cmp, Word.cmp(p, U64Proofs.fst_w(p, U64Proofs.word_adc_carry(p, at, bt, False{})), at), GT{}, ih1({==}, hno)) :
        {Word.cmp.fin(s_bit, ab, _) == GT{} : Cmp}
      word_cmp_fin_gt(s_bit, ab)
    case True{} ezt False{} ek epos _ _:
      %Equal.sym((Word(p) & Bool), U64Proofs.word_adc_carry(p, at, bt, False{}), (at, False{}), word_adc_zero_eq(p, at, bt, ezt)) :
        {Word.cmp.fin(s_bit, ab, Word.cmp(p, U64Proofs.fst_w(p, _), at)) == GT{} : Cmp}
      %Equal.sym(Cmp, Word.cmp(p, at, at), EQ{}, word_cmp_refl(p, at)) :
        {Word.cmp.fin(s_bit, ab, _) == GT{} : Cmp}
      %eq_sb : {Word.cmp.fin(_, ab, EQ{}) == GT{} : Cmp}
      full_add_no_carry_pos(ab, bb, c, ek, epos)

def word_adc_strict_gt(+n: Nat, +a: Word(n), +b: Word(n), +c: Bool,
  pos: {Bool.or(c, Bool.not(word_is_zero(n, b))) == True{} : Bool},
  no_ov: {U64Proofs.snd_w(n, U64Proofs.word_adc_carry(n, a, b, c)) == False{} : Bool})
  -> {Word.cmp(n, U64Proofs.fst_w(n, U64Proofs.word_adc_carry(n, a, b, c)), a) == GT{} : Cmp}:
  match n a b c pos no_ov:
    case 0n WNil{} WNil{} False{} e _:
      absurd_false_true({EQ{} == GT{} : Cmp}, e)
    case 0n WNil{} WNil{} True{} _ e:
      absurd_true_false({EQ{} == GT{} : Cmp}, e)
    case 1n+p WCon{+ab, +at} WCon{+bb, +bt} c0 epos eno:
      +sb = U64Proofs.fst_bb(Bool.full_add(ab, bb, c0))
      +k = U64Proofs.snd_bb(Bool.full_add(ab, bb, c0))
      %Equal.sym(Word(1n+p), U64Proofs.fst_w(1n+p, U64Proofs.adc_con(p, sb, U64Proofs.word_adc_carry(p, at, bt, k))), WCon{sb, U64Proofs.fst_w(p, U64Proofs.word_adc_carry(p, at, bt, k))}, U64Proofs.word_adc_carry_fst_con(p, sb, U64Proofs.word_adc_carry(p, at, bt, k))) :
        {Word.cmp(1n+p, _, WCon{ab, at}) == GT{} : Cmp}
      +eno_r : {U64Proofs.snd_w(p, U64Proofs.word_adc_carry(p, at, bt, k)) == False{} : Bool} =
        Equal.trans(Bool, U64Proofs.snd_w(p, U64Proofs.word_adc_carry(p, at, bt, k)), U64Proofs.snd_w(1n+p, U64Proofs.adc_con(p, sb, U64Proofs.word_adc_carry(p, at, bt, k))), False{},
          Equal.sym(Bool, U64Proofs.snd_w(1n+p, U64Proofs.adc_con(p, sb, U64Proofs.word_adc_carry(p, at, bt, k))), U64Proofs.snd_w(p, U64Proofs.word_adc_carry(p, at, bt, k)), U64Proofs.snd_adc_con(p, sb, U64Proofs.word_adc_carry(p, at, bt, k))), eno)
      word_adc_gt.step(p, ab, bb, c0, at, bt, word_is_zero(p, bt), {==}, sb, k, {==}, {==}, epos, eno_r,
        p1 => o1 => word_adc_strict_gt(p, at, bt, k, p1, o1))

# ------------------------------------------------------------------------------
# Exact 256-bit Word(256n) bridge for HC.U256
# ------------------------------------------------------------------------------

def u256_to_word256(x: HC.U256) -> Word(256n):
  match x:
    case HC.U256{w0, w1, w2, w3}:
      U64Proofs.word_append(64n, 192n, U64Proofs.u64_to_word64(w0),
        U64Proofs.word_append(64n, 128n, U64Proofs.u64_to_word64(w1),
          U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(w2), U64Proofs.u64_to_word64(w3))))

def w256_s3(b0: Word(64n), b1: Word(64n), p: (Word(64n) & Word(64n))) -> HC.U256:
  match p:
    case (b2, b3):
      HC.U256{U64Proofs.word64_to_u64(b0), U64Proofs.word64_to_u64(b1), U64Proofs.word64_to_u64(b2), U64Proofs.word64_to_u64(b3)}

def w256_s2(b0: Word(64n), p: (Word(64n) & Word(128n))) -> HC.U256:
  match p:
    case (b1, r2):
      w256_s3(b0, b1, U64Proofs.word_split(64n, 64n, r2))

def w256_s1(p: (Word(64n) & Word(192n))) -> HC.U256:
  match p:
    case (b0, r1):
      w256_s2(b0, U64Proofs.word_split(64n, 128n, r1))

def word256_to_u256(w: Word(256n)) -> HC.U256:
  w256_s1(U64Proofs.word_split(64n, 192n, w))

def unpack_u256_flag(p: (Word(256n) & Bool)) -> (HC.U256 & Bool):
  match p:
    case (w, c):
      (word256_to_u256(w), c)

def u256_widened_add(a: HC.U256, b: HC.U256) -> (HC.U256 & Bool):
  unpack_u256_flag(U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(b), False{}))

def u64_to_word64_roundtrip(+x: U64.U64) -> {U64Proofs.word64_to_u64(U64Proofs.u64_to_word64(x)) == x : U64.U64}:
  match x:
    case U64.U64{U32{+lo}, U32{+hi}}:
      %Equal.sym((Word(32n) & Word(32n)), U64Proofs.word_split(32n, 32n, U64Proofs.word_append(32n, 32n, lo, hi)), (lo, hi), U64Proofs.word_split_append_pf(32n, 32n, lo, hi)) :
        {U64Proofs.pair_to_u64(_) == U64.U64{U32{lo}, U32{hi}} : U64.U64}
      {==}

def pair_append(+n: Nat, +m: Nat, r: (Word(n) & Word(m))) -> Word(Nat.add(n, m)):
  match r:
    case (lo, hi):
      U64Proofs.word_append(n, m, lo, hi)

def pair_append_split_con(+p: Nat, +m: Nat, +b: Bool, r: (Word(p) & Word(m))) ->
  {pair_append(1n+p, m, U64Proofs.split_con(p, m, b, r)) == WCon{b, pair_append(p, m, r)} : Word(1n+Nat.add(p, m))}:
  match r:
    case (lo, hi):
      {==}

def pair_append_word_split(+n: Nat, +m: Nat, +w: Word(Nat.add(n, m))) -> {pair_append(n, m, U64Proofs.word_split(n, m, w)) == w : Word(Nat.add(n, m))}:
  match n w:
    case 0n w0:
      {==}
    case 1n+p WCon{+b, +t}:
      %Equal.sym(Word(1n+Nat.add(p, m)), pair_append(1n+p, m, U64Proofs.split_con(p, m, b, U64Proofs.word_split(p, m, t))), WCon{b, pair_append(p, m, U64Proofs.word_split(p, m, t))}, pair_append_split_con(p, m, b, U64Proofs.word_split(p, m, t))) :
        {_ == WCon{b, t} : Word(1n+Nat.add(p, m))}
      %Equal.sym(Word(Nat.add(p, m)), pair_append(p, m, U64Proofs.word_split(p, m, t)), t, pair_append_word_split(p, m, t)) :
        {WCon{b, _} == WCon{b, t} : Word(1n+Nat.add(p, m))}
      {==}

def u64_to_word64_pair_eq(r: (Word(32n) & Word(32n))) -> {U64Proofs.u64_to_word64(U64Proofs.pair_to_u64(r)) == pair_append(32n, 32n, r) : Word(64n)}:
  match r:
    case (lo, hi):
      {==}

def word64_roundtrip(+w: Word(64n)) -> {U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(w)) == w : Word(64n)}:
  Equal.trans(Word(64n), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(w)), pair_append(32n, 32n, U64Proofs.word_split(32n, 32n, w)), w,
    u64_to_word64_pair_eq(U64Proofs.word_split(32n, 32n, w)), pair_append_word_split(32n, 32n, w))

# Clean proof that HC.cmp_u256(a, b) == Word.cmp(256n, u256_to_word256(a), u256_to_word256(b))
def cmp_assoc4(c3: Cmp, c2: Cmp, c1: Cmp, c0: Cmp) ->
  {HC.cmp_chain(c3, HC.cmp_chain(c2, HC.cmp_chain(c1, c0))) == U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(c3, c2), c1), c0) : Cmp}:
  match c3:
    case LT{}: {==}
    case GT{}: {==}
    case EQ{}:
      match c2:
        case LT{}: {==}
        case GT{}: {==}
        case EQ{}:
          match c1:
            case LT{}: {==}
            case GT{}: {==}
            case EQ{}: {==}

def cmp_chain_eq_combine(hi: Cmp, lo: Cmp) -> {HC.cmp_chain(hi, lo) == U64Proofs.combine_hi_lo_cmp(hi, lo) : Cmp}:
  match hi:
    case EQ{}: {==}
    case LT{}: {==}
    case GT{}: {==}

def u256_cmp_eq_word256(+a: HC.U256, +b: HC.U256) -> {HC.cmp_u256(a, b) == Word.cmp(256n, u256_to_word256(a), u256_to_word256(b)) : Cmp}:
  match a b:
    case HC.U256{+a0, +a1, +a2, +a3} HC.U256{+b0, +b1, +b2, +b3}:
      +wa0 = U64Proofs.u64_to_word64(a0)
      +wa1 = U64Proofs.u64_to_word64(a1)
      +wa2 = U64Proofs.u64_to_word64(a2)
      +wa3 = U64Proofs.u64_to_word64(a3)
      +wb0 = U64Proofs.u64_to_word64(b0)
      +wb1 = U64Proofs.u64_to_word64(b1)
      +wb2 = U64Proofs.u64_to_word64(b2)
      +wb3 = U64Proofs.u64_to_word64(b3)
      +wa23 = U64Proofs.word_append(64n, 64n, wa2, wa3)
      +wb23 = U64Proofs.word_append(64n, 64n, wb2, wb3)
      +wa123 = U64Proofs.word_append(64n, 128n, wa1, wa23)
      +wb123 = U64Proofs.word_append(64n, 128n, wb1, wb23)
      %Equal.sym(Cmp, Word.cmp(256n, U64Proofs.word_append(64n, 192n, wa0, wa123), U64Proofs.word_append(64n, 192n, wb0, wb123)), U64Proofs.combine_hi_lo_cmp(Word.cmp(192n, wa123, wb123), Word.cmp(64n, wa0, wb0)), U64Proofs.word_cmp_append_pf(64n, 192n, wa0, wa123, wb0, wb123)) :
        {HC.cmp_chain(U64.cmp_u64(a3, b3), HC.cmp_chain(U64.cmp_u64(a2, b2), HC.cmp_chain(U64.cmp_u64(a1, b1), U64.cmp_u64(a0, b0)))) == _ : Cmp}
      %Equal.sym(Cmp, Word.cmp(192n, wa123, wb123), U64Proofs.combine_hi_lo_cmp(Word.cmp(128n, wa23, wb23), Word.cmp(64n, wa1, wb1)), U64Proofs.word_cmp_append_pf(64n, 128n, wa1, wa23, wb1, wb23)) :
        {HC.cmp_chain(U64.cmp_u64(a3, b3), HC.cmp_chain(U64.cmp_u64(a2, b2), HC.cmp_chain(U64.cmp_u64(a1, b1), U64.cmp_u64(a0, b0)))) == U64Proofs.combine_hi_lo_cmp(_, Word.cmp(64n, wa0, wb0)) : Cmp}
      %Equal.sym(Cmp, Word.cmp(128n, wa23, wb23), U64Proofs.combine_hi_lo_cmp(Word.cmp(64n, wa3, wb3), Word.cmp(64n, wa2, wb2)), U64Proofs.word_cmp_append_pf(64n, 64n, wa2, wa3, wb2, wb3)) :
        {HC.cmp_chain(U64.cmp_u64(a3, b3), HC.cmp_chain(U64.cmp_u64(a2, b2), HC.cmp_chain(U64.cmp_u64(a1, b1), U64.cmp_u64(a0, b0)))) == U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(_, Word.cmp(64n, wa1, wb1)), Word.cmp(64n, wa0, wb0)) : Cmp}
      %Equal.sym(Cmp, U64.cmp_u64(a3, b3), Word.cmp(64n, wa3, wb3), U64Proofs.u64_cmp_eq_word64_pf(a3, b3)) :
        {HC.cmp_chain(_, HC.cmp_chain(U64.cmp_u64(a2, b2), HC.cmp_chain(U64.cmp_u64(a1, b1), U64.cmp_u64(a0, b0)))) == U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(Word.cmp(64n, wa3, wb3), Word.cmp(64n, wa2, wb2)), Word.cmp(64n, wa1, wb1)), Word.cmp(64n, wa0, wb0)) : Cmp}
      %Equal.sym(Cmp, U64.cmp_u64(a2, b2), Word.cmp(64n, wa2, wb2), U64Proofs.u64_cmp_eq_word64_pf(a2, b2)) :
        {HC.cmp_chain(Word.cmp(64n, wa3, wb3), HC.cmp_chain(_, HC.cmp_chain(U64.cmp_u64(a1, b1), U64.cmp_u64(a0, b0)))) == U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(Word.cmp(64n, wa3, wb3), Word.cmp(64n, wa2, wb2)), Word.cmp(64n, wa1, wb1)), Word.cmp(64n, wa0, wb0)) : Cmp}
      %Equal.sym(Cmp, U64.cmp_u64(a1, b1), Word.cmp(64n, wa1, wb1), U64Proofs.u64_cmp_eq_word64_pf(a1, b1)) :
        {HC.cmp_chain(Word.cmp(64n, wa3, wb3), HC.cmp_chain(Word.cmp(64n, wa2, wb2), HC.cmp_chain(_, U64.cmp_u64(a0, b0)))) == U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(Word.cmp(64n, wa3, wb3), Word.cmp(64n, wa2, wb2)), Word.cmp(64n, wa1, wb1)), Word.cmp(64n, wa0, wb0)) : Cmp}
      %Equal.sym(Cmp, U64.cmp_u64(a0, b0), Word.cmp(64n, wa0, wb0), U64Proofs.u64_cmp_eq_word64_pf(a0, b0)) :
        {HC.cmp_chain(Word.cmp(64n, wa3, wb3), HC.cmp_chain(Word.cmp(64n, wa2, wb2), HC.cmp_chain(Word.cmp(64n, wa1, wb1), _))) == U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(U64Proofs.combine_hi_lo_cmp(Word.cmp(64n, wa3, wb3), Word.cmp(64n, wa2, wb2)), Word.cmp(64n, wa1, wb1)), Word.cmp(64n, wa0, wb0)) : Cmp}
      cmp_assoc4(Word.cmp(64n, wa3, wb3), Word.cmp(64n, wa2, wb2), Word.cmp(64n, wa1, wb1), Word.cmp(64n, wa0, wb0))

def u256_cmp_refl(+x: HC.U256) -> {HC.cmp_u256(x, x) == EQ{} : Cmp}:
  Equal.trans(Cmp, HC.cmp_u256(x, x), Word.cmp(256n, u256_to_word256(x), u256_to_word256(x)), EQ{},
    u256_cmp_eq_word256(x, x), word_cmp_refl(256n, u256_to_word256(x)))

def u256_cmp_gt_trans(+a: HC.U256, +b: HC.U256, +c: HC.U256,
  hab: {HC.cmp_u256(a, b) == GT{} : Cmp}, hbc: {HC.cmp_u256(b, c) == GT{} : Cmp}) -> {HC.cmp_u256(a, c) == GT{} : Cmp}:
  +h1 = Equal.trans(Cmp, Word.cmp(256n, u256_to_word256(a), u256_to_word256(b)), HC.cmp_u256(a, b), GT{},
    Equal.sym(Cmp, HC.cmp_u256(a, b), Word.cmp(256n, u256_to_word256(a), u256_to_word256(b)), u256_cmp_eq_word256(a, b)), hab)
  +h2 = Equal.trans(Cmp, Word.cmp(256n, u256_to_word256(b), u256_to_word256(c)), HC.cmp_u256(b, c), GT{},
    Equal.sym(Cmp, HC.cmp_u256(b, c), Word.cmp(256n, u256_to_word256(b), u256_to_word256(c)), u256_cmp_eq_word256(b, c)), hbc)
  Equal.trans(Cmp, HC.cmp_u256(a, c), Word.cmp(256n, u256_to_word256(a), u256_to_word256(c)), GT{},
    u256_cmp_eq_word256(a, c), word_cmp_gt_trans(256n, u256_to_word256(a), u256_to_word256(b), u256_to_word256(c), h1, h2))

# ------------------------------------------------------------------------------
# Exact U256 is_zero <-> word_is_zero(256n, ...) bridge
# ------------------------------------------------------------------------------

def u64_is_zero_eq_word64(+x: U64.U64) -> {U64.is_zero(x) == word_is_zero(64n, U64Proofs.u64_to_word64(x)) : Bool}:
  match x:
    case U64.U64{U32{+lo}, U32{+hi}}:
      %Equal.sym(Bool, word_is_zero(64n, U64Proofs.word_append(32n, 32n, lo, hi)), Bool.and(word_is_zero(32n, lo), word_is_zero(32n, hi)), word_is_zero_append(32n, 32n, lo, hi)) :
        {Bool.and(Cmp.is_eq(Word.cmp(32n, lo, Word.zero(32n))), Cmp.is_eq(Word.cmp(32n, hi, Word.zero(32n)))) == _ : Bool}
      %Equal.sym(Bool, Cmp.is_eq(Word.cmp(32n, lo, Word.zero(32n))), word_is_zero(32n, lo), word_cmp_eq_zero_is_zero(32n, lo)) :
        {Bool.and(_, Cmp.is_eq(Word.cmp(32n, hi, Word.zero(32n)))) == Bool.and(word_is_zero(32n, lo), word_is_zero(32n, hi)) : Bool}
      %Equal.sym(Bool, Cmp.is_eq(Word.cmp(32n, hi, Word.zero(32n))), word_is_zero(32n, hi), word_cmp_eq_zero_is_zero(32n, hi)) :
        {Bool.and(word_is_zero(32n, lo), _) == Bool.and(word_is_zero(32n, lo), word_is_zero(32n, hi)) : Bool}
      {==}

def bool_and4_assoc(a: Bool, b: Bool, c: Bool, d: Bool) ->
  {Bool.and(Bool.and(Bool.and(a, b), c), d) == Bool.and(a, Bool.and(b, Bool.and(c, d))) : Bool}:
  match a:
    case False{}: {==}
    case True{}:
      match b:
        case False{}: {==}
        case True{}:
          match c:
            case False{}: {==}
            case True{}: {==}

def u256_is_zero_eq_word256(+x: HC.U256) -> {HC.is_zero_u256(x) == word_is_zero(256n, u256_to_word256(x)) : Bool}:
  match x:
    case HC.U256{+w0, +w1, +w2, +w3}:
      +b0 = U64Proofs.u64_to_word64(w0)
      +b1 = U64Proofs.u64_to_word64(w1)
      +b2 = U64Proofs.u64_to_word64(w2)
      +b3 = U64Proofs.u64_to_word64(w3)
      +b23 = U64Proofs.word_append(64n, 64n, b2, b3)
      +b123 = U64Proofs.word_append(64n, 128n, b1, b23)
      %Equal.sym(Bool, word_is_zero(256n, U64Proofs.word_append(64n, 192n, b0, b123)), Bool.and(word_is_zero(64n, b0), word_is_zero(192n, b123)), word_is_zero_append(64n, 192n, b0, b123)) :
        {Bool.and(Bool.and(Bool.and(U64.is_zero(w0), U64.is_zero(w1)), U64.is_zero(w2)), U64.is_zero(w3)) == _ : Bool}
      %Equal.sym(Bool, word_is_zero(192n, b123), Bool.and(word_is_zero(64n, b1), word_is_zero(128n, b23)), word_is_zero_append(64n, 128n, b1, b23)) :
        {Bool.and(Bool.and(Bool.and(U64.is_zero(w0), U64.is_zero(w1)), U64.is_zero(w2)), U64.is_zero(w3)) == Bool.and(word_is_zero(64n, b0), _) : Bool}
      %Equal.sym(Bool, word_is_zero(128n, b23), Bool.and(word_is_zero(64n, b2), word_is_zero(64n, b3)), word_is_zero_append(64n, 64n, b2, b3)) :
        {Bool.and(Bool.and(Bool.and(U64.is_zero(w0), U64.is_zero(w1)), U64.is_zero(w2)), U64.is_zero(w3)) == Bool.and(word_is_zero(64n, b0), Bool.and(word_is_zero(64n, b1), _)) : Bool}
      %Equal.sym(Bool, U64.is_zero(w0), word_is_zero(64n, b0), u64_is_zero_eq_word64(w0)) :
        {Bool.and(Bool.and(Bool.and(_, U64.is_zero(w1)), U64.is_zero(w2)), U64.is_zero(w3)) == Bool.and(word_is_zero(64n, b0), Bool.and(word_is_zero(64n, b1), Bool.and(word_is_zero(64n, b2), word_is_zero(64n, b3)))) : Bool}
      %Equal.sym(Bool, U64.is_zero(w1), word_is_zero(64n, b1), u64_is_zero_eq_word64(w1)) :
        {Bool.and(Bool.and(Bool.and(word_is_zero(64n, b0), _), U64.is_zero(w2)), U64.is_zero(w3)) == Bool.and(word_is_zero(64n, b0), Bool.and(word_is_zero(64n, b1), Bool.and(word_is_zero(64n, b2), word_is_zero(64n, b3)))) : Bool}
      %Equal.sym(Bool, U64.is_zero(w2), word_is_zero(64n, b2), u64_is_zero_eq_word64(w2)) :
        {Bool.and(Bool.and(Bool.and(word_is_zero(64n, b0), word_is_zero(64n, b1)), _), U64.is_zero(w3)) == Bool.and(word_is_zero(64n, b0), Bool.and(word_is_zero(64n, b1), Bool.and(word_is_zero(64n, b2), word_is_zero(64n, b3)))) : Bool}
      %Equal.sym(Bool, U64.is_zero(w3), word_is_zero(64n, b3), u64_is_zero_eq_word64(w3)) :
        {Bool.and(Bool.and(Bool.and(word_is_zero(64n, b0), word_is_zero(64n, b1)), word_is_zero(64n, b2)), _) == Bool.and(word_is_zero(64n, b0), Bool.and(word_is_zero(64n, b1), Bool.and(word_is_zero(64n, b2), word_is_zero(64n, b3)))) : Bool}
      bool_and4_assoc(word_is_zero(64n, b0), word_is_zero(64n, b1), word_is_zero(64n, b2), word_is_zero(64n, b3))

# ------------------------------------------------------------------------------
# Exact U256 add_with_flags <-> word_adc_carry(256n, ...) bridge
# ------------------------------------------------------------------------------

def word_adc_one_eq_cin(+p: Nat, +w: Word(1n+p)) ->
  {U64Proofs.word_adc_carry(1n+p, w, U64Proofs.word_one(1n+p), False{}) == U64Proofs.word_adc_carry(1n+p, w, Word.zero(1n+p), True{}) : (Word(1n+p) & Bool)}:
  match w:
    case WCon{False{}, _}: {==}
    case WCon{True{}, _}: {==}

def combine_step_eq(s1: Word(64n), ov1: Bool, p2: (Word(64n) & Bool)) ->
  {U64Proofs.combine_word_flag(64n, (U64Proofs.word_one(64n), ov1), p2) == U64Proofs.combine_word_flag(64n, (s1, ov1), p2) : (Word(64n) & Bool)}:
  match p2:
    case (w2, ov2):
      {==}

def u64_adc_cin2_eq(ov1: Bool, p2: (Word(64n) & Bool)) ->
  {HC.u64_adc.cin2(ov1, U64Proofs.unpack_u64_flag(p2)) == U64Proofs.unpack_u64_flag(U64Proofs.combine_word_flag(64n, (U64Proofs.word_one(64n), ov1), p2)) : (U64.U64 & Bool)}:
  match p2:
    case (w2, ov2):
      {==}

def u64_adc_step_eq.unpack(p1: (Word(64n) & Bool), +wa: Word(64n), +wb: Word(64n),
  eq_p1: {U64Proofs.word_adc_carry(64n, wa, wb, False{}) == p1 : (Word(64n) & Bool)}, +c: Bool) ->
  {HC.u64_adc.go(U64Proofs.unpack_u64_flag(p1), c) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, c)) : (U64.U64 & Bool)}:
  match p1 eq_p1 c:
    case (s1, ov1) ep1 False{}:
      %Equal.sym((Word(64n) & Bool), U64Proofs.word_adc_carry(64n, wa, wb, False{}), (s1, ov1), ep1) :
        {(U64Proofs.word64_to_u64(s1), ov1) == U64Proofs.unpack_u64_flag(_) : (U64.U64 & Bool)}
      {==}
    case (+s1, +ov1) ep1 True{}:
      +u1 = U64Proofs.word64_to_u64(s1)
      %Equal.sym((U64.U64 & Bool), U64.add_with_flags(u1, HC.u64_one()), U64Proofs.u64_widened_add(u1, HC.u64_one()), U64Proofs.u64_add_with_flags_widened_pf(u1, HC.u64_one())) :
        {HC.u64_adc.cin2(ov1, _) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, True{})) : (U64.U64 & Bool)}
      %Equal.sym(Word(64n), U64Proofs.u64_to_word64(u1), s1, word64_roundtrip(s1)) :
        {HC.u64_adc.cin2(ov1, U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, _, U64Proofs.word_one(64n), False{}))) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, True{})) : (U64.U64 & Bool)}
      %Equal.sym((Word(64n) & Bool), U64Proofs.word_adc_carry(64n, s1, U64Proofs.word_one(64n), False{}), U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{}), word_adc_one_eq_cin(63n, s1)) :
        {HC.u64_adc.cin2(ov1, U64Proofs.unpack_u64_flag(_)) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, True{})) : (U64.U64 & Bool)}
      %Equal.sym((U64.U64 & Bool), HC.u64_adc.cin2(ov1, U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{}))), U64Proofs.unpack_u64_flag(U64Proofs.combine_word_flag(64n, (U64Proofs.word_one(64n), ov1), U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{}))), u64_adc_cin2_eq(ov1, U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{}))) :
        {_ == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, True{})) : (U64.U64 & Bool)}
      +ec : {U64Proofs.combine_word_flag(64n, (U64Proofs.word_one(64n), ov1), U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{})) == U64Proofs.add_step_combine(64n, (s1, ov1), True{}) : (Word(64n) & Bool)} =
        combine_step_eq(s1, ov1, U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{}))
      %Equal.sym((Word(64n) & Bool), U64Proofs.combine_word_flag(64n, (U64Proofs.word_one(64n), ov1), U64Proofs.word_adc_carry(64n, s1, Word.zero(64n), True{})), U64Proofs.add_step_combine(64n, (s1, ov1), True{}), ec) :
        {U64Proofs.unpack_u64_flag(_) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, True{})) : (U64.U64 & Bool)}
      %ep1 : {U64Proofs.unpack_u64_flag(U64Proofs.add_step_combine(64n, _, True{})) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, True{})) : (U64.U64 & Bool)}
      Equal.cong((Word(64n) & Bool), (U64.U64 & Bool), U64Proofs.unpack_u64_flag,
        U64Proofs.add_step_combine(64n, U64Proofs.word_adc_carry(64n, wa, wb, False{}), True{}),
        U64Proofs.word_adc_carry(64n, wa, wb, True{}),
        U64Proofs.word_adc_two_step_true_pf(64n, wa, wb))

def u64_adc_step_eq(+a: U64.U64, +b: U64.U64, +c: Bool) ->
  {HC.u64_adc(a, b, c) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a), U64Proofs.u64_to_word64(b), c)) : (U64.U64 & Bool)}:
  +wa = U64Proofs.u64_to_word64(a)
  +wb = U64Proofs.u64_to_word64(b)
  %Equal.sym((U64.U64 & Bool), U64.add_with_flags(a, b), U64Proofs.u64_widened_add(a, b), U64Proofs.u64_add_with_flags_widened_pf(a, b)) :
    {HC.u64_adc.go(_, c) == U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa, wb, c)) : (U64.U64 & Bool)}
  u64_adc_step_eq.unpack(U64Proofs.word_adc_carry(64n, wa, wb, False{}), wa, wb, {==}, c)

# Unpack 256-bit appended carry result into 4 U64 limbs
def pack_u256_limbs(s0: Word(64n), s1: Word(64n), s2: Word(64n), p3: (Word(64n) & Bool)) -> (HC.U256 & Bool):
  match p3:
    case (s3, c3):
      (HC.U256{U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), U64Proofs.word64_to_u64(s3)}, c3)

def unpack256_append4(+s0: Word(64n), +s1: Word(64n), +s2: Word(64n), p3: (Word(64n) & Bool)) ->
  {unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, U64Proofs.adc_append_pair(64n, 64n, s2, p3)))) == pack_u256_limbs(s0, s1, s2, p3) : (HC.U256 & Bool)}:
  match p3:
    case (+s3, +c3):
      +w23 = U64Proofs.word_append(64n, 64n, s2, s3)
      +w123 = U64Proofs.word_append(64n, 128n, s1, w23)
      %Equal.sym((Word(64n) & Word(192n)), U64Proofs.word_split(64n, 192n, U64Proofs.word_append(64n, 192n, s0, w123)), (s0, w123), U64Proofs.word_split_append_pf(64n, 192n, s0, w123)) :
        {(w256_s1(_), c3) == (HC.U256{U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), U64Proofs.word64_to_u64(s3)}, c3) : (HC.U256 & Bool)}
      %Equal.sym((Word(64n) & Word(128n)), U64Proofs.word_split(64n, 128n, w123), (s1, w23), U64Proofs.word_split_append_pf(64n, 128n, s1, w23)) :
        {(w256_s2(s0, _), c3) == (HC.U256{U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), U64Proofs.word64_to_u64(s3)}, c3) : (HC.U256 & Bool)}
      %Equal.sym((Word(64n) & Word(64n)), U64Proofs.word_split(64n, 64n, w23), (s2, s3), U64Proofs.word_split_append_pf(64n, 64n, s2, s3)) :
        {(w256_s3(s0, s1, _), c3) == (HC.U256{U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), U64Proofs.word64_to_u64(s3)}, c3) : (HC.U256 & Bool)}
      {==}

def add_u256_w3_eq(+s0: Word(64n), +s1: Word(64n), +s2: Word(64n), p3: (Word(64n) & Bool)) ->
  {HC.add_u256.w3(U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), U64Proofs.unpack_u64_flag(p3)) == pack_u256_limbs(s0, s1, s2, p3) : (HC.U256 & Bool)}:
  match p3:
    case (s3, c3):
      {==}

def add_u256_w2_eq(+s0: Word(64n), +s1: Word(64n), +a3: U64.U64, +b3: U64.U64, p2: (Word(64n) & Bool)) ->
  {HC.add_u256.w2(U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), a3, b3, U64Proofs.unpack_u64_flag(p2)) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, U64Proofs.adc_append_rhs(64n, 64n, p2, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3))))) : (HC.U256 & Bool)}:
  match p2:
    case (+s2, +c2):
      %Equal.sym((U64.U64 & Bool), HC.u64_adc(a3, b3, c2), U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2)), u64_adc_step_eq(a3, b3, c2)) :
        {HC.add_u256.w3(U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), _) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, U64Proofs.adc_append_pair(64n, 64n, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2))))) : (HC.U256 & Bool)}
      Equal.trans((HC.U256 & Bool),
        HC.add_u256.w3(U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), U64Proofs.word64_to_u64(s2), U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2))),
        pack_u256_limbs(s0, s1, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2)),
        unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, U64Proofs.adc_append_pair(64n, 64n, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2))))),
        add_u256_w3_eq(s0, s1, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2)),
        Equal.sym((HC.U256 & Bool),
          unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, U64Proofs.adc_append_pair(64n, 64n, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2))))),
          pack_u256_limbs(s0, s1, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2)),
          unpack256_append4(s0, s1, s2, U64Proofs.word_adc_carry(64n, U64Proofs.u64_to_word64(a3), U64Proofs.u64_to_word64(b3), c2))))

def add_u256_w1_eq(+s0: Word(64n), +a2: U64.U64, +a3: U64.U64, +b2: U64.U64, +b3: U64.U64, p1: (Word(64n) & Bool)) ->
  {HC.add_u256.w1(U64Proofs.word64_to_u64(s0), a2, a3, b2, b3, U64Proofs.unpack_u64_flag(p1)) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_rhs(64n, 128n, p1, U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(a2), U64Proofs.u64_to_word64(a3)), U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(b2), U64Proofs.u64_to_word64(b3))))) : (HC.U256 & Bool)}:
  match p1:
    case (+s1, +c1):
      +wa2 = U64Proofs.u64_to_word64(a2)
      +wb2 = U64Proofs.u64_to_word64(b2)
      +wa3 = U64Proofs.u64_to_word64(a3)
      +wb3 = U64Proofs.u64_to_word64(b3)
      %Equal.sym((U64.U64 & Bool), HC.u64_adc(a2, b2, c1), U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa2, wb2, c1)), u64_adc_step_eq(a2, b2, c1)) :
        {HC.add_u256.w2(U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), a3, b3, _) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, U64Proofs.word_adc_carry(128n, U64Proofs.word_append(64n, 64n, wa2, wa3), U64Proofs.word_append(64n, 64n, wb2, wb3), c1)))) : (HC.U256 & Bool)}
      %Equal.sym((Word(128n) & Bool), U64Proofs.word_adc_carry(128n, U64Proofs.word_append(64n, 64n, wa2, wa3), U64Proofs.word_append(64n, 64n, wb2, wb3), c1), U64Proofs.adc_append_rhs(64n, 64n, U64Proofs.word_adc_carry(64n, wa2, wb2, c1), wa3, wb3), U64Proofs.word_adc_carry_append_pf(64n, 64n, wa2, wa3, wb2, wb3, c1)) :
        {HC.add_u256.w2(U64Proofs.word64_to_u64(s0), U64Proofs.word64_to_u64(s1), a3, b3, U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa2, wb2, c1))) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.adc_append_pair(64n, 128n, s1, _))) : (HC.U256 & Bool)}
      add_u256_w2_eq(s0, s1, a3, b3, U64Proofs.word_adc_carry(64n, wa2, wb2, c1))

def add_u256_w0_eq(+a1: U64.U64, +a2: U64.U64, +a3: U64.U64, +b1: U64.U64, +b2: U64.U64, +b3: U64.U64, p0: (Word(64n) & Bool)) ->
  {HC.add_u256.w0(a1, a2, a3, b1, b2, b3, U64Proofs.unpack_u64_flag(p0)) == unpack_u256_flag(U64Proofs.adc_append_rhs(64n, 192n, p0, U64Proofs.word_append(64n, 128n, U64Proofs.u64_to_word64(a1), U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(a2), U64Proofs.u64_to_word64(a3))), U64Proofs.word_append(64n, 128n, U64Proofs.u64_to_word64(b1), U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(b2), U64Proofs.u64_to_word64(b3))))) : (HC.U256 & Bool)}:
  match p0:
    case (+s0, +c0):
      +wa1 = U64Proofs.u64_to_word64(a1)
      +wb1 = U64Proofs.u64_to_word64(b1)
      +wa23 = U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(a2), U64Proofs.u64_to_word64(a3))
      +wb23 = U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(b2), U64Proofs.u64_to_word64(b3))
      %Equal.sym((U64.U64 & Bool), HC.u64_adc(a1, b1, c0), U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa1, wb1, c0)), u64_adc_step_eq(a1, b1, c0)) :
        {HC.add_u256.w1(U64Proofs.word64_to_u64(s0), a2, a3, b2, b3, _) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, U64Proofs.word_adc_carry(192n, U64Proofs.word_append(64n, 128n, wa1, wa23), U64Proofs.word_append(64n, 128n, wb1, wb23), c0))) : (HC.U256 & Bool)}
      %Equal.sym((Word(192n) & Bool), U64Proofs.word_adc_carry(192n, U64Proofs.word_append(64n, 128n, wa1, wa23), U64Proofs.word_append(64n, 128n, wb1, wb23), c0), U64Proofs.adc_append_rhs(64n, 128n, U64Proofs.word_adc_carry(64n, wa1, wb1, c0), wa23, wb23), U64Proofs.word_adc_carry_append_pf(64n, 128n, wa1, wa23, wb1, wb23, c0)) :
        {HC.add_u256.w1(U64Proofs.word64_to_u64(s0), a2, a3, b2, b3, U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa1, wb1, c0))) == unpack_u256_flag(U64Proofs.adc_append_pair(64n, 192n, s0, _)) : (HC.U256 & Bool)}
      add_u256_w1_eq(s0, a2, a3, b2, b3, U64Proofs.word_adc_carry(64n, wa1, wb1, c0))

def u256_add_with_flags_widened(+a: HC.U256, +b: HC.U256) -> {HC.add_u256_with_flags(a, b) == u256_widened_add(a, b) : (HC.U256 & Bool)}:
  match a b:
    case HC.U256{+a0, +a1, +a2, +a3} HC.U256{+b0, +b1, +b2, +b3}:
      +wa0 = U64Proofs.u64_to_word64(a0)
      +wb0 = U64Proofs.u64_to_word64(b0)
      +wa123 = U64Proofs.word_append(64n, 128n, U64Proofs.u64_to_word64(a1), U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(a2), U64Proofs.u64_to_word64(a3)))
      +wb123 = U64Proofs.word_append(64n, 128n, U64Proofs.u64_to_word64(b1), U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(b2), U64Proofs.u64_to_word64(b3)))
      %Equal.sym((U64.U64 & Bool), U64.add_with_flags(a0, b0), U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa0, wb0, False{})), U64Proofs.u64_add_with_flags_widened_pf(a0, b0)) :
        {HC.add_u256.w0(a1, a2, a3, b1, b2, b3, _) == unpack_u256_flag(U64Proofs.word_adc_carry(256n, U64Proofs.word_append(64n, 192n, wa0, wa123), U64Proofs.word_append(64n, 192n, wb0, wb123), False{})) : (HC.U256 & Bool)}
      %Equal.sym((Word(256n) & Bool), U64Proofs.word_adc_carry(256n, U64Proofs.word_append(64n, 192n, wa0, wa123), U64Proofs.word_append(64n, 192n, wb0, wb123), False{}), U64Proofs.adc_append_rhs(64n, 192n, U64Proofs.word_adc_carry(64n, wa0, wb0, False{}), wa123, wb123), U64Proofs.word_adc_carry_append_pf(64n, 192n, wa0, wa123, wb0, wb123, False{})) :
        {HC.add_u256.w0(a1, a2, a3, b1, b2, b3, U64Proofs.unpack_u64_flag(U64Proofs.word_adc_carry(64n, wa0, wb0, False{}))) == unpack_u256_flag(_) : (HC.U256 & Bool)}
      add_u256_w0_eq(a1, a2, a3, b1, b2, b3, U64Proofs.word_adc_carry(64n, wa0, wb0, False{}))

def u256_to_word256_roundtrip(+x: HC.U256) -> {word256_to_u256(u256_to_word256(x)) == x : HC.U256}:
  match x:
    case HC.U256{+w0, +w1, +w2, +w3}:
      +b0 = U64Proofs.u64_to_word64(w0)
      +b1 = U64Proofs.u64_to_word64(w1)
      +b2 = U64Proofs.u64_to_word64(w2)
      +b3 = U64Proofs.u64_to_word64(w3)
      +b23 = U64Proofs.word_append(64n, 64n, b2, b3)
      +b123 = U64Proofs.word_append(64n, 128n, b1, b23)
      %Equal.sym((Word(64n) & Word(192n)), U64Proofs.word_split(64n, 192n, U64Proofs.word_append(64n, 192n, b0, b123)), (b0, b123), U64Proofs.word_split_append_pf(64n, 192n, b0, b123)) :
        {w256_s1(_) == HC.U256{w0, w1, w2, w3} : HC.U256}
      %Equal.sym((Word(64n) & Word(128n)), U64Proofs.word_split(64n, 128n, b123), (b1, b23), U64Proofs.word_split_append_pf(64n, 128n, b1, b23)) :
        {w256_s2(b0, _) == HC.U256{w0, w1, w2, w3} : HC.U256}
      %Equal.sym((Word(64n) & Word(64n)), U64Proofs.word_split(64n, 64n, b23), (b2, b3), U64Proofs.word_split_append_pf(64n, 64n, b2, b3)) :
        {w256_s3(b0, b1, _) == HC.U256{w0, w1, w2, w3} : HC.U256}
      %Equal.sym(U64.U64, U64Proofs.word64_to_u64(b0), w0, u64_to_word64_roundtrip(w0)) :
        {HC.U256{_, U64Proofs.word64_to_u64(b1), U64Proofs.word64_to_u64(b2), U64Proofs.word64_to_u64(b3)} == HC.U256{w0, w1, w2, w3} : HC.U256}
      %Equal.sym(U64.U64, U64Proofs.word64_to_u64(b1), w1, u64_to_word64_roundtrip(w1)) :
        {HC.U256{w0, _, U64Proofs.word64_to_u64(b2), U64Proofs.word64_to_u64(b3)} == HC.U256{w0, w1, w2, w3} : HC.U256}
      %Equal.sym(U64.U64, U64Proofs.word64_to_u64(b2), w2, u64_to_word64_roundtrip(w2)) :
        {HC.U256{w0, w1, _, U64Proofs.word64_to_u64(b3)} == HC.U256{w0, w1, w2, w3} : HC.U256}
      %Equal.sym(U64.U64, U64Proofs.word64_to_u64(b3), w3, u64_to_word64_roundtrip(w3)) :
        {HC.U256{w0, w1, w2, _} == HC.U256{w0, w1, w2, w3} : HC.U256}
      {==}

def word256_roundtrip.s3(+b0: Word(64n), +b1: Word(64n), p: (Word(64n) & Word(64n))) ->
  {u256_to_word256(w256_s3(b0, b1, p)) == U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, pair_append(64n, 64n, p))) : Word(256n)}:
  match p:
    case (+b2, +b3):
      %Equal.sym(Word(64n), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b0)), b0, word64_roundtrip(b0)) :
        {U64Proofs.word_append(64n, 192n, _, U64Proofs.word_append(64n, 128n, U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b1)), U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b2)), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b3))))) == U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, U64Proofs.word_append(64n, 64n, b2, b3))) : Word(256n)}
      %Equal.sym(Word(64n), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b1)), b1, word64_roundtrip(b1)) :
        {U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, _, U64Proofs.word_append(64n, 64n, U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b2)), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b3))))) == U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, U64Proofs.word_append(64n, 64n, b2, b3))) : Word(256n)}
      %Equal.sym(Word(64n), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b2)), b2, word64_roundtrip(b2)) :
        {U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, U64Proofs.word_append(64n, 64n, _, U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b3))))) == U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, U64Proofs.word_append(64n, 64n, b2, b3))) : Word(256n)}
      %Equal.sym(Word(64n), U64Proofs.u64_to_word64(U64Proofs.word64_to_u64(b3)), b3, word64_roundtrip(b3)) :
        {U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, U64Proofs.word_append(64n, 64n, b2, _))) == U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, U64Proofs.word_append(64n, 64n, b2, b3))) : Word(256n)}
      {==}

def word256_roundtrip.s2(+b0: Word(64n), p: (Word(64n) & Word(128n))) ->
  {u256_to_word256(w256_s2(b0, p)) == U64Proofs.word_append(64n, 192n, b0, pair_append(64n, 128n, p)) : Word(256n)}:
  match p:
    case (+b1, +r2):
      %pair_append_word_split(64n, 64n, r2) :
        {u256_to_word256(w256_s3(b0, b1, U64Proofs.word_split(64n, 64n, r2))) == U64Proofs.word_append(64n, 192n, b0, U64Proofs.word_append(64n, 128n, b1, _)) : Word(256n)}
      word256_roundtrip.s3(b0, b1, U64Proofs.word_split(64n, 64n, r2))

def word256_roundtrip.s1(p: (Word(64n) & Word(192n))) -> {u256_to_word256(w256_s1(p)) == pair_append(64n, 192n, p) : Word(256n)}:
  match p:
    case (+b0, +r1):
      %pair_append_word_split(64n, 128n, r1) :
        {u256_to_word256(w256_s2(b0, U64Proofs.word_split(64n, 128n, r1))) == U64Proofs.word_append(64n, 192n, b0, _) : Word(256n)}
      word256_roundtrip.s2(b0, U64Proofs.word_split(64n, 128n, r1))

def word256_roundtrip(+w: Word(256n)) -> {u256_to_word256(word256_to_u256(w)) == w : Word(256n)}:
  Equal.trans(Word(256n), u256_to_word256(word256_to_u256(w)), pair_append(64n, 192n, U64Proofs.word_split(64n, 192n, w)), w,
    word256_roundtrip.s1(U64Proofs.word_split(64n, 192n, w)), pair_append_word_split(64n, 192n, w))

# ------------------------------------------------------------------------------
# Universal U256 additive identities & strict monotonicity
# ------------------------------------------------------------------------------

def u256_zero_add_right(+x: HC.U256) -> {HC.add_u256(x, HC.u256_zero()) == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}:
  %Equal.sym((HC.U256 & Bool), HC.add_u256_with_flags(x, HC.u256_zero()), u256_widened_add(x, HC.u256_zero()), u256_add_with_flags_widened(x, HC.u256_zero())) :
    {HC.add_u256.finish(_) == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  %Equal.sym((Word(256n) & Bool), U64Proofs.word_adc_carry(256n, u256_to_word256(x), Word.zero(256n), False{}), (u256_to_word256(x), False{}), word_adc_zero_right(256n, u256_to_word256(x))) :
    {HC.add_u256.finish(unpack_u256_flag(_)) == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  %Equal.sym(HC.U256, word256_to_u256(u256_to_word256(x)), x, u256_to_word256_roundtrip(x)) :
    {Done{_} == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  {==}

def u256_zero_add_left(+x: HC.U256) -> {HC.add_u256(HC.u256_zero(), x) == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}:
  %Equal.sym((HC.U256 & Bool), HC.add_u256_with_flags(HC.u256_zero(), x), u256_widened_add(HC.u256_zero(), x), u256_add_with_flags_widened(HC.u256_zero(), x)) :
    {HC.add_u256.finish(_) == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  %Equal.sym((Word(256n) & Bool), U64Proofs.word_adc_carry(256n, Word.zero(256n), u256_to_word256(x), False{}), (u256_to_word256(x), False{}), word_adc_zero_left(256n, u256_to_word256(x))) :
    {HC.add_u256.finish(unpack_u256_flag(_)) == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  %Equal.sym(HC.U256, word256_to_u256(u256_to_word256(x)), x, u256_to_word256_roundtrip(x)) :
    {Done{_} == Done{x} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  {==}

def u256_add_strict_monotonic.unpack(+a: HC.U256, +d: HC.U256, +s: HC.U256,
  p: (Word(256n) & Bool),
  ep_fst: {U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{}) == p : (Word(256n) & Bool)},
  ep_snd: {U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{}) == p : (Word(256n) & Bool)},
  nz: {Bool.not(word_is_zero(256n, u256_to_word256(d))) == True{} : Bool},
  ok: {HC.add_u256.finish(unpack_u256_flag(p)) == Done{s} : Result<&2, &2, HC.HeaderChainError, HC.U256>})
  -> {HC.cmp_u256(s, a) == GT{} : Cmp}:
  match p ep_fst ep_snd ok:
    case (+sw, True{}) _ _ e:
      absurd_false_true({HC.cmp_u256(s, a) == GT{} : Cmp}, Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.U256>, Bool, res_is_done, Fail{HC.WorkOverflow{}}, Done{s}, e))
    case (+sw, False{}) ep1 ep2 e:
      +es = done_u256_inj(word256_to_u256(sw), s, e)
      %es :
        {HC.cmp_u256(_, a) == GT{} : Cmp}
      %Equal.sym(Cmp, HC.cmp_u256(word256_to_u256(sw), a), Word.cmp(256n, u256_to_word256(word256_to_u256(sw)), u256_to_word256(a)), u256_cmp_eq_word256(word256_to_u256(sw), a)) :
        {_ == GT{} : Cmp}
      %Equal.sym(Word(256n), u256_to_word256(word256_to_u256(sw)), sw, word256_roundtrip(sw)) :
        {Word.cmp(256n, _, u256_to_word256(a)) == GT{} : Cmp}
      +efst : {U64Proofs.fst_w(256n, U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{})) == sw : Word(256n)} =
        Equal.cong((Word(256n) & Bool), Word(256n), U64Proofs.fst_w(256n), U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{}), (sw, False{}), ep1)
      +esnd : {U64Proofs.snd_w(256n, U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{})) == False{} : Bool} =
        Equal.cong((Word(256n) & Bool), Bool, U64Proofs.snd_w(256n), U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{}), (sw, False{}), ep2)
      %efst : {Word.cmp(256n, _, u256_to_word256(a)) == GT{} : Cmp}
      word_adc_strict_gt(256n, u256_to_word256(a), u256_to_word256(d), False{}, nz, esnd)

def u256_add_strict_monotonic(+a: HC.U256, +d: HC.U256, +s: HC.U256,
  nz: {HC.is_nonzero_u256(d) == True{} : Bool},
  ok: {HC.add_u256(a, d) == Done{s} : Result<&2, &2, HC.HeaderChainError, HC.U256>})
  -> {HC.cmp_u256(s, a) == GT{} : Cmp}:
  +nz_w : {Bool.not(word_is_zero(256n, u256_to_word256(d))) == True{} : Bool} =
    Equal.trans(Bool, Bool.not(word_is_zero(256n, u256_to_word256(d))), Bool.not(HC.is_zero_u256(d)), True{},
      Equal.cong(Bool, Bool, Bool.not, word_is_zero(256n, u256_to_word256(d)), HC.is_zero_u256(d),
        Equal.sym(Bool, HC.is_zero_u256(d), word_is_zero(256n, u256_to_word256(d)), u256_is_zero_eq_word256(d))), nz)
  +ok_w : {HC.add_u256.finish(u256_widened_add(a, d)) == Done{s} : Result<&2, &2, HC.HeaderChainError, HC.U256>} =
    Equal.trans(Result<&2, &2, HC.HeaderChainError, HC.U256>, HC.add_u256.finish(u256_widened_add(a, d)), HC.add_u256(a, d), Done{s},
      Equal.cong((HC.U256 & Bool), Result<&2, &2, HC.HeaderChainError, HC.U256>, HC.add_u256.finish, u256_widened_add(a, d), HC.add_u256_with_flags(a, d),
        Equal.sym((HC.U256 & Bool), HC.add_u256_with_flags(a, d), u256_widened_add(a, d), u256_add_with_flags_widened(a, d))), ok)
  u256_add_strict_monotonic.unpack(a, d, s, U64Proofs.word_adc_carry(256n, u256_to_word256(a), u256_to_word256(d), False{}), {==}, {==}, nz_w, ok_w)

# Any U256 strictly greater than some other U256 is nonzero!
def word_is_zero_implies_zero(+n: Nat, +w: Word(n), h: {word_is_zero(n, w) == True{} : Bool}) -> {w == Word.zero(n) : Word(n)}:
  match n w h:
    case 0n WNil{} _:
      {==}
    case 1n+p WCon{+b, +t} ez:
      match b ez:
        case True{} e:
          absurd_false_true({WCon{True{}, t} == WCon{False{}, Word.zero(p)} : Word(1n+p)}, e)
        case False{} et:
          %Equal.sym(Word(p), t, Word.zero(p), word_is_zero_implies_zero(p, t, et)) :
            {WCon{False{}, _} == WCon{False{}, Word.zero(p)} : Word(1n+p)}
          {==}

def u256_gt_implies_nonzero.go(+w: HC.U256, +q: HC.U256, +z: Bool,
  ez: {HC.is_zero_u256(w) == z : Bool},
  hgt: {HC.cmp_u256(w, q) == GT{} : Cmp}) -> {Bool.not(z) == True{} : Bool}:
  match z ez:
    case False{} _:
      {==}
    case True{} ewz:
      +ezw : {word_is_zero(256n, u256_to_word256(w)) == True{} : Bool} =
        Equal.trans(Bool, word_is_zero(256n, u256_to_word256(w)), HC.is_zero_u256(w), True{},
          Equal.sym(Bool, HC.is_zero_u256(w), word_is_zero(256n, u256_to_word256(w)), u256_is_zero_eq_word256(w)), ewz)
      +ew_eq : {u256_to_word256(w) == Word.zero(256n) : Word(256n)} =
        word_is_zero_implies_zero(256n, u256_to_word256(w), ezw)
      +hgt_w : {Word.cmp(256n, u256_to_word256(w), u256_to_word256(q)) == GT{} : Cmp} =
        Equal.trans(Cmp, Word.cmp(256n, u256_to_word256(w), u256_to_word256(q)), HC.cmp_u256(w, q), GT{},
          Equal.sym(Cmp, HC.cmp_u256(w, q), Word.cmp(256n, u256_to_word256(w), u256_to_word256(q)), u256_cmp_eq_word256(w, q)), hgt)
      +hgt_z : {Word.cmp(256n, Word.zero(256n), u256_to_word256(q)) == GT{} : Cmp} =
        Equal.trans(Cmp, Word.cmp(256n, Word.zero(256n), u256_to_word256(q)), Word.cmp(256n, u256_to_word256(w), u256_to_word256(q)), GT{},
          Equal.cong(Word(256n), Cmp, x => Word.cmp(256n, x, u256_to_word256(q)), Word.zero(256n), u256_to_word256(w),
            Equal.sym(Word(256n), u256_to_word256(w), Word.zero(256n), ew_eq)), hgt_w)
      +hgt_true : {cmp_is_gt_fn(Word.cmp(256n, Word.zero(256n), u256_to_word256(q))) == True{} : Bool} =
        Equal.cong(Cmp, Bool, cmp_is_gt_fn, Word.cmp(256n, Word.zero(256n), u256_to_word256(q)), GT{}, hgt_z)
      absurd_false_true({Bool.not(True{}) == True{} : Bool},
        Equal.trans(Bool, False{}, cmp_is_gt_fn(Word.cmp(256n, Word.zero(256n), u256_to_word256(q))), True{},
          Equal.sym(Bool, cmp_is_gt_fn(Word.cmp(256n, Word.zero(256n), u256_to_word256(q))), False{}, word_cmp_zero_not_gt(256n, u256_to_word256(q))), hgt_true))

def u256_gt_implies_nonzero(+w: HC.U256, +q: HC.U256, hgt: {HC.cmp_u256(w, q) == GT{} : Cmp}) -> {HC.is_nonzero_u256(w) == True{} : Bool}:
  u256_gt_implies_nonzero.go(w, q, HC.is_zero_u256(w), {==}, hgt)

def add_one_nonzero(+q: HC.U256, +w: HC.U256, ok: {HC.add_u256(q, HC.u256_one()) == Done{w} : Result<&2, &2, HC.HeaderChainError, HC.U256>}) -> {HC.is_nonzero_u256(w) == True{} : Bool}:
  u256_gt_implies_nonzero(w, q, u256_add_strict_monotonic(q, HC.u256_one(), w, {==}, ok))

# ------------------------------------------------------------------------------
# U256 32-byte LE / BE codec roundtrips & bytes_ok (using U64 lane helpers)
# ------------------------------------------------------------------------------

def bool_and_false_r(b: Bool) -> {Bool.and(b, False{}) == False{} : Bool}:
  match b:
    case False{}: {==}
    case True{}: {==}

def word_and_zero(+n: Nat, +w: Word(n)) -> {Word.and(n, w, Word.zero(n)) == Word.zero(n) : Word(n)}:
  match n w:
    case 0n WNil{}:
      {==}
    case 1n+p WCon{+b, +t}:
      %Equal.sym(Bool, Bool.and(b, False{}), False{}, bool_and_false_r(b)) :
        {WCon{_, Word.and(p, t, Word.zero(p))} == WCon{False{}, Word.zero(p)} : Word(1n+p)}
      %Equal.sym(Word(p), Word.and(p, t, Word.zero(p)), Word.zero(p), word_and_zero(p, t)) :
        {WCon{False{}, _} == WCon{False{}, Word.zero(p)} : Word(1n+p)}
      {==}

def u32_and_255_lt_256(a: U32) -> {U32.is_lt(U32.and(a, 255), 256) == True{} : Bool}:
  match a:
    case U32{w}:
      WCon{b0, t1} = w
      WCon{b1, t2} = t1
      WCon{b2, t3} = t2
      WCon{b3, t4} = t3
      WCon{b4, t5} = t4
      WCon{b5, t6} = t5
      WCon{b6, t7} = t6
      WCon{b7, hi24} = t7
      +hz = word_and_zero(24n, hi24)
      Equal.cong(
        Word(24n),
        Bool,
        hi => Cmp.is_lt(
          Word.cmp(32n,
            WCon{Bool.and(b0, True{}),
            WCon{Bool.and(b1, True{}),
            WCon{Bool.and(b2, True{}),
            WCon{Bool.and(b3, True{}),
            WCon{Bool.and(b4, True{}),
            WCon{Bool.and(b5, True{}),
            WCon{Bool.and(b6, True{}),
            WCon{Bool.and(b7, True{}), hi}}}}}}}},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{True{}, Word.zero(23n)}}}}}}}}}
          )
        ),
        Word.and(24n, hi24, Word.zero(24n)),
        Word.zero(24n),
        hz
      )

def lane_bit_id(lane: U64Proofs.Lane, b: Bool) -> {U64Proofs.lane_bit(lane, b) == b : Bool}:
  match lane b:
    case U64Proofs.Lane0{} False{}: {==}
    case U64Proofs.Lane0{} True{}: {==}
    case U64Proofs.Lane1{} False{}: {==}
    case U64Proofs.Lane1{} True{}: {==}
    case U64Proofs.Lane2{} False{}: {==}
    case U64Proofs.Lane2{} True{}: {==}
    case U64Proofs.Lane3{} False{}: {==}
    case U64Proofs.Lane3{} True{}: {==}

def word_map_append_id(+n: Nat, +m: Nat, +lane: U64Proofs.Lane, +w: Word(n), +t1: Word(m), +t2: Word(m), pt: {t1 == t2 : Word(m)}) ->
  {U64Proofs.word_append(n, m, U64Proofs.word_map_lane(n, lane, w), t1) == U64Proofs.word_append(n, m, w, t2) : Word(Nat.add(n, m))}:
  match n w:
    case 0n WNil{}:
      pt
    case 1n+p WCon{+b, +wt}:
      %Equal.sym(Bool, U64Proofs.lane_bit(lane, b), b, lane_bit_id(lane, b)) :
        {WCon{_, U64Proofs.word_append(p, m, U64Proofs.word_map_lane(p, lane, wt), t1)} == WCon{b, U64Proofs.word_append(p, m, wt, t2)} : Word(1n+Nat.add(p, m))}
      %Equal.sym(Word(Nat.add(p, m)), U64Proofs.word_append(p, m, U64Proofs.word_map_lane(p, lane, wt), t1), U64Proofs.word_append(p, m, wt, t2), word_map_append_id(p, m, lane, wt, t1, t2, pt)) :
        {WCon{b, _} == WCon{b, U64Proofs.word_append(p, m, wt, t2)} : Word(1n+Nat.add(p, m))}
      {==}

def u32_le4_roundtrip(+w: U32) ->
  {U64.reasm_word(U32.and(w, 255), U32.and(U32.shrn(w, 8n), 255), U32.and(U32.shrn(w, 16n), 255), U32.and(U32.shrn(w, 24n), 255)) == w : U32}:
  match w:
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
      WCon{+b31, WNil{}} = t31
      +o0 : Word(8n) = WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WNil{}}}}}}}}}
      +o1 : Word(8n) = WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}
      +o2 : Word(8n) = WCon{b16, WCon{b17, WCon{b18, WCon{b19, WCon{b20, WCon{b21, WCon{b22, WCon{b23, WNil{}}}}}}}}}
      +o3 : Word(8n) = WCon{b24, WCon{b25, WCon{b26, WCon{b27, WCon{b28, WCon{b29, WCon{b30, WCon{b31, WNil{}}}}}}}}}
      +p3 = word_map_append_id(8n, 0n, U64Proofs.Lane3{}, o3, WNil{}, WNil{}, {==})
      +p2 = word_map_append_id(8n, 8n, U64Proofs.Lane2{}, o2, U64Proofs.word_map_lane(8n, U64Proofs.Lane3{}, o3), o3, p3)
      +p1 = word_map_append_id(8n, 16n, U64Proofs.Lane1{}, o1, U64Proofs.word_append(8n, 8n, U64Proofs.word_map_lane(8n, U64Proofs.Lane2{}, o2), U64Proofs.word_map_lane(8n, U64Proofs.Lane3{}, o3)), U64Proofs.word_append(8n, 8n, o2, o3), p2)
      +p0 = word_map_append_id(8n, 24n, U64Proofs.Lane0{}, o0, U64Proofs.word_append(8n, 16n, U64Proofs.word_map_lane(8n, U64Proofs.Lane1{}, o1), U64Proofs.word_append(8n, 8n, U64Proofs.word_map_lane(8n, U64Proofs.Lane2{}, o2), U64Proofs.word_map_lane(8n, U64Proofs.Lane3{}, o3))), U64Proofs.word_append(8n, 16n, o1, U64Proofs.word_append(8n, 8n, o2, o3)), p1)
      Equal.cong(Word(32n), U32, bits => U32{bits},
        U64Proofs.word_append(8n, 24n, U64Proofs.word_map_lane(8n, U64Proofs.Lane0{}, o0), U64Proofs.word_append(8n, 16n, U64Proofs.word_map_lane(8n, U64Proofs.Lane1{}, o1), U64Proofs.word_append(8n, 8n, U64Proofs.word_map_lane(8n, U64Proofs.Lane2{}, o2), U64Proofs.word_map_lane(8n, U64Proofs.Lane3{}, o3)))),
        U64Proofs.word_append(8n, 24n, o0, U64Proofs.word_append(8n, 16n, o1, U64Proofs.word_append(8n, 8n, o2, o3))), p0)

def bytes_ok_cons8(+a0: U32, +a1: U32, +a2: U32, +a3: U32, +a4: U32, +a5: U32, +a6: U32, +a7: U32, +rest: +List<U32>,
  hr: {Validated.bytes_ok(rest) == True{} : Bool}) ->
  {Validated.bytes_ok(U32.and(a0, 255) <> U32.and(a1, 255) <> U32.and(a2, 255) <> U32.and(a3, 255) <> U32.and(a4, 255) <> U32.and(a5, 255) <> U32.and(a6, 255) <> U32.and(a7, 255) <> rest) == True{} : Bool}:
  %Equal.sym(Bool, U32.is_lt(U32.and(a0, 255), 256), True{}, u32_and_255_lt_256(a0)) :
    {Validated.bytes_ok.go(U32.and(a1, 255) <> U32.and(a2, 255) <> U32.and(a3, 255) <> U32.and(a4, 255) <> U32.and(a5, 255) <> U32.and(a6, 255) <> U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a1, 255), 256), True{}, u32_and_255_lt_256(a1)) :
    {Validated.bytes_ok.go(U32.and(a2, 255) <> U32.and(a3, 255) <> U32.and(a4, 255) <> U32.and(a5, 255) <> U32.and(a6, 255) <> U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a2, 255), 256), True{}, u32_and_255_lt_256(a2)) :
    {Validated.bytes_ok.go(U32.and(a3, 255) <> U32.and(a4, 255) <> U32.and(a5, 255) <> U32.and(a6, 255) <> U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a3, 255), 256), True{}, u32_and_255_lt_256(a3)) :
    {Validated.bytes_ok.go(U32.and(a4, 255) <> U32.and(a5, 255) <> U32.and(a6, 255) <> U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a4, 255), 256), True{}, u32_and_255_lt_256(a4)) :
    {Validated.bytes_ok.go(U32.and(a5, 255) <> U32.and(a6, 255) <> U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a5, 255), 256), True{}, u32_and_255_lt_256(a5)) :
    {Validated.bytes_ok.go(U32.and(a6, 255) <> U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a6, 255), 256), True{}, u32_and_255_lt_256(a6)) :
    {Validated.bytes_ok.go(U32.and(a7, 255) <> rest, _) == True{} : Bool}
  %Equal.sym(Bool, U32.is_lt(U32.and(a7, 255), 256), True{}, u32_and_255_lt_256(a7)) :
    {Validated.bytes_ok.go(rest, _) == True{} : Bool}
  hr

def u64_to_le_bytes_ok(+x: U64.U64) -> {Validated.bytes_ok(U64.to_le_bytes(x)) == True{} : Bool}:
  match x:
    case U64.U64{+lo, +hi}:
      bytes_ok_cons8(lo, U32.shrn(lo, 8n), U32.shrn(lo, 16n), U32.shrn(lo, 24n),
        hi, U32.shrn(hi, 8n), U32.shrn(hi, 16n), U32.shrn(hi, 24n), Nil{}, {==})

def u64_to_be_bytes_ok(+x: U64.U64) -> {Validated.bytes_ok(U64.to_be_bytes(x)) == True{} : Bool}:
  match x:
    case U64.U64{+lo, +hi}:
      bytes_ok_cons8(U32.shrn(hi, 24n), U32.shrn(hi, 16n), U32.shrn(hi, 8n), hi,
        U32.shrn(lo, 24n), U32.shrn(lo, 16n), U32.shrn(lo, 8n), lo, Nil{}, {==})

def u64_le_roundtrip(+x: U64.U64) -> {U64.from_le_bytes(U64.to_le_bytes(x)) == Some{x} : Maybe<U64.U64>}:
  match x:
    case U64.U64{+lo, +hi}:
      +bok = Equal.sym(Bool, Validated.bytes_ok(U64.to_le_bytes(U64.U64{lo, hi})), True{}, u64_to_le_bytes_ok(U64.U64{lo, hi}))
      %bok : {U64.from_le_maybe(_, U64.to_le_bytes(U64.U64{lo, hi})) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      +elo = Equal.sym(U32, U64.reasm_word(U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255)), lo, u32_le4_roundtrip(lo))
      +ehi = Equal.sym(U32, U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)), hi, u32_le4_roundtrip(hi))
      %elo : {Some{U64.U64{_, U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255))}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      %ehi : {Some{U64.U64{lo, _}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      {==}

def u64_be_roundtrip(+x: U64.U64) -> {U64.from_be_bytes(U64.to_be_bytes(x)) == Some{x} : Maybe<U64.U64>}:
  match x:
    case U64.U64{+lo, +hi}:
      +bok = Equal.sym(Bool, Validated.bytes_ok(U64.to_be_bytes(U64.U64{lo, hi})), True{}, u64_to_be_bytes_ok(U64.U64{lo, hi}))
      %bok : {U64.from_be_maybe(_, U64.to_be_bytes(U64.U64{lo, hi})) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      +elo = Equal.sym(U32, U64.reasm_word(U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255)), lo, u32_le4_roundtrip(lo))
      +ehi = Equal.sym(U32, U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)), hi, u32_le4_roundtrip(hi))
      %elo : {Some{U64.U64{_, U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255))}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      %ehi : {Some{U64.U64{lo, _}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      {==}

def u256_to_le_bytes_valid(+x: HC.U256) -> {Validated.bytes_ok(HC.u256_to_le_bytes(x)) == True{} : Bool}:
  match x:
    case HC.U256{U64.U64{+l0, +h0}, U64.U64{+l1, +h1}, U64.U64{+l2, +h2}, U64.U64{+l3, +h3}}:
      +p3 = bytes_ok_cons8(l3, U32.shrn(l3, 8n), U32.shrn(l3, 16n), U32.shrn(l3, 24n), h3, U32.shrn(h3, 8n), U32.shrn(h3, 16n), U32.shrn(h3, 24n), Nil{}, {==})
      +p2 = bytes_ok_cons8(l2, U32.shrn(l2, 8n), U32.shrn(l2, 16n), U32.shrn(l2, 24n), h2, U32.shrn(h2, 8n), U32.shrn(h2, 16n), U32.shrn(h2, 24n), U64.to_le_bytes(U64.U64{l3, h3}), p3)
      +p1 = bytes_ok_cons8(l1, U32.shrn(l1, 8n), U32.shrn(l1, 16n), U32.shrn(l1, 24n), h1, U32.shrn(h1, 8n), U32.shrn(h1, 16n), U32.shrn(h1, 24n), List.append(&2, U32, U64.to_le_bytes(U64.U64{l2, h2}), U64.to_le_bytes(U64.U64{l3, h3})), p2)
      bytes_ok_cons8(l0, U32.shrn(l0, 8n), U32.shrn(l0, 16n), U32.shrn(l0, 24n), h0, U32.shrn(h0, 8n), U32.shrn(h0, 16n), U32.shrn(h0, 24n), List.append(&2, U32, U64.to_le_bytes(U64.U64{l1, h1}), List.append(&2, U32, U64.to_le_bytes(U64.U64{l2, h2}), U64.to_le_bytes(U64.U64{l3, h3}))), p1)

def u256_le32_roundtrip(+x: HC.U256) -> {HC.u256_from_le_bytes(HC.u256_to_le_bytes(x)) == Some{x} : Maybe<HC.U256>}:
  match x:
    case HC.U256{U64.U64{+l0, +h0}, U64.U64{+l1, +h1}, U64.U64{+l2, +h2}, U64.U64{+l3, +h3}}:
      +w0 : U64.U64 = U64.U64{l0, h0}
      +w1 : U64.U64 = U64.U64{l1, h1}
      +w2 : U64.U64 = U64.U64{l2, h2}
      +w3 : U64.U64 = U64.U64{l3, h3}
      +r3 = U64.to_le_bytes(w3)
      +r2 = List.append(&2, U32, U64.to_le_bytes(w2), r3)
      +r1 = List.append(&2, U32, U64.to_le_bytes(w1), r2)
      %Equal.sym(Maybe<U64.U64>, U64.from_le_bytes(U64.to_le_bytes(w0)), Some{w0}, u64_le_roundtrip(w0)) :
        {HC.u256_from_le_bytes.w0(_, r1) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      %Equal.sym(Maybe<U64.U64>, U64.from_le_bytes(U64.to_le_bytes(w1)), Some{w1}, u64_le_roundtrip(w1)) :
        {HC.u256_from_le_bytes.w1(w0, _, r2) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      %Equal.sym(Maybe<U64.U64>, U64.from_le_bytes(U64.to_le_bytes(w2)), Some{w2}, u64_le_roundtrip(w2)) :
        {HC.u256_from_le_bytes.w2(w0, w1, _, r3) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      %Equal.sym(Maybe<U64.U64>, U64.from_le_bytes(r3), Some{w3}, u64_le_roundtrip(w3)) :
        {HC.u256_from_le_bytes.w3(w0, w1, w2, _) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      {==}

def u256_be32_roundtrip(+x: HC.U256) -> {HC.u256_from_be_bytes(HC.u256_to_be_bytes(x)) == Some{x} : Maybe<HC.U256>}:
  match x:
    case HC.U256{U64.U64{+l0, +h0}, U64.U64{+l1, +h1}, U64.U64{+l2, +h2}, U64.U64{+l3, +h3}}:
      +w0 : U64.U64 = U64.U64{l0, h0}
      +w1 : U64.U64 = U64.U64{l1, h1}
      +w2 : U64.U64 = U64.U64{l2, h2}
      +w3 : U64.U64 = U64.U64{l3, h3}
      +r0 = U64.to_be_bytes(w0)
      +r1 = List.append(&2, U32, U64.to_be_bytes(w1), r0)
      +r2 = List.append(&2, U32, U64.to_be_bytes(w2), r1)
      %Equal.sym(Maybe<U64.U64>, U64.from_be_bytes(U64.to_be_bytes(w3)), Some{w3}, u64_be_roundtrip(w3)) :
        {HC.u256_from_be_bytes.w3(_, r2) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      %Equal.sym(Maybe<U64.U64>, U64.from_be_bytes(U64.to_be_bytes(w2)), Some{w2}, u64_be_roundtrip(w2)) :
        {HC.u256_from_be_bytes.w2(w3, _, r1) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      %Equal.sym(Maybe<U64.U64>, U64.from_be_bytes(U64.to_be_bytes(w1)), Some{w1}, u64_be_roundtrip(w1)) :
        {HC.u256_from_be_bytes.w1(w3, w2, _, r0) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      %Equal.sym(Maybe<U64.U64>, U64.from_be_bytes(r0), Some{w0}, u64_be_roundtrip(w0)) :
        {HC.u256_from_be_bytes.w0(w3, w2, w1, _) == Some{HC.U256{w0, w1, w2, w3}} : Maybe<HC.U256>}
      {==}

# ------------------------------------------------------------------------------
# Protocol & Bitcoin Consensus Header-Chain Invariants
# ------------------------------------------------------------------------------

def block_work_invalid_bits(+bits: U32, h: {Spv.compact_target(bits) == None{} : Maybe<+List<U32>>}) ->
  {HC.block_work(bits) == Fail{HC.SpvError{Spv.InsufficientWork{}}} : Result<&2, &2, HC.HeaderChainError, HC.U256>}:
  %Equal.sym(Maybe<+List<U32>>, Spv.compact_target(bits), None{}, h) :
    {HC.block_work.target(_) == Fail{HC.SpvError{Spv.InsufficientWork{}}} : Result<&2, &2, HC.HeaderChainError, HC.U256>}
  {==}

def block_work_div_add_positive(+target: HC.U256, rden: Result<&2, &2, HC.HeaderChainError, HC.U256>, +w: HC.U256,
  ok: {HC.block_work.div_add(target, rden) == Done{w} : Result<&2, &2, HC.HeaderChainError, HC.U256>}) ->
  {HC.is_nonzero_u256(w) == True{} : Bool}:
  match rden ok:
    case Fail{_} e:
      absurd_false_true({HC.is_nonzero_u256(w) == True{} : Bool},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.U256>, Bool, res_is_done, Fail{HC.SpvError{Spv.InsufficientWork{}}}, Done{w}, e))
    case Done{den} e:
      add_one_nonzero(HC.div_u256(HC.not_u256(target), den), w, e)

def block_work_decoded_positive(m: Maybe<HC.U256>, +w: HC.U256,
  ok: {HC.block_work.decoded(m) == Done{w} : Result<&2, &2, HC.HeaderChainError, HC.U256>}) ->
  {HC.is_nonzero_u256(w) == True{} : Bool}:
  match m ok:
    case None{} e:
      absurd_false_true({HC.is_nonzero_u256(w) == True{} : Bool},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.U256>, Bool, res_is_done, Fail{HC.SpvError{Spv.InsufficientWork{}}}, Done{w}, e))
    case Some{+target} e:
      block_work_div_add_positive(target, HC.add_u256(target, HC.u256_one()), w, e)

def block_work_target_positive(mt: Maybe<+List<U32>>, +w: HC.U256,
  ok: {HC.block_work.target(mt) == Done{w} : Result<&2, &2, HC.HeaderChainError, HC.U256>}) ->
  {HC.is_nonzero_u256(w) == True{} : Bool}:
  match mt ok:
    case None{} e:
      absurd_false_true({HC.is_nonzero_u256(w) == True{} : Bool},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.U256>, Bool, res_is_done, Fail{HC.SpvError{Spv.InsufficientWork{}}}, Done{w}, e))
    case Some{bs} e:
      block_work_decoded_positive(HC.u256_from_le_bytes(bs), w, e)

def block_work_strictly_positive(+bits: U32, +w: HC.U256,
  ok: {HC.block_work(bits) == Done{w} : Result<&2, &2, HC.HeaderChainError, HC.U256>}) ->
  {HC.is_nonzero_u256(w) == True{} : Bool}:
  block_work_target_positive(Spv.compact_target(bits), w, ok)

def step_res_tip_work(fallback: HC.U256, res: Result<&2, &2, HC.HeaderChainError, HC.StepOk>) -> HC.U256:
  match res:
    case Done{HC.StepOk{t, _}}: HC.tip_work(t)
    case Fail{_}: fallback

def batch_res_tip_work(fallback: HC.U256, res: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>) -> HC.U256:
  match res:
    case Done{HC.BatchExtended{t, _, _}}: HC.tip_work(t)
    case Fail{_}: fallback

def is_keep_current(d: HC.ForkDecision) -> Bool:
  match d:
    case HC.KeepCurrent{_, _}: True{}
    case HC.ReorgTo{_, _, _}: False{}

def fork_res_is_keep(res: Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>) -> Bool:
  match res:
    case Done{d}: is_keep_current(d)
    case Fail{_}: False{}

def done_fork(d: HC.ForkDecision) -> Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>:
  Done{d}

# Every accepted extend_step_trusted strictly increases cumulative_work!
def extend_step_total_gt(+nh: U64.U64, +nid: +List<U32>, +cw: HC.U256, +w: HC.U256,
  r: Result<&2, &2, HC.HeaderChainError, HC.U256>,
  er: {HC.add_u256(cw, w) == r : Result<&2, &2, HC.HeaderChainError, HC.U256>},
  nz: {HC.is_nonzero_u256(w) == True{} : Bool},
  +ntip: HC.ChainTip, +out_w: HC.U256,
  ok: {HC.extend_step.total(nh, nid, w, r) == Done{HC.StepOk{ntip, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.StepOk>})
  -> {HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp}:
  match r er ok:
    case Fail{fe} _ e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.StepOk>, Bool, step_is_done, Fail{fe}, Done{HC.StepOk{ntip, out_w}}, e))
    case Done{+total} er1 e:
      +etip = Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.StepOk>, HC.U256, step_res_tip_work(total),
        Done{HC.StepOk{HC.ChainTip{nh, nid, total}, w}}, Done{HC.StepOk{ntip, out_w}}, e)
      %etip :
        {HC.cmp_u256(_, cw) == GT{} : Cmp}
      u256_add_strict_monotonic(cw, w, total, nz, er1)

def extend_step_work_gt(+nh: U64.U64, +nid: +List<U32>, +cw: HC.U256, +bits: U32,
  r: Result<&2, &2, HC.HeaderChainError, HC.U256>,
  er: {HC.block_work(bits) == r : Result<&2, &2, HC.HeaderChainError, HC.U256>},
  +ntip: HC.ChainTip, +out_w: HC.U256,
  ok: {HC.extend_step.work(nh, nid, cw, r) == Done{HC.StepOk{ntip, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.StepOk>})
  -> {HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp}:
  match r er ok:
    case Fail{fe} _ e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.StepOk>, Bool, step_is_done, Fail{fe}, Done{HC.StepOk{ntip, out_w}}, e))
    case Done{+w} er1 e:
      extend_step_total_gt(nh, nid, cw, w, HC.add_u256(cw, w), {==}, block_work_strictly_positive(bits, w, er1), ntip, out_w, e)

def extend_step_height_gt(+nid: +List<U32>, +cw: HC.U256, +bits: U32,
  r: Result<&2, &2, HC.HeaderChainError, U64.U64>,
  +ntip: HC.ChainTip, +out_w: HC.U256,
  ok: {HC.extend_step.height(nid, cw, bits, r) == Done{HC.StepOk{ntip, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.StepOk>})
  -> {HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp}:
  match r ok:
    case Fail{fe} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.StepOk>, Bool, step_is_done, Fail{fe}, Done{HC.StepOk{ntip, out_w}}, e))
    case Done{+nh} e:
      extend_step_work_gt(nh, nid, cw, bits, HC.block_work(bits), {==}, ntip, out_w, e)

def extend_step_pow_gt(+ch: U64.U64, +cw: HC.U256, +bits: U32,
  r: Result<&2, &2, Spv.SpvError, +List<U32>>,
  +ntip: HC.ChainTip, +out_w: HC.U256,
  ok: {HC.extend_step.pow(ch, cw, bits, r) == Done{HC.StepOk{ntip, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.StepOk>})
  -> {HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp}:
  match r ok:
    case Fail{fe} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.StepOk>, Bool, step_is_done, Fail{HC.SpvError{fe}}, Done{HC.StepOk{ntip, out_w}}, e))
    case Done{+nid} e:
      extend_step_height_gt(nid, cw, bits, HC.inc_height(ch), ntip, out_w, e)

def extend_step_linked_gt(+ch: U64.U64, +cw: HC.U256, +h: Spv.BlockHeader, +bits: U32,
  linked: Bool, +ntip: HC.ChainTip, +out_w: HC.U256,
  ok: {HC.extend_step.linked(ch, cw, h, bits, linked) == Done{HC.StepOk{ntip, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.StepOk>})
  -> {HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp}:
  match linked ok:
    case False{} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ntip), cw) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.StepOk>, Bool, step_is_done, Fail{HC.SpvError{Spv.BrokenLink{}}}, Done{HC.StepOk{ntip, out_w}}, e))
    case True{} e:
      extend_step_pow_gt(ch, cw, bits, Spv.pow_header_id(h), ntip, out_w, e)

def extend_step_trusted_gt(+tip: HC.ChainTip, +h: Spv.BlockHeader, +ntip: HC.ChainTip, +out_w: HC.U256,
  ok: {HC.extend_step_trusted(tip, h) == Done{HC.StepOk{ntip, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.StepOk>})
  -> {HC.cmp_u256(HC.tip_work(ntip), HC.tip_work(tip)) == GT{} : Cmp}:
  match tip h ok:
    case HC.ChainTip{+ch, +cid, +cw} Spv.BlockHeader{+v, +prev, +root, +ts, +bits, +nonce} e:
      extend_step_linked_gt(ch, cw, Spv.BlockHeader{v, prev, root, ts, bits, nonce}, bits, Spv.hash_eq(prev, cid, True{}), ntip, out_w, e)

# Step over extend_batch_step preserves strict work increase
def extend_batch_acc_gt(+tip: HC.ChainTip, +ntip: HC.ChainTip, +cnt1: U64.U64,
  r: Result<&2, &2, HC.HeaderChainError, HC.U256>,
  hgt: {HC.cmp_u256(HC.tip_work(ntip), HC.tip_work(tip)) == GT{} : Cmp},
  +out_tip: HC.ChainTip, +out_cnt: U64.U64, +out_w: HC.U256,
  ok: {HC.extend_batch_step.acc(ntip, cnt1, r) == Done{HC.BatchExtended{out_tip, out_cnt, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp}:
  match r ok:
    case Fail{fe} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, Bool, batch_is_done, Fail{fe}, Done{HC.BatchExtended{out_tip, out_cnt, out_w}}, e))
    case Done{+acc1} e:
      +eb = Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, HC.U256, batch_res_tip_work(HC.tip_work(ntip)),
        Done{HC.BatchExtended{ntip, cnt1, acc1}}, Done{HC.BatchExtended{out_tip, out_cnt, out_w}}, e)
      %eb :
        {HC.cmp_u256(_, HC.tip_work(tip)) == GT{} : Cmp}
      hgt

def extend_batch_cnt_gt(+tip: HC.ChainTip, +ntip: HC.ChainTip, +acc_w: HC.U256, +w: HC.U256,
  r: Result<&2, &2, HC.HeaderChainError, U64.U64>,
  hgt: {HC.cmp_u256(HC.tip_work(ntip), HC.tip_work(tip)) == GT{} : Cmp},
  +out_tip: HC.ChainTip, +out_cnt: U64.U64, +out_w: HC.U256,
  ok: {HC.extend_batch_step.cnt(ntip, acc_w, w, r) == Done{HC.BatchExtended{out_tip, out_cnt, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp}:
  match r ok:
    case Fail{fe} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, Bool, batch_is_done, Fail{fe}, Done{HC.BatchExtended{out_tip, out_cnt, out_w}}, e))
    case Done{+cnt1} e:
      extend_batch_acc_gt(tip, ntip, cnt1, HC.add_u256(acc_w, w), hgt, out_tip, out_cnt, out_w, e)

def extend_batch_step_gt(+tip: HC.ChainTip, +cnt: U64.U64, +acc_w: HC.U256, +h: Spv.BlockHeader,
  r: Result<&2, &2, HC.HeaderChainError, HC.StepOk>,
  er: {HC.extend_step_trusted(tip, h) == r : Result<&2, &2, HC.HeaderChainError, HC.StepOk>},
  +out_tip: HC.ChainTip, +out_cnt: U64.U64, +out_w: HC.U256,
  ok: {HC.extend_batch_step.unpack(cnt, acc_w, r) == Done{HC.BatchExtended{out_tip, out_cnt, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp}:
  match r er ok:
    case Fail{fe} _ e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, Bool, batch_is_done, Fail{fe}, Done{HC.BatchExtended{out_tip, out_cnt, out_w}}, e))
    case Done{HC.StepOk{+ntip, +w}} er1 e:
      extend_batch_cnt_gt(tip, ntip, acc_w, w, HC.inc_height(cnt), extend_step_trusted_gt(tip, h, ntip, w, er1), out_tip, out_cnt, out_w, e)

def extend_batch_step_strict_gt(+tip: HC.ChainTip, +cnt: U64.U64, +acc_w: HC.U256, +h: Spv.BlockHeader,
  +out_tip: HC.ChainTip, +out_cnt: U64.U64, +out_w: HC.U256,
  ok: {HC.extend_batch_step(tip, cnt, acc_w, h) == Done{HC.BatchExtended{out_tip, out_cnt, out_w}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(out_tip), HC.tip_work(tip)) == GT{} : Cmp}:
  extend_batch_step_gt(tip, cnt, acc_w, h, HC.extend_step_trusted(tip, h), {==}, out_tip, out_cnt, out_w, ok)

# Structural induction over arbitrary header lists:
# if `acc` is already strictly above `base_work` (or Fails), any successful fold
# `extend_many.go(hs, acc) == Done{BatchExtended{final_tip, ...}}` stays strictly above `base_work`!
def AccGt(acc: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, base_w: HC.U256) -> Type:
  match acc:
    case Fail{_}:
      Unit
    case Done{HC.BatchExtended{t, _, _}}:
      {HC.cmp_u256(HC.tip_work(t), base_w) == GT{} : Cmp}

def batch_step_acc_gt(+t: HC.ChainTip, +c: U64.U64, +w: HC.U256, +h: Spv.BlockHeader, +base_w: HC.U256,
  ht_gt: {HC.cmp_u256(HC.tip_work(t), base_w) == GT{} : Cmp},
  r: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>,
  er: {HC.extend_batch_step(t, c, w, h) == r : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>}) -> AccGt(r, base_w):
  match r er:
    case Fail{_} _:
      Unit{}
    case Done{HC.BatchExtended{+t1, +c1, +w1}} e1:
      u256_cmp_gt_trans(HC.tip_work(t1), HC.tip_work(t), base_w, extend_batch_step_strict_gt(t, c, w, h, t1, c1, w1, e1), ht_gt)

def batch_step_first_acc_gt(+tip: HC.ChainTip, +h: Spv.BlockHeader,
  r: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>,
  er: {HC.extend_batch_step(tip, HC.u64_zero(), HC.u256_zero(), h) == r : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>}) -> AccGt(r, HC.tip_work(tip)):
  match r er:
    case Fail{_} _:
      Unit{}
    case Done{HC.BatchExtended{+t1, +c1, +w1}} e1:
      extend_batch_step_strict_gt(tip, HC.u64_zero(), HC.u256_zero(), h, t1, c1, w1, e1)

def extend_many_preserves_gt(+hs: +List<Spv.BlockHeader>, +base_w: HC.U256,
  acc: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>,
  hacc: AccGt(acc, base_w),
  +ftip: HC.ChainTip, +fcnt: U64.U64, +fw: HC.U256,
  ok: {HC.extend_many.go(hs, acc) == Done{HC.BatchExtended{ftip, fcnt, fw}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(ftip), base_w) == GT{} : Cmp}:
  match hs acc hacc ok:
    case _ Fail{fe} _ e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ftip), base_w) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, Bool, batch_is_done, Fail{fe}, Done{HC.BatchExtended{ftip, fcnt, fw}}, e))
    case Nil{} Done{HC.BatchExtended{+t, +c, +w}} ht_gt e:
      +eb = Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, HC.U256, batch_res_tip_work(HC.tip_work(t)),
        Done{HC.BatchExtended{t, c, w}}, Done{HC.BatchExtended{ftip, fcnt, fw}}, e)
      %eb :
        {HC.cmp_u256(_, base_w) == GT{} : Cmp}
      ht_gt
    case Con{+h, +rest} Done{HC.BatchExtended{+t, +c, +w}} ht_gt e:
      extend_many_preserves_gt(rest, base_w, HC.extend_batch_step(t, c, w, h),
        batch_step_acc_gt(t, c, w, h, base_w, ht_gt, HC.extend_batch_step(t, c, w, h), {==}),
        ftip, fcnt, fw, e)

def extend_tip_strict_work_increase.nonempty(+tip: HC.ChainTip, +hs: +List<Spv.BlockHeader>,
  +ftip: HC.ChainTip, +fcnt: U64.U64, +fw: HC.U256,
  ok: {HC.extend_tip.nonempty(tip, hs) == Done{HC.BatchExtended{ftip, fcnt, fw}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(tip)) == GT{} : Cmp}:
  match hs ok:
    case Nil{} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(tip)) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, Bool, batch_is_done, Fail{HC.EmptyHeaders{}}, Done{HC.BatchExtended{ftip, fcnt, fw}}, e))
    case Con{+h, +rest} e:
      extend_many_preserves_gt(rest, HC.tip_work(tip), HC.extend_batch_step(tip, HC.u64_zero(), HC.u256_zero(), h),
        batch_step_first_acc_gt(tip, h, HC.extend_batch_step(tip, HC.u64_zero(), HC.u256_zero(), h), {==}),
        ftip, fcnt, fw, e)

def extend_tip_strict_work_increase.check(+tip: HC.ChainTip, +hs: +List<Spv.BlockHeader>, valid: Bool,
  +ftip: HC.ChainTip, +fcnt: U64.U64, +fw: HC.U256,
  ok: {HC.extend_tip.check(tip, hs, valid) == Done{HC.BatchExtended{ftip, fcnt, fw}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(tip)) == GT{} : Cmp}:
  match valid ok:
    case False{} e:
      absurd_false_true({HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(tip)) == GT{} : Cmp},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, Bool, batch_is_done, Fail{HC.InvalidTip{}}, Done{HC.BatchExtended{ftip, fcnt, fw}}, e))
    case True{} e:
      extend_tip_strict_work_increase.nonempty(tip, hs, ftip, fcnt, fw, e)

def extend_tip_strict_work_increase(+tip: HC.ChainTip, +hs: +List<Spv.BlockHeader>,
  +ftip: HC.ChainTip, +fcnt: U64.U64, +fw: HC.U256,
  ok: {HC.extend_tip(tip, hs) == Done{HC.BatchExtended{ftip, fcnt, fw}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(tip)) == GT{} : Cmp}:
  extend_tip_strict_work_increase.check(tip, hs, HC.valid_tip(tip), ftip, fcnt, fw, ok)

# Compare_fork with empty candidate branch NEVER reorgs (always KeepCurrent on success)!
def fork_res_is_done(r: Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def extend_many_from_not_lt(+anc: HC.ChainTip, +hs: +List<Spv.BlockHeader>,
  +ftip: HC.ChainTip, +fcnt: U64.U64, +fw: HC.U256,
  ok: {HC.extend_many_from(anc, hs) == Done{HC.BatchExtended{ftip, fcnt, fw}} : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>})
  -> {cmp_is_gt_fn(HC.cmp_u256(HC.tip_work(anc), HC.tip_work(ftip))) == False{} : Bool}:
  match hs ok:
    case Nil{} e:
      +eb = Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.BatchResult>, HC.U256, batch_res_tip_work(HC.tip_work(anc)),
        Done{HC.BatchExtended{anc, HC.u64_zero(), HC.u256_zero()}}, Done{HC.BatchExtended{ftip, fcnt, fw}}, e)
      %eb :
        {cmp_is_gt_fn(HC.cmp_u256(HC.tip_work(anc), _)) == False{} : Bool}
      %Equal.sym(Cmp, HC.cmp_u256(HC.tip_work(anc), HC.tip_work(anc)), EQ{}, u256_cmp_refl(HC.tip_work(anc))) :
        {cmp_is_gt_fn(_) == False{} : Bool}
      {==}
    case Con{+h, +rest} e:
      +hgt = extend_many_preserves_gt(rest, HC.tip_work(anc), HC.extend_batch_step(anc, HC.u64_zero(), HC.u256_zero(), h),
        batch_step_first_acc_gt(anc, h, HC.extend_batch_step(anc, HC.u64_zero(), HC.u256_zero(), h), {==}),
        ftip, fcnt, fw, e)
      +hgt_w = Equal.trans(Cmp, Word.cmp(256n, u256_to_word256(HC.tip_work(ftip)), u256_to_word256(HC.tip_work(anc))), HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(anc)), GT{},
        Equal.sym(Cmp, HC.cmp_u256(HC.tip_work(ftip), HC.tip_work(anc)), Word.cmp(256n, u256_to_word256(HC.tip_work(ftip)), u256_to_word256(HC.tip_work(anc))), u256_cmp_eq_word256(HC.tip_work(ftip), HC.tip_work(anc))), hgt)
      +hlt_w = Equal.trans(Cmp, Word.cmp(256n, u256_to_word256(HC.tip_work(anc)), u256_to_word256(HC.tip_work(ftip))), cmp_flip(Word.cmp(256n, u256_to_word256(HC.tip_work(ftip)), u256_to_word256(HC.tip_work(anc)))), LT{},
        Equal.sym(Cmp, cmp_flip(Word.cmp(256n, u256_to_word256(HC.tip_work(ftip)), u256_to_word256(HC.tip_work(anc)))), Word.cmp(256n, u256_to_word256(HC.tip_work(anc)), u256_to_word256(HC.tip_work(ftip))), word_cmp_flip(256n, u256_to_word256(HC.tip_work(ftip)), u256_to_word256(HC.tip_work(anc)))),
        Equal.cong(Cmp, Cmp, cmp_flip, Word.cmp(256n, u256_to_word256(HC.tip_work(ftip)), u256_to_word256(HC.tip_work(anc))), GT{}, hgt_w))
      +hlt = Equal.trans(Cmp, HC.cmp_u256(HC.tip_work(anc), HC.tip_work(ftip)), Word.cmp(256n, u256_to_word256(HC.tip_work(anc)), u256_to_word256(HC.tip_work(ftip))), LT{},
        u256_cmp_eq_word256(HC.tip_work(anc), HC.tip_work(ftip)), hlt_w)
      %Equal.sym(Cmp, HC.cmp_u256(HC.tip_work(anc), HC.tip_work(ftip)), LT{}, hlt) :
        {cmp_is_gt_fn(_) == False{} : Bool}
      {==}

def decide_fork_cmp_not_gt(ah: U64.U64, det: U64.U64, cur: HC.ChainTip, cand: HC.ChainTip,
  ord: Cmp, ngt: {cmp_is_gt_fn(ord) == False{} : Bool}) ->
  {HC.decide_fork.cmp(ah, det, cur, cand, ord) == HC.KeepCurrent{cur, cand} : HC.ForkDecision}:
  match ord ngt:
    case LT{} _: {==}
    case EQ{} _: {==}
    case GT{} e:
      absurd_true_false({HC.decide_fork.cmp(ah, det, cur, cand, GT{}) == HC.KeepCurrent{cur, cand} : HC.ForkDecision}, e)

def decide_fork_not_gt_keeps(+ah: U64.U64, +det: U64.U64, +cur: HC.ChainTip, +cand: HC.ChainTip,
  +ord: Cmp, eord: {HC.cmp_u256(HC.tip_work(cand), HC.tip_work(cur)) == ord : Cmp},
  ngt: {cmp_is_gt_fn(ord) == False{} : Bool}) ->
  {HC.decide_fork(ah, det, cur, cand) == HC.KeepCurrent{cur, cand} : HC.ForkDecision}:
  %Equal.sym(Cmp, HC.cmp_u256(HC.tip_work(cand), HC.tip_work(cur)), ord, eord) :
    {HC.decide_fork.cmp(ah, det, cur, cand, _) == HC.KeepCurrent{cur, cand} : HC.ForkDecision}
  decide_fork_cmp_not_gt(ah, det, cur, cand, ord, ngt)

def compare_fork_empty_cand_keeps.cur(+anc: HC.ChainTip, +cur_hs: +List<Spv.BlockHeader>,
  rcur: Result<&2, &2, HC.HeaderChainError, HC.BatchResult>,
  er: {HC.extend_many_from(anc, cur_hs) == rcur : Result<&2, &2, HC.HeaderChainError, HC.BatchResult>},
  +dec: HC.ForkDecision,
  ok: {HC.compare_fork.cur(anc, Nil{}, rcur) == Done{dec} : Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>})
  -> {is_keep_current(dec) == True{} : Bool}:
  match rcur er ok:
    case Fail{fe} _ e:
      absurd_false_true({is_keep_current(dec) == True{} : Bool},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>, Bool, fork_res_is_done, Fail{fe}, Done{dec}, e))
    case Done{HC.BatchExtended{+ctip, +det, +cw}} er1 e:
      +ngt = extend_many_from_not_lt(anc, cur_hs, ctip, det, cw, er1)
      +ek = decide_fork_not_gt_keeps(HC.tip_height(anc), det, ctip, anc, HC.cmp_u256(HC.tip_work(anc), HC.tip_work(ctip)), {==}, ngt)
      +e2 = Equal.trans(Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>, Done{HC.KeepCurrent{ctip, anc}}, Done{HC.decide_fork(HC.tip_height(anc), det, ctip, anc)}, Done{dec},
        Equal.cong(HC.ForkDecision, Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>, done_fork, HC.KeepCurrent{ctip, anc}, HC.decide_fork(HC.tip_height(anc), det, ctip, anc),
          Equal.sym(HC.ForkDecision, HC.decide_fork(HC.tip_height(anc), det, ctip, anc), HC.KeepCurrent{ctip, anc}, ek)), e)
      Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>, Bool, fork_res_is_keep,
        Done{dec}, Done{HC.KeepCurrent{ctip, anc}},
        Equal.sym(Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>, Done{HC.KeepCurrent{ctip, anc}}, Done{dec}, e2))

def compare_fork_empty_cand_keeps.check(+anc: HC.ChainTip, +cur_hs: +List<Spv.BlockHeader>, valid: Bool,
  +dec: HC.ForkDecision,
  ok: {HC.compare_fork.check(anc, cur_hs, Nil{}, valid) == Done{dec} : Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>})
  -> {is_keep_current(dec) == True{} : Bool}:
  match valid ok:
    case False{} e:
      absurd_false_true({is_keep_current(dec) == True{} : Bool},
        Equal.cong(Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>, Bool, fork_res_is_done, Fail{HC.InvalidTip{}}, Done{dec}, e))
    case True{} e:
      compare_fork_empty_cand_keeps.cur(anc, cur_hs, HC.extend_many_from(anc, cur_hs), {==}, dec, e)

def compare_fork_empty_cand_keeps(+anc: HC.ChainTip, +cur_hs: +List<Spv.BlockHeader>,
  +dec: HC.ForkDecision,
  ok: {HC.compare_fork(anc, cur_hs, Nil{}) == Done{dec} : Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>})
  -> {is_keep_current(dec) == True{} : Bool}:
  compare_fork_empty_cand_keeps.check(anc, cur_hs, HC.valid_tip(anc), dec, ok)
