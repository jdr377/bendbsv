import Base

# ==============================================================================
# Word proof support (bsv-plan-proof-word-bridge)
#
# Primitive, type-indexed word/byte lemmas shared by the law corpus. All
# quantified laws and their proofs live in LAWS.bend / PROOF.bend per repo
# convention (alias WordProofs); this module hosts the byte-list equality
# WORKER named by bsv_plan_proof_byte_list_eq_refl's statement.
#
# The worker intentionally duplicates the five-line shape of Baskets.byte_eq
# rather than import a wallet-layer module from the primitive layer. Baskets
# may delegate to this in a later refactor; do not widen the dependency yet.
# ==============================================================================

# Decision procedure: byte-list equality, structural on the left list.
def bytes_eq(xs: +List<U32>, ys: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          True{}
        case Con{h, t}:
          False{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          Bool.and(U32.is_eq(h, h2), bytes_eq(t, t2))

# ==============================================================================
# Binary Word(n) Ring, Carry, Splitting, and Order Library
# (bsv-plan-scalar-row-proof)
#
# All proofs operate structurally on fixed binary Word(n) (LSB-first).
# Nat is used exclusively as bit-width index n, never as a numeric magnitude.
# ==============================================================================

def bool_code(b: Bool, P: Type) -> Type:
  match b:
    case True{}: P
    case False{}: Unit

def absurd_false_eq_true(-P: Type, e: {False{} == True{} : Bool}) -> P:
  %e : bool_code(_, P)
  Unit{}

def absurd_true_eq_false(-P: Type, e: {True{} == False{} : Bool}) -> P:
  absurd_false_eq_true(P, Equal.sym(Bool, True{}, False{}, e))

def bool_and_elim_l(a: Bool, b: Bool, h: {(a && b) == True{} : Bool}) -> {a == True{} : Bool}:
  match a:
    case True{}: {==}
    case False{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def bool_and_elim_r(a: Bool, b: Bool, h: {(a && b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case True{}: h
    case False{}: absurd_false_eq_true({b == True{} : Bool}, h)

def bool_and_intro(a: Bool, b: Bool, ha: {a == True{} : Bool}, hb: {b == True{} : Bool}) ->
  {(a && b) == True{} : Bool}:
  Equal.trans(Bool, (a && b), (True{} && b), True{},
    Equal.cong(Bool, Bool, x => (x && b), a, True{}, ha), hb)

# --- Word(n) constructors & basic operations ---

def word_one(n: Nat) -> Word(n):
  match n:
    case 0n: WNil{}
    case 1n+p: WCon{True{}, Word.zero(p)}

def word_ones(n: Nat) -> Word(n):
  match n:
    case 0n: WNil{}
    case 1n+p: WCon{True{}, word_ones(p)}

def word_not(n: Nat, w: Word(n)) -> Word(n):
  match n:
    case 0n:
      match w:
        case WNil{}: WNil{}
    case 1n+p:
      match w:
        case WCon{b, t}: WCon{Bool.not(b), word_not(p, t)}

def word_not_invol(n: Nat, +w: Word(n)) -> {word_not(n, word_not(n, w)) == w : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, word_not(p, word_not(p, t)), t, word_not_invol(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, word_not(p, word_not(p, t)), t, word_not_invol(p, t))

def word_cat(k: Nat, m: Nat, lo: Word(k), hi: Word(m)) -> Word(Nat.add(k, m)):
  match k:
    case 0n:
      match lo:
        case WNil{}: hi
    case 1n+p:
      match lo:
        case WCon{b, t}: WCon{b, word_cat(p, m, t, hi)}

def word_lo(k: Nat, m: Nat, w: Word(Nat.add(k, m))) -> Word(k):
  match k:
    case 0n: WNil{}
    case 1n+p:
      match w:
        case WCon{b, t}: WCon{b, word_lo(p, m, t)}

def word_hi(k: Nat, m: Nat, w: Word(Nat.add(k, m))) -> Word(m):
  match k:
    case 0n: w
    case 1n+p:
      match w:
        case WCon{_, t}: word_hi(p, m, t)

def word_zext(k: Nat, +m: Nat, lo: Word(k)) -> Word(Nat.add(k, m)):
  word_cat(k, m, lo, Word.zero(m))

def word_shl_k(+k: Nat, m: Nat, hi: Word(m)) -> Word(Nat.add(k, m)):
  word_cat(k, m, Word.zero(k), hi)

def word_cat_lo_hi(k: Nat, +m: Nat, +w: Word(Nat.add(k, m))) ->
  {word_cat(k, m, word_lo(k, m, w), word_hi(k, m, w)) == w : Word(Nat.add(k, m))}:
  match k:
    case 0n: {==}
    case 1n++p:
      match w:
        case WCon{+b, +t}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{b, r},
            word_cat(p, m, word_lo(p, m, t), word_hi(p, m, t)), t, word_cat_lo_hi(p, m, t))

def word_lo_cat(k: Nat, +m: Nat, +lo: Word(k), +hi: Word(m)) ->
  {word_lo(k, m, word_cat(k, m, lo, hi)) == lo : Word(k)}:
  match k:
    case 0n:
      match lo:
        case WNil{}: {==}
    case 1n++p:
      match lo:
        case WCon{+b, +t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{b, r},
            word_lo(p, m, word_cat(p, m, t, hi)), t, word_lo_cat(p, m, t, hi))

def word_hi_cat(k: Nat, +m: Nat, +lo: Word(k), +hi: Word(m)) ->
  {word_hi(k, m, word_cat(k, m, lo, hi)) == hi : Word(m)}:
  match k:
    case 0n:
      match lo:
        case WNil{}: {==}
    case 1n++p:
      match lo:
        case WCon{_, +t}:
          word_hi_cat(p, m, t, hi)

# --- Addition Abelian Group on Word(n) ---

def word_add_zero_r(n: Nat, +a: Word(n)) -> {Word.add(n, a, Word.zero(n)) == a : Word(n)}:
  match n:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match a:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.add(p, t, Word.zero(p)), t, word_add_zero_r(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.add(p, t, Word.zero(p)), t, word_add_zero_r(p, t))

def word_add_zero_l(+n: Nat, +a: Word(n)) -> {Word.add(n, Word.zero(n), a) == a : Word(n)}:
  Equal.trans(Word(n), Word.add(n, Word.zero(n), a), Word.add(n, a, Word.zero(n)), a,
    Word.add_comm(n, Word.zero(n), a), word_add_zero_r(n, a))

def word_adc_true_eq_inc(n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.adc(n, a, b, False{}, True{}) == Word.inc(n, Word.add(n, a, b)) : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b:
        case WCon{False{}, at} WCon{False{}, bt}:
          {==}
        case WCon{False{}, at} WCon{True{}, bt}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, False{}, True{}), Word.inc(p, Word.add(p, at, bt)),
            word_adc_true_eq_inc(p, at, bt))
        case WCon{True{}, at} WCon{False{}, bt}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, False{}, True{}), Word.inc(p, Word.add(p, at, bt)),
            word_adc_true_eq_inc(p, at, bt))
        case WCon{True{}, at} WCon{True{}, bt}:
          {==}

def word_add_inc_l(n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.add(n, Word.inc(n, a), b) == Word.inc(n, Word.add(n, a, b)) : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b:
        case WCon{False{}, at} WCon{False{}, bt}:
          {==}
        case WCon{False{}, at} WCon{True{}, bt}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, False{}, True{}), Word.inc(p, Word.add(p, at, bt)),
            word_adc_true_eq_inc(p, at, bt))
        case WCon{True{}, at} WCon{False{}, bt}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.add(p, Word.inc(p, at), bt), Word.inc(p, Word.add(p, at, bt)),
            word_add_inc_l(p, at, bt))
        case WCon{True{}, at} WCon{True{}, bt}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.add(p, Word.inc(p, at), bt), Word.adc(p, at, bt, False{}, True{}),
            Equal.trans(Word(p), Word.add(p, Word.inc(p, at), bt), Word.inc(p, Word.add(p, at, bt)),
              Word.adc(p, at, bt, False{}, True{}),
              word_add_inc_l(p, at, bt),
              Equal.sym(Word(p), Word.adc(p, at, bt, False{}, True{}), Word.inc(p, Word.add(p, at, bt)),
                word_adc_true_eq_inc(p, at, bt))))

def word_add_inc_r(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.add(n, a, Word.inc(n, b)) == Word.inc(n, Word.add(n, a, b)) : Word(n)}:
  Equal.trans(Word(n), Word.add(n, a, Word.inc(n, b)), Word.add(n, Word.inc(n, b), a), Word.inc(n, Word.add(n, a, b)),
    Word.add_comm(n, a, Word.inc(n, b)),
    Equal.trans(Word(n), Word.add(n, Word.inc(n, b), a), Word.inc(n, Word.add(n, b, a)), Word.inc(n, Word.add(n, a, b)),
      word_add_inc_l(n, b, a),
      Equal.cong(Word(n), Word(n), r => Word.inc(n, r), Word.add(n, b, a), Word.add(n, a, b), Word.add_comm(n, b, a))))

def word_add_assoc(n: Nat, +a: Word(n), +b: Word(n), +c: Word(n)) ->
  {Word.add(n, Word.add(n, a, b), c) == Word.add(n, a, Word.add(n, b, c)) : Word(n)}:
  match n:
    case 0n:
      match a b c:
        case WNil{} WNil{} WNil{}: {==}
    case 1n++p:
      match a b c:
        case WCon{False{}, at} WCon{False{}, bt} WCon{False{}, ct}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
        case WCon{False{}, at} WCon{False{}, bt} WCon{True{}, ct}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
        case WCon{False{}, at} WCon{True{}, bt} WCon{False{}, ct}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
        case WCon{False{}, at} WCon{True{}, bt} WCon{True{}, ct}:
          +s1 = word_adc_true_eq_inc(p, Word.add(p, at, bt), ct)
          +s2 = Equal.cong(Word(p), Word(p), r => Word.inc(p, r), Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
          +s3 = Equal.sym(Word(p), Word.add(p, at, Word.inc(p, Word.add(p, bt, ct))), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), word_add_inc_r(p, at, Word.add(p, bt, ct)))
          +s4 = Equal.cong(Word(p), Word(p), r => Word.add(p, at, r), Word.inc(p, Word.add(p, bt, ct)), Word.adc(p, bt, ct, False{}, True{}),
            Equal.sym(Word(p), Word.adc(p, bt, ct, False{}, True{}), Word.inc(p, Word.add(p, bt, ct)), word_adc_true_eq_inc(p, bt, ct)))
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, Word.add(p, at, bt), ct, False{}, True{}), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
            Equal.trans(Word(p), Word.adc(p, Word.add(p, at, bt), ct, False{}, True{}), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
              s1, Equal.trans(Word(p), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
                s2, Equal.trans(Word(p), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), Word.add(p, at, Word.inc(p, Word.add(p, bt, ct))), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})), s3, s4))))
        case WCon{True{}, at} WCon{False{}, bt} WCon{False{}, ct}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
        case WCon{True{}, at} WCon{False{}, bt} WCon{True{}, ct}:
          +s1 = word_adc_true_eq_inc(p, Word.add(p, at, bt), ct)
          +s2 = Equal.cong(Word(p), Word(p), r => Word.inc(p, r), Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
          +s3 = Equal.sym(Word(p), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), word_adc_true_eq_inc(p, at, Word.add(p, bt, ct)))
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, Word.add(p, at, bt), ct, False{}, True{}), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}),
            Equal.trans(Word(p), Word.adc(p, Word.add(p, at, bt), ct, False{}, True{}), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}),
              s1, Equal.trans(Word(p), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}), s2, s3)))
        case WCon{True{}, at} WCon{True{}, bt} WCon{False{}, ct}:
          +s1 = Equal.cong(Word(p), Word(p), r => Word.add(p, r, ct), Word.adc(p, at, bt, False{}, True{}), Word.inc(p, Word.add(p, at, bt)), word_adc_true_eq_inc(p, at, bt))
          +s2 = word_add_inc_l(p, Word.add(p, at, bt), ct)
          +s3 = Equal.cong(Word(p), Word(p), r => Word.inc(p, r), Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
          +s4 = Equal.sym(Word(p), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), word_adc_true_eq_inc(p, at, Word.add(p, bt, ct)))
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.add(p, Word.adc(p, at, bt, False{}, True{}), ct), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}),
            Equal.trans(Word(p), Word.add(p, Word.adc(p, at, bt, False{}, True{}), ct), Word.add(p, Word.inc(p, Word.add(p, at, bt)), ct), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}),
              s1, Equal.trans(Word(p), Word.add(p, Word.inc(p, Word.add(p, at, bt)), ct), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}),
                s2, Equal.trans(Word(p), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), Word.adc(p, at, Word.add(p, bt, ct), False{}, True{}), s3, s4))))
        case WCon{True{}, at} WCon{True{}, bt} WCon{True{}, ct}:
          +s1 = Equal.cong(Word(p), Word(p), r => Word.add(p, r, ct), Word.adc(p, at, bt, False{}, True{}), Word.inc(p, Word.add(p, at, bt)), word_adc_true_eq_inc(p, at, bt))
          +s2 = word_add_inc_l(p, Word.add(p, at, bt), ct)
          +s3 = Equal.cong(Word(p), Word(p), r => Word.inc(p, r), Word.add(p, Word.add(p, at, bt), ct), Word.add(p, at, Word.add(p, bt, ct)), word_add_assoc(p, at, bt, ct))
          +s4 = Equal.sym(Word(p), Word.add(p, at, Word.inc(p, Word.add(p, bt, ct))), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), word_add_inc_r(p, at, Word.add(p, bt, ct)))
          +s5 = Equal.cong(Word(p), Word(p), r => Word.add(p, at, r), Word.inc(p, Word.add(p, bt, ct)), Word.adc(p, bt, ct, False{}, True{}),
            Equal.sym(Word(p), Word.adc(p, bt, ct, False{}, True{}), Word.inc(p, Word.add(p, bt, ct)), word_adc_true_eq_inc(p, bt, ct)))
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.add(p, Word.adc(p, at, bt, False{}, True{}), ct), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
            Equal.trans(Word(p), Word.add(p, Word.adc(p, at, bt, False{}, True{}), ct), Word.add(p, Word.inc(p, Word.add(p, at, bt)), ct), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
              s1, Equal.trans(Word(p), Word.add(p, Word.inc(p, Word.add(p, at, bt)), ct), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
                s2, Equal.trans(Word(p), Word.inc(p, Word.add(p, Word.add(p, at, bt), ct)), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})),
                  s3, Equal.trans(Word(p), Word.inc(p, Word.add(p, at, Word.add(p, bt, ct))), Word.add(p, at, Word.inc(p, Word.add(p, bt, ct))), Word.add(p, at, Word.adc(p, bt, ct, False{}, True{})), s4, s5)))))

def word_add_not(n: Nat, +a: Word(n)) -> {Word.add(n, a, word_not(n, a)) == word_ones(n) : Word(n)}:
  match n:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match a:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.add(p, t, word_not(p, t)), word_ones(p), word_add_not(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.add(p, t, word_not(p, t)), word_ones(p), word_add_not(p, t))

def word_inc_ones(n: Nat) -> {Word.inc(n, word_ones(n)) == Word.zero(n) : Word(n)}:
  match n:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.inc(p, word_ones(p)), Word.zero(p), word_inc_ones(p))

def word_adc_sub_eq_add_not(n: Nat, +a: Word(n), +b: Word(n), c: Bool) ->
  {Word.adc(n, a, b, True{}, c) == Word.adc(n, a, word_not(n, b), False{}, c) : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b c:
        case WCon{False{}, at} WCon{False{}, bt} False{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.adc(p, at, bt, True{}, False{}), Word.adc(p, at, word_not(p, bt), False{}, False{}), word_adc_sub_eq_add_not(p, at, bt, False{}))
        case WCon{False{}, at} WCon{False{}, bt} True{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, True{}, True{}), Word.adc(p, at, word_not(p, bt), False{}, True{}), word_adc_sub_eq_add_not(p, at, bt, True{}))
        case WCon{False{}, at} WCon{True{}, bt} False{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, True{}, False{}), Word.adc(p, at, word_not(p, bt), False{}, False{}), word_adc_sub_eq_add_not(p, at, bt, False{}))
        case WCon{False{}, at} WCon{True{}, bt} True{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.adc(p, at, bt, True{}, False{}), Word.adc(p, at, word_not(p, bt), False{}, False{}), word_adc_sub_eq_add_not(p, at, bt, False{}))
        case WCon{True{}, at} WCon{False{}, bt} False{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, True{}, True{}), Word.adc(p, at, word_not(p, bt), False{}, True{}), word_adc_sub_eq_add_not(p, at, bt, True{}))
        case WCon{True{}, at} WCon{False{}, bt} True{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.adc(p, at, bt, True{}, True{}), Word.adc(p, at, word_not(p, bt), False{}, True{}), word_adc_sub_eq_add_not(p, at, bt, True{}))
        case WCon{True{}, at} WCon{True{}, bt} False{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.adc(p, at, bt, True{}, False{}), Word.adc(p, at, word_not(p, bt), False{}, False{}), word_adc_sub_eq_add_not(p, at, bt, False{}))
        case WCon{True{}, at} WCon{True{}, bt} True{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.adc(p, at, bt, True{}, True{}), Word.adc(p, at, word_not(p, bt), False{}, True{}), word_adc_sub_eq_add_not(p, at, bt, True{}))

def word_sub_eq_inc_add_not(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.sub(n, a, b) == Word.inc(n, Word.add(n, a, word_not(n, b))) : Word(n)}:
  Equal.trans(Word(n), Word.sub(n, a, b), Word.adc(n, a, word_not(n, b), False{}, True{}),
    Word.inc(n, Word.add(n, a, word_not(n, b))),
    word_adc_sub_eq_add_not(n, a, b, True{}),
    word_adc_true_eq_inc(n, a, word_not(n, b)))

def word_sub_add_cancel(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.add(n, Word.sub(n, a, b), b) == a : Word(n)}:
  +s1 = Equal.cong(Word(n), Word(n), r => Word.add(n, r, b), Word.sub(n, a, b),
    Word.inc(n, Word.add(n, a, word_not(n, b))), word_sub_eq_inc_add_not(n, a, b))
  +s2 = word_add_inc_l(n, Word.add(n, a, word_not(n, b)), b)
  +s3 = Equal.cong(Word(n), Word(n), r => Word.inc(n, r),
    Word.add(n, Word.add(n, a, word_not(n, b)), b), Word.add(n, a, Word.add(n, word_not(n, b), b)),
    word_add_assoc(n, a, word_not(n, b), b))
  +s4 = Equal.cong(Word(n), Word(n), r => Word.inc(n, Word.add(n, a, r)),
    Word.add(n, word_not(n, b), b), word_ones(n),
    Equal.trans(Word(n), Word.add(n, word_not(n, b), b), Word.add(n, b, word_not(n, b)), word_ones(n),
      Word.add_comm(n, word_not(n, b), b), word_add_not(n, b)))
  +s5 = Equal.trans(Word(n), Word.inc(n, Word.add(n, a, word_ones(n))), Word.add(n, a, Word.inc(n, word_ones(n))), a,
    Equal.sym(Word(n), Word.add(n, a, Word.inc(n, word_ones(n))), Word.inc(n, Word.add(n, a, word_ones(n))),
      word_add_inc_r(n, a, word_ones(n))),
    Equal.trans(Word(n), Word.add(n, a, Word.inc(n, word_ones(n))), Word.add(n, a, Word.zero(n)), a,
      Equal.cong(Word(n), Word(n), r => Word.add(n, a, r), Word.inc(n, word_ones(n)), Word.zero(n), word_inc_ones(n)),
      word_add_zero_r(n, a)))
  Equal.trans(Word(n), Word.add(n, Word.sub(n, a, b), b), Word.add(n, Word.inc(n, Word.add(n, a, word_not(n, b))), b), a,
    s1, Equal.trans(Word(n), Word.add(n, Word.inc(n, Word.add(n, a, word_not(n, b))), b), Word.inc(n, Word.add(n, Word.add(n, a, word_not(n, b)), b)), a,
      s2, Equal.trans(Word(n), Word.inc(n, Word.add(n, Word.add(n, a, word_not(n, b)), b)), Word.inc(n, Word.add(n, a, Word.add(n, word_not(n, b), b))), a,
        s3, Equal.trans(Word(n), Word.inc(n, Word.add(n, a, Word.add(n, word_not(n, b), b))), Word.inc(n, Word.add(n, a, word_ones(n))), a, s4, s5))))

def word_add_sub_cancel(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.sub(n, Word.add(n, a, b), b) == a : Word(n)}:
  +s1 = word_sub_eq_inc_add_not(n, Word.add(n, a, b), b)
  +s2 = Equal.cong(Word(n), Word(n), r => Word.inc(n, r),
    Word.add(n, Word.add(n, a, b), word_not(n, b)), Word.add(n, a, Word.add(n, b, word_not(n, b))),
    word_add_assoc(n, a, b, word_not(n, b)))
  +s3 = Equal.cong(Word(n), Word(n), r => Word.inc(n, Word.add(n, a, r)),
    Word.add(n, b, word_not(n, b)), word_ones(n), word_add_not(n, b))
  +s4 = Equal.trans(Word(n), Word.inc(n, Word.add(n, a, word_ones(n))), Word.add(n, a, Word.inc(n, word_ones(n))), a,
    Equal.sym(Word(n), Word.add(n, a, Word.inc(n, word_ones(n))), Word.inc(n, Word.add(n, a, word_ones(n))),
      word_add_inc_r(n, a, word_ones(n))),
    Equal.trans(Word(n), Word.add(n, a, Word.inc(n, word_ones(n))), Word.add(n, a, Word.zero(n)), a,
      Equal.cong(Word(n), Word(n), r => Word.add(n, a, r), Word.inc(n, word_ones(n)), Word.zero(n), word_inc_ones(n)),
      word_add_zero_r(n, a)))
  Equal.trans(Word(n), Word.sub(n, Word.add(n, a, b), b), Word.inc(n, Word.add(n, Word.add(n, a, b), word_not(n, b))), a,
    s1, Equal.trans(Word(n), Word.inc(n, Word.add(n, Word.add(n, a, b), word_not(n, b))), Word.inc(n, Word.add(n, a, Word.add(n, b, word_not(n, b)))), a,
      s2, Equal.trans(Word(n), Word.inc(n, Word.add(n, a, Word.add(n, b, word_not(n, b)))), Word.inc(n, Word.add(n, a, word_ones(n))), a, s3, s4)))

# --- Shift & Multiplication Commutative Ring on Word(n) ---

def word_add_swap_mid(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n), +d: Word(n)) ->
  {Word.add(n, Word.add(n, a, b), Word.add(n, c, d)) ==
    Word.add(n, Word.add(n, a, c), Word.add(n, b, d)) : Word(n)}:
  +s1 = word_add_assoc(n, a, b, Word.add(n, c, d))
  +s2 = Equal.cong(Word(n), Word(n), r => Word.add(n, a, r),
    Word.add(n, b, Word.add(n, c, d)), Word.add(n, Word.add(n, b, c), d),
    Equal.sym(Word(n), Word.add(n, Word.add(n, b, c), d), Word.add(n, b, Word.add(n, c, d)), word_add_assoc(n, b, c, d)))
  +s3 = Equal.cong(Word(n), Word(n), r => Word.add(n, a, Word.add(n, r, d)),
    Word.add(n, b, c), Word.add(n, c, b), Word.add_comm(n, b, c))
  +s4 = Equal.cong(Word(n), Word(n), r => Word.add(n, a, r),
    Word.add(n, Word.add(n, c, b), d), Word.add(n, c, Word.add(n, b, d)), word_add_assoc(n, c, b, d))
  +s5 = Equal.sym(Word(n), Word.add(n, Word.add(n, a, c), Word.add(n, b, d)),
    Word.add(n, a, Word.add(n, c, Word.add(n, b, d))), word_add_assoc(n, a, c, Word.add(n, b, d)))
  Equal.trans(Word(n), Word.add(n, Word.add(n, a, b), Word.add(n, c, d)), Word.add(n, a, Word.add(n, b, Word.add(n, c, d))), Word.add(n, Word.add(n, a, c), Word.add(n, b, d)),
    s1, Equal.trans(Word(n), Word.add(n, a, Word.add(n, b, Word.add(n, c, d))), Word.add(n, a, Word.add(n, Word.add(n, b, c), d)), Word.add(n, Word.add(n, a, c), Word.add(n, b, d)),
      s2, Equal.trans(Word(n), Word.add(n, a, Word.add(n, Word.add(n, b, c), d)), Word.add(n, a, Word.add(n, Word.add(n, c, b), d)), Word.add(n, Word.add(n, a, c), Word.add(n, b, d)),
        s3, Equal.trans(Word(n), Word.add(n, a, Word.add(n, Word.add(n, c, b), d)), Word.add(n, a, Word.add(n, c, Word.add(n, b, d))), Word.add(n, Word.add(n, a, c), Word.add(n, b, d)), s4, s5))))

def word_shl_put_eq_adc_self(n: Nat, c: Bool, +a: Word(n)) ->
  {Word.shl.put(n, c, a) == Word.adc(n, a, a, False{}, c) : Word(n)}:
  match n:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match c a:
        case False{} WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.shl.put(p, False{}, t), Word.adc(p, t, t, False{}, False{}), word_shl_put_eq_adc_self(p, False{}, t))
        case True{} WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.shl.put(p, False{}, t), Word.adc(p, t, t, False{}, False{}), word_shl_put_eq_adc_self(p, False{}, t))
        case False{} WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.shl.put(p, True{}, t), Word.adc(p, t, t, False{}, True{}), word_shl_put_eq_adc_self(p, True{}, t))
        case True{} WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
            Word.shl.put(p, True{}, t), Word.adc(p, t, t, False{}, True{}), word_shl_put_eq_adc_self(p, True{}, t))

def word_shl_eq_add_self(n: Nat, +a: Word(n)) -> {Word.shl(n, a) == Word.add(n, a, a) : Word(n)}:
  match n:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match a:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.shl.put(p, False{}, t), Word.adc(p, t, t, False{}, False{}), word_shl_put_eq_adc_self(p, False{}, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.shl.put(p, True{}, t), Word.adc(p, t, t, False{}, True{}), word_shl_put_eq_adc_self(p, True{}, t))

def word_shl_zero(+n: Nat) -> {Word.shl(n, Word.zero(n)) == Word.zero(n) : Word(n)}:
  Equal.trans(Word(n), Word.shl(n, Word.zero(n)), Word.add(n, Word.zero(n), Word.zero(n)), Word.zero(n),
    word_shl_eq_add_self(n, Word.zero(n)), word_add_zero_r(n, Word.zero(n)))

def word_shl_add(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.shl(n, Word.add(n, a, b)) == Word.add(n, Word.shl(n, a), Word.shl(n, b)) : Word(n)}:
  +s1 = word_shl_eq_add_self(n, Word.add(n, a, b))
  +s2 = word_add_swap_mid(n, a, b, a, b)
  +s3 = Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.add(n, b, b)),
    Word.add(n, a, a), Word.shl(n, a), Equal.sym(Word(n), Word.shl(n, a), Word.add(n, a, a), word_shl_eq_add_self(n, a)))
  +s4 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.shl(n, a), r),
    Word.add(n, b, b), Word.shl(n, b), Equal.sym(Word(n), Word.shl(n, b), Word.add(n, b, b), word_shl_eq_add_self(n, b)))
  Equal.trans(Word(n), Word.shl(n, Word.add(n, a, b)), Word.add(n, Word.add(n, a, b), Word.add(n, a, b)), Word.add(n, Word.shl(n, a), Word.shl(n, b)),
    s1, Equal.trans(Word(n), Word.add(n, Word.add(n, a, b), Word.add(n, a, b)), Word.add(n, Word.add(n, a, a), Word.add(n, b, b)), Word.add(n, Word.shl(n, a), Word.shl(n, b)),
      s2, Equal.trans(Word(n), Word.add(n, Word.add(n, a, a), Word.add(n, b, b)), Word.add(n, Word.shl(n, a), Word.add(n, b, b)), Word.add(n, Word.shl(n, a), Word.shl(n, b)), s3, s4)))

def word_mul_go_acc(m: Nat, +n: Nat, +a: Word(m), +b: Word(n), +acc: Word(n)) ->
  {Word.mul.go(n, m, a, b, acc) == Word.add(n, acc, Word.mul.go(n, m, a, b, Word.zero(n))) : Word(n)}:
  match m:
    case 0n:
      Equal.sym(Word(n), Word.add(n, acc, Word.zero(n)), acc, word_add_zero_r(n, acc))
    case 1n++mp:
      match a:
        case WCon{False{}, at}:
          word_mul_go_acc(mp, n, at, Word.shl(n, b), acc)
        case WCon{True{}, at}:
          +ih1 = word_mul_go_acc(mp, n, at, Word.shl(n, b), Word.add(n, acc, b))
          +ih2 = word_mul_go_acc(mp, n, at, Word.shl(n, b), Word.add(n, Word.zero(n), b))
          +z1 = Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
            Word.add(n, Word.zero(n), b), b, word_add_zero_l(n, b))
          +rhs = Equal.trans(Word(n), Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, Word.zero(n), b)),
            Word.add(n, Word.add(n, Word.zero(n), b), Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
            Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))), ih2, z1)
          Equal.trans(Word(n),
            Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, acc, b)),
            Word.add(n, Word.add(n, acc, b), Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
            Word.add(n, acc, Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, Word.zero(n), b))),
            ih1,
            Equal.trans(Word(n),
              Word.add(n, Word.add(n, acc, b), Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
              Word.add(n, acc, Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)))),
              Word.add(n, acc, Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, Word.zero(n), b))),
              word_add_assoc(n, acc, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
              Equal.cong(Word(n), Word(n), r => Word.add(n, acc, r),
                Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
                Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, Word.zero(n), b)),
                Equal.sym(Word(n), Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, Word.zero(n), b)),
                  Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))), rhs))))

def word_mul_go_step_true(+n: Nat, +mp: Nat, +at: Word(mp), +b: Word(n)) ->
  {Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)) ==
    Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))) : Word(n)}:
  Equal.trans(Word(n),
    Word.mul.go(n, mp, at, Word.shl(n, b), Word.add(n, Word.zero(n), b)),
    Word.add(n, Word.add(n, Word.zero(n), b), Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
    Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
    word_mul_go_acc(mp, n, at, Word.shl(n, b), Word.add(n, Word.zero(n), b)),
    Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
      Word.add(n, Word.zero(n), b), b, word_add_zero_l(n, b)))

def word_mul_go_zero_l(m: Nat, +n: Nat, +b: Word(n)) ->
  {Word.mul.go(n, m, Word.zero(m), b, Word.zero(n)) == Word.zero(n) : Word(n)}:
  match m:
    case 0n: {==}
    case 1n++mp: word_mul_go_zero_l(mp, n, Word.shl(n, b))

def word_mul_zero_l(+n: Nat, +b: Word(n)) -> {Word.mul(n, Word.zero(n), b) == Word.zero(n) : Word(n)}:
  word_mul_go_zero_l(n, n, b)

def word_mul_go_zero_r(m: Nat, +n: Nat, +a: Word(m)) ->
  {Word.mul.go(n, m, a, Word.zero(n), Word.zero(n)) == Word.zero(n) : Word(n)}:
  match m:
    case 0n: {==}
    case 1n++mp:
      match a:
        case WCon{False{}, at}:
          Equal.trans(Word(n), Word.mul.go(n, mp, at, Word.shl(n, Word.zero(n)), Word.zero(n)),
            Word.mul.go(n, mp, at, Word.zero(n), Word.zero(n)), Word.zero(n),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, at, r, Word.zero(n)), Word.shl(n, Word.zero(n)), Word.zero(n), word_shl_zero(n)),
            word_mul_go_zero_r(mp, n, at))
        case WCon{True{}, at}:
          Equal.trans(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, Word.zero(n), Word.zero(n)),
            Word.add(n, Word.zero(n), Word.mul.go(n, mp, at, Word.shl(n, Word.zero(n)), Word.zero(n))), Word.zero(n),
            word_mul_go_step_true(n, mp, at, Word.zero(n)),
            Equal.trans(Word(n), Word.add(n, Word.zero(n), Word.mul.go(n, mp, at, Word.shl(n, Word.zero(n)), Word.zero(n))),
              Word.mul.go(n, mp, at, Word.shl(n, Word.zero(n)), Word.zero(n)), Word.zero(n),
              word_add_zero_l(n, Word.mul.go(n, mp, at, Word.shl(n, Word.zero(n)), Word.zero(n))),
              Equal.trans(Word(n), Word.mul.go(n, mp, at, Word.shl(n, Word.zero(n)), Word.zero(n)),
                Word.mul.go(n, mp, at, Word.zero(n), Word.zero(n)), Word.zero(n),
                Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, at, r, Word.zero(n)), Word.shl(n, Word.zero(n)), Word.zero(n), word_shl_zero(n)),
                word_mul_go_zero_r(mp, n, at))))

def word_mul_zero_r(+n: Nat, +a: Word(n)) -> {Word.mul(n, a, Word.zero(n)) == Word.zero(n) : Word(n)}:
  word_mul_go_zero_r(n, n, a)

def word_mul_one_l(n: Nat, +b: Word(n)) -> {Word.mul(n, word_one(n), b) == b : Word(n)}:
  match n:
    case 0n:
      match b:
        case WNil{}: {==}
    case 1n++p:
      Equal.trans(Word(1n+p),
        Word.mul.go(1n+p, 1n+p, WCon{True{}, Word.zero(p)}, b, Word.zero(1n+p)),
        Word.add(1n+p, b, Word.mul.go(1n+p, p, Word.zero(p), Word.shl(1n+p, b), Word.zero(1n+p))),
        b,
        word_mul_go_step_true(1n+p, p, Word.zero(p), b),
        Equal.trans(Word(1n+p),
          Word.add(1n+p, b, Word.mul.go(1n+p, p, Word.zero(p), Word.shl(1n+p, b), Word.zero(1n+p))),
          Word.add(1n+p, b, Word.zero(1n+p)), b,
          Equal.cong(Word(1n+p), Word(1n+p), r => Word.add(1n+p, b, r),
            Word.mul.go(1n+p, p, Word.zero(p), Word.shl(1n+p, b), Word.zero(1n+p)), Word.zero(1n+p),
            word_mul_go_zero_l(p, 1n+p, Word.shl(1n+p, b))),
          word_add_zero_r(1n+p, b)))

def word_mul_go_distrib_r(m: Nat, +n: Nat, +a: Word(m), +b: Word(n), +c: Word(n)) ->
  {Word.mul.go(n, m, a, Word.add(n, b, c), Word.zero(n)) ==
    Word.add(n, Word.mul.go(n, m, a, b, Word.zero(n)), Word.mul.go(n, m, a, c, Word.zero(n))) : Word(n)}:
  match m:
    case 0n:
      Equal.sym(Word(n), Word.add(n, Word.zero(n), Word.zero(n)), Word.zero(n), word_add_zero_r(n, Word.zero(n)))
    case 1n++mp:
      match a:
        case WCon{False{}, at}:
          Equal.trans(Word(n),
            Word.mul.go(n, mp, at, Word.shl(n, Word.add(n, b, c)), Word.zero(n)),
            Word.mul.go(n, mp, at, Word.add(n, Word.shl(n, b), Word.shl(n, c)), Word.zero(n)),
            Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, at, r, Word.zero(n)),
              Word.shl(n, Word.add(n, b, c)), Word.add(n, Word.shl(n, b), Word.shl(n, c)), word_shl_add(n, b, c)),
            word_mul_go_distrib_r(mp, n, at, Word.shl(n, b), Word.shl(n, c)))
        case WCon{True{}, at}:
          +tl = Equal.trans(Word(n),
            Word.mul.go(n, mp, at, Word.shl(n, Word.add(n, b, c)), Word.zero(n)),
            Word.mul.go(n, mp, at, Word.add(n, Word.shl(n, b), Word.shl(n, c)), Word.zero(n)),
            Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, at, r, Word.zero(n)),
              Word.shl(n, Word.add(n, b, c)), Word.add(n, Word.shl(n, b), Word.shl(n, c)), word_shl_add(n, b, c)),
            word_mul_go_distrib_r(mp, n, at, Word.shl(n, b), Word.shl(n, c)))
          +mb = Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))
          +mc = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
          +s1 = word_mul_go_step_true(n, mp, at, Word.add(n, b, c))
          +s2 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, b, c), r),
            Word.mul.go(n, mp, at, Word.shl(n, Word.add(n, b, c)), Word.zero(n)), Word.add(n, mb, mc), tl)
          +s3 = word_add_swap_mid(n, b, c, mb, mc)
          +s4 = Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.add(n, c, mc)),
            Word.add(n, b, mb), Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)),
            Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), Word.add(n, b, mb), word_mul_go_step_true(n, mp, at, b)))
          +s5 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), r),
            Word.add(n, c, mc), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)),
            Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, mc), word_mul_go_step_true(n, mp, at, c)))
          Equal.trans(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, Word.add(n, b, c), Word.zero(n)),
            Word.add(n, Word.add(n, b, c), Word.mul.go(n, mp, at, Word.shl(n, Word.add(n, b, c)), Word.zero(n))),
            Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n))),
            s1, Equal.trans(Word(n), Word.add(n, Word.add(n, b, c), Word.mul.go(n, mp, at, Word.shl(n, Word.add(n, b, c)), Word.zero(n))),
              Word.add(n, Word.add(n, b, c), Word.add(n, mb, mc)),
              Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n))),
              s2, Equal.trans(Word(n), Word.add(n, Word.add(n, b, c), Word.add(n, mb, mc)),
                Word.add(n, Word.add(n, b, mb), Word.add(n, c, mc)),
                Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n))),
                s3, Equal.trans(Word(n), Word.add(n, Word.add(n, b, mb), Word.add(n, c, mc)),
                  Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), Word.add(n, c, mc)),
                  Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n))), s4, s5))))

def word_mul_distrib_r(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n)) ->
  {Word.mul(n, a, Word.add(n, b, c)) == Word.add(n, Word.mul(n, a, b), Word.mul(n, a, c)) : Word(n)}:
  word_mul_go_distrib_r(n, n, a, b, c)

def word_mul_go_shl_r(+m: Nat, +n: Nat, +a: Word(m), +b: Word(n)) ->
  {Word.mul.go(n, m, a, Word.shl(n, b), Word.zero(n)) ==
    Word.shl(n, Word.mul.go(n, m, a, b, Word.zero(n))) : Word(n)}:
  Equal.trans(Word(n),
    Word.mul.go(n, m, a, Word.shl(n, b), Word.zero(n)),
    Word.mul.go(n, m, a, Word.add(n, b, b), Word.zero(n)),
    Word.shl(n, Word.mul.go(n, m, a, b, Word.zero(n))),
    Equal.cong(Word(n), Word(n), r => Word.mul.go(n, m, a, r, Word.zero(n)),
      Word.shl(n, b), Word.add(n, b, b), word_shl_eq_add_self(n, b)),
    Equal.trans(Word(n),
      Word.mul.go(n, m, a, Word.add(n, b, b), Word.zero(n)),
      Word.add(n, Word.mul.go(n, m, a, b, Word.zero(n)), Word.mul.go(n, m, a, b, Word.zero(n))),
      Word.shl(n, Word.mul.go(n, m, a, b, Word.zero(n))),
      word_mul_go_distrib_r(m, n, a, b, b),
      Equal.sym(Word(n), Word.shl(n, Word.mul.go(n, m, a, b, Word.zero(n))),
        Word.add(n, Word.mul.go(n, m, a, b, Word.zero(n)), Word.mul.go(n, m, a, b, Word.zero(n))),
        word_shl_eq_add_self(n, Word.mul.go(n, m, a, b, Word.zero(n))))))

def word_mul_shl_r(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.mul(n, a, Word.shl(n, b)) == Word.shl(n, Word.mul(n, a, b)) : Word(n)}:
  word_mul_go_shl_r(n, n, a, b)

def word_shl_iter(k: Nat, +n: Nat, w: Word(n)) -> Word(n):
  match k:
    case 0n: w
    case 1n+kp: word_shl_iter(kp, n, Word.shl(n, w))

def word_shl_iter_step(k: Nat, +n: Nat, +w: Word(n)) ->
  {word_shl_iter(k, n, Word.shl(n, w)) == Word.shl(n, word_shl_iter(k, n, w)) : Word(n)}:
  match k:
    case 0n: {==}
    case 1n+kp: word_shl_iter_step(kp, n, Word.shl(n, w))

def word_shl_put_step_zero(n: Nat, +w: Word(n)) ->
  {Word.shl.put(n, False{}, w) == Word.shl(n, w) : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{_, _}: {==}

def word_shl_iter_wcon(k: Nat, +p: Nat, +b: Bool, +t: Word(p)) ->
  {word_shl_iter(1n+k, 1n+p, WCon{b, t}) == WCon{False{}, word_shl_iter(k, p, Word.shl.put(p, b, t))} : Word(1n+p)}:
  match k:
    case 0n: {==}
    case 1n+kp:
      Equal.trans(Word(1n+p),
        word_shl_iter(1n+kp, 1n+p, WCon{False{}, Word.shl.put(p, b, t)}),
        WCon{False{}, word_shl_iter(kp, p, Word.shl.put(p, False{}, Word.shl.put(p, b, t)))},
        WCon{False{}, word_shl_iter(kp, p, Word.shl(p, Word.shl.put(p, b, t)))},
        word_shl_iter_wcon(kp, p, False{}, Word.shl.put(p, b, t)),
        Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, word_shl_iter(kp, p, r)},
          Word.shl.put(p, False{}, Word.shl.put(p, b, t)),
          Word.shl(p, Word.shl.put(p, b, t)),
          word_shl_put_step_zero(p, Word.shl.put(p, b, t))))

def word_shl_iter_self_zero(n: Nat, +w: Word(n)) -> {word_shl_iter(n, n, w) == Word.zero(n) : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{b, t}:
          Equal.trans(Word(1n+p),
            word_shl_iter(1n+p, 1n+p, WCon{b, t}),
            WCon{False{}, word_shl_iter(p, p, Word.shl.put(p, b, t))},
            WCon{False{}, Word.zero(p)},
            word_shl_iter_wcon(p, p, b, t),
            Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
              word_shl_iter(p, p, Word.shl.put(p, b, t)), Word.zero(p),
              word_shl_iter_self_zero(p, Word.shl.put(p, b, t))))

def bool_bit_mul(+n: Nat, b: Bool, +x: Word(n)) -> Word(n):
  match b:
    case False{}: Word.zero(n)
    case True{}: x

def word_mul_go_adc_l.arm(ah: Bool, bh: Bool, k: Bool, +n: Nat, +mp: Nat,
  +at: Word(mp), +bt: Word(mp), +c: Word(n),
  ih_f: {Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)) ==
    Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n)), Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))) : Word(n)},
  ih_t: {Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)) ==
    Word.add(n, Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n)), Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))), Word.shl(n, c)) : Word(n)}) ->
  {Word.mul.go(n, 1n+mp, Word.adc(1n+mp, WCon{ah, at}, WCon{bh, bt}, False{}, k), c, Word.zero(n)) ==
    Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{ah, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{bh, bt}, c, Word.zero(n))), bool_bit_mul(n, k, c)) : Word(n)}:
  match ah bh k:
    case False{} False{} False{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      Equal.sym(Word(n), Word.add(n, Word.add(n, ma, mb), Word.zero(n)), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)),
        Equal.trans(Word(n), Word.add(n, Word.add(n, ma, mb), Word.zero(n)), Word.add(n, ma, mb),
          Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)),
          word_add_zero_r(n, Word.add(n, ma, mb)),
          Equal.sym(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)), Word.add(n, ma, mb), ih_f)))
    case False{} False{} True{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      Equal.trans(Word(n),
        Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
        Word.add(n, c, Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n))),
        Word.add(n, Word.add(n, ma, mb), c),
        word_mul_go_step_true(n, mp, Word.adc(mp, at, bt, False{}, False{}), c),
        Equal.trans(Word(n), Word.add(n, c, Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n))),
          Word.add(n, c, Word.add(n, ma, mb)), Word.add(n, Word.add(n, ma, mb), c),
          Equal.cong(Word(n), Word(n), r => Word.add(n, c, r), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)), Word.add(n, ma, mb), ih_f),
          Word.add_comm(n, c, Word.add(n, ma, mb))))
    case False{} True{} False{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      +sb = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), Word.add(n, c, mb), word_mul_go_step_true(n, mp, bt, c))
      +s1 = Equal.trans(Word(n),
        Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
        Word.add(n, c, Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n))),
        Word.add(n, c, Word.add(n, ma, mb)),
        word_mul_go_step_true(n, mp, Word.adc(mp, at, bt, False{}, False{}), c),
        Equal.cong(Word(n), Word(n), r => Word.add(n, c, r), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)), Word.add(n, ma, mb), ih_f))
      +s2 = Equal.trans(Word(n), Word.add(n, c, Word.add(n, ma, mb)), Word.add(n, Word.add(n, c, ma), mb), Word.add(n, ma, Word.add(n, c, mb)),
        Equal.sym(Word(n), Word.add(n, Word.add(n, c, ma), mb), Word.add(n, c, Word.add(n, ma, mb)), word_add_assoc(n, c, ma, mb)),
        Equal.trans(Word(n), Word.add(n, Word.add(n, c, ma), mb), Word.add(n, Word.add(n, ma, c), mb), Word.add(n, ma, Word.add(n, c, mb)),
          Equal.cong(Word(n), Word(n), r => Word.add(n, r, mb), Word.add(n, c, ma), Word.add(n, ma, c), Word.add_comm(n, c, ma)),
          word_add_assoc(n, ma, c, mb)))
      Equal.trans(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
        Word.add(n, ma, Word.add(n, c, mb)),
        Word.add(n, Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), Word.zero(n)),
        Equal.trans(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
          Word.add(n, c, Word.add(n, ma, mb)), Word.add(n, ma, Word.add(n, c, mb)), s1, s2),
        Equal.trans(Word(n), Word.add(n, ma, Word.add(n, c, mb)), Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))),
          Word.add(n, Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), Word.zero(n)),
          Equal.cong(Word(n), Word(n), r => Word.add(n, ma, r), Word.add(n, c, mb), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), sb),
          Equal.sym(Word(n), Word.add(n, Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), Word.zero(n)),
            Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))),
            word_add_zero_r(n, Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)))))))
    case False{} True{} True{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      +sb = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), Word.add(n, c, mb), word_mul_go_step_true(n, mp, bt, c))
      +s1 = Equal.trans(Word(n),
        Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, ma, mb), Word.shl(n, c)),
        Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)),
        ih_t,
        Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, ma, mb), r), Word.shl(n, c), Word.add(n, c, c), word_shl_eq_add_self(n, c)))
      +s2 = Equal.trans(Word(n), Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)),
        Word.add(n, Word.add(n, ma, c), Word.add(n, mb, c)),
        Word.add(n, Word.add(n, ma, Word.add(n, c, mb)), c),
        word_add_swap_mid(n, ma, mb, c, c),
        Equal.trans(Word(n), Word.add(n, Word.add(n, ma, c), Word.add(n, mb, c)),
          Word.add(n, Word.add(n, Word.add(n, ma, c), mb), c),
          Word.add(n, Word.add(n, ma, Word.add(n, c, mb)), c),
          Equal.sym(Word(n), Word.add(n, Word.add(n, Word.add(n, ma, c), mb), c), Word.add(n, Word.add(n, ma, c), Word.add(n, mb, c)), word_add_assoc(n, Word.add(n, ma, c), mb, c)),
          Equal.cong(Word(n), Word(n), r => Word.add(n, r, c), Word.add(n, Word.add(n, ma, c), mb), Word.add(n, ma, Word.add(n, c, mb)), word_add_assoc(n, ma, c, mb))))
      Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, ma, Word.add(n, c, mb)), c),
        Word.add(n, Word.add(n, ma, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), c),
        Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
          Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)), Word.add(n, Word.add(n, ma, Word.add(n, c, mb)), c), s1, s2),
        Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, ma, r), c), Word.add(n, c, mb), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), sb))
    case True{} False{} False{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      +sa = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, ma), word_mul_go_step_true(n, mp, at, c))
      +s1 = Equal.trans(Word(n),
        Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
        Word.add(n, c, Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n))),
        Word.add(n, c, Word.add(n, ma, mb)),
        word_mul_go_step_true(n, mp, Word.adc(mp, at, bt, False{}, False{}), c),
        Equal.cong(Word(n), Word(n), r => Word.add(n, c, r), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)), Word.add(n, ma, mb), ih_f))
      +s2 = Equal.sym(Word(n), Word.add(n, Word.add(n, c, ma), mb), Word.add(n, c, Word.add(n, ma, mb)), word_add_assoc(n, c, ma, mb))
      Equal.trans(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
        Word.add(n, Word.add(n, c, ma), mb),
        Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb), Word.zero(n)),
        Equal.trans(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, False{})}, c, Word.zero(n)),
          Word.add(n, c, Word.add(n, ma, mb)), Word.add(n, Word.add(n, c, ma), mb), s1, s2),
        Equal.trans(Word(n), Word.add(n, Word.add(n, c, ma), mb), Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb),
          Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb), Word.zero(n)),
          Equal.cong(Word(n), Word(n), r => Word.add(n, r, mb), Word.add(n, c, ma), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), sa),
          Equal.sym(Word(n), Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb), Word.zero(n)),
            Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb),
            word_add_zero_r(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb)))))
    case True{} False{} True{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      +sa = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, ma), word_mul_go_step_true(n, mp, at, c))
      +s1 = Equal.trans(Word(n),
        Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, ma, mb), Word.shl(n, c)),
        Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)),
        ih_t,
        Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, ma, mb), r), Word.shl(n, c), Word.add(n, c, c), word_shl_eq_add_self(n, c)))
      +s2 = Equal.trans(Word(n), Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)),
        Word.add(n, Word.add(n, ma, c), Word.add(n, mb, c)),
        Word.add(n, Word.add(n, Word.add(n, c, ma), mb), c),
        word_add_swap_mid(n, ma, mb, c, c),
        Equal.trans(Word(n), Word.add(n, Word.add(n, ma, c), Word.add(n, mb, c)),
          Word.add(n, Word.add(n, c, ma), Word.add(n, mb, c)),
          Word.add(n, Word.add(n, Word.add(n, c, ma), mb), c),
          Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.add(n, mb, c)), Word.add(n, ma, c), Word.add(n, c, ma), Word.add_comm(n, ma, c)),
          Equal.sym(Word(n), Word.add(n, Word.add(n, Word.add(n, c, ma), mb), c), Word.add(n, Word.add(n, c, ma), Word.add(n, mb, c)), word_add_assoc(n, Word.add(n, c, ma), mb, c))))
      Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, Word.add(n, c, ma), mb), c),
        Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), mb), c),
        Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
          Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)), Word.add(n, Word.add(n, Word.add(n, c, ma), mb), c), s1, s2),
        Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, r, mb), c), Word.add(n, c, ma), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), sa))
    case True{} True{} False{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      +sa = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, ma), word_mul_go_step_true(n, mp, at, c))
      +sb = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), Word.add(n, c, mb), word_mul_go_step_true(n, mp, bt, c))
      +s1 = Equal.trans(Word(n),
        Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, ma, mb), Word.shl(n, c)),
        Word.add(n, Word.add(n, c, c), Word.add(n, ma, mb)),
        ih_t,
        Equal.trans(Word(n), Word.add(n, Word.add(n, ma, mb), Word.shl(n, c)), Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)),
          Word.add(n, Word.add(n, c, c), Word.add(n, ma, mb)),
          Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, ma, mb), r), Word.shl(n, c), Word.add(n, c, c), word_shl_eq_add_self(n, c)),
          Word.add_comm(n, Word.add(n, ma, mb), Word.add(n, c, c))))
      +s2 = word_add_swap_mid(n, c, c, ma, mb)
      +s3 = Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.add(n, c, mb)), Word.add(n, c, ma), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), sa)
      +s4 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), r), Word.add(n, c, mb), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), sb)
      +lhs_eq = Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, c, ma), Word.add(n, c, mb)),
        Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))),
        Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
          Word.add(n, Word.add(n, c, c), Word.add(n, ma, mb)), Word.add(n, Word.add(n, c, ma), Word.add(n, c, mb)), s1, s2),
        Equal.trans(Word(n), Word.add(n, Word.add(n, c, ma), Word.add(n, c, mb)),
          Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, mb)),
          Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), s3, s4))
      Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))),
        Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), Word.zero(n)),
        lhs_eq,
        Equal.sym(Word(n),
          Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), Word.zero(n)),
          Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))),
          word_add_zero_r(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))))))
    case True{} True{} True{}:
      +ma = Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n))
      +mb = Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))
      +sa = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, ma), word_mul_go_step_true(n, mp, at, c))
      +sb = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), Word.add(n, c, mb), word_mul_go_step_true(n, mp, bt, c))
      +s0 = word_mul_go_step_true(n, mp, Word.adc(mp, at, bt, False{}, True{}), c)
      +s1 = Equal.trans(Word(n),
        Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, ma, mb), Word.shl(n, c)),
        Word.add(n, Word.add(n, c, c), Word.add(n, ma, mb)),
        ih_t,
        Equal.trans(Word(n), Word.add(n, Word.add(n, ma, mb), Word.shl(n, c)), Word.add(n, Word.add(n, ma, mb), Word.add(n, c, c)),
          Word.add(n, Word.add(n, c, c), Word.add(n, ma, mb)),
          Equal.cong(Word(n), Word(n), r => Word.add(n, Word.add(n, ma, mb), r), Word.shl(n, c), Word.add(n, c, c), word_shl_eq_add_self(n, c)),
          Word.add_comm(n, Word.add(n, ma, mb), Word.add(n, c, c))))
      +s2 = word_add_swap_mid(n, c, c, ma, mb)
      +s3 = Equal.cong(Word(n), Word(n), r => Word.add(n, r, Word.add(n, c, mb)), Word.add(n, c, ma), Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), sa)
      +s4 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), r), Word.add(n, c, mb), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)), sb)
      +mid = Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
        Word.add(n, Word.add(n, c, ma), Word.add(n, c, mb)),
        Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))),
        Equal.trans(Word(n), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
          Word.add(n, Word.add(n, c, c), Word.add(n, ma, mb)), Word.add(n, Word.add(n, c, ma), Word.add(n, c, mb)), s1, s2),
        Equal.trans(Word(n), Word.add(n, Word.add(n, c, ma), Word.add(n, c, mb)),
          Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.add(n, c, mb)),
          Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), s3, s4))
      Equal.trans(Word(n),
        Word.mul.go(n, 1n+mp, WCon{True{}, Word.adc(mp, at, bt, False{}, True{})}, c, Word.zero(n)),
        Word.add(n, c, Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n))),
        Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), c),
        s0,
        Equal.trans(Word(n),
          Word.add(n, c, Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n))),
          Word.add(n, c, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n)))),
          Word.add(n, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), c),
          Equal.cong(Word(n), Word(n), r => Word.add(n, c, r), Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, True{}), Word.shl(n, c), Word.zero(n)),
            Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))), mid),
          Word.add_comm(n, c, Word.add(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, c, Word.zero(n)), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, c, Word.zero(n))))))

def word_mul_go_adc_l(m: Nat, +n: Nat, +a: Word(m), +b: Word(m), k: Bool, +c: Word(n),
  +hc: {word_shl_iter(m, n, c) == Word.zero(n) : Word(n)}) ->
  {Word.mul.go(n, m, Word.adc(m, a, b, False{}, k), c, Word.zero(n)) ==
    Word.add(n, Word.add(n, Word.mul.go(n, m, a, c, Word.zero(n)), Word.mul.go(n, m, b, c, Word.zero(n))), bool_bit_mul(n, k, c)) : Word(n)}:
  match m:
    case 0n:
      match a b:
        case WNil{} WNil{}:
          match k:
            case False{}:
              Equal.sym(Word(n), Word.add(n, Word.add(n, Word.zero(n), Word.zero(n)), Word.zero(n)), Word.zero(n),
                Equal.trans(Word(n), Word.add(n, Word.add(n, Word.zero(n), Word.zero(n)), Word.zero(n)), Word.add(n, Word.zero(n), Word.zero(n)), Word.zero(n),
                  word_add_zero_r(n, Word.add(n, Word.zero(n), Word.zero(n))), word_add_zero_r(n, Word.zero(n))))
            case True{}:
              Equal.sym(Word(n), Word.add(n, Word.add(n, Word.zero(n), Word.zero(n)), c), Word.zero(n),
                Equal.trans(Word(n), Word.add(n, Word.add(n, Word.zero(n), Word.zero(n)), c), Word.add(n, Word.zero(n), c), Word.zero(n),
                  Equal.cong(Word(n), Word(n), r => Word.add(n, r, c), Word.add(n, Word.zero(n), Word.zero(n)), Word.zero(n), word_add_zero_r(n, Word.zero(n))),
                  Equal.trans(Word(n), Word.add(n, Word.zero(n), c), c, Word.zero(n), word_add_zero_l(n, c), hc)))
    case 1n++mp:
      match a b:
        case WCon{ah, at} WCon{bh, bt}:
          word_mul_go_adc_l.arm(ah, bh, k, n, mp, at, bt, c,
            Equal.trans(Word(n),
              Word.mul.go(n, mp, Word.adc(mp, at, bt, False{}, False{}), Word.shl(n, c), Word.zero(n)),
              Word.add(n, Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n)), Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))), Word.zero(n)),
              Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n)), Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))),
              word_mul_go_adc_l(mp, n, at, bt, False{}, Word.shl(n, c), hc),
              word_add_zero_r(n, Word.add(n, Word.mul.go(n, mp, at, Word.shl(n, c), Word.zero(n)), Word.mul.go(n, mp, bt, Word.shl(n, c), Word.zero(n))))),
            word_mul_go_adc_l(mp, n, at, bt, True{}, Word.shl(n, c), hc))

def word_mul_distrib_l(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n)) ->
  {Word.mul(n, Word.add(n, a, b), c) == Word.add(n, Word.mul(n, a, c), Word.mul(n, b, c)) : Word(n)}:
  Equal.trans(Word(n),
    Word.mul(n, Word.add(n, a, b), c),
    Word.add(n, Word.add(n, Word.mul(n, a, c), Word.mul(n, b, c)), Word.zero(n)),
    Word.add(n, Word.mul(n, a, c), Word.mul(n, b, c)),
    word_mul_go_adc_l(n, n, a, b, False{}, c, word_shl_iter_self_zero(n, c)),
    word_add_zero_r(n, Word.add(n, Word.mul(n, a, c), Word.mul(n, b, c))))

def word_mul_shl_l(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.mul(n, Word.shl(n, a), b) == Word.shl(n, Word.mul(n, a, b)) : Word(n)}:
  Equal.trans(Word(n),
    Word.mul(n, Word.shl(n, a), b),
    Word.mul(n, Word.add(n, a, a), b),
    Word.shl(n, Word.mul(n, a, b)),
    Equal.cong(Word(n), Word(n), r => Word.mul(n, r, b), Word.shl(n, a), Word.add(n, a, a), word_shl_eq_add_self(n, a)),
    Equal.trans(Word(n),
      Word.mul(n, Word.add(n, a, a), b),
      Word.add(n, Word.mul(n, a, b), Word.mul(n, a, b)),
      Word.shl(n, Word.mul(n, a, b)),
      word_mul_distrib_l(n, a, a, b),
      Equal.sym(Word(n), Word.shl(n, Word.mul(n, a, b)), Word.add(n, Word.mul(n, a, b), Word.mul(n, a, b)),
        word_shl_eq_add_self(n, Word.mul(n, a, b)))))

def word_mul_go_assoc(m: Nat, +n: Nat, +a: Word(m), +b: Word(n), +c: Word(n)) ->
  {Word.mul(n, Word.mul.go(n, m, a, b, Word.zero(n)), c) ==
    Word.mul.go(n, m, a, Word.mul(n, b, c), Word.zero(n)) : Word(n)}:
  match m:
    case 0n:
      word_mul_zero_l(n, c)
    case 1n++mp:
      match a:
        case WCon{False{}, at}:
          Equal.trans(Word(n),
            Word.mul(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), c),
            Word.mul.go(n, mp, at, Word.mul(n, Word.shl(n, b), c), Word.zero(n)),
            Word.mul.go(n, mp, at, Word.shl(n, Word.mul(n, b, c)), Word.zero(n)),
            word_mul_go_assoc(mp, n, at, Word.shl(n, b), c),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, at, r, Word.zero(n)),
              Word.mul(n, Word.shl(n, b), c), Word.shl(n, Word.mul(n, b, c)), word_mul_shl_l(n, b, c)))
        case WCon{True{}, at}:
          +tl = Equal.trans(Word(n),
            Word.mul(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), c),
            Word.mul.go(n, mp, at, Word.mul(n, Word.shl(n, b), c), Word.zero(n)),
            Word.mul.go(n, mp, at, Word.shl(n, Word.mul(n, b, c)), Word.zero(n)),
            word_mul_go_assoc(mp, n, at, Word.shl(n, b), c),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, at, r, Word.zero(n)),
              Word.mul(n, Word.shl(n, b), c), Word.shl(n, Word.mul(n, b, c)), word_mul_shl_l(n, b, c)))
          +s1 = Equal.cong(Word(n), Word(n), r => Word.mul(n, r, c),
            Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)),
            Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))),
            word_mul_go_step_true(n, mp, at, b))
          +s2 = word_mul_distrib_l(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), c)
          +s3 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.mul(n, b, c), r),
            Word.mul(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), c),
            Word.mul.go(n, mp, at, Word.shl(n, Word.mul(n, b, c)), Word.zero(n)), tl)
          +s4 = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, at}, Word.mul(n, b, c), Word.zero(n)),
            Word.add(n, Word.mul(n, b, c), Word.mul.go(n, mp, at, Word.shl(n, Word.mul(n, b, c)), Word.zero(n))),
            word_mul_go_step_true(n, mp, at, Word.mul(n, b, c)))
          Equal.trans(Word(n), Word.mul(n, Word.mul.go(n, 1n+mp, WCon{True{}, at}, b, Word.zero(n)), c),
            Word.mul(n, Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))), c),
            Word.mul.go(n, 1n+mp, WCon{True{}, at}, Word.mul(n, b, c), Word.zero(n)),
            s1, Equal.trans(Word(n), Word.mul(n, Word.add(n, b, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n))), c),
              Word.add(n, Word.mul(n, b, c), Word.mul(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), c)),
              Word.mul.go(n, 1n+mp, WCon{True{}, at}, Word.mul(n, b, c), Word.zero(n)),
              s2, Equal.trans(Word(n), Word.add(n, Word.mul(n, b, c), Word.mul(n, Word.mul.go(n, mp, at, Word.shl(n, b), Word.zero(n)), c)),
                Word.add(n, Word.mul(n, b, c), Word.mul.go(n, mp, at, Word.shl(n, Word.mul(n, b, c)), Word.zero(n))),
                Word.mul.go(n, 1n+mp, WCon{True{}, at}, Word.mul(n, b, c), Word.zero(n)), s3, s4)))

def word_mul_assoc(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n)) ->
  {Word.mul(n, Word.mul(n, a, b), c) == Word.mul(n, a, Word.mul(n, b, c)) : Word(n)}:
  word_mul_go_assoc(n, n, a, b, c)

def word_mul_go_wcon_false(m: Nat, +p: Nat, +a: Word(m), +u: Word(p)) ->
  {Word.mul.go(1n+p, m, a, WCon{False{}, u}, Word.zero(1n+p)) ==
    WCon{False{}, Word.mul.go(p, m, a, u, Word.zero(p))} : Word(1n+p)}:
  match m:
    case 0n: {==}
    case 1n++mp:
      match a:
        case WCon{False{}, at}:
          Equal.trans(Word(1n+p),
            Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl.put(p, False{}, u)}, Word.zero(1n+p)),
            Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl(p, u)}, Word.zero(1n+p)),
            WCon{False{}, Word.mul.go(p, mp, at, Word.shl(p, u), Word.zero(p))},
            Equal.cong(Word(p), Word(1n+p), r => Word.mul.go(1n+p, mp, at, WCon{False{}, r}, Word.zero(1n+p)),
              Word.shl.put(p, False{}, u), Word.shl(p, u), word_shl_put_step_zero(p, u)),
            word_mul_go_wcon_false(mp, p, at, Word.shl(p, u)))
        case WCon{True{}, at}:
          +s1 = word_mul_go_step_true(1n+p, mp, at, WCon{False{}, u})
          +s2 = Equal.trans(Word(1n+p),
            Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl.put(p, False{}, u)}, Word.zero(1n+p)),
            Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl(p, u)}, Word.zero(1n+p)),
            WCon{False{}, Word.mul.go(p, mp, at, Word.shl(p, u), Word.zero(p))},
            Equal.cong(Word(p), Word(1n+p), r => Word.mul.go(1n+p, mp, at, WCon{False{}, r}, Word.zero(1n+p)),
              Word.shl.put(p, False{}, u), Word.shl(p, u), word_shl_put_step_zero(p, u)),
            word_mul_go_wcon_false(mp, p, at, Word.shl(p, u)))
          +s3 = Equal.cong(Word(1n+p), Word(1n+p), r => Word.add(1n+p, WCon{False{}, u}, r),
            Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl.put(p, False{}, u)}, Word.zero(1n+p)),
            WCon{False{}, Word.mul.go(p, mp, at, Word.shl(p, u), Word.zero(p))}, s2)
          +s4 = Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r},
            Word.add(p, u, Word.mul.go(p, mp, at, Word.shl(p, u), Word.zero(p))),
            Word.mul.go(p, 1n+mp, WCon{True{}, at}, u, Word.zero(p)),
            Equal.sym(Word(p), Word.mul.go(p, 1n+mp, WCon{True{}, at}, u, Word.zero(p)),
              Word.add(p, u, Word.mul.go(p, mp, at, Word.shl(p, u), Word.zero(p))),
              word_mul_go_step_true(p, mp, at, u)))
          Equal.trans(Word(1n+p), Word.mul.go(1n+p, 1n+mp, WCon{True{}, at}, WCon{False{}, u}, Word.zero(1n+p)),
            Word.add(1n+p, WCon{False{}, u}, Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl.put(p, False{}, u)}, Word.zero(1n+p))),
            WCon{False{}, Word.mul.go(p, 1n+mp, WCon{True{}, at}, u, Word.zero(p))},
            s1, Equal.trans(Word(1n+p),
              Word.add(1n+p, WCon{False{}, u}, Word.mul.go(1n+p, mp, at, WCon{False{}, Word.shl.put(p, False{}, u)}, Word.zero(1n+p))),
              WCon{False{}, Word.add(p, u, Word.mul.go(p, mp, at, Word.shl(p, u), Word.zero(p)))},
              WCon{False{}, Word.mul.go(p, 1n+mp, WCon{True{}, at}, u, Word.zero(p))}, s3, s4))

def word_shl_put_true_zero(n: Nat) -> {Word.shl.put(n, True{}, Word.zero(n)) == word_one(n) : Word(n)}:
  match n:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r},
        Word.shl.put(p, False{}, Word.zero(p)), Word.zero(p),
        Equal.trans(Word(p), Word.shl.put(p, False{}, Word.zero(p)), Word.shl(p, Word.zero(p)), Word.zero(p),
          word_shl_put_step_zero(p, Word.zero(p)), word_shl_zero(p)))

def word_mul_one_r(n: Nat, +a: Word(n)) -> {Word.mul(n, a, word_one(n)) == a : Word(n)}:
  match n:
    case 0n:
      match a:
        case WNil{}: {==}
    case 1n++p:
      match a:
        case WCon{False{}, at}:
          +s1 = Equal.cong(Word(p), Word(1n+p), r => Word.mul.go(1n+p, p, at, WCon{False{}, r}, Word.zero(1n+p)),
            Word.shl.put(p, True{}, Word.zero(p)), word_one(p), word_shl_put_true_zero(p))
          +s2 = word_mul_go_wcon_false(p, p, at, word_one(p))
          +s3 = Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.mul(p, at, word_one(p)), at, word_mul_one_r(p, at))
          Equal.trans(Word(1n+p), Word.mul.go(1n+p, p, at, WCon{False{}, Word.shl.put(p, True{}, Word.zero(p))}, Word.zero(1n+p)),
            Word.mul.go(1n+p, p, at, WCon{False{}, word_one(p)}, Word.zero(1n+p)), WCon{False{}, at},
            s1, Equal.trans(Word(1n+p), Word.mul.go(1n+p, p, at, WCon{False{}, word_one(p)}, Word.zero(1n+p)),
              WCon{False{}, Word.mul(p, at, word_one(p))}, WCon{False{}, at}, s2, s3))
        case WCon{True{}, at}:
          +s0 = word_mul_go_step_true(1n+p, p, at, word_one(1n+p))
          +s1 = Equal.cong(Word(p), Word(1n+p), r => Word.mul.go(1n+p, p, at, WCon{False{}, r}, Word.zero(1n+p)),
            Word.shl.put(p, True{}, Word.zero(p)), word_one(p), word_shl_put_true_zero(p))
          +s2 = word_mul_go_wcon_false(p, p, at, word_one(p))
          +s3 = Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.mul(p, at, word_one(p)), at, word_mul_one_r(p, at))
          +tl = Equal.trans(Word(1n+p), Word.mul.go(1n+p, p, at, WCon{False{}, Word.shl.put(p, True{}, Word.zero(p))}, Word.zero(1n+p)),
            Word.mul.go(1n+p, p, at, WCon{False{}, word_one(p)}, Word.zero(1n+p)), WCon{False{}, at},
            s1, Equal.trans(Word(1n+p), Word.mul.go(1n+p, p, at, WCon{False{}, word_one(p)}, Word.zero(1n+p)),
              WCon{False{}, Word.mul(p, at, word_one(p))}, WCon{False{}, at}, s2, s3))
          Equal.trans(Word(1n+p), Word.mul.go(1n+p, 1n+p, WCon{True{}, at}, word_one(1n+p), Word.zero(1n+p)),
            Word.add(1n+p, word_one(1n+p), Word.mul.go(1n+p, p, at, WCon{False{}, Word.shl.put(p, True{}, Word.zero(p))}, Word.zero(1n+p))),
            WCon{True{}, at},
            s0, Equal.trans(Word(1n+p),
              Word.add(1n+p, word_one(1n+p), Word.mul.go(1n+p, p, at, WCon{False{}, Word.shl.put(p, True{}, Word.zero(p))}, Word.zero(1n+p))),
              WCon{True{}, Word.add(p, Word.zero(p), at)}, WCon{True{}, at},
              Equal.cong(Word(1n+p), Word(1n+p), r => Word.add(1n+p, word_one(1n+p), r),
                Word.mul.go(1n+p, p, at, WCon{False{}, Word.shl.put(p, True{}, Word.zero(p))}, Word.zero(1n+p)), WCon{False{}, at}, tl),
              Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.add(p, Word.zero(p), at), at, word_add_zero_l(p, at))))

def word_mul_go_assoc_r(m: Nat, +n: Nat, +a: Word(n), +b: Word(m), +u: Word(n)) ->
  {Word.mul(n, a, Word.mul.go(n, m, b, u, Word.zero(n))) ==
    Word.mul.go(n, m, b, Word.mul(n, a, u), Word.zero(n)) : Word(n)}:
  match m:
    case 0n:
      word_mul_zero_r(n, a)
    case 1n++mp:
      match b:
        case WCon{False{}, bt}:
          Equal.trans(Word(n),
            Word.mul(n, a, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n))),
            Word.mul.go(n, mp, bt, Word.mul(n, a, Word.shl(n, u)), Word.zero(n)),
            Word.mul.go(n, mp, bt, Word.shl(n, Word.mul(n, a, u)), Word.zero(n)),
            word_mul_go_assoc_r(mp, n, a, bt, Word.shl(n, u)),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, bt, r, Word.zero(n)),
              Word.mul(n, a, Word.shl(n, u)), Word.shl(n, Word.mul(n, a, u)), word_mul_shl_r(n, a, u)))
        case WCon{True{}, bt}:
          +tl = Equal.trans(Word(n),
            Word.mul(n, a, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n))),
            Word.mul.go(n, mp, bt, Word.mul(n, a, Word.shl(n, u)), Word.zero(n)),
            Word.mul.go(n, mp, bt, Word.shl(n, Word.mul(n, a, u)), Word.zero(n)),
            word_mul_go_assoc_r(mp, n, a, bt, Word.shl(n, u)),
            Equal.cong(Word(n), Word(n), r => Word.mul.go(n, mp, bt, r, Word.zero(n)),
              Word.mul(n, a, Word.shl(n, u)), Word.shl(n, Word.mul(n, a, u)), word_mul_shl_r(n, a, u)))
          +s1 = Equal.cong(Word(n), Word(n), r => Word.mul(n, a, r),
            Word.mul.go(n, 1n+mp, WCon{True{}, bt}, u, Word.zero(n)),
            Word.add(n, u, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n))),
            word_mul_go_step_true(n, mp, bt, u))
          +s2 = word_mul_distrib_r(n, a, u, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n)))
          +s3 = Equal.cong(Word(n), Word(n), r => Word.add(n, Word.mul(n, a, u), r),
            Word.mul(n, a, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n))),
            Word.mul.go(n, mp, bt, Word.shl(n, Word.mul(n, a, u)), Word.zero(n)), tl)
          +s4 = Equal.sym(Word(n), Word.mul.go(n, 1n+mp, WCon{True{}, bt}, Word.mul(n, a, u), Word.zero(n)),
            Word.add(n, Word.mul(n, a, u), Word.mul.go(n, mp, bt, Word.shl(n, Word.mul(n, a, u)), Word.zero(n))),
            word_mul_go_step_true(n, mp, bt, Word.mul(n, a, u)))
          Equal.trans(Word(n), Word.mul(n, a, Word.mul.go(n, 1n+mp, WCon{True{}, bt}, u, Word.zero(n))),
            Word.mul(n, a, Word.add(n, u, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n)))),
            Word.mul.go(n, 1n+mp, WCon{True{}, bt}, Word.mul(n, a, u), Word.zero(n)),
            s1, Equal.trans(Word(n), Word.mul(n, a, Word.add(n, u, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n)))),
              Word.add(n, Word.mul(n, a, u), Word.mul(n, a, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n)))),
              Word.mul.go(n, 1n+mp, WCon{True{}, bt}, Word.mul(n, a, u), Word.zero(n)),
              s2, Equal.trans(Word(n), Word.add(n, Word.mul(n, a, u), Word.mul(n, a, Word.mul.go(n, mp, bt, Word.shl(n, u), Word.zero(n)))),
                Word.add(n, Word.mul(n, a, u), Word.mul.go(n, mp, bt, Word.shl(n, Word.mul(n, a, u)), Word.zero(n))),
                Word.mul.go(n, 1n+mp, WCon{True{}, bt}, Word.mul(n, a, u), Word.zero(n)), s3, s4)))

def word_mul_comm(+n: Nat, +a: Word(n), +b: Word(n)) -> {Word.mul(n, a, b) == Word.mul(n, b, a) : Word(n)}:
  Equal.trans(Word(n), Word.mul(n, a, b), Word.mul(n, a, Word.mul(n, b, word_one(n))), Word.mul(n, b, a),
    Equal.cong(Word(n), Word(n), r => Word.mul(n, a, r), b, Word.mul(n, b, word_one(n)),
      Equal.sym(Word(n), Word.mul(n, b, word_one(n)), b, word_mul_one_r(n, b))),
    Equal.trans(Word(n), Word.mul(n, a, Word.mul(n, b, word_one(n))),
      Word.mul.go(n, n, b, Word.mul(n, a, word_one(n)), Word.zero(n)), Word.mul(n, b, a),
      word_mul_go_assoc_r(n, n, a, b, word_one(n)),
      Equal.cong(Word(n), Word(n), r => Word.mul.go(n, n, b, r, Word.zero(n)),
        Word.mul(n, a, word_one(n)), a, word_mul_one_r(n, a))))

# ==============================================================================
# Section 3: Carry-out, Splitting/Concatenation Homomorphisms, Order, and U32 Bridge
# ==============================================================================

def bool_full_add_carry(a: Bool, +b: Bool, +c: Bool) -> Bool:
  match a:
    case False{}: Bool.and(b, c)
    case True{}: Bool.or(b, c)

def word_adc_carry(n: Nat, a: Word(n), b: Word(n), c: Bool) -> Bool:
  match n:
    case 0n: c
    case 1n+p:
      match a b:
        case WCon{ab, at} WCon{bb, bt}:
          word_adc_carry(p, at, bt, bool_full_add_carry(ab, bb, c))

def word_add_carry(+n: Nat, a: Word(n), b: Word(n)) -> Bool:
  word_adc_carry(n, a, b, False{})

def word_adc_carry_zero_r(n: Nat, +a: Word(n)) -> {word_adc_carry(n, a, Word.zero(n), False{}) == False{} : Bool}:
  match n:
    case 0n: {==}
    case 1n++p:
      match a:
        case WCon{False{}, at}: word_adc_carry_zero_r(p, at)
        case WCon{True{}, at}: word_adc_carry_zero_r(p, at)

def word_adc_carry_zero_l(n: Nat, +b: Word(n)) -> {word_adc_carry(n, Word.zero(n), b, False{}) == False{} : Bool}:
  match n:
    case 0n: {==}
    case 1n++p:
      match b:
        case WCon{False{}, bt}: word_adc_carry_zero_l(p, bt)
        case WCon{True{}, bt}: word_adc_carry_zero_l(p, bt)

def word_adc_carry_comm(n: Nat, +a: Word(n), +b: Word(n), c: Bool) ->
  {word_adc_carry(n, a, b, c) == word_adc_carry(n, b, a, c) : Bool}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b c:
        case WCon{False{}, at} WCon{False{}, bt} False{}: word_adc_carry_comm(p, at, bt, False{})
        case WCon{False{}, at} WCon{False{}, bt} True{}: word_adc_carry_comm(p, at, bt, False{})
        case WCon{False{}, at} WCon{True{}, bt} False{}: word_adc_carry_comm(p, at, bt, False{})
        case WCon{False{}, at} WCon{True{}, bt} True{}: word_adc_carry_comm(p, at, bt, True{})
        case WCon{True{}, at} WCon{False{}, bt} False{}: word_adc_carry_comm(p, at, bt, False{})
        case WCon{True{}, at} WCon{False{}, bt} True{}: word_adc_carry_comm(p, at, bt, True{})
        case WCon{True{}, at} WCon{True{}, bt} False{}: word_adc_carry_comm(p, at, bt, True{})
        case WCon{True{}, at} WCon{True{}, bt} True{}: word_adc_carry_comm(p, at, bt, True{})

def word_adc_cat(k: Nat, +m: Nat, +a_lo: Word(k), +a_hi: Word(m), +b_lo: Word(k), +b_hi: Word(m), c: Bool) ->
  {Word.adc(Nat.add(k, m), word_cat(k, m, a_lo, a_hi), word_cat(k, m, b_lo, b_hi), False{}, c) ==
    word_cat(k, m, Word.adc(k, a_lo, b_lo, False{}, c), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(k, a_lo, b_lo, c))) : Word(Nat.add(k, m))}:
  match k:
    case 0n:
      match a_lo b_lo:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a_lo b_lo c:
        case WCon{False{}, at} WCon{False{}, bt} False{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{False{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, False{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, False{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, False{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, False{}))
        case WCon{False{}, at} WCon{False{}, bt} True{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{True{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, False{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, False{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, False{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, False{}))
        case WCon{False{}, at} WCon{True{}, bt} False{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{True{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, False{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, False{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, False{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, False{}))
        case WCon{False{}, at} WCon{True{}, bt} True{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{False{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, True{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, True{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, True{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, True{}))
        case WCon{True{}, at} WCon{False{}, bt} False{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{True{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, False{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, False{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, False{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, False{}))
        case WCon{True{}, at} WCon{False{}, bt} True{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{False{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, True{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, True{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, True{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, True{}))
        case WCon{True{}, at} WCon{True{}, bt} False{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{False{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, True{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, True{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, True{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, True{}))
        case WCon{True{}, at} WCon{True{}, bt} True{}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{True{}, r},
            Word.adc(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi), False{}, True{}),
            word_cat(p, m, Word.adc(p, at, bt, False{}, True{}), Word.adc(m, a_hi, b_hi, False{}, word_adc_carry(p, at, bt, True{}))),
            word_adc_cat(p, m, at, a_hi, bt, b_hi, True{}))

def word_adc_carry_cat(k: Nat, +m: Nat, +a_lo: Word(k), +a_hi: Word(m), +b_lo: Word(k), +b_hi: Word(m), c: Bool) ->
  {word_adc_carry(Nat.add(k, m), word_cat(k, m, a_lo, a_hi), word_cat(k, m, b_lo, b_hi), c) ==
    word_adc_carry(m, a_hi, b_hi, word_adc_carry(k, a_lo, b_lo, c)) : Bool}:
  match k:
    case 0n:
      match a_lo b_lo:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a_lo b_lo c:
        case WCon{False{}, at} WCon{False{}, bt} False{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, False{})
        case WCon{False{}, at} WCon{False{}, bt} True{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, False{})
        case WCon{False{}, at} WCon{True{}, bt} False{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, False{})
        case WCon{False{}, at} WCon{True{}, bt} True{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, True{})
        case WCon{True{}, at} WCon{False{}, bt} False{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, False{})
        case WCon{True{}, at} WCon{False{}, bt} True{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, True{})
        case WCon{True{}, at} WCon{True{}, bt} False{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, True{})
        case WCon{True{}, at} WCon{True{}, bt} True{}: word_adc_carry_cat(p, m, at, a_hi, bt, b_hi, True{})

def word_add_zext_no_carry(+k: Nat, +m: Nat, +a: Word(k), +b: Word(k),
  hnc: {word_add_carry(k, a, b) == False{} : Bool}) ->
  {Word.add(Nat.add(k, m), word_zext(k, m, a), word_zext(k, m, b)) ==
    word_zext(k, m, Word.add(k, a, b)) : Word(Nat.add(k, m))}:
  +s1 = word_adc_cat(k, m, a, Word.zero(m), b, Word.zero(m), False{})
  +s2 = Equal.cong(Bool, Word(Nat.add(k, m)),
    c => word_cat(k, m, Word.add(k, a, b), Word.adc(m, Word.zero(m), Word.zero(m), False{}, c)),
    word_add_carry(k, a, b), False{}, hnc)
  +s3 = Equal.cong(Word(m), Word(Nat.add(k, m)),
    r => word_cat(k, m, Word.add(k, a, b), r),
    Word.add(m, Word.zero(m), Word.zero(m)), Word.zero(m), word_add_zero_r(m, Word.zero(m)))
  Equal.trans(Word(Nat.add(k, m)),
    Word.add(Nat.add(k, m), word_zext(k, m, a), word_zext(k, m, b)),
    word_cat(k, m, Word.add(k, a, b), Word.adc(m, Word.zero(m), Word.zero(m), False{}, word_add_carry(k, a, b))),
    word_zext(k, m, Word.add(k, a, b)),
    s1, Equal.trans(Word(Nat.add(k, m)),
      word_cat(k, m, Word.add(k, a, b), Word.adc(m, Word.zero(m), Word.zero(m), False{}, word_add_carry(k, a, b))),
      word_cat(k, m, Word.add(k, a, b), Word.add(m, Word.zero(m), Word.zero(m))),
      word_zext(k, m, Word.add(k, a, b)), s2, s3))

def word_cat_eq_add(+k: Nat, +m: Nat, +lo: Word(k), +hi: Word(m)) ->
  {Word.add(Nat.add(k, m), word_zext(k, m, lo), word_shl_k(k, m, hi)) == word_cat(k, m, lo, hi) : Word(Nat.add(k, m))}:
  +s1 = word_adc_cat(k, m, lo, Word.zero(m), Word.zero(k), hi, False{})
  +s2 = Equal.cong(Bool, Word(Nat.add(k, m)),
    c => word_cat(k, m, Word.add(k, lo, Word.zero(k)), Word.adc(m, Word.zero(m), hi, False{}, c)),
    word_adc_carry(k, lo, Word.zero(k), False{}), False{}, word_adc_carry_zero_r(k, lo))
  +s3 = Equal.cong(Word(k), Word(Nat.add(k, m)),
    r => word_cat(k, m, r, Word.add(m, Word.zero(m), hi)),
    Word.add(k, lo, Word.zero(k)), lo, word_add_zero_r(k, lo))
  +s4 = Equal.cong(Word(m), Word(Nat.add(k, m)),
    r => word_cat(k, m, lo, r),
    Word.add(m, Word.zero(m), hi), hi, word_add_zero_l(m, hi))
  Equal.trans(Word(Nat.add(k, m)),
    Word.add(Nat.add(k, m), word_zext(k, m, lo), word_shl_k(k, m, hi)),
    word_cat(k, m, Word.add(k, lo, Word.zero(k)), Word.adc(m, Word.zero(m), hi, False{}, word_adc_carry(k, lo, Word.zero(k), False{}))),
    word_cat(k, m, lo, hi),
    s1, Equal.trans(Word(Nat.add(k, m)),
      word_cat(k, m, Word.add(k, lo, Word.zero(k)), Word.adc(m, Word.zero(m), hi, False{}, word_adc_carry(k, lo, Word.zero(k), False{}))),
      word_cat(k, m, Word.add(k, lo, Word.zero(k)), Word.add(m, Word.zero(m), hi)),
      word_cat(k, m, lo, hi),
      s2, Equal.trans(Word(Nat.add(k, m)),
        word_cat(k, m, Word.add(k, lo, Word.zero(k)), Word.add(m, Word.zero(m), hi)),
        word_cat(k, m, lo, Word.add(m, Word.zero(m), hi)),
        word_cat(k, m, lo, hi), s3, s4)))

def word_shl_k_add(+k: Nat, +m: Nat, +a: Word(m), +b: Word(m)) ->
  {Word.add(Nat.add(k, m), word_shl_k(k, m, a), word_shl_k(k, m, b)) ==
    word_shl_k(k, m, Word.add(m, a, b)) : Word(Nat.add(k, m))}:
  +s1 = word_adc_cat(k, m, Word.zero(k), a, Word.zero(k), b, False{})
  +s2 = Equal.cong(Bool, Word(Nat.add(k, m)),
    c => word_cat(k, m, Word.add(k, Word.zero(k), Word.zero(k)), Word.adc(m, a, b, False{}, c)),
    word_adc_carry(k, Word.zero(k), Word.zero(k), False{}), False{}, word_adc_carry_zero_r(k, Word.zero(k)))
  +s3 = Equal.cong(Word(k), Word(Nat.add(k, m)),
    r => word_cat(k, m, r, Word.add(m, a, b)),
    Word.add(k, Word.zero(k), Word.zero(k)), Word.zero(k), word_add_zero_r(k, Word.zero(k)))
  Equal.trans(Word(Nat.add(k, m)),
    Word.add(Nat.add(k, m), word_shl_k(k, m, a), word_shl_k(k, m, b)),
    word_cat(k, m, Word.add(k, Word.zero(k), Word.zero(k)), Word.adc(m, a, b, False{}, word_adc_carry(k, Word.zero(k), Word.zero(k), False{}))),
    word_shl_k(k, m, Word.add(m, a, b)),
    s1, Equal.trans(Word(Nat.add(k, m)),
      word_cat(k, m, Word.add(k, Word.zero(k), Word.zero(k)), Word.adc(m, a, b, False{}, word_adc_carry(k, Word.zero(k), Word.zero(k), False{}))),
      word_cat(k, m, Word.add(k, Word.zero(k), Word.zero(k)), Word.add(m, a, b)),
      word_shl_k(k, m, Word.add(m, a, b)), s2, s3))

def word_mul_go_shl_k(k: Nat, +m: Nat, +r: Nat, +a: Word(r), +b: Word(m)) ->
  {Word.mul.go(Nat.add(k, m), r, a, word_shl_k(k, m, b), Word.zero(Nat.add(k, m))) ==
    word_shl_k(k, m, Word.mul.go(m, r, a, b, Word.zero(m))) : Word(Nat.add(k, m))}:
  match k:
    case 0n: {==}
    case 1n++kp:
      Equal.trans(Word(1n+Nat.add(kp, m)),
        Word.mul.go(1n+Nat.add(kp, m), r, a, WCon{False{}, word_shl_k(kp, m, b)}, Word.zero(1n+Nat.add(kp, m))),
        WCon{False{}, Word.mul.go(Nat.add(kp, m), r, a, word_shl_k(kp, m, b), Word.zero(Nat.add(kp, m)))},
        WCon{False{}, word_shl_k(kp, m, Word.mul.go(m, r, a, b, Word.zero(m)))},
        word_mul_go_wcon_false(r, Nat.add(kp, m), a, word_shl_k(kp, m, b)),
        Equal.cong(Word(Nat.add(kp, m)), Word(1n+Nat.add(kp, m)), w => WCon{False{}, w},
          Word.mul.go(Nat.add(kp, m), r, a, word_shl_k(kp, m, b), Word.zero(Nat.add(kp, m))),
          word_shl_k(kp, m, Word.mul.go(m, r, a, b, Word.zero(m))),
          word_mul_go_shl_k(kp, m, r, a, b)))

def word_mul_go_zext_a(k: Nat, +m: Nat, +n: Nat, +a: Word(k), +b: Word(n)) ->
  {Word.mul.go(n, Nat.add(k, m), word_zext(k, m, a), b, Word.zero(n)) ==
    Word.mul.go(n, k, a, b, Word.zero(n)) : Word(n)}:
  match k:
    case 0n:
      match a:
        case WNil{}: word_mul_go_zero_l(m, n, b)
    case 1n++kp:
      match a:
        case WCon{False{}, at}:
          word_mul_go_zext_a(kp, m, n, at, Word.shl(n, b))
        case WCon{True{}, at}:
          Equal.trans(Word(n),
            Word.mul.go(n, 1n+Nat.add(kp, m), WCon{True{}, word_zext(kp, m, at)}, b, Word.zero(n)),
            Word.add(n, b, Word.mul.go(n, Nat.add(kp, m), word_zext(kp, m, at), Word.shl(n, b), Word.zero(n))),
            Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)),
            word_mul_go_step_true(n, Nat.add(kp, m), word_zext(kp, m, at), b),
            Equal.trans(Word(n),
              Word.add(n, b, Word.mul.go(n, Nat.add(kp, m), word_zext(kp, m, at), Word.shl(n, b), Word.zero(n))),
              Word.add(n, b, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))),
              Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)),
              Equal.cong(Word(n), Word(n), r => Word.add(n, b, r),
                Word.mul.go(n, Nat.add(kp, m), word_zext(kp, m, at), Word.shl(n, b), Word.zero(n)),
                Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n)),
                word_mul_go_zext_a(kp, m, n, at, Word.shl(n, b))),
              Equal.sym(Word(n), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)),
                Word.add(n, b, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))),
                word_mul_go_step_true(n, kp, at, b))))

# Truncation homomorphism word_lo:
def word_lo_adc(+k: Nat, +m: Nat, +a: Word(Nat.add(k, m)), +b: Word(Nat.add(k, m)), +c: Bool) ->
  {word_lo(k, m, Word.adc(Nat.add(k, m), a, b, False{}, c)) ==
    Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c) : Word(k)}:
  +s1 = Equal.cong(Word(Nat.add(k, m)), Word(k), w => word_lo(k, m, Word.adc(Nat.add(k, m), w, b, False{}, c)),
    a, word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)),
    Equal.sym(Word(Nat.add(k, m)), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), a, word_cat_lo_hi(k, m, a)))
  +s2 = Equal.cong(Word(Nat.add(k, m)), Word(k), w => word_lo(k, m, Word.adc(Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), w, False{}, c)),
    b, word_cat(k, m, word_lo(k, m, b), word_hi(k, m, b)),
    Equal.sym(Word(Nat.add(k, m)), word_cat(k, m, word_lo(k, m, b), word_hi(k, m, b)), b, word_cat_lo_hi(k, m, b)))
  +s3 = Equal.cong(Word(Nat.add(k, m)), Word(k), w => word_lo(k, m, w),
    Word.adc(Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), word_cat(k, m, word_lo(k, m, b), word_hi(k, m, b)), False{}, c),
    word_cat(k, m, Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c), Word.adc(m, word_hi(k, m, a), word_hi(k, m, b), False{}, word_adc_carry(k, word_lo(k, m, a), word_lo(k, m, b), c))),
    word_adc_cat(k, m, word_lo(k, m, a), word_hi(k, m, a), word_lo(k, m, b), word_hi(k, m, b), c))
  +s4 = word_lo_cat(k, m, Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c),
    Word.adc(m, word_hi(k, m, a), word_hi(k, m, b), False{}, word_adc_carry(k, word_lo(k, m, a), word_lo(k, m, b), c)))
  Equal.trans(Word(k), word_lo(k, m, Word.adc(Nat.add(k, m), a, b, False{}, c)),
    word_lo(k, m, Word.adc(Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), b, False{}, c)),
    Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c),
    s1, Equal.trans(Word(k),
      word_lo(k, m, Word.adc(Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), b, False{}, c)),
      word_lo(k, m, Word.adc(Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), word_cat(k, m, word_lo(k, m, b), word_hi(k, m, b)), False{}, c)),
      Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c),
      s2, Equal.trans(Word(k),
        word_lo(k, m, Word.adc(Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), word_cat(k, m, word_lo(k, m, b), word_hi(k, m, b)), False{}, c)),
        word_lo(k, m, word_cat(k, m, Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c), Word.adc(m, word_hi(k, m, a), word_hi(k, m, b), False{}, word_adc_carry(k, word_lo(k, m, a), word_lo(k, m, b), c)))),
        Word.adc(k, word_lo(k, m, a), word_lo(k, m, b), False{}, c), s3, s4)))

def word_lo_add(+k: Nat, +m: Nat, +a: Word(Nat.add(k, m)), +b: Word(Nat.add(k, m))) ->
  {word_lo(k, m, Word.add(Nat.add(k, m), a, b)) == Word.add(k, word_lo(k, m, a), word_lo(k, m, b)) : Word(k)}:
  word_lo_adc(k, m, a, b, False{})

def word_lo_zero(k: Nat, +m: Nat) -> {word_lo(k, m, Word.zero(Nat.add(k, m))) == Word.zero(k) : Word(k)}:
  match k:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, word_lo(p, m, Word.zero(Nat.add(p, m))), Word.zero(p), word_lo_zero(p, m))

def word_lo_shl(+k: Nat, +m: Nat, +a: Word(Nat.add(k, m))) ->
  {word_lo(k, m, Word.shl(Nat.add(k, m), a)) == Word.shl(k, word_lo(k, m, a)) : Word(k)}:
  Equal.trans(Word(k), word_lo(k, m, Word.shl(Nat.add(k, m), a)),
    word_lo(k, m, Word.add(Nat.add(k, m), a, a)), Word.shl(k, word_lo(k, m, a)),
    Equal.cong(Word(Nat.add(k, m)), Word(k), w => word_lo(k, m, w),
      Word.shl(Nat.add(k, m), a), Word.add(Nat.add(k, m), a, a), word_shl_eq_add_self(Nat.add(k, m), a)),
    Equal.trans(Word(k), word_lo(k, m, Word.add(Nat.add(k, m), a, a)),
      Word.add(k, word_lo(k, m, a), word_lo(k, m, a)), Word.shl(k, word_lo(k, m, a)),
      word_lo_add(k, m, a, a),
      Equal.sym(Word(k), Word.shl(k, word_lo(k, m, a)), Word.add(k, word_lo(k, m, a), word_lo(k, m, a)),
        word_shl_eq_add_self(k, word_lo(k, m, a)))))

def word_lo_mul_go(r: Nat, +k: Nat, +m: Nat, +a: Word(r), +b: Word(Nat.add(k, m))) ->
  {word_lo(k, m, Word.mul.go(Nat.add(k, m), r, a, b, Word.zero(Nat.add(k, m)))) ==
    Word.mul.go(k, r, a, word_lo(k, m, b), Word.zero(k)) : Word(k)}:
  match r:
    case 0n: word_lo_zero(k, m)
    case 1n++rp:
      match a:
        case WCon{False{}, at}:
          Equal.trans(Word(k),
            word_lo(k, m, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m)))),
            Word.mul.go(k, rp, at, word_lo(k, m, Word.shl(Nat.add(k, m), b)), Word.zero(k)),
            Word.mul.go(k, rp, at, Word.shl(k, word_lo(k, m, b)), Word.zero(k)),
            word_lo_mul_go(rp, k, m, at, Word.shl(Nat.add(k, m), b)),
            Equal.cong(Word(k), Word(k), w => Word.mul.go(k, rp, at, w, Word.zero(k)),
              word_lo(k, m, Word.shl(Nat.add(k, m), b)), Word.shl(k, word_lo(k, m, b)), word_lo_shl(k, m, b)))
        case WCon{True{}, at}:
          +tl = Equal.trans(Word(k),
            word_lo(k, m, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m)))),
            Word.mul.go(k, rp, at, word_lo(k, m, Word.shl(Nat.add(k, m), b)), Word.zero(k)),
            Word.mul.go(k, rp, at, Word.shl(k, word_lo(k, m, b)), Word.zero(k)),
            word_lo_mul_go(rp, k, m, at, Word.shl(Nat.add(k, m), b)),
            Equal.cong(Word(k), Word(k), w => Word.mul.go(k, rp, at, w, Word.zero(k)),
              word_lo(k, m, Word.shl(Nat.add(k, m), b)), Word.shl(k, word_lo(k, m, b)), word_lo_shl(k, m, b)))
          +s1 = Equal.cong(Word(Nat.add(k, m)), Word(k), w => word_lo(k, m, w),
            Word.mul.go(Nat.add(k, m), 1n+rp, WCon{True{}, at}, b, Word.zero(Nat.add(k, m))),
            Word.add(Nat.add(k, m), b, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m)))),
            word_mul_go_step_true(Nat.add(k, m), rp, at, b))
          +s2 = word_lo_add(k, m, b, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m))))
          +s3 = Equal.cong(Word(k), Word(k), w => Word.add(k, word_lo(k, m, b), w),
            word_lo(k, m, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m)))),
            Word.mul.go(k, rp, at, Word.shl(k, word_lo(k, m, b)), Word.zero(k)), tl)
          +s4 = Equal.sym(Word(k), Word.mul.go(k, 1n+rp, WCon{True{}, at}, word_lo(k, m, b), Word.zero(k)),
            Word.add(k, word_lo(k, m, b), Word.mul.go(k, rp, at, Word.shl(k, word_lo(k, m, b)), Word.zero(k))),
            word_mul_go_step_true(k, rp, at, word_lo(k, m, b)))
          Equal.trans(Word(k),
            word_lo(k, m, Word.mul.go(Nat.add(k, m), 1n+rp, WCon{True{}, at}, b, Word.zero(Nat.add(k, m)))),
            word_lo(k, m, Word.add(Nat.add(k, m), b, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m))))),
            Word.mul.go(k, 1n+rp, WCon{True{}, at}, word_lo(k, m, b), Word.zero(k)),
            s1, Equal.trans(Word(k),
              word_lo(k, m, Word.add(Nat.add(k, m), b, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m))))),
              Word.add(k, word_lo(k, m, b), word_lo(k, m, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m))))),
              Word.mul.go(k, 1n+rp, WCon{True{}, at}, word_lo(k, m, b), Word.zero(k)),
              s2, Equal.trans(Word(k),
                Word.add(k, word_lo(k, m, b), word_lo(k, m, Word.mul.go(Nat.add(k, m), rp, at, Word.shl(Nat.add(k, m), b), Word.zero(Nat.add(k, m))))),
                Word.add(k, word_lo(k, m, b), Word.mul.go(k, rp, at, Word.shl(k, word_lo(k, m, b)), Word.zero(k))),
                Word.mul.go(k, 1n+rp, WCon{True{}, at}, word_lo(k, m, b), Word.zero(k)), s3, s4)))

def word_mul_go_hi_zero(m: Nat, +k: Nat, +a: Word(m), +b: Word(k)) ->
  {Word.mul.go(k, m, a, Word.zero(k), Word.zero(k)) == Word.zero(k) : Word(k)}:
  word_mul_go_zero_r(m, k, a)

def word_mul_go_cat_a(k: Nat, +m: Nat, +n: Nat, +a_lo: Word(k), +a_hi: Word(m), +b: Word(n),
  +hzero: {word_shl_iter(k, n, b) == Word.zero(n) : Word(n)}) ->
  {Word.mul.go(n, Nat.add(k, m), word_cat(k, m, a_lo, a_hi), b, Word.zero(n)) ==
    Word.mul.go(n, k, a_lo, b, Word.zero(n)) : Word(n)}:
  match k:
    case 0n:
      match a_lo:
        case WNil{}:
          Equal.trans(Word(n), Word.mul.go(n, m, a_hi, b, Word.zero(n)),
            Word.mul.go(n, m, a_hi, Word.zero(n), Word.zero(n)), Word.zero(n),
            Equal.cong(Word(n), Word(n), w => Word.mul.go(n, m, a_hi, w, Word.zero(n)), b, Word.zero(n), hzero),
            word_mul_go_zero_r(m, n, a_hi))
    case 1n++kp:
      match a_lo:
        case WCon{False{}, at}:
          word_mul_go_cat_a(kp, m, n, at, a_hi, Word.shl(n, b), hzero)
        case WCon{True{}, at}:
          Equal.trans(Word(n),
            Word.mul.go(n, 1n+Nat.add(kp, m), WCon{True{}, word_cat(kp, m, at, a_hi)}, b, Word.zero(n)),
            Word.add(n, b, Word.mul.go(n, Nat.add(kp, m), word_cat(kp, m, at, a_hi), Word.shl(n, b), Word.zero(n))),
            Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)),
            word_mul_go_step_true(n, Nat.add(kp, m), word_cat(kp, m, at, a_hi), b),
            Equal.trans(Word(n),
              Word.add(n, b, Word.mul.go(n, Nat.add(kp, m), word_cat(kp, m, at, a_hi), Word.shl(n, b), Word.zero(n))),
              Word.add(n, b, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))),
              Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)),
              Equal.cong(Word(n), Word(n), w => Word.add(n, b, w),
                Word.mul.go(n, Nat.add(kp, m), word_cat(kp, m, at, a_hi), Word.shl(n, b), Word.zero(n)),
                Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n)),
                word_mul_go_cat_a(kp, m, n, at, a_hi, Word.shl(n, b), hzero)),
              Equal.sym(Word(n), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)),
                Word.add(n, b, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))),
                word_mul_go_step_true(n, kp, at, b))))

def word_lo_mul(+k: Nat, +m: Nat, +a: Word(Nat.add(k, m)), +b: Word(Nat.add(k, m))) ->
  {word_lo(k, m, Word.mul(Nat.add(k, m), a, b)) == Word.mul(k, word_lo(k, m, a), word_lo(k, m, b)) : Word(k)}:
  +s1 = word_lo_mul_go(Nat.add(k, m), k, m, a, b)
  +s2 = Equal.cong(Word(Nat.add(k, m)), Word(k),
    w => Word.mul.go(k, Nat.add(k, m), w, word_lo(k, m, b), Word.zero(k)),
    a, word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)),
    Equal.sym(Word(Nat.add(k, m)), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), a, word_cat_lo_hi(k, m, a)))
  +s3 = word_mul_go_cat_a(k, m, k, word_lo(k, m, a), word_hi(k, m, a), word_lo(k, m, b),
    word_shl_iter_self_zero(k, word_lo(k, m, b)))
  Equal.trans(Word(k), word_lo(k, m, Word.mul(Nat.add(k, m), a, b)),
    Word.mul.go(k, Nat.add(k, m), a, word_lo(k, m, b), Word.zero(k)),
    Word.mul(k, word_lo(k, m, a), word_lo(k, m, b)),
    s1, Equal.trans(Word(k),
      Word.mul.go(k, Nat.add(k, m), a, word_lo(k, m, b), Word.zero(k)),
      Word.mul.go(k, Nat.add(k, m), word_cat(k, m, word_lo(k, m, a), word_hi(k, m, a)), word_lo(k, m, b), Word.zero(k)),
      Word.mul(k, word_lo(k, m, a), word_lo(k, m, b)), s2, s3))

# ==============================================================================
# Section 4: Order, Carry Monotonicity, Zero-Extended Multiplication, U32 Bridge
# ==============================================================================

def cmp_is_le(c: Cmp) -> Bool:
  match c:
    case GT{}: False{}
    case _: True{}

def cmp_is_lt(c: Cmp) -> Bool:
  match c:
    case LT{}: True{}
    case _: False{}

def cmp_is_gt(c: Cmp) -> Bool:
  match c:
    case GT{}: True{}
    case _: False{}

def word_le(+n: Nat, a: Word(n), b: Word(n)) -> Bool:
  cmp_is_le(Word.cmp(n, a, b))

def word_lt(+n: Nat, a: Word(n), b: Word(n)) -> Bool:
  cmp_is_lt(Word.cmp(n, a, b))

def flip_cmp(c: Cmp) -> Cmp:
  match c:
    case LT{}: GT{}
    case EQ{}: EQ{}
    case GT{}: LT{}

def word_cmp_refl(n: Nat, +w: Word(n)) -> {Word.cmp(n, w, w) == EQ{} : Cmp}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Cmp, Cmp, c => Word.cmp.fin(False{}, False{}, c), Word.cmp(p, t, t), EQ{}, word_cmp_refl(p, t))
        case WCon{True{}, t}:
          Equal.cong(Cmp, Cmp, c => Word.cmp.fin(True{}, True{}, c), Word.cmp(p, t, t), EQ{}, word_cmp_refl(p, t))

def word_le_refl(+n: Nat, +w: Word(n)) -> {word_le(n, w, w) == True{} : Bool}:
  Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, w, w), EQ{}, word_cmp_refl(n, w))

def word_cmp_fin_antisym(a: Bool, b: Bool, c: Cmp) ->
  {Word.cmp.fin(a, b, flip_cmp(c)) == flip_cmp(Word.cmp.fin(b, a, c)) : Cmp}:
  match a b c:
    case False{} False{} LT{}: {==}
    case False{} False{} EQ{}: {==}
    case False{} False{} GT{}: {==}
    case False{} True{} LT{}: {==}
    case False{} True{} EQ{}: {==}
    case False{} True{} GT{}: {==}
    case True{} False{} LT{}: {==}
    case True{} False{} EQ{}: {==}
    case True{} False{} GT{}: {==}
    case True{} True{} LT{}: {==}
    case True{} True{} EQ{}: {==}
    case True{} True{} GT{}: {==}

def word_cmp_antisym(n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.cmp(n, a, b) == flip_cmp(Word.cmp(n, b, a)) : Cmp}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          Equal.trans(Cmp,
            Word.cmp.fin(ab, bb, Word.cmp(p, at, bt)),
            Word.cmp.fin(ab, bb, flip_cmp(Word.cmp(p, bt, at))),
            flip_cmp(Word.cmp.fin(bb, ab, Word.cmp(p, bt, at))),
            Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, bb, c), Word.cmp(p, at, bt), flip_cmp(Word.cmp(p, bt, at)),
              word_cmp_antisym(p, at, bt)),
            word_cmp_fin_antisym(ab, bb, Word.cmp(p, bt, at)))

def word_cmp_eq_bits(a: Bool, b: Bool, c: Cmp, h: {Word.cmp.fin(a, b, c) == EQ{} : Cmp}) ->
  ({a == b : Bool} & {c == EQ{} : Cmp}):
  match a b c:
    case False{} False{} EQ{}: ({==}, {==})
    case True{} True{} EQ{}: ({==}, {==})
    case False{} False{} LT{}: absurd_false_eq_true(({False{} == False{} : Bool} & {LT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, LT{}, EQ{}, h))
    case False{} False{} GT{}: absurd_false_eq_true(({False{} == False{} : Bool} & {GT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, GT{}, EQ{}, h))
    case False{} True{} LT{}: absurd_false_eq_true(({False{} == True{} : Bool} & {LT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, LT{}, EQ{}, h))
    case False{} True{} EQ{}: absurd_false_eq_true(({False{} == True{} : Bool} & {EQ{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, LT{}, EQ{}, h))
    case False{} True{} GT{}: absurd_false_eq_true(({False{} == True{} : Bool} & {GT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, GT{}, EQ{}, h))
    case True{} False{} LT{}: absurd_false_eq_true(({True{} == False{} : Bool} & {LT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, LT{}, EQ{}, h))
    case True{} False{} EQ{}: absurd_false_eq_true(({True{} == False{} : Bool} & {EQ{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, GT{}, EQ{}, h))
    case True{} False{} GT{}: absurd_false_eq_true(({True{} == False{} : Bool} & {GT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, GT{}, EQ{}, h))
    case True{} True{} LT{}: absurd_false_eq_true(({True{} == True{} : Bool} & {LT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, LT{}, EQ{}, h))
    case True{} True{} GT{}: absurd_false_eq_true(({True{} == True{} : Bool} & {GT{} == EQ{} : Cmp}), Equal.cong(Cmp, Bool, Cmp.is_eq, GT{}, EQ{}, h))

def word_cmp_eq_pack(+p: Nat, +ab: Bool, +at: Word(p), +bb: Bool, +bt: Word(p),
  pair: ({ab == bb : Bool} & {Word.cmp(p, at, bt) == EQ{} : Cmp}),
  rec: ({Word.cmp(p, at, bt) == EQ{} : Cmp} -> {at == bt : Word(p)})) ->
  {WCon{ab, at} == WCon{bb, bt} : Word(1n+p)}:
  match pair:
    case (hb, ht):
      Equal.trans(Word(1n+p), WCon{ab, at}, WCon{bb, at}, WCon{bb, bt},
        Equal.cong(Bool, Word(1n+p), x => WCon{x, at}, ab, bb, hb),
        Equal.cong(Word(p), Word(1n+p), x => WCon{bb, x}, at, bt, rec(ht)))

def word_cmp_eq_eq(n: Nat, +a: Word(n), +b: Word(n), h: {Word.cmp(n, a, b) == EQ{} : Cmp}) ->
  {a == b : Word(n)}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b:
        case WCon{ab, at} WCon{bb, bt}:
          word_cmp_eq_pack(p, ab, at, bb, bt,
            word_cmp_eq_bits(ab, bb, Word.cmp(p, at, bt), h),
            ht => word_cmp_eq_eq(p, at, bt, ht))

def word_cmp_fin_lt_is_lt(a: Bool, b: Bool) -> {Word.cmp.fin(a, b, LT{}) == LT{} : Cmp}:
  match a b:
    case False{} False{}: {==}
    case False{} True{}: {==}
    case True{} False{}: {==}
    case True{} True{}: {==}

def word_cmp_fin_gt_is_gt(a: Bool, b: Bool) -> {Word.cmp.fin(a, b, GT{}) == GT{} : Cmp}:
  match a b:
    case False{} False{}: {==}
    case False{} True{}: {==}
    case True{} False{}: {==}
    case True{} True{}: {==}

def word_cmp_fin_eq_trans_lt(ab: Bool, bb: Bool, cb: Bool,
  h1: {Word.cmp.fin(ab, bb, EQ{}) == LT{} : Cmp},
  h2: {Word.cmp.fin(bb, cb, EQ{}) == LT{} : Cmp}) -> {Word.cmp.fin(ab, cb, EQ{}) == LT{} : Cmp}:
  match ab bb cb:
    case False{} True{} True{}: {==}
    case False{} False{} _: absurd_false_eq_true({Word.cmp.fin(False{}, cb, EQ{}) == LT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_lt, EQ{}, LT{}, h1))
    case True{} False{} _: absurd_false_eq_true({Word.cmp.fin(True{}, cb, EQ{}) == LT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_lt, GT{}, LT{}, h1))
    case True{} True{} _: absurd_false_eq_true({Word.cmp.fin(True{}, cb, EQ{}) == LT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_lt, EQ{}, LT{}, h1))
    case False{} True{} False{}: absurd_false_eq_true({Word.cmp.fin(False{}, False{}, EQ{}) == LT{} : Cmp}, Equal.cong(Cmp, Bool, cmp_is_lt, GT{}, LT{}, h2))

def word_cmp_trans_lt.arm(ab: Bool, bb: Bool, cb: Bool, c1: Cmp, c2: Cmp,
  +p: Nat, +at: Word(p), +bt: Word(p), +ct: Word(p),
  e1: {Word.cmp(p, at, bt) == c1 : Cmp},
  e2: {Word.cmp(p, bt, ct) == c2 : Cmp},
  h1: {Word.cmp.fin(ab, bb, c1) == LT{} : Cmp},
  h2: {Word.cmp.fin(bb, cb, c2) == LT{} : Cmp},
  ih: ({Word.cmp(p, at, bt) == LT{} : Cmp} -> {Word.cmp(p, bt, ct) == LT{} : Cmp} -> {Word.cmp(p, at, ct) == LT{} : Cmp})) ->
  {Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)) == LT{} : Cmp}:
  match c1 c2:
    case LT{} LT{}:
      Equal.trans(Cmp, Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)), Word.cmp.fin(ab, cb, LT{}), LT{},
        Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, cb, c), Word.cmp(p, at, ct), LT{}, ih(e1, e2)),
        word_cmp_fin_lt_is_lt(ab, cb))
    case LT{} EQ{}:
      +hbc = word_cmp_eq_eq(p, bt, ct, e2)
      +hac = Equal.trans(Cmp, Word.cmp(p, at, ct), Word.cmp(p, at, bt), LT{},
        Equal.cong(Word(p), Cmp, w => Word.cmp(p, at, w), ct, bt, Equal.sym(Word(p), bt, ct, hbc)), e1)
      Equal.trans(Cmp, Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)), Word.cmp.fin(ab, cb, LT{}), LT{},
        Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, cb, c), Word.cmp(p, at, ct), LT{}, hac),
        word_cmp_fin_lt_is_lt(ab, cb))
    case EQ{} LT{}:
      +hab = word_cmp_eq_eq(p, at, bt, e1)
      +hac = Equal.trans(Cmp, Word.cmp(p, at, ct), Word.cmp(p, bt, ct), LT{},
        Equal.cong(Word(p), Cmp, w => Word.cmp(p, w, ct), at, bt, hab), e2)
      Equal.trans(Cmp, Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)), Word.cmp.fin(ab, cb, LT{}), LT{},
        Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, cb, c), Word.cmp(p, at, ct), LT{}, hac),
        word_cmp_fin_lt_is_lt(ab, cb))
    case EQ{} EQ{}:
      +hab = word_cmp_eq_eq(p, at, bt, e1)
      +hbc = word_cmp_eq_eq(p, bt, ct, e2)
      +hac = Equal.trans(Cmp, Word.cmp(p, at, ct), Word.cmp(p, ct, ct), EQ{},
        Equal.cong(Word(p), Cmp, w => Word.cmp(p, w, ct), at, ct, Equal.trans(Word(p), at, bt, ct, hab, hbc)),
        word_cmp_refl(p, ct))
      Equal.trans(Cmp, Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)), Word.cmp.fin(ab, cb, EQ{}), LT{},
        Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, cb, c), Word.cmp(p, at, ct), EQ{}, hac),
        word_cmp_fin_eq_trans_lt(ab, bb, cb, h1, h2))
    case GT{} _:
      absurd_false_eq_true({Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)) == LT{} : Cmp},
        Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp.fin(ab, bb, GT{}), LT{}, h1))
    case _ GT{}:
      absurd_false_eq_true({Word.cmp.fin(ab, cb, Word.cmp(p, at, ct)) == LT{} : Cmp},
        Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp.fin(bb, cb, GT{}), LT{}, h2))

def word_cmp_trans_lt(n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  h1: {Word.cmp(n, a, b) == LT{} : Cmp},
  h2: {Word.cmp(n, b, c) == LT{} : Cmp}) -> {Word.cmp(n, a, c) == LT{} : Cmp}:
  match n:
    case 0n:
      match a b c:
        case WNil{} WNil{} WNil{}: h1
    case 1n++p:
      match a b c:
        case WCon{ab, at} WCon{bb, bt} WCon{cb, ct}:
          word_cmp_trans_lt.arm(ab, bb, cb, Word.cmp(p, at, bt), Word.cmp(p, bt, ct), p, at, bt, ct,
            {==}, {==}, h1, h2, (e1 => e2 => word_cmp_trans_lt(p, at, bt, ct, e1, e2)))

def word_le_trans.go(c1: Cmp, c2: Cmp, +n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  e1: {Word.cmp(n, a, b) == c1 : Cmp},
  e2: {Word.cmp(n, b, c) == c2 : Cmp},
  h1: {cmp_is_le(c1) == True{} : Bool},
  h2: {cmp_is_le(c2) == True{} : Bool}) -> {word_le(n, a, c) == True{} : Bool}:
  match c1 c2:
    case LT{} LT{}:
      Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, a, c), LT{}, word_cmp_trans_lt(n, a, b, c, e1, e2))
    case LT{} EQ{}:
      +hbc = word_cmp_eq_eq(n, b, c, e2)
      Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, a, c), LT{},
        Equal.trans(Cmp, Word.cmp(n, a, c), Word.cmp(n, a, b), LT{},
          Equal.cong(Word(n), Cmp, w => Word.cmp(n, a, w), c, b, Equal.sym(Word(n), b, c, hbc)), e1))
    case EQ{} LT{}:
      +hab = word_cmp_eq_eq(n, a, b, e1)
      Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, a, c), LT{},
        Equal.trans(Cmp, Word.cmp(n, a, c), Word.cmp(n, b, c), LT{},
          Equal.cong(Word(n), Cmp, w => Word.cmp(n, w, c), a, b, hab), e2))
    case EQ{} EQ{}:
      +hab = word_cmp_eq_eq(n, a, b, e1)
      +hbc = word_cmp_eq_eq(n, b, c, e2)
      Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, a, c), EQ{},
        Equal.trans(Cmp, Word.cmp(n, a, c), Word.cmp(n, c, c), EQ{},
          Equal.cong(Word(n), Cmp, w => Word.cmp(n, w, c), a, c, Equal.trans(Word(n), a, b, c, hab, hbc)),
          word_cmp_refl(n, c)))
    case GT{} _: absurd_false_eq_true({word_le(n, a, c) == True{} : Bool}, h1)
    case _ GT{}: absurd_false_eq_true({word_le(n, a, c) == True{} : Bool}, h2)

def word_le_trans(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  h1: {word_le(n, a, b) == True{} : Bool},
  h2: {word_le(n, b, c) == True{} : Bool}) -> {word_le(n, a, c) == True{} : Bool}:
  word_le_trans.go(Word.cmp(n, a, b), Word.cmp(n, b, c), n, a, b, c, {==}, {==}, h1, h2)

def word_le_lt_trans.go(c1: Cmp, c2: Cmp, +n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  e1: {Word.cmp(n, a, b) == c1 : Cmp},
  e2: {Word.cmp(n, b, c) == c2 : Cmp},
  h1: {cmp_is_le(c1) == True{} : Bool},
  h2: {cmp_is_lt(c2) == True{} : Bool}) -> {word_lt(n, a, c) == True{} : Bool}:
  match c1 c2:
    case LT{} LT{}:
      Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, a, c), LT{}, word_cmp_trans_lt(n, a, b, c, e1, e2))
    case EQ{} LT{}:
      +hab = word_cmp_eq_eq(n, a, b, e1)
      Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, a, c), LT{},
        Equal.trans(Cmp, Word.cmp(n, a, c), Word.cmp(n, b, c), LT{},
          Equal.cong(Word(n), Cmp, w => Word.cmp(n, w, c), a, b, hab), e2))
    case GT{} _: absurd_false_eq_true({word_lt(n, a, c) == True{} : Bool}, h1)
    case _ EQ{}: absurd_false_eq_true({word_lt(n, a, c) == True{} : Bool}, h2)
    case _ GT{}: absurd_false_eq_true({word_lt(n, a, c) == True{} : Bool}, h2)

def word_le_lt_trans(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  h1: {word_le(n, a, b) == True{} : Bool},
  h2: {word_lt(n, b, c) == True{} : Bool}) -> {word_lt(n, a, c) == True{} : Bool}:
  word_le_lt_trans.go(Word.cmp(n, a, b), Word.cmp(n, b, c), n, a, b, c, {==}, {==}, h1, h2)

# --- Carry-out <-> Comparison with bitwise NOT ---

def cmp_carry_pred(c_in: Bool, ord: Cmp) -> Bool:
  match c_in:
    case False{}: cmp_is_gt(ord)
    case True{}: Bool.not(cmp_is_lt(ord))

def cmp_carry_pred_fin(ab: Bool, bb: Bool, c_in: Bool, ord: Cmp) ->
  {cmp_carry_pred(bool_full_add_carry(ab, bb, c_in), ord) ==
    cmp_carry_pred(c_in, Word.cmp.fin(ab, Bool.not(bb), ord)) : Bool}:
  match ab bb c_in ord:
    case False{} False{} False{} LT{}: {==}
    case False{} False{} False{} EQ{}: {==}
    case False{} False{} False{} GT{}: {==}
    case False{} False{} True{} LT{}: {==}
    case False{} False{} True{} EQ{}: {==}
    case False{} False{} True{} GT{}: {==}
    case False{} True{} False{} LT{}: {==}
    case False{} True{} False{} EQ{}: {==}
    case False{} True{} False{} GT{}: {==}
    case False{} True{} True{} LT{}: {==}
    case False{} True{} True{} EQ{}: {==}
    case False{} True{} True{} GT{}: {==}
    case True{} False{} False{} LT{}: {==}
    case True{} False{} False{} EQ{}: {==}
    case True{} False{} False{} GT{}: {==}
    case True{} False{} True{} LT{}: {==}
    case True{} False{} True{} EQ{}: {==}
    case True{} False{} True{} GT{}: {==}
    case True{} True{} False{} LT{}: {==}
    case True{} True{} False{} EQ{}: {==}
    case True{} True{} False{} GT{}: {==}
    case True{} True{} True{} LT{}: {==}
    case True{} True{} True{} EQ{}: {==}
    case True{} True{} True{} GT{}: {==}

def word_adc_carry_eq_cmp_not(n: Nat, +a: Word(n), +b: Word(n), c: Bool) ->
  {word_adc_carry(n, a, b, c) == cmp_carry_pred(c, Word.cmp(n, a, word_not(n, b))) : Bool}:
  match n:
    case 0n:
      match a b c:
        case WNil{} WNil{} False{}: {==}
        case WNil{} WNil{} True{}: {==}
    case 1n++p:
      match a b c:
        case WCon{+ab, +at} WCon{+bb, +bt} +cc:
          Equal.trans(Bool,
            word_adc_carry(p, at, bt, bool_full_add_carry(ab, bb, cc)),
            cmp_carry_pred(bool_full_add_carry(ab, bb, cc), Word.cmp(p, at, word_not(p, bt))),
            cmp_carry_pred(cc, Word.cmp.fin(ab, Bool.not(bb), Word.cmp(p, at, word_not(p, bt)))),
            word_adc_carry_eq_cmp_not(p, at, bt, bool_full_add_carry(ab, bb, cc)),
            cmp_carry_pred_fin(ab, bb, cc, Word.cmp(p, at, word_not(p, bt))))

def word_sub_carry_eq_ge(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {word_adc_carry(n, a, word_not(n, b), True{}) == Bool.not(word_lt(n, a, b)) : Bool}:
  Equal.trans(Bool,
    word_adc_carry(n, a, word_not(n, b), True{}),
    Bool.not(word_lt(n, a, word_not(n, word_not(n, b)))),
    Bool.not(word_lt(n, a, b)),
    word_adc_carry_eq_cmp_not(n, a, word_not(n, b), True{}),
    Equal.cong(Word(n), Bool, w => Bool.not(word_lt(n, a, w)), word_not(n, word_not(n, b)), b, word_not_invol(n, b)))

# --- Order-reversing word_not, inc monotonicity, and Addition/Carry Monotonicity ---

def word_cmp_not_fin(a: Bool, b: Bool, c: Cmp) ->
  {Word.cmp.fin(Bool.not(a), Bool.not(b), flip_cmp(c)) == flip_cmp(Word.cmp.fin(a, b, c)) : Cmp}:
  match a b c:
    case False{} False{} LT{}: {==}
    case False{} False{} EQ{}: {==}
    case False{} False{} GT{}: {==}
    case False{} True{} LT{}: {==}
    case False{} True{} EQ{}: {==}
    case False{} True{} GT{}: {==}
    case True{} False{} LT{}: {==}
    case True{} False{} EQ{}: {==}
    case True{} False{} GT{}: {==}
    case True{} True{} LT{}: {==}
    case True{} True{} EQ{}: {==}
    case True{} True{} GT{}: {==}

def word_cmp_not(n: Nat, +a: Word(n), +b: Word(n)) ->
  {Word.cmp(n, word_not(n, a), word_not(n, b)) == flip_cmp(Word.cmp(n, a, b)) : Cmp}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          Equal.trans(Cmp,
            Word.cmp.fin(Bool.not(ab), Bool.not(bb), Word.cmp(p, word_not(p, at), word_not(p, bt))),
            Word.cmp.fin(Bool.not(ab), Bool.not(bb), flip_cmp(Word.cmp(p, at, bt))),
            flip_cmp(Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))),
            Equal.cong(Cmp, Cmp, c => Word.cmp.fin(Bool.not(ab), Bool.not(bb), c),
              Word.cmp(p, word_not(p, at), word_not(p, bt)), flip_cmp(Word.cmp(p, at, bt)), word_cmp_not(p, at, bt)),
            word_cmp_not_fin(ab, bb, Word.cmp(p, at, bt)))

def word_le_not(+n: Nat, +a: Word(n), +b: Word(n),
  h: {word_le(n, a, b) == True{} : Bool}) -> {word_le(n, word_not(n, b), word_not(n, a)) == True{} : Bool}:
  +s1 = Equal.trans(Cmp, Word.cmp(n, word_not(n, b), word_not(n, a)),
    flip_cmp(Word.cmp(n, b, a)), Word.cmp(n, a, b),
    word_cmp_not(n, b, a),
    Equal.sym(Cmp, Word.cmp(n, a, b), flip_cmp(Word.cmp(n, b, a)), word_cmp_antisym(n, a, b)))
  Equal.trans(Bool, word_le(n, word_not(n, b), word_not(n, a)), word_le(n, a, b), True{},
    Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, word_not(n, b), word_not(n, a)), Word.cmp(n, a, b), s1), h)

def cmp_is_gt_false_is_le(c: Cmp, h: {cmp_is_gt(c) == False{} : Bool}) -> {cmp_is_le(c) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: absurd_true_eq_false({False{} == True{} : Bool}, h)

def cmp_is_le_true_is_gt_false(c: Cmp, h: {cmp_is_le(c) == True{} : Bool}) -> {cmp_is_gt(c) == False{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: absurd_false_eq_true({True{} == False{} : Bool}, h)

def word_add_carry_false_iff_le_not(+n: Nat, +a: Word(n), +b: Word(n),
  h: {word_add_carry(n, a, b) == False{} : Bool}) -> {word_le(n, a, word_not(n, b)) == True{} : Bool}:
  +hgt = Equal.trans(Bool, cmp_is_gt(Word.cmp(n, a, word_not(n, b))), word_add_carry(n, a, b), False{},
    Equal.sym(Bool, word_add_carry(n, a, b), cmp_is_gt(Word.cmp(n, a, word_not(n, b))), word_adc_carry_eq_cmp_not(n, a, b, False{})), h)
  cmp_is_gt_false_is_le(Word.cmp(n, a, word_not(n, b)), hgt)

def word_le_not_imp_carry_false(+n: Nat, +a: Word(n), +b: Word(n),
  h: {word_le(n, a, word_not(n, b)) == True{} : Bool}) -> {word_add_carry(n, a, b) == False{} : Bool}:
  Equal.trans(Bool, word_add_carry(n, a, b), cmp_is_gt(Word.cmp(n, a, word_not(n, b))), False{},
    word_adc_carry_eq_cmp_not(n, a, b, False{}),
    cmp_is_le_true_is_gt_false(Word.cmp(n, a, word_not(n, b)), h))

def word_add_carry_mono_r(+n: Nat, +a: Word(n), +b1: Word(n), +b2: Word(n),
  hb: {word_le(n, b1, b2) == True{} : Bool},
  hnc: {word_add_carry(n, a, b2) == False{} : Bool}) -> {word_add_carry(n, a, b1) == False{} : Bool}:
  word_le_not_imp_carry_false(n, a, b1,
    word_le_trans(n, a, word_not(n, b2), word_not(n, b1),
      word_add_carry_false_iff_le_not(n, a, b2, hnc), word_le_not(n, b1, b2, hb)))

def word_lt_is_le.go(c: Cmp, h: {cmp_is_lt(c) == True{} : Bool}) -> {cmp_is_le(c) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: absurd_false_eq_true({True{} == True{} : Bool}, h)
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_lt_is_le(+n: Nat, +a: Word(n), +b: Word(n), h: {word_lt(n, a, b) == True{} : Bool}) -> {word_le(n, a, b) == True{} : Bool}:
  word_lt_is_le.go(Word.cmp(n, a, b), h)

def word_not_ones(n: Nat) -> {word_not(n, word_ones(n)) == Word.zero(n) : Word(n)}:
  match n:
    case 0n: {==}
    case 1n++p: Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, word_not(p, word_ones(p)), Word.zero(p), word_not_ones(p))

def word_not_zero(n: Nat) -> {word_not(n, Word.zero(n)) == word_ones(n) : Word(n)}:
  match n:
    case 0n: {==}
    case 1n++p: Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, word_not(p, Word.zero(p)), word_ones(p), word_not_zero(p))

def word_adc_carry_inc(+n: Nat, +x: Word(n)) -> {word_adc_carry(n, x, Word.zero(n), True{}) == Bool.not(word_lt(n, x, word_ones(n))) : Bool}:
  Equal.trans(Bool, word_adc_carry(n, x, Word.zero(n), True{}),
    Bool.not(word_lt(n, x, word_not(n, Word.zero(n)))), Bool.not(word_lt(n, x, word_ones(n))),
    word_adc_carry_eq_cmp_not(n, x, Word.zero(n), True{}),
    Equal.cong(Word(n), Bool, w => Bool.not(word_lt(n, x, w)), word_not(n, Word.zero(n)), word_ones(n), word_not_zero(n)))

def word_cmp_le_ones.f(c: Cmp, h: {cmp_is_le(c) == True{} : Bool}) ->
  {cmp_is_le(Word.cmp.fin(False{}, True{}, c)) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_cmp_le_ones.t(c: Cmp, h: {cmp_is_le(c) == True{} : Bool}) ->
  {cmp_is_le(Word.cmp.fin(True{}, True{}, c)) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_cmp_le_ones(n: Nat, +w: Word(n)) -> {word_le(n, w, word_ones(n)) == True{} : Bool}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}: word_cmp_le_ones.f(Word.cmp(p, t, word_ones(p)), word_cmp_le_ones(p, t))
        case WCon{True{}, t}: word_cmp_le_ones.t(Word.cmp(p, t, word_ones(p)), word_cmp_le_ones(p, t))

def word_lt_ones_false_head.go(c: Cmp, h: {cmp_is_le(c) == True{} : Bool}) ->
  {cmp_is_lt(Word.cmp.fin(False{}, True{}, c)) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_lt_ones_false_head(+p: Nat, +w: Word(p)) ->
  {word_lt(1n+p, WCon{False{}, w}, word_ones(1n+p)) == True{} : Bool}:
  word_lt_ones_false_head.go(Word.cmp(p, w, word_ones(p)), word_cmp_le_ones(p, w))

def word_lt_ones_true_head(c: Cmp, h: {cmp_is_lt(c) == True{} : Bool}) ->
  {cmp_is_lt(Word.cmp.fin(True{}, True{}, c)) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: absurd_false_eq_true({False{} == True{} : Bool}, h)
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_lt_ones_imp_lt_inc.tail(c: Cmp, h: {cmp_is_lt(Word.cmp.fin(True{}, True{}, c)) == True{} : Bool}) ->
  {cmp_is_lt(c) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: absurd_false_eq_true({False{} == True{} : Bool}, h)
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_lt_ones_imp_lt_inc.go(n: Nat, +x: Word(n), h: {word_lt(n, x, word_ones(n)) == True{} : Bool}) ->
  {Word.cmp(n, x, Word.inc(n, x)) == LT{} : Cmp}:
  match n:
    case 0n:
      match x:
        case WNil{}: absurd_false_eq_true({EQ{} == LT{} : Cmp}, h)
    case 1n++p:
      match x:
        case WCon{False{}, t}:
          Equal.cong(Cmp, Cmp, c => Word.cmp.fin(False{}, True{}, c), Word.cmp(p, t, t), EQ{}, word_cmp_refl(p, t))
        case WCon{True{}, t}:
          +ht = word_lt_ones_imp_lt_inc.tail(Word.cmp(p, t, word_ones(p)), h)
          +ih = word_lt_ones_imp_lt_inc.go(p, t, ht)
          Equal.trans(Cmp, Word.cmp.fin(True{}, False{}, Word.cmp(p, t, Word.inc(p, t))),
            Word.cmp.fin(True{}, False{}, LT{}), LT{},
            Equal.cong(Cmp, Cmp, c => Word.cmp.fin(True{}, False{}, c), Word.cmp(p, t, Word.inc(p, t)), LT{}, ih), {==})

def word_adc_carry_inc_from_adc(n: Nat, +a: Word(n), +b: Word(n),
  hnc: {word_adc_carry(n, a, b, True{}) == False{} : Bool}) ->
  {word_lt(n, Word.add(n, a, b), word_ones(n)) == True{} : Bool}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: absurd_true_eq_false({False{} == True{} : Bool}, hnc)
    case 1n++p:
      match a b:
        case WCon{False{}, at} WCon{False{}, bt}:
          word_lt_ones_false_head(p, Word.add(p, at, bt))
        case WCon{False{}, at} WCon{True{}, bt}:
          +ih = word_adc_carry_inc_from_adc(p, at, bt, hnc)
          word_lt_ones_true_head(Word.cmp(p, Word.add(p, at, bt), word_ones(p)), ih)
        case WCon{True{}, at} WCon{False{}, bt}:
          +ih = word_adc_carry_inc_from_adc(p, at, bt, hnc)
          word_lt_ones_true_head(Word.cmp(p, Word.add(p, at, bt), word_ones(p)), ih)
        case WCon{True{}, at} WCon{True{}, bt}:
          word_lt_ones_false_head(p, Word.adc(p, at, bt, False{}, True{}))

def word_adc_carry_mono_c(n: Nat, +a: Word(n), +b: Word(n),
  hnc: {word_adc_carry(n, a, b, True{}) == False{} : Bool}) ->
  {word_adc_carry(n, a, b, False{}) == False{} : Bool}:
  match n:
    case 0n:
      match a b:
        case WNil{} WNil{}: {==}
    case 1n++p:
      match a b:
        case WCon{False{}, at} WCon{False{}, bt}: hnc
        case WCon{False{}, at} WCon{True{}, bt}: word_adc_carry_mono_c(p, at, bt, hnc)
        case WCon{True{}, at} WCon{False{}, bt}: word_adc_carry_mono_c(p, at, bt, hnc)
        case WCon{True{}, at} WCon{True{}, bt}: hnc

def word_adc_false_lt_true(+n: Nat, +a: Word(n), +b: Word(n),
  hnc: {word_adc_carry(n, a, b, True{}) == False{} : Bool}) ->
  {Word.cmp(n, Word.add(n, a, b), Word.adc(n, a, b, False{}, True{})) == LT{} : Cmp}:
  Equal.trans(Cmp,
    Word.cmp(n, Word.add(n, a, b), Word.adc(n, a, b, False{}, True{})),
    Word.cmp(n, Word.add(n, a, b), Word.inc(n, Word.add(n, a, b))),
    LT{},
    Equal.cong(Word(n), Cmp, w => Word.cmp(n, Word.add(n, a, b), w),
      Word.adc(n, a, b, False{}, True{}), Word.inc(n, Word.add(n, a, b)), word_adc_true_eq_inc(n, a, b)),
    word_lt_ones_imp_lt_inc.go(n, Word.add(n, a, b), word_adc_carry_inc_from_adc(n, a, b, hnc)))

def word_lt_le_trans.go(c1: Cmp, c2: Cmp, +n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  e1: {Word.cmp(n, a, b) == c1 : Cmp},
  e2: {Word.cmp(n, b, c) == c2 : Cmp},
  h1: {cmp_is_lt(c1) == True{} : Bool},
  h2: {cmp_is_le(c2) == True{} : Bool}) -> {Word.cmp(n, a, c) == LT{} : Cmp}:
  match c1 c2:
    case LT{} LT{}: word_cmp_trans_lt(n, a, b, c, e1, e2)
    case LT{} EQ{}:
      +hbc = word_cmp_eq_eq(n, b, c, e2)
      Equal.trans(Cmp, Word.cmp(n, a, c), Word.cmp(n, a, b), LT{},
        Equal.cong(Word(n), Cmp, w => Word.cmp(n, a, w), c, b, Equal.sym(Word(n), b, c, hbc)), e1)
    case EQ{} _: absurd_false_eq_true({Word.cmp(n, a, c) == LT{} : Cmp}, h1)
    case GT{} _: absurd_false_eq_true({Word.cmp(n, a, c) == LT{} : Cmp}, h1)
    case _ GT{}: absurd_false_eq_true({Word.cmp(n, a, c) == LT{} : Cmp}, h2)

def word_lt_le_trans(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  h1: {Word.cmp(n, a, b) == LT{} : Cmp},
  h2: {word_le(n, b, c) == True{} : Bool}) -> {Word.cmp(n, a, c) == LT{} : Cmp}:
  word_lt_le_trans.go(Word.cmp(n, a, b), Word.cmp(n, b, c), n, a, b, c, {==}, {==},
    Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, a, b), LT{}, h1), h2)

def word_le_lt_cmp.go(c1: Cmp, c2: Cmp, +n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  e1: {Word.cmp(n, a, b) == c1 : Cmp},
  e2: {Word.cmp(n, b, c) == c2 : Cmp},
  h1: {cmp_is_le(c1) == True{} : Bool},
  h2: {cmp_is_lt(c2) == True{} : Bool}) -> {Word.cmp(n, a, c) == LT{} : Cmp}:
  match c1 c2:
    case LT{} LT{}: word_cmp_trans_lt(n, a, b, c, e1, e2)
    case EQ{} LT{}:
      +hab = word_cmp_eq_eq(n, a, b, e1)
      Equal.trans(Cmp, Word.cmp(n, a, c), Word.cmp(n, b, c), LT{},
        Equal.cong(Word(n), Cmp, w => Word.cmp(n, w, c), a, b, hab), e2)
    case GT{} _: absurd_false_eq_true({Word.cmp(n, a, c) == LT{} : Cmp}, h1)
    case _ EQ{}: absurd_false_eq_true({Word.cmp(n, a, c) == LT{} : Cmp}, h2)
    case _ GT{}: absurd_false_eq_true({Word.cmp(n, a, c) == LT{} : Cmp}, h2)

def word_le_lt_cmp(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  h1: {word_le(n, a, b) == True{} : Bool},
  h2: {Word.cmp(n, b, c) == LT{} : Cmp}) -> {Word.cmp(n, a, c) == LT{} : Cmp}:
  word_le_lt_cmp.go(Word.cmp(n, a, b), Word.cmp(n, b, c), n, a, b, c, {==}, {==}, h1,
    Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, b, c), LT{}, h2))

def word_cmp_le_from_tail_lt(a: Bool, b: Bool, c: Cmp, h: {c == LT{} : Cmp}) ->
  {cmp_is_le(Word.cmp.fin(a, b, c)) == True{} : Bool}:
  Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp.fin(a, b, c), LT{},
    Equal.trans(Cmp, Word.cmp.fin(a, b, c), Word.cmp.fin(a, b, LT{}), LT{},
      Equal.cong(Cmp, Cmp, x => Word.cmp.fin(a, b, x), c, LT{}, h), word_cmp_fin_lt_is_lt(a, b)))

def word_cmp_le_from_tail_le_eq(a: Bool, c: Cmp, h: {cmp_is_le(c) == True{} : Bool}) ->
  {cmp_is_le(Word.cmp.fin(a, a, c)) == True{} : Bool}:
  match a c:
    case False{} LT{}: {==}
    case False{} EQ{}: {==}
    case False{} GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)
    case True{} LT{}: {==}
    case True{} EQ{}: {==}
    case True{} GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_cmp_le_from_tail_le_ft(c: Cmp, h: {cmp_is_le(c) == True{} : Bool}) ->
  {cmp_is_le(Word.cmp.fin(False{}, True{}, c)) == True{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def word_adc_strict_lt.eq_tail(b1b: Bool, b2b: Bool, ab: Bool, c: Bool,
  +p: Nat, +at: Word(p), +t: Word(p),
  hlt: {Word.cmp.fin(b1b, b2b, EQ{}) == LT{} : Cmp},
  +hnc: {word_adc_carry(p, at, t, bool_full_add_carry(ab, b2b, c)) == False{} : Bool}) ->
  ({word_adc_carry(p, at, t, bool_full_add_carry(ab, b1b, True{})) == False{} : Bool} &
   {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{b1b, t}, False{}, True{}),
     Word.adc(1n+p, WCon{ab, at}, WCon{b2b, t}, False{}, c)) == True{} : Bool}):
  match b1b b2b:
    case False{} True{}:
      match ab c:
        case False{} False{}:
          (hnc, word_le_refl(1n+p, WCon{True{}, Word.add(p, at, t)}))
        case False{} True{}:
          (word_adc_carry_mono_c(p, at, t, hnc),
            word_cmp_le_from_tail_lt(True{}, False{}, Word.cmp(p, Word.add(p, at, t), Word.adc(p, at, t, False{}, True{})),
              word_adc_false_lt_true(p, at, t, hnc)))
        case True{} False{}:
          (hnc, word_le_refl(1n+p, WCon{False{}, Word.adc(p, at, t, False{}, True{})}))
        case True{} True{}:
          (hnc, Equal.cong(Cmp, Bool, cmp_is_le,
            Word.cmp.fin(False{}, True{}, Word.cmp(p, Word.adc(p, at, t, False{}, True{}), Word.adc(p, at, t, False{}, True{}))),
            LT{},
            Equal.cong(Cmp, Cmp, x => Word.cmp.fin(False{}, True{}, x),
              Word.cmp(p, Word.adc(p, at, t, False{}, True{}), Word.adc(p, at, t, False{}, True{})), EQ{},
              word_cmp_refl(p, Word.adc(p, at, t, False{}, True{})))))
    case False{} False{}:
      absurd_false_eq_true(({word_adc_carry(p, at, t, bool_full_add_carry(ab, False{}, True{})) == False{} : Bool} &
        {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{False{}, t}, False{}, True{}), Word.adc(1n+p, WCon{ab, at}, WCon{False{}, t}, False{}, c)) == True{} : Bool}),
        Equal.cong(Cmp, Bool, cmp_is_lt, EQ{}, LT{}, hlt))
    case True{} False{}:
      absurd_false_eq_true(({word_adc_carry(p, at, t, bool_full_add_carry(ab, True{}, True{})) == False{} : Bool} &
        {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{True{}, t}, False{}, True{}), Word.adc(1n+p, WCon{ab, at}, WCon{False{}, t}, False{}, c)) == True{} : Bool}),
        Equal.cong(Cmp, Bool, cmp_is_lt, GT{}, LT{}, hlt))
    case True{} True{}:
      absurd_false_eq_true(({word_adc_carry(p, at, t, bool_full_add_carry(ab, True{}, True{})) == False{} : Bool} &
        {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{True{}, t}, False{}, True{}), Word.adc(1n+p, WCon{ab, at}, WCon{True{}, t}, False{}, c)) == True{} : Bool}),
        Equal.cong(Cmp, Bool, cmp_is_lt, EQ{}, LT{}, hlt))

def word_adc_strict_lt.lt_tail_fin(ab: Bool, b1b: Bool, b2b: Bool, c: Bool,
  +p: Nat, +at: Word(p), +b1t: Word(p), +b2t: Word(p),
  +hnc2: {word_adc_carry(p, at, b2t, bool_full_add_carry(ab, b2b, c)) == False{} : Bool},
  +hnc1: {word_adc_carry(p, at, b1t, True{}) == False{} : Bool},
  +hle_f: {word_le(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)) == True{} : Bool}) ->
  ({word_adc_carry(p, at, b1t, bool_full_add_carry(ab, b1b, True{})) == False{} : Bool} &
   {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{b1b, b1t}, False{}, True{}),
     Word.adc(1n+p, WCon{ab, at}, WCon{b2b, b2t}, False{}, c)) == True{} : Bool}):
  match ab b1b b2b c:
    case False{} False{} False{} False{}:
      +hlt = word_lt_le_trans(p, Word.add(p, at, b1t), Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t),
        word_adc_false_lt_true(p, at, b1t, hnc1), hle_f)
      (word_adc_carry_mono_c(p, at, b1t, hnc1), word_cmp_le_from_tail_lt(True{}, False{}, Word.cmp(p, Word.add(p, at, b1t), Word.add(p, at, b2t)), hlt))
    case False{} False{} False{} True{}:
      +hlt = word_lt_le_trans(p, Word.add(p, at, b1t), Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t),
        word_adc_false_lt_true(p, at, b1t, hnc1), hle_f)
      (word_adc_carry_mono_c(p, at, b1t, hnc1), word_cmp_le_from_tail_lt(True{}, True{}, Word.cmp(p, Word.add(p, at, b1t), Word.add(p, at, b2t)), hlt))
    case False{} False{} True{} False{}:
      +hlt = word_lt_le_trans(p, Word.add(p, at, b1t), Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t),
        word_adc_false_lt_true(p, at, b1t, hnc1), hle_f)
      (word_adc_carry_mono_c(p, at, b1t, hnc1), word_cmp_le_from_tail_lt(True{}, True{}, Word.cmp(p, Word.add(p, at, b1t), Word.add(p, at, b2t)), hlt))
    case False{} False{} True{} True{}:
      +hlt1 = word_lt_le_trans(p, Word.add(p, at, b1t), Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t),
        word_adc_false_lt_true(p, at, b1t, hnc1), hle_f)
      +hlt = word_cmp_trans_lt(p, Word.add(p, at, b1t), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hlt1, word_adc_false_lt_true(p, at, b2t, hnc2))
      (word_adc_carry_mono_c(p, at, b1t, hnc1), word_cmp_le_from_tail_lt(True{}, False{}, Word.cmp(p, Word.add(p, at, b1t), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case False{} True{} False{} False{}:
      (hnc1, word_cmp_le_from_tail_le_eq(False{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)), hle_f))
    case False{} True{} False{} True{}:
      (hnc1, word_cmp_le_from_tail_le_ft(Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)), hle_f))
    case False{} True{} True{} False{}:
      (hnc1, word_cmp_le_from_tail_le_ft(Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)), hle_f))
    case False{} True{} True{} True{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(False{}, False{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case True{} False{} False{} False{}:
      (hnc1, word_cmp_le_from_tail_le_ft(Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)), hle_f))
    case True{} False{} False{} True{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(False{}, False{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case True{} False{} True{} False{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(False{}, False{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case True{} False{} True{} True{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(False{}, True{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case True{} True{} False{} False{}:
      (hnc1, word_cmp_le_from_tail_le_eq(True{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)), hle_f))
    case True{} True{} False{} True{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(True{}, False{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case True{} True{} True{} False{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(True{}, False{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))
    case True{} True{} True{} True{}:
      +hlt = word_le_lt_cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t), Word.adc(p, at, b2t, False{}, True{}),
        hle_f, word_adc_false_lt_true(p, at, b2t, hnc2))
      (hnc1, word_cmp_le_from_tail_lt(True{}, True{}, Word.cmp(p, Word.adc(p, at, b1t, False{}, True{}), Word.adc(p, at, b2t, False{}, True{})), hlt))

def word_adc_carry_drop_c(k: Bool, +p: Nat, +at: Word(p), +bt: Word(p),
  hnc: {word_adc_carry(p, at, bt, k) == False{} : Bool}) ->
  {word_adc_carry(p, at, bt, False{}) == False{} : Bool}:
  match k:
    case False{}: hnc
    case True{}: word_adc_carry_mono_c(p, at, bt, hnc)

def word_adc_strict_lt.unpack(ab: Bool, b1b: Bool, b2b: Bool, c: Bool,
  +p: Nat, +at: Word(p), +b1t: Word(p), +b2t: Word(p),
  hnc2: {word_adc_carry(p, at, b2t, bool_full_add_carry(ab, b2b, c)) == False{} : Bool},
  pair: ({word_adc_carry(p, at, b1t, True{}) == False{} : Bool} &
         {word_le(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)) == True{} : Bool})) ->
  ({word_adc_carry(p, at, b1t, bool_full_add_carry(ab, b1b, True{})) == False{} : Bool} &
   {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{b1b, b1t}, False{}, True{}),
     Word.adc(1n+p, WCon{ab, at}, WCon{b2b, b2t}, False{}, c)) == True{} : Bool}):
  match pair:
    case (hnc1, hle_f):
      word_adc_strict_lt.lt_tail_fin(ab, b1b, b2b, c, p, at, b1t, b2t, hnc2, hnc1, hle_f)

def word_adc_strict_lt.branch(ord: Cmp, +ab: Bool, +b1b: Bool, +b2b: Bool, +c: Bool,
  +p: Nat, +at: Word(p), +b1t: Word(p), +b2t: Word(p),
  eord: {Word.cmp(p, b1t, b2t) == ord : Cmp},
  hlt: {Word.cmp.fin(b1b, b2b, ord) == LT{} : Cmp},
  +hnc2: {word_adc_carry(p, at, b2t, bool_full_add_carry(ab, b2b, c)) == False{} : Bool},
  ih: ({Word.cmp(p, b1t, b2t) == LT{} : Cmp} -> {word_adc_carry(p, at, b2t, False{}) == False{} : Bool} ->
    ({word_adc_carry(p, at, b1t, True{}) == False{} : Bool} &
     {word_le(p, Word.adc(p, at, b1t, False{}, True{}), Word.add(p, at, b2t)) == True{} : Bool}))) ->
  ({word_adc_carry(p, at, b1t, bool_full_add_carry(ab, b1b, True{})) == False{} : Bool} &
   {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{b1b, b1t}, False{}, True{}),
     Word.adc(1n+p, WCon{ab, at}, WCon{b2b, b2t}, False{}, c)) == True{} : Bool}):
  match ord:
    case LT{}:
      word_adc_strict_lt.unpack(ab, b1b, b2b, c, p, at, b1t, b2t, hnc2,
        ih(eord, word_adc_carry_drop_c(bool_full_add_carry(ab, b2b, c), p, at, b2t, hnc2)))
    case EQ{}:
      +heq = word_cmp_eq_eq(p, b1t, b2t, eord)
      %Equal.sym(Word(p), b1t, b2t, heq) : ({word_adc_carry(p, at, _, bool_full_add_carry(ab, b1b, True{})) == False{} : Bool} & {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{b1b, _}, False{}, True{}), Word.adc(1n+p, WCon{ab, at}, WCon{b2b, b2t}, False{}, c)) == True{} : Bool})
      word_adc_strict_lt.eq_tail(b1b, b2b, ab, c, p, at, b2t, hlt, hnc2)
    case GT{}:
      absurd_false_eq_true(({word_adc_carry(p, at, b1t, bool_full_add_carry(ab, b1b, True{})) == False{} : Bool} &
        {word_le(1n+p, Word.adc(1n+p, WCon{ab, at}, WCon{b1b, b1t}, False{}, True{}), Word.adc(1n+p, WCon{ab, at}, WCon{b2b, b2t}, False{}, c)) == True{} : Bool}),
        Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp.fin(b1b, b2b, GT{}), LT{}, hlt))

def word_adc_strict_lt(n: Nat, +a: Word(n), +b1: Word(n), +b2: Word(n), +c: Bool,
  hlt: {Word.cmp(n, b1, b2) == LT{} : Cmp},
  hnc: {word_adc_carry(n, a, b2, c) == False{} : Bool}) ->
  ({word_adc_carry(n, a, b1, True{}) == False{} : Bool} &
   {word_le(n, Word.adc(n, a, b1, False{}, True{}), Word.adc(n, a, b2, False{}, c)) == True{} : Bool}):
  match n:
    case 0n:
      match a b1 b2:
        case WNil{} WNil{} WNil{}:
          absurd_false_eq_true(({True{} == False{} : Bool} & {True{} == True{} : Bool}),
            Equal.cong(Cmp, Bool, cmp_is_lt, EQ{}, LT{}, hlt))
    case 1n++p:
      match a b1 b2:
        case WCon{ab, at} WCon{b1b, b1t} WCon{b2b, b2t}:
          word_adc_strict_lt.branch(Word.cmp(p, b1t, b2t), ab, b1b, b2b, c, p, at, b1t, b2t, {==}, hlt, hnc,
            (e1 => e2 => word_adc_strict_lt(p, at, b1t, b2t, False{}, e1, e2)))

def word_add_lt_mono_r.unpack(+n: Nat, +a: Word(n), +b1: Word(n), +b2: Word(n),
  pair: ({word_adc_carry(n, a, b1, True{}) == False{} : Bool} &
         {word_le(n, Word.adc(n, a, b1, False{}, True{}), Word.add(n, a, b2)) == True{} : Bool})) ->
  {Word.cmp(n, Word.add(n, a, b1), Word.add(n, a, b2)) == LT{} : Cmp}:
  match pair:
    case (hnc1, hle):
      word_lt_le_trans(n, Word.add(n, a, b1), Word.adc(n, a, b1, False{}, True{}), Word.add(n, a, b2),
        word_adc_false_lt_true(n, a, b1, hnc1), hle)

def word_add_lt_mono_r(+n: Nat, +a: Word(n), +b1: Word(n), +b2: Word(n),
  hlt: {Word.cmp(n, b1, b2) == LT{} : Cmp},
  hnc: {word_add_carry(n, a, b2) == False{} : Bool}) ->
  {Word.cmp(n, Word.add(n, a, b1), Word.add(n, a, b2)) == LT{} : Cmp}:
  word_add_lt_mono_r.unpack(n, a, b1, b2, word_adc_strict_lt(n, a, b1, b2, False{}, hlt, hnc))

def word_add_le_mono_r.go(c: Cmp, +n: Nat, +a: Word(n), +b1: Word(n), +b2: Word(n),
  ec: {Word.cmp(n, b1, b2) == c : Cmp},
  hle: {cmp_is_le(c) == True{} : Bool},
  hnc: {word_add_carry(n, a, b2) == False{} : Bool}) ->
  {word_le(n, Word.add(n, a, b1), Word.add(n, a, b2)) == True{} : Bool}:
  match c:
    case LT{}:
      Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, Word.add(n, a, b1), Word.add(n, a, b2)), LT{},
        word_add_lt_mono_r(n, a, b1, b2, ec, hnc))
    case EQ{}:
      +heq = word_cmp_eq_eq(n, b1, b2, ec)
      Equal.trans(Bool, word_le(n, Word.add(n, a, b1), Word.add(n, a, b2)), word_le(n, Word.add(n, a, b2), Word.add(n, a, b2)), True{},
        Equal.cong(Word(n), Bool, w => word_le(n, Word.add(n, a, w), Word.add(n, a, b2)), b1, b2, heq),
        word_le_refl(n, Word.add(n, a, b2)))
    case GT{}:
      absurd_false_eq_true({word_le(n, Word.add(n, a, b1), Word.add(n, a, b2)) == True{} : Bool}, hle)

def word_add_le_mono_r(+n: Nat, +a: Word(n), +b1: Word(n), +b2: Word(n),
  hb: {word_le(n, b1, b2) == True{} : Bool},
  hnc: {word_add_carry(n, a, b2) == False{} : Bool}) ->
  {word_le(n, Word.add(n, a, b1), Word.add(n, a, b2)) == True{} : Bool}:
  word_add_le_mono_r.go(Word.cmp(n, b1, b2), n, a, b1, b2, {==}, hb, hnc)

def word_add_carry_mono(+n: Nat, +a: Word(n), +am: Word(n), +b: Word(n), +bm: Word(n),
  ha: {word_le(n, a, am) == True{} : Bool},
  hb: {word_le(n, b, bm) == True{} : Bool},
  hnc: {word_add_carry(n, am, bm) == False{} : Bool}) ->
  {word_add_carry(n, a, b) == False{} : Bool}:
  +h1 = word_add_carry_mono_r(n, am, b, bm, hb, hnc)
  +h2 = Equal.trans(Bool, word_add_carry(n, b, am), word_add_carry(n, am, b), False{},
    word_adc_carry_comm(n, b, am, False{}), h1)
  +h3 = word_add_carry_mono_r(n, b, a, am, ha, h2)
  Equal.trans(Bool, word_add_carry(n, a, b), word_add_carry(n, b, a), False{},
    word_adc_carry_comm(n, a, b, False{}), h3)

def word_add_le_mono(+n: Nat, +a: Word(n), +am: Word(n), +b: Word(n), +bm: Word(n),
  +ha: {word_le(n, a, am) == True{} : Bool},
  +hb: {word_le(n, b, bm) == True{} : Bool},
  +hnc: {word_add_carry(n, am, bm) == False{} : Bool}) ->
  {word_le(n, Word.add(n, a, b), Word.add(n, am, bm)) == True{} : Bool}:
  +hnc_amb = word_add_carry_mono_r(n, am, b, bm, hb, hnc)
  +hnc_bam = Equal.trans(Bool, word_add_carry(n, b, am), word_add_carry(n, am, b), False{},
    word_adc_carry_comm(n, b, am, False{}), hnc_amb)
  +hle1 = word_add_le_mono_r(n, b, a, am, ha, hnc_bam)
  +hle1c = Equal.trans(Bool, word_le(n, Word.add(n, a, b), Word.add(n, am, b)),
    word_le(n, Word.add(n, b, a), Word.add(n, b, am)), True{},
    Equal.trans(Bool, word_le(n, Word.add(n, a, b), Word.add(n, am, b)),
      word_le(n, Word.add(n, b, a), Word.add(n, am, b)),
      word_le(n, Word.add(n, b, a), Word.add(n, b, am)),
      Equal.cong(Word(n), Bool, w => word_le(n, w, Word.add(n, am, b)), Word.add(n, a, b), Word.add(n, b, a), Word.add_comm(n, a, b)),
      Equal.cong(Word(n), Bool, w => word_le(n, Word.add(n, b, a), w), Word.add(n, am, b), Word.add(n, b, am), Word.add_comm(n, am, b))),
    hle1)
  +hle2 = word_add_le_mono_r(n, am, b, bm, hb, hnc)
  word_le_trans(n, Word.add(n, a, b), Word.add(n, am, b), Word.add(n, am, bm), hle1c, hle2)

def word_zero_le(n: Nat, +w: Word(n)) -> {word_le(n, Word.zero(n), w) == True{} : Bool}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}: word_cmp_le_from_tail_le_eq(False{}, Word.cmp(p, Word.zero(p), t), word_zero_le(p, t))
        case WCon{True{}, t}: word_cmp_le_from_tail_le_ft(Word.cmp(p, Word.zero(p), t), word_zero_le(p, t))

def word_le_add_r(+n: Nat, +a: Word(n), +b: Word(n),
  hnc: {word_add_carry(n, a, b) == False{} : Bool}) ->
  {word_le(n, a, Word.add(n, a, b)) == True{} : Bool}:
  Equal.trans(Bool, word_le(n, a, Word.add(n, a, b)), word_le(n, Word.add(n, a, Word.zero(n)), Word.add(n, a, b)), True{},
    Equal.cong(Word(n), Bool, w => word_le(n, w, Word.add(n, a, b)), a, Word.add(n, a, Word.zero(n)),
      Equal.sym(Word(n), Word.add(n, a, Word.zero(n)), a, word_add_zero_r(n, a))),
    word_add_le_mono_r(n, a, Word.zero(n), b, word_zero_le(n, b), hnc))

# ==============================================================================
# Section 5: Carry Associativity, Zero-Extended Multiplication, and U32 Limb Bridge
# ==============================================================================

def word1_head(w: Word(1n)) -> Bool:
  match w:
    case WCon{b, _}: b

def word_adc1_zero_head(c: Bool) ->
  {c == word1_head(Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, c)) : Bool}:
  match c:
    case False{}: {==}
    case True{}: {==}

def word_add_carry_assoc(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  +hbc: {word_add_carry(n, b, c) == False{} : Bool},
  +ha_bc: {word_add_carry(n, a, Word.add(n, b, c)) == False{} : Bool}) ->
  ({word_add_carry(n, a, b) == False{} : Bool} &
   {word_add_carry(n, Word.add(n, a, b), c) == False{} : Bool}):
  +hab = word_add_carry_mono_r(n, a, b, Word.add(n, b, c), word_le_add_r(n, b, c, hbc), ha_bc)
  +z_a = word_zext(n, 1n, a)
  +z_b = word_zext(n, 1n, b)
  +z_c = word_zext(n, 1n, c)
  +rhs1 = Equal.trans(Word(Nat.add(n, 1n)),
    Word.add(Nat.add(n, 1n), z_a, Word.add(Nat.add(n, 1n), z_b, z_c)),
    Word.add(Nat.add(n, 1n), z_a, word_zext(n, 1n, Word.add(n, b, c))),
    word_zext(n, 1n, Word.add(n, a, Word.add(n, b, c))),
    Equal.cong(Word(Nat.add(n, 1n)), Word(Nat.add(n, 1n)), w => Word.add(Nat.add(n, 1n), z_a, w),
      Word.add(Nat.add(n, 1n), z_b, z_c), word_zext(n, 1n, Word.add(n, b, c)), word_add_zext_no_carry(n, 1n, b, c, hbc)),
    word_add_zext_no_carry(n, 1n, a, Word.add(n, b, c), ha_bc))
  +lhs1 = Equal.trans(Word(Nat.add(n, 1n)),
    Word.add(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), z_a, z_b), z_c),
    Word.add(Nat.add(n, 1n), word_zext(n, 1n, Word.add(n, a, b)), z_c),
    word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c))),
    Equal.cong(Word(Nat.add(n, 1n)), Word(Nat.add(n, 1n)), w => Word.add(Nat.add(n, 1n), w, z_c),
      Word.add(Nat.add(n, 1n), z_a, z_b), word_zext(n, 1n, Word.add(n, a, b)), word_add_zext_no_carry(n, 1n, a, b, hab)),
    word_adc_cat(n, 1n, Word.add(n, a, b), Word.zero(1n), c, Word.zero(1n), False{}))
  +eq_cat = Equal.trans(Word(Nat.add(n, 1n)),
    word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c))),
    Word.add(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), z_a, z_b), z_c),
    word_zext(n, 1n, Word.add(n, a, Word.add(n, b, c))),
    Equal.sym(Word(Nat.add(n, 1n)), Word.add(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), z_a, z_b), z_c),
      word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c))), lhs1),
    Equal.trans(Word(Nat.add(n, 1n)),
      Word.add(Nat.add(n, 1n), Word.add(Nat.add(n, 1n), z_a, z_b), z_c),
      Word.add(Nat.add(n, 1n), z_a, Word.add(Nat.add(n, 1n), z_b, z_c)),
      word_zext(n, 1n, Word.add(n, a, Word.add(n, b, c))),
      word_add_assoc(Nat.add(n, 1n), z_a, z_b, z_c), rhs1))
  +eq_hi = Equal.trans(Word(1n),
    Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)),
    word_hi(n, 1n, word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)))),
    Word.zero(1n),
    Equal.sym(Word(1n),
      word_hi(n, 1n, word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)))),
      Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)),
      word_hi_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)))),
    Equal.trans(Word(1n),
      word_hi(n, 1n, word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)))),
      word_hi(n, 1n, word_zext(n, 1n, Word.add(n, a, Word.add(n, b, c)))),
      Word.zero(1n),
      Equal.cong(Word(Nat.add(n, 1n)), Word(1n), w => word_hi(n, 1n, w),
        word_cat(n, 1n, Word.add(n, Word.add(n, a, b), c), Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c))),
        word_zext(n, 1n, Word.add(n, a, Word.add(n, b, c))), eq_cat),
      word_hi_cat(n, 1n, Word.add(n, a, Word.add(n, b, c)), Word.zero(1n))))
  +hab_c = Equal.trans(Bool,
    word_add_carry(n, Word.add(n, a, b), c),
    word1_head(Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c))),
    False{},
    word_adc1_zero_head(word_add_carry(n, Word.add(n, a, b), c)),
    Equal.cong(Word(1n), Bool, word1_head,
      Word.adc(1n, Word.zero(1n), Word.zero(1n), False{}, word_add_carry(n, Word.add(n, a, b), c)),
      Word.zero(1n), eq_hi))
  (hab, hab_c)

def word_msb_or(n: Nat, w: Word(n), c: Bool) -> Bool:
  match n:
    case 0n: c
    case 1n+p:
      match w:
        case WCon{b, t}: word_msb_or(p, t, b)

def word_add_carry_self_go(n: Nat, +w: Word(n), c: Bool) ->
  {word_adc_carry(n, w, w, c) == word_msb_or(n, w, c) : Bool}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}: word_add_carry_self_go(p, t, False{})
        case WCon{True{}, t}: word_add_carry_self_go(p, t, True{})

def word_add_carry_self(+n: Nat, +w: Word(n)) ->
  {word_add_carry(n, w, w) == word_msb_or(n, w, False{}) : Bool}:
  word_add_carry_self_go(n, w, False{})

def word_shl_zext_no_carry(+n: Nat, +r: Nat, +w: Word(n),
  hnc: {word_add_carry(n, w, w) == False{} : Bool}) ->
  {Word.shl(Nat.add(n, r), word_zext(n, r, w)) == word_zext(n, r, Word.shl(n, w)) : Word(Nat.add(n, r))}:
  Equal.trans(Word(Nat.add(n, r)),
    Word.shl(Nat.add(n, r), word_zext(n, r, w)),
    Word.add(Nat.add(n, r), word_zext(n, r, w), word_zext(n, r, w)),
    word_zext(n, r, Word.shl(n, w)),
    word_shl_eq_add_self(Nat.add(n, r), word_zext(n, r, w)),
    Equal.trans(Word(Nat.add(n, r)),
      Word.add(Nat.add(n, r), word_zext(n, r, w), word_zext(n, r, w)),
      word_zext(n, r, Word.add(n, w, w)),
      word_zext(n, r, Word.shl(n, w)),
      word_add_zext_no_carry(n, r, w, w, hnc),
      Equal.cong(Word(n), Word(Nat.add(n, r)), x => word_zext(n, r, x),
        Word.add(n, w, w), Word.shl(n, w), Equal.sym(Word(n), Word.shl(n, w), Word.add(n, w, w), word_shl_eq_add_self(n, w)))))

def word_shl_safe(k: Nat, +n: Nat, +b: Word(n)) -> Bool:
  match k:
    case 0n: True{}
    case 1n+kp: Bool.not(word_add_carry(n, b, b)) && word_shl_safe(kp, n, Word.shl(n, b))

def word_zext_zero(n: Nat, +r: Nat) -> {word_zext(n, r, Word.zero(n)) == Word.zero(Nat.add(n, r)) : Word(Nat.add(n, r))}:
  match n:
    case 0n: {==}
    case 1n++p:
      Equal.cong(Word(Nat.add(p, r)), Word(1n+Nat.add(p, r)), w => WCon{False{}, w},
        word_zext(p, r, Word.zero(p)), Word.zero(Nat.add(p, r)), word_zext_zero(p, r))

def bool_not_true_is_false(b: Bool, h: {Bool.not(b) == True{} : Bool}) -> {b == False{} : Bool}:
  match b:
    case False{}: {==}
    case True{}: absurd_false_eq_true({True{} == False{} : Bool}, h)

type MulZextResult<+k: Nat, +n: Nat, +r: Nat, +a: Word(k), +b: Word(n)> is Type:
  MulZextOk{
    nc_plus_b: {word_add_carry(n, Word.mul.go(n, k, a, b, Word.zero(n)), b) == False{} : Bool},
    le_shl: {word_le(n, Word.add(n, Word.mul.go(n, k, a, b, Word.zero(n)), b), word_shl_iter(k, n, b)) == True{} : Bool},
    zext_eq: {Word.mul.go(Nat.add(n, r), k, a, word_zext(n, r, b), Word.zero(Nat.add(n, r))) ==
      word_zext(n, r, Word.mul.go(n, k, a, b, Word.zero(n))) : Word(Nat.add(n, r))}
  }

def word_mul_go_zext_bound.step_f(+kp: Nat, +n: Nat, +r: Nat, +at: Word(kp), +b: Word(n),
  +hbb: {word_add_carry(n, b, b) == False{} : Bool},
  ih: MulZextResult<kp, n, r, at, Word.shl(n, b)>) ->
  MulZextResult<1n+kp, n, r, WCon{False{}, at}, b>:
  match ih:
    case MulZextOk{+hnc_t, +hle_t, +hz_t}:
      +P = Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))
      +hb_le_shl = Equal.trans(Bool, word_le(n, b, Word.shl(n, b)), word_le(n, b, Word.add(n, b, b)), True{},
        Equal.cong(Word(n), Bool, w => word_le(n, b, w), Word.shl(n, b), Word.add(n, b, b), word_shl_eq_add_self(n, b)),
        word_le_add_r(n, b, b, hbb))
      +hnc_pb = word_add_carry_mono_r(n, P, b, Word.shl(n, b), hb_le_shl, hnc_t)
      +hle_pb = word_le_trans(n, Word.add(n, P, b), Word.add(n, P, Word.shl(n, b)), word_shl_iter(kp, n, Word.shl(n, b)),
        word_add_le_mono_r(n, P, b, Word.shl(n, b), hb_le_shl, hnc_t), hle_t)
      +hz = Equal.trans(Word(Nat.add(n, r)),
        Word.mul.go(Nat.add(n, r), kp, at, Word.shl(Nat.add(n, r), word_zext(n, r, b)), Word.zero(Nat.add(n, r))),
        Word.mul.go(Nat.add(n, r), kp, at, word_zext(n, r, Word.shl(n, b)), Word.zero(Nat.add(n, r))),
        word_zext(n, r, P),
        Equal.cong(Word(Nat.add(n, r)), Word(Nat.add(n, r)), w => Word.mul.go(Nat.add(n, r), kp, at, w, Word.zero(Nat.add(n, r))),
          Word.shl(Nat.add(n, r), word_zext(n, r, b)), word_zext(n, r, Word.shl(n, b)), word_shl_zext_no_carry(n, r, b, hbb)),
        hz_t)
      MulZextOk{hnc_pb, hle_pb, hz}

def word_mul_go_zext_bound.step_t2(+kp: Nat, +n: Nat, +r: Nat, +at: Word(kp), +b: Word(n),
  +hbb: {word_add_carry(n, b, b) == False{} : Bool},
  +hle_t: {word_le(n, Word.add(n, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n)), Word.shl(n, b)), word_shl_iter(kp, n, Word.shl(n, b))) == True{} : Bool},
  +hz_t: {Word.mul.go(Nat.add(n, r), kp, at, word_zext(n, r, Word.shl(n, b)), Word.zero(Nat.add(n, r))) == word_zext(n, r, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))) : Word(Nat.add(n, r))},
  +hq: {Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n)) == Word.add(n, b, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))) : Word(n)},
  pair: ({word_add_carry(n, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n)), b) == False{} : Bool} &
         {word_add_carry(n, Word.add(n, Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n)), b), b) == False{} : Bool})) ->
  MulZextResult<1n+kp, n, r, WCon{True{}, at}, b>:
  match pair:
    case (+hnc_pb, +hnc_pbb):
      +P = Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))
      +Q = Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n))
      +hq_comm = Equal.trans(Word(n), Q, Word.add(n, b, P), Word.add(n, P, b), hq, Word.add_comm(n, b, P))
      +hnc_qb = Equal.trans(Bool, word_add_carry(n, Q, b), word_add_carry(n, Word.add(n, P, b), b), False{},
        Equal.cong(Word(n), Bool, w => word_add_carry(n, w, b), Q, Word.add(n, P, b), hq_comm), hnc_pbb)
      +eq_qb = Equal.trans(Word(n), Word.add(n, Q, b), Word.add(n, Word.add(n, P, b), b), Word.add(n, P, Word.shl(n, b)),
        Equal.cong(Word(n), Word(n), w => Word.add(n, w, b), Q, Word.add(n, P, b), hq_comm),
        Equal.trans(Word(n), Word.add(n, Word.add(n, P, b), b), Word.add(n, P, Word.add(n, b, b)), Word.add(n, P, Word.shl(n, b)),
          word_add_assoc(n, P, b, b),
          Equal.cong(Word(n), Word(n), w => Word.add(n, P, w), Word.add(n, b, b), Word.shl(n, b),
            Equal.sym(Word(n), Word.shl(n, b), Word.add(n, b, b), word_shl_eq_add_self(n, b)))))
      +hle_qb = Equal.trans(Bool, word_le(n, Word.add(n, Q, b), word_shl_iter(kp, n, Word.shl(n, b))),
        word_le(n, Word.add(n, P, Word.shl(n, b)), word_shl_iter(kp, n, Word.shl(n, b))), True{},
        Equal.cong(Word(n), Bool, w => word_le(n, w, word_shl_iter(kp, n, Word.shl(n, b))),
          Word.add(n, Q, b), Word.add(n, P, Word.shl(n, b)), eq_qb), hle_t)
      +hnc_bp = Equal.trans(Bool, word_add_carry(n, b, P), word_add_carry(n, P, b), False{},
        word_adc_carry_comm(n, b, P, False{}), hnc_pb)
      +hz_tail = Equal.trans(Word(Nat.add(n, r)),
        Word.mul.go(Nat.add(n, r), kp, at, Word.shl(Nat.add(n, r), word_zext(n, r, b)), Word.zero(Nat.add(n, r))),
        Word.mul.go(Nat.add(n, r), kp, at, word_zext(n, r, Word.shl(n, b)), Word.zero(Nat.add(n, r))),
        word_zext(n, r, P),
        Equal.cong(Word(Nat.add(n, r)), Word(Nat.add(n, r)), w => Word.mul.go(Nat.add(n, r), kp, at, w, Word.zero(Nat.add(n, r))),
          Word.shl(Nat.add(n, r), word_zext(n, r, b)), word_zext(n, r, Word.shl(n, b)), word_shl_zext_no_carry(n, r, b, hbb)),
        hz_t)
      +hz = Equal.trans(Word(Nat.add(n, r)),
        Word.mul.go(Nat.add(n, r), 1n+kp, WCon{True{}, at}, word_zext(n, r, b), Word.zero(Nat.add(n, r))),
        Word.add(Nat.add(n, r), word_zext(n, r, b), Word.mul.go(Nat.add(n, r), kp, at, Word.shl(Nat.add(n, r), word_zext(n, r, b)), Word.zero(Nat.add(n, r)))),
        word_zext(n, r, Q),
        word_mul_go_step_true(Nat.add(n, r), kp, at, word_zext(n, r, b)),
        Equal.trans(Word(Nat.add(n, r)),
          Word.add(Nat.add(n, r), word_zext(n, r, b), Word.mul.go(Nat.add(n, r), kp, at, Word.shl(Nat.add(n, r), word_zext(n, r, b)), Word.zero(Nat.add(n, r)))),
          Word.add(Nat.add(n, r), word_zext(n, r, b), word_zext(n, r, P)),
          word_zext(n, r, Q),
          Equal.cong(Word(Nat.add(n, r)), Word(Nat.add(n, r)), w => Word.add(Nat.add(n, r), word_zext(n, r, b), w),
            Word.mul.go(Nat.add(n, r), kp, at, Word.shl(Nat.add(n, r), word_zext(n, r, b)), Word.zero(Nat.add(n, r))), word_zext(n, r, P), hz_tail),
          Equal.trans(Word(Nat.add(n, r)),
            Word.add(Nat.add(n, r), word_zext(n, r, b), word_zext(n, r, P)),
            word_zext(n, r, Word.add(n, b, P)),
            word_zext(n, r, Q),
            word_add_zext_no_carry(n, r, b, P, hnc_bp),
            Equal.cong(Word(n), Word(Nat.add(n, r)), w => word_zext(n, r, w), Word.add(n, b, P), Q,
              Equal.sym(Word(n), Q, Word.add(n, b, P), hq)))))
      MulZextOk{hnc_qb, hle_qb, hz}

def word_mul_go_zext_bound.step_t(+kp: Nat, +n: Nat, +r: Nat, +at: Word(kp), +b: Word(n),
  +hbb: {word_add_carry(n, b, b) == False{} : Bool},
  ih: MulZextResult<kp, n, r, at, Word.shl(n, b)>) ->
  MulZextResult<1n+kp, n, r, WCon{True{}, at}, b>:
  match ih:
    case MulZextOk{+hnc_t, +hle_t, +hz_t}:
      +P = Word.mul.go(n, kp, at, Word.shl(n, b), Word.zero(n))
      +Q = Word.mul.go(n, 1n+kp, WCon{True{}, at}, b, Word.zero(n))
      +hq = word_mul_go_step_true(n, kp, at, b)
      +hnc_p_bb = Equal.trans(Bool, word_add_carry(n, P, Word.add(n, b, b)), word_add_carry(n, P, Word.shl(n, b)), False{},
        Equal.cong(Word(n), Bool, w => word_add_carry(n, P, w), Word.add(n, b, b), Word.shl(n, b),
          Equal.sym(Word(n), Word.shl(n, b), Word.add(n, b, b), word_shl_eq_add_self(n, b))), hnc_t)
      pair = word_add_carry_assoc(n, P, b, b, hbb, hnc_p_bb)
      word_mul_go_zext_bound.step_t2(kp, n, r, at, b, hbb, hle_t, hz_t, hq, pair)

def word_mul_go_zext_bound(k: Nat, +n: Nat, +r: Nat, +a: Word(k), +b: Word(n),
  +hsafe: {word_shl_safe(k, n, b) == True{} : Bool}) ->
  MulZextResult<k, n, r, a, b>:
  match k:
    case 0n:
      match a:
        case WNil{}:
          MulZextOk{
            word_adc_carry_zero_l(n, b),
            Equal.trans(Bool, word_le(n, Word.add(n, Word.zero(n), b), b), word_le(n, b, b), True{},
              Equal.cong(Word(n), Bool, w => word_le(n, w, b), Word.add(n, Word.zero(n), b), b, word_add_zero_l(n, b)),
              word_le_refl(n, b)),
            Equal.sym(Word(Nat.add(n, r)), word_zext(n, r, Word.zero(n)), Word.zero(Nat.add(n, r)), word_zext_zero(n, r))}
    case 1n++kp:
      match a:
        case WCon{False{}, at}:
          +hbb = bool_not_true_is_false(word_add_carry(n, b, b),
            bool_and_elim_l(Bool.not(word_add_carry(n, b, b)), word_shl_safe(kp, n, Word.shl(n, b)), hsafe))
          +hs2 = bool_and_elim_r(Bool.not(word_add_carry(n, b, b)), word_shl_safe(kp, n, Word.shl(n, b)), hsafe)
          word_mul_go_zext_bound.step_f(kp, n, r, at, b, hbb, word_mul_go_zext_bound(kp, n, r, at, Word.shl(n, b), hs2))
        case WCon{True{}, at}:
          +hbb = bool_not_true_is_false(word_add_carry(n, b, b),
            bool_and_elim_l(Bool.not(word_add_carry(n, b, b)), word_shl_safe(kp, n, Word.shl(n, b)), hsafe))
          +hs2 = bool_and_elim_r(Bool.not(word_add_carry(n, b, b)), word_shl_safe(kp, n, Word.shl(n, b)), hsafe)
          word_mul_go_zext_bound.step_t(kp, n, r, at, b, hbb, word_mul_go_zext_bound(kp, n, r, at, Word.shl(n, b), hs2))

# --- U32 <-> Word(16n) Limb Bridge ---

def word_and_ones(n: Nat, +w: Word(n)) -> {Word.and(n, w, word_ones(n)) == w : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.and(p, t, word_ones(p)), t, word_and_ones(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{True{}, r}, Word.and(p, t, word_ones(p)), t, word_and_ones(p, t))

def word_and_zero(n: Nat, +w: Word(n)) -> {Word.and(n, w, Word.zero(n)) == Word.zero(n) : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.and(p, t, Word.zero(p)), Word.zero(p), word_and_zero(p, t))
        case WCon{True{}, t}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, Word.and(p, t, Word.zero(p)), Word.zero(p), word_and_zero(p, t))

def word_and_cat_mask(k: Nat, +m: Nat, +lo: Word(k), +hi: Word(m)) ->
  {Word.and(Nat.add(k, m), word_cat(k, m, lo, hi), word_cat(k, m, word_ones(k), Word.zero(m))) ==
    word_zext(k, m, lo) : Word(Nat.add(k, m))}:
  match k:
    case 0n:
      match lo:
        case WNil{}: word_and_zero(m, hi)
    case 1n++p:
      match lo:
        case WCon{False{}, t}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{False{}, r},
            Word.and(Nat.add(p, m), word_cat(p, m, t, hi), word_cat(p, m, word_ones(p), Word.zero(m))),
            word_zext(p, m, t), word_and_cat_mask(p, m, t, hi))
        case WCon{True{}, t}:
          Equal.cong(Word(Nat.add(p, m)), Word(1n+Nat.add(p, m)), r => WCon{True{}, r},
            Word.and(Nat.add(p, m), word_cat(p, m, t, hi), word_cat(p, m, word_ones(p), Word.zero(m))),
            word_zext(p, m, t), word_and_cat_mask(p, m, t, hi))

def u32_data(x: U32) -> Word(32n):
  match x:
    case U32{w}: w

def u32_and_65535_eq_zext_lo16(+x: U32) ->
  {U32.and(x, 65535) == U32{word_zext(16n, 16n, word_lo(16n, 16n, u32_data(x)))} : U32}:
  match x:
    case U32{w}:
      Equal.cong(Word(32n), U32, r => U32{r},
        Word.and(32n, w, word_cat(16n, 16n, word_ones(16n), Word.zero(16n))),
        word_zext(16n, 16n, word_lo(16n, 16n, w)),
        Equal.trans(Word(32n),
          Word.and(32n, w, word_cat(16n, 16n, word_ones(16n), Word.zero(16n))),
          Word.and(32n, word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)), word_cat(16n, 16n, word_ones(16n), Word.zero(16n))),
          word_zext(16n, 16n, word_lo(16n, 16n, w)),
          Equal.cong(Word(32n), Word(32n), v => Word.and(32n, v, word_cat(16n, 16n, word_ones(16n), Word.zero(16n))),
            w, word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)),
            Equal.sym(Word(32n), word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)), w, word_cat_lo_hi(16n, 16n, w))),
          word_and_cat_mask(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w))))

def word_shrn(k: Nat, +n: Nat, w: Word(n)) -> Word(n):
  match k:
    case 0n: w
    case 1n+kp: Word.shr(n, word_shrn(kp, n, w))

def u32_shrn_eq_word_shrn(k: Nat, +x: U32) ->
  {U32.shrn(x, k) == U32{word_shrn(k, 32n, u32_data(x))} : U32}:
  match k:
    case 0n:
      match x:
        case U32{_}: {==}
    case 1n+kp:
      Equal.cong(U32, U32, U32.shr, U32.shrn(x, kp), U32{word_shrn(kp, 32n, u32_data(x))}, u32_shrn_eq_word_shrn(kp, x))

def word_shrn_16_cat(+lo: Word(16n), +hi: Word(16n)) ->
  {word_shrn(16n, 32n, word_cat(16n, 16n, lo, hi)) == word_zext(16n, 16n, hi) : Word(32n)}:
  match lo hi:
    case WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WNil{}}}}}}}}}}}}}}}}} WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WCon{_, WNil{}}}}}}}}}}}}}}}}}:
      {==}

def u32_shrn_16_eq_zext_hi16(+x: U32) ->
  {U32.shrn(x, 16n) == U32{word_zext(16n, 16n, word_hi(16n, 16n, u32_data(x)))} : U32}:
  match x:
    case U32{w}:
      Equal.trans(U32, U32.shrn(U32{w}, 16n), U32{word_shrn(16n, 32n, w)}, U32{word_zext(16n, 16n, word_hi(16n, 16n, w))},
        u32_shrn_eq_word_shrn(16n, U32{w}),
        Equal.cong(Word(32n), U32, r => U32{r}, word_shrn(16n, 32n, w), word_zext(16n, 16n, word_hi(16n, 16n, w)),
          Equal.trans(Word(32n), word_shrn(16n, 32n, w),
            word_shrn(16n, 32n, word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w))),
            word_zext(16n, 16n, word_hi(16n, 16n, w)),
            Equal.cong(Word(32n), Word(32n), r => word_shrn(16n, 32n, r), w,
              word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)),
              Equal.sym(Word(32n), word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)), w, word_cat_lo_hi(16n, 16n, w))),
            word_shrn_16_cat(word_lo(16n, 16n, w), word_hi(16n, 16n, w)))))

def cmp_lex(hi: Cmp, lo: Cmp) -> Cmp:
  match hi:
    case EQ{}: lo
    case LT{}: LT{}
    case GT{}: GT{}

def cmp_lex_eq_r(c: Cmp) -> {cmp_lex(c, EQ{}) == c : Cmp}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def cmp_fin_lex(ab: Bool, bb: Bool, hi: Cmp, lo: Cmp) ->
  {Word.cmp.fin(ab, bb, cmp_lex(hi, lo)) == cmp_lex(hi, Word.cmp.fin(ab, bb, lo)) : Cmp}:
  match hi:
    case EQ{}: {==}
    case LT{}: word_cmp_fin_lt_is_lt(ab, bb)
    case GT{}: word_cmp_fin_gt_is_gt(ab, bb)

def word_cmp_cat(k: Nat, +m: Nat, +a_lo: Word(k), +a_hi: Word(m), +b_lo: Word(k), +b_hi: Word(m)) ->
  {Word.cmp(Nat.add(k, m), word_cat(k, m, a_lo, a_hi), word_cat(k, m, b_lo, b_hi)) ==
    cmp_lex(Word.cmp(m, a_hi, b_hi), Word.cmp(k, a_lo, b_lo)) : Cmp}:
  match k:
    case 0n:
      match a_lo b_lo:
        case WNil{} WNil{}:
          Equal.sym(Cmp, cmp_lex(Word.cmp(m, a_hi, b_hi), EQ{}), Word.cmp(m, a_hi, b_hi), cmp_lex_eq_r(Word.cmp(m, a_hi, b_hi)))
    case 1n++p:
      match a_lo b_lo:
        case WCon{ab, at} WCon{bb, bt}:
          Equal.trans(Cmp,
            Word.cmp.fin(ab, bb, Word.cmp(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi))),
            Word.cmp.fin(ab, bb, cmp_lex(Word.cmp(m, a_hi, b_hi), Word.cmp(p, at, bt))),
            cmp_lex(Word.cmp(m, a_hi, b_hi), Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))),
            Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, bb, c),
              Word.cmp(Nat.add(p, m), word_cat(p, m, at, a_hi), word_cat(p, m, bt, b_hi)),
              cmp_lex(Word.cmp(m, a_hi, b_hi), Word.cmp(p, at, bt)),
              word_cmp_cat(p, m, at, a_hi, bt, b_hi)),
            cmp_fin_lex(ab, bb, Word.cmp(m, a_hi, b_hi), Word.cmp(p, at, bt)))

def word_lt_one_is_zero.go(ord: Cmp, b: Bool, +p: Nat, +t: Word(p),
  eord: {Word.cmp(p, t, Word.zero(p)) == ord : Cmp},
  h: {Word.cmp.fin(b, True{}, ord) == LT{} : Cmp}) ->
  {WCon{b, t} == WCon{False{}, Word.zero(p)} : Word(1n+p)}:
  match ord:
    case LT{}:
      absurd_false_eq_true({WCon{b, t} == WCon{False{}, Word.zero(p)} : Word(1n+p)},
        Equal.trans(Bool, False{}, word_le(p, Word.zero(p), t), True{},
          Equal.sym(Bool, word_le(p, Word.zero(p), t), False{},
            Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(p, Word.zero(p), t), GT{},
              Equal.trans(Cmp, Word.cmp(p, Word.zero(p), t), flip_cmp(Word.cmp(p, t, Word.zero(p))), GT{},
                word_cmp_antisym(p, Word.zero(p), t),
                Equal.cong(Cmp, Cmp, flip_cmp, Word.cmp(p, t, Word.zero(p)), LT{}, eord)))),
          word_zero_le(p, t)))
    case EQ{}:
      match b:
        case False{}:
          Equal.cong(Word(p), Word(1n+p), r => WCon{False{}, r}, t, Word.zero(p), word_cmp_eq_eq(p, t, Word.zero(p), eord))
        case True{}:
          absurd_false_eq_true({WCon{True{}, t} == WCon{False{}, Word.zero(p)} : Word(1n+p)},
            Equal.cong(Cmp, Bool, cmp_is_lt, EQ{}, LT{}, h))
    case GT{}:
      absurd_false_eq_true({WCon{b, t} == WCon{False{}, Word.zero(p)} : Word(1n+p)},
        Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp.fin(b, True{}, GT{}), LT{}, h))

def word_lt_one_is_zero(n: Nat, +w: Word(n), h: {Word.cmp(n, w, word_one(n)) == LT{} : Cmp}) ->
  {w == Word.zero(n) : Word(n)}:
  match n:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n++p:
      match w:
        case WCon{b, t}:
          word_lt_one_is_zero.go(Word.cmp(p, t, Word.zero(p)), b, p, t, {==}, h)

def word_cmp_is_lt_true_eq(c: Cmp, h: {cmp_is_lt(c) == True{} : Bool}) -> {c == LT{} : Cmp}:
  match c:
    case LT{}: {==}
    case EQ{}: absurd_false_eq_true({EQ{} == LT{} : Cmp}, h)
    case GT{}: absurd_false_eq_true({GT{} == LT{} : Cmp}, h)

def cmp_is_lt_eq_base(c: Cmp) -> {cmp_is_lt(c) == Cmp.is_lt(c) : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: {==}

def u32_lt_65536_imp_hi16_zero.go(ord: Cmp, +lo: Word(16n), +hi: Word(16n),
  eord: {Word.cmp(16n, hi, word_one(16n)) == ord : Cmp},
  h: {Cmp.is_lt(cmp_lex(ord, Word.cmp(16n, lo, Word.zero(16n)))) == True{} : Bool}) ->
  {hi == Word.zero(16n) : Word(16n)}:
  match ord:
    case LT{}: word_lt_one_is_zero(16n, hi, eord)
    case EQ{}:
      +hlt_lo = word_cmp_is_lt_true_eq(Word.cmp(16n, lo, Word.zero(16n)),
        Equal.trans(Bool, cmp_is_lt(Word.cmp(16n, lo, Word.zero(16n))), Cmp.is_lt(Word.cmp(16n, lo, Word.zero(16n))), True{},
          cmp_is_lt_eq_base(Word.cmp(16n, lo, Word.zero(16n))), h))
      absurd_false_eq_true({hi == Word.zero(16n) : Word(16n)},
        Equal.trans(Bool, False{}, word_le(16n, Word.zero(16n), lo), True{},
          Equal.sym(Bool, word_le(16n, Word.zero(16n), lo), False{},
            Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(16n, Word.zero(16n), lo), GT{},
              Equal.trans(Cmp, Word.cmp(16n, Word.zero(16n), lo), flip_cmp(Word.cmp(16n, lo, Word.zero(16n))), GT{},
                word_cmp_antisym(16n, Word.zero(16n), lo),
                Equal.cong(Cmp, Cmp, flip_cmp, Word.cmp(16n, lo, Word.zero(16n)), LT{}, hlt_lo)))),
          word_zero_le(16n, lo)))
    case GT{}: absurd_false_eq_true({hi == Word.zero(16n) : Word(16n)}, h)

def u32_lt_65536_imp_hi16_zero(+x: U32, h: {U32.is_lt(x, 65536) == True{} : Bool}) ->
  {word_hi(16n, 16n, u32_data(x)) == Word.zero(16n) : Word(16n)}:
  match x:
    case U32{w}:
      +hcat = Equal.trans(Cmp,
        Word.cmp(32n, w, word_cat(16n, 16n, Word.zero(16n), word_one(16n))),
        Word.cmp(32n, word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)), word_cat(16n, 16n, Word.zero(16n), word_one(16n))),
        cmp_lex(Word.cmp(16n, word_hi(16n, 16n, w), word_one(16n)), Word.cmp(16n, word_lo(16n, 16n, w), Word.zero(16n))),
        Equal.cong(Word(32n), Cmp, r => Word.cmp(32n, r, word_cat(16n, 16n, Word.zero(16n), word_one(16n))), w,
          word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)),
          Equal.sym(Word(32n), word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)), w, word_cat_lo_hi(16n, 16n, w))),
        word_cmp_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w), Word.zero(16n), word_one(16n)))
      +h2 = Equal.trans(Bool,
        Cmp.is_lt(cmp_lex(Word.cmp(16n, word_hi(16n, 16n, w), word_one(16n)), Word.cmp(16n, word_lo(16n, 16n, w), Word.zero(16n)))),
        U32.is_lt(U32{w}, 65536), True{},
        Equal.cong(Cmp, Bool, Cmp.is_lt,
          cmp_lex(Word.cmp(16n, word_hi(16n, 16n, w), word_one(16n)), Word.cmp(16n, word_lo(16n, 16n, w), Word.zero(16n))),
          Word.cmp(32n, w, word_cat(16n, 16n, Word.zero(16n), word_one(16n))),
          Equal.sym(Cmp, Word.cmp(32n, w, word_cat(16n, 16n, Word.zero(16n), word_one(16n))),
            cmp_lex(Word.cmp(16n, word_hi(16n, 16n, w), word_one(16n)), Word.cmp(16n, word_lo(16n, 16n, w), Word.zero(16n))), hcat)), h)
      u32_lt_65536_imp_hi16_zero.go(Word.cmp(16n, word_hi(16n, 16n, w), word_one(16n)), word_lo(16n, 16n, w), word_hi(16n, 16n, w), {==}, h2)

def u32_zext16_is_lt_65536(+d: Word(16n)) ->
  {U32.is_lt(U32{word_zext(16n, 16n, d)}, 65536) == True{} : Bool}:
  Equal.cong(Cmp, Bool, Cmp.is_lt,
    Word.cmp(32n, word_cat(16n, 16n, d, Word.zero(16n)), word_cat(16n, 16n, Word.zero(16n), word_one(16n))),
    LT{},
    word_cmp_cat(16n, 16n, d, Word.zero(16n), Word.zero(16n), word_one(16n)))

def u32_lt_65536_eq_zext16(+x: U32, h: {U32.is_lt(x, 65536) == True{} : Bool}) ->
  {x == U32{word_zext(16n, 16n, word_lo(16n, 16n, u32_data(x)))} : U32}:
  match x:
    case U32{w}:
      Equal.cong(Word(32n), U32, r => U32{r}, w, word_zext(16n, 16n, word_lo(16n, 16n, w)),
        Equal.trans(Word(32n), w, word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)),
          word_zext(16n, 16n, word_lo(16n, 16n, w)),
          Equal.sym(Word(32n), word_cat(16n, 16n, word_lo(16n, 16n, w), word_hi(16n, 16n, w)), w, word_cat_lo_hi(16n, 16n, w)),
          Equal.cong(Word(16n), Word(32n), r => word_cat(16n, 16n, word_lo(16n, 16n, w), r),
            word_hi(16n, 16n, w), Word.zero(16n), u32_lt_65536_imp_hi16_zero(U32{w}, h))))


# --- Shift/zero-extension comparison preservation, add-cancellation, mul monotonicity, U32 algebra ---

def word_cmp_shl_k(+k: Nat, +m: Nat, +a: Word(m), +b: Word(m)) ->
  {Word.cmp(Nat.add(k, m), word_shl_k(k, m, a), word_shl_k(k, m, b)) == Word.cmp(m, a, b) : Cmp}:
  Equal.trans(Cmp,
    Word.cmp(Nat.add(k, m), word_cat(k, m, Word.zero(k), a), word_cat(k, m, Word.zero(k), b)),
    cmp_lex(Word.cmp(m, a, b), Word.cmp(k, Word.zero(k), Word.zero(k))),
    Word.cmp(m, a, b),
    word_cmp_cat(k, m, Word.zero(k), a, Word.zero(k), b),
    Equal.trans(Cmp,
      cmp_lex(Word.cmp(m, a, b), Word.cmp(k, Word.zero(k), Word.zero(k))),
      cmp_lex(Word.cmp(m, a, b), EQ{}),
      Word.cmp(m, a, b),
      Equal.cong(Cmp, Cmp, c => cmp_lex(Word.cmp(m, a, b), c),
        Word.cmp(k, Word.zero(k), Word.zero(k)), EQ{}, word_cmp_refl(k, Word.zero(k))),
      cmp_lex_eq_r(Word.cmp(m, a, b))))

def word_cmp_zext(+k: Nat, +m: Nat, +a: Word(k), +b: Word(k)) ->
  {Word.cmp(Nat.add(k, m), word_zext(k, m, a), word_zext(k, m, b)) == Word.cmp(k, a, b) : Cmp}:
  Equal.trans(Cmp,
    Word.cmp(Nat.add(k, m), word_cat(k, m, a, Word.zero(m)), word_cat(k, m, b, Word.zero(m))),
    cmp_lex(Word.cmp(m, Word.zero(m), Word.zero(m)), Word.cmp(k, a, b)),
    Word.cmp(k, a, b),
    word_cmp_cat(k, m, a, Word.zero(m), b, Word.zero(m)),
    Equal.cong(Cmp, Cmp, c => cmp_lex(c, Word.cmp(k, a, b)),
      Word.cmp(m, Word.zero(m), Word.zero(m)), EQ{}, word_cmp_refl(m, Word.zero(m))))

def word_lt_imp_le(+n: Nat, +a: Word(n), +b: Word(n), hlt: {word_lt(n, a, b) == True{} : Bool}) ->
  {word_le(n, a, b) == True{} : Bool}:
  Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, a, b), LT{}, word_cmp_is_lt_true_eq(Word.cmp(n, a, b), hlt))

def word_add_carry_comm(+n: Nat, +a: Word(n), +b: Word(n)) ->
  {word_add_carry(n, a, b) == word_add_carry(n, b, a) : Bool}:
  word_adc_carry_comm(n, a, b, False{})

def word_add_lt_mono_l(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  hlt: {word_lt(n, a, b) == True{} : Bool},
  hnc: {word_add_carry(n, b, c) == False{} : Bool}) ->
  {word_lt(n, Word.add(n, a, c), Word.add(n, b, c)) == True{} : Bool}:
  +hnc2 = Equal.trans(Bool, word_add_carry(n, c, b), word_add_carry(n, b, c), False{}, word_add_carry_comm(n, c, b), hnc)
  +hcmp = word_add_lt_mono_r(n, c, a, b, word_cmp_is_lt_true_eq(Word.cmp(n, a, b), hlt), hnc2)
  Equal.trans(Bool,
    word_lt(n, Word.add(n, a, c), Word.add(n, b, c)),
    word_lt(n, Word.add(n, c, a), Word.add(n, c, b)),
    True{},
    Equal.trans(Bool,
      word_lt(n, Word.add(n, a, c), Word.add(n, b, c)),
      word_lt(n, Word.add(n, c, a), Word.add(n, b, c)),
      word_lt(n, Word.add(n, c, a), Word.add(n, c, b)),
      Equal.cong(Word(n), Bool, w => word_lt(n, w, Word.add(n, b, c)), Word.add(n, a, c), Word.add(n, c, a), Word.add_comm(n, a, c)),
      Equal.cong(Word(n), Bool, w => word_lt(n, Word.add(n, c, a), w), Word.add(n, b, c), Word.add(n, c, b), Word.add_comm(n, b, c))),
    Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, Word.add(n, c, a), Word.add(n, c, b)), LT{}, hcmp))

def word_add_lt_le_mono(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n), +d: Word(n),
  +hlt: {word_lt(n, a, b) == True{} : Bool},
  +hle: {word_le(n, c, d) == True{} : Bool},
  +hnc: {word_add_carry(n, b, d) == False{} : Bool}) ->
  {word_lt(n, Word.add(n, a, c), Word.add(n, b, d)) == True{} : Bool}:
  +hnc_bc = word_add_carry_mono_r(n, b, c, d, hle, hnc)
  +h1 = word_cmp_is_lt_true_eq(Word.cmp(n, Word.add(n, a, c), Word.add(n, b, c)),
    word_add_lt_mono_l(n, a, b, c, hlt, hnc_bc))
  Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, Word.add(n, a, c), Word.add(n, b, d)), LT{},
    word_lt_le_trans(n, Word.add(n, a, c), Word.add(n, b, c), Word.add(n, b, d), h1,
      word_add_le_mono_r(n, b, c, d, hle, hnc)))

def word_add_cancel_lt_r.go(ord: Cmp, +n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  +eord: {Word.cmp(n, a, b) == ord : Cmp},
  +hnc_a: {word_add_carry(n, a, c) == False{} : Bool},
  +hnc_b: {word_add_carry(n, b, c) == False{} : Bool},
  +hlt: {word_lt(n, Word.add(n, a, c), Word.add(n, b, c)) == True{} : Bool}) ->
  {word_lt(n, a, b) == True{} : Bool}:
  match ord:
    case LT{}: Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, a, b), LT{}, eord)
    case EQ{}:
      +hab = word_cmp_eq_eq(n, a, b, eord)
      +hself = Equal.trans(Bool, False{}, word_lt(n, Word.add(n, b, c), Word.add(n, b, c)), True{},
        Equal.sym(Bool, word_lt(n, Word.add(n, b, c), Word.add(n, b, c)), False{},
          Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, Word.add(n, b, c), Word.add(n, b, c)), EQ{},
            word_cmp_refl(n, Word.add(n, b, c)))),
        Equal.trans(Bool, word_lt(n, Word.add(n, b, c), Word.add(n, b, c)), word_lt(n, Word.add(n, a, c), Word.add(n, b, c)), True{},
          Equal.cong(Word(n), Bool, w => word_lt(n, Word.add(n, w, c), Word.add(n, b, c)), b, a, Equal.sym(Word(n), a, b, hab)), hlt))
      absurd_false_eq_true({word_lt(n, a, b) == True{} : Bool}, hself)
    case GT{}:
      +hba = Equal.trans(Cmp, Word.cmp(n, b, a), flip_cmp(Word.cmp(n, a, b)), LT{},
        word_cmp_antisym(n, b, a), Equal.cong(Cmp, Cmp, flip_cmp, Word.cmp(n, a, b), GT{}, eord))
      +hbc_lt_ac = word_add_lt_mono_l(n, b, a, c, Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, b, a), LT{}, hba), hnc_a)
      +hloop_cmp = word_lt_le_trans(n, Word.add(n, a, c), Word.add(n, b, c), Word.add(n, a, c),
        word_cmp_is_lt_true_eq(Word.cmp(n, Word.add(n, a, c), Word.add(n, b, c)), hlt),
        word_lt_imp_le(n, Word.add(n, b, c), Word.add(n, a, c), hbc_lt_ac))
      +hself = Equal.trans(Bool, False{}, word_lt(n, Word.add(n, a, c), Word.add(n, a, c)), True{},
        Equal.sym(Bool, word_lt(n, Word.add(n, a, c), Word.add(n, a, c)), False{},
          Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, Word.add(n, a, c), Word.add(n, a, c)), EQ{},
            word_cmp_refl(n, Word.add(n, a, c)))),
        Equal.cong(Cmp, Bool, cmp_is_lt, Word.cmp(n, Word.add(n, a, c), Word.add(n, a, c)), LT{}, hloop_cmp))
      absurd_false_eq_true({word_lt(n, a, b) == True{} : Bool}, hself)

def word_add_cancel_lt_r(+n: Nat, +a: Word(n), +b: Word(n), +c: Word(n),
  hnc_a: {word_add_carry(n, a, c) == False{} : Bool},
  hnc_b: {word_add_carry(n, b, c) == False{} : Bool},
  hlt: {word_lt(n, Word.add(n, a, c), Word.add(n, b, c)) == True{} : Bool}) ->
  {word_lt(n, a, b) == True{} : Bool}:
  word_add_cancel_lt_r.go(Word.cmp(n, a, b), n, a, b, c, {==}, hnc_a, hnc_b, hlt)

def word_shl_le_mono(+n: Nat, +a: Word(n), +b: Word(n),
  +hle: {word_le(n, a, b) == True{} : Bool},
  +hnc: {word_add_carry(n, b, b) == False{} : Bool}) ->
  {word_le(n, Word.shl(n, a), Word.shl(n, b)) == True{} : Bool}:
  Equal.trans(Bool,
    word_le(n, Word.shl(n, a), Word.shl(n, b)),
    word_le(n, Word.add(n, a, a), Word.add(n, b, b)),
    True{},
    Equal.trans(Bool,
      word_le(n, Word.shl(n, a), Word.shl(n, b)),
      word_le(n, Word.add(n, a, a), Word.shl(n, b)),
      word_le(n, Word.add(n, a, a), Word.add(n, b, b)),
      Equal.cong(Word(n), Bool, w => word_le(n, w, Word.shl(n, b)), Word.shl(n, a), Word.add(n, a, a), word_shl_eq_add_self(n, a)),
      Equal.cong(Word(n), Bool, w => word_le(n, Word.add(n, a, a), w), Word.shl(n, b), Word.add(n, b, b), word_shl_eq_add_self(n, b))),
    word_add_le_mono(n, a, b, a, b, hle, hle, hnc))

def bool_and_left(a: Bool, b: Bool, h: {a && b == True{} : Bool}) -> {a == True{} : Bool}:
  match a:
    case True{}: {==}
    case False{}: absurd_false_eq_true({False{} == True{} : Bool}, h)

def bool_and_right(a: Bool, b: Bool, h: {a && b == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case True{}: h
    case False{}: absurd_false_eq_true({b == True{} : Bool}, h)

def word_shl_safe_mono(k: Nat, +n: Nat, +a: Word(n), +b: Word(n),
  +hle: {word_le(n, a, b) == True{} : Bool},
  +hsafe: {word_shl_safe(k, n, b) == True{} : Bool}) ->
  {word_shl_safe(k, n, a) == True{} : Bool}:
  match k:
    case 0n: {==}
    case 1n++kp:
      +hbb = bool_not_true_is_false(word_add_carry(n, b, b),
        bool_and_left(Bool.not(word_add_carry(n, b, b)), word_shl_safe(kp, n, Word.shl(n, b)), hsafe))
      +hs_next = bool_and_right(Bool.not(word_add_carry(n, b, b)), word_shl_safe(kp, n, Word.shl(n, b)), hsafe)
      +haa = word_add_carry_mono(n, a, b, a, b, hle, hle, hbb)
      +hshl_le = word_shl_le_mono(n, a, b, hle, hbb)
      +ih = word_shl_safe_mono(kp, n, Word.shl(n, a), Word.shl(n, b), hshl_le, hs_next)
      Equal.trans(Bool,
        Bool.not(word_add_carry(n, a, a)) && word_shl_safe(kp, n, Word.shl(n, a)),
        Bool.not(False{}) && True{}, True{},
        Equal.trans(Bool,
          Bool.not(word_add_carry(n, a, a)) && word_shl_safe(kp, n, Word.shl(n, a)),
          Bool.not(False{}) && word_shl_safe(kp, n, Word.shl(n, a)),
          Bool.not(False{}) && True{},
          Equal.cong(Bool, Bool, c => Bool.not(c) && word_shl_safe(kp, n, Word.shl(n, a)), word_add_carry(n, a, a), False{}, haa),
          Equal.cong(Bool, Bool, c => Bool.not(False{}) && c, word_shl_safe(kp, n, Word.shl(n, a)), True{}, ih)),
        {==})

def word_mul_go_le_b.unpack(+kp: Nat, +n: Nat, +at: Word(kp), +b1: Word(n), +b2: Word(n),
  +hle_b: {word_le(n, b1, b2) == True{} : Bool},
  +ih: {word_le(n, Word.mul.go(n, kp, at, Word.shl(n, b1), Word.zero(n)), Word.mul.go(n, kp, at, Word.shl(n, b2), Word.zero(n))) == True{} : Bool},
  z2: MulZextResult<kp, n, 0n, at, Word.shl(n, b2)>,
  +hbb2: {word_add_carry(n, b2, b2) == False{} : Bool}) ->
  {word_le(n, Word.mul.go(n, 1n+kp, WCon{True{}, at}, b1, Word.zero(n)), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n))) == True{} : Bool}:
  match z2:
    case MulZextOk{+hnc_t, _, _}:
      +P1 = Word.mul.go(n, kp, at, Word.shl(n, b1), Word.zero(n))
      +P2 = Word.mul.go(n, kp, at, Word.shl(n, b2), Word.zero(n))
      +hb2_le_shl = Equal.trans(Bool, word_le(n, b2, Word.shl(n, b2)), word_le(n, b2, Word.add(n, b2, b2)), True{},
        Equal.cong(Word(n), Bool, w => word_le(n, b2, w), Word.shl(n, b2), Word.add(n, b2, b2), word_shl_eq_add_self(n, b2)),
        word_le_add_r(n, b2, b2, hbb2))
      +hnc_p2b2 = word_add_carry_mono_r(n, P2, b2, Word.shl(n, b2), hb2_le_shl, hnc_t)
      +hnc_b2p2 = Equal.trans(Bool, word_add_carry(n, b2, P2), word_add_carry(n, P2, b2), False{}, word_add_carry_comm(n, b2, P2), hnc_p2b2)
      +hq1 = word_mul_go_acc(kp, n, at, Word.shl(n, b1), Word.add(n, Word.zero(n), b1))
      +hq1b = Equal.trans(Word(n), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b1, Word.zero(n)),
        Word.add(n, Word.add(n, Word.zero(n), b1), P1), Word.add(n, b1, P1), hq1,
        Equal.cong(Word(n), Word(n), w => Word.add(n, w, P1), Word.add(n, Word.zero(n), b1), b1, word_add_zero_l(n, b1)))
      +hq2 = word_mul_go_acc(kp, n, at, Word.shl(n, b2), Word.add(n, Word.zero(n), b2))
      +hq2b = Equal.trans(Word(n), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n)),
        Word.add(n, Word.add(n, Word.zero(n), b2), P2), Word.add(n, b2, P2), hq2,
        Equal.cong(Word(n), Word(n), w => Word.add(n, w, P2), Word.add(n, Word.zero(n), b2), b2, word_add_zero_l(n, b2)))
      Equal.trans(Bool,
        word_le(n, Word.mul.go(n, 1n+kp, WCon{True{}, at}, b1, Word.zero(n)), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n))),
        word_le(n, Word.add(n, b1, P1), Word.add(n, b2, P2)), True{},
        Equal.trans(Bool,
          word_le(n, Word.mul.go(n, 1n+kp, WCon{True{}, at}, b1, Word.zero(n)), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n))),
          word_le(n, Word.add(n, b1, P1), Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n))),
          word_le(n, Word.add(n, b1, P1), Word.add(n, b2, P2)),
          Equal.cong(Word(n), Bool, w => word_le(n, w, Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n))),
            Word.mul.go(n, 1n+kp, WCon{True{}, at}, b1, Word.zero(n)), Word.add(n, b1, P1), hq1b),
          Equal.cong(Word(n), Bool, w => word_le(n, Word.add(n, b1, P1), w),
            Word.mul.go(n, 1n+kp, WCon{True{}, at}, b2, Word.zero(n)), Word.add(n, b2, P2), hq2b)),
        word_add_le_mono(n, b1, b2, P1, P2, hle_b, ih, hnc_b2p2))

def word_mul_go_le_b(k: Nat, +n: Nat, +a: Word(k), +b1: Word(n), +b2: Word(n),
  +hle: {word_le(n, b1, b2) == True{} : Bool},
  +hsafe: {word_shl_safe(k, n, b2) == True{} : Bool}) ->
  {word_le(n, Word.mul.go(n, k, a, b1, Word.zero(n)), Word.mul.go(n, k, a, b2, Word.zero(n))) == True{} : Bool}:
  match k:
    case 0n:
      match a:
        case WNil{}:
          Equal.cong(Cmp, Bool, cmp_is_le, Word.cmp(n, Word.zero(n), Word.zero(n)), EQ{}, word_cmp_refl(n, Word.zero(n)))
    case 1n++kp:
      match a:
        case WCon{False{}, at}:
          +hbb2 = bool_not_true_is_false(word_add_carry(n, b2, b2),
            bool_and_left(Bool.not(word_add_carry(n, b2, b2)), word_shl_safe(kp, n, Word.shl(n, b2)), hsafe))
          +hs_next = bool_and_right(Bool.not(word_add_carry(n, b2, b2)), word_shl_safe(kp, n, Word.shl(n, b2)), hsafe)
          +hshl_le = word_shl_le_mono(n, b1, b2, hle, hbb2)
          word_mul_go_le_b(kp, n, at, Word.shl(n, b1), Word.shl(n, b2), hshl_le, hs_next)
        case WCon{True{}, at}:
          +hbb2 = bool_not_true_is_false(word_add_carry(n, b2, b2),
            bool_and_left(Bool.not(word_add_carry(n, b2, b2)), word_shl_safe(kp, n, Word.shl(n, b2)), hsafe))
          +hs_next = bool_and_right(Bool.not(word_add_carry(n, b2, b2)), word_shl_safe(kp, n, Word.shl(n, b2)), hsafe)
          +hshl_le = word_shl_le_mono(n, b1, b2, hle, hbb2)
          +ih = word_mul_go_le_b(kp, n, at, Word.shl(n, b1), Word.shl(n, b2), hshl_le, hs_next)
          word_mul_go_le_b.unpack(kp, n, at, b1, b2, hle, ih, word_mul_go_zext_bound(kp, n, 0n, at, Word.shl(n, b2), hs_next), hbb2)

def u32_add_zero_r(+x: U32) -> {(x + 0 : U32) == x : U32}:
  match x:
    case U32{w}:
      Equal.cong(Word(32n), U32, r => U32{r}, Word.add(32n, w, Word.zero(32n)), w, word_add_zero_r(32n, w))

def u32_add_zero_l(+x: U32) -> {(0 + x : U32) == x : U32}:
  match x:
    case U32{w}:
      Equal.cong(Word(32n), U32, r => U32{r}, Word.add(32n, Word.zero(32n), w), w, word_add_zero_l(32n, w))

def u32_mul_comm(+x: U32, +y: U32) -> {(x * y : U32) == (y * x : U32) : U32}:
  match x y:
    case U32{wx} U32{wy}:
      Equal.cong(Word(32n), U32, r => U32{r}, Word.mul(32n, wx, wy), Word.mul(32n, wy, wx), word_mul_comm(32n, wx, wy))
