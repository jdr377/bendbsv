import Base
import ./cursor.bend as Cursor
import ./word_proofs.bend as WordProofs
import ./bytes.bend as Bytes
import ./validated.bend as Validated

# ==============================================================================
# Cursor proofs: quantified consumption and remainder laws (bsv-plan-proof-cursor)
#
# These are the quantified counterparts of cursor.bend's closed vectors.
# Quantification is over the LIST structure only (induction via the `h <> t`
# shrinking) or over the word structure of `Word(n)`; never over unary Nat
# magnitudes. All reads in this file use a literal count (0 or 1 byte), which
# is why each case closes by constructor analysis. `split_take` is called only
# through `U32` counts, never through unary magnitudes.
# ==============================================================================

# A zero-length read leaves the whole input as the suffix.
def suffix_zero_go(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (prefix, rest):
      rest

def suffix_zero(+xs: +List<U32>) -> +List<U32>:
  suffix_zero_go(Cursor.split_take(0, xs))

# A successful one-byte read leaves everything after the first byte.
def rest_of_first_go(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (prefix, rest):
      rest

def rest_of_first(+xs: +List<U32>) -> +List<U32>:
  rest_of_first_go(Cursor.split_take(1, xs))

# The consumed prefix concatenated with the remaining suffix is the input.
def take_prefix_append_go(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (prefix, rest):
      List.append(&2, U32, prefix, rest)

def take_prefix_append(+xs: +List<U32>) -> +List<U32>:
  take_prefix_append_go(Cursor.split_take(1, xs))

# Two sequential one-byte reads consume the concatenation of their prefixes.
def read_seq1_mid(pair: (+List<U32> & +List<U32>), +p1: +List<U32>) -> +List<U32>:
  match pair:
    case (p2, rest2):
      List.append(&2, U32, List.append(&2, U32, p1, p2), rest2)

def read_seq1_p2(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (p1, rest1):
      read_seq1_mid(Cursor.split_take(1, rest1), p1)

def read_seq1(+xs: +List<U32>) -> +List<U32>:
  read_seq1_p2(Cursor.split_take(1, xs))

# Projectors for split_go results.
def split_prefix(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (prefix, rest):
      prefix

def split_rest(pair: (+List<U32> & +List<U32>)) -> +List<U32>:
  match pair:
    case (prefix, rest):
      rest

# Join worker: the consumed prefix concatenated with the remaining suffix is
# the input. A successful split_go satisfies this invariant for arbitrary
# accepted counts and byte lists; split_take / read_exact inherit it.
def exact_preserve(res: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +fallback: +List<U32>) -> +List<U32>:
  match res:
    case Done{ce}:
      match ce:
        case Cursor.CursorExact{+prefix, +rest}:
          match rest:
            case Cursor.Cursor{+rbs}:
              List.append(&2, U32, prefix, rbs)
    case Fail{error}:
      fallback

# Connect the public reader's lazy branch to the existing proof dispatcher.
def exact_limit_dispatch(+too_big: Bool, +n: U32, +xs: +List<U32>) ->
  {Cursor.read_exact_limit_go(too_big, n, Cursor.Cursor{xs}) ==
   Cursor.read_exact_checked_worker(too_big, Cursor.fits(xs, n), xs, n) :
   Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>}:
  match too_big:
    case True{}:
      {==}
    case False{}:
      {==}

def exact_emit_preserves_checked(ok: Bool, +prefix: +List<U32>, +rest: +List<U32>, +xs: +List<U32>,
  joins: {List.append(&2, U32, prefix, rest) == xs : +List<U32>}) ->
  {exact_preserve(Cursor.read_exact_emit_checked(ok, prefix, rest), xs) == xs : +List<U32>}:
  match ok:
    case True{}:
      joins
    case False{}:
      {==}

def exact_emit_preserves(pair: (+List<U32> & +List<U32>), +xs: +List<U32>,
  joins: {List.append(&2, U32, split_prefix(pair), split_rest(pair)) == xs : +List<U32>}) ->
  {exact_preserve(Cursor.read_exact_emit(pair), xs) == xs : +List<U32>}:
  match pair:
    case (+prefix, rest):
      exact_emit_preserves_checked(Validated.bytes_ok(prefix), prefix, rest, xs, joins)

def exact_dispatch_preserves(+too_big: Bool, +fits: Bool, +n: U32, +xs: +List<U32>,
  joins: {List.append(&2, U32, split_prefix(Cursor.split_take(n, xs)), split_rest(Cursor.split_take(n, xs))) == xs : +List<U32>}) ->
  {exact_preserve(Cursor.read_exact_checked_worker(too_big, fits, xs, n), xs) == xs : +List<U32>}:
  match too_big fits:
    case True{} _:
      {==}
    case False{} False{}:
      {==}
    case False{} True{}:
      exact_emit_preserves(Cursor.split_take(n, xs), xs, joins)

# Nested sequential read_exact composition worker: reads n1 from
# (bytes) starting after the resource check, then n2 from the remainder.
def seq_reads_second(+r1: +List<U32>, +l2: U32, +n2: U32) -> Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>:
  Cursor.read_exact(l2, n2, Cursor.Cursor{r1})

def seq_reads_join_second(second: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +p1: +List<U32>, +bytes: +List<U32>) -> +List<U32>:
  match second:
    case Done{ce2}:
      match ce2:
        case Cursor.CursorExact{+p2, +rest2}:
          match rest2:
            case Cursor.Cursor{+r2}:
              List.append(&2, U32, List.append(&2, U32, p1, p2), r2)
    case Fail{e2}:
      bytes

def seq_reads_join_first(first: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +bytes: +List<U32>, +l2: U32, +n2: U32) -> +List<U32>:
  match first:
    case Done{ce1}:
      match ce1:
        case Cursor.CursorExact{+p1, +rest1}:
          match rest1:
            case Cursor.Cursor{+r1}:
              seq_reads_join_second(seq_reads_second(r1, l2, n2), p1, bytes)
    case Fail{e1}:
      bytes

def seq_reads_preserve(+bytes: +List<U32>, +l1: U32, +n1: U32, +l2: U32, +n2: U32) -> +List<U32>:
  seq_reads_join_first(Cursor.read_exact(l1, n1, Cursor.Cursor{bytes}), bytes, l2, n2)

# General quantified consumption laws over arbitrary accepted counts and byte
# lists (bsv-plan-proof-cursor, reopened). These folds re-express the exact
# consumption discipline of split_go / read_exact with their own arms: same
# matches, same decrement via U32.is_eq, same reverse-accumulated prefix.

# Shadow of the public read_exact arms over the checked worker, restricted to
# the consumed bytes: identical gate order (limit first, availability second),
# identical success path (split_take + reverse-accumulated prefix joined onto
# the remainder). Failure branches produce the full input (fallback); no
# successful-read witness is manufactured.
def read_exact_reconstruct(+too_big: Bool, +ok: Bool, +bytes: +List<U32>, +n: U32) -> +List<U32>:
  match too_big:
    case True{}:
      bytes
    case False{}:
      match ok:
        case False{}:
          bytes
        case True{}:
          List.append(&2, U32, split_prefix(Cursor.split_take(n, bytes)), split_rest(Cursor.split_take(n, bytes)))

# Two sequential public-shaped reads over the same input: read 1 consumes n1
# bytes under gates (too_big1, ok1); read 2 consumes the next n2 bytes under
# gates (too_big2, ok2). The accepted-consumption witness over the whole pair.
def read_exact_seq_go(+too_big1: Bool, +ok1: Bool, +too_big2: Bool, +ok2: Bool, +bytes: +List<U32>, +n1: U32, +n2: U32) -> +List<U32>:
  match too_big1:
    case True{}:
      bytes
    case False{}:
      match ok1:
        case False{}:
          bytes
        case True{}:
          match too_big2:
            case True{}:
              List.append(&2, U32, split_prefix(Cursor.split_take(n1, bytes)), split_rest(Cursor.split_take(n1, bytes)))
            case False{}:
              match ok2:
                case False{}:
                  List.append(&2, U32, split_prefix(Cursor.split_take(n1, bytes)), split_rest(Cursor.split_take(n1, bytes)))
                case True{}:
                  List.append(&2, U32,
                    List.append(&2, U32, split_prefix(Cursor.split_take(n1, bytes)), split_prefix(Cursor.split_take(n2, split_rest(Cursor.split_take(n1, bytes))))),
                    split_rest(Cursor.split_take(n2, split_rest(Cursor.split_take(n1, bytes)))))

# Limit-branch refusal predicate: True exactly when the public checked worker
# refuses with ResourceLimit (declared more than the caller allows).
def limit_refuses_go(res: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Bool:
  match res:
    case Fail{Cursor.ResourceLimit{}}:
      True{}
    case _:
      False{}

def read_exact_limit_refuses(+ok: Bool, +bytes: +List<U32>, +n: U32) -> Bool:
  limit_refuses_go(Cursor.read_exact_checked_worker(True{}, ok, bytes, n))

# Availability-branch refusal predicate: True exactly when the public checked
# worker refuses with UnexpectedEof (declared length not available).
def eof_refuses_go(res: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Bool:
  match res:
    case Fail{Cursor.UnexpectedEof{}}:
      True{}
    case _:
      False{}

def read_exact_eof_refuses(+bytes: +List<U32>, +n: U32) -> Bool:
  eof_refuses_go(Cursor.read_exact_checked_worker(False{}, False{}, bytes, n))


# The accumulated-prefix witness: returns True{} when the fold driving
# split_take's take_go finishes without extra bytes in the accumulator.
def take_witness(xs: +List<U32>, +rev: +List<U32>, is_done: Bool, +n: U32) -> Bool:
  match xs:
    case Nil{}:
      WordProofs.bytes_eq(List.append(&2, U32, Bytes.reverse(rev), Nil{}), List.append(&2, U32, Bytes.reverse(rev), Nil{}))
    case h <> t:
      match is_done:
        case True{}:
          +ht : +List<U32> = h <> t
          WordProofs.bytes_eq(List.append(&2, U32, Bytes.reverse(rev), ht), List.append(&2, U32, Bytes.reverse(rev), ht))
        case False{}:
          +n1 = (n - 1 : U32)
          +eq1 = U32.is_eq(n1, 0)
          take_witness(t, List.append(&2, U32, [h], rev), eq1, n1)

# Two sequential reads composed in order: read 1 consumes n1 bytes, then
# read 2 consumes the next n2 bytes.
def seq_reads_go(xs: +List<U32>, is_done1: Bool, is_done2: Bool, +n1: U32, +n2: U32) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      match is_done1:
        case False{}:
          +n1a = (n1 - 1 : U32)
          +eq1a = U32.is_eq(n1a, 0)
          seq_reads_go(t, eq1a, is_done2, n1a, n2)
        case True{}:
          match is_done2:
            case False{}:
              +n2a = (n2 - 1 : U32)
              +eq2a = U32.is_eq(n2a, 0)
              seq_reads_go(t, is_done1, eq2a, n1, n2a)
            case True{}:
              True{}
