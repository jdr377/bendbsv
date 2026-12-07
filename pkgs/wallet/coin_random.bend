# ==============================================================================
# BRC-221 §§4.3–4.4 pseudo-random source (stream part only)
# bsv-plan-coin-stream
#
# WHAT THIS MODULE IS
#   The seeded byte stream and the fixed-width unsigned-modulo draw of
#   BRC-221 §4.3, seeded per §4.4 from the canonical candidate sequence.
#   Reads join seamlessly across HMAC-SHA256 block boundaries; unused block
#   bytes are kept for the next read; the little-endian block counter is
#   checked (typed error on 2^64 wrap).
#
# WHAT THIS MODULE IS NOT
#   No coin search (§4.5), no tie-break (§4.6), no change construction, no
#   objective ranking. Those stay downstream (bsv-plan-coin-search). The
#   wallet secret is an explicit input; the stream keys only from it via
#   the seed key.
#
# Index domain: a, b are U32, b > a; span = b - a in [1, 2^32).
# ==============================================================================

import Base
import ../crypto/hmac.bend as Hmac
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ./coin_select_v1.bend as CSv1

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def list_len_nat(+xs: +List<U32>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case +_ <> t:
      Nat.add(1n, list_len_nat(t))

# --------------------------------------------------------------------------
# BRC-221 DST domain separators (ASCII bytes)
# --------------------------------------------------------------------------

def dst_seed() -> +List<U32>:
  [98, 115, 118, 47, 99, 111, 105, 110, 45, 115, 101, 108, 101, 99, 116, 105, 111, 110, 47, 118, 49, 47, 115, 101, 101, 100]

def dst_stream() -> +List<U32>:
  [98, 115, 118, 47, 99, 111, 105, 110, 45, 115, 101, 108, 101, 99, 116, 105, 111, 110, 47, 118, 49, 47, 115, 116, 114, 101, 97, 109]

# --------------------------------------------------------------------------
# Fixed-width unsigned-modulo draw (§4.3):
#   width = least w with 256^w >= span; span in [1, 2^32)
# --------------------------------------------------------------------------

def le16777216_pick(b: Bool) -> U32:
  match b:
    case True{}:
      3
    case False{}:
      4

def le65536_pick(b: Bool, +span: U32) -> U32:
  match b:
    case True{}:
      2
    case False{}:
      le16777216_pick(U32.is_le(span, 16777216))

def le256_pick(b: Bool, +span: U32) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      le65536_pick(U32.is_le(span, 65536), span)

def le1_pick(b: Bool, +span: U32) -> U32:
  match b:
    case True{}:
      0
    case False{}:
      le256_pick(U32.is_le(span, 256), span)

def span_width_le16777216(+span: U32) -> U32:
  le16777216_pick(U32.is_le(span, 16777216))

def span_width_le65536(+span: U32) -> U32:
  le65536_pick(U32.is_le(span, 65536), span)

def span_width_le256(+span: U32) -> U32:
  le256_pick(U32.is_le(span, 256), span)

def span_width(+span: U32) -> U32:
  le1_pick(U32.is_le(span, 1), span)

# --------------------------------------------------------------------------
# Big-endian accumulation (width <= 4 bytes; acc never exceeds 2^32-1)
# --------------------------------------------------------------------------

def be_value_go(+xs: +List<U32>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      be_value_go(t, U32.add(U32.mul(acc, 256), h))

def be_value(+xs: +List<U32>) -> U32:
  be_value_go(xs, 0)

# --------------------------------------------------------------------------
# Checked U64 add helper (2^64-block counter wraps here)
# --------------------------------------------------------------------------

def maybe_of_add(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{v}:
      Some{v}
    case Fail{_}:
      None{}

def u64_add_succeeds(+a: U64.U64, +b: U64.U64) -> Maybe<&2, U64.U64>:
  maybe_of_add(U64.add(a, b))

# --------------------------------------------------------------------------
# Seed types and construction (§4.4)
# --------------------------------------------------------------------------

type StreamError is Data:
  EmptySecret{}
  InvalidSecret{}
  InvalidCandidateTxid{}
  CounterWrapped{}
  BadInterval{}
  # The request exceeded the pinned read profile (0..32 bytes). Returned
  # before any block generation and before any unary Nat conversion.
  ReadTooLarge{}

type Stream is Data:
  Stream{k: +List<U32>, counter: U64.U64, block: +List<U32>, position: U64.U64}

type StreamRead is Data:
  StreamRead{bytes: +List<U32>, stream: Stream}

type StreamDrawn is Data:
  StreamDrawn{value: U32, stream: Stream}

def append_serialisations(+sorted: +List<CSv1.Candidate>) -> +List<U32>:
  match sorted:
    case Nil{}:
      Nil{}
    case +h <> t:
      List.append(&2, U32, CSv1.candidate_ser(h), append_serialisations(t))

def canonical_serialisations(+cands: +List<CSv1.Candidate>) -> +List<U32>:
  append_serialisations(List.sort(CSv1.Candidate, CSv1.le_candidate, cands))

def le64(+v: U64.U64) -> +List<U32>:
  U64.to_le_bytes(v)

def block_msg(+counter: U64.U64) -> +List<U32>:
  List.append(&2, U32, dst_stream(), le64(counter))

def gen_block(+k: +List<U32>, +counter: U64.U64) -> +List<U32>:
  Hmac.hmac_sha256(k, block_msg(counter))

def seed_key.checked(secret_ok: Bool, +secret: +List<U32>, +cands: +List<CSv1.Candidate>, txids_ok: Bool) -> Result<&2, &2, StreamError, +List<U32>>:
  match secret_ok:
    case False{}:
      Fail{InvalidSecret{}}
    case True{}:
      match txids_ok:
        case False{}:
          Fail{InvalidCandidateTxid{}}
        case True{}:
          Done{Hmac.hmac_sha256(secret, List.append(&2, U32, dst_seed(), canonical_serialisations(cands)))}

# The caller derives and retains a dedicated high-entropy wallet secret.
def seed_key(+secret: +List<U32>, +cands: +List<CSv1.Candidate>) -> Result<&2, &2, StreamError, +List<U32>>:
  match secret:
    case Nil{}:
      Fail{EmptySecret{}}
    case _:
      seed_key.checked(CSv1.at_least_n(32n, secret) && Validated.bytes_ok(secret), secret, cands, CSv1.all_txids_32(cands) && CSv1.all_txid_bytes(cands))

def error_str(e: StreamError) -> String:
  match e:
    case EmptySecret{}:
      "empty-secret"
    case InvalidSecret{}:
      "invalid-secret"
    case InvalidCandidateTxid{}:
      "invalid-candidate-txid"
    case CounterWrapped{}:
      "counter-wrapped"
    case BadInterval{}:
      "bad-interval"
    case ReadTooLarge{}:
      "read-too-large"

def result_str(r: Result<&2, &2, StreamError, +List<U32>>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def seed_key_str(+secret: +List<U32>, +cands: +List<CSv1.Candidate>) -> String:
  result_str(seed_key(secret, cands))

def new_stream(+k: +List<U32>) -> Stream:
  Stream{k, U64.U64{0, 0}, Nil{}, U64.U64{0, 0}}

def stream_from_seed_handle(+r: Result<&2, &2, StreamError, +List<U32>>) -> Result<&2, &2, StreamError, Stream>:
  match r:
    case Done{k}:
      Done{new_stream(k)}
    case Fail{e}:
      Fail{e}

def stream_from_seed(+secret: +List<U32>, +cands: +List<CSv1.Candidate>) -> Result<&2, &2, StreamError, Stream>:
  stream_from_seed_handle(seed_key(secret, cands))

# --------------------------------------------------------------------------
# Load next HMAC block; stream_read accepts reads totalling at most 4 bytes
# in this bead (all draws are <=4 bytes). A general multi-preload loop is not
# representable under this Bend's self-recursion restriction; the ledger
# records the scope limit.
# --------------------------------------------------------------------------

def ensure_le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          ensure_le_nat(p, q)

def ensure_loaded_merged(+s: Stream, next: U64.U64, +want: Nat) -> Result<&2, &2, StreamError, Stream>:
  match s:
    case Stream{k, counter, block, position}:
      Done{Stream{k, next, List.append(&2, U32, block, gen_block(k, counter)), position}}

def ensure_loaded_wrap(+w: Maybe<&2, U64.U64>, +s: Stream, +want: Nat) -> Result<&2, &2, StreamError, Stream>:
  match w:
    case None{}:
      Fail{CounterWrapped{}}
    case Some{next}:
      ensure_loaded_merged(s, next, want)

def gate_pass(b: Bool, +k: +List<U32>, +counter: U64.U64, +block: +List<U32>, +position: U64.U64, +want: Nat) -> Result<&2, &2, StreamError, Stream>:
  match b:
    case True{}:
      Done{Stream{k, counter, block, position}}
    case False{}:
      ensure_loaded_wrap(u64_add_succeeds(counter, U64.U64{1, 0}), Stream{k, counter, block, position}, want)

def ensure_loaded_split(+s: Stream, b: Bool, +want: Nat) -> Result<&2, &2, StreamError, Stream>:
  match s:
    case Stream{k, counter, block, position}:
      gate_pass(b, k, counter, block, position, want)

def ensure_loaded(+s: Stream, +want: Nat) -> Result<&2, &2, StreamError, Stream>:
  match s:
    case Stream{k, counter, block, position}:
      ensure_loaded_split(Stream{k, counter, block, position}, ensure_le_nat(want, list_len_nat(block)), want)

# --------------------------------------------------------------------------
# Stream reads (§4.3)
# --------------------------------------------------------------------------

def list_len_u32_go(+xs: +List<U32>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      list_len_u32_go(t, U32.add(acc, 1))
def list_len_u32(+xs: +List<U32>) -> U32:
  list_len_u32_go(xs, 0)
def take_list.go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match n:
        case 0n:
          acc
        case 1n+p:
          take_list.go(t, p, Con{h, acc})
def rev_u32.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_u32.go(t, Con{h, acc})
def rev_u32(+xs: +List<U32>) -> +List<U32>:
  rev_u32.go(xs, Nil{})
def take_list(+xs: +List<U32>, n: Nat) -> +List<U32>:
  rev_u32(take_list.go(xs, n, Nil{}))
def drop_list.go(+xs: +List<U32>, n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +_ <> t:
      match n:
        case 0n:
          xs
        case 1n+p:
          drop_list.go(t, p)
def drop_list(+xs: +List<U32>, n: Nat) -> +List<U32>:
  drop_list.go(xs, n)
def position_u32_u64(+n: U32) -> U64.U64:
  U64.U64{n, 0}

def stream_read_pos(+r: Maybe<&2, U64.U64>, +s: Stream, +out: +List<U32>, +rest: +List<U32>) -> Result<&2, &2, StreamError, StreamRead>:
  match r:
    case None{}:
      Fail{CounterWrapped{}}
    case Some{pos}:
      match s:
        case Stream{k, counter, block, _}:
          Done{StreamRead{out, Stream{k, counter, rest, pos}}}

def stream_read_take(+s: Stream, +out: +List<U32>, +rest: +List<U32>) -> Result<&2, &2, StreamError, StreamRead>:
  match s:
    case Stream{k, counter, block, position}:
      +inc = position_u32_u64(list_len_u32(out))
      stream_read_pos(u64_add_succeeds(position, inc), Stream{k, counter, block, position}, out, rest)

def stream_read_go(+r: Result<&2, &2, StreamError, Stream>, +n: U32) -> Result<&2, &2, StreamError, StreamRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{s}:
      match s:
        case Stream{k, counter, block, position}:
          stream_read_take(Stream{k, counter, block, position}, take_list(block, U32.to_nat(n)), drop_list(block, U32.to_nat(n)))

def stream_read_too_large(+n: U32) -> Bool:
  U32.is_gt(n, 32)

def stream_read_check(too_large: Bool, +s: Stream, +n: U32) -> Result<&2, &2, StreamError, StreamRead>:
  match too_large:
    case True{}:
      Fail{ReadTooLarge{}}
    case False{}:
      stream_read_go(ensure_loaded(s, U32.to_nat(n)), n)

# The request (U32) is checked against the pinned read profile BEFORE any
# block generation and before any unary Nat conversion. Reads of at most 32
# bytes keep the existing block-reuse and position semantics.
def stream_read(+s: Stream, +n: U32) -> Result<&2, &2, StreamError, StreamRead>:
  stream_read_check(stream_read_too_large(n), s, n)

def read_many.prepend(+bytes: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match bytes:
    case Nil{}:
      acc
    case Con{h, t}:
      read_many.prepend(t, Con{h, acc})

def read_many.add(acc: +List<U32>, r: Result<&2, &2, StreamError, StreamRead>) -> Result<&2, &2, StreamError, StreamRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{StreamRead{bytes, s}}:
      Done{StreamRead{read_many.prepend(bytes, acc), s}}

def read_many.step(r: Result<&2, &2, StreamError, StreamRead>, n: U32) -> Result<&2, &2, StreamError, StreamRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{StreamRead{acc, s}}:
      read_many.add(acc, stream_read_check(False{}, s, n))

def read_many.finish(r: Result<&2, &2, StreamError, StreamRead>) -> Result<&2, &2, StreamError, StreamRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{StreamRead{rev, s}}:
      Done{StreamRead{rev_u32(rev), s}}

def read_many.go(n: Nat, r: Result<&2, &2, StreamError, StreamRead>) -> Result<&2, &2, StreamError, StreamRead>:
  match n:
    case 0n:
      read_many.finish(r)
    case 32n+rest:
      read_many.go(rest, read_many.step(r, 32))
    case _:
      read_many.finish(read_many.step(r, U32.from_nat(n)))

def stream_read_bounded.check(ok: Bool, s: Stream, n: Nat) -> Result<&2, &2, StreamError, StreamRead>:
  match ok:
    case False{}:
      Fail{ReadTooLarge{}}
    case True{}:
      read_many.go(n, Done{StreamRead{Nil{}, s}})

# Check the caller's budget before generating any blocks.
def stream_read_bounded(s: Stream, +n: Nat, cap: Nat) -> Result<&2, &2, StreamError, StreamRead>:
  stream_read_bounded.check(Nat.is_le(n, cap), s, n)

def copy_nat(a: Nat) -> Nat:
  match a:
    case 0n:
      0n
    case 1n+p:
      Nat.add(1n, copy_nat(p))

# --------------------------------------------------------------------------
# u32_mod: d mod span via 32-bit shift-subtract over U64 limbs.
#   rem < span <= 2^32; rem*2+bit < 2^33 safe in U64.
#   u64_sub_wait keeps the subtraction result (<= span) or the original (>)
#   without matching on a local scrutinee.
# --------------------------------------------------------------------------

def u64_add_wait(+r: Result<&2, &2, U64.AmountError, U64.U64>, rem: U64.U64) -> U64.U64:
  match r:
    case Done{v}:
      v
    case Fail{_}:
      rem

def u64_add(+rem: U64.U64, oth: U64.U64) -> U64.U64:
  u64_add_wait(U64.add(rem, oth), rem)

def u64_sub_wait(+r: Result<&2, &2, U64.AmountError, U64.U64>, +rem: U64.U64) -> U64.U64:
  match r:
    case Done{v}:
      v
    case Fail{_}:
      rem

def u64_of_bit(b: U32) -> U64.U64:
  U64.U64{U32.and(b, 1), 0}

def u32_mod_tail.go(+remaining: Nat, +rem: U64.U64, +span64: U64.U64, +d: U32) -> U32:
  match remaining:
    case 0n:
      match rem:
        case U64.U64{lo, _}:
          lo
    case 1n+p:
      +b64 = u64_of_bit(U32.and(U32.shrn(d, copy_nat(p)), 1))
      +rem2 = u64_add(u64_add(rem, rem), b64)
      u32_mod_tail.go(p, u64_sub_wait(U64.sub(rem2, span64), rem2), span64, d)

def u32_mod(+d: U32, +span: U32) -> U32:
  u32_mod_tail.go(32n, U64.U64{0, 0}, U64.U64{span, 0}, d)

# --------------------------------------------------------------------------
# Draw (§4.3): width = least w with 256^w >= span;
#   d = BE uint(next width bytes); return a + (d mod span). a >= b -> BadInterval{}
# --------------------------------------------------------------------------

def span_u32(+a: U32, +b: U32) -> U32:
  U32.sub(b, a)

def read_draw(+r: Result<&2, &2, StreamError, StreamRead>, a: U32, +span: U32) -> Result<&2, &2, StreamError, StreamDrawn>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{pair}:
      match pair:
        case StreamRead{bytes, next}:
          Done{StreamDrawn{U32.add(a, u32_mod(be_value(bytes), span)), next}}

def draw_go(+s: Stream, +a: U32, +span: U32) -> Result<&2, &2, StreamError, StreamDrawn>:
  read_draw(stream_read_bounded(s, U32.to_nat(span_width(span)), 4n), a, span)

def draw_gate(ok: Bool, +s: Stream, +a: U32, +b: U32) -> Result<&2, &2, StreamError, StreamDrawn>:
  match ok:
    case False{}:
      Fail{BadInterval{}}
    case True{}:
      draw_go(s, a, span_u32(a, b))

def draw(+s: Stream, +a: U32, +b: U32) -> Result<&2, &2, StreamError, StreamDrawn>:
  draw_gate(U32.is_lt(a, b), s, a, b)


# ==============================================================================
# BRC-221 section 4.5 search over canonical groups, section 7 objective
# (group count, then total value, lower is better) and section 4.6 keyed
# tie-break -- bsv-plan-coin-search
#
# Placement note: this section lives in coin_random.bend, not
# coin_select_v1.bend, because Bend 2.0.40 rejects the import cycle
# (coin_random already imports coin_select_v1 for the canonical-serialisation
# seed input). coin_select_v1.bend is byte-identical to its Batch XI state.
#
# The search reads only the canonical arrangement (section 4.2), the group
# values and the seeded stream (section 4.3). The list shuffled by an attempt
# is the canonically ordered GROUP list; shuffling it directly is equivalent
# to shuffling the index list [0..m-1], because the stream draws depend only
# on the list length and the group list is the canonical arrangement. One
# list P is carried across attempts, shuffled in place by the pinned
# downward Fisher-Yates walk (for i from m-1 down to 1: j = randint(0, i+1),
# swap x[i] and x[j]; section 4.3), then walked from the front accumulating
# group values; the first sufficient prefix is recorded. Groups are rebuilt
# once per walk, so no traversal work is hidden in an acc; the carried list
# threads to the next attempt exactly as the construction pins.
# strip_unneeded sorts by (value, group sort key) ascending (value order,
# canonical group order for equal values) and keeps the minimal value-cover
# suffix. The objective is the pair (group count, total value), lower is
# better. Ties are broken by the least HMAC-SHA256(K, DST_tiebreak ||
# ascending concatenation of the subset group sort keys), compared as
# unsigned big-endian bytes (section 4.6, R10). Candidate subsets are
# iterated in ascending subset-key order (R9). The returned total covers
# the target, which is inclusive of the fee. The attempt budget is part of
# the deterministic input policy: choose_with_budget(w, xs, target, cap)
# attempts min(cap, max(0, min(100, (m-1)*10 + 1))) shuffles; choose uses
# cap = 100. Whole groups are always selected; an aggregate that cannot
# cover the target reports InsufficientFunds, a zero target returns the
# empty selection, and a budget exhausted without a sufficient
# recorded subset reports SearchLimit - a resource boundary, never a funds
# statement.
# ==============================================================================

def dst_tiebreak() -> +List<U32>:
  [98, 115, 118, 47, 99, 111, 105, 110, 45, 115, 101, 108, 101, 99, 116, 105, 111, 110, 47, 118, 49, 47, 116, 105, 101, 98, 114, 101, 97, 107]

type SelectionError is Data:
  MalformedCandidates{reason: CSv1.CandidateError}
  MalformedSecret{}
  InsufficientFunds{}
  # The attempt budget ran without recording a single sufficient subset;
  # a deterministic resource boundary, never a funds statement.
  SearchLimit{}
  # The HMAC block counter wrapped during a stream draw inside the search,
  # or a prefix sum overflowed. Unreachable in the section 4.5 profile;
  # kept honest rather than silent.
  InternalError{}

type Selection is Data:
  Selection{groups: +List<CSv1.CandidateGroup>, total_satoshis: U64.U64}

def selected_members(+groups: +List<CSv1.CandidateGroup>) -> +List<CSv1.Candidate>:
  match groups:
    case Nil{}:
      Nil{}
    case Con{CSv1.Group{_, members, _, _}, rest}:
      List.append(&2, CSv1.Candidate, members, selected_members(rest))

def selected_candidates_canonical(selection: Selection) -> +List<CSv1.Candidate>:
  match selection:
    case Selection{groups, _}:
      List.sort(CSv1.Candidate, CSv1.le_candidate, selected_members(groups))

type GroupSubset is Data:
  GroupSubset{groups: +List<CSv1.CandidateGroup>, total: U64.U64, count: Nat}

# --- small compare helpers ---

def sel_u64_zero() -> U64.U64:
  U64.U64{0, 0}

def sel_u64_ge_go(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

def sel_u64_ge_bool(+a: U64.U64, +b: U64.U64) -> Bool:
  sel_u64_ge_go(U64.cmp_u64(a, b))

def u64_add_zero_go(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> U64.U64:
  match r:
    case Done{v}:
      v
    case Fail{_}:
      # Unreachable: the canonical total is checked at the candidate
      # boundary, so no prefix sum can overflow.
      U64.U64{0, 0}

def u64_add_or_zero(+a: U64.U64, +b: U64.U64) -> U64.U64:
  u64_add_zero_go(U64.add(a, b))

def u64_ge_go(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

def u64_ge(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_ge_go(U64.cmp_u64(a, b))

def u64_eq_go(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq_go(U64.cmp_u64(a, b))

def u64_add_or_none(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{v}:
      Some{v}
    case Fail{_}:
      None{}

def group_value(g: CSv1.CandidateGroup) -> U64.U64:
  match g:
    case CSv1.Group{_, _, _, total_satoshis}:
      total_satoshis

def group_key(g: CSv1.CandidateGroup) -> +List<U32>:
  CSv1.group_sort_key(g)

def cmp_lt_go(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def cmp_lt(c: Cmp) -> Bool:
  cmp_lt_go(c)

def cmp_eq_go(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def cmp_eq(c: Cmp) -> Bool:
  cmp_eq_go(c)


def sel_error_str(e: SelectionError) -> String:
  match e:
    case MalformedCandidates{reason}:
      CSv1.error_str(reason)
    case MalformedSecret{}:
      "empty-secret"
    case InsufficientFunds{}:
      "insufficient-funds"
    case SearchLimit{}:
      "search-limit"
    case InternalError{}:
      "internal-error"

# --- canonical subset keys ---

def key_of_go(+xs: +List<+List<U32>>, acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      key_of_go(t, List.append(&2, U32, acc, h))

def keys_of_go(+gs: +List<CSv1.CandidateGroup>, acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match gs:
    case Nil{}:
      acc
    case +h <> t:
      keys_of_go(t, Con{group_key(h), acc})

def le_key(x: +List<U32>, y: +List<U32>) -> Bool:
  CSv1.cmp_is_le(CSv1.bytes_cmp(x, y))

# The canonical subset serialisation: the ascending concatenation of its
# groups' sort keys. A function of the contents alone.
def subset_key(+gs: +List<CSv1.CandidateGroup>) -> +List<U32>:
  key_of_go(List.sort(+List<U32>, le_key, keys_of_go(gs, Nil{})), Nil{})

# Sort by (value ascending, group sort key ascending) for strip_unneeded.
def le_by_value_pair(c: Cmp, +gk: +List<U32>, +hk: +List<U32>) -> Bool:
  match c:
    case LT{}:
      True{}
    case GT{}:
      False{}
    case EQ{}:
      CSv1.cmp_is_le(CSv1.bytes_cmp(gk, hk))

def le_by_value(g: CSv1.CandidateGroup, h: CSv1.CandidateGroup) -> Bool:
  match g:
    case CSv1.Group{_, _, gk, gv}:
      match h:
        case CSv1.Group{_, _, hk, hv}:
          le_by_value_pair(U64.cmp_u64(gv, hv), gk, hk)

def copy_bytes(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      Con{h, copy_bytes(t)}

def copy_u64(+v: U64.U64) -> U64.U64:
  match v:
    case U64.U64{lo, hi}:
      U64.U64{U32.add(lo, 0), U32.add(hi, 0)}

# --- walk for the first sufficient prefix ---

type WalkResult is Data:
  WalkFound{prefix: +List<CSv1.CandidateGroup>, total: U64.U64, count: Nat, rest: +List<CSv1.CandidateGroup>}
  WalkDry{}

# The walk follows the order an attempt produced; it stops at the first
# prefix whose accumulated value covers the target. Reusing a built list is
# impossible, so prefix groups are rebuilt once for the result.
def walk_go(+remaining: +List<CSv1.CandidateGroup>, +acc: +List<CSv1.CandidateGroup>, +total: U64.U64, count: Nat, +target: U64.U64, ge: Bool) -> WalkResult:
  match remaining:
    case Nil{}:
      match ge:
        case True{}:
          WalkFound{CSv1.rev_groups(acc), total, count, Nil{}}
        case False{}:
          WalkDry{}
    case +h <> t:
      match h:
        case CSv1.Group{gk, members, sk, tot}:
          match ge:
            case True{}:
              # The prefix was crossed in an earlier iteration; the untouched
              # suffix (with h) is returned. Group is rebuilt so the binder
              # shuffle is machine-checkable.
              WalkFound{CSv1.rev_groups(acc), total, count, Con{CSv1.Group{gk, members, sk, tot}, t}}
            case False{}:
              +saved: U64.U64 = copy_u64(tot)
              +new_total: U64.U64 = u64_add_or_zero(total, saved)
              +new_ge: Bool = sel_u64_ge_bool(new_total, target)
              walk_go(t, Con{CSv1.Group{gk, members, sk, tot}, acc}, new_total, Nat.add(count, 1n), target, new_ge)

# --- insert the group at position k of the list ---

def insert_at(+xs: +List<CSv1.CandidateGroup>, k: Nat, +g: CSv1.CandidateGroup) -> +List<CSv1.CandidateGroup>:
  match xs:
    case Nil{}:
      Con{g, Nil{}}
    case +h <> t:
      match k:
        case 0n:
          Con{g, Con{h, t}}
        case 1n+p:
          Con{h, insert_at(t, p, g)}

# --- remove the group at position i (used by swap) ---

type PickedRest is Data:
  PickedRest{picked: CSv1.CandidateGroup, rest: +List<CSv1.CandidateGroup>}

def remove_at_step(+r: Maybe<&2, PickedRest>, +h: CSv1.CandidateGroup) -> Maybe<&2, PickedRest>:
  match r:
    case None{}:
      None{}
    case Some{PickedRest{picked, rest}}:
      Some{PickedRest{picked, Con{h, rest}}}

def remove_at(+xs: +List<CSv1.CandidateGroup>, +i: Nat) -> Maybe<&2, PickedRest>:
  match xs:
    case Nil{}:
      None{}
    case +h <> t:
      match i:
        case 0n:
          Some{PickedRest{h, t}}
        case 1n+p:
          remove_at_step(remove_at(t, p), h)

# --- swap two positions (identical positions are a no-op) ---

def swap_step2(+r: Maybe<&2, PickedRest>, +hi: Nat, +lo: Nat, +gmax: CSv1.CandidateGroup) -> +List<CSv1.CandidateGroup>:
  match r:
    case None{}:
      Con{gmax, Nil{}}
    case Some{PickedRest{gmin, rest}}:
      +mid: +List<CSv1.CandidateGroup> = insert_at(rest, lo, gmax)
      insert_at(mid, hi, gmin)

def swap_step1(+r: Maybe<&2, PickedRest>, +hi: Nat, +lo: Nat) -> +List<CSv1.CandidateGroup>:
  match r:
    case None{}:
      Nil{}
    case Some{PickedRest{gmax, rest}}:
      swap_step2(remove_at(rest, lo), hi, lo, gmax)

def swap_hi_lo(+xs: +List<CSv1.CandidateGroup>, +hi: Nat, +lo: Nat) -> +List<CSv1.CandidateGroup>:
  swap_step1(remove_at(xs, hi), hi, lo)

def swap_order(iltj: Bool, +xs: +List<CSv1.CandidateGroup>, +i: Nat, +j: Nat) -> +List<CSv1.CandidateGroup>:
  match iltj:
    case True{}:
      swap_hi_lo(xs, j, i)
    case False{}:
      swap_hi_lo(xs, i, j)

def swap_pick(eq: Bool, +xs: +List<CSv1.CandidateGroup>, +i: Nat, +j: Nat) -> +List<CSv1.CandidateGroup>:
  match eq:
    case True{}:
      xs
    case False{}:
      swap_order(Nat.is_lt(copy_nat(i), copy_nat(j)), xs, i, j)

def swap_at(+xs: +List<CSv1.CandidateGroup>, +i: Nat, +j: Nat) -> +List<CSv1.CandidateGroup>:
  swap_pick(Nat.is_eq(i, j), xs, i, j)

# --- Fisher-Yates shuffle, BRC-221 section 4.3 pinned ---
# for i from len-1 down to 1: j = randint(0, i+1); swap x[i] and x[j].
# The output is a pair of handles on the permuted list: one is consumed by
# the walk, the other threads to the next attempt (one carried list P).
# The swap is materialised by remove x2 + insert x2; no in-place mutation.

type ShuffleOut is Data:
  ShuffleOut{groups: +List<CSv1.CandidateGroup>, carry: +List<CSv1.CandidateGroup>, stream: Stream}

type ShufflePiece is Data:
  ShufflePiece{xs: +List<CSv1.CandidateGroup>, stream: Maybe<&2, Stream>, failed: Bool}

def ShufflePiece.xs(+s: ShufflePiece) -> +List<CSv1.CandidateGroup>:
  match s:
    case ShufflePiece{xs, _, _}:
      xs

def ShufflePiece.stream(+s: ShufflePiece) -> Maybe<&2, Stream>:
  match s:
    case ShufflePiece{_, stream, _}:
      stream

def ShufflePiece.failed(+s: ShufflePiece) -> Bool:
  match s:
    case ShufflePiece{_, _, failed}:
      failed

def shuffle_piece(+r: Result<&2, &2, StreamError, StreamDrawn>, +ix: Nat, +xs: +List<CSv1.CandidateGroup>) -> ShufflePiece:
  match r:
    case Fail{_}:
      ShufflePiece{xs, None{}, True{}}
    case Done{pair}:
      match pair:
        case StreamDrawn{value, s}:
          ShufflePiece{swap_at(xs, ix, U32.to_nat(value)), Some{s}, False{}}

def u32_of_suc(+n: Nat) -> U32:
  match n:
    case 0n:
      1
    case 1n+p:
      U32.add(1, u32_of_suc(p))

def shuffle_fy(+ix: Nat, +xs: +List<CSv1.CandidateGroup>, +stream: Maybe<&2, Stream>, failed: Bool) -> Result<&2, &2, SelectionError, ShuffleOut>:
  match ix:
    case 0n:
      match stream:
        case None{}:
          Fail{InternalError{}}
        case Some{s}:
          match failed:
            case True{}:
              Fail{InternalError{}}
            case False{}:
              Done{ShuffleOut{xs, xs, s}}
    case 1n+p:
      match stream:
        case None{}:
          Fail{InternalError{}}
        case Some{s}:
          match failed:
            case True{}:
              Fail{InternalError{}}
            case False{}:
              +sp: U32 = u32_of_suc(ix)
              +draw_r: Result<&2, &2, StreamError, StreamDrawn> = draw(s, 0, sp)
              +piece: ShufflePiece = shuffle_piece(draw_r, ix, xs)
              shuffle_fy(p, ShufflePiece.xs(piece), ShufflePiece.stream(piece), ShufflePiece.failed(piece))

def len_and_self(+xs: +List<CSv1.CandidateGroup>, acc: Nat, +out_rev: +List<CSv1.CandidateGroup>) -> (Nat & +List<CSv1.CandidateGroup>):
  match xs:
    case Nil{}:
      (acc, CSv1.rev_groups(out_rev))
    case +h <> t:
      len_and_self(t, Nat.add(acc, 1n), Con{h, out_rev})

def shuffle_go(r: (Nat & +List<CSv1.CandidateGroup>), +stream: Stream) -> Result<&2, &2, SelectionError, ShuffleOut>:
  match r:
    case (m, restored):
      +m1: Nat = Nat.sub(copy_nat(m), 1n)
      shuffle_fy(m1, restored, Some{stream}, False{})

def shuffle(+xs: +List<CSv1.CandidateGroup>, +stream: Stream) -> Result<&2, &2, SelectionError, ShuffleOut>:
  shuffle_go(len_and_self(xs, 0n, Nil{}), stream)

# --- attempts loop, carrying one list across attempts ---

type AttemptAcc is Data:
  AttemptAcc{carry: +List<CSv1.CandidateGroup>, stream: Stream, found: +List<GroupSubset>}

type AttemptOut is Data:
  AttemptOut{state: Maybe<&2, AttemptAcc>, failed: Bool}

def AttemptOut.state(+s: AttemptOut) -> Maybe<&2, AttemptAcc>:
  match s:
    case AttemptOut{state, _}:
      state

def AttemptOut.failed(+s: AttemptOut) -> Bool:
  match s:
    case AttemptOut{_, failed}:
      failed

def attempts_step(+r: Result<&2, &2, SelectionError, AttemptAcc>) -> AttemptOut:
  match r:
    case Fail{_}:
      AttemptOut{None{}, True{}}
    case Done{s2}:
      AttemptOut{Some{s2}, False{}}

def attempt_walked(+r: WalkResult, +carry: +List<CSv1.CandidateGroup>, +found: +List<GroupSubset>, +stream: Stream) -> Result<&2, &2, SelectionError, AttemptAcc>:
  match r:
    case WalkDry{}:
      # Aggregate sufficiency guarantees every walk crosses; the candidate
      # set already passed the funds check.
      Fail{InternalError{}}
    case WalkFound{prefix, total, count, rest}:
      Done{AttemptAcc{carry, stream, Con{GroupSubset{prefix, total, count}, found}}}

def attempt_shuffled(+r: Result<&2, &2, SelectionError, ShuffleOut>, +found: +List<GroupSubset>, +target: U64.U64) -> Result<&2, &2, SelectionError, AttemptAcc>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{o}:
      match o:
        case ShuffleOut{groups, carry, stream}:
          attempt_walked(walk_go(groups, Nil{}, sel_u64_zero(), 0n, target, False{}), carry, found, stream)

def attempt_step(+state: AttemptAcc, +target: U64.U64) -> Result<&2, &2, SelectionError, AttemptAcc>:
  match state:
    case AttemptAcc{carry, stream, found}:
      attempt_shuffled(shuffle(carry, stream), found, target)

def attempts_go(left: Nat, +state: Maybe<&2, AttemptAcc>, +target: U64.U64, failed: Bool) -> Result<&2, &2, SelectionError, AttemptAcc>:
  match left:
    case 0n:
      match state:
        case None{}:
          Fail{InternalError{}}
        case Some{s0}:
          match failed:
            case True{}:
              Fail{InternalError{}}
            case False{}:
              Done{s0}
    case 1n+p:
      match state:
        case None{}:
          Fail{InternalError{}}
        case Some{s0}:
          +piece: AttemptOut = attempts_step(attempt_step(s0, target))
          attempts_go(p, AttemptOut.state(piece), target, AttemptOut.failed(piece))
# --- sum of group values, rebuilding the input list in order ---

type SumNext is Data:
  SumNext{t: +List<CSv1.CandidateGroup>, acc: U64.U64, ovf: Bool, out_rev: +List<CSv1.CandidateGroup>}

def sum_next_mb(+mb: Maybe<&2, U64.U64>, +gk: +List<U32>, +members: +List<CSv1.Candidate>, +sk: +List<U32>, tot: U64.U64, +t: +List<CSv1.CandidateGroup>, acc_cur: U64.U64, ovf: Bool, +out_rev: +List<CSv1.CandidateGroup>) -> SumNext:
  match mb:
    case Some{v}:
      SumNext{t, v, ovf, Con{CSv1.Group{gk, members, sk, tot}, out_rev}}
    case None{}:
      SumNext{t, acc_cur, True{}, Con{CSv1.Group{gk, members, sk, tot}, out_rev}}

def sum_next(+h: CSv1.CandidateGroup, +t: +List<CSv1.CandidateGroup>, +acc: U64.U64, ovf: Bool, +out_rev: +List<CSv1.CandidateGroup>) -> SumNext:
  match h:
    case CSv1.Group{gk, members, sk, tot}:
      sum_next_mb(u64_add_or_none(U64.add(acc, tot)), gk, members, sk, tot, t, acc, ovf, out_rev)

def SumNext.acc(+s: SumNext) -> U64.U64:
  match s:
    case SumNext{_, acc, _, _}:
      acc

def SumNext.ovf(+s: SumNext) -> Bool:
  match s:
    case SumNext{_, _, ovf, _}:
      ovf

def SumNext.out_rev(+s: SumNext) -> +List<CSv1.CandidateGroup>:
  match s:
    case SumNext{_, _, _, out_rev}:
      out_rev

def sum_and_self(+remaining: +List<CSv1.CandidateGroup>, +acc: U64.U64, ovf: Bool, +out_rev: +List<CSv1.CandidateGroup>) -> (CSv1.SumRec & +List<CSv1.CandidateGroup>):
  match remaining:
    case Nil{}:
      (CSv1.SumRec{acc, ovf}, CSv1.rev_groups(out_rev))
    case +h <> t:
      +next: SumNext = sum_next(h, t, acc, ovf, out_rev)
      sum_and_self(t, SumNext.acc(next), SumNext.ovf(next), SumNext.out_rev(next))

# --- strip_unneeded ---
# Sort by (value, group sort key) ascending; drop a group whenever the
# cheapest-first order still leaves the remainder sufficient. The kept set
# is the irreducible group and everything after it. Walks the reversed
# (most expensive first) list and accumulates until covered, which is the
# same set.

def strip_go(+remaining: +List<CSv1.CandidateGroup>, +target: U64.U64, +acc: +List<CSv1.CandidateGroup>, +acc_total: U64.U64, count: Nat, ge: Bool) -> GroupSubset:
  match remaining:
    case Nil{}:
      GroupSubset{CSv1.rev_groups(acc), acc_total, count}
    case +h <> t:
      match h:
        case CSv1.Group{gk, members, sk, tot}:
          match ge:
            case True{}:
              GroupSubset{CSv1.rev_groups(acc), acc_total, count}
            case False{}:
              +saved: U64.U64 = copy_u64(tot)
              +new_total: U64.U64 = u64_add_or_zero(acc_total, saved)
              +new_ge: Bool = sel_u64_ge_bool(new_total, target)
              strip_go(t, target, Con{CSv1.Group{gk, members, sk, tot}, acc}, new_total, Nat.add(count, 1n), new_ge)

def strip_unneeded(+s: GroupSubset, +target: U64.U64) -> GroupSubset:
  match s:
    case GroupSubset{groups, total, count}:
      +sorted = List.sort(CSv1.CandidateGroup, le_by_value, groups)
      +rev = CSv1.rev_groups(sorted)
      strip_go(rev, target, Nil{}, sel_u64_zero(), 0n, False{})
# --- singles pass (BRC-221 section 4.5 step 1) ---
# For each group index, if the single group is sufficient, record it.

type SinglesNext is Data:
  SinglesNext{out_rev: +List<CSv1.CandidateGroup>, found: +List<GroupSubset>}

def singles_pick(ok: Bool, +gk: +List<U32>, +members: +List<CSv1.Candidate>, +sk: +List<U32>, +tot: U64.U64, +acc: +List<GroupSubset>, +out_rev: +List<CSv1.CandidateGroup>) -> SinglesNext:
  match ok:
    case True{}:
      +grp1: CSv1.CandidateGroup = CSv1.Group{gk, members, sk, tot}
      +grp2: CSv1.CandidateGroup = CSv1.Group{gk, members, sk, tot}
      SinglesNext{Con{grp2, out_rev}, Con{GroupSubset{Con{grp1, Nil{}}, tot, 1n}, acc}}
    case False{}:
      SinglesNext{Con{CSv1.Group{gk, members, sk, tot}, out_rev}, acc}

def singles_step(+h: CSv1.CandidateGroup, +target: U64.U64, +acc: +List<GroupSubset>, +out_rev: +List<CSv1.CandidateGroup>) -> SinglesNext:
  match h:
    case CSv1.Group{gk, members, sk, tot}:
      +saved: U64.U64 = copy_u64(tot)
      singles_pick(sel_u64_ge_bool(saved, target), gk, members, sk, tot, acc, out_rev)

def SinglesNext.out_rev(+s: SinglesNext) -> +List<CSv1.CandidateGroup>:
  match s:
    case SinglesNext{out_rev, _}:
      out_rev

def SinglesNext.found(+s: SinglesNext) -> +List<GroupSubset>:
  match s:
    case SinglesNext{_, found}:
      found

def singles_go(+remaining: +List<CSv1.CandidateGroup>, +target: U64.U64, +acc: +List<GroupSubset>, +out_rev: +List<CSv1.CandidateGroup>) -> SinglesNext:
  match remaining:
    case Nil{}:
      SinglesNext{CSv1.rev_groups(out_rev), acc}
    case +h <> t:
      +step: SinglesNext = singles_step(h, target, acc, out_rev)
      singles_go(t, target, SinglesNext.found(step), SinglesNext.out_rev(step))

# --- objective & keyed tie-break (BRC-221 sections 4.6 and 7) ---

def score_better_go(a_lt: Bool, a_eq: Bool, +a_total: U64.U64, +b_total: U64.U64) -> Bool:
  match a_lt:
    case True{}:
      True{}
    case False{}:
      match a_eq:
        case True{}:
          cmp_lt(U64.cmp_u64(a_total, b_total))
        case False{}:
          False{}

def score_better(+a_count: Nat, +b_count: Nat, +a_total: U64.U64, +b_total: U64.U64) -> Bool:
  score_better_go(Nat.is_lt(copy_nat(a_count), copy_nat(b_count)), Nat.is_eq(copy_nat(a_count), copy_nat(b_count)), a_total, b_total)

def score_eq_after_totals(counts_eq: Bool, totals_eq: Cmp) -> Bool:
  match counts_eq:
    case True{}:
      cmp_eq(totals_eq)
    case False{}:
      False{}

def score_eq(+a_count: Nat, +b_count: Nat, +a_total: U64.U64, +b_total: U64.U64) -> Bool:
  score_eq_after_totals(Nat.is_eq(copy_nat(a_count), copy_nat(b_count)), U64.cmp_u64(a_total, b_total))

def hmac_lt(+a: +List<U32>, +b: +List<U32>) -> Bool:
  CSv1.cmp_is_lt(CSv1.bytes_cmp(a, b))

# R10: the tie is broken by the least HMAC-SHA256(K, DST_tiebreak || ser).
def better_pick(cand_wins: Bool, cand_ties: Bool, +cand_key: +List<U32>, +best_key: +List<U32>, +k: +List<U32>) -> Bool:
  match cand_wins:
    case True{}:
      True{}
    case False{}:
      match cand_ties:
        case True{}:
          hmac_lt(Hmac.hmac_sha256(k, List.append(&2, U32, dst_tiebreak(), cand_key)), Hmac.hmac_sha256(k, List.append(&2, U32, dst_tiebreak(), best_key)))
        case False{}:
          False{}

def better_step(+c: GroupSubset, +b: GroupSubset, +k: +List<U32>) -> Bool:
  match c:
    case GroupSubset{cg, ct, cc}:
      match b:
        case GroupSubset{bg, bt, bc}:
          +wins: Bool = score_better(cc, bc, ct, bt)
          +ties: Bool = score_eq(cc, bc, ct, bt)
          better_pick(wins, ties, subset_key(cg), subset_key(bg), k)

def fold_pick(keep: Bool, +c: GroupSubset, +best: GroupSubset) -> GroupSubset:
  match keep:
    case True{}:
      c
    case False{}:
      best

def fold_best(+xs: +List<GroupSubset>, +best: GroupSubset, +k: +List<U32>) -> GroupSubset:
  match xs:
    case Nil{}:
      best
    case +h <> t:
      fold_best(t, fold_pick(better_step(h, best, k), h, best), k)

# R9: candidate subsets iterate in canonical contents order (ascending
# canonical subset keys), not in any hash-collection order.
def le_subset_key(a: GroupSubset, b: GroupSubset) -> Bool:
  match a:
    case GroupSubset{ag, _, _}:
      match b:
        case GroupSubset{bg, _, _}:
          CSv1.cmp_is_le(CSv1.bytes_cmp(subset_key(ag), subset_key(bg)))

def pick_best(+xs: +List<GroupSubset>, +k: +List<U32>) -> Maybe<&2, GroupSubset>:
  match xs:
    case Nil{}:
      None{}
    case +h <> t:
      Some{fold_best(t, h, k)}

# --- choose ---

def found_strip_go(+xs: +List<GroupSubset>, +target: U64.U64, acc: +List<GroupSubset>) -> +List<GroupSubset>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      found_strip_go(t, target, Con{strip_unneeded(h, target), acc})


def choose_fold_go(+r: Maybe<&2, GroupSubset>) -> Result<&2, &2, SelectionError, Selection>:
  match r:
    case None{}:
      Fail{SearchLimit{}}
    case Some{w}:
      match w:
        case GroupSubset{groups, total, count}:
          Done{Selection{List.sort(CSv1.CandidateGroup, CSv1.le_group_by_key, groups), total}}


def attempt_tail_found(+found: +List<GroupSubset>, +k: +List<U32>, +target: U64.U64) -> Result<&2, &2, SelectionError, Selection>:
  match found:
    case Nil{}:
      Fail{SearchLimit{}}
    case +h <> t:
      +sorted: +List<GroupSubset> = List.sort(GroupSubset, le_subset_key, found_strip_go(Con{h, t}, target, Nil{}))
      choose_fold_go(pick_best(sorted, k))


def attempt_tail(+state: AttemptAcc, +target: U64.U64) -> Result<&2, &2, SelectionError, Selection>:
  match state:
    case AttemptAcc{carry, stream, found}:
      match stream:
        case Stream{+k, _, _, _}:
          attempt_tail_found(found, k, target)


def attempt_funds(+r: Result<&2, &2, SelectionError, AttemptAcc>, +target: U64.U64) -> Result<&2, &2, SelectionError, Selection>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{state2}:
      attempt_tail(state2, target)


def bounded_attempts_go(+raw: Nat, too_big: Bool) -> Nat:
  match too_big:
    case True{}:
      100n
    case False{}:
      raw


def bounded_attempts(+p: Nat) -> Nat:
  +step = Nat.mul(p, 10n)
  +raw = Nat.add(step, 1n)
  bounded_attempts_go(raw, Nat.is_lt(100n, copy_nat(raw)))


def min_nat_go(a_smaller: Bool, +a: Nat, +b: Nat) -> Nat:
  match a_smaller:
    case True{}:
      a
    case False{}:
      b


def min_nat2(+a: Nat, +b: Nat) -> Nat:
  min_nat_go(Nat.is_lt(copy_nat(a), copy_nat(b)), a, b)



def attempts_policy(+m: Nat) -> Nat:
  match m:
    case 0n:
      0n
    case 1n+p:
      bounded_attempts(p)


def choose_funds_seeded(r: (Nat & +List<CSv1.CandidateGroup>), +k: +List<U32>, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  match r:
    case (m, groups2):
      +singles: SinglesNext = singles_go(groups2, target, Nil{}, Nil{})
      +restored: +List<CSv1.CandidateGroup> = SinglesNext.out_rev(singles)
      +found0: +List<GroupSubset> = SinglesNext.found(singles)
      +stream0 = new_stream(k)
      attempt_funds(attempts_go(min_nat2(attempts_policy(m), cap), Some{AttemptAcc{restored, stream0, found0}}, target, False{}), target)


def choose_funds_check_go(funds_ok: Bool, +k: +List<U32>, +groups: +List<CSv1.CandidateGroup>, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  match funds_ok:
    case False{}:
      Fail{InsufficientFunds{}}
    case True{}:
      choose_funds_seeded(len_and_self(groups, 0n, Nil{}), k, target, cap)


def choose_funds_check(+k: +List<U32>, +groups: +List<CSv1.CandidateGroup>, +total_satoshis: U64.U64, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  choose_funds_check_go(u64_ge(total_satoshis, target), k, groups, target, cap)


def choose_zero_go(target_zero: Bool, +k: +List<U32>, +groups: +List<CSv1.CandidateGroup>, +total_satoshis: U64.U64, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  match target_zero:
    case True{}:
      Done{Selection{Nil{}, sel_u64_zero()}}
    case False{}:
      choose_funds_check(k, groups, total_satoshis, target, cap)


def choose_funds_ok(+k: +List<U32>, +groups: +List<CSv1.CandidateGroup>, +total_satoshis: U64.U64, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  choose_zero_go(u64_eq(target, sel_u64_zero()), k, groups, total_satoshis, target, cap)


def choose_with_budget_work(+r_canon: CSv1.CanonicalCands, +r_seed: Result<&2, &2, StreamError, +List<U32>>, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  match r_canon:
    case CSv1.CanonErr{reason}:
      Fail{MalformedCandidates{reason}}
    case CSv1.CanonOk{groups, total_satoshis}:
      match r_seed:
        case Fail{e}:
          Fail{MalformedSecret{}}
        case Done{k}:
          choose_funds_ok(k, groups, total_satoshis, target, cap)


def choose_with_budget(+w: +List<U32>, +xs: +List<CSv1.Candidate>, +target: U64.U64, cap: Nat) -> Result<&2, &2, SelectionError, Selection>:
  choose_with_budget_work(CSv1.canonical_candidates(xs), seed_key(w, xs), target, cap)


def choose(+w: +List<U32>, +xs: +List<CSv1.Candidate>, +target: U64.U64) -> Result<&2, &2, SelectionError, Selection>:
  choose_with_budget(w, xs, target, 100n)

# Public BRC-221 Test Vectors. The candidate txids are in internal order.
def brc221_txid_alpha() -> +List<U32>:
  [200, 225, 249, 233, 143, 75, 107, 181, 8, 52, 34, 206, 165, 66, 172, 57, 51, 239, 48, 141, 187, 13, 176, 197, 5, 94, 244, 106, 135, 175, 195, 96]

def brc221_txid_bravo() -> +List<U32>:
  [11, 75, 23, 173, 28, 4, 166, 149, 165, 250, 188, 167, 202, 223, 142, 27, 45, 43, 152, 10, 199, 161, 125, 147, 149, 79, 38, 11, 80, 200, 94, 244]

def brc221_txid_charlie() -> +List<U32>:
  [141, 11, 50, 41, 98, 244, 103, 79, 103, 97, 250, 249, 160, 247, 250, 190, 142, 118, 245, 87, 146, 251, 13, 24, 72, 18, 141, 213, 218, 59, 1, 148]

def brc221_txid_delta() -> +List<U32>:
  [143, 19, 45, 244, 206, 61, 197, 113, 188, 34, 140, 229, 122, 135, 188, 2, 225, 110, 10, 89, 22, 26, 225, 142, 26, 206, 182, 224, 170, 78, 173, 48]

def brc221_txid_echo() -> +List<U32>:
  [2, 9, 0, 151, 31, 29, 141, 225, 44, 200, 38, 190, 108, 221, 191, 197, 218, 164, 159, 95, 159, 77, 119, 112, 96, 128, 8, 167, 181, 201, 22, 185]

def brc221_txid_foxtrot() -> +List<U32>:
  [100, 5, 151, 188, 64, 203, 202, 155, 48, 20, 217, 225, 24, 64, 112, 199, 57, 121, 203, 80, 237, 119, 109, 160, 26, 63, 14, 209, 47, 211, 213, 76]

def brc221_key_k1() -> +List<U32>:
  [75, 49]

def brc221_key_k2() -> +List<U32>:
  [75, 50]

def brc221_key_k3() -> +List<U32>:
  [75, 51]

def brc221_key_k4() -> +List<U32>:
  [75, 52]

def brc221_cand(+txid: +List<U32>, vout: U32, sats: U32, +key: +List<U32>) -> CSv1.Candidate:
  CSv1.Cand{txid, vout, U64.U64{sats, 0}, key}

def brc221_cand_alpha() -> CSv1.Candidate:
  brc221_cand(brc221_txid_alpha(), 0, 3000, brc221_key_k1())

def brc221_cand_bravo() -> CSv1.Candidate:
  brc221_cand(brc221_txid_bravo(), 1, 1500, brc221_key_k1())

def brc221_cand_charlie() -> CSv1.Candidate:
  brc221_cand(brc221_txid_charlie(), 0, 5200, brc221_key_k2())

def brc221_cand_delta() -> CSv1.Candidate:
  brc221_cand(brc221_txid_delta(), 2, 2100, brc221_key_k3())

def brc221_cand_echo() -> CSv1.Candidate:
  brc221_cand(brc221_txid_echo(), 0, 2400, brc221_key_k3())

def brc221_cand_foxtrot() -> CSv1.Candidate:
  brc221_cand(brc221_txid_foxtrot(), 7, 7000, brc221_key_k4())

def brc221_reverse_six() -> +List<CSv1.Candidate>:
  Con{brc221_cand_foxtrot(), Con{brc221_cand_echo(), Con{brc221_cand_delta(), Con{brc221_cand_charlie(), Con{brc221_cand_bravo(), Con{brc221_cand_alpha(), Nil{}}}}}}}

def brc221_shifted_six() -> +List<CSv1.Candidate>:
  Con{brc221_cand_foxtrot(), Con{brc221_cand_charlie(), Con{brc221_cand_alpha(), Con{brc221_cand_delta(), Con{brc221_cand_bravo(), Con{brc221_cand_echo(), Nil{}}}}}}}

def brc221_scrambled_six() -> +List<CSv1.Candidate>:
  Con{brc221_cand_charlie(), Con{brc221_cand_alpha(), Con{brc221_cand_foxtrot(), Con{brc221_cand_echo(), Con{brc221_cand_bravo(), Con{brc221_cand_delta(), Nil{}}}}}}}

def brc221_spec_six() -> +List<CSv1.Candidate>:
  Con{brc221_cand_alpha(), Con{brc221_cand_bravo(), Con{brc221_cand_charlie(), Con{brc221_cand_delta(), Con{brc221_cand_echo(), Con{brc221_cand_foxtrot(), Nil{}}}}}}}

def brc221_pub_secret() -> +List<U32>:
  [133, 252, 49, 21, 225, 226, 228, 74, 215, 126, 5, 139, 250, 81, 203, 233, 149, 96, 220, 253, 130, 252, 215, 102, 54, 158, 19, 104, 57, 159, 249, 33]

def brc221_second_secret() -> +List<U32>:
  [122, 184, 222, 99, 133, 25, 100, 34, 11, 0, 165, 81, 224, 40, 66, 83, 57, 176, 143, 64, 155, 83, 162, 210, 184, 105, 36, 158, 50, 147, 124, 106]

def selected_result(r: Result<&2, &2, SelectionError, Selection>) -> Result<&2, &2, SelectionError, +List<CSv1.Candidate>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{s}:
      Done{selected_candidates_canonical(s)}

