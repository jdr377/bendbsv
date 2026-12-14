import Base
import ./common.bend as Common

# ==============================================================================
# BRC-65 / BRC-114 / BRC-153 / BRC-164 label boundaries (bsv-plan-cat-labels)
# References: ReferenceRepos/BRCs/wallet/0065.md (labels and listActions)
#             ReferenceRepos/BRCs/wallet/0114.md (action time from/to labels)
#             ReferenceRepos/BRCs/wallet/0153.md (action reference labels)
#             ReferenceRepos/BRCs/wallet/0164.md (output identity tags)
#
# Classification and validation only; no listActions, no persistence, no
# permissions. Timestamps are unsigned decimal digits, compared by significant
# length and then by digit order.
# ==============================================================================

# --- Boolean/Nat helpers ---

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

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def le_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat.go(p, q, acc)

def le_nat(a: Nat, b: Nat) -> Bool:
  le_nat.go(a, b, True{})

def gt_nat.go(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      False{}
    case 1n+p:
      match b:
        case 0n:
          True{}
        case 1n+q:
          gt_nat.go(p, q)

def gt_nat(a: Nat, b: Nat) -> Bool:
  gt_nat.go(a, b)

def byte_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          byte_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  byte_eq.go(a, b, True{})

def bytes_starts_with.go(+bs: +List<U32>, +pre: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      match pre:
        case Nil{}:
          acc
        case Con{_, _}:
          False{}
    case +bh <> bt:
      match pre:
        case Nil{}:
          acc
        case Con{+h, t}:
          bytes_starts_with.go(bt, t, andb(acc, U32.is_eq(bh, h)))

def bytes_starts_with(+bs: +List<U32>, +pre: +List<U32>) -> Bool:
  bytes_starts_with.go(bs, pre, True{})

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  le_nat(target, List.length(&2, U32, bs))

def at_most_n(+target: Nat, +bs: +List<U32>) -> Bool:
  le_nat(List.length(&2, U32, bs), target)

def list_len.go(+xs: +List<U32>, +acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      list_len.go(t, (acc + 1n : Nat))

def list_len(+xs: +List<U32>) -> Nat:
  list_len.go(xs, 0n)

def drop_prefix.go(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_prefix.go(p, t)

def drop_prefix(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  drop_prefix.go(n, xs)

def rev_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_bytes.go(t, Con{h, acc})

def rev_bytes(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  rev_bytes.go(xs, acc)

def digit_ok(+b: U32) -> Bool:
  andb(U32.is_le(48, b), U32.is_le(b, 57))

def hex_digit_ok.case(+d: Bool, +dend: Bool, +l: Bool, +lend: Bool) -> Bool:
  or_bool(andb(d, dend), andb(l, lend))

def hex_digit_ok.chk(+n: Nat) -> Bool:
  hex_digit_ok.case(le_nat(48n, n), le_nat(n, 57n), le_nat(97n, n), le_nat(n, 102n))

def hex_digit_ok(+b: U32) -> Bool:
  hex_digit_ok.chk(U32.to_nat(b))

# --- Timestamps ---

type Millis is Data:
  Millis{bytes: +List<U32>}

type NatLabel is Data:
  Ordinary{bytes: +List<U32>}
  TimeFrom{millis: Millis}
  TimeTo{millis: Millis}
  ResponseTime{millis: Millis}
  ReferenceHex{hex: +List<U32>}
  IdTag{key: +List<U32>}
  Invalid{error: LabelError}

type LabelError is Data:
  InvalidTimestamp{}
  TimestampTooLarge{}
  DuplicateTimeFrom{}
  DuplicateTimeTo{}
  FromGeqTo{}
  InvalidReference{}
  InvalidIdTag{}
  NonByteLabel{}

type TimeFilter is Data:
  TimeFilter{from_ms: Maybe<&2, Millis>, to_ms: Maybe<&2, Millis>, ordinary: +List<+List<U32>>, reference_hex: Maybe<&2, +List<U32>>}

type FilterResult is Data:
  FilterOk{filter: TimeFilter}
  FilterFail{error: LabelError}

def label_error_str(e: LabelError) -> String:
  match e:
    case InvalidTimestamp{}:
      "InvalidTimestamp"
    case TimestampTooLarge{}:
      "TimestampTooLarge"
    case DuplicateTimeFrom{}:
      "DuplicateTimeFrom"
    case DuplicateTimeTo{}:
      "DuplicateTimeTo"
    case FromGeqTo{}:
      "FromGeqTo"
    case InvalidReference{}:
      "InvalidReference"
    case InvalidIdTag{}:
      "InvalidIdTag"
    case NonByteLabel{}:
      "NonByteLabel"

def filter_result_str(+r: FilterResult) -> String:
  match r:
    case FilterOk{_}:
      "ok"
    case FilterFail{error}:
      label_error_str(error)

def all_hex.go(+xs: +List<U32>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      all_hex.go(t, andb(ok, hex_digit_ok(h)))

def all_hex(+xs: +List<U32>) -> Bool:
  all_hex.go(xs, True{})

def even_length.go(+xs: +List<U32>, parity: Bool) -> Bool:
  match xs:
    case Nil{}:
      parity
    case +_ <> t:
      even_length.go(t, notb(parity))

def even_length(+xs: +List<U32>) -> Bool:
  even_length.go(xs, True{})

def significant_digits.go(+xs: +List<U32>, drop_previous: Bool, +previous: U32) -> +List<U32>:
  match xs drop_previous:
    case _ False{}:
      Con{previous, xs}
    case Nil{} True{}:
      [48]
    case +h <> t True{}:
      significant_digits.go(t, U32.is_eq(h, 48), h)

def significant_digits(+xs: +List<U32>) -> +List<U32>:
  significant_digits.go(xs, True{}, 48)

def parse_millis.finish(+digits: +List<U32>, too_big: Bool) -> Result<&2, &2, LabelError, Millis>:
  match too_big:
    case True{}:
      Fail{TimestampTooLarge{}}
    case False{}:
      Done{Millis{significant_digits(digits)}}

def parse_millis.validate(+xs: +List<U32>, +count: Nat, +digits: +List<U32>, ok: Bool) -> Result<&2, &2, LabelError, Millis>:
  match xs ok:
    case _ False{}:
      Fail{InvalidTimestamp{}}
    case Nil{} True{}:
      parse_millis.finish(digits, gt_nat(count, 20n))
    case +h <> t True{}:
      parse_millis.validate(t, (count + 1n : Nat), digits, digit_ok(h))

def parse_millis(+xs: +List<U32>) -> Result<&2, &2, LabelError, Millis>:
  match xs:
    case Nil{}:
      Fail{InvalidTimestamp{}}
    case _ <> _:
      parse_millis.validate(xs, 0n, xs, True{})

# --- Classification ---

def prefix_action_time_from() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 102, 114, 111, 109, 32]

def prefix_action_time_to() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32, 116, 111, 32]

def prefix_action_time() -> +List<U32>:
  [97, 99, 116, 105, 111, 110, 32, 116, 105, 109, 101, 32]

def prefix_reference() -> +List<U32>:
  [114, 101, 102, 101, 114, 101, 110, 99, 101, 32]

def prefix_id() -> +List<U32>:
  [105, 100, 58]

def classify_from.visit(+r: Result<&2, &2, LabelError, Millis>) -> NatLabel:
  match r:
    case Done{m}:
      TimeFrom{m}
    case Fail{e}:
      Invalid{e}

def classify_from(+bs: +List<U32>) -> NatLabel:
  classify_from.visit(parse_millis(drop_prefix(17n, bs)))

def classify_to.visit(+r: Result<&2, &2, LabelError, Millis>) -> NatLabel:
  match r:
    case Done{m}:
      TimeTo{m}
    case Fail{e}:
      Invalid{e}

def classify_to(+bs: +List<U32>) -> NatLabel:
  classify_to.visit(parse_millis(drop_prefix(15n, bs)))

def classify_reference.nonempty(+hex: +List<U32>, nonempty: Bool) -> NatLabel:
  match nonempty:
    case True{}:
      ReferenceHex{hex}
    case False{}:
      Invalid{InvalidReference{}}

def classify_reference.hex(+hex: +List<U32>, hx: Bool, nonempty: Bool) -> NatLabel:
  match hx:
    case False{}:
      Invalid{InvalidReference{}}
    case True{}:
      classify_reference.nonempty(hex, nonempty)

def classify_reference.split(+hex: +List<U32>, even: Bool, hx: Bool, nonempty: Bool) -> NatLabel:
  match even:
    case False{}:
      Invalid{InvalidReference{}}
    case True{}:
      classify_reference.hex(hex, hx, nonempty)

def classify_reference(+hex: +List<U32>) -> NatLabel:
  classify_reference.split(hex, even_length(hex), all_hex(hex), gt_nat(list_len(hex), 0n))

def classify_after_blank_id.go(+key: +List<U32>, ok: Bool) -> NatLabel:
  match ok:
    case True{}:
      IdTag{key}
    case False{}:
      Invalid{InvalidIdTag{}}

def classify_after_blank_id(+key: +List<U32>) -> NatLabel:
  classify_after_blank_id.go(key, gt_nat(list_len(key), 0n))

def classify_label.pick5(+bs: +List<U32>, +is_id: Bool) -> NatLabel:
  match is_id:
    case True{}:
      classify_after_blank_id(drop_prefix(3n, bs))
    case False{}:
      Ordinary{bs}

# --- Filter consumption ---

def classify_label.pick4(+bs: +List<U32>, +is_ref: Bool, +is_id: Bool) -> NatLabel:
  match is_ref:
    case True{}:
      classify_reference(drop_prefix(10n, bs))
    case False{}:
      classify_label.pick5(bs, is_id)

type FoldAcc is Data:
  FoldAcc{from: Maybe<&2, Millis>, to: Maybe<&2, Millis>, ordinary: +List<+List<U32>>, reference_hex: Maybe<&2, +List<U32>>, error: Maybe<&2, LabelError>}

def empty_acc() -> FoldAcc:
  FoldAcc{None{}, None{}, Nil{}, None{}, None{}}

def fold_label.from_pick(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, millis: Millis, +cur: Maybe<&2, Millis>) -> FoldAcc:
  match cur:
    case None{}:
      FoldAcc{Some{millis}, to, ordinary, reference_hex, error}
    case Some{_}:
      FoldAcc{from, to, ordinary, reference_hex, Some{DuplicateTimeFrom{}}}

def fold_label.dispatch_from(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, millis: Millis) -> FoldAcc:
  fold_label.from_pick(from, to, ordinary, reference_hex, error, millis, from)

def fold_label.to_pick(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, millis: Millis, +cur: Maybe<&2, Millis>) -> FoldAcc:
  match cur:
    case None{}:
      FoldAcc{from, Some{millis}, ordinary, reference_hex, error}
    case Some{_}:
      FoldAcc{from, to, ordinary, reference_hex, Some{DuplicateTimeTo{}}}

def fold_label.dispatch_to(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, millis: Millis) -> FoldAcc:
  fold_label.to_pick(from, to, ordinary, reference_hex, error, millis, to)

def fold_label.dispatch_ref(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, +hex: +List<U32>) -> FoldAcc:
  match reference_hex:
    case None{}:
      FoldAcc{from, to, ordinary, Some{hex}, error}
    case Some{_}:
      FoldAcc{from, to, ordinary, reference_hex, Some{InvalidReference{}}}

def fold_label.dispatch(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, +label: NatLabel) -> FoldAcc:
  match label:
    case Ordinary{bytes}:
      FoldAcc{from, to, Con{bytes, ordinary}, reference_hex, error}
    case TimeFrom{millis}:
      fold_label.dispatch_from(from, to, ordinary, reference_hex, error, millis)
    case TimeTo{millis}:
      fold_label.dispatch_to(from, to, ordinary, reference_hex, error, millis)
    case ReferenceHex{hex}:
      fold_label.dispatch_ref(from, to, ordinary, reference_hex, error, hex)
    case ResponseTime{Millis{bs}}:
      FoldAcc{from, to, Con{List.append(&2, U32, prefix_action_time(), bs), ordinary}, reference_hex, error}
    case IdTag{key}:
      FoldAcc{from, to, Con{key, ordinary}, reference_hex, error}
    case Invalid{error}:
      FoldAcc{from, to, ordinary, reference_hex, Some{error}}

def fold_label.check(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>, +label: NatLabel) -> FoldAcc:
  match error:
    case Some{e}:
      FoldAcc{from, to, ordinary, reference_hex, Some{e}}
    case None{}:
      fold_label.dispatch(from, to, ordinary, reference_hex, error, label)

def fold_label.go(+acc: FoldAcc, +label: NatLabel) -> FoldAcc:
  match acc:
    case FoldAcc{from, to, ordinary, reference_hex, error}:
      fold_label.check(from, to, ordinary, reference_hex, error, label)

def fold_label(+acc: FoldAcc, +label: NatLabel) -> FoldAcc:
  match acc:
    case FoldAcc{from, to, ordinary, reference_hex, error}:
      fold_label.go(FoldAcc{from, to, ordinary, reference_hex, error}, label)

def fold_loop.go(+xs: +List<NatLabel>, acc: FoldAcc) -> FoldAcc:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      fold_loop.go(t, fold_label(acc, h))

def fold_loop(+xs: +List<NatLabel>) -> FoldAcc:
  fold_loop.go(xs, empty_acc())

type GeState is Data:
  GtPending{}
  GtGreater{}
  GtLess{}

def ge_state.pick2(lt: Bool) -> GeState:
  match lt:
    case True{}:
      GtLess{}
    case False{}:
      GtPending{}

def ge_state.pick(gt: Bool, lt: Bool) -> GeState:
  match gt:
    case True{}:
      GtGreater{}
    case False{}:
      ge_state.pick2(lt)

def ge_state(+ha: U32, +hb: U32) -> GeState:
  ge_state.pick(U32.is_gt(ha, hb), U32.is_lt(ha, hb))

def ge_step(+state: GeState, +ha: U32, +hb: U32) -> GeState:
  match state:
    case GtGreater{}:
      GtGreater{}
    case GtLess{}:
      GtLess{}
    case GtPending{}:
      ge_state(ha, hb)

def ge_final(+state: GeState) -> Bool:
  match state:
    case GtGreater{}:
      True{}
    case GtPending{}:
      True{}
    case GtLess{}:
      False{}

# Significant decimal digit count takes precedence over digit order.
def millis_ge.go(+a: +List<U32>, +b: +List<U32>, +state: GeState) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          ge_final(state)
        case _ <> _:
          False{}
    case +ha <> ta:
      match b:
        case Nil{}:
          True{}
        case +hb <> tb:
          millis_ge.go(ta, tb, ge_step(state, ha, hb))

def classify_response_time.visit(+bs: +List<U32>, +r: Result<&2, &2, LabelError, Millis>) -> NatLabel:
  match r:
    case Done{m}:
      ResponseTime{m}
    case Fail{_}:
      Ordinary{bs}

def classify_response_time(+bs: +List<U32>) -> NatLabel:
  classify_response_time.visit(bs, parse_millis(drop_prefix(12n, bs)))

def classify_label.pick3(+bs: +List<U32>, +is_time: Bool, +is_ref: Bool, +is_id: Bool) -> NatLabel:
  match is_time:
    case True{}:
      classify_response_time(bs)
    case False{}:
      classify_label.pick4(bs, is_ref, is_id)

def classify_label.pick2(+bs: +List<U32>, +is_to: Bool, +is_time: Bool, +is_ref: Bool, +is_id: Bool) -> NatLabel:
  match is_to:
    case True{}:
      classify_to(bs)
    case False{}:
      classify_label.pick3(bs, is_time, is_ref, is_id)

def classify_label.pick(+bs: +List<U32>, +is_from: Bool, +is_to: Bool, +is_time: Bool, +is_ref: Bool, +is_id: Bool) -> NatLabel:
  match is_from:
    case True{}:
      classify_from(bs)
    case False{}:
      classify_label.pick2(bs, is_to, is_time, is_ref, is_id)

def classify_label.checked(+bs: +List<U32>, checked: Bool) -> NatLabel:
  match checked:
    case False{}:
      Invalid{NonByteLabel{}}
    case True{}:
      classify_label.pick(bs, bytes_starts_with(bs, prefix_action_time_from()), bytes_starts_with(bs, prefix_action_time_to()), bytes_starts_with(bs, prefix_action_time()), bytes_starts_with(bs, prefix_reference()), bytes_starts_with(bs, prefix_id()))

def classify_label(+bs: +List<U32>) -> NatLabel:
  classify_label.checked(bs, Common.bytes_ok(bs))

def m_bytes(+m: Millis) -> +List<U32>:
  match m:
    case Millis{b}:
      b

def finish_filter.cmp(+ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +x: Millis, +y: Millis, ge: Bool) -> FilterResult:
  match ge:
    case True{}:
      FilterFail{FromGeqTo{}}
    case False{}:
      FilterOk{TimeFilter{Some{x}, Some{y}, ordinary, reference_hex}}

def finish_filter.bounds(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>) -> FilterResult:
  match from to:
    case Some{+x} Some{+y}:
      finish_filter.cmp(ordinary, reference_hex, x, y, millis_ge.go(m_bytes(x), m_bytes(y), GtPending{}))
    case _ _:
      FilterOk{TimeFilter{from, to, ordinary, reference_hex}}

def finish_filter.guard(+from: Maybe<&2, Millis>, +to: Maybe<&2, Millis>, +ordinary: +List<+List<U32>>, +reference_hex: Maybe<&2, +List<U32>>, +error: Maybe<&2, LabelError>) -> FilterResult:
  match error:
    case Some{e}:
      FilterFail{e}
    case None{}:
      finish_filter.bounds(from, to, ordinary, reference_hex)

def finish_filter(+acc: FoldAcc) -> FilterResult:
  match acc:
    case FoldAcc{from, to, ordinary, reference_hex, error}:
      finish_filter.guard(from, to, ordinary, reference_hex, error)

def classify_all.go(+xs: +List<+List<U32>>, +acc: +List<NatLabel>) -> +List<NatLabel>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      classify_all.go(t, Con{classify_label(h), acc})

def rev_labels.go(+xs: +List<NatLabel>, +acc: +List<NatLabel>) -> +List<NatLabel>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_labels.go(t, Con{h, acc})

def rev_labels(+xs: +List<NatLabel>) -> +List<NatLabel>:
  rev_labels.go(xs, Nil{})

def build_filter(+labels: +List<+List<U32>>) -> FilterResult:
  +acc = fold_loop(rev_labels(classify_all.go(labels, Nil{})))
  finish_filter(acc)

def ordinary_label_ok(+bs: +List<U32>) -> Bool:
  at_least_n(1n, bs) && at_most_n(300n, bs) && Common.bytes_ok(bs)

def default_limit() -> Nat:
  10n

def compute_limit(+explicit: Maybe<&2, Nat>) -> Nat:
  match explicit:
    case None{}:
      10n
    case Some{+l}:
      l

# ==============================================================================
# Host ports (listActions storage, tag lookup, reference decode, clocks)
# ==============================================================================

type LabelPortAvailability is Data:
  LabelUnavailable{}
  LabelAvailable{}

def list_actions_availability() -> LabelPortAvailability:
  LabelUnavailable{}

def tag_query_availability() -> LabelPortAvailability:
  LabelUnavailable{}

def action_store_availability() -> LabelPortAvailability:
  LabelUnavailable{}

def reference_decode_availability() -> LabelPortAvailability:
  LabelUnavailable{}

def label_port_str(+p: LabelPortAvailability) -> String:
  match p:
    case LabelUnavailable{}:
      "unavailable"
    case LabelAvailable{}:
      "available"
