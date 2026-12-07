import Base
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-46: Wallet Transaction Output Tracking (Output Baskets) — wide values
# (bsv-plan-wallet-amounts)
#
# The legacy toy module pkgs/wallet/baskets.bend is retained untouched: its
# Nat laws, the legacy CoinSelect.UtxoCandidate and the historical examples
# stay exactly as they were. This module introduces the checked wide-value
# path:
#
#   WideCandidate    txid + vout + satoshis as checked U64 (two U32 limbs),
#                    plus script_pubkey.
#   WideBasket       name (normalized per the BRC-46 boundary below) and its
#                    outputs.
#   WideWallet       all baskets; balances, insert, remove, move and dedup
#                    all checked.
#
# BRC-46 name boundary (ReferenceRepos/BRCs/wallet/0046.md, "Basket Naming"):
# basket identifiers are normalized by trimming whitespace and lowercasing;
# 1..300 UTF-8 bytes; a leading "p " is reserved (BRC-99). Normalization here:
#   * every LEADING and every TRAILING whitespace run is consumed whole,
#     including space, tab and line terminators;
#   * INTERNAL runs of spaces are kept verbatim ("a  b  " stays "a  b"), the
#     lowercasing maps A-Z only;
#   * the normalized name is what every later operation matches on.
#
# Wide-value invariants enforced by this module:
#   * Every public monetary total is checked two-word arithmetic (U64.add /
#     U64.sub, typed Overflow/Underflow), never a raw Nat or a single U32.
#   * The same outpoint (txid, vout) appearing in two baskets with different
#     satoshi or script_pubkey metadata is a CONFLICT: it is detected before
#     any sum is taken and rejected, never resolved by picking one.
#   * The same (txid, vout, satoshis, script_pubkey) record appearing twice
#     is a duplicate UTXO: it is deduplicated (counted once) before summing.
#   * Basket names are normalized BEFORE checking/appending: an absent name
#     after scanning a nonempty wallet appends a new basket with the
#     candidate to it; existing baskets and the candidate are never dropped.
#
# Compatibility adapters withdraw NONE of the legacy surface: from_legacy /
# to_legacy map between CoinSelect.UtxoCandidate (Nat satoshis) and
# WideCandidate. The adapter is bounded to values < 2^32 satoshis (the legacy
# toy path) and says so in its signature.
#
# Bend 2.0.40 discipline: callees are defined before their callers; mutual
# recursion between defs is impossible, so every walker is a single
# self-recursive def; computed values are never match scrutinees (parameter
# matches only).
# ==============================================================================

type WideCandidate is Data:
  WideCandidate{txid: +List<U32>, vout: U32, satoshis: U64.U64, script_pubkey: +List<U32>}

type WideBasket is Data:
  WideBasket{name: String, outputs: +List<WideCandidate>}

type WideWallet is Data:
  WideWallet{baskets: +List<WideBasket>}

# --- diagnostics for the checked paths ---

type AmountsError is Data:
  AmountOverflow{}
  ConflictingOutpoint{txid: +List<U32>, vout: U32}
  NameInvalid{}
  BasketNotFound{}
  MoveSourceMissing{}

def amounts_error_tag(+e: AmountsError) -> U32:
  match e:
    case AmountOverflow{}:
      1
    case ConflictingOutpoint{txid, vout}:
      2
    case NameInvalid{}:
      3
    case BasketNotFound{}:
      4
    case MoveSourceMissing{}:
      5

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def byte_eq.go(xs: +List<U32>, ys: +List<U32>) -> Bool:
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
          andb(U32.is_eq(h, h2), byte_eq.go(t, t2))

def byte_eq(+xs: +List<U32>, +ys: +List<U32>) -> Bool:
  byte_eq.go(xs, ys)

def string_eq.go(xs: String, ys: String) -> Bool:
  match xs:
    case SNil{}:
      match ys:
        case SNil{}:
          True{}
        case SCon{h, t}:
          False{}
    case SCon{Chr{x}, t}:
      match ys:
        case SNil{}:
          False{}
        case SCon{Chr{y}, t2}:
          andb(U32.is_eq(x, y), string_eq.go(t, t2))

def string_eq(+xs: String, +ys: String) -> Bool:
  string_eq.go(xs, ys)

# --------------------------------------------------------------------------
# Common integer/char helpers (callees first)
# --------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def islower(+c: U32) -> Bool:
  (U32.is_ge(c, 97) && U32.is_le(c, 122))

def isupper(+c: U32) -> Bool:
  (U32.is_ge(c, 65) && U32.is_le(c, 90))

def lower_char_pick(+is_up: Bool, +c: U32) -> U32:
  match is_up:
    case True{}:
      (c + 32 : U32)
    case False{}:
      c

def lower_char(+c: U32) -> U32:
  lower_char_pick(isupper(c), c)

# --------------------------------------------------------------------------
# BRC-46 name boundary: trim whitespace RUNS at both ends, keep internal
# spacing verbatim, lowercase ASCII letters only.
# --------------------------------------------------------------------------

def skip_leading(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{c}, t}:
      match c:
        case 32:
          skip_leading(t)
        case 9:
          skip_leading(t)
        case 10:
          skip_leading(t)
        case 13:
          skip_leading(t)
        case 11:
          skip_leading(t)
        case 12:
          skip_leading(t)
        case _:
          SCon{Chr{c}, t}

def collect_down(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, t}:
      collect_down(t, c <> acc)

def drop_leading_ws(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case x <> rest:
      match x:
        case 32:
          drop_leading_ws(rest)
        case 9:
          drop_leading_ws(rest)
        case 10:
          drop_leading_ws(rest)
        case 13:
          drop_leading_ws(rest)
        case 11:
          drop_leading_ws(rest)
        case 12:
          drop_leading_ws(rest)
        case _:
          x <> rest

def from_rev(+xs: +List<U32>, +acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case x <> rest:
      from_rev(rest, SCon{Chr{lower_char(x)}, acc})

# Exact BRC-46 normalization: leading/trailing whitespace runs consumed whole;
# internal spacing kept verbatim; lowercase ASCII letters.
def normalize_brc46_name(+s: String) -> String:
  from_rev(drop_leading_ws(collect_down(skip_leading(s), Nil{})), SNil{})

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> codepoints(t)

def list_len_u32_go(+xs: +List<U32>, +acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_u32_go(t, (1n + acc : Nat))

def list_len_u32(+xs: +List<U32>) -> Nat:
  list_len_u32_go(xs, 0n)

def utf8_byte_len_enc(enc: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<Nat>:
  match enc:
    case Done{bs}:
      Some{list_len_u32(bs)}
    case Fail{_}:
      None{}

def utf8_byte_len(+s: String) -> Maybe<Nat>:
  utf8_byte_len_enc(Common.utf8_encode(codepoints(s)))

def utf8_byte_len_ok(+n: Nat, +min_b: Nat, +max_b: Nat) -> Bool:
  (Nat.is_ge(n, min_b) && Nat.is_le(n, max_b))

def utf8_byte_len_ok_m(m: Maybe<Nat>, +min_b: Nat, +max_b: Nat) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{n}:
      utf8_byte_len_ok(n, min_b, max_b)

# Reserved-prefix predicate: the BRC-99 "p " permission-module prefix is
# rejected by this wallet; internal spacing keeps UTF-8 bytes for the rest.
def p_prefix(+s: String) -> Bool:
  match s:
    case SCon{Chr{112}, SCon{Chr{32}, rest}}:
      True{}
    case _:
      False{}

def valid_brc46_name_n(+n: String) -> Bool:
  (utf8_byte_len_ok_m(utf8_byte_len(n), 1n, 300n) && notb(p_prefix(n)))

def valid_brc46_name(+s: String) -> Bool:
  valid_brc46_name_n(normalize_brc46_name(s))

# --------------------------------------------------------------------------
# Wide candidate helpers (txid compared raw, vout U32, scripts raw)
# --------------------------------------------------------------------------

def cmp_is_eq(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case LT{}:
      False{}
    case GT{}:
      False{}

def wide_outpoint_eq(+a: WideCandidate, +b: WideCandidate) -> Bool:
  match a b:
    case WideCandidate{+tx1, v1, s1, sp1} WideCandidate{+tx2, v2, s2, sp2}:
      (byte_eq(tx1, tx2) && U32.is_eq(v1, v2))

def wide_candidate_eq(+a: WideCandidate, +b: WideCandidate) -> Bool:
  match a b:
    case WideCandidate{+tx1, v1, s1, sp1} WideCandidate{+tx2, v2, s2, sp2}:
      (andb(byte_eq(tx1, tx2), andb(U32.is_eq(v1, v2), andb(cmp_is_eq(U64.cmp_u64(s1, s2)), byte_eq(sp1, sp2)))))

def wide_candidate_satoshis(+c: WideCandidate) -> U64.U64:
  match c:
    case WideCandidate{txid, vout, satoshis, script_pubkey}:
      satoshis

def wide_candidate_txid(+c: WideCandidate) -> +List<U32>:
  match c:
    case WideCandidate{txid, vout, satoshis, script_pubkey}:
      txid

def wide_candidate_vout(+c: WideCandidate) -> U32:
  match c:
    case WideCandidate{txid, vout, satoshis, script_pubkey}:
      vout

def outpoint_matches(+txid: +List<U32>, +vout: U32, +h: WideCandidate) -> Bool:
  (byte_eq(txid, wide_candidate_txid(h)) && U32.is_eq(vout, wide_candidate_vout(h)))

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

# --------------------------------------------------------------------------
# contains_outpoint over a list (self-recursive with accumulator). The list
# is the leading parameter so the termination metric decreases; the flag is
# threaded last.
# --------------------------------------------------------------------------

def contains_outpoint(+xs: +List<WideCandidate>, +txid: +List<U32>, +vout: U32, +acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      contains_outpoint(t, txid, vout, or_bool(acc, outpoint_matches(txid, vout, h)))

def contains_wide_outpoint(+xs: +List<WideCandidate>, +txid: +List<U32>, +vout: U32) -> Bool:
  contains_outpoint(xs, txid, vout, False{})

# --------------------------------------------------------------------------
# Conflicting-outpoint detection (self-recursive, Maybe flag threaded last)
# --------------------------------------------------------------------------

def conflict_step(+same_outpoint: Bool, +same_candidate: Bool, +outer: WideCandidate, +h: WideCandidate) -> Maybe<AmountsError>:
  match same_outpoint:
    case False{}:
      None{}
    case True{}:
      match same_candidate:
        case True{}:
          None{}
        case False{}:
          Some{ConflictingOutpoint{wide_candidate_txid(outer), wide_candidate_vout(outer)}}

def scan_conflict(+outer: WideCandidate, +rest: +List<WideCandidate>, found: Maybe<AmountsError>) -> Maybe<AmountsError>:
  match rest:
    case Nil{}:
      found
    case h <> t:
      match found:
        case Some{e}:
          found
        case None{}:
          scan_conflict(outer, t, conflict_step(wide_outpoint_eq(outer, h), wide_candidate_eq(outer, h), outer, h))

def conflicting_wide_go(+candidates: +List<WideCandidate>, found: Maybe<AmountsError>) -> Maybe<AmountsError>:
  match candidates:
    case Nil{}:
      found
    case h <> t:
      match found:
        case Some{e}:
          found
        case None{}:
          conflicting_wide_go(t, scan_conflict(h, t, None{}))

def conflicting_wide(+candidates: +List<WideCandidate>) -> Maybe<AmountsError>:
  conflicting_wide_go(candidates, None{})

def keep_first_acc(+dup: Bool, +acc: +List<WideCandidate>, +h: WideCandidate) -> +List<WideCandidate>:
  match dup:
    case True{}:
      acc
    case False{}:
      List.append(&2, WideCandidate, acc, [h])

def keep_first(+xs: +List<WideCandidate>, +acc: +List<WideCandidate>) -> +List<WideCandidate>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      keep_first(t, keep_first_acc(contains_wide_outpoint(acc, wide_candidate_txid(h), wide_candidate_vout(h)), acc, h))

def dedup_wide_go(m: Maybe<AmountsError>, +candidates: +List<WideCandidate>) -> Result<&2, &2, AmountsError, +List<WideCandidate>>:
  match m:
    case Some{e}:
      Fail{e}
    case None{}:
      Done{keep_first(candidates, Nil{})}

def dedup_wide(+candidates: +List<WideCandidate>) -> Result<&2, &2, AmountsError, +List<WideCandidate>>:
  dedup_wide_go(conflicting_wide(candidates), candidates)

# --------------------------------------------------------------------------
# Checked U64 totals
# --------------------------------------------------------------------------

def sum_wide_go(+xs: +List<WideCandidate>, r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, U64.AmountError, U64.U64>:
  match xs:
    case Nil{}:
      r
    case h <> t:
      match r:
        case Fail{e}:
          r
        case Done{sum}:
          sum_wide_go(t, U64.add(sum, wide_candidate_satoshis(h)))

def sum_wide(+candidates: +List<WideCandidate>) -> Result<&2, &2, U64.AmountError, U64.U64>:
  sum_wide_go(candidates, Done{U64.U64{0, 0}})

def collect_wide(+baskets: +List<WideBasket>, +acc: +List<WideCandidate>) -> +List<WideCandidate>:
  match baskets:
    case Nil{}:
      acc
    case h <> t:
      match h:
        case WideBasket{name, +outputs}:
          collect_wide(t, List.append(&2, WideCandidate, acc, outputs))

def dedup_fin(+candidates: +List<WideCandidate>) -> Result<&2, &2, AmountsError, +List<WideCandidate>>:
  dedup_wide(candidates)

def wide_balance_deduped_go(tot: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, AmountsError, U64.U64>:
  match tot:
    case Done{total}:
      Done{total}
    case Fail{_}:
      Fail{AmountOverflow{}}

def wide_balance_deduped(+unique: +List<WideCandidate>) -> Result<&2, &2, AmountsError, U64.U64>:
  wide_balance_deduped_go(sum_wide(unique))

def wide_balance_collected_go(deduped: Result<&2, &2, AmountsError, +List<WideCandidate>>) -> Result<&2, &2, AmountsError, U64.U64>:
  match deduped:
    case Fail{e}:
      Fail{e}
    case Done{unique}:
      wide_balance_deduped(unique)

def wide_balance_collected(+collected: +List<WideCandidate>) -> Result<&2, &2, AmountsError, U64.U64>:
  wide_balance_collected_go(dedup_fin(collected))

def wide_balance(+wallet: WideWallet) -> Result<&2, &2, AmountsError, U64.U64>:
  match wallet:
    case WideWallet{baskets}:
      wide_balance_collected(collect_wide(baskets, Nil{}))

# --------------------------------------------------------------------------
# State helpers for the insert/remove walkers: Bend forbids mutual recursion
# between defs, so branch decisions are made by predefined pure step defs and
# the self-recursive walkers thread lists/flags as trailing parameters.
# --------------------------------------------------------------------------

def basket_name_of(+b: WideBasket) -> String:
  match b:
    case WideBasket{name, outputs}:
      name

def contains_candidate(+outputs: +List<WideCandidate>, +candidate: WideCandidate, +found: Bool) -> Bool:
  match outputs:
    case Nil{}:
      found
    case h <> t:
      match found:
        case True{}:
          True{}
        case False{}:
          contains_candidate(t, candidate, or_bool(found, wide_candidate_eq(h, candidate)))

def basket_hits(+same: Bool, +outputs: +List<WideCandidate>, +candidate: WideCandidate) -> Bool:
  match same:
    case True{}:
      contains_candidate(outputs, candidate, False{})
    case False{}:
      False{}

# --------------------------------------------------------------------------
# has_wide_basket — self-recursive; flag threaded last
# --------------------------------------------------------------------------

def has_wide_basket(+baskets: +List<WideBasket>, +name: String, +found: Bool) -> Bool:
  match baskets:
    case Nil{}:
      found
    case h <> t:
      match h:
        case WideBasket{bname, outputs}:
          match found:
            case True{}:
              True{}
            case False{}:
              has_wide_basket(t, name, or_bool(found, string_eq(bname, name)))

def has_wide_basket_bool(+baskets: +List<WideBasket>, +name: String) -> Bool:
  has_wide_basket(baskets, name, False{})

# --------------------------------------------------------------------------
# place_head/place_tail: one basket element at a time while walking; the
# 'placed' flag prevents a second rebuild once the candidate was inserted.
# --------------------------------------------------------------------------

def place_head_fresh(+same: Bool, +bname: String, +outputs: +List<WideCandidate>, +candidate: WideCandidate) -> WideBasket:
  match same:
    case True{}:
      WideBasket{bname, List.append(&2, WideCandidate, outputs, [candidate])}
    case False{}:
      WideBasket{bname, outputs}

def place_head(+placed: Bool, +same: Bool, +bname: String, +outputs: +List<WideCandidate>, +candidate: WideCandidate) -> WideBasket:
  match placed:
    case True{}:
      WideBasket{bname, outputs}
    case False{}:
      place_head_fresh(same, bname, outputs, candidate)

def place_tail(+placed: Bool, +name: String, +candidate: WideCandidate, +acc: +List<WideBasket>) -> +List<WideBasket>:
  match placed:
    case True{}:
      acc
    case False{}:
      List.append(&2, WideBasket, acc, [WideBasket{name, List.append(&2, WideCandidate, Nil{}, [candidate])}])

def place_wide_baskets(+baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate, +acc: +List<WideBasket>, +placed: Bool) -> +List<WideBasket>:
  match baskets:
    case Nil{}:
      place_tail(placed, name, candidate, acc)
    case h <> t:
      match h:
        case WideBasket{bname, outputs}:
          place_wide_baskets(t, name, candidate, List.append(&2, WideBasket, acc, [place_head(placed, string_eq(bname, name), bname, outputs, candidate)]), or_bool(placed, string_eq(bname, name)))

def put_basket(+baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate) -> +List<WideBasket>:
  place_wide_baskets(baskets, name, candidate, Nil{}, False{})

# --------------------------------------------------------------------------
# insert_output — normalize the name; an invalid name leaves the wallet
# unchanged (explicit no-op, never a silent drop).
# --------------------------------------------------------------------------

def insert_output_named(+wallet: WideWallet, +name: String, +candidate: WideCandidate) -> WideWallet:
  match wallet:
    case WideWallet{baskets}:
      WideWallet{put_basket(baskets, name, candidate)}

def insert_output_go(+valid: Bool, +wallet: WideWallet, +name: String, +candidate: WideCandidate) -> WideWallet:
  match valid:
    case False{}:
      wallet
    case True{}:
      insert_output_named(wallet, normalize_brc46_name(name), candidate)

def insert_output(+wallet: WideWallet, +name: String, +candidate: WideCandidate) -> WideWallet:
  insert_output_go(valid_brc46_name(name), wallet, name, candidate)

def insert_output_checked.name(valid: Bool, wallet: WideWallet, name: String, candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match valid:
    case False{}:
      Fail{NameInvalid{}}
    case True{}:
      Done{insert_output_named(wallet, normalize_brc46_name(name), candidate)}

def insert_output_checked(wallet: WideWallet, +name: String, candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  insert_output_checked.name(valid_brc46_name(name), wallet, name, candidate)

# --------------------------------------------------------------------------
# remove_wide_candidates — drop records identical to the candidate
# --------------------------------------------------------------------------

def remove_wide_candidates_pass(+drop: Bool, +h: WideCandidate, +acc: +List<WideCandidate>) -> +List<WideCandidate>:
  match drop:
    case True{}:
      acc
    case False{}:
      List.append(&2, WideCandidate, acc, [h])

def remove_wide_candidates(+outputs: +List<WideCandidate>, +candidate: WideCandidate, +acc: +List<WideCandidate>) -> +List<WideCandidate>:
  match outputs:
    case Nil{}:
      acc
    case h <> t:
      remove_wide_candidates(t, candidate, remove_wide_candidates_pass(wide_candidate_eq(h, candidate), h, acc))

# --------------------------------------------------------------------------
# remove_wide_basket — drop the candidate's records from the named basket;
# other baskets and their order preserved.
# --------------------------------------------------------------------------

def rm_head(+same: Bool, +bname: String, +outputs: +List<WideCandidate>, +candidate: WideCandidate) -> WideBasket:
  match same:
    case True{}:
      WideBasket{bname, remove_wide_candidates(outputs, candidate, Nil{})}
    case False{}:
      WideBasket{bname, outputs}

def remove_wide_basket_go(+baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate, +acc: +List<WideBasket>) -> +List<WideBasket>:
  match baskets:
    case Nil{}:
      acc
    case h <> t:
      match h:
        case WideBasket{bname, outputs}:
          remove_wide_basket_go(t, name, candidate, List.append(&2, WideBasket, acc, [rm_head(string_eq(bname, name), bname, outputs, candidate)]))

def remove_wide_basket(+baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate) -> +List<WideBasket>:
  remove_wide_basket_go(baskets, name, candidate, Nil{})

def remove_output_named(+wallet: WideWallet, +name: String, +candidate: WideCandidate) -> WideWallet:
  match wallet:
    case WideWallet{baskets}:
      WideWallet{remove_wide_basket(baskets, name, candidate)}

def remove_output_go(+valid: Bool, +wallet: WideWallet, +name: String, +candidate: WideCandidate) -> WideWallet:
  match valid:
    case False{}:
      wallet
    case True{}:
      remove_output_named(wallet, normalize_brc46_name(name), candidate)

def remove_output(+wallet: WideWallet, +name: String, +candidate: WideCandidate) -> WideWallet:
  remove_output_go(valid_brc46_name(name), wallet, name, candidate)

def remove_output_checked.name(valid: Bool, wallet: WideWallet, name: String, candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match valid:
    case False{}:
      Fail{NameInvalid{}}
    case True{}:
      Done{remove_output_named(wallet, normalize_brc46_name(name), candidate)}

def remove_output_checked(wallet: WideWallet, +name: String, candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  remove_output_checked.name(valid_brc46_name(name), wallet, name, candidate)

# --------------------------------------------------------------------------
# has_candidate — is the candidate present in the named basket?
# --------------------------------------------------------------------------

def has_candidate(+baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate, +found: Bool) -> Bool:
  match baskets:
    case Nil{}:
      found
    case h <> t:
      match h:
        case WideBasket{bname, outputs}:
          match found:
            case True{}:
              True{}
            case False{}:
              has_candidate(t, name, candidate, or_bool(found, basket_hits(string_eq(bname, name), outputs, candidate)))

def has_candidate_bool(+baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate) -> Bool:
  has_candidate(baskets, name, candidate, False{})

# --------------------------------------------------------------------------
# take_output — remove from one basket; Fail MoveSourceMissing if absent
# --------------------------------------------------------------------------

def take_output_scan3(+found_candidate: Bool, +baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match found_candidate:
    case False{}:
      Fail{MoveSourceMissing{}}
    case True{}:
      Done{WideWallet{remove_wide_basket(baskets, name, candidate)}}

def take_output_scan2(+found_baskets: Bool, +baskets: +List<WideBasket>, +name: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match found_baskets:
    case False{}:
      Fail{MoveSourceMissing{}}
    case True{}:
      take_output_scan3(has_candidate_bool(baskets, name, candidate), baskets, name, candidate)

def take_output_named(+wallet: WideWallet, +name: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match wallet:
    case WideWallet{baskets}:
      take_output_scan2(has_wide_basket_bool(baskets, name), baskets, name, candidate)

def take_output_go(+valid: Bool, +wallet: WideWallet, +name: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match valid:
    case False{}:
      Fail{NameInvalid{}}
    case True{}:
      take_output_named(wallet, normalize_brc46_name(name), candidate)

def take_output(+wallet: WideWallet, +name: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  take_output_go(valid_brc46_name(name), wallet, name, candidate)

# --------------------------------------------------------------------------
# move_output — the record leaves the source basket and is appended to the
# target basket exactly once; the checked total is conserved.
# --------------------------------------------------------------------------

def move_output_route(took: Result<&2, &2, AmountsError, WideWallet>, +to: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match took:
    case Fail{e}:
      Fail{e}
    case Done{w1}:
      insert_output_checked(w1, to, candidate)

def move_output_take(+wallet: WideWallet, +from: String, +to: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  move_output_route(take_output(wallet, from, candidate), to, candidate)

def move_output_validate(+valid_from: Bool, +wallet: WideWallet, +from: String, +to: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match valid_from:
    case False{}:
      Fail{NameInvalid{}}
    case True{}:
      move_output_take(wallet, from, to, candidate)

def move_output_from(+wallet: WideWallet, +from: String, +to: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  move_output_validate(valid_brc46_name(from), wallet, from, to, candidate)

def move_output_go(+valid_to: Bool, +wallet: WideWallet, +from: String, +to: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  match valid_to:
    case False{}:
      Fail{NameInvalid{}}
    case True{}:
      move_output_from(wallet, from, to, candidate)

def move_output(+wallet: WideWallet, +from: String, +to: String, +candidate: WideCandidate) -> Result<&2, &2, AmountsError, WideWallet>:
  move_output_go(valid_brc46_name(to), wallet, from, to, candidate)

# --------------------------------------------------------------------------
# Compatibility adapters to the legacy toy records (Nat satoshis). Bounded
# to values < 2^32 satoshis (the legacy toy path).
# --------------------------------------------------------------------------

def nat_to_u64_bounded(+ok: Bool, +n: Nat) -> Maybe<U64.U64>:
  match ok:
    case False{}:
      None{}
    case True{}:
      Some{U64.U64{U32.from_nat(n), 0}}

def nat_to_u64(+n: Nat) -> Maybe<U64.U64>:
  nat_to_u64_bounded(Nat.is_le(n, 4294967295n), n)

# Compatibility bound helper: 2^32 as a Nat without materializing a giant
# unary value in the source. `U64.U64{lo,hi}` construction never forces the
# argument of a zero multiplicand (Nat.mul(0n, x) does not reduce x), and no
# law reduces this against a giant input. This remains O(hi * lo) for nonzero
# hi limbs, which is inherent to unary conversion and unused by checked totals.
def two_pow_32() -> Nat:
  (4294967295n + 1n : Nat)

def u64_to_nat(+x: U64.U64) -> Nat:
  match x:
    case U64.U64{+lo, +hi}:
      Nat.add(U32.to_nat(lo), Nat.mul(U32.to_nat(hi), two_pow_32()))

def from_legacy_candidate_go(m: Maybe<U64.U64>, +txid: +List<U32>, +vout: U32, +script_pubkey: +List<U32>) -> Maybe<WideCandidate>:
  match m:
    case None{}:
      None{}
    case Some{satoshis}:
      Some{WideCandidate{txid, vout, satoshis, script_pubkey}}

def from_legacy_fields(+txid: +List<U32>, +vout: U32, +satoshis: Nat, +script_pubkey: +List<U32>) -> Maybe<WideCandidate>:
  from_legacy_candidate_go(nat_to_u64(satoshis), txid, vout, script_pubkey)
