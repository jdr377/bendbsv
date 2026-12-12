import Base
import ../primitives/u64.bend as U64
import ./method_types.bend as Methods
import ./permissions.bend as WP

# ==============================================================================
# BRC-100 listOutputs/listActions + BRC-112 balance basket queries
#           (bsv-plan-wallet-queries)
# References: ReferenceRepos/BRCs/wallet/0100.md (BRC-100 schemas; the pinned
#             interface100.bend shapes are the source of typed records)
#             ReferenceRepos/BRCs/wallet/0112.md (BRC-112 balance extension)
#             ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#
# WHAT THIS MODULE IS
#   * Pure, deterministic basket/label/output identity filters, balance sums,
#     action label/time/status filters and pagination over CALLER-SUPPLIED
#     records. This module never reaches storage, peers or the chain.
#   * Every public entrypoint is permission-gated: the host's permission
#     decision (computed with pkgs/wallet/permissions.bend) is checked before
#     any row, total, or balance leaves the boundary. Absent/denied decisions
#     return the same shape with zero rows and zeroed totals.
#   * Absence versus empty filter lists is distinguished (absent = no filter;
#     empty list = matches nothing), as are time windows (inclusive bounds),
#     tag query modes (any/all) and deterministic offset pagination.
#   * BRC-112: a basket name starting with `balance ` re-purposes the result
#     to report the exact U64 sum of matching outputs; limit/offset are
#     ignored per spec; module (`p <module>`) balances are rejected.
#   * Spendability (BRC-100 listOutputs / BRC-112): ordinary listOutputs and
#     BRC-112 balance queries exclude any OutputRow with spendable == False{}
#     before deduplication and checked U64 accumulation. Non-spendable rows
#     cannot appear in returned pages, cannot shadow a spendable row with the
#     same outpoint, and cannot contribute to totals or overflow.
#   * Totals across the 32-bit boundary are exact (U64 with carry reporting);
#     overflow is an explicit error, never a wrap or saturation.
#
# WHAT THIS MODULE IS NOT
#   * No storage reads, writes or caches; the caller supplies rows.
#   * No proof of unspent outputs; a record query never proves chain state.
#   * No tag/label normalization; tag/label bytes are caller-supplied
#     caller-credentialed claims matched bytewise.
#   * No network, no UI; the permission decision itself is computed in
#     permissions.bend over the supplied canonical grants.
# ==============================================================================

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

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def imp_bool(+a: Bool, +b: Bool) -> Bool:
  or_bool(notb(a), b)

def u64_eq.chk(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_lt.chk(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_ge.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case EQ{}:
      True{}
    case _:
      False{}

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def bytes_eq_go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq_go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_starts_with_go(+bs: +List<U32>, +pre: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      match pre:
        case Nil{}:
          acc
        case _:
          False{}
    case +bh <> bt:
      match pre:
        case Nil{}:
          acc
        case Con{+ph, pt}:
          bytes_starts_with_go(bt, pt, andb(acc, U32.is_eq(bh, ph)))

def drop_prefix(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_prefix(p, t)

def list_len.go(+xs: +List<U32>, n: Nat) -> Nat:
  match xs:
    case Nil{}:
      n
    case +_ <> t:
      list_len.go(t, (n + 1n : Nat))

def list_len(+xs: +List<U32>) -> Nat:
  list_len.go(xs, 0n)

# ==============================================================================
# Record types (caller-supplied; rows are honest inputs, never inputs to be
# re-read)
# ==============================================================================

type PairKey is Data:
  PairKey{txid: +List<U32>, index: U32}

type TagMode is Data:
  TagAny{}
  TagAll{}

type OutputRow is Data:
  OutputRow{outpoint_txid: +List<U32>, out_index: U32, basket: +List<U32>, tags: +List<+List<U32>>, satoshis: U64.U64, spendable: Bool, created_at_s: U64.U64}

type HistoryInput is Data:
  HistoryInput{sourceOutpoint: String, sourceSatoshis: U64.U64, +sourceLockingScript: Maybe<&2, String>, +unlockingScript: Maybe<&2, String>, inputDescription: String, sequenceNumber: U32}

type HistoryOutput is Data:
  HistoryOutput{satoshis: U64.U64, +lockingScript: Maybe<&2, String>, spendable: Bool, +customInstructions: Maybe<&2, String>, +tags: +List<String>, outputIndex: U32, outputDescription: String, basket: String}

type ActionHistory is Data:
  ActionHistory{outgoing: Bool, description: String, version: U32, lock_time: U32, inputs: +List<HistoryInput>, outputs: +List<HistoryOutput>}

type ActionRow is Data:
  ActionRow{id: +List<U32>, labels: +List<+List<U32>>, satoshis: U64.U64, created_at_s: U64.U64, status: Methods.ActionStatus, history: ActionHistory}

type OutputFilter is Data:
  OutFilter{basket: Maybe<&2, +List<U32>>, tags: Maybe<&2, +List<+List<U32>>>, mode: TagMode, min_time: Maybe<&2, U64.U64>, max_time: Maybe<&2, U64.U64>}

type ActionFilter is Data:
  ActFilter{labels: Maybe<&2, +List<+List<U32>>>, mode: TagMode, min_time: Maybe<&2, U64.U64>, max_time: Maybe<&2, U64.U64>, status: Maybe<&2, Methods.ActionStatus>}

type ListOutputsQuery is Data:
  Query100{filter: OutputFilter, limit: U32, offset: U32, perm: WP.WalletDecision}
  QueryNewest{filter: OutputFilter, limit: U32, offset: U32, perm: WP.WalletDecision}

def output_query(newest: Bool, filter: OutputFilter, limit: U32, offset: U32, perm: WP.WalletDecision) -> ListOutputsQuery:
  match newest:
    case True{}: QueryNewest{filter, limit, offset, perm}
    case False{}: Query100{filter, limit, offset, perm}

type ListActionsQuery is Data:
  QueryA100{filter: ActionFilter, limit: U32, offset: U32, perm: WP.WalletDecision}

type BasketBalanceRequest is Data:
  BasketBalance100{filter: OutputFilter, perm: WP.WalletDecision}

type QueryOutcome is Data:
  OutcomeOk{rows: +List<OutputRow>, total: Nat, satoshis: U64.U64}
  BalanceOk{satoshis: U64.U64}
  QueryDenied{reason: String}
  QueryError{reason: String}

type ActionOutcome is Data:
  OutcomeOkA{rows: +List<ActionRow>, total: Nat, satoshis: U64.U64}
  QueryDeniedA{reason: String}
  QueryErrorA{reason: String}

def perm_allowed.go(+d: WP.WalletDecision) -> String:
  match d:
    case WP.PermitAuthorized{reason}:
      reason
    case WP.PermitDenied{reason}:
      reason
    case WP.PermitPromptRequired{reason}:
      reason
    case WP.PermitUnknownExtension{reason}:
      reason

def perm_is_authorized_go(+d: WP.WalletDecision, +reason: String) -> Bool:
  match d:
    case WP.PermitAuthorized{_}:
      True{}
    case _:
      False{}

def perm_reason(+d: WP.WalletDecision) -> String:
  perm_allowed.go(d)

# --------------------------------------------------------------------------
# Filters
# --------------------------------------------------------------------------

def status_name(+s: Methods.ActionStatus) -> String:
  match s:
    case Methods.ActionCompleted{}:
      "completed"
    case Methods.ActionUnprocessed{}:
      "unprocessed"
    case Methods.ActionSending{}:
      "sending"
    case Methods.ActionUnproven{}:
      "unproven"
    case Methods.ActionUnsigned{}:
      "unsigned"
    case Methods.ActionNoSend{}:
      "no-send"
    case Methods.ActionNonFinal{}:
      "non-final"
    case Methods.ActionFailed{}:
      "failed"

def maybe_none_64(+x: Maybe<&2, U64.U64>) -> Bool:
  match x:
    case None{}:
      True{}
    case _:
      False{}

def maybe_val_64(+x: Maybe<&2, U64.U64>) -> U64.U64:
  match x:
    case Some{v}:
      v
    case None{}:
      u64_zero()

# A row matches the time window iff min and max are both either absent or
# inclusive bounds on created_at_s (U64 compares; no Nat conversion).

def time_match_min(min_ok: Bool, min_unset: Bool) -> Bool:
  match min_unset:
    case True{}:
      True{}
    case False{}:
      min_ok

def time_match_max(max_ok: Bool, max_unset: Bool) -> Bool:
  match max_unset:
    case True{}:
      True{}
    case False{}:
      max_ok

# --------------------------------------------------------------------------
# Row selection: absent filter = no filter; empty list = matches nothing.
# --------------------------------------------------------------------------

def row_tags_of(+row: OutputRow) -> +List<+List<U32>>:
  match row:
    case OutputRow{_, _, _, tags, _, _, _}:
      tags

def row_time_of(+row: OutputRow) -> U64.U64:
  match row:
    case OutputRow{_, _, _, _, _, _, created}:
      created

def basket_of(+row: OutputRow) -> +List<U32>:
  match row:
    case OutputRow{_, _, b, _, _, _, _}:
      b

def row_spendable_of(+row: OutputRow) -> Bool:
  match row:
    case OutputRow{_, _, _, _, _, spendable, _}:
      spendable

def all_spendable(+rows: +List<OutputRow>) -> Bool:
  match rows:
    case Nil{}:
      True{}
    case +h <> t:
      andb(row_spendable_of(h), all_spendable(t))

def filter_spendable_step(+h: OutputRow, spendable: Bool, +rest: +List<OutputRow>) -> +List<OutputRow>:
  match spendable:
    case True{}:
      Con{h, rest}
    case False{}:
      rest

def filter_spendable(+rows: +List<OutputRow>) -> +List<OutputRow>:
  match rows:
    case Nil{}:
      Nil{}
    case +h <> t:
      filter_spendable_step(h, row_spendable_of(h), filter_spendable(t))

def outcome_rows_spendable(+o: QueryOutcome) -> Bool:
  match o:
    case OutcomeOk{rows, _, _}:
      all_spendable(rows)
    case BalanceOk{_}:
      True{}
    case QueryDenied{_}:
      True{}
    case QueryError{_}:
      True{}

def action_labels_of(+row: ActionRow) -> +List<+List<U32>>:
  match row:
    case ActionRow{_, labels, _, _, _, _}:
      labels

def action_time_of(+row: ActionRow) -> U64.U64:
  match row:
    case ActionRow{_, _, _, t, _, _}:
      t

def action_status_of(+row: ActionRow) -> Methods.ActionStatus:
  match row:
    case ActionRow{_, _, _, _, s, _}:
      s

def balance_prefix() -> +List<U32>:
  [98, 97, 108, 97, 110, 99, 101, 32]

def strip_balance(+basket: +List<U32>) -> +List<U32>:
  drop_prefix(8n, basket)

def is_112(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      U32.is_eq(h, 112)

def is_32(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      U32.is_eq(h, 32)

def p_space_rest(+rest: +List<U32>) -> Bool:
  is_32(rest)

# --------------------------------------------------------------------------
# Dedup by outpoint (first wins); rows are counted after dedup
# --------------------------------------------------------------------------

def pair_key(+row: OutputRow) -> PairKey:
  match row:
    case OutputRow{txid, i, _, _, _, _, _}:
      PairKey{txid, i}

def output_satoshis_of(+h: OutputRow) -> U64.U64:
  match h:
    case OutputRow{_, _, _, _, amount, _, _}:
      amount

def action_satoshis_of(+h: ActionRow) -> U64.U64:
  match h:
    case ActionRow{_, _, amount, _, _, _}:
      amount

def answer_balance(+satoshis: U64.U64, ovf: Bool) -> QueryOutcome:
  match ovf:
    case True{}:
      QueryError{"balance overflow"}
    case False{}:
      BalanceOk{satoshis}

def filter_balance_target(+filter: OutputFilter, +target: +List<U32>) -> OutputFilter:
  match filter:
    case OutFilter{_, tags, mode, min_time, max_time}:
      OutFilter{Some{target}, tags, mode, min_time, max_time}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def u64_lt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def u64_le(+a: U64.U64, +b: U64.U64) -> Bool:
  or_bool(u64_lt(a, b), u64_eq(a, b))

def u64_ge(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_ge.chk(U64.cmp_u64(a, b))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq_go(a, b, True{})

def bytes_starts_with(+bs: +List<U32>, +pre: +List<U32>) -> Bool:
  bytes_starts_with_go(bs, pre, True{})

def perm_is_authorized(+d: WP.WalletDecision) -> Bool:
  perm_is_authorized_go(d, perm_allowed.go(d))

def status_eq(+a: Methods.ActionStatus, +b: Methods.ActionStatus) -> Bool:
  String.eq(status_name(a), status_name(b))

def time_match_step(min_ok: Bool, max_ok: Bool, min_unset: Bool, max_unset: Bool) -> Bool:
  andb(time_match_min(min_ok, min_unset), time_match_max(max_ok, max_unset))

def has_tag_any.go(+row_tags: +List<+List<U32>>, +target: +List<U32>, hit: Bool) -> Bool:
  match row_tags:
    case Nil{}:
      hit
    case +t <> rest:
      has_tag_any.go(rest, target, or_bool(hit, bytes_eq(t, target)))

def has_tag_any(+row_tags: +List<+List<U32>>, +target: +List<U32>) -> Bool:
  has_tag_any.go(row_tags, target, False{})

def tag_all_match.go(+row_tags: +List<+List<U32>>, +query_tags: +List<+List<U32>>, ok: Bool) -> Bool:
  match query_tags:
    case Nil{}:
      ok
    case +h <> t:
      tag_all_match.go(row_tags, t, andb(ok, has_tag_any(row_tags, h)))

def tag_all_match(+row_tags: +List<+List<U32>>, +query_tags: +List<+List<U32>>) -> Bool:
  match query_tags:
    case Nil{}:
      False{}
    case _:
      tag_all_match.go(row_tags, query_tags, True{})

def basket_match_go(+row_b: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq(row_b, b)

def status_match_opt(+row_status: Methods.ActionStatus, +status: Maybe<&2, Methods.ActionStatus>) -> Bool:
  match status:
    case None{}:
      True{}
    case Some{s}:
      status_eq(row_status, s)


# --------------------------------------------------------------------------
# BRC-112 balance prefix: `balance <target>`; module balances rejected (BRC-99)
# --------------------------------------------------------------------------

def has_balance_prefix(+basket: +List<U32>) -> Bool:
  bytes_starts_with(basket, balance_prefix())

def p_space_head(at_112: Bool, +bs: +List<U32>) -> Bool:
  match at_112:
    case True{}:
      p_space_rest(drop_prefix(1n, bs))
    case False{}:
      False{}

def pair_eq2(+at: +List<U32>, ai: U32, +bt: +List<U32>, bi: U32) -> Bool:
  andb(bytes_eq(at, bt), U32.is_eq(ai, bi))

def time_in_window_go(+row_t: U64.U64, min_unset: Bool, +min_t: U64.U64, max_unset: Bool, +max_t: U64.U64) -> Bool:
  time_match_step(u64_ge(row_t, min_t), u64_le(row_t, max_t), min_unset, max_unset)

def tag_any_matched.go(+row_tags: +List<+List<U32>>, +q: +List<+List<U32>>, hit: Bool) -> Bool:
  match q:
    case Nil{}:
      hit
    case +h <> t:
      tag_any_matched.go(row_tags, t, or_bool(hit, has_tag_any(row_tags, h)))

def tag_any_match(+row_tags: +List<+List<U32>>, +query_tags: +List<+List<U32>>) -> Bool:
  tag_any_matched.go(row_tags, query_tags, False{})

def basket_match(+row: OutputRow, +basket: Maybe<&2, +List<U32>>) -> Bool:
  match basket:
    case None{}:
      True{}
    case Some{b}:
      basket_match_go(basket_of(row), b)

def p_space_starts(+bs: +List<U32>) -> Bool:
  p_space_head(is_112(bs), bs)

def pair_eq(+a: PairKey, +b: PairKey) -> Bool:
  match a:
    case PairKey{at, ai}:
      match b:
        case PairKey{bt, bi}:
          pair_eq2(at, ai, bt, bi)

def outpoint_dup(+pairs: +List<PairKey>, +key: PairKey, seen: Bool) -> Bool:
  match pairs:
    case Nil{}:
      seen
    case +p <> t:
      outpoint_dup(t, key, or_bool(seen, pair_eq(p, key)))

def list_outputs_str(+o: QueryOutcome) -> String:
  match o:
    case OutcomeOk{_, _, _}:
      "ok"
    case BalanceOk{_}:
      "balance-ok"
    case QueryDenied{reason}:
      "denied:" ++ reason
    case QueryError{reason}:
      "error:" ++ reason

def list_actions_str(+o: ActionOutcome) -> String:
  match o:
    case OutcomeOkA{_, _, _}:
      "ok"
    case QueryDeniedA{reason}:
      "denied:" ++ reason
    case QueryErrorA{reason}:
      "error:" ++ reason

def time_in_window(+row_t: U64.U64, +min_time: Maybe<&2, U64.U64>, +max_time: Maybe<&2, U64.U64>) -> Bool:
  time_in_window_go(row_t, maybe_none_64(min_time), maybe_val_64(min_time), maybe_none_64(max_time), maybe_val_64(max_time))

def tag_list_match(+row_tags: +List<+List<U32>>, +query_tags: +List<+List<U32>>, mode: TagMode) -> Bool:
  match mode:
    case TagAny{}:
      tag_any_match(row_tags, query_tags)
    case TagAll{}:
      tag_all_match(row_tags, query_tags)

def labels_match(+row_labels: +List<+List<U32>>, +query_labels: Maybe<&2, +List<+List<U32>>>, mode: TagMode) -> Bool:
  match query_labels:
    case None{}:
      True{}
    case Some{q}:
      match q:
        case Nil{}:
          False{}
        case _:
          tag_list_match(row_labels, q, mode)

def tags_match_opt(+row_tags: +List<+List<U32>>, +tags: Maybe<&2, +List<+List<U32>>>, mode: TagMode) -> Bool:
  match tags:
    case None{}:
      True{}
    case Some{q}:
      match q:
        case Nil{}:
          False{}
        case _:
          tag_list_match(row_tags, q, mode)

def action_filter_match(+row: ActionRow, +filter: ActionFilter) -> Bool:
  match filter:
    case ActFilter{labels, mode, min_time, max_time, status}:
      andb(andb(labels_match(action_labels_of(row), labels, mode), time_in_window(action_time_of(row), min_time, max_time)),
           status_match_opt(action_status_of(row), status))

def output_filter_match_fields(+row: OutputRow, +filter: OutputFilter) -> Bool:
  match filter:
    case OutFilter{basket, tags, mode, min_time, max_time}:
      andb(andb(basket_match(row, basket), tags_match_opt(row_tags_of(row), tags, mode)),
           time_in_window(row_time_of(row), min_time, max_time))

def output_filter_match_spendable(+row: OutputRow, +filter: OutputFilter, spendable: Bool) -> Bool:
  match spendable:
    case True{}:
      output_filter_match_fields(row, filter)
    case False{}:
      False{}

def output_filter_match(+row: OutputRow, +filter: OutputFilter) -> Bool:
  output_filter_match_spendable(row, filter, row_spendable_of(row))

def basket_is_some(+b: Maybe<&2, +List<U32>>) -> Bool:
  match b:
    case Some{_}:
      True{}
    case None{}:
      False{}

def basket_val(+b: Maybe<&2, +List<U32>>) -> +List<U32>:
  match b:
    case Some{x}:
      x
    case None{}:
      Nil{}

type OutputSelect is Data:
  OutputSelect{rows: +List<OutputRow>, sum: U64.U64, overflowed: Bool}

def select_rows(+o: OutputSelect) -> +List<OutputRow>:
  match o:
    case OutputSelect{rows, _, _}:
      rows

def select_sum(+o: OutputSelect) -> U64.U64:
  match o:
    case OutputSelect{_, total, _}:
      total

def select_len(+o: OutputSelect) -> Nat:
  match o:
    case OutputSelect{rows, _, _}:
      List.length(&2, OutputRow, rows)

type ActionSelect is Data:
  ActionSelect{rows: +List<ActionRow>, sum: U64.U64, overflowed: Bool}

type SumPair is Data:
  SumPair{sum: U64.U64, ovf: Bool}

def query_balance_after(+rows: +List<OutputRow>, +picked: OutputSelect) -> QueryOutcome:
  match picked:
    case OutputSelect{selected, sum_v, ovf}:
      answer_balance(sum_v, ovf)

# --------------------------------------------------------------------------
# Selection pipeline: filter -> keep/deduplicate -> sum
# --------------------------------------------------------------------------

def sum_of_h(+sum_result: Result<&2, &2, U64.AmountError, U64.U64>, acc_sum: U64.U64, ovf: Bool) -> SumPair:
  match sum_result:
    case Done{v}:
      SumPair{v, ovf}
    case Fail{_}:
      SumPair{acc_sum, True{}}

type RowFlow is Data:
  RowFlow{rows: +List<OutputRow>, pairs: +List<PairKey>, sum: U64.U64, ovf: Bool}

def RowFlow.rows(+f: RowFlow) -> +List<OutputRow>:
  match f:
    case RowFlow{rows, _, _, _}:
      rows

def RowFlow.pairs(+f: RowFlow) -> +List<PairKey>:
  match f:
    case RowFlow{_, pairs, _, _}:
      pairs

def RowFlow.sum(+f: RowFlow) -> U64.U64:
  match f:
    case RowFlow{_, _, sum, _}:
      sum

def RowFlow.ovf(+f: RowFlow) -> Bool:
  match f:
    case RowFlow{_, _, _, ovf}:
      ovf

def fold_row_outputs_sum(+h: OutputRow, +acc: +List<OutputRow>, +pairs: +List<PairKey>, +acc_sum: U64.U64, ovf: Bool, +sum_result: Result<&2, &2, U64.AmountError, U64.U64>) -> RowFlow:
  match sum_result:
    case Done{v}:
      RowFlow{List.append(&2, OutputRow, acc, [h]), Con{pair_key(h), pairs}, v, ovf}
    case Fail{_}:
      RowFlow{List.append(&2, OutputRow, acc, [h]), Con{pair_key(h), pairs}, acc_sum, True{}}

type RowFlowA is Data:
  RowFlowA{rows: +List<ActionRow>, sum: U64.U64, ovf: Bool}

def RowFlowA.rows(+f: RowFlowA) -> +List<ActionRow>:
  match f:
    case RowFlowA{rows, _, _}:
      rows

def RowFlowA.sum(+f: RowFlowA) -> U64.U64:
  match f:
    case RowFlowA{_, sum, _}:
      sum

def RowFlowA.ovf(+f: RowFlowA) -> Bool:
  match f:
    case RowFlowA{_, _, ovf}:
      ovf

def fold_row_actions_sum(+h: ActionRow, +acc: +List<ActionRow>, acc_sum: U64.U64, ovf: Bool, sum_result: Result<&2, &2, U64.AmountError, U64.U64>) -> RowFlowA:
  match sum_result:
    case Done{v}:
      RowFlowA{List.append(&2, ActionRow, acc, [h]), v, ovf}
    case Fail{_}:
      RowFlowA{List.append(&2, ActionRow, acc, [h]), acc_sum, True{}}

def fold_row_outputs_dup(+h: OutputRow, +acc: +List<OutputRow>, +pairs: +List<PairKey>, +acc_sum: U64.U64, ovf: Bool, dup: Bool) -> RowFlow:
  match dup:
    case True{}:
      RowFlow{acc, pairs, acc_sum, ovf}
    case False{}:
      fold_row_outputs_sum(h, acc, pairs, acc_sum, ovf, U64.add(acc_sum, output_satoshis_of(h)))

def fold_row_actions_filter(+h: ActionRow, +filter: ActionFilter, +acc: +List<ActionRow>, +acc_sum: U64.U64, ovf: Bool, matched: Bool) -> RowFlowA:
  match matched:
    case True{}:
      fold_row_actions_sum(h, acc, acc_sum, ovf, U64.add(acc_sum, action_satoshis_of(h)))
    case False{}:
      RowFlowA{acc, acc_sum, ovf}

def fold_row_outputs_filter(+h: OutputRow, +filter: OutputFilter, +acc: +List<OutputRow>, +pairs: +List<PairKey>, acc_sum: U64.U64, ovf: Bool, matched: Bool) -> RowFlow:
  match matched:
    case True{}:
      fold_row_outputs_dup(h, acc, pairs, acc_sum, ovf, outpoint_dup(pairs, pair_key(h), False{}))
    case False{}:
      RowFlow{acc, pairs, acc_sum, ovf}

def fold_row_actions(+h: ActionRow, +filter: ActionFilter, +acc: +List<ActionRow>, +acc_sum: U64.U64, ovf: Bool) -> RowFlowA:
  fold_row_actions_filter(h, filter, acc, acc_sum, ovf, action_filter_match(h, filter))

def select_actions_go(+rows: +List<ActionRow>, +filter: ActionFilter, +acc: +List<ActionRow>, +acc_sum: U64.U64, +ovf: Bool) -> ActionSelect:
  match rows:
    case Nil{}:
      ActionSelect{acc, acc_sum, ovf}
    case +h <> t:
      select_actions_go(t, filter, RowFlowA.rows(fold_row_actions(h, filter, acc, acc_sum, ovf)), RowFlowA.sum(fold_row_actions(h, filter, acc, acc_sum, ovf)), RowFlowA.ovf(fold_row_actions(h, filter, acc, acc_sum, ovf)))

def select_actions(+rows: +List<ActionRow>, +filter: ActionFilter) -> ActionSelect:
  select_actions_go(rows, filter, Nil{}, u64_zero(), False{})

def fold_row_outputs(+h: OutputRow, +filter: OutputFilter, +acc: +List<OutputRow>, +pairs: +List<PairKey>, acc_sum: U64.U64, ovf: Bool) -> RowFlow:
  fold_row_outputs_filter(h, filter, acc, pairs, acc_sum, ovf, output_filter_match(h, filter))

def select_outputs_go(+rows: +List<OutputRow>, +filter: OutputFilter, +acc: +List<OutputRow>, +pairs: +List<PairKey>, +acc_sum: U64.U64, +ovf: Bool) -> OutputSelect:
  match rows:
    case Nil{}:
      OutputSelect{acc, acc_sum, ovf}
    case +h <> t:
      select_outputs_go(t, filter, RowFlow.rows(fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)), RowFlow.pairs(fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)), RowFlow.sum(fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)), RowFlow.ovf(fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)))

def select_outputs(+rows: +List<OutputRow>, +filter: OutputFilter) -> OutputSelect:
  select_outputs_go(rows, filter, Nil{}, Nil{}, u64_zero(), False{})

def paginate_outputs_go(+rows: +List<OutputRow>, room: Bool, skip: Bool, +offset: U32, +limit: U32, +index: U32, +emitted: U32, +acc: +List<OutputRow>) -> +List<OutputRow>:
  match rows:
    case Nil{}:
      acc
    case +h <> t:
      match room:
        case True{}:
          match skip:
            case True{}:
              paginate_outputs_go(t, U32.is_lt(emitted, limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), emitted, acc)
            case False{}:
              paginate_outputs_go(t, U32.is_lt(U32.add(emitted, 1), limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), U32.add(emitted, 1), List.append(&2, OutputRow, acc, [h]))
        case False{}:
          paginate_outputs_go(t, room, U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), emitted, acc)

def paginate_outputs(+rows: +List<OutputRow>, +offset: U32, +limit: U32) -> +List<OutputRow>:
  paginate_outputs_go(rows, U32.is_lt(0, limit), U32.is_lt(0, offset), offset, limit, 0, 0, Nil{})

def paginate_actions_go(+rows: +List<ActionRow>, room: Bool, skip: Bool, +offset: U32, +limit: U32, +index: U32, +emitted: U32, +acc: +List<ActionRow>) -> +List<ActionRow>:
  match rows:
    case Nil{}:
      acc
    case +h <> t:
      match room:
        case True{}:
          match skip:
            case True{}:
              paginate_actions_go(t, U32.is_lt(emitted, limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), emitted, acc)
            case False{}:
              paginate_actions_go(t, U32.is_lt(U32.add(emitted, 1), limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), U32.add(emitted, 1), List.append(&2, ActionRow, acc, [h]))
        case False{}:
          paginate_actions_go(t, room, U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), emitted, acc)

def paginate_actions(+rows: +List<ActionRow>, +offset: U32, +limit: U32) -> +List<ActionRow>:
  paginate_actions_go(rows, U32.is_lt(0, limit), U32.is_lt(0, offset), offset, limit, 0, 0, Nil{})

# Public entrypoints: permission first, always
# --------------------------------------------------------------------------

def answer_rows_total(+selected: +List<OutputRow>, +satoshis: U64.U64, limit: U32, offset: U32, ovf: Bool, total: Nat) -> QueryOutcome:
  match ovf:
    case True{}:
      QueryError{"balance overflow"}
    case False{}:
      OutcomeOk{paginate_outputs(selected, offset, limit), total, satoshis}

def answer_actions_total(+selected: +List<ActionRow>, +satoshis: U64.U64, limit: U32, offset: U32, ovf: Bool, total: Nat) -> ActionOutcome:
  match ovf:
    case True{}:
      QueryErrorA{"balance overflow"}
    case False{}:
      OutcomeOkA{paginate_actions(selected, offset, limit), total, satoshis}

# The host supplies stable oldest-first storage order. Reverse only the
# selected rows so duplicate resolution and totals never depend on direction.
def output_order(newest: Bool, rows: +List<OutputRow>) -> +List<OutputRow>:
  match newest:
    case False{}: rows
    case True{}: List.reverse(&2, OutputRow, rows)

def answer_rows_match(newest: Bool, limit: U32, offset: U32, +picked: OutputSelect) -> QueryOutcome:
  match picked:
    case OutputSelect{selected, sum_v, ovf}:
      answer_rows_total(output_order(newest, selected), sum_v, limit, offset, ovf, List.length(&2, OutputRow, selected))

def answer_actions_after(+picked: ActionSelect, limit: U32, offset: U32) -> ActionOutcome:
  match picked:
    case ActionSelect{selected, sum_v, ovf}:
      answer_actions_total(selected, sum_v, limit, offset, ovf, List.length(&2, ActionRow, selected))

def query_rows(newest: Bool, +filter: OutputFilter, limit: U32, offset: U32, +rows: +List<OutputRow>) -> QueryOutcome:
  answer_rows_match(newest, limit, offset, select_outputs(rows, filter))

def query_actions_gate(+filter: ActionFilter, limit: U32, offset: U32, +rows: +List<ActionRow>, +perm: WP.WalletDecision, allowed: Bool, +reason: String) -> ActionOutcome:
  match allowed:
    case True{}:
      answer_actions_after(select_actions(rows, filter), limit, offset)
    case False{}:
      QueryDeniedA{reason}

def answer_balance_match(+picked: OutputSelect) -> QueryOutcome:
  match picked:
    case OutputSelect{_, sum_v, ovf}:
      answer_balance(sum_v, ovf)

def query_100_actions(+query: ListActionsQuery, +rows: +List<ActionRow>) -> ActionOutcome:
  match query:
    case QueryA100{filter, limit, offset, perm}:
      query_actions_gate(filter, limit, offset, rows, perm, perm_is_authorized(perm), perm_reason(perm))

def query_balance_go(+filter: OutputFilter, +target: +List<U32>, +rows: +List<OutputRow>) -> QueryOutcome:
  answer_balance_match(select_outputs(rows, filter_balance_target(filter, target)))

def query_balance(+filter: OutputFilter, +b: +List<U32>, +rows: +List<OutputRow>, is_module: Bool) -> QueryOutcome:
  match is_module:
    case True{}:
      QueryError{"module balance unsupported"}
    case False{}:
      query_balance_go(filter, strip_balance(b), rows)

def query_with_basket(newest: Bool, +filter: OutputFilter, limit: U32, offset: U32, +rows: +List<OutputRow>, +b: +List<U32>, is_balance: Bool) -> QueryOutcome:
  match is_balance:
    case True{}:
      query_balance(filter, b, rows, p_space_starts(strip_balance(b)))
    case False{}:
      query_rows(newest, filter, limit, offset, rows)

def query_outputs_basket2(newest: Bool, +filter: OutputFilter, limit: U32, offset: U32, +rows: +List<OutputRow>, +basket: Maybe<&2, +List<U32>>, basket_set: Bool) -> QueryOutcome:
  match basket_set:
    case True{}:
      query_with_basket(newest, filter, limit, offset, rows, basket_val(basket), has_balance_prefix(basket_val(basket)))
    case False{}:
      query_rows(newest, filter, limit, offset, rows)

def query_outputs_basket(newest: Bool, +filter: OutputFilter, limit: U32, offset: U32, +rows: +List<OutputRow>) -> QueryOutcome:
  match filter:
    case OutFilter{basket, _, _, _, _}:
      query_outputs_basket2(newest, filter, limit, offset, rows, basket, basket_is_some(basket))

def query_outputs_gate(newest: Bool, +filter: OutputFilter, limit: U32, offset: U32, +rows: +List<OutputRow>, +perm: WP.WalletDecision, allowed: Bool, +reason: String) -> QueryOutcome:
  match allowed:
    case True{}:
      query_outputs_basket(newest, filter, limit, offset, rows)
    case False{}:
      QueryDenied{reason}

def query_100_outputs(+query: ListOutputsQuery, +rows: +List<OutputRow>) -> QueryOutcome:
  match query:
    case Query100{filter, limit, offset, perm}:
      query_outputs_gate(False{}, filter, limit, offset, rows, perm, perm_is_authorized(perm), perm_reason(perm))
    case QueryNewest{filter, limit, offset, perm}:
      query_outputs_gate(True{}, filter, limit, offset, rows, perm, perm_is_authorized(perm), perm_reason(perm))
