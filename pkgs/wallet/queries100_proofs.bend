import Base
import ./queries100.bend as WQ

# Reversal moves the head to the accumulator. The spendability test
# must inspect exactly the same rows before and after that move.
def move_head(+x: Bool, +xs: Bool, +acc: Bool) ->
  {WQ.andb(xs, WQ.andb(x, acc)) == WQ.andb(WQ.andb(x, xs), acc) : Bool}:
  match x xs:
    case True{} _: {==}
    case False{} True{}: {==}
    case False{} False{}: {==}

def reverse_acc(+rows: +List<WQ.OutputRow>, +acc: +List<WQ.OutputRow>) ->
  {WQ.all_spendable(List.reverse.go(&2, WQ.OutputRow, rows, acc)) ==
    WQ.andb(WQ.all_spendable(rows), WQ.all_spendable(acc)) : Bool}:
  match rows:
    case Nil{}: {==}
    case +h <> +t:
      Equal.trans(Bool,
        WQ.all_spendable(List.reverse.go(&2, WQ.OutputRow, t, h <> acc)),
        WQ.andb(WQ.all_spendable(t), WQ.all_spendable(h <> acc)),
        WQ.andb(WQ.all_spendable(h <> t), WQ.all_spendable(acc)),
        reverse_acc(t, h <> acc),
        move_head(WQ.row_spendable_of(h), WQ.all_spendable(t), WQ.all_spendable(acc)))

def right(+v: Bool) -> {v == WQ.andb(v, True{}) : Bool}:
  match v:
    case True{}: {==}
    case False{}: {==}

def order_spendable(newest: Bool, +rows: +List<WQ.OutputRow>) ->
  {WQ.all_spendable(WQ.output_order(newest, rows)) ==
    WQ.andb(WQ.all_spendable(rows), True{}) : Bool}:
  match newest:
    case True{}: reverse_acc(rows, Nil{})
    case False{}: right(WQ.all_spendable(rows))

def parse_bad_sticky(+xs: +List<+List<U32>>, +reason: String) ->
  {WQ.parse_action_labels.go(xs, WQ.ActionQueryBad{reason}) == WQ.ActionQueryBad{reason} : WQ.ActionQueryParse}:
  match xs:
    case Nil{}: {==}
    case _ <> t: parse_bad_sticky(t, reason)

def answer_balance_spendable(picked: WQ.OutputSelect) ->
  {WQ.outcome_rows_spendable(WQ.answer_balance_match(picked)) == True{} : Bool}:
  match picked:
    case WQ.OutputSelect{_, _, ovf}:
      match ovf:
        case True{}: {==}
        case False{}: {==}

def balance_target_spendable(+filter: WQ.OutputFilter, +target: +List<U32>, +rows: +List<WQ.OutputRow>, is_bad: Bool) ->
  {WQ.outcome_rows_spendable(WQ.query_balance_target(filter, target, rows, False{}, is_bad)) == True{} : Bool}:
  match is_bad:
    case True{}: {==}
    case False{}: answer_balance_spendable(WQ.select_outputs(rows, WQ.filter_balance_target(filter, target)))

def balance_target_ignores_nonspendable(+filter: WQ.OutputFilter, +target: +List<U32>, +rows: +List<WQ.OutputRow>, is_bad: Bool,
  h_sel: {WQ.select_outputs(rows, WQ.filter_balance_target(filter, target)) == WQ.select_outputs(WQ.filter_spendable(rows), WQ.filter_balance_target(filter, target)) : WQ.OutputSelect}) ->
  {WQ.query_balance_target(filter, target, rows, False{}, is_bad) == WQ.query_balance_target(filter, target, WQ.filter_spendable(rows), False{}, is_bad) : WQ.QueryOutcome}:
  match is_bad:
    case True{}: {==}
    case False{}:
      Equal.cong(WQ.OutputSelect, WQ.QueryOutcome,
        s => WQ.answer_balance_match(s),
        WQ.select_outputs(rows, WQ.filter_balance_target(filter, target)),
        WQ.select_outputs(WQ.filter_spendable(rows), WQ.filter_balance_target(filter, target)),
        h_sel)
