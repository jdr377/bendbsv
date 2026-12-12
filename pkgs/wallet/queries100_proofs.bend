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
