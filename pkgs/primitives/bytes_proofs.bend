import Base
import ./bytes.bend as Bytes

def reverse_app_acc(xs: +List<U32>, +ys: +List<U32>, +acc: +List<U32>) ->
  {List.reverse.go(&2, U32, List.append(&2, U32, xs, ys), acc) ==
    List.reverse.go(&2, U32, ys, List.reverse.go(&2, U32, xs, acc)) : +List<U32>}:
  match xs:
    case Nil{}: {==}
    case head <> tail: reverse_app_acc(tail, ys, head <> acc)

def reverse_acc_suffix(xs: +List<U32>, +prefix: +List<U32>, +suffix: +List<U32>) ->
  {List.reverse.go(&2, U32, xs, List.append(&2, U32, prefix, suffix)) ==
    List.append(&2, U32, List.reverse.go(&2, U32, xs, prefix), suffix) : +List<U32>}:
  match xs:
    case Nil{}: {==}
    case head <> tail: reverse_acc_suffix(tail, head <> prefix, suffix)

def reverse_cons(head: U32, +tail: +List<U32>) ->
  {Bytes.reverse(head <> tail) == List.append(&2, U32, Bytes.reverse(tail), [head]) : +List<U32>}:
  reverse_acc_suffix(tail, Nil{}, [head])

def reverse_extend(+head: U32, +tail: +List<U32>, +suffix: +List<U32>) ->
  {List.append(&2, U32, Bytes.reverse(head <> tail), suffix) ==
    List.append(&2, U32, Bytes.reverse(tail), head <> suffix) : +List<U32>}:
  +mid = List.reverse.go(&2, U32, tail, head <> suffix)
  +left = List.append(&2, U32, Bytes.reverse(head <> tail), suffix)
  Equal.trans(+List<U32>, left, mid, List.append(&2, U32, Bytes.reverse(tail), head <> suffix),
    Equal.sym(+List<U32>, mid, left, reverse_acc_suffix(tail, [head], suffix)),
    reverse_acc_suffix(tail, Nil{}, head <> suffix))
