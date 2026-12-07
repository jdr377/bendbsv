import Base
import ./validated.bend as Validated

def bytes_ok_step.guard(+tail: +List<U32>, valid: Bool) ->
  {Validated.bytes_ok.go(tail, valid) == Bool.and(valid, Validated.bytes_ok(tail)) : Bool}:
  match tail valid:
    case _ True{}: {==}
    case Nil{} False{}: {==}
    case _ <> _ False{}: {==}

def bytes_ok_step(+head: U32, +tail: +List<U32>) ->
  {Validated.bytes_ok(head <> tail) == Bool.and(U32.is_lt(head, 256), Validated.bytes_ok(tail)) : Bool}:
  bytes_ok_step.guard(tail, U32.is_lt(head, 256))

def bytes_ok_as_and(+head: U32, +tail: +List<U32>, proof: {Validated.bytes_ok(head <> tail) == True{} : Bool}) ->
  {Bool.and(U32.is_lt(head, 256), Validated.bytes_ok(tail)) == True{} : Bool}:
  Equal.trans(Bool, Bool.and(U32.is_lt(head, 256), Validated.bytes_ok(tail)), Validated.bytes_ok(head <> tail), True{},
    Equal.sym(Bool, Validated.bytes_ok(head <> tail), Bool.and(U32.is_lt(head, 256), Validated.bytes_ok(tail)), bytes_ok_step(head, tail)), proof)

def bytes_ok_cons(+head: U32, +tail: +List<U32>, head_ok: {U32.is_lt(head, 256) == True{} : Bool}, tail_ok: {Validated.bytes_ok(tail) == True{} : Bool}) ->
  {Validated.bytes_ok(head <> tail) == True{} : Bool}:
  Equal.trans(Bool, Validated.bytes_ok(head <> tail), Validated.bytes_ok(tail), True{},
    Equal.cong(Bool, Bool, ok => Validated.bytes_ok.go(tail, ok), U32.is_lt(head, 256), True{}, head_ok), tail_ok)
