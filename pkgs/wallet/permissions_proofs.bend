import Base
import ./permissions.bend as WP
import ./method_types.bend as MethodTypes

# A different origin leaves the accumulated approval decision unchanged.
def hit2_of_mismatch_perm(+e: WP.ApprovalEvent, +orig: +List<U32>, +method: MethodTypes.Method, +op: WP.OperationScope, hit: Maybe<&2, Bool>, eq_m: {WP.bytes_eq(WP.e_originator(e), orig) == False{} : Bool}) -> {WP.fresh_event_hit2(e, orig, method, op, hit) == hit : Maybe<&2, Bool>}:
  match hit:
    case Some{v}:
      {==}
    case None{}:
      Equal.cong(Bool, Maybe<&2, Bool>,
        b => WP.fresh_event_origin(e, b, method, op),
        WP.bytes_eq(WP.e_originator(e), orig),
        False{},
        eq_m)
