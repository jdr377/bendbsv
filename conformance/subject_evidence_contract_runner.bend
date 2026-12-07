import Base
import ../pkgs/protocols/subject_evidence.bend as Om
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/merkle/bump_wire.bend as BumpWire

# Contract-boundary runner for the subject-evidence suite
# (bsv-plan-cat-subject-evidence).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# Provenance per lane is recorded in the generator.

# --- pinned constants (provenance per lane in the generator) ---

# BRC-233 example: 32-byte subject txid (0x22 x32, as in the BRC-233 layout example)
def txid_22() -> +List<U32>:
  [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]

def txid_31() -> +List<U32>:
  [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]

def subject_beef() -> +List<U32>:
  [87, 9, 190, 239, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 2, 0, 190, 239, 222, 173, 190, 239]

def outpoint_beef() -> +List<U32>:
  [22, 167, 190, 239, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 3, 0, 0, 0, 2, 0, 190, 239, 222, 173, 190, 239]

def outpoint_beef_v1() -> +List<U32>:
  [22, 167, 190, 239, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 3, 0, 0, 0, 1, 0, 190, 239, 222, 173, 190, 239]

# S1 statement pieces (BRC-237 §S1), bytes as in the spec's statements
def s1_anchors() -> +List<Om.Anchor>:
  [Om.Anchor{[215, 49, 32, 214, 48, 80, 85, 116, 67, 99, 27, 226, 73, 217, 94, 170, 174, 46, 231, 45, 5, 55, 93, 25, 155, 157, 141, 51, 227, 76, 94, 158], U64.U64{950001, 0}, [44, 7, 70, 208, 237, 197, 210, 175, 185, 116, 149, 172, 188, 196, 88, 64, 135, 189, 192, 112, 39, 54, 10, 160, 59, 40, 203, 244, 14, 110, 227, 68]}]

def s1_payment() -> +List<U32>:
  [226, 18, 117, 22, 173, 193, 42, 152, 253, 199, 88, 231, 214, 171, 54, 195, 133, 5, 203, 103, 49, 246, 201, 182, 140, 60, 220, 2, 179, 163, 56, 150]

def s1_tip_hash() -> +List<U32>:
  [225, 37, 198, 45, 54, 84, 194, 241, 56, 241, 195, 155, 183, 76, 86, 24, 30, 109, 50, 92, 56, 132, 79, 211, 12, 193, 147, 157, 112, 28, 73, 58]

def s1_unconfirmed() -> +List<+List<U32>>:
  [s1_payment()]

def s1_record() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

# S6 statement pieces (BRC-237 §S6)
def s6_anchors() -> +List<Om.Anchor>:
  [Om.Anchor{[238, 85, 231, 141, 249, 21, 167, 97, 200, 136, 172, 183, 75, 248, 124, 82, 144, 194, 74, 248, 161, 112, 232, 81, 14, 126, 67, 246, 16, 78, 41, 22], U64.U64{950004, 0}, [39, 73, 224, 1, 240, 230, 168, 70, 83, 5, 157, 74, 36, 4, 100, 24, 82, 113, 126, 189, 55, 61, 147, 93, 14, 200, 11, 36, 10, 253, 139, 174]}]

def s6_unconfirmed() -> +List<+List<U32>>:
  [[98, 8, 223, 87, 87, 149, 223, 177, 103, 170, 190, 230, 69, 18, 49, 107, 55, 202, 241, 99, 224, 212, 191, 103, 178, 38, 44, 179, 121, 151, 165, 149], [223, 63, 32, 41, 84, 140, 179, 24, 102, 193, 42, 115, 209, 255, 109, 169, 227, 81, 90, 207, 102, 206, 108, 20, 94, 243, 76, 226, 226, 239, 157, 108]]

def s6_validated() -> +List<+List<U32>>:
  [[98, 8, 223, 87, 87, 149, 223, 177, 103, 170, 190, 230, 69, 18, 49, 107, 55, 202, 241, 99, 224, 212, 191, 103, 178, 38, 44, 179, 121, 151, 165, 149]]

def s6_unresolved() -> +List<Om.UnresolvedEntry>:
  [Om.UnresolvedEntry{[55, 33, 219, 68, 236, 205, 110, 40, 176, 183, 203, 54, 203, 171, 51, 219, 219, 31, 134, 67, 96, 63, 77, 67, 122, 206, 97, 68, 40, 0, 70, 107], 0}]

def s6_payment() -> +List<U32>:
  [223, 63, 32, 41, 84, 140, 179, 24, 102, 193, 42, 115, 209, 255, 109, 169, 227, 81, 90, 207, 102, 206, 108, 20, 94, 243, 76, 226, 226, 239, 157, 108]

def s6_record() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s6_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{2, 0}}, None{}, False{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.Received{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s6_payment(), s6_unconfirmed(), s6_unresolved(), s6_validated(), Om.ValidationPartial{}, "bsv-payment-evidence/v1"}
def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def take_n.go(+n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      List.reverse(&2, U32, acc)
    case 1n+p:
      match xs:
        case Nil{}:
          List.reverse(&2, U32, acc)
        case +h <> t:
          take_n.go(p, t, h <> acc)

def take_n(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  take_n.go(n, xs, Nil{})

def replace_at.go(+xs: +List<U32>, +i: Nat, +v: U32, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      List.reverse(&2, U32, acc)
    case +h <> t:
      match i:
        case 0n:
          List.append(&2, U32, List.append(&2, U32, List.reverse(&2, U32, acc), [v]), t)
        case 1n+p:
          replace_at.go(t, p, v, h <> acc)

def replace_at(+xs: +List<U32>, +i: Nat, +v: U32) -> +List<U32>:
  replace_at.go(xs, i, v, Nil{})

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def lists_bytes_eq.go(+a: +List<+List<U32>>, +b: +List<+List<U32>>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      lists_bytes_eq.go(xt, yt, eq && bytes_eq(x, y))

def lists_bytes_eq(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> Bool:
  lists_bytes_eq.go(a, b, True{})

def u64u(lo: U32) -> U64.U64:
  U64.U64{lo, 0}

# --- pinned constants (provenance per lane in the generator) ---

# BRC-58 example txid (the object's filename/key; stored inverse-endian)

# a genuinely truncated attachment: prefix + 32-byte subject + only 3 bytes
# of the BEEF V2 version tag (endorses nothing, ends the frame early)
def subject_beef_truncated() -> +List<U32>:
  [87, 9, 190, 239, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 2, 0, 190]

def subject_beef_atomic() -> +List<U32>:
  [1, 1, 1, 1, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 2, 0, 190, 239, 222, 173, 190, 239]

def subject_beef_v1_body() -> +List<U32>:
  [87, 9, 190, 239, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 1, 0, 190, 239, 222, 173, 190, 239]

def s1_lie_fully_anchored() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), [Om.UnresolvedEntry{s1_payment(), 0}], s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s1_lie_validated_all() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, None{}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, Nil{}, Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s1_version_bad() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v2"}

def s1_anchor_height_high() -> Om.EvidenceStatement:
  Om.EvidenceStatement{[Om.Anchor{[215, 49, 32, 214, 48, 80, 85, 116, 67, 99, 27, 226, 73, 217, 94, 170, 174, 46, 231, 45, 5, 55, 93, 25, 155, 157, 141, 51, 227, 76, 94, 158], U64.U64{950011, 0}, [44, 7, 70, 208, 237, 197, 210, 175, 185, 116, 149, 172, 188, 196, 88, 64, 135, 189, 192, 112, 39, 54, 10, 160, 59, 40, 203, 244, 14, 110, 227, 68]}], Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s1_distance_max_null() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, None{}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s1_conflicts_at_late() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318401, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s6_unresolved_in_anchors() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s6_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{2, 0}}, None{}, False{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.Received{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s6_payment(), s6_unconfirmed(), [Om.UnresolvedEntry{[39, 73, 224, 1, 240, 230, 168, 70, 83, 5, 157, 74, 36, 4, 100, 24, 82, 113, 126, 189, 55, 61, 147, 93, 14, 200, 11, 36, 10, 253, 139, 174], 0}], s6_validated(), Om.ValidationPartial{}, "bsv-payment-evidence/v1"}

def s6_unsorted_unconfirmed() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s6_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{2, 0}}, None{}, False{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.Received{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s6_payment(), [[223, 63, 32, 41, 84, 140, 179, 24, 102, 193, 42, 115, 209, 255, 109, 169, 227, 81, 90, 207, 102, 206, 108, 20, 94, 243, 76, 226, 226, 239, 157, 108], [98, 8, 223, 87, 87, 149, 223, 177, 103, 170, 190, 230, 69, 18, 49, 107, 55, 202, 241, 99, 224, 212, 191, 103, 178, 38, 44, 179, 121, 151, 165, 149]], s6_unresolved(), s6_validated(), Om.ValidationPartial{}, "bsv-payment-evidence/v1"}

def s1_mined_wrong_depth() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.Mined{}, Some{U64.U64{3, 0}}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s6_payment_validated_all() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s6_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{2, 0}}, None{}, False{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.Received{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s6_payment(), s6_unconfirmed(), s6_unresolved(), s6_unconfirmed(), Om.ValidationPartial{}, "bsv-payment-evidence/v1"}

def s6_payment_validated_alone() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s6_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{2, 0}}, None{}, False{}, Some{Om.LowestFeeRate{U64.U64{192, 0}, U64.U64{50, 0}}}, U64.U64{1793318400, 0}, Om.Status{Om.Received{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s6_payment(), s6_unconfirmed(), s6_unresolved(), [s6_payment()], Om.ValidationPartial{}, "bsv-payment-evidence/v1"}

def s1_payment_not_located() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, None{}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def s1_mined_without_anchor() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{9, 0}}, Some{U64.U64{9, 0}}, True{}, None{}, U64.U64{1793318400, 0}, Om.Status{Om.Mined{}, Some{U64.U64{1, 0}}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

# a payment whose mined event is wrong: anchors[0].txid is the payment itself
def s1_mined_anchor_holds_payment() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsUnchecked{}, Some{U64.U64{0, 0}}, Some{U64.U64{0, 0}}, True{}, None{}, U64.U64{1793318400, 0}, Om.Status{Om.Mined{}, Some{U64.U64{2, 0}}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, [44, 7, 70, 208, 237, 197, 210, 175, 185, 116, 149, 172, 188, 196, 88, 64, 135, 189, 192, 112, 39, 54, 10, 160, 59, 40, 203, 244, 14, 110, 227, 68], Nil{}, Nil{}, Nil{}, Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def outpoint_beef_truncated() -> +List<U32>:
  [22, 167, 190, 239, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 3, 0, 0, 0, 2, 0, 190]

def s1_fee_null() -> Om.EvidenceStatement:
  Om.EvidenceStatement{s1_anchors(), Om.ConflictsChecked{U64.U64{1793318340, 0}, False{}, Om.OwnNode{}, Om.Unconfirmed{}}, Some{U64.U64{1, 0}}, Some{U64.U64{1, 0}}, True{}, None{}, U64.U64{1793318400, 0}, Om.Status{Om.HandedToBroadcaster{}, None{}}, Om.Tip{s1_tip_hash(), U64.U64{950010, 0}}, s1_payment(), s1_unconfirmed(), Nil{}, s1_unconfirmed(), Om.ValidationAll{}, "bsv-payment-evidence/v1"}

def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def result_tag(e: Om.SubjectEvidenceError) -> String:
  match e:
    case Om.Truncated{}:
      "Truncated"
    case Om.Trailing{}:
      "Trailing"
    case Om.BadBytes{}:
      "BadBytes"
    case Om.BadPrefix{}:
      "BadPrefix"
    case Om.UnsupportedBody{}:
      "UnsupportedBody"
    case Om.BadVout{}:
      "BadVout"
    case Om.SubjectMismatch{}:
      "SubjectMismatch"
    case Om.OutpointMismatch{}:
      "OutpointMismatch"
    case Om.BadAnchor{}:
      "BadAnchor"
    case Om.BadBinding{}:
      "BadBinding"
    case Om.BadValidation{}:
      "BadValidation"
    case Om.BadStatusEvent{}:
      "BadStatusEvent"
    case Om.BadDistance{}:
      "BadDistance"
    case Om.BadVersion{}:
      "BadVersion"
    case Om.NonAscending{}:
      "NonAscending"
    case Om.NonCanonicalInteger{}:
      "NonCanonicalInteger"
    case Om.MalformedStatement{}:
      "MalformedStatement"

def run_subject_res(r: Result<&2, &2, Om.SubjectEvidenceError, Om.SubjectBeef>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_outpoint_res(r: Result<&2, &2, Om.SubjectEvidenceError, Om.OutpointBeef>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_unit_res(r: Result<&2, &2, Om.SubjectEvidenceError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_str_res(r: Result<&2, &2, Om.SubjectEvidenceError, String>) -> String:
  match r:
    case Done{s}:
      s
    case Fail{e}:
      result_tag(e)

def run_roundtrip_res(+ok: Bool) -> String:
  match ok:
    case True{}:
      "true"
    case False{}:
      "false"

def bool_gate(+ok: Bool) -> String:
  match ok:
    case True{}:
      "true"
    case False{}:
      "false"

def port_go(p: Om.SubjectEvidencePort) -> String:
  match p:
    case Om.Unavailable{}:
      "Unavailable"
    case Om.Available{}:
      "Available"

def env_subject_binding(+ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "fail"


def run_subject_roundtrip(r: Result<&2, &2, Om.SubjectEvidenceError, Om.SubjectBeef>) -> String:
  match r:
    case Done{env}:
      bool_gate(bytes_eq(Om.subject_beef_to_bytes(env), subject_beef()))
    case Fail{e}:
      result_tag(e)

def run_outpoint_roundtrip(r: Result<&2, &2, Om.SubjectEvidenceError, Om.OutpointBeef>) -> String:
  match r:
    case Done{env}:
      bool_gate(bytes_eq(Om.outpoint_beef_to_bytes(env), outpoint_beef()))
    case Fail{e}:
      result_tag(e)

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "se-subject-ok":
      run_subject_res(Om.parse_subject_beef(subject_beef()))
    case "se-subject-roundtrip-ok":
      run_subject_roundtrip(Om.parse_subject_beef(subject_beef()))
    case "se-subject-bad-prefix":
      run_subject_res(Om.parse_subject_beef(subject_beef_atomic()))
    case "se-subject-v1-body-rejected":
      run_subject_res(Om.parse_subject_beef(subject_beef_v1_body()))
    case "se-subject-truncated":
      run_subject_res(Om.parse_subject_beef(subject_beef_truncated()))
    case "se-subject-binding-ok":
      run_unit_res(Om.envelope_matches_selector(Om.SubjectBeef{txid_22(), Om.BeefV2{}, Nil{}}, txid_22()))
    case "se-subject-binding-mismatch":
      run_unit_res(Om.envelope_matches_selector(Om.SubjectBeef{txid_22(), Om.BeefV2{}, Nil{}}, txid_31()))
    case "se-outpoint-ok":
      run_outpoint_res(Om.parse_outpoint_beef(outpoint_beef()))
    case "se-outpoint-roundtrip-ok":
      run_outpoint_roundtrip(Om.parse_outpoint_beef(outpoint_beef()))
    case "se-outpoint-v1-body-ok":
      run_outpoint_res(Om.parse_outpoint_beef(outpoint_beef_v1()))
    case "se-outpoint-bad-prefix":
      run_outpoint_res(Om.parse_outpoint_beef(subject_beef()))
    case "se-outpoint-truncated":
      run_outpoint_res(Om.parse_outpoint_beef(outpoint_beef_truncated()))
    case "se-outpoint-binding-ok":
      run_unit_res(Om.envelope_matches_outpoint(Om.OutpointBeef{txid_22(), 3, Om.BeefV2{}, Nil{}}, txid_22(), 3))
    case "se-outpoint-binding-mismatch-vout":
      run_unit_res(Om.envelope_matches_outpoint(Om.OutpointBeef{txid_22(), 4, Om.BeefV2{}, Nil{}}, txid_22(), 3))
    case "se-outpoint-binding-mismatch-txid":
      run_unit_res(Om.envelope_matches_outpoint(Om.OutpointBeef{txid_22(), 3, Om.BeefV2{}, Nil{}}, [77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77], 3))
    case "se-s1-validate-ok":
      run_unit_res(Om.validate_statement(s1_record()))
    case "se-s1-emit-ok":
      run_str_res(Om.statement_to_canonical_json(s1_record()))
    case "se-s6-validate-ok":
      run_unit_res(Om.validate_statement(s6_record()))
    case "se-s6-emit-ok":
      run_str_res(Om.statement_to_canonical_json(s6_record()))
    case "se-fully-anchored-lie":
      run_unit_res(Om.validate_statement(s1_lie_fully_anchored()))
    case "se-validated-all-lie":
      run_unit_res(Om.validate_statement(s1_lie_validated_all()))
    case "se-version-bad":
      run_unit_res(Om.validate_statement(s1_version_bad()))
    case "se-anchor-height-above-tip":
      run_unit_res(Om.validate_statement(s1_anchor_height_high()))
    case "se-distance-max-null-with-fully-anchored":
      run_unit_res(Om.validate_statement(s1_distance_max_null()))
    case "se-conflicts-at-after-madeat":
      run_unit_res(Om.validate_statement(s1_conflicts_at_late()))
    case "se-unresolved-in-anchors":
      run_unit_res(Om.validate_statement(s6_unresolved_in_anchors()))
    case "se-unsorted-unconfirmed":
      run_unit_res(Om.validate_statement(s6_unsorted_unconfirmed()))
    case "se-payment-validated-not-fully-anchored":
      run_unit_res(Om.validate_statement(s6_payment_validated_all()))
    case "se-payment-validated-without-ancestors":
      run_unit_res(Om.validate_statement(s6_payment_validated_alone()))
    case "se-status-mined-without-anchor":
      run_unit_res(Om.validate_statement(s1_mined_wrong_depth()))
    case "se-mined-depth-wrong":
      run_unit_res(Om.validate_statement(s1_mined_anchor_holds_payment()))
    case "se-payment-not-located":
      run_unit_res(Om.validate_statement(s1_payment_not_located()))
    case "se-lowest-fee-null-with-validated":
      run_unit_res(Om.validate_statement(s1_fee_null()))
    case "se-beef-port-available":
      port_go(Om.beef_verification_port_availability())
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdicts(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))


def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))


def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: subject_evidence_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: subject_evidence_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

