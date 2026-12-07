import Base
import ../pkgs/protocols/legacy_merkle.bend as Om
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/merkle/bump_wire.bend as BumpWire

# Contract-boundary runner for the legacy-merkle suite
# (bsv-plan-cat-legacy-merkle).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# Provenance per lane is recorded in the generator.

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

def result_tag(e: Om.LegacyMerkleError) -> String:
  match e:
    case Om.BadHash{}:
      "BadHash"
    case Om.Truncated{}:
      "Truncated"
    case Om.Trailing{}:
      "Trailing"
    case Om.NonMinimal{}:
      "NonMinimal"
    case Om.UnsupportedHeight{}:
      "UnsupportedHeight"
    case Om.EmptyPath{}:
      "EmptyPath"
    case Om.PathTooLong{}:
      "PathTooLong"
    case Om.MissingSibling{}:
      "MissingSibling"
    case Om.MissingIndex{}:
      "MissingIndex"
    case Om.TxidMismatch{}:
      "TxidMismatch"
    case Om.Unsupported{}:
      "Unsupported"
    case Om.MissingDependency{}:
      "MissingDependency"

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
def txid_wire() -> +List<U32>:
  [77, 198, 81, 161, 178, 98, 196, 80, 117, 77, 44, 49, 68, 129, 24, 163, 17, 77, 183, 27, 148, 126, 31, 8, 146, 2, 98, 21, 84, 252, 255, 206]

def txid_31() -> +List<U32>:
  [77, 198, 81, 161, 178, 98, 196, 80, 117, 77, 44, 49, 68, 129, 24, 163, 17, 77, 183, 27, 148, 126, 31, 8, 146, 2, 98, 21, 84, 252, 255]

# BRC-58 example path; the four published leaves (wire byte order, as in
# BRC-71 and the BRC-61 example)
def leaf0() -> +List<U32>:
  [12, 130, 2, 95, 71, 179, 16, 84, 233, 173, 82, 16, 158, 242, 91, 0, 253, 154, 170, 231, 21, 53, 100, 97, 155, 171, 3, 29, 65, 18, 245, 108]

def leaf1() -> +List<U32>:
  [59, 110, 167, 8, 215, 184, 74, 7, 129, 121, 181, 60, 242, 203, 47, 6, 54, 22, 47, 253, 96, 169, 111, 129, 129, 85, 100, 187, 198, 192, 115, 205]

def leaf2() -> +List<U32>:
  [239, 172, 15, 7, 127, 202, 42, 16, 115, 4, 0, 218, 98, 235, 174, 186, 186, 133, 43, 213, 252, 63, 183, 119, 14, 9, 10, 25, 25, 217, 200, 180]

def leaf3() -> +List<U32>:
  [30, 129, 227, 150, 218, 127, 99, 227, 152, 154, 139, 201, 189, 190, 253, 223, 149, 199, 93, 161, 235, 57, 54, 148, 75, 106, 85, 207, 130, 216, 112, 52]

def path_wire() -> +List<+List<U32>>:
  [leaf0(), leaf1(), leaf2(), leaf3()]

# BRC-71 example, 130 bytes: index 136, nLeaves 4, the four leaves
def mpb_bytes() -> +List<U32>:
  [136, 4, 12, 130, 2, 95, 71, 179, 16, 84, 233, 173, 82, 16, 158, 242, 91, 0, 253, 154, 170, 231, 21, 53, 100, 97, 155, 171, 3, 29, 65, 18, 245, 108, 59, 110, 167, 8, 215, 184, 74, 7, 129, 121, 181, 60, 242, 203, 47, 6, 54, 22, 47, 253, 96, 169, 111, 129, 129, 85, 100, 187, 198, 192, 115, 205, 239, 172, 15, 7, 127, 202, 42, 16, 115, 4, 0, 218, 98, 235, 174, 186, 186, 133, 43, 213, 252, 63, 183, 119, 14, 9, 10, 25, 25, 217, 200, 180, 30, 129, 227, 150, 218, 127, 99, 227, 152, 154, 139, 201, 189, 190, 253, 223, 149, 199, 93, 161, 235, 57, 54, 148, 75, 106, 85, 207, 130, 216, 112, 52]

# The example's 0x88 index re-encoded non-minimally: 0xfd 0x88 0x00
def mpb_nonminimal() -> +List<U32>:
  [253, 136, 0, 4, 12, 130, 2, 95, 71, 179, 16, 84, 233, 173, 82, 16, 158, 242, 91, 0, 253, 154, 170, 231, 21, 53, 100, 97, 155, 171, 3, 29, 65, 18, 245, 108, 59, 110, 167, 8, 215, 184, 74, 7, 129, 121, 181, 60, 242, 203, 47, 6, 54, 22, 47, 253, 96, 169, 111, 129, 129, 85, 100, 187, 198, 192, 115, 205, 239, 172, 15, 7, 127, 202, 42, 16, 115, 4, 0, 218, 98, 235, 174, 186, 186, 133, 43, 213, 252, 63, 183, 119, 14, 9, 10, 25, 25, 217, 200, 180, 30, 129, 227, 150, 218, 127, 99, 227, 152, 154, 139, 201, 189, 190, 253, 223, 149, 199, 93, 161, 235, 57, 54, 148, 75, 106, 85, 207, 130, 216, 112, 52]

# BRC-61 example, 235 bytes: height 2, wire order (maximum height first)
def cmp_bytes() -> +List<U32>:
  [2, 1, 1, 205, 115, 192, 198, 187, 100, 85, 129, 129, 111, 169, 96, 253, 47, 22, 54, 6, 47, 203, 242, 60, 181, 121, 129, 7, 74, 184, 215, 8, 167, 110, 59, 2, 0, 52, 112, 216, 130, 207, 85, 106, 75, 148, 54, 57, 235, 161, 93, 199, 149, 223, 253, 190, 189, 201, 139, 154, 152, 227, 99, 127, 218, 150, 227, 129, 30, 1, 197, 142, 64, 242, 43, 158, 159, 205, 5, 160, 150, 137, 169, 177, 158, 110, 98, 219, 253, 51, 53, 197, 37, 61, 9, 167, 167, 205, 117, 93, 154, 60, 4, 0, 140, 0, 187, 147, 96, 233, 63, 184, 34, 200, 75, 46, 87, 159, 164, 206, 117, 200, 55, 138, 232, 127, 103, 115, 10, 73, 85, 47, 115, 197, 110, 232, 1, 218, 37, 111, 120, 174, 10, 215, 75, 191, 83, 150, 98, 205, 185, 18, 42, 160, 43, 169, 169, 216, 131, 241, 213, 36, 104, 217, 98, 144, 81, 90, 219, 2, 180, 200, 217, 25, 25, 10, 9, 14, 119, 183, 63, 252, 213, 43, 133, 186, 186, 174, 235, 98, 218, 0, 4, 115, 16, 42, 202, 127, 7, 15, 172, 239, 3, 229, 179, 49, 244, 150, 29, 118, 67, 115, 243, 164, 226, 117, 25, 84, 231, 84, 137, 251, 23, 144, 42, 173, 88, 62, 237, 187, 65, 220, 22, 90, 59]


# The BRC-61 JSON-example compound path, as a typed record; levels in
# WIRE order (maximum height first); hashes stored as printed in the spec
def cmp_json_record() -> Om.CompoundPath:
  Om.CompoundPath{2, [[Om.CompoundLeaf{u64u(1), [59, 110, 167, 8, 215, 184, 74, 7, 129, 121, 181, 60, 242, 203, 47, 6, 54, 22, 47, 253, 96, 169, 111, 129, 129, 85, 100, 187, 198, 192, 115, 205]}], [Om.CompoundLeaf{u64u(0), [30, 129, 227, 150, 218, 127, 99, 227, 152, 154, 139, 201, 189, 190, 253, 223, 149, 199, 93, 161, 235, 57, 54, 148, 75, 106, 85, 207, 130, 216, 112, 52]}, Om.CompoundLeaf{u64u(1), [60, 154, 93, 117, 205, 167, 167, 9, 61, 37, 197, 53, 51, 253, 219, 98, 110, 158, 177, 169, 137, 150, 160, 5, 205, 159, 158, 43, 242, 64, 142, 197]}], [Om.CompoundLeaf{u64u(0), [232, 110, 197, 115, 47, 85, 73, 10, 115, 103, 127, 232, 138, 55, 200, 117, 206, 164, 159, 87, 46, 75, 200, 34, 184, 63, 233, 96, 147, 187, 0, 140]}, Om.CompoundLeaf{u64u(1), [219, 90, 81, 144, 98, 217, 104, 36, 213, 241, 131, 216, 169, 169, 43, 160, 42, 18, 185, 205, 98, 150, 83, 191, 75, 215, 10, 174, 120, 111, 37, 218]}, Om.CompoundLeaf{u64u(2), [239, 172, 15, 7, 127, 202, 42, 16, 115, 4, 0, 218, 98, 235, 174, 186, 186, 133, 43, 213, 252, 63, 183, 119, 14, 9, 10, 25, 25, 217, 200, 180]}, Om.CompoundLeaf{u64u(3), [59, 90, 22, 220, 65, 187, 237, 62, 88, 173, 42, 144, 23, 251, 137, 84, 231, 84, 25, 117, 226, 164, 243, 115, 67, 118, 29, 150, 244, 49, 179, 229]}]]}


# The published derivation answer for index 3, in height-ascending
# (BUMP) order: [efac0f07…, 1e81e396…, 3b6ea708…]
def asc_siblings() -> +List<+List<U32>>:
  [[239, 172, 15, 7, 127, 202, 42, 16, 115, 4, 0, 218, 98, 235, 174, 186, 186, 133, 43, 213, 252, 63, 183, 119, 14, 9, 10, 25, 25, 217, 200, 180], [30, 129, 227, 150, 218, 127, 99, 227, 152, 154, 139, 201, 189, 190, 253, 223, 149, 199, 93, 161, 235, 57, 54, 148, 75, 106, 85, 207, 130, 216, 112, 52], [59, 110, 167, 8, 215, 184, 74, 7, 129, 121, 181, 60, 242, 203, 47, 6, 54, 22, 47, 253, 96, 169, 111, 129, 129, 85, 100, 187, 198, 192, 115, 205]]


# The BRC-61 JSON example's tracked txid at index 3 (as printed)
def json_cmp_txid() -> +List<U32>:
  [59, 90, 22, 220, 65, 187, 237, 62, 88, 173, 42, 144, 23, 251, 137, 84, 231, 84, 25, 117, 226, 164, 243, 115, 67, 118, 29, 150, 244, 49, 179, 229]


def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]


# A CMP with a present-but-empty level: height 1; h1 (top) with zero
# leaves; h0 with the txid leaf only
def cmp_empty_level() -> +List<U32>:
  [1, 0, 1, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170]


def bool_gate(+ok: Bool) -> String:
  match ok:
    case True{}:
      "true"
    case False{}:
      "false"

def run_legacy_res(r: Result<&2, &2, Om.LegacyMerkleError, Om.LegacyPath>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_bin_res(r: Result<&2, &2, Om.LegacyMerkleError, Om.BinaryPath>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_cmp_res(r: Result<&2, &2, Om.LegacyMerkleError, Om.CompoundPath>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_cmp_roundtrip(r: Result<&2, &2, Om.LegacyMerkleError, Om.CompoundPath>) -> String:
  match r:
    case Done{c}:
      bool_gate(bytes_eq(Om.compound_path_to_bytes(c), cmp_bytes()))
    case Fail{e}:
      result_tag(e)

def run_extract_res(r: Result<&2, &2, Om.LegacyMerkleError, +List<+List<U32>>>) -> String:
  match r:
    case Done{got}:
      bool_gate(lists_bytes_eq(got, asc_siblings()))
    case Fail{e}:
      result_tag(e)

def run_bump_res(r: Result<&2, &2, Om.LegacyMerkleError, BumpWire.Bump>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_unit_res(r: Result<&2, &2, Om.LegacyMerkleError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def port_go(p: Om.LegacyMerklePort) -> String:
  match p:
    case Om.Unavailable{}:
      "Unavailable"
    case Om.Available{}:
      "Available"

def run_str_res(r: Result<&2, &2, Om.LegacyMerkleError, String>) -> String:
  match r:
    case Done{s}:
      s
    case Fail{e}:
      result_tag(e)

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "lm-legacy-path-ok":
      run_legacy_res(Om.legacy_path(u64u(657813), path_wire()))
    case "lm-legacy-path-bad-hash":
      run_legacy_res(Om.legacy_path(u64u(657813), [leaf0(), leaf1(), leaf2(), txid_31()]))
    case "lm-legacy-empty-path-ok":
      run_legacy_res(Om.legacy_path(u64u(0), Nil{}))
    case "lm-legacy-to-json-ok":
      run_str_res(Om.legacy_path_to_json(Om.LegacyPath{u64u(657813), path_wire()}))
    case "lm-legacy-to-bump-ok":
      run_bump_res(Om.legacy_to_bump(Om.LegacyPath{u64u(657813), path_wire()}, txid_wire(), u64u(544379)))
    case "lm-legacy-to-bump-empty":
      run_bump_res(Om.legacy_to_bump(Om.LegacyPath{u64u(0), Nil{}}, txid_wire(), u64u(544379)))
    case "lm-legacy-to-bump-bad-txid":
      run_bump_res(Om.legacy_to_bump(Om.LegacyPath{u64u(657813), path_wire()}, txid_31(), u64u(544379)))
    case "lm-binary-path-ok":
      run_bin_res(Om.parse_binary_path(mpb_bytes()))
    case "lm-binary-path-truncated":
      run_bin_res(Om.parse_binary_path(take_n(10n, mpb_bytes())))
    case "lm-binary-path-trailing":
      run_bin_res(Om.parse_binary_path(List.append(&2, U32, mpb_bytes(), [0])))
    case "lm-binary-path-nonminimal":
      run_bin_res(Om.parse_binary_path(mpb_nonminimal()))
    case "lm-binary-path-empty-ok":
      run_bin_res(Om.parse_binary_path([0, 0]))
    case "lm-binary-path-cross-cmp-rejected":
      run_bin_res(Om.parse_binary_path(cmp_bytes()))
    case "lm-binary-to-bump-ok":
      run_bump_res(Om.binary_to_bump(Om.BinaryPath{u64u(136), path_wire()}, txid_wire(), u64u(544379)))
    case "lm-binary-to-bump-empty":
      run_bump_res(Om.binary_to_bump(Om.BinaryPath{u64u(136), Nil{}}, txid_wire(), u64u(544379)))
    case "lm-compound-path-ok":
      run_cmp_res(Om.parse_compound_path(cmp_bytes()))
    case "lm-compound-path-roundtrip-ok":
      run_cmp_roundtrip(Om.parse_compound_path(cmp_bytes()))
    case "lm-compound-path-truncated":
      run_cmp_res(Om.parse_compound_path(take_n(20n, cmp_bytes())))
    case "lm-compound-path-height-too-big":
      run_cmp_res(Om.parse_compound_path(replace_at(cmp_bytes(), 0n, 65)))
    case "lm-compound-path-trailing":
      run_cmp_res(Om.parse_compound_path(List.append(&2, U32, cmp_bytes(), [0])))
    case "lm-compound-path-cross-mpb-rejected":
      run_cmp_res(Om.parse_compound_path(mpb_bytes()))
    case "lm-compound-extract-json-ok":
      run_extract_res(Om.extract_siblings(cmp_json_record(), u64u(3)))
    case "lm-compound-extract-missing-sibling":
      run_extract_res(Om.extract_siblings(cmp_json_record(), u64u(5)))
    case "lm-compound-missing-index":
      run_bump_res(Om.compound_to_bump(cmp_json_record(), u64u(7), json_cmp_txid(), u64u(544379)))
    case "lm-compound-txid-mismatch":
      run_bump_res(Om.compound_to_bump(cmp_json_record(), u64u(3), zeros32(), u64u(544379)))
    case "lm-compound-to-bump-ok":
      run_bump_res(Om.compound_to_bump(cmp_json_record(), u64u(3), json_cmp_txid(), u64u(544379)))
    case "lm-compound-empty-level-ok":
      run_cmp_res(Om.parse_compound_path(cmp_empty_level()))
    case "lm-network-port-unavailable":
      port_go(Om.network_port_availability())
    case "lm-needed-backend":
      run_unit_res(Om.needed_backend_result())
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
      IO.bind(Unit, Unit, IO.print("usage: legacy_merkle_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: legacy_merkle_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

