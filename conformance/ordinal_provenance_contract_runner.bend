import Base
import ../pkgs/protocols/ordinal_provenance.bend as Op
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the ordinal-provenance suites
# (bsv-plan-cat-ordinal-provenance).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The DEADBEEF base64 constant "3q2+7w==" is a shape constant, not a real
# BEEF; ancestry is the graph validator's duty, never this module's.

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

def nib_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib(+n: U32) -> Char:
  nib_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      hex_str_go(t, acc ++ SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.mod(b, 16)), SNil{}}})

def byte_str(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def result_tag(e: Op.OrdinalError) -> String:
  match e:
    case Op.BadTxid{}:
      "BadTxid"
    case Op.BadOutpointText{}:
      "BadOutpointText"
    case Op.BadPath{}:
      "BadPath"
    case Op.UnsupportedVersion{}:
      "UnsupportedVersion"
    case Op.BadBeefBase64{}:
      "BadBeefBase64"
    case Op.BadOneSatoshi{}:
      "BadOneSatoshi"
    case Op.Bad1SatBasket{}:
      "Bad1SatBasket"
    case Op.BadRemittance{}:
      "BadRemittance"
    case Op.MissingDependency{}:
      "MissingDependency"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- pinned constants ---

def txid_32() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def txid_31() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def txid_01_hex() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101"

def txid_02_hex() -> String:
  "0202020202020202020202020202020202020202020202020202020202020202"

def tip_underscore() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101_3"

def tip_dot() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101.3"

def tip_vout_zero() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101_0"

def tip_vout_overflow() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101_4294967296"

def tip_leading_zero() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101_01"

def tip_bad_hex() -> String:
  "g10101010101010101010101010101010101010101010101010101010101010101_3"

def tip_empty_vout() -> String:
  "0101010101010101010101010101010101010101010101010101010101010101_"

def origin_underscore() -> String:
  "0202020202020202020202020202020202020202020202020202020202020202_4"

def origin_03_underscore() -> String:
  "0303030303030303030303030303030303030303030303030303030303030303_5"

def prov_path_ok() -> +List<String>:
  Con{tip_underscore(), Con{origin_underscore(), Nil{}}}

def prov_path_tip_mismatch() -> +List<String>:
  Con{origin_underscore(), Con{tip_underscore(), Nil{}}}

def prov_path_origin_mismatch() -> +List<String>:
  Con{tip_underscore(), Con{origin_03_underscore(), Nil{}}}

def prov_path_bad_element() -> +List<String>:
  Con{tip_underscore(), Con{"zz", Nil{}}}

def provenance_ok() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), tip_underscore(), prov_path_ok(), "3q2+7w==", Some{"image/png"}}

def provenance_v1() -> Op.Provenance:
  Op.Provenance{1, origin_underscore(), tip_underscore(), prov_path_ok(), "3q2+7w==", Some{"image/png"}}

def provenance_tip_mismatch() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), origin_underscore(), prov_path_tip_mismatch(), "3q2+7w==", Some{"image/png"}}

def provenance_origin_mismatch() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), tip_underscore(), prov_path_origin_mismatch(), "3q2+7w==", Some{"image/png"}}

def provenance_path_empty() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), tip_underscore(), Nil{}, "3q2+7w==", Some{"image/png"}}

def provenance_path_element_bad() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), tip_underscore(), prov_path_bad_element(), "3q2+7w==", Some{"image/png"}}

def provenance_beef_bad() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), tip_underscore(), prov_path_ok(), "!!!", Some{"image/png"}}

def provenance_beef_empty() -> Op.Provenance:
  Op.Provenance{2, origin_underscore(), tip_underscore(), prov_path_ok(), "", Some{"image/png"}}

def remittance_ok() -> Op.BasketRemittance:
  Op.BasketRemittance{Some{tip_underscore()}, Some{origin_underscore()}, Some{"Foo Bar"}, Some{"AppID"}, Some{provenance_ok()}}

def remittance_bad_origin() -> Op.BasketRemittance:
  Op.BasketRemittance{Some{"zz"}, Some{origin_underscore()}, Some{"Foo Bar"}, Some{"AppID"}, Some{provenance_ok()}}

def remittance_bad_content() -> Op.BasketRemittance:
  Op.BasketRemittance{Some{tip_underscore()}, Some{"zz"}, Some{"Foo Bar"}, Some{"AppID"}, Some{provenance_ok()}}

def remittance_bad_provenance() -> Op.BasketRemittance:
  Op.BasketRemittance{Some{tip_underscore()}, Some{origin_underscore()}, Some{"Foo Bar"}, Some{"AppID"}, Some{provenance_v1()}}

def max_u64() -> U64.U64:
  U64.U64{4294967295, 4294967295}

def one_sat_u64() -> U64.U64:
  U64.U64{1, 0}

def two_sat_u64() -> U64.U64:
  U64.U64{2, 0}

def outpoint_result_tag(r: Result<&2, &2, Op.OrdinalError, Op.Outpoint>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def origin_result_tag(r: Result<&2, &2, Op.OrdinalError, Op.OriginClaim>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def sat_result_tag(r: Result<&2, &2, Op.OrdinalError, Op.SatOutput>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def basket_result_tag(r: Result<&2, &2, Op.OrdinalError, String>) -> String:
  match r:
    case Done{n}:
      n
    case Fail{e}:
      result_tag(e)

def provenance_result_tag(r: Result<&2, &2, Op.OrdinalError, Op.Provenance>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def remittance_result_tag(r: Result<&2, &2, Op.OrdinalError, Op.BasketRemittance>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def claims_outcome.go(+name: Maybe<&2, String>, +app: Maybe<&2, String>) -> String:
  match name app:
    case Some{n} Some{a}:
      n ++ SCon{Chr{59}, SNil{}} ++ a
    case None{} None{}:
      "none;none"
    case Some{n} None{}:
      n ++ SCon{Chr{59}, SNil{}}
    case None{} Some{a}:
      SCon{Chr{59}, SNil{}} ++ a

def claims_outcome(r: Result<&2, &2, Op.OrdinalError, Op.BasketRemittance>) -> String:
  match r:
    case Done{rec}:
      match rec:
        case Op.BasketRemittance{_, _, name, app, _}:
          claims_outcome.go(name, app)
    case Fail{e}:
      result_tag(e)

def port_tag(p: Op.OrdinalPort) -> String:
  match p:
    case Op.Unavailable{}:
      "Unavailable"
    case Op.Available{}:
      "Available"

def needed_result_tag(r: Result<&2, &2, Op.OrdinalError, Unit>) -> String:
  match r:
    case Fail{e}:
      result_tag(e)
    case Done{_}:
      "ok"

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "op-outpoint-ok":
      outpoint_result_tag(Op.outpoint(txid_32(), 3))
    case "op-outpoint-short-txid":
      outpoint_result_tag(Op.outpoint(txid_31(), 3))
    case "op-outpoint-text-underscore-ok":
      outpoint_result_tag(Op.outpoint_from_string(tip_underscore()))
    case "op-outpoint-text-dot-ok":
      outpoint_result_tag(Op.outpoint_from_string(tip_dot()))
    case "op-outpoint-text-vout-zero-ok":
      outpoint_result_tag(Op.outpoint_from_string(tip_vout_zero()))
    case "op-outpoint-text-vout-overflow":
      outpoint_result_tag(Op.outpoint_from_string(tip_vout_overflow()))
    case "op-outpoint-text-leading-zero":
      outpoint_result_tag(Op.outpoint_from_string(tip_leading_zero()))
    case "op-outpoint-text-bad-hex":
      outpoint_result_tag(Op.outpoint_from_string(tip_bad_hex()))
    case "op-outpoint-text-empty-vout":
      outpoint_result_tag(Op.outpoint_from_string(tip_empty_vout()))
    case "op-one-sat-ok":
      sat_result_tag(Op.sat_output(txid_32(), 0, one_sat_u64()))
    case "op-one-sat-reject":
      sat_result_tag(Op.sat_output(txid_32(), 0, two_sat_u64()))
    case "op-origin-claim-ok":
      origin_result_tag(Op.origin_claim(txid_32(), 5))
    case "op-origin-claim-bad-txid":
      origin_result_tag(Op.origin_claim(txid_31(), 5))
    case "op-basket-1sat-ok":
      basket_result_tag(Op.basket_1sat("1Sat"))
    case "op-basket-1sat-reject":
      basket_result_tag(Op.basket_1sat("1satx"))
    case "op-provenance-v2-ok":
      provenance_result_tag(Op.provenance.check(provenance_ok()))
    case "op-provenance-version-reject":
      provenance_result_tag(Op.provenance.check(provenance_v1()))
    case "op-provenance-tip-mismatch":
      provenance_result_tag(Op.provenance.check(provenance_tip_mismatch()))
    case "op-provenance-origin-mismatch":
      provenance_result_tag(Op.provenance.check(provenance_origin_mismatch()))
    case "op-provenance-path-empty":
      provenance_result_tag(Op.provenance.check(provenance_path_empty()))
    case "op-provenance-path-element-bad":
      provenance_result_tag(Op.provenance.check(provenance_path_element_bad()))
    case "op-provenance-beef-bad-base64":
      provenance_result_tag(Op.provenance.check(provenance_beef_bad()))
    case "op-provenance-beef-empty":
      provenance_result_tag(Op.provenance.check(provenance_beef_empty()))
    case "op-remittance-ok":
      remittance_result_tag(Op.remittance.check(remittance_ok()))
    case "op-remittance-bad-origin":
      remittance_result_tag(Op.remittance.check(remittance_bad_origin()))
    case "op-remittance-bad-content":
      remittance_result_tag(Op.remittance.check(remittance_bad_content()))
    case "op-remittance-bad-provenance":
      remittance_result_tag(Op.remittance.check(remittance_bad_provenance()))
    case "op-remittance-claims-passthrough":
      claims_outcome(Op.remittance.check(remittance_ok()))
    case "op-graph-validator-port-unavailable":
      port_tag(Op.graph_validator_port_availability())
    case "op-envelope-port-unavailable":
      port_tag(Op.ord_envelope_port_availability())
    case "op-chain-tracker-port-unavailable":
      port_tag(Op.chain_tracker_port_availability())
    case "op-needed-backend-missing":
      needed_result_tag(Op.needed_backend_result())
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
      IO.bind(Unit, Unit, IO.print("usage: ordinal_provenance_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: ordinal_provenance_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
