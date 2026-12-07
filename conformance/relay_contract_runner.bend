import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/relay.bend as Rly

# Contract runner for bsv-plan-cat-relay fixtures.
#
# Batch line format: <id>|<capability>|<arg0>|<arg1>|...|<kind>|<value>
# Arguments are lowercase hex strings of the raw validator strings (the harness
# contract); the runner hex-decodes them. For the "brc232-mime" capability the
# single argument is hex of the raw entity bytes. For "*-ack" capabilities the
# single argument is hex of a comma-separated id list. The runner decodes
# nothing else itself: it hands the cited arguments to the actual validator
# entrypoints.

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

def split_csv_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{44}, rest}:
      split_csv_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_csv_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_csv(+s: String) -> +List<String>:
  match s:
    case SNil{}:
      Nil{}
    case _:
      split_csv_go(s, SNil{}, Nil{})

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def bytes_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +h <> +t:
      bytes_to_string_go(t, acc ++ SCon{Chr{h}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string_go(bs, SNil{})

def hex_to_string2(m: Maybe<&1, List<&1, U32>>) -> String:
  match m:
    case Some{bs}:
      bytes_to_string(Common.byte_list_copy(bs))
    case None{}:
      SNil{}

def hex_to_string(+s: String) -> String:
  hex_to_string2(Bytes.from_hex(s))

def hex_to_bytes2(m: Maybe<&1, List<&1, U32>>) -> +List<U32>:
  match m:
    case Some{bs}:
      Common.byte_list_copy(bs)
    case None{}:
      Nil{}

def hex_to_bytes(+s: String) -> +List<U32>:
  hex_to_bytes2(Bytes.from_hex(s))

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def expect_kind.pick(ok: Bool, +got: String, +id: String, +evalue: String) -> (String & Bool):
  match ok:
    case True{}:
      expect_value(id, got, evalue)
    case False{}:
      verdict_go(id, False{}, "unknown-kind")

def expect_kind(+ok: Bool, +got: String, +id: String, +evalue: String) -> (String & Bool):
  expect_kind.pick(ok, got, id, evalue)

def bool_str(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

# --- capability dispatch ----------------------------------------------------

def one(+cap: String, +a0: String) -> String:
  match cap:
    case "relay-status":
      Rly.relay_status_decision(hex_to_string(a0))
    case "brc33-list-request":
      Rly.brc33_list_request_decision(hex_to_string(a0))
    case "brc246-purpose":
      Rly.brc246_purpose_decision(hex_to_string(a0))
    case "brc246-device":
      Rly.brc246_device_decision(hex_to_string(a0))
    case "brc231-ack":
      Rly.brc231_ack_decision(split_csv(hex_to_string(a0)))
    case "brc33-ack":
      Rly.brc33_ack_decision(split_csv(hex_to_string(a0)))
    case _:
      "UNKNOWN-CAPABILITY"

def two(+cap: String, +a0: String, +a1: String) -> String:
  match cap:
    case "phip-authorize":
      Rly.phip_authorize_decision(hex_to_string(a0), hex_to_string(a1))
    case _:
      "UNKNOWN-CAPABILITY"

def brc231_send_args(+a0: String, +a1: String, +a2: String) -> String:
  # a0 and a2 are raw-field hex strings (verified against lowercase-hex by the harness);
  # a1 is the raw messageBox string.
  Rly.brc231_send_decision(a0, hex_to_string(a1), a2)

def brc231_entry_args(+a0: String, +a1: String, +a2: String) -> String:
  # a0 (the tstr messageId) is a raw string; a1 and a2 are raw-field hex strings.
  Rly.brc231_list_entry_decision(hex_to_string(a0), a1, a2)

def three(+cap: String, +a0: String, +a1: String, +a2: String) -> String:
  match cap:
    case "brc33-send":
      Rly.brc33_send_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), "")
    case _:
      "UNKNOWN-CAPABILITY"

def four(+cap: String, +a0: String, +a1: String, +a2: String, +a3: String) -> String:
  match cap:
    case "brc33-send":
      Rly.brc33_send_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3))
    case "brc246-dial-before":
      bool_str(Rly.brc246_dial_before(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3)))
    case "phip-propagate":
      Rly.phip_propagate_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3))
    case _:
      "UNKNOWN-CAPABILITY"

def five(+cap: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String) -> String:
  match cap:
    case "phip-token":
      Rly.phip_token_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4))
    case _:
      "UNKNOWN-CAPABILITY"

def two_fields(+cap: String, +id: String, +a0: String, +a1: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), two(cap, a0, a1), id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def four_fields(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), four(cap, a0, a1, a2, a3), id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def five_fields(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), five(cap, a0, a1, a2, a3, a4), id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def one_field(+cap: String, +id: String, +a0: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), one(cap, a0), id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def brc232_mime_fields(+id: String, +a0: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), Rly.brc232_mime_decision(hex_to_bytes(a0)), id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def three_fields_session(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), Rly.brc246_session_message_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2)), id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")


def three_session(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              three_fields_session(cap, id, a0, a1, a2, r2)
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def three_fields_step(+id: String, +got: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), got, id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")


def three_fields(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "brc231-send":
      three_fields_step(id, brc231_send_args(a0, a1, a2), r)
    case "brc231-list-entry":
      three_fields_step(id, brc231_entry_args(a0, a1, a2), r)
    case "brc33-message-entry":
      three_fields_step(id, Rly.brc33_message_entry_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2)), r)
    case _:
      three_fields_step(id, three(cap, a0, a1, a2), r)


def three_bin(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              three_fields(cap, id, a0, a1, a2, r2)
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def three_send(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> +r3:
                  four_fields(cap, id, a0, a1, a2, a3, r3)
                case Nil{}:
                  three_fields(cap, id, a0, a1, a2, r2)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def four_dial(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> +r3:
                  four_fields(cap, id, a0, a1, a2, a3, r3)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def five_phip_token(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> +r3:
                  match r3:
                    case +a4 <> +r4:
                      five_fields(cap, id, a0, a1, a2, a3, a4, r4)
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def two_phip_authorize(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          two_fields(cap, id, a0, a1, r1)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def four_phip_propagate(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +a0 <> +r0:
      match r0:
        case +a1 <> +r1:
          match r1:
            case +a2 <> +r2:
              match r2:
                case +a3 <> +r3:
                  four_fields(cap, id, a0, a1, a2, a3, r3)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def rest_fields_step(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "brc33-list-request":
      match r:
        case +a0 <> +r0:
          one_field(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "brc246-purpose":
      match r:
        case +a0 <> +r0:
          one_field(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "brc246-device":
      match r:
        case +a0 <> +r0:
          one_field(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "brc231-ack":
      match r:
        case +a0 <> +r0:
          one_field(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "brc33-ack":
      match r:
        case +a0 <> +r0:
          one_field(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "brc246-session":
      three_session(cap, id, r)
    case "brc232-mime":
      match r:
        case +a0 <> +r0:
          brc232_mime_fields(id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "brc231-send":
      three_bin(cap, id, r)
    case "brc231-list-entry":
      three_bin(cap, id, r)
    case "brc33-send":
      three_send(cap, id, r)
    case "brc33-message-entry":
      three_bin(cap, id, r)
    case "brc246-dial-before":
      four_dial(cap, id, r)
    case "phip-token":
      five_phip_token(cap, id, r)
    case "phip-authorize":
      two_phip_authorize(cap, id, r)
    case "phip-propagate":
      four_phip_propagate(cap, id, r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def rest_fields(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "relay-status":
      match r:
        case +a0 <> +r0:
          one_field(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      rest_fields_step(cap, id, r)


def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          rest_fields(cap, id, rest)
        case _:
          verdict_go(id, False{}, "missing-capability")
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
      IO.bind(Unit, Unit, IO.print("usage: relay_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: relay_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
