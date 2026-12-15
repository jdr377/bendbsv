import Base
import ../../../pkgs/primitives/bytes.bend as Bytes
import ../../../pkgs/primitives/hash.bend as Hash
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/transactions/tx_bytes.bend as Tx
import ../../../pkgs/transactions/tx_frame.bend as Frame

# Wave-6 Track C contract runner for BRC-12 transaction frames.
# Thin adapter only: hex <-> bytes, capability dispatch, calls the real pure
# entries in pkgs/transactions/tx_frame.bend (and Tx.deserialize_checked for
# the legacy capability), serializes the outcome as one string per fixture:
#   <id>|<capability>|<input hex>|value|<expected decision>
# Capabilities: frame-exact, frame-stream, frame-header, frame-encode,
# frame-encode-typed, frame-legacy-raw.

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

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

def hex_to_bytes_go(parsed: Maybe<&1, List<&1, U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def hex_or_empty_go(m: Maybe<+List<U32>>) -> +List<U32>:
  match m:
    case Some{+bs}:
      bs
    case None{}:
      Nil{}

def hex_or_empty(+s: String) -> +List<U32>:
  hex_or_empty_go(hex_to_bytes(s))

def to_hex_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      to_hex_go(t, acc ++ Bytes.byte_hex(b))

def to_hex(+bs: +List<U32>) -> String:
  to_hex_go(bs, SNil{})

def u16be_hex(+proto: U32) -> String:
  to_hex([(proto / 256 % 256 : U32), (proto % 256 : U32)])

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def wire_tag(+e: Tx.TxWireError) -> String:
  match e:
    case Tx.BadByte{}:
      "bad-byte"
    case Tx.Truncated{}:
      "truncated"
    case Tx.Trailing{}:
      "trailing"
    case Tx.NonMinimal{}:
      "non-minimal"
    case Tx.TooLong{}:
      "too-long"
    case Tx.Unsupported{}:
      "unsupported"

def payload_tag(+e: Tx.TxWireError) -> String:
  "rejected:payload-" ++ wire_tag(e)

def exact_done(r: Result<&2, &2, Frame.TxFrameError, Frame.TxFrame>) -> String:
  match r:
    case Fail{e}:
      Frame.frame_error_tag(e)
    case Done{fr}:
      match fr:
        case Frame.TxFrame{_, +txid, +payload, _}:
          "ok:" ++ to_hex(txid) ++ ":" ++ to_hex(payload)

def stream_done(r: Result<&2, &2, Frame.TxFrameError, Frame.TxFrameStream>) -> String:
  match r:
    case Fail{e}:
      Frame.frame_error_tag(e)
    case Done{st}:
      match st:
        case Frame.TxFrameStream{fr, +leftover}:
          match fr:
            case Frame.TxFrame{_, +txid, +payload, _}:
              "ok:" ++ to_hex(txid) ++ ":" ++ to_hex(payload) ++ ":" ++ to_hex(leftover)

def header_done(r: Result<&2, &2, Frame.TxFrameError, Frame.TxFrameHeader>) -> String:
  match r:
    case Fail{e}:
      Frame.frame_error_tag(e)
    case Done{hdr}:
      match hdr:
        case Frame.TxFrameHeader{+proto, +txid, +payload_len, +rest}:
          "ok:" ++ u16be_hex(proto) ++ ":" ++ to_hex(txid) ++ ":" ++ to_hex(Hash.put_u32_be(payload_len)) ++ ":" ++ to_hex(rest)

def encode_done(r: Result<&2, &2, Frame.TxFrameError, +List<U32>>) -> String:
  match r:
    case Fail{e}:
      Frame.frame_error_tag(e)
    case Done{+framed}:
      "ok:" ++ to_hex(framed)

def typed_from_wire(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> String:
  match r:
    case Fail{e}:
      payload_tag(e)
    case Done{tx}:
      "ok:" ++ to_hex(Frame.encode_frame(tx))

def legacy_outputs(+outputs: +List<Tx.TxOutBytes>, +raw: +List<U32>) -> String:
  match outputs:
    case Nil{}:
      "rejected:no-output"
    case Con{Tx.TxOutBytes{+amount, _}, _}:
      "ok:" ++ to_hex(Hash.hash256(raw)) ++ ":" ++ to_hex(amount)

def legacy_done(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +raw: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "rejected:" ++ wire_tag(e)
    case Done{tx}:
      match tx:
        case Tx.TransactionBytes{_, _, +outputs, _}:
          legacy_outputs(outputs, raw)

def decision_for(+cap: String, +bs: +List<U32>) -> String:
  match cap:
    case "frame-exact":
      exact_done(Frame.decode_frame_exact(bs))
    case "frame-stream":
      stream_done(Frame.decode_frame_stream(bs))
    case "frame-header":
      header_done(Frame.decode_frame_header(bs))
    case "frame-encode":
      encode_done(Frame.encode_frame_raw(bs))
    case "frame-encode-typed":
      typed_from_wire(Tx.deserialize_checked(bs))
    case "frame-legacy-raw":
      legacy_done(Tx.deserialize_checked(bs), bs)
    case _:
      "UNKNOWN-CAPABILITY"

def run_fixture(+cap: String, +id: String, +input_hex: String, +ekind: String, +evalue: String) -> (String & Bool):
  expect_value(id, decision_for(cap, hex_or_empty(input_hex)), evalue)

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +r2:
          match r2:
            case +input_hex <> +r3:
              match r3:
                case +ekind <> +r4:
                  match r4:
                    case +evalue <> Nil{}:
                      run_fixture(cap, id, input_hex, ekind, evalue)
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "missing-kind")
            case _:
              verdict_go(id, False{}, "missing-input-hex")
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
      IO.bind(Unit, Unit, IO.print("usage: frame_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: frame_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
