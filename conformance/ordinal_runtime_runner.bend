import Base
import ./inscriptions_contract_runner.bend as Contract
import ../pkgs/protocols/inscriptions.bend as Insc
import ../pkgs/protocols/ordinal_validate.bend as Ord
import ../pkgs/protocols/common.bend as Common
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/transactions/tx_bytes.bend as Tx
import ../pkgs/transactions/outpoint.bend as Prevout
import ../pkgs/transactions/validate.bend as TxValidate

def to_ascii(+bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case head <> tail:
      SCon{Chr{head}, to_ascii(tail)}

def to_hex(+bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case head <> tail:
      Bytes.byte_hex(head) ++ to_hex(tail)

def show_author(r: Result<&2, &2, Insc.InscriptionError, Insc.VerifiedAuthor>) -> String:
  match r:
    case Fail{e}:
      Contract.result_tag(e)
    case Done{Insc.VerifiedAuthor{address, key, digest}}:
      to_ascii(address) ++ ":" ++ to_hex(key) ++ ":" ++ to_hex(digest)

def show_envelope(r: Result<&2, &2, Insc.InscriptionError, Insc.Envelope>) -> String:
  match r:
    case Fail{e}:
      Contract.result_tag(e)
    case Done{Insc.Envelope{mime, data, parent, unknown, n, nonminimal}}:
      to_ascii(mime) ++ ":" ++ to_hex(Hash.sha256(data))

def show_error(e: Ord.OrdinalCheckError) -> String:
  match e:
    case Ord.InputIndexOutOfRange{}:
      "InputIndexOutOfRange"
    case Ord.OutputIndexOutOfRange{}:
      "OutputIndexOutOfRange"
    case Ord.InputOffsetOutOfRange{}:
      "InputOffsetOutOfRange"
    case Ord.AmountOverflow{}:
      "AmountOverflow"
    case Ord.OutputTotalExceedsInputs{}:
      "OutputTotalExceedsInputs"
    case Ord.InvalidOutpoint{}:
      "InvalidOutpoint"
    case Ord.WrongPreviousOutput{}:
      "WrongPreviousOutput"
    case Ord.InvalidSpend{_}:
      "InvalidSpend"
    case Ord.BadAmountEncoding{}:
      "BadAmountEncoding"
    case Ord.NotOneSatoshi{}:
      "NotOneSatoshi"
    case Ord.ParentNotSpent{}:
      "ParentNotSpent"
    case Ord.InvalidInscription{cause}:
      Contract.result_tag(cause)

def show_placement(r: Result<&2, &2, Ord.OrdinalCheckError, Ord.SatoshiPlacement>) -> String:
  match r:
    case Fail{e}:
      show_error(e)
    case Done{Ord.BurnedAsFee{}}:
      "PaidAsFee"
    case Done{Ord.Transferred{vout, offset, amount}}:
      U32.show(vout) ++ ":" ++ to_hex(U64.to_le_bytes(offset)) ++ ":" ++ to_hex(U64.to_le_bytes(amount))

def show_trace(r: Result<&2, &2, Ord.OrdinalCheckError, Ord.OrdinalTrace>) -> String:
  match r:
    case Fail{e}:
      show_error(e)
    case Done{Ord.PaidAsFee{}}:
      "PaidAsFee"
    case Done{Ord.AtOutpoint{Ord.Origin{txid, vout, offset}}}:
      "AtOutpoint:" ++ U32.show(vout) ++ ":" ++ to_hex(U64.to_le_bytes(offset))
    case Done{Ord.EndedInLargerOutput{Ord.Origin{txid, vout, offset}}}:
      "EndedInLargerOutput:" ++ U32.show(vout) ++ ":" ++ to_hex(U64.to_le_bytes(offset))

def show_inscribed_output(r: Result<&2, &2, Ord.OrdinalCheckError, Ord.VerifiedInscription>) -> String:
  match r:
    case Fail{e}:
      show_error(e)
    case Done{Ord.VerifiedInscription{origin, envelope, author}}:
      show_author(Done{author})

def amount_pairs(+bytes: +List<U32>, value: Maybe<U64.U64>, +acc: +List<U64.U64>) -> +List<U64.U64>:
  match bytes value:
    case Nil{} Some{last}:
      List.reverse(&2, U64.U64, last <> acc)
    case a <> b <> c <> d <> e <> f <> g <> h <> rest Some{previous}:
      amount_pairs(rest, U64.from_le_bytes([a, b, c, d, e, f, g, h]), previous <> acc)
    case _ _:
      Nil{}

def take_amounts(+bytes: +List<U32>) -> +List<U64.U64>:
  match bytes:
    case a <> b <> c <> d <> e <> f <> g <> h <> rest:
      amount_pairs(rest, U64.from_le_bytes([a, b, c, d, e, f, g, h]), Nil{})
    case _:
      Nil{}

def fixture_leading_hash() -> +List<U32>:
  Ord.repeat_byte(32n, 5)

def fixture_funding_hash() -> +List<U32>:
  Ord.repeat_byte(32n, 6)

def fixture_output(+amount: U32) -> Tx.TxOutBytes:
  Tx.TxOutBytes{U64.to_le_bytes(U64.U64{amount, 0}), [81]}

def fixture_input(+txid: +List<U32>, +index: U32) -> Tx.TxInBytes:
  Tx.TxInBytes{Prevout.Outpoint{txid, index}, Nil{}, 4294967295}

def path_first() -> Tx.TransactionBytes:
  Tx.TransactionBytes{1, [fixture_input(fixture_funding_hash(), 0), fixture_input(fixture_leading_hash(), 0)], [fixture_output(1), fixture_output(2), fixture_output(1)], 0}

def path_second(+first_txid: +List<U32>, +outputs: +List<Tx.TxOutBytes>) -> Tx.TransactionBytes:
  Tx.TransactionBytes{1, [fixture_input(first_txid, 1), fixture_input(first_txid, 2)], outputs, 0}

def fixture_trace(+outputs: +List<Tx.TxOutBytes>, second_input: U32) -> String:
  +first = path_first()
  +first_txid = Tx.txid(first)
  +first_input : TxValidate.SourceOutput = TxValidate.SourceOutput{fixture_leading_hash(), [fixture_output(1)]}
  +first_funding : TxValidate.SourceOutput = TxValidate.SourceOutput{fixture_funding_hash(), [fixture_output(3)]}
  +second_input_source : TxValidate.SourceOutput = TxValidate.SourceOutput{first_txid, [fixture_output(1), fixture_output(2), fixture_output(1)]}
  show_trace(Ord.trace_ordinal(Ord.Origin{fixture_leading_hash(), 0, U64.U64{0, 0}}, [
    Ord.OrdinalLink{first, [first_input, first_funding], 1},
    Ord.OrdinalLink{path_second(first_txid, outputs), [second_input_source], second_input}
  ]))

def test_transaction(+script: +List<U32>, parent: U32) -> Tx.TransactionBytes:
  Tx.TransactionBytes{1, [fixture_input(fixture_leading_hash(), parent)], [
    Tx.TxOutBytes{U64.to_le_bytes(U64.U64{1, 0}), script}
  ], 0}

def run_case(cap: String, +bytes: +List<U32>) -> Maybe<String>:
  match cap:
    case "auth":
      Some{show_author(Insc.verify_author(bytes))}
    case "envelope":
      Some{show_envelope(Insc.envelope_check(bytes))}
    case "inscription":
      Some{show_inscribed_output(Ord.verify_inscribed_output(test_transaction(bytes, 3), 0))}
    case "parent-missing":
      Some{show_inscribed_output(Ord.verify_inscribed_output(test_transaction(bytes, 2), 0))}
    case "trace-transfer":
      Some{fixture_trace([fixture_output(2), fixture_output(1)], 1)}
    case "trace-chain-end":
      Some{fixture_trace([fixture_output(1), fixture_output(2)], 1)}
    case "trace-burn":
      Some{fixture_trace([fixture_output(2)], 1)}
    case "trace-wrong-prevout":
      Some{fixture_trace([fixture_output(2), fixture_output(1)], 0)}
    case _:
      None{}

def copy_hex(result: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match result:
    case Some{bytes}:
      Some{Common.byte_list_copy(bytes)}
    case None{}:
      None{}

def compare_case(value: Maybe<String>, id: String, +expected: String) -> (String & Bool):
  match value:
    case Some{+actual}:
      Contract.verdict_go(id, String.eq(actual, expected), "expected " ++ expected ++ ", got " ++ actual)
    case None{}:
      Contract.verdict_go(id, False{}, "unknown-capability")

def compare(a: Maybe<+List<U32>>, id: String, cap: String, expected: String) -> (String & Bool):
  match a:
    case Some{bytes}:
      compare_case(run_case(cap, bytes), id, expected)
    case None{}:
      Contract.verdict_go(id, False{}, "invalid-hex-argument")

def compare_hop.offset(offset: Maybe<U64.U64>, +ins: +List<U32>, +outs: +List<U32>, i: U32, id: String, expected: String) -> (String & Bool):
  match offset:
    case Some{n}:
      Contract.expect_value(id, show_placement(Ord.satoshi_forward_hop_checked(take_amounts(ins), i, n, take_amounts(outs))), expected)
    case None{}:
      Contract.verdict_go(id, False{}, "invalid-offset")
def compare_hop(inputs: Maybe<+List<U32>>, output: Maybe<+List<U32>>, raw_offset: Maybe<+List<U32>>, index: Maybe<+List<U32>>, id: String, expected: String) -> (String & Bool):
  match inputs output raw_offset index:
    case Some{ins} Some{outs} Some{offset} Some{a <> b <> c <> d <> Nil{}}:
      compare_hop.offset(U64.from_le_bytes(offset), ins, outs, U32.add(a, U32.add(U32.shln(b, 8n), U32.add(U32.shln(c, 16n), U32.shln(d, 24n)))), id, expected)
    case _ _ _ _:
      Contract.verdict_go(id, False{}, "invalid-hop-arguments")

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case [id, cap, a, kind, expected]:
      compare(copy_hex(Bytes.from_hex(a)), id, cap, expected)
    case [id, "hop", inputs, outputs, offset, idx, kind, expected]:
      compare_hop(copy_hex(Bytes.from_hex(inputs)), copy_hex(Bytes.from_hex(outputs)), copy_hex(Bytes.from_hex(offset)), copy_hex(Bytes.from_hex(idx)), id, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_line(line: String) -> (String & Bool):
  run_fields(Contract.split_pipe(Contract.strip_lf(line)))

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
                      fixture_loop(p, Some{run_line(raw)}, (file2, Done{SNil{}}), passes, fails)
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
      IO.bind(Unit, Unit, IO.print("usage: ordinal_runtime_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: ordinal_runtime_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
