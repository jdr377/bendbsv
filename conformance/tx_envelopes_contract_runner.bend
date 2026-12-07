import Base
import ../pkgs/protocols/tx_envelopes.bend as Tx
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the transaction envelopes suite
# (bsv-plan-cat-tx-envelopes).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.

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

def tx_a() -> +List<U32>:
  [1, 0, 0, 0, 0, 1, 100, 0, 0, 0, 0, 0, 0, 0, 34, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 0, 0, 0, 0]

def tx_b() -> +List<U32>:
  [1, 0, 0, 0, 0, 1, 100, 0, 0, 0, 0, 0, 0, 0, 34, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 1, 0, 0, 0]

def tx_c() -> +List<U32>:
  [1, 0, 0, 0, 0, 1, 100, 0, 0, 0, 0, 0, 0, 0, 34, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 2, 0, 0, 0]


def thirty_two() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def thirty_one() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def eighty_h.go(+seed: U32, +n: Nat, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      eighty_h.go(seed, p, Con{seed, acc})

def eighty_h(+seed: U32) -> +List<U32>:
  eighty_h.go(seed, 80n, Nil{})

def mapi_txid() -> +List<U32>:
  thirty_two()

def u64_u32(lo: U32, hi: U32) -> U64.U64:
  U64.U64{lo, hi}

def proof_ok() -> Tx.SpvProofAttachment:
  Tx.SpvProofAttachment{thirty_two(), thirty_two(), u64_u32(3001, 0)}

def proof_bad_root() -> Tx.SpvProofAttachment:
  Tx.SpvProofAttachment{thirty_one(), thirty_two(), u64_u32(3001, 0)}

def mapi_ok() -> Tx.MapiResponseAttachment:
  Tx.MapiResponseAttachment{thirty_two(), [1, 2, 3]}

def mapi_bad() -> Tx.MapiResponseAttachment:
  Tx.MapiResponseAttachment{thirty_one(), [1, 2, 3]}

def child_with_proof() -> Tx.EverettInput:
  Tx.mk_input(tx_b(), Some{proof_ok()}, Nil{}, Nil{})

def child_no_proof_no_inputs() -> Tx.EverettInput:
  Tx.mk_input(tx_b(), None{}, Nil{}, Nil{})

def grandchild_with_proof() -> Tx.EverettInput:
  Tx.mk_input(tx_c(), Some{proof_ok()}, Nil{}, Nil{})

def child_with_grandchild() -> Tx.EverettInput:
  Tx.mk_input(tx_b(), None{}, Nil{}, Con{grandchild_with_proof(), Nil{}})

def env_with_proof() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), Some{proof_ok()}, Nil{}, Nil{}, Nil{}, False{}}

def env_nested() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Nil{}, Con{child_with_proof(), Nil{}}, Nil{}, False{}}

def env_nested_two_levels() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Nil{}, Con{child_with_grandchild(), Nil{}}, Nil{}, False{}}

def env_missing_proof_no_inputs() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Nil{}, Nil{}, Nil{}, False{}}

def env_missing_proof_nested() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Nil{}, Con{child_no_proof_no_inputs(), Nil{}}, Nil{}, False{}}

def env_bad_raw() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{[10, 20, 30], Some{proof_ok()}, Nil{}, Nil{}, Nil{}, False{}}

def env_headers_ok() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), Some{proof_ok()}, Nil{}, Nil{}, Con{eighty_h(170), Nil{}}, False{}}

def seventy_nine_h.go(+seed: U32, +n: Nat, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      seventy_nine_h.go(seed, p, Con{seed, acc})

def seventy_nine_h(+seed: U32) -> +List<U32>:
  seventy_nine_h.go(seed, 79n, Nil{})

def env_headers_bad() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), Some{proof_ok()}, Nil{}, Nil{}, Con{eighty_h(170), Con{seventy_nine_h(171), Nil{}}}, False{}}

def env_bad_spv() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), Some{proof_bad_root()}, Nil{}, Nil{}, Nil{}, False{}}

def env_bad_mapi() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Con{mapi_bad(), Nil{}}, Con{child_with_proof(), Nil{}}, Nil{}, False{}}

def env_duplicate_pruned() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Nil{}, Con{Tx.mk_input(tx_a(), Some{proof_ok()}, Nil{}, Nil{}), Nil{}}, Nil{}, True{}}

def env_duplicate_no_pruned() -> Tx.EverettEnvelope:
  Tx.EverettEnvelope{tx_a(), None{}, Nil{}, Con{Tx.mk_input(tx_a(), Some{proof_ok()}, Nil{}, Nil{}), Nil{}}, Nil{}, False{}}

def envelope_error_str(e: Tx.EnvelopeError) -> String:
  match e:
    case Tx.MissingRawTx{}:
      "MissingRawTx"
    case Tx.RawTxUnparsable{}:
      "RawTxUnparsable"
    case Tx.MissingProofAndInputs{}:
      "MissingProofAndInputs"
    case Tx.BadHeaderLength{}:
      "BadHeaderLength"
    case Tx.BadHashLength{}:
      "BadHashLength"
    case Tx.DuplicateTreeReferenceWithoutPruned{}:
      "DuplicateTreeReferenceWithoutPruned"

def envelope_result_str(r: Result<&2, &2, Tx.EnvelopeError, Tx.EverettOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      envelope_error_str(e)

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def u64_10() -> U64.U64:
  U64.U64{10, 0}

def u64_12345() -> U64.U64:
  U64.U64{12345, 0}

def u64_max() -> U64.U64:
  U64.U64{4294967295, 4294967295}

def u64_100() -> U64.U64:
  U64.U64{100, 0}

def thirty_two_bytes() -> +List<U32>:
  thirty_two()

def tx_blk() -> Tx.TxoBlk:
  Tx.TxoBlk{u64_10(), thirty_two(), u64_12345()}

def tx_blk_bad() -> Tx.TxoBlk:
  Tx.TxoBlk{u64_10(), thirty_one(), u64_12345()}

def tx_edge_out_100() -> Tx.TxoEdgeOut:
  Tx.TxoEdgeOut{u64_100(), 0n, None{}}

def tx_edge_out_max() -> Tx.TxoEdgeOut:
  Tx.TxoEdgeOut{u64_max(), 0n, None{}}

def tx_edge_out_i5() -> Tx.TxoEdgeOut:
  Tx.TxoEdgeOut{u64_100(), 5n, None{}}

def tx_edge_in_ok() -> Tx.TxoEdgeIn:
  Tx.TxoEdgeIn{thirty_two(), 0n, None{}}

def tx_edge_in_bad() -> Tx.TxoEdgeIn:
  Tx.TxoEdgeIn{thirty_one(), 0n, None{}}

def push_b(idx: Nat) -> Tx.TxoPush:
  Tx.TxoPush{Tx.PushBinary{}, idx, "aGVsbG8="}

def push_lb(idx: Nat) -> Tx.TxoPush:
  Tx.TxoPush{Tx.PushLargeBinary{}, idx, "bGFyZ2VwbFNob3Q="}

def push_s(idx: Nat) -> Tx.TxoPush:
  Tx.TxoPush{Tx.PushSearch{}, idx, "hello"}

def txo_minimal() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Nil{}}

def txo_blk() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, Some{tx_blk()}, Nil{}, Nil{}, Nil{}}

def txo_blk_bad_hash() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, Some{tx_blk_bad()}, Nil{}, Nil{}, Nil{}}

def txo_bad_tx_hash() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_one(), tx_a()}, None{}, Nil{}, Nil{}, Nil{}}

def txo_bad_raw() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), [10, 20, 30]}, None{}, Nil{}, Nil{}, Nil{}}

def txo_out_edge() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Con{Tx.TxoOut{0n, Nil{}, None{}, None{}, None{}, tx_edge_out_100()}, Nil{}}}

def txo_out_edge_max() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Con{Tx.TxoOut{0n, Nil{}, None{}, None{}, None{}, tx_edge_out_max()}, Nil{}}}

def txo_out_edge_i5() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Con{Tx.TxoOut{0n, Nil{}, None{}, None{}, None{}, tx_edge_out_i5()}, Nil{}}}

def txo_out_index() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Con{Tx.TxoOut{1n, Nil{}, None{}, None{}, None{}, tx_edge_out_100()}, Nil{}}}

def txo_out_pushes() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Con{Tx.TxoOut{0n, Con{push_b(0n), Con{push_b(1n), Con{push_s(0n), Nil{}}}}, None{}, None{}, None{}, tx_edge_out_100()}, Nil{}}}

def txo_out_pushes_reversed() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Nil{}, Con{Tx.TxoOut{0n, Con{push_b(1n), Con{push_b(0n), Nil{}}}, None{}, None{}, None{}, tx_edge_out_100()}, Nil{}}}

def txo_in_index() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Con{Tx.TxoIn{1n, Nil{}, None{}, None{}, None{}, tx_edge_in_ok()}, Nil{}}, Nil{}}

def txo_in_edge_bad() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Con{Tx.TxoIn{0n, Nil{}, None{}, None{}, None{}, tx_edge_in_bad()}, Nil{}}, Nil{}}

def txo_in_pushes_reversed() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Nil{}, Con{Tx.TxoIn{0n, Con{push_b(1n), Con{push_b(0n), Nil{}}}, None{}, None{}, None{}, tx_edge_in_ok()}, Nil{}}, Nil{}}

def txo_coinbase() -> Tx.Txo:
  Tx.Txo{Tx.TxoTx{thirty_two(), tx_a()}, None{}, Con{255, Con{255, Nil{}}}, Nil{}, Nil{}}

def txo_error_str(e: Tx.TxoError) -> String:
  match e:
    case Tx.TxHashLength{}:
      "TxHashLength"
    case Tx.TxRawUnparsable{}:
      "TxRawUnparsable"
    case Tx.BlkHashLength{}:
      "BlkHashLength"
    case Tx.InIndex{}:
      "InIndex"
    case Tx.InEdgeHashLength{}:
      "InEdgeHashLength"
    case Tx.InPushOrder{}:
      "InPushOrder"
    case Tx.OutIndex{}:
      "OutIndex"
    case Tx.OutEdgeIndex{}:
      "OutEdgeIndex"
    case Tx.OutPushOrder{}:
      "OutPushOrder"

def txo_result_str(r: Result<&2, &2, Tx.TxoError, Tx.TxoOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      txo_error_str(e)

def result_tag(r: Result<&2, &2, Tx.EnvelopeError, Tx.EverettOk>) -> String:
  envelope_result_str(r)

def tagged_envelope(+e: Tx.EverettEnvelope) -> Result<&2, &2, Tx.EnvelopeError, Tx.EverettOk>:
  Tx.everett_envelope(e)

def port_availability_str(+p: Tx.EnvelopePortAvailability) -> String:
  match p:
    case Tx.EnvelopeUnavailable{}:
      "unavailable"
    case Tx.EnvelopeAvailable{}:
      "available"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pick_verdict(+cap: String) -> String:
  match cap:
    case "env-ok-single":
      envelope_result_str(Tx.everett_envelope(env_with_proof()))
    case "env-ok-nested":
      envelope_result_str(Tx.everett_envelope(env_nested()))
    case "env-ok-nested-two-levels":
      envelope_result_str(Tx.everett_envelope(env_nested_two_levels()))
    case "env-rej-missing-proof-inputs":
      envelope_result_str(Tx.everett_envelope(env_missing_proof_no_inputs()))
    case "env-rej-missing-proof-inputs-nested":
      envelope_result_str(Tx.everett_envelope(env_missing_proof_nested()))
    case "env-rej-raw-tx":
      envelope_result_str(Tx.everett_envelope(env_bad_raw()))
    case "env-ok-headers":
      envelope_result_str(Tx.everett_envelope(env_headers_ok()))
    case "env-rej-header-length":
      envelope_result_str(Tx.everett_envelope(env_headers_bad()))
    case "env-rej-spv-hash":
      envelope_result_str(Tx.everett_envelope(env_bad_spv()))
    case "env-rej-mapi-hash":
      envelope_result_str(Tx.everett_envelope(env_bad_mapi()))
    case "env-pruned-duplicate-ok":
      envelope_result_str(Tx.everett_envelope(env_duplicate_pruned()))
    case "env-rej-duplicate-no-pruned":
      envelope_result_str(Tx.everett_envelope(env_duplicate_no_pruned()))
    case "env-port-spv-unavailable":
      port_availability_str(Tx.spv_proof_verify_availability())
    case "txo-ok-minimal":
      txo_result_str(Tx.txo_validate(txo_minimal()))
    case "txo-ok-blk":
      txo_result_str(Tx.txo_validate(txo_blk()))
    case "txo-ok-out-edge":
      txo_result_str(Tx.txo_validate(txo_out_edge()))
    case "txo-ok-max-u64":
      txo_result_str(Tx.txo_validate(txo_out_edge_max()))
    case "txo-ok-pushes":
      txo_result_str(Tx.txo_validate(txo_out_pushes()))
    case "txo-ok-coinbase":
      txo_result_str(Tx.txo_validate(txo_coinbase()))
    case "txo-rej-tx-hash":
      txo_result_str(Tx.txo_validate(txo_bad_tx_hash()))
    case "txo-rej-raw":
      txo_result_str(Tx.txo_validate(txo_bad_raw()))
    case "txo-rej-blk-hash":
      txo_result_str(Tx.txo_validate(txo_blk_bad_hash()))
    case "txo-rej-in-index":
      txo_result_str(Tx.txo_validate(txo_in_index()))
    case "txo-rej-in-edge":
      txo_result_str(Tx.txo_validate(txo_in_edge_bad()))
    case "txo-rej-in-push-order":
      txo_result_str(Tx.txo_validate(txo_in_pushes_reversed()))
    case "txo-rej-out-index":
      txo_result_str(Tx.txo_validate(txo_out_index()))
    case "txo-rej-out-edge-index":
      txo_result_str(Tx.txo_validate(txo_out_edge_i5()))
    case "txo-rej-out-push-order":
      txo_result_str(Tx.txo_validate(txo_out_pushes_reversed()))
    case "txo-port-txo-construct-unavailable":
      port_availability_str(Tx.txo_construct_availability())
    case _:
      "UNKNOWN-CAPABILITY"

def bool_eq(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      match b:
        case True{}:
          True{}
        case False{}:
          False{}
    case False{}:
      match b:
        case True{}:
          False{}
        case False{}:
          True{}

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdict(cap), value)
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
      IO.bind(Unit, Unit, IO.print("usage: tx_envelopes_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: tx_envelopes_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
