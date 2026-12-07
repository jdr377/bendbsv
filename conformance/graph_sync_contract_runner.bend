import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/graph_sync.bend as GS

# Contract-boundary runner for the graph-sync suite (bsv-plan-cat-graph-sync).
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

def thirty_two() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def thirty_one() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def outpoint_ok() -> GS.InvOutpoint:
  GS.InvOutpoint{thirty_two(), 0}

def outpoint_bad() -> GS.InvOutpoint:
  GS.InvOutpoint{thirty_one(), 0}

def spent_ok() -> GS.InvSpentInput:
  GS.InvSpentInput{GS.InvOutpoint{thirty_two(), 1}, thirty_two()}

def spent_bad_txid() -> GS.InvSpentInput:
  GS.InvSpentInput{GS.InvOutpoint{thirty_one(), 1}, thirty_two()}

def spent_bad_hash() -> GS.InvSpentInput:
  GS.InvSpentInput{GS.InvOutpoint{thirty_two(), 1}, thirty_one()}

def record_minimal() -> GS.InvRecord:
  GS.InvRecord{outpoint_ok(), Some{[1, 2, 3, 4]}, Some{GS.MinedBump{[170, 170, 170]}}, None{}, Nil{}}

def record_spent() -> GS.InvRecord:
  GS.InvRecord{outpoint_ok(), Some{[1, 2, 3, 4]}, Some{GS.MinedBump{[170, 170, 170]}}, None{}, Con{spent_ok(), Nil{}}}

def record_bad_outpoint() -> GS.InvRecord:
  GS.InvRecord{outpoint_bad(), Some{[1, 2, 3, 4]}, Some{GS.MinedBump{[170, 170, 170]}}, None{}, Nil{}}

def record_bad_spent_txid() -> GS.InvRecord:
  GS.InvRecord{outpoint_ok(), Some{[1, 2, 3, 4]}, Some{GS.MinedBump{[170, 170, 170]}}, None{}, Con{spent_bad_txid(), Nil{}}}

def record_bad_spent_hash() -> GS.InvRecord:
  GS.InvRecord{outpoint_ok(), Some{[1, 2, 3, 4]}, Some{GS.MinedBump{[170, 170, 170]}}, None{}, Con{spent_bad_hash(), Nil{}}}

def record_bad_metadata() -> GS.InvRecord:
  GS.InvRecord{outpoint_ok(), Some{[1, 2, 3, 4]}, Some{GS.MinedBump{[170, 170, 170]}}, Some{thirty_one()}, Nil{}}

def error_str(e: GS.InvError) -> String:
  match e:
    case GS.OutpointTxid{}:
      "OutpointTxid"
    case GS.SpentTxid{}:
      "SpentTxid"
    case GS.SpentMetadataHash{}:
      "SpentMetadataHash"
    case GS.MetadataHash{}:
      "MetadataHash"
    case GS.RawTransactionBytes{}:
      "RawTransactionBytes"
    case GS.ProofBytes{}:
      "ProofBytes"

def inv_result_str(r: Result<&2, &2, GS.InvError, GS.InvOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def ctx_full() -> GS.RoleContext:
  GS.RoleContext{True{}, True{}, True{}, True{}, True{}}

def ctx_no_root() -> GS.RoleContext:
  GS.RoleContext{False{}, True{}, True{}, True{}, True{}}

def ctx_no_fees() -> GS.RoleContext:
  GS.RoleContext{True{}, False{}, True{}, True{}, True{}}

def ctx_no_consistency() -> GS.RoleContext:
  GS.RoleContext{True{}, True{}, False{}, True{}, True{}}

def ctx_no_pow() -> GS.RoleContext:
  GS.RoleContext{True{}, True{}, True{}, False{}, True{}}

def ctx_no_notify() -> GS.RoleContext:
  GS.RoleContext{True{}, True{}, True{}, True{}, False{}}

def role_error_str(e: GS.RoleContextError) -> String:
  match e:
    case GS.MissingMerkleRoot{}:
      "MissingMerkleRoot"
    case GS.MissingFeesSum{}:
      "MissingFeesSum"
    case GS.MissingGraphConsistency{}:
      "MissingGraphConsistency"
    case GS.MissingValidPow{}:
      "MissingValidPow"
    case GS.MissingChildNotification{}:
      "MissingChildNotification"

def role_result_str(r: Result<&2, &2, GS.RoleContextError, GS.RoleContextOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      role_error_str(e)

def knowledge_str(+k: GS.ItemKnowledge) -> String:
  match k:
    case GS.Unknown{}:
      "Unknown"
    case GS.Known{}:
      "Known"
    case GS.KnownDifferentMetadata{}:
      "KnownDifferentMetadata"

def decision_str(+k: GS.ItemKnowledge) -> String:
  GS.sync_decision_str(GS.gasp_decide(k))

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
    case "inv-ok-minimal":
      inv_result_str(GS.inv_ok(record_minimal()))
    case "inv-ok-spent":
      inv_result_str(GS.inv_ok(record_spent()))
    case "inv-rej-outpoint-txid":
      inv_result_str(GS.inv_ok(record_bad_outpoint()))
    case "inv-rej-spent-txid":
      inv_result_str(GS.inv_ok(record_bad_spent_txid()))
    case "inv-rej-spent-metadata-hash":
      inv_result_str(GS.inv_ok(record_bad_spent_hash()))
    case "inv-rej-metadata-hash":
      inv_result_str(GS.inv_ok(record_bad_metadata()))
    case "inv-decision-known":
      decision_str(GS.Known{})
    case "inv-decision-unknown":
      decision_str(GS.Unknown{})
    case "inv-decision-different":
      decision_str(GS.KnownDifferentMetadata{})
    case "inv-port-network-unavailable":
      GS.sync_port_str(GS.network_sync_availability())
    case "inv-port-bloom-unsupported":
      GS.sync_port_str(GS.bloom_filter_availability())
    case "b83-edge-ok":
      role_result_str(GS.role_context_ok(GS.PopEdgeValidator{}, ctx_full()))
    case "b83-edge-rej-no-root":
      role_result_str(GS.role_context_ok(GS.PopEdgeValidator{}, ctx_no_root()))
    case "b83-edge-rej-no-fees":
      role_result_str(GS.role_context_ok(GS.PopEdgeValidator{}, ctx_no_fees()))
    case "b83-graph-ok":
      role_result_str(GS.role_context_ok(GS.GlobalAggregator{}, ctx_full()))
    case "b83-graph-rej-consistency":
      role_result_str(GS.role_context_ok(GS.GlobalAggregator{}, ctx_no_consistency()))
    case "b83-graph-rej-pow":
      role_result_str(GS.role_context_ok(GS.GlobalAggregator{}, ctx_no_pow()))
    case "b83-notify-ok":
      role_result_str(GS.role_context_ok(GS.DownstreamNotifier{}, ctx_full()))
    case "b83-notify-rej":
      role_result_str(GS.role_context_ok(GS.DownstreamNotifier{}, ctx_no_notify()))
    case "b83-port-merkle-available":
      GS.sync_port_str(GS.merkle_verify_availability())
    case "b83-port-inv-deliver-unavailable":
      GS.sync_port_str(GS.inv_deliver_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: graph_sync_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: graph_sync_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
