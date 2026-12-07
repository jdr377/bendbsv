import Base
import ../pkgs/protocols/linkage.bend as Lk

# Contract-boundary runner for the linkage suite (bsv-plan-cat-linkage).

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

# --- pinned pubkeys and claims

def pub_a() -> +List<U32>:
  Con{3, [10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10]}

def pub_b() -> +List<U32>:
  Con{2, [20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20]}

def pub_c() -> +List<U32>:
  Con{2, [30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30]}

def ctx1() -> Lk.ClaimContext:
  Lk.ClaimCtx{Lk.CounterpartyClaim{}, pub_a(), pub_b(), pub_c(), 2, "social", "4"}

def ctx_self() -> Lk.ClaimContext:
  Lk.ClaimCtx{Lk.CounterpartyClaim{}, pub_a(), pub_b(), pub_a(), 2, "social", "4"}

def ctx2() -> Lk.ClaimContext:
  Lk.ClaimCtx{Lk.SpecificClaim{}, pub_a(), pub_b(), pub_c(), 2, "social", "4"}

def cp_rec_ok() -> Lk.LinkageRecord:
  Lk.CounterpartyRec{pub_a(), pub_b(), pub_c(), "2023-09-06T20:49:45.611Z", [99, 88, 77]}

def cp_rec_self() -> Lk.LinkageRecord:
  Lk.CounterpartyRec{pub_a(), pub_b(), pub_c(), "2023-09-06T20:49:45.611Z", [99, 88, 77]}

def cp_rec_empty_payload() -> Lk.LinkageRecord:
  Lk.CounterpartyRec{pub_a(), pub_b(), pub_c(), "2023-09-06T20:49:45.611Z", Nil{}}

def sp_rec_ok() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_c(), 2, "social", "4", [11, 22, 33], 0, Nil{}}

def sp_rec_wrong_counterparty() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_b(), 2, "social", "4", [11, 22, 33], 0, Nil{}}

def sp_rec_wrong_level() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_c(), 1, "social", "4", [11, 22, 33], 0, Nil{}}

def sp_rec_wrong_protocol() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_c(), 2, "loans", "4", [11, 22, 33], 0, Nil{}}

def sp_rec_wrong_keyid() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_c(), 2, "social", "9", [11, 22, 33], 0, Nil{}}

def sp_rec_bad_proof_type() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_c(), 2, "social", "4", [11, 22, 33], 1, Con{9, Nil{}}}

def sp_rec_bad_proof_payload() -> Lk.LinkageRecord:
  Lk.SpecificRec{pub_a(), pub_b(), pub_c(), 2, "social", "4", [11, 22, 33], 0, Con{9, Nil{}}}

def err_str(e: Lk.LinkageError) -> String:
  match e:
    case Lk.BadRecordType{}:
      "BadRecordType"
    case Lk.BadProver{}:
      "BadProver"
    case Lk.BadVerifier{}:
      "BadVerifier"
    case Lk.BadCounterparty{}:
      "BadCounterparty"
    case Lk.SelfLinkage{}:
      "SelfLinkage"
    case Lk.BadRevelationTime{}:
      "BadRevelationTime"
    case Lk.BadProofWidth{}:
      "BadProofWidth"
    case Lk.BadProofPayload{}:
      "BadProofPayload"
    case Lk.UnsupportedProofType{}:
      "UnsupportedProofType"
    case Lk.KindMismatch{}:
      "KindMismatch"
    case Lk.ProverContext{}:
      "ProverContext"
    case Lk.VerifierContext{}:
      "VerifierContext"
    case Lk.CounterpartyContext{}:
      "CounterpartyContext"
    case Lk.SecurityLevelContext{}:
      "SecurityLevelContext"
    case Lk.ProtocolContext{}:
      "ProtocolContext"
    case Lk.KeyIdContext{}:
      "KeyIdContext"

def ok_str(r: Result<&2, &2, Lk.LinkageError, Lk.LinkageOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      err_str(e)

def port_str(+p: Lk.LinkagePort) -> String:
  match p:
    case Lk.LinkageUnavailable{}:
      "unavailable"
    case Lk.LinkageAvailable{}:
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
    case "linkage-cp-ok":
      ok_str(Lk.record_ok(cp_rec_ok(), ctx1()))
    case "linkage-cp-self-linkage":
      ok_str(Lk.record_ok(cp_rec_self(), ctx_self()))
    case "linkage-cp-kind-mismatch":
      ok_str(Lk.record_ok(cp_rec_ok(), ctx2()))
    case "linkage-cp-encrypted-empty":
      ok_str(Lk.record_ok(cp_rec_empty_payload(), ctx1()))
    case "linkage-spc-ok":
      ok_str(Lk.record_ok(sp_rec_ok(), ctx2()))
    case "linkage-spc-counterparty-mismatch":
      ok_str(Lk.record_ok(sp_rec_wrong_counterparty(), ctx2()))
    case "linkage-spc-wrong-security-level":
      ok_str(Lk.record_ok(sp_rec_wrong_level(), ctx2()))
    case "linkage-spc-wrong-protocol":
      ok_str(Lk.record_ok(sp_rec_wrong_protocol(), ctx2()))
    case "linkage-spc-wrong-key-id":
      ok_str(Lk.record_ok(sp_rec_wrong_keyid(), ctx2()))
    case "linkage-spc-proof-type-unsupported":
      ok_str(Lk.record_ok(sp_rec_bad_proof_type(), ctx2()))
    case "linkage-spc-proof-payload":
      ok_str(Lk.record_ok(sp_rec_bad_proof_payload(), ctx2()))
    case "schnorr-verify-available":
      port_str(Lk.schnorr_verify_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: linkage_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: linkage_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: linkage_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
