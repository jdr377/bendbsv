import Base
import ../pkgs/protocols/asm.bend as Asm
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the ASM-grammar suite
# (bsv-plan-cat-asm). Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The fixtures pin the two ASM grammars of BRC-14/BRC-15/BRC-106.
# See conformance/fixtures/asm/generate_contract_fixtures.py.

# --- pinned vectors ---

def p2pkh() -> +List<U32>:
  [118, 169, 20, 87, 245, 14, 19, 219, 152, 168, 142, 158, 27, 143, 3, 246, 90, 128, 157, 110, 156, 156, 186, 136, 172]

def p2pkh_asm() -> String:
  "OP_DUP OP_HASH160 57f50e13db98a88e9e1b8f03f65a809d6e9c9cba OP_EQUALVERIFY OP_CHECKSIG"

def push75() -> +List<U32>:
  [75, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def push76() -> +List<U32>:
  [76, 76, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def truncated_push() -> +List<U32>:
  [76, 10, 1, 2]

def sig_binding() -> +List<Asm.TemplateBinding>:
  [Asm.TemplateBinding{"sig", [1, 2, 3]}]

def basm_src() -> String:
  ".unlock\n  <sig>  # the signature\n.lock\n  DUP HASH160 CHECKSIG\n"

# --- runner frame ---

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

def bool_gate(+ok: Bool) -> String:
  match ok:
    case True{}:
      "true"
    case False{}:
      "false"

def result_tag(e: Asm.AsmError) -> String:
  match e:
    case Asm.Truncated{}:
      "Truncated"
    case Asm.BadByte{}:
      "BadByte"
    case Asm.UnknownOpcode{}:
      "UnknownOpcode"
    case Asm.BadHex{}:
      "BadHex"
    case Asm.BadBasmToken{}:
      "BadBasmToken"
    case Asm.UnboundTemplate{}:
      "UnboundTemplate"
    case Asm.MissingDependency{}:
      "MissingDependency"

def status_tag(+s: Asm.AsmOpcodeStatus) -> String:
  match s:
    case Asm.Valid{}:
      "Valid"
    case Asm.Reserved{}:
      "Reserved"
    case Asm.Invalid{}:
      "Invalid"
    case Asm.DisabledInLegacy{}:
      "DisabledInLegacy"
    case Asm.Pseudo{}:
      "Pseudo"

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

def run_unit_res(r: Result<&2, &2, Asm.AsmError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def asm_encode_fail(r: Result<&2, &2, Asm.AsmError, String>) -> Result<&2, &2, Asm.AsmError, Unit>:
  match r:
    case Done{_}:
      Done{Unit{}}
    case Fail{e}:
      Fail{e}

def asm_decode_fail(r: Result<&2, &2, Asm.AsmError, +List<U32>>) -> Result<&2, &2, Asm.AsmError, Unit>:
  match r:
    case Done{_}:
      Done{Unit{}}
    case Fail{e}:
      Fail{e}

def basm_assemble_fail(r: Result<&2, &2, Asm.AsmError, +List<U32>>) -> Result<&2, &2, Asm.AsmError, Unit>:
  match r:
    case Done{_}:
      Done{Unit{}}
    case Fail{e}:
      Fail{e}

def run_asm_res(r: Result<&2, &2, Asm.AsmError, String>) -> String:
  match r:
    case Done{s}:
      s
    case Fail{e}:
      result_tag(e)

def run_asm_res_hex(r: Result<&2, &2, Asm.AsmError, +List<U32>>) -> String:
  match r:
    case Done{b}:
      Asm.hex_lower(b)
    case Fail{e}:
      result_tag(e)

def run_bytes_eq(+r: Result<&2, &2, Asm.AsmError, +List<U32>>, +want: +List<U32>) -> String:
  match r:
    case Done{b}:
      bool_gate(bytes_eq(b, want))
    case Fail{e}:
      result_tag(e)

def alias_check(+r1: Result<&2, &2, Asm.AsmError, +List<U32>>, +r2: Result<&2, &2, Asm.AsmError, +List<U32>>) -> String:
  match r1 r2:
    case Done{b1} Done{b2}:
      bool_gate(bytes_eq(b1, b2))
    case _ _:
      "mismatch"

def run_needed(r: Result<&2, &2, Asm.AsmError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def port_go(p: Asm.AsmPort) -> String:
  match p:
    case Asm.Unavailable{}:
      "Unavailable"
    case Asm.Available{}:
      "Available"

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "asm-encode-p2pkh":
      run_asm_res(Asm.asm_encode(p2pkh()))
    case "asm-roundtrip-p2pkh":
      run_bytes_eq(Asm.asm_decode(p2pkh_asm()), p2pkh())
    case "asm-encode-false":
      run_asm_res(Asm.asm_encode([0]))
    case "asm-encode-true":
      run_asm_res(Asm.asm_encode([81]))
    case "asm-alias-false":
      alias_check(Asm.asm_decode("OP_0"), Asm.asm_decode("OP_FALSE"))
    case "asm-alias-true":
      alias_check(Asm.asm_decode("OP_1"), Asm.asm_decode("OP_TRUE"))
    case "asm-unknown-encode":
      run_unit_res(asm_encode_fail(Asm.asm_encode([189])))
    case "asm-unknown-decode":
      run_unit_res(asm_decode_fail(Asm.asm_decode("OP_NOTANOPCODE")))
    case "asm-bad-hex-decode":
      run_unit_res(asm_decode_fail(Asm.asm_decode("zz")))
    case "asm-odd-hex-decode":
      run_unit_res(asm_decode_fail(Asm.asm_decode("abc")))
    case "asm-push-75-boundary":
      run_asm_res(Asm.asm_encode(push75()))
    case "asm-push-76-boundary":
      run_asm_res(Asm.asm_encode(push76()))
    case "asm-era-2mul-chronicles":
      status_tag(Asm.asm_opcode_status(141, Asm.Chronicles{}))
    case "asm-era-2mul-legacy":
      status_tag(Asm.asm_opcode_status(141, Asm.Legacy{}))
    case "asm-reserved-opcode":
      status_tag(Asm.asm_opcode_status(80, Asm.Chronicles{}))
    case "asm-pseudo-opcode":
      status_tag(Asm.asm_opcode_status(253, Asm.Chronicles{}))
    case "asm-invalid-opcode":
      status_tag(Asm.asm_opcode_status(255, Asm.Chronicles{}))
    case "asm-reserved-encode":
      run_asm_res(Asm.asm_encode([80]))
    case "asm-truncation-encode":
      run_unit_res(asm_encode_fail(Asm.asm_encode(truncated_push())))
    case "basm-assemble-unlock-lock":
      run_asm_res_hex(Asm.basm_assemble_text(basm_src(), sig_binding()))
    case "basm-string-push":
      run_asm_res_hex(Asm.basm_assemble_text("'yes'", Nil{}))
    case "basm-template-unbound":
      run_unit_res(basm_assemble_fail(Asm.basm_assemble_text("<hash>", Nil{})))
    case "basm-unknown-name":
      run_unit_res(basm_assemble_fail(Asm.basm_assemble_text("FROBBIT", Nil{})))
    case "basm-comment-stripped":
      run_asm_res_hex(Asm.basm_assemble_text("DUP # a comment with spaces\nCHECKSIG", Nil{}))
    case "basm-boundaries-stripped":
      run_asm_res_hex(Asm.basm_assemble_text(".unlock\nDUP\n.lock\nCHECKSIG", Nil{}))
    case "basm-hex-push":
      run_asm_res_hex(Asm.basm_assemble_text("deadbeef", Nil{}))
    case "basm-digit-opcode-numbers":
      run_asm_res_hex(Asm.basm_assemble_text("2 3 ADD", Nil{}))
    case "basm-string-utf8-multibyte":
      run_asm_res_hex(Asm.basm_assemble_text("'€'", Nil{}))
    case "basm-odd-hex-rejected":
      run_unit_res(basm_assemble_fail(Asm.basm_assemble_text("abc", Nil{})))
    case "basm-string-unterminated":
      run_unit_res(basm_assemble_fail(Asm.basm_assemble_text("'yes", Nil{})))
    case "asm-roundtrip-76-boundary-script":
      run_bytes_eq(Asm.asm_decode(run_asm_res(Asm.asm_encode(push76()))), push76())
    case "se-needed-backend":
      run_needed(Asm.needed_backend_result())
    case "se-port-unavailable":
      port_go(Asm.storage_port_availability())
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

