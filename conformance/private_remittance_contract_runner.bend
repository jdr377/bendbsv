import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/private_remittance.bend as PrivRem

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

def sender_identity_key() -> String:
  "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"

def ephemeral_key() -> String:
  "03efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"

def ephemeral_key_upper() -> String:
  "03EFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEFEF"

def beneficiary_key() -> String:
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

def rawtx_hex() -> String:
  "010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac00000000"

def tx_bytes.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}:
      bs
    case Fail{_}:
      Nil{}

def remittance_bad_ephemeral() -> PrivRem.RemittanceRecord:
  PrivRem.RemittanceRecord{"nonce-prefix-1", "AAAAAAAA", "zz"}

def derivation_context_bad_counterparty() -> PrivRem.DerivationContext:
  PrivRem.DerivationContext{2, "3241645161d8", "nonce-prefix-1 AAAAAAAA", "zz"}

def port_str(+p: PrivRem.PrivateRemittancePortAvailability) -> String:
  PrivRem.private_remittance_port_str(p)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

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

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def remittance_wrong_signer() -> PrivRem.RemittanceRecord:
  PrivRem.RemittanceRecord{"nonce-prefix-1", "AAAAAAAA", sender_identity_key()}

def remittance() -> PrivRem.RemittanceRecord:
  PrivRem.RemittanceRecord{"nonce-prefix-1", "AAAAAAAA", ephemeral_key()}

def remittance_bad_prefix() -> PrivRem.RemittanceRecord:
  PrivRem.RemittanceRecord{"", "AAAAAAAA", ephemeral_key()}

def remittance_bad_suffix() -> PrivRem.RemittanceRecord:
  PrivRem.RemittanceRecord{"nonce-prefix-1", "", ephemeral_key()}

def remittance_upper_ephemeral() -> PrivRem.RemittanceRecord:
  PrivRem.RemittanceRecord{"nonce-prefix-1", "AAAAAAAA", ephemeral_key_upper()}

def derivation_context() -> PrivRem.DerivationContext:
  PrivRem.DerivationContext{2, "3241645161d8", "nonce-prefix-1 AAAAAAAA", beneficiary_key()}

def derivation_context_bad_security() -> PrivRem.DerivationContext:
  PrivRem.DerivationContext{1, "3241645161d8", "nonce-prefix-1 AAAAAAAA", beneficiary_key()}

def derivation_context_bad_protocol() -> PrivRem.DerivationContext:
  PrivRem.DerivationContext{2, "3241645161d9", "nonce-prefix-1 AAAAAAAA", beneficiary_key()}

def tx_bytes() -> +List<U32>:
  tx_bytes.go(Common.hex_decode(rawtx_hex()))

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def output_ok() -> PrivRem.RemittanceOutput:
  PrivRem.RemittanceOutput{U64.U64{0, 0}, "wallet payment", remittance()}

def output_bad_protocol() -> PrivRem.RemittanceOutput:
  PrivRem.RemittanceOutput{U64.U64{0, 0}, "wallet basket", remittance()}

def output_bad_remittance() -> PrivRem.RemittanceOutput:
  PrivRem.RemittanceOutput{U64.U64{0, 0}, "wallet payment", remittance_bad_prefix()}

def message_empty_outputs() -> PrivRem.PaymentMessage:
  PrivRem.PaymentMessage{tx_bytes(), Nil{}, "Incoming payment"}

def message() -> PrivRem.PaymentMessage:
  PrivRem.PaymentMessage{tx_bytes(), Con{output_ok(), Nil{}}, "Incoming payment"}

def message_bad_tx() -> PrivRem.PaymentMessage:
  PrivRem.PaymentMessage{[9, 9], Con{output_ok(), Nil{}}, "Incoming payment"}

def message_bad_remittance() -> PrivRem.PaymentMessage:
  PrivRem.PaymentMessage{tx_bytes(), Con{output_bad_remittance(), Nil{}}, "Incoming payment"}

def pick_verdict(+cap: String) -> String:
  match cap:
    case "remittance-ok":
      PrivRem.remittance_decision(remittance(), sender_identity_key())
    case "remittance-bad-prefix":
      PrivRem.remittance_decision(remittance_bad_prefix(), sender_identity_key())
    case "remittance-bad-suffix":
      PrivRem.remittance_decision(remittance_bad_suffix(), sender_identity_key())
    case "remittance-bad-ephemeral":
      PrivRem.remittance_decision(remittance_bad_ephemeral(), sender_identity_key())
    case "remittance-ephemeral-uppercase":
      PrivRem.remittance_decision(remittance_upper_ephemeral(), sender_identity_key())
    case "remittance-wrong-signer":
      PrivRem.remittance_decision(remittance_wrong_signer(), sender_identity_key())
    case "output-ok":
      PrivRem.remittance_output_decision(output_ok(), sender_identity_key())
    case "output-bad-protocol":
      PrivRem.remittance_output_decision(output_bad_protocol(), sender_identity_key())
    case "outputs-empty":
      PrivRem.payment_message_decision(message_empty_outputs(), sender_identity_key())
    case "message-ok":
      PrivRem.payment_message_decision(message(), sender_identity_key())
    case "message-bad-tx":
      PrivRem.payment_message_decision(message_bad_tx(), sender_identity_key())
    case "message-bad-remittance":
      PrivRem.payment_message_decision(message_bad_remittance(), sender_identity_key())
    case "derivation-context-ok":
      PrivRem.derivation_context_decision(derivation_context())
    case "derivation-context-bad-security":
      PrivRem.derivation_context_decision(derivation_context_bad_security())
    case "derivation-context-bad-protocol":
      PrivRem.derivation_context_decision(derivation_context_bad_protocol())
    case "derivation-context-bad-counterparty":
      PrivRem.derivation_context_decision(derivation_context_bad_counterparty())
    case "key-id-ok":
      PrivRem.key_id_decision("nonce-prefix-1 AAAAAAAA")
    case "key-id-no-space":
      PrivRem.key_id_decision("nonce-prefix-1AAAAAAAA")
    case "key-id-double-space":
      PrivRem.key_id_decision("nonce-prefix-1  AAAAAAAA")
    case "key-id-trailing-space":
      PrivRem.key_id_decision("nonce-prefix-1 ")
    case "port-keygen-unavailable":
      port_str(PrivRem.ephemeral_keygen_availability())
    case "port-verify-unavailable":
      port_str(PrivRem.remittance_verify_availability())
    case "port-sign-unavailable":
      port_str(PrivRem.remittance_sign_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: private_remittance_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: private_remittance_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
