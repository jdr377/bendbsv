import Base
import ../pkgs/protocols/key_protocols.bend as Kp

# Contract-boundary runner for the key-protocols suite (bsv-plan-cat-key-protocols).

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

# --- pinned bytes

def master_pub() -> +List<U32>:
  Con{3, [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5]}

def master_priv() -> +List<U32>:
  List.replicate(U32, 32n, 7)

def counterparty_pub() -> +List<U32>:
  Con{2, [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]}

def bad_key() -> +List<U32>:
  [1, 2, 3]

def bad_privacy_ok() -> String:
  "2-BAD Privacy-02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd 7f8a9b0c1d2e3f405162738495a6b7c8d deck mask 1"

def bad_privacy_framing() -> String:
  "2-BAD bad-framing-xyzzy"

def bad_privacy_keywidth() -> String:
  "2-BAD Privacy-02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd 7f8a9b0c1d2e3f4 deck mask 1"

def bad_privacy_nonce() -> String:
  "2-BAD Privacy-02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 00gg11 7f8a9b0c1d2e3f4 deck mask 1"

def bad_privacy_empty_keyid() -> String:
  "2-BAD Privacy-02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd 7f8a9b0c1d2e3f4 "

def err_str(e: Kp.KeyProtocolsError) -> String:
  match e:
    case Kp.AdminReserved{}:
      "AdminReserved"
    case Kp.Brc29Payment{}:
      "Brc29Payment"
    case Kp.BadMasterPublicKey{}:
      "BadMasterPublicKey"
    case Kp.BadCounterpartyPublicKey{}:
      "BadCounterpartyPublicKey"
    case Kp.BadMasterPrivateKey{}:
      "BadMasterPrivateKey"
    case Kp.BadInvoice{}:
      "BadInvoice"
    case Kp.BadPrivacyParse{}:
      "BadPrivacyParse"
    case Kp.BadPrivacyKeyField{}:
      "BadPrivacyKeyField"
    case Kp.BadPrivacyNonceField{}:
      "BadPrivacyNonceField"
    case Kp.BadPrivacySignatureField{}:
      "BadPrivacySignatureField"
    case Kp.BadPrivacyKeyIdField{}:
      "BadPrivacyKeyIdField"

def ok_str(r: Result<&2, &2, Kp.KeyProtocolsError, Kp.KeyProtocolsOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      err_str(e)

def port_str(+p: Kp.KeyProtocolsPort) -> String:
  match p:
    case Kp.ProtocolsUnavailable{}:
      "unavailable"
    case Kp.ProtocolsAvailable{}:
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
    case "keyproto-admin-reserved-sign":
      ok_str(Kp.protocol_ok("admin tools", Kp.Sign{}))
    case "keyproto-admin-reserved-verify":
      ok_str(Kp.protocol_ok("admin q", Kp.SignatureVerify{}))
    case "keyproto-brc29-sign":
      ok_str(Kp.protocol_ok("3241645161d8", Kp.Sign{}))
    case "keyproto-brc29-decrypt":
      ok_str(Kp.protocol_ok("3241645161d8", Kp.Decrypt{}))
    case "keyproto-brc29-public-derivation":
      ok_str(Kp.protocol_ok("3241645161d8", Kp.PublicDerivation{}))
    case "keyproto-brc29-signature-verify":
      ok_str(Kp.protocol_ok("3241645161d8", Kp.SignatureVerify{}))
    case "keyproto-regular-protocol":
      ok_str(Kp.protocol_ok("my app", Kp.Sign{}))
    case "keyproto-admin-alias-sign":
      ok_str(Kp.protocol_ok("  AdMiNtest ", Kp.Sign{}))
    case "keyproto-admin-alias-verify":
      ok_str(Kp.protocol_ok("  AdMiNtest ", Kp.SignatureVerify{}))
    case "keyproto-brc29-alias-sign":
      ok_str(Kp.protocol_ok("  3241645161D8 ", Kp.Sign{}))
    case "keyproto-brc29-alias-encrypt":
      ok_str(Kp.protocol_ok("  3241645161D8 ", Kp.Encrypt{}))
    case "keyproto-brc29-alias-hmac":
      ok_str(Kp.protocol_ok("  3241645161D8 ", Kp.Hmac{}))
    case "keyproto-brc29-alias-linkage":
      ok_str(Kp.protocol_ok("  3241645161D8 ", Kp.Linkage{}))
    case "keyproto-brc29-alias-pub":
      ok_str(Kp.protocol_ok("  3241645161D8 ", Kp.PublicDerivation{}))
    case "keyproto-brc29-alias-verify":
      ok_str(Kp.protocol_ok("  3241645161D8 ", Kp.SignatureVerify{}))
    case "keyproto-brc29-suffix-sign":
      ok_str(Kp.protocol_ok("3241645161d8 extra", Kp.Sign{}))
    case "keyproto-root-linkage-denied":
      ok_str(Kp.root_linkage_ok())
    case "keyproto-root-linkage-regular-denied":
      ok_str(Kp.protocol_ok("my app", Kp.RootLinkage{}))
    case "keyproto-linked-public-ok":
      ok_str(Kp.linked_public_request_ok(Kp.LinkedPub{master_pub(), counterparty_pub(), "2-mental-poker-deck"}))
    case "keyproto-linked-public-badmaster":
      ok_str(Kp.linked_public_request_ok(Kp.LinkedPub{bad_key(), counterparty_pub(), "2-app"}))
    case "keyproto-linked-public-empty-invoice":
      ok_str(Kp.linked_public_request_ok(Kp.LinkedPub{master_pub(), counterparty_pub(), ""}))
    case "keyproto-linked-private-ok":
      ok_str(Kp.linked_private_request_ok(Kp.LinkedPriv{master_priv(), master_pub(), counterparty_pub(), "2-mental-poker-deck"}))
    case "keyproto-bad-privacy-ok":
      ok_str(Kp.bad_privacy_ok(bad_privacy_ok()))
    case "keyproto-bad-privacy-framing":
      ok_str(Kp.bad_privacy_ok(bad_privacy_framing()))
    case "keyproto-bad-privacy-keywidth":
      ok_str(Kp.bad_privacy_ok(bad_privacy_keywidth()))
    case "keyproto-bad-privacy-nonce-field":
      ok_str(Kp.bad_privacy_ok(bad_privacy_nonce()))
    case "keyproto-bad-privacy-empty-keyid":
      ok_str(Kp.bad_privacy_ok(bad_privacy_empty_keyid()))
    case "keyproto-linked-derive-port":
      port_str(Kp.linked_derive_availability())
    case "keyproto-bad-privacy-verify-port":
      port_str(Kp.bad_privacy_verify_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: key_protocols_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: key_protocols_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: key_protocols_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
