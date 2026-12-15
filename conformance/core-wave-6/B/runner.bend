import Base
import ../../../pkgs/protocols/pay_identifiers.bend as PayIdent
import ../../../pkgs/protocols/identity_discovery.bend as Idisc
import ../../../pkgs/protocols/inscriptions.bend as Insc
import ../../../pkgs/protocols/resolution.bend as Res
import ../../../pkgs/protocols/relay.bend as Rly
import ../../../pkgs/protocols/proof_tokens.bend as PT
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/wallet/interface100.bend as I100
import ../../../pkgs/wallet/actions100.bend as Actions100

# Wave-6 track B runner (bsv-j64p.268). Batch lines:
#   <id>|<capability>|<arg hex...>|<kind>|<expected value>
# Expectations are frozen in fixtures.jsonl and independently justified
# by oracle.py (Python stdlib), never copied from Bend output.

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

def split_args.go(+rest: +List<String>, +acc: +List<String>) -> (+List<String> & String):
  match rest:
    case +kind <> +value <> Nil{}:
      (acc, value)
    case +a <> +more:
      split_args.go(more, List.append(&2, String, acc, [a]))
    case _:
      (acc, SNil{})

def split_args(+rest: +List<String>) -> (+List<String> & String):
  split_args.go(rest, Nil{})

def hex_bytes.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> +List<U32>:
  match r:
    case Done{+bs}:
      bs
    case Fail{_}:
      Nil{}

def hex_bytes(+s: String) -> +List<U32>:
  hex_bytes.go(Common.hex_decode(s))

def bytes_to_string.go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      bytes_to_string.go(t, acc ++ SCon{Chr{b}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string.go(bs, SNil{})

def hex_to_string(+s: String) -> String:
  bytes_to_string(hex_bytes(s))

def string_bytes.go(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, rest}:
      string_bytes.go(rest, List.append(&2, U32, acc, [c]))

def string_bytes(+s: String) -> +List<U32>:
  string_bytes.go(s, Nil{})

def bool_name(b: Bool) -> String:
  match b:
    case True{}:
      "True"
    case False{}:
      "False"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# ---- BRC-370 grant tag ----
def grant_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.Grant>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{Insc.BadOwnerKey{}}:
      "BadOwnerKey"
    case Fail{Insc.BadRecipientKey{}}:
      "BadRecipientKey"
    case Fail{Insc.BadWrapEncoding{}}:
      "BadWrapEncoding"
    case Fail{Insc.BadGrantSignature{}}:
      "BadGrantSignature"
    case Fail{Insc.BadGrantLength{}}:
      "BadGrantLength"
    case Fail{Insc.BadGrantHex{}}:
      "BadGrantHex"
    case Fail{_}:
      "OtherError"

def grant_verdict(+owner: String, +recipient: String, +wrap: String, +sig: String) -> String:
  +g : Insc.Grant = Insc.Grant{"TKRG1", 1, "759c4f37b144f98eabcd42bc03aea46cc4b26894e6cf7ca5ff5265b3fe788df7", "abababababababababababababababababababababababababababababababab:0", owner, recipient, "0e5d1c0f30460fb85e7a72c994284831167273d6274de8f538f80e65100eeaca", "1730000000000", sig, wrap}
  grant_tag(Insc.grant_check(g))

# ---- CHIRP ----
def chirp_tag(r: Result<&2, &2, Res.ResolutionError, Res.ResolutionOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{Res.BadChirpUri{}}:
      "BadChirpUri"
    case Fail{_}:
      "OtherError"

# ---- indexing attestation ----
def attest_tag(o: PT.IndexingAttestOutcome) -> String:
  match o:
    case PT.IndexingAttestValid{}:
      "valid"
    case PT.IndexingAttestInvalid{+why}:
      why
    case PT.IndexingAttestUnavailable{+why}:
      "unavailable:" ++ why

def generator_sec() -> +List<U32>:
  hex_bytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

# ---- interface100 HMAC / BRC-2 ----
def proto56() -> I100.WalletProtocol:
  I100.WalletProtocol{2, string_bytes("hmac key vectors")}

def proto_brc2() -> I100.WalletProtocol:
  I100.WalletProtocol{2, string_bytes("BRC2 Test")}

def root56_priv() -> +List<U32>:
  hex_bytes("f0efba88c117ca2614554bb676d743f413822a31e3c8d70cfcc5fff119d20a07")

def cp56_pub() -> +List<U32>:
  hex_bytes("03458d551018414b8fe1adbcef2d0afc17e1074bfab3fdde3e1b0750bdde58a9a7")

def cp2_pub() -> +List<U32>:
  hex_bytes("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1")

def priv2() -> +List<U32>:
  hex_bytes("6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8")

def cp_opt_for.pick(is_cp: Bool, +cpsec: +List<U32>) -> Maybe<&2, I100.Counterparty>:
  match is_cp:
    case True{}:
      Some{I100.Explicit{cpsec}}
    case False{}:
      None{}

def cp_opt_for(+cpname: String, +cpsec: +List<U32>) -> Maybe<&2, I100.Counterparty>:
  cp_opt_for.pick(String.eq(cpname, "counterparty"), cpsec)

def hmac_create_outcome(o: I100.EngineOutcome) -> String:
  match o:
    case I100.EngineOutcome{_, I100.RespCreateHmac{I100.CreateHmacResult{+mac}}, _}:
      I100.bytes_to_hex(mac)
    case I100.EngineOutcome{_, I100.RespError{I100.WalletError{_, +code, _, _}}, _}:
      "error:" ++ code
    case _:
      "other"

def hmac_verify_outcome.code_pick(is_invalid: Bool, +code: String) -> String:
  match is_invalid:
    case True{}:
      "invalid"
    case False{}:
      "error:" ++ code

def hmac_verify_outcome(o: I100.EngineOutcome) -> String:
  match o:
    case I100.EngineOutcome{_, I100.RespVerifyHmac{I100.VerifyHmacResult{True{}}}, _}:
      "valid"
    case I100.EngineOutcome{_, I100.RespVerifyHmac{I100.VerifyHmacResult{False{}}}, _}:
      "invalid"
    case I100.EngineOutcome{_, I100.RespError{I100.WalletError{_, +code, _, _}}, _}:
      hmac_verify_outcome.code_pick(String.eq(code, "ERR_INVALID_HMAC"), code)
    case _:
      "other"

def hmac_create_verdict(+keyid: String, +cpname: String) -> String:
  +args : I100.CreateHmacArgs = I100.CreateHmacArgs{proto56(), keyid, cp_opt_for(cpname, cp56_pub()), None{}, None{}, None{}, string_bytes("BRC-56 HMAC test")}
  hmac_create_outcome(I100.exec_create_hmac(args, root56_priv(), Actions100.empty_wallet_state()))

def hmac_verify_verdict(+keyid: String, +cpname: String, +mac_hex: String) -> String:
  +args : I100.VerifyHmacArgs = I100.VerifyHmacArgs{proto56(), keyid, cp_opt_for(cpname, cp56_pub()), None{}, None{}, None{}, string_bytes("BRC-56 HMAC test"), hex_bytes(mac_hex)}
  hmac_verify_outcome(I100.exec_verify_hmac(args, root56_priv(), Actions100.empty_wallet_state()))

def brc2_decrypt_outcome.pick(matches: Bool) -> String:
  match matches:
    case True{}:
      "ok"
    case False{}:
      "wrong-plaintext"

def brc2_decrypt_outcome(o: I100.EngineOutcome) -> String:
  match o:
    case I100.EngineOutcome{_, I100.RespDecrypt{I100.WalletDecryptResult{+pt}}, _}:
      brc2_decrypt_outcome.pick(String.eq(bytes_to_string(pt), "BRC-2 Encryption Compliance Validated!"))
    case I100.EngineOutcome{_, I100.RespError{I100.WalletError{_, +code, _, _}}, _}:
      "error:" ++ code
    case _:
      "other"

def brc2_decrypt_verdict() -> String:
  +packet = hex_bytes("fccbd8b81da1dfd410c15e631f8c632b3decb8433669c72f0b13b87f02a57d09bcc3c4277882d55fba59401c015014d59f8562fd806971f7c598ec40a6cf718641263a187f918cce2f469254ba485f239a70b237487c")
  +args : I100.WalletDecryptArgs = I100.WalletDecryptArgs{proto_brc2(), "42", Some{I100.Explicit{cp2_pub()}}, None{}, None{}, None{}, packet}
  brc2_decrypt_outcome(I100.exec_decrypt(args, priv2(), Actions100.empty_wallet_state()))

def brc2_hmac_verdict() -> String:
  +mac = hex_bytes("51f01299a32dae5509f68e7dd185524cfe672eb6563bdb3d7e1eb0e8e964ea0e")
  +args : I100.VerifyHmacArgs = I100.VerifyHmacArgs{proto_brc2(), "42", Some{I100.Explicit{cp2_pub()}}, None{}, None{}, None{}, string_bytes("BRC-2 HMAC Compliance Validated!"), mac}
  hmac_verify_outcome(I100.exec_verify_hmac(args, priv2(), Actions100.empty_wallet_state()))

# ---- capability dispatch ----
def verdict_for(+cap: String, +args: +List<String>) -> String:
  match cap:
    case "peerpay":
      match args:
        case +a0 <> Nil{}:
          PayIdent.peerpay_uri_decision(hex_to_string(a0))
        case _:
          "bad-arity"
    case "didkey":
      match args:
        case +a0 <> Nil{}:
          Idisc.brc202_did_key_decision(hex_to_string(a0))
        case _:
          "bad-arity"
    case "grant":
      match args:
        case +a0 <> +a1 <> +a2 <> +a3 <> Nil{}:
          grant_verdict(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3))
        case _:
          "bad-arity"
    case "chirpuri":
      match args:
        case +a0 <> Nil{}:
          chirp_tag(Res.chirp_uri_ok(hex_to_string(a0)))
        case _:
          "bad-arity"
    case "indexing-claim":
      match args:
        case +a0 <> +a1 <> +a2 <> Nil{}:
          bool_name(PT.indexing_mint_claim_valid(PT.IndexingMintClaim{hex_bytes(a0), hex_bytes(a1), hex_bytes(a2), True{}}))
        case _:
          "bad-arity"
    case "indexing-attest":
      match args:
        case +a0 <> +a1 <> +a2 <> +a3 <> Nil{}:
          attest_tag(PT.verify_indexing_attestation(PT.IndexingMintClaim{hex_bytes(a0), hex_bytes(a1), hex_bytes(a2), False{}}, generator_sec(), hex_bytes(a3)))
        case _:
          "bad-arity"
    case "mime":
      match args:
        case +a0 <> Nil{}:
          Rly.brc232_mime_decision(hex_bytes(a0))
        case _:
          "bad-arity"
    case "hmac-create":
      match args:
        case +a0 <> +a1 <> Nil{}:
          hmac_create_verdict(hex_to_string(a0), hex_to_string(a1))
        case _:
          "bad-arity"
    case "hmac-verify":
      match args:
        case +a0 <> +a1 <> +a2 <> Nil{}:
          hmac_verify_verdict(hex_to_string(a0), hex_to_string(a1), a2)
        case _:
          "bad-arity"
    case "brc2-decrypt":
      brc2_decrypt_verdict()
    case "brc2-hmac-verify":
      brc2_hmac_verdict()
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields.done(+id: String, +cap: String, pair: (+List<String> & String)) -> (String & Bool):
  match pair:
    case (args2, value):
      expect_value(id, verdict_for(cap, args2), value)

def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case +id <> +cap <> +rest:
      run_fields.done(id, cap, split_args(rest))
    case _:
      ("FAIL bad-line", False{})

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
              pair => fixture_loop(262144n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
