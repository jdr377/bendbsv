import Base
import ../pkgs/protocols/wallet_crypto.bend as Wc
import ../pkgs/wallet/interface100.bend as I100

# Contract-boundary runner for the wallet crypto suites
# (bsv-plan-cat-wallet-crypto).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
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

def result_tag(e: Wc.WalletCryptoError) -> String:
  match e:
    case Wc.BadProtocolId{}:
      "BadProtocolId"
    case Wc.BadKeyId{}:
      "BadKeyId"
    case Wc.BadCounterparty{}:
      "BadCounterparty"
    case Wc.BadPrivilege{}:
      "BadPrivilege"
    case Wc.BadSignature{}:
      "BadSignature"
    case Wc.DataHashMode{}:
      "DataHashMode"
    case Wc.HashNot32{}:
      "HashNot32"
    case Wc.CiphertextTooShort{}:
      "CiphertextTooShort"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- published / pinned constants ---

def brc2_test_proto() -> I100.WalletProtocol:
  # BRC-2 Ã‚Â§Test Vectors: security level 2, protocolID "BRC2 Test"
  I100.WalletProtocol{2, [66, 82, 67, 50, 32, 84, 101, 115, 116]}

def hello_world_proto() -> I100.WalletProtocol:
  # BRC-43 Ã‚Â§Examples 1 / BRC-2 request shape: security level 0
  I100.WalletProtocol{0, [104, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100]}

def brc3_test_proto() -> I100.WalletProtocol:
  # BRC-3 Ã‚Â§Test Vectors: security level 2, protocolID "BRC3 Test"
  I100.WalletProtocol{2, [66, 82, 67, 51, 32, 84, 101, 115, 116]}

def level3_proto() -> I100.WalletProtocol:
  I100.WalletProtocol{3, [66, 82, 67, 50, 32, 84, 101, 115, 116]}

def short_proto() -> I100.WalletProtocol:
  # name below the 5-byte minimum
  I100.WalletProtocol{2, [97, 98, 99, 100]}

def long_proto() -> I100.WalletProtocol:
  # name above the 400-byte maximum (401 bytes of 0x61)
  I100.WalletProtocol{2, [97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97]}

def brc2_counterparty() -> I100.Counterparty:
  # BRC-2 Ã‚Â§Test Vectors: 0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1
  I100.Explicit{[2, 148, 196, 121, 247, 98, 246, 186, 169, 127, 188, 212, 57, 53, 100, 193, 215, 189, 131, 54, 235, 209, 89, 40, 19, 91, 188, 245, 117, 205, 26, 113, 161]}

def bad_prefix_counterparty() -> I100.Counterparty:
  I100.Explicit{[4, 148, 196, 121, 247, 98, 246, 186, 169, 127, 188, 212, 57, 53, 100, 193, 215, 189, 131, 54, 235, 209, 89, 40, 19, 91, 188, 245, 117, 205, 26, 113, 161]}

def x_ge_p_counterparty() -> I100.Counterparty:
  # x coordinate == 2^256-1 (above the field prime p); must reject
  I100.Explicit{[2, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]}

def anyone_counterparty() -> I100.Counterparty:
  I100.Anyone{}

def self_counterparty() -> I100.Counterparty:
  I100.Self{}

def brc2_plaintext() -> +List<U32>:
  # "BRC-2 Encryption Compliance Validated!"
  [66, 82, 67, 45, 50, 32, 69, 110, 99, 114, 121, 112, 116, 105, 111, 110, 32, 67, 111, 109, 112, 108, 105, 97, 110, 99, 101, 32, 86, 97, 108, 105, 100, 97, 116, 101, 100, 33]

def brc3_message() -> +List<U32>:
  # "BRC-3 Compliance Validated!"
  [66, 82, 67, 45, 51, 32, 67, 111, 109, 112, 108, 105, 97, 110, 99, 101, 32, 86, 97, 108, 105, 100, 97, 116, 101, 100, 33]

def brc3_der_signature() -> +List<U32>:
  # BRC-3 Ã‚Â§Test Vectors: published DER signature (70 bytes)
  [48, 68, 2, 32, 43, 34, 58, 156, 219, 32, 50, 70, 29, 240, 155, 137, 88, 60, 200, 95, 243, 198, 201, 21, 56, 82, 141, 112, 69, 196, 170, 73, 156, 6, 44, 48, 2, 32, 118, 125, 254, 201, 44, 87, 177, 170, 93, 11, 193, 134, 18, 70, 9, 31, 234, 27, 170, 177, 54, 96, 181, 140, 166, 196, 144, 14, 230, 118, 106, 105]

def bad_der_signature() -> +List<U32>:
  [48, 3, 1]

def brc2_ciphertext() -> +List<U32>:
  # BRC-2 Ã‚Â§Test Vectors: published 86-byte IV || ciphertext || tag
  [252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43, 61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9, 188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213, 159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113, 134, 65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95, 35, 154, 112, 178, 55, 72, 124]

def ciphertext_48() -> +List<U32>:
  [7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def ciphertext_47() -> +List<U32>:
  [7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def hash_20() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]

def hash_31() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def hash_32() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def long_key_id() -> String:
  "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"
def reason_ok() -> String:
  "approved for this operation"

def reason_short() -> String:
  "abcd"

def run_encrypt(r: Result<&2, &2, Wc.WalletCryptoError, I100.WalletEncryptArgs>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_decrypt(r: Result<&2, &2, Wc.WalletCryptoError, I100.WalletDecryptArgs>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_create_sig(r: Result<&2, &2, Wc.WalletCryptoError, I100.CreateSignatureArgs>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_verify_sig(r: Result<&2, &2, Wc.WalletCryptoError, I100.VerifySignatureArgs>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_encrypt_res(r: Result<&2, &2, Wc.WalletCryptoError, I100.WalletEncryptResult>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_decrypt_res(r: Result<&2, &2, Wc.WalletCryptoError, I100.WalletDecryptResult>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_create_sig_res(r: Result<&2, &2, Wc.WalletCryptoError, I100.CreateSignatureResult>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_verify_sig_res(r: Result<&2, &2, Wc.WalletCryptoError, I100.VerifySignatureResult>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def port_go(p: Wc.WalletCryptoPort) -> String:
  match p:
    case Wc.Unavailable{}:
      "Unavailable"
    case Wc.Available{}:
      "Available"

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "wc-encrypt-request-ok":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "42", Some{brc2_counterparty()}, None{}, None{}, Some{True{}}, brc2_plaintext()))
    case "wc-encrypt-request-ok-self-level0":
      run_encrypt(Wc.encrypt_request(hello_world_proto(), "1", Some{self_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-decrypt-request-ok":
      run_decrypt(Wc.decrypt_request(brc2_test_proto(), "42", Some{brc2_counterparty()}, None{}, None{}, None{}, brc2_ciphertext()))
    case "wc-decrypt-short-ciphertext":
      run_decrypt(Wc.decrypt_request(brc2_test_proto(), "42", Some{brc2_counterparty()}, None{}, None{}, None{}, ciphertext_47()))
    case "wc-decrypt-result-ok":
      run_decrypt_res(Wc.decrypt_result(brc2_plaintext()))
    case "wc-decrypt-result-empty":
      run_decrypt_res(Wc.decrypt_result(Nil{}))
    case "wc-create-signature-ok":
      run_create_sig(Wc.create_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, Some{True{}}, Some{brc3_message()}, None{}))
    case "wc-create-signature-hash-ok":
      run_create_sig(Wc.create_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, Some{True{}}, None{}, Some{hash_32()}))
    case "wc-create-signature-missing-data":
      run_create_sig(Wc.create_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, None{}, None{}, None{}))
    case "wc-create-signature-conflicting-modes":
      run_create_sig(Wc.create_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, None{}, Some{brc3_message()}, Some{hash_32()}))
    case "wc-create-signature-hash-20-bytes":
      run_create_sig(Wc.create_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, None{}, None{}, Some{hash_20()}))
    case "wc-verify-signature-ok":
      run_verify_sig(Wc.verify_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, Some{True{}}, Some{brc3_message()}, None{}, brc3_der_signature(), None{}))
    case "wc-verify-signature-for-self-ok":
      run_verify_sig(Wc.verify_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, Some{True{}}, Some{brc3_message()}, None{}, brc3_der_signature(), Some{True{}}))
    case "wc-verify-signature-conflicting-modes":
      run_verify_sig(Wc.verify_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, None{}, Some{brc3_message()}, Some{hash_32()}, brc3_der_signature(), None{}))
    case "wc-verify-signature-hash-31-bytes":
      run_verify_sig(Wc.verify_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, None{}, None{}, Some{hash_31()}, brc3_der_signature(), None{}))
    case "wc-verify-signature-bad-signature":
      run_verify_sig(Wc.verify_signature_request(brc3_test_proto(), "42", Some{anyone_counterparty()}, None{}, None{}, None{}, Some{brc3_message()}, None{}, bad_der_signature(), None{}))
    case "wc-request-protocol-level-3":
      run_encrypt(Wc.encrypt_request(level3_proto(), "42", Some{brc2_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-protocol-name-too-short":
      run_encrypt(Wc.encrypt_request(short_proto(), "42", Some{brc2_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-protocol-name-too-long":
      run_encrypt(Wc.encrypt_request(long_proto(), "42", Some{brc2_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-key-id-empty":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "", Some{brc2_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-key-id-too-long":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), long_key_id(), Some{brc2_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-counterparty-bad-prefix":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "42", Some{bad_prefix_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-counterparty-x-geq-p":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "42", Some{x_ge_p_counterparty()}, None{}, None{}, None{}, brc2_plaintext()))
    case "wc-request-privileged-without-reason":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "42", Some{brc2_counterparty()}, Some{True{}}, None{}, None{}, brc2_plaintext()))
    case "wc-request-privileged-reason-too-short":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "42", Some{brc2_counterparty()}, Some{True{}}, Some{reason_short()}, None{}, brc2_plaintext()))
    case "wc-request-privileged-reason-ok":
      run_encrypt(Wc.encrypt_request(brc2_test_proto(), "42", Some{brc2_counterparty()}, Some{True{}}, Some{reason_ok()}, None{}, brc2_plaintext()))
    case "wc-encrypt-result-ok":
      run_encrypt_res(Wc.encrypt_result(ciphertext_48()))
    case "wc-encrypt-result-short-47":
      run_encrypt_res(Wc.encrypt_result(ciphertext_47()))
    case "wc-create-signature-result-ok":
      run_create_sig_res(Wc.create_signature_result(brc3_der_signature()))
    case "wc-create-signature-result-bad-der":
      run_create_sig_res(Wc.create_signature_result(bad_der_signature()))
    case "wc-verify-signature-result-true":
      run_verify_sig_res(Wc.verify_signature_result(True{}))
    case "wc-verify-signature-result-false":
      run_verify_sig_res(Wc.verify_signature_result(False{}))
    case "wc-encryption-port-available":
      port_go(Wc.encryption_backend_availability())
    case "wc-signature-port-available":
      port_go(Wc.signature_backend_availability())
    case "wc-curve-port-available":
      port_go(Wc.elliptic_curve_backend_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: wallet_crypto_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: wallet_crypto_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
