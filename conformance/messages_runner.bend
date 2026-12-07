import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/messages_real.bend as Msg

# Fixed SDK-interop vectors (pinned @bsv/sdk@4.0.1): message, signer/recipient
# key material and the fixed key ID used by the sign/encrypt lanes. NOT secrets.
def s_priv() -> +List<U32>:
  [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def r_priv() -> +List<U32>:
  [32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]

def wrong_priv() -> +List<U32>:
  [34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 34]

def r_pub_sec() -> +List<U32>:
  [3, 94, 124, 131, 15, 205, 208, 202, 48, 220, 135, 91, 234, 226, 110, 140, 128, 91, 166, 51, 174, 52, 81, 236, 51, 85, 80, 105, 111, 255, 7, 33, 83]

def sdk_message() -> +List<U32>:
  [66, 101, 110, 100, 45, 66, 83, 86, 32, 66, 97, 116, 99, 104, 32, 86, 32, 119, 111, 114, 107, 101, 114, 58, 32, 66, 82, 67, 45, 55, 55, 47, 55, 56, 32, 83, 68, 75, 32, 105, 110, 116, 101, 114, 111, 112, 32, 118, 101, 99, 116, 111, 114]

def zero_message() -> +List<U32>:
  Nil{}

def fixed_key_id() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def fixed_iv() -> +List<U32>:
  [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191]

# Envelope codec runner (bsv-plan-messages-real).
# Line: <id>|<cap>|<hex>|<expected.kind>|<expected.value>
# Capabilities: parse-signed, roundtrip-signed, parse-encrypted,
# roundtrip-encrypted, auth-false, auth-true, decrypt-false.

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

def hex_to_bytes_go(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def nib_char_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), SNil{}}})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def err_name(e: Msg.MsgError) -> String:
  match e:
    case Msg.BadVersion{}:
      "BadVersion"
    case Msg.ShortInput{}:
      "ShortInput"
    case Msg.BadIdentityKey{}:
      "BadIdentityKey"
    case Msg.MissingRecipient{}:
      "MissingRecipient"
    case Msg.BadSignature{}:
      "BadSignature"
    case Msg.BadCiphertext{}:
      "BadCiphertext"
    case Msg.WrongRecipient{}:
      "WrongRecipient"
    case Msg.CryptoBackend{}:
      "CryptoBackend"
    case Msg.BadKeyId{}:
      "BadKeyId"
    case Msg.MissingDependency{}:
      "MissingDependency"

def expect_err.pick(+id: String, +name: String, +evalue: String, is_error: Bool) -> (String & Bool):
  match is_error:
    case True{}:
      verdict_go(id, String.eq(name, evalue), "wrong-error")
    case False{}:
      verdict_go(id, False{}, "expected-error-got-success")

def expect_err(+id: String, +name: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_err.pick(id, name, evalue, String.eq(ekind, "error"))

def expect_ok.pick(+id: String, is_ok: Bool) -> (String & Bool):
  match is_ok:
    case True{}:
      verdict_go(id, True{}, "unexpected")
    case False{}:
      verdict_go(id, False{}, "expected-ok-got-other")

def expect_ok(+id: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_ok.pick(id, String.eq(ekind, "ok"))

def expect_bool(+id: String, b: Bool, +evalue: String) -> (String & Bool):
  match b:
    case True{}:
      verdict_go(id, String.eq(evalue, "true"), "bool-mismatch")
    case False{}:
      verdict_go(id, String.eq(evalue, "false"), "bool-mismatch")

# parse-signed result -> ok or error name.
def parse_signed.res(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind, evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def roundtrip_signed.res(+id: String, +ekind: String, evalue: String, original: +List<U32>, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      expect_bool(id, String.eq(hex_str_go(Msg.serialize_signed(env), SNil{}), hex_str_go(original, SNil{})), evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def auth_signed.res(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind, evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def auth_signed.fail_lane(+id: String, +ekind: String, evalue: String, env: Msg.SignedEnvelope) -> (String & Bool):
  # Verification over the empty message with the wrong recipient priv:
  #   designated -> wrong recipient (WrongRecipient)
  #   anyone     -> ECDSA fails over the empty message (BadSignature)
  auth_signed.res(id, ekind, evalue, Msg.verify_signed(zero_message(), env, wrong_priv()))

def auth_signed.done(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  # Verification over the pinned SDK interop message with the recipient priv.
  # Success requires a valid signature/tag from the actual crypto backend.
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(sdk_message(), env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def auth_signed.false_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.fail_lane(id, ekind, evalue, env)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def parse_encrypted.res(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind, evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def roundtrip_encrypted.res(+id: String, +evalue: String, original: +List<U32>, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      expect_bool(id, String.eq(hex_str_go(Msg.serialize_encrypted(env), SNil{}), hex_str_go(original, SNil{})), evalue)
    case Fail{e}:
      expect_err(id, err_name(e), "error", evalue)

def decrypt_false.res2(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind, evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def decrypt_false.res(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      decrypt_false.res2(id, ekind, evalue, Msg.decrypt_encrypted(env, wrong_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

# --- SDK interop lanes (Batch V, bsv-plan-messages-real) -------------------

def expect_hex.gate(+id: String, +ekind: String, evalue: String, +bs: +List<U32>, want: Bool) -> (String & Bool):
  match want:
    case True{}:
      verdict_go(id, String.eq(evalue, hex_str_go(bs, SNil{})), "hex-mismatch")
    case False{}:
      verdict_go(id, False{}, "expected-ok-got-other")

def expect_hex(+id: String, +ekind: String, evalue: String, +bs: +List<U32>) -> (String & Bool):
  expect_hex.gate(id, ekind, evalue, bs, String.eq(ekind, "ok"))

def decrypt_lane.dec(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{d}:
      match d:
        case Msg.DecryptedEnvelope{envelope, plaintext}:
          expect_hex(id, ekind, evalue, plaintext)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def decrypt_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      decrypt_lane.dec(id, ekind, evalue, Msg.decrypt_encrypted(env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def decrypt_wrong_recipient_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      decrypt_lane.dec(id, ekind, evalue, Msg.decrypt_encrypted(env, s_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def decrypt_anyone_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Fail{e}:
      verdict_go(id, False{}, err_name(e))
    case Done{env}:
      decrypt_lane.dec(id, ekind, evalue, Msg.decrypt_encrypted(env, Msg.one_priv_bytes()))

def encrypt_rejected_recipient.result(+id: String, +ekind: String, evalue: String, result: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match result:
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)
    case Done{_}:
      verdict_go(id, False{}, "envelope accepted")

def encrypt_rejected_recipient(id: String, ekind: String, evalue: String, recipient: +List<U32>) -> (String & Bool):
  encrypt_rejected_recipient.result(id, ekind, evalue, Msg.encrypt_encrypted(sdk_message(), s_priv(), recipient, fixed_key_id(), fixed_iv()))

def encrypt_rejected_sender(id: String, ekind: String, evalue: String, sender_priv: +List<U32>) -> (String & Bool):
  encrypt_rejected_recipient.result(id, ekind, evalue, Msg.encrypt_encrypted(sdk_message(), sender_priv, r_pub_sec(), fixed_key_id(), fixed_iv()))

def decrypt_anyone_sender_record_lane(+id: String, +ekind: String, evalue: String, ct: +List<U32>) -> (String & Bool):
  decrypt_lane.dec(id, ekind, evalue, Msg.decrypt_encrypted(Msg.EncryptedEnvelope{Msg.encrypted_version_sdk(), Msg.anyone_public_key(), r_pub_sec(), fixed_key_id(), ct}, r_priv()))

def verify_wrong_message_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(zero_message(), env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def verify_wrong_recipient_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(sdk_message(), env, s_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def sign_anyone_verify_lane.go(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(sdk_message(), env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def sign_anyone_verify_lane(+id: String, +ekind: String, evalue: String, +key_id: +List<U32>) -> (String & Bool):
  sign_anyone_verify_lane.go(id, ekind, evalue, Msg.sign_message_anyone(sdk_message(), s_priv(), key_id))

def sign_designated_verify_lane.go(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(sdk_message(), env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def sign_designated_verify_lane(+id: String, +ekind: String, evalue: String, +key_id: +List<U32>) -> (String & Bool):
  sign_designated_verify_lane.go(id, ekind, evalue, Msg.sign_message_designated(sdk_message(), s_priv(), r_pub_sec(), key_id))

def sign_designated_wrong_recipient_lane.go(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(sdk_message(), env, s_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def sign_designated_wrong_recipient_lane(+id: String, +ekind: String, evalue: String, +key_id: +List<U32>) -> (String & Bool):
  sign_designated_wrong_recipient_lane.go(id, ekind, evalue, Msg.sign_message_designated(sdk_message(), s_priv(), r_pub_sec(), key_id))

def sign_designated_wrong_message_lane.go(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(zero_message(), env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def sign_designated_wrong_message_lane(+id: String, +ekind: String, evalue: String, +key_id: +List<U32>) -> (String & Bool):
  sign_designated_wrong_message_lane.go(id, ekind, evalue, Msg.sign_message_designated(sdk_message(), s_priv(), r_pub_sec(), key_id))

def encrypt_decrypt_lane.dec(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{d}:
      match d:
        case Msg.DecryptedEnvelope{envelope, plaintext}:
          expect_bool(id, String.eq(hex_str_go(plaintext, SNil{}), hex_str_go(sdk_message(), SNil{})), evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def encrypt_decrypt_lane.go(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      encrypt_decrypt_lane.dec(id, ekind, evalue, Msg.decrypt_encrypted(env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def encrypt_decrypt_lane(+id: String, +ekind: String, evalue: String, +key_id: +List<U32>) -> (String & Bool):
  encrypt_decrypt_lane.go(id, ekind, evalue, Msg.encrypt_encrypted(sdk_message(), s_priv(), r_pub_sec(), key_id, fixed_iv()))

def verify_tampered_lane(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match r:
    case Done{env}:
      auth_signed.res(id, ekind, evalue, Msg.verify_signed(sdk_message(), env, r_priv()))
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def lane_bytes(+cap: String, +id: String, +ekind: String, evalue: String, +original: +List<U32>) -> (String & Bool):
  match cap:
    case "parse-signed":
      parse_signed.res(id, ekind, evalue, Msg.parse_signed(original))
    case "roundtrip-signed":
      roundtrip_signed.res(id, ekind, evalue, original, Msg.parse_signed(original))
    case "auth-false":
      auth_signed.false_lane(id, ekind, evalue, Msg.parse_signed(original))
    case "auth-true":
      auth_signed.done(id, ekind, evalue, Msg.parse_signed(original))
    case "parse-encrypted":
      parse_encrypted.res(id, ekind, evalue, Msg.parse_encrypted(original))
    case "roundtrip-encrypted":
      roundtrip_encrypted.res(id, evalue, original, Msg.parse_encrypted(original))
    case "decrypt-false":
      decrypt_false.res(id, ekind, evalue, Msg.parse_encrypted(original))
    case "decrypt-encrypted":
      decrypt_lane(id, ekind, evalue, Msg.parse_encrypted(original))
    case "decrypt-wrong-recipient":
      decrypt_wrong_recipient_lane(id, ekind, evalue, Msg.parse_encrypted(original))
    case "decrypt-anyone":
      decrypt_anyone_lane(id, ekind, evalue, Msg.parse_encrypted(original))
    case "encrypt-rejected-recipient":
      encrypt_rejected_recipient(id, ekind, evalue, original)
    case "encrypt-rejected-sender":
      encrypt_rejected_sender(id, ekind, evalue, original)
    case "decrypt-anyone-sender-record":
      decrypt_anyone_sender_record_lane(id, ekind, evalue, original)
    case "verify-wrong-message":
      verify_wrong_message_lane(id, ekind, evalue, Msg.parse_signed(original))
    case "verify-wrong-recipient":
      verify_wrong_recipient_lane(id, ekind, evalue, Msg.parse_signed(original))
    case "verify-tampered-signed":
      verify_tampered_lane(id, ekind, evalue, Msg.parse_signed(original))
    case "verify-trailing":
      verify_tampered_lane(id, ekind, evalue, Msg.parse_signed(original))
    case "sign-anyone-verify":
      sign_anyone_verify_lane(id, ekind, evalue, original)
    case "sign-designated-verify":
      sign_designated_verify_lane(id, ekind, evalue, original)
    case "sign-designated-wrong-recipient":
      sign_designated_wrong_recipient_lane(id, ekind, evalue, original)
    case "sign-designated-wrong-message":
      sign_designated_wrong_message_lane(id, ekind, evalue, original)
    case "encrypt-decrypt":
      encrypt_decrypt_lane(id, ekind, evalue, original)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def lane.parsed(+id: String, +cap: String, +ekind: String, evalue: String, pbs: Maybe<+List<U32>>) -> (String & Bool):
  match pbs:
    case Some{bs}:
      lane_bytes(cap, id, ekind, evalue, bs)
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def lane(+id: String, +cap: String, +hexstr: String, +ekind: String, evalue: String) -> (String & Bool):
  lane.parsed(id, cap, ekind, evalue, hex_to_bytes(hexstr))

def run_fields.r4(+id: String, +cap: String, +hs: String, +ek: String, r4: +List<String>) -> (String & Bool):
  match r4:
    case +ev <> tail:
      match tail:
        case Nil{}:
          lane(id, cap, hs, ek, ev)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "short-line")

def run_fields.r3(+id: String, +cap: String, +hs: String, r3: +List<String>) -> (String & Bool):
  match r3:
    case +ek <> r4:
      run_fields.r4(id, cap, hs, ek, r4)
    case _:
      verdict_go(id, False{}, "short-line")

def run_fields.r2(+id: String, +cap: String, r2: +List<String>) -> (String & Bool):
  match r2:
    case +hs <> r3:
      run_fields.r3(id, cap, hs, r3)
    case _:
      verdict_go(id, False{}, "short-line")

def run_fields.r1(+id: String, r1: +List<String>) -> (String & Bool):
  match r1:
    case +cap <> r2:
      run_fields.r2(id, cap, r2)
    case _:
      verdict_go(id, False{}, "short-line")

def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case +id <> r1:
      run_fields.r1(id, r1)
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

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

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: messages_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: messages_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
