import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/messages.bend as Messages
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the BRC-77/78/369/85 transcript suites
# (bsv-plan-cat-messages).
# Line: <id>|<cap>|<hex arg>...|<expected.kind>|<expected.value>
# Kinds: ok (value "-" or the expected lowercase hex), error (value = error
# name), bool (value true|false).
# Capabilities (arity):
#   signed-transcript (4), encrypted-transcript-brc (4),
#   encrypted-transcript-sdk (4), invoice-sign (1), invoice-enc (1),
#   invoice-release (1), keyed-symmetric (1), keyed-commitment (1),
#   keyed-content-id (1), keyed-release-key-id (2), segment-iv (2),
#   payees-total (2 or 4), pike-contact (2), paymail (1), totp-code (1).
# payees-total accepts two shares or two alternating encoded handles and
# shares. The four-argument form preserves the published payee records.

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

def srev(+xs: +List<String>, acc: +List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      srev(t, h <> acc)

def hex_to_bytes_go(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def hex_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_to_string_go(t, acc ++ SCon{Chr{b}, SNil{}})

def hex_to_string.go(m: Maybe<+List<U32>>) -> Maybe<String>:
  match m:
    case Some{bs}:
      Some{hex_to_string_go(bs, SNil{})}
    case None{}:
      None{}

def hex_to_string(+s: String) -> Maybe<String>:
  hex_to_string.go(hex_to_bytes(s))

def hex_fold(+bs: +List<U32>, acc: U32) -> U32:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_fold(t, (U32.add(U32.mul(acc, 256), b) : U32))

def hex_to_u32.go(m: Maybe<+List<U32>>) -> Maybe<U32>:
  match m:
    case Some{bs}:
      Some{hex_fold(bs, 0)}
    case None{}:
      None{}

def hex_to_u32(+s: String) -> Maybe<U32>:
  hex_to_u32.go(hex_to_bytes(s))

def nib_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib(+n: U32) -> Char:
  nib_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.mod(b, 16)), SNil{}}})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def err_name(e: Messages.TranscriptError) -> String:
  match e:
    case Messages.BadVersion{}:
      "BadVersion"
    case Messages.BadIdentityKey{}:
      "BadIdentityKey"
    case Messages.BadKeyId{}:
      "BadKeyId"
    case Messages.BadHash{}:
      "BadHash"
    case Messages.BadPayee{}:
      "BadPayee"
    case Messages.BadEncoding{}:
      "BadEncoding"
    case Messages.UnsupportedVersion{}:
      "UnsupportedVersion"
    case Messages.MissingDependency{}:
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

def expect_ok(+id: String, +ekind: String) -> (String & Bool):
  expect_ok.pick(id, String.eq(ekind, "ok"))

def expect_bool(+id: String, b: Bool, +evalue: String) -> (String & Bool):
  match b:
    case True{}:
      verdict_go(id, String.eq(evalue, "true"), "bool-mismatch")
    case False{}:
      verdict_go(id, String.eq(evalue, "false"), "bool-mismatch")

def hex_or_dash.go(+id: String, +ekind: String, evalue: String, +bs: +List<U32>, dash: Bool) -> (String & Bool):
  match dash:
    case True{}:
      expect_ok(id, ekind)
    case False{}:
      verdict_go(id, String.eq(ekind, "ok") && String.eq(evalue, hex_str_go(bs, SNil{})), "hex-mismatch")

def hex_or_dash(+id: String, +ekind: String, +evalue: String, +bs: +List<U32>) -> (String & Bool):
  hex_or_dash.go(id, ekind, evalue, bs, String.eq(evalue, "-"))

def fin_bytes(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Messages.TranscriptError, +List<U32>>) -> (String & Bool):
  match r:
    case Done{bs}:
      hex_or_dash(id, ekind, evalue, bs)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_signed(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Messages.TranscriptError, Messages.SignedTranscript>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_record(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Messages.TranscriptError, Messages.EncryptedTranscript>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_pike(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Messages.TranscriptError, Messages.PikeContact>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_totp(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Messages.TranscriptError, String>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

# --- capability lanes ---------------------------------------------------------

def cap_signed_transcript.all4(+id: String, +ekind: String, evalue: String, vb: Maybe<+List<U32>>, sb: Maybe<+List<U32>>, rb: Maybe<+List<U32>>, kb: Maybe<+List<U32>>) -> (String & Bool):
  match vb:
    case Some{v2}:
      match sb:
        case Some{s2}:
          match rb:
            case Some{r2}:
              match kb:
                case Some{k2}:
                  fin_signed(id, ekind, evalue, Messages.signed_transcript(v2, s2, r2, k2))
                case None{}:
                  verdict_go(id, False{}, "bad-hex")
            case None{}:
              verdict_go(id, False{}, "bad-hex")
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_signed_transcript.hex4(+id: String, +ekind: String, evalue: String, +v: String, +s: String, +r: String, +k: String) -> (String & Bool):
  cap_signed_transcript.all4(id, ekind, evalue, hex_to_bytes(v), hex_to_bytes(s), hex_to_bytes(r), hex_to_bytes(k))

def cap_signed_transcript(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +v <> rest:
      match rest:
        case +s <> rest2:
          match rest2:
            case +r <> rest3:
              match rest3:
                case +k <> tail:
                  match tail:
                    case Nil{}:
                      cap_signed_transcript.hex4(id, ekind, evalue, v, s, r, k)
                    case _:
                      verdict_go(id, False{}, "too-many-args")
                case _:
                  verdict_go(id, False{}, "short-args")
            case _:
              verdict_go(id, False{}, "short-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def encrypted_version_pick(sdk: Bool, +v: +List<U32>, +s: +List<U32>, +r: +List<U32>, +k: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, Messages.EncryptedTranscript>:
  match sdk:
    case True{}:
      Messages.encrypted_transcript_sdk(v, s, r, k)
    case False{}:
      Messages.encrypted_transcript(v, s, r, k)

def cap_encrypted_transcript.all4(+id: String, +ekind: String, evalue: String, vb: Maybe<+List<U32>>, sb: Maybe<+List<U32>>, rb: Maybe<+List<U32>>, kb: Maybe<+List<U32>>, sdk: Bool) -> (String & Bool):
  match vb:
    case Some{v2}:
      match sb:
        case Some{s2}:
          match rb:
            case Some{r2}:
              match kb:
                case Some{k2}:
                  fin_record(id, ekind, evalue, encrypted_version_pick(sdk, v2, s2, r2, k2))
                case None{}:
                  verdict_go(id, False{}, "bad-hex")
            case None{}:
              verdict_go(id, False{}, "bad-hex")
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_encrypted_transcript.hex4(+id: String, +ekind: String, evalue: String, +v: String, +s: String, +r: String, +k: String, sdk: Bool) -> (String & Bool):
  cap_encrypted_transcript.all4(id, ekind, evalue, hex_to_bytes(v), hex_to_bytes(s), hex_to_bytes(r), hex_to_bytes(k), sdk)

def cap_encrypted_transcript(+id: String, +ekind: String, evalue: String, +args: +List<String>, sdk: Bool) -> (String & Bool):
  match args:
    case +v <> rest:
      match rest:
        case +s <> rest2:
          match rest2:
            case +r <> rest3:
              match rest3:
                case +k <> tail:
                  match tail:
                    case Nil{}:
                      cap_encrypted_transcript.hex4(id, ekind, evalue, v, s, r, k, sdk)
                    case _:
                      verdict_go(id, False{}, "too-many-args")
                case _:
                  verdict_go(id, False{}, "short-args")
            case _:
              verdict_go(id, False{}, "short-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def pick4.gate2(+kb: +List<U32>, is4: Bool) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  match is4:
    case True{}:
      Messages.keyed_content_commitment_digest(kb)
    case False{}:
      Done{Messages.keyed_content_id(kb)}

def pick4(+sel: U32, +kb: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  pick4.gate2(kb, U32.is_eq(sel, 4))

def pick3.gate2(+sel: U32, +kb: +List<U32>, is3: Bool) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  match is3:
    case True{}:
      Messages.keyed_content_symmetric_key(kb)
    case False{}:
      pick4(sel, kb)

def pick3(+sel: U32, +kb: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  pick3.gate2(sel, kb, U32.is_eq(sel, 3))

def pick2.gate2(+sel: U32, +kb: +List<U32>, is2: Bool) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  match is2:
    case True{}:
      Messages.keyed_content_release_invoice(kb)
    case False{}:
      pick3(sel, kb)

def pick2(+sel: U32, +kb: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  pick2.gate2(sel, kb, U32.is_eq(sel, 2))

def pick1.gate2(+sel: U32, +kb: +List<U32>, is1: Bool) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  match is1:
    case True{}:
      Messages.message_encryption_invoice(kb)
    case False{}:
      pick2(sel, kb)

def pick1(+sel: U32, +kb: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  pick1.gate2(sel, kb, U32.is_eq(sel, 1))

def pick0.gate2(+sel: U32, +kb: +List<U32>, is0: Bool) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  match is0:
    case True{}:
      Messages.message_signing_invoice(kb)
    case False{}:
      pick1(sel, kb)

def pick0(+sel: U32, +kb: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  pick0.gate2(sel, kb, U32.is_eq(sel, 0))

def hash_pick(+sel: U32, +kb: +List<U32>) -> Result<&2, &2, Messages.TranscriptError, +List<U32>>:
  pick0(sel, kb)

def cap_arg1.go2(+id: String, +ekind: String, evalue: String, m: Maybe<+List<U32>>, sel: U32) -> (String & Bool):
  match m:
    case Some{kb}:
      fin_bytes(id, ekind, evalue, hash_pick(sel, kb))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_arg1.go(+id: String, +ekind: String, evalue: String, +a: String, sel: U32) -> (String & Bool):
  cap_arg1.go2(id, ekind, evalue, hex_to_bytes(a), sel)

def cap_arg1(+id: String, +ekind: String, evalue: String, +args: +List<String>, sel: U32) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_arg1.go(id, ekind, evalue, a, sel)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_keyed_release_key_id.go2(+id: String, +ekind: String, evalue: String, cm: Maybe<+List<U32>>, em: Maybe<U32>) -> (String & Bool):
  match cm:
    case Some{cb}:
      match em:
        case Some{e32}:
          fin_bytes(id, ekind, evalue, Messages.keyed_release_key_id(cb, e32))
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_keyed_release_key_id.go(+id: String, +ekind: String, evalue: String, +cid: String, +epoch: String) -> (String & Bool):
  cap_keyed_release_key_id.go2(id, ekind, evalue, hex_to_bytes(cid), hex_to_u32(epoch))

def cap_keyed_release_key_id(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +cid <> rest:
      match rest:
        case +epoch <> tail:
          match tail:
            case Nil{}:
              cap_keyed_release_key_id.go(id, ekind, evalue, cid, epoch)
            case _:
              verdict_go(id, False{}, "too-many-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def segment_index(bytes: Maybe<+List<U32>>) -> Maybe<U64.U64>:
  match bytes:
    case Some{[a, b, c, d]}:
      U64.from_be_bytes([0, 0, 0, 0, a, b, c, d])
    case Some{wide}:
      U64.from_be_bytes(wide)
    case None{}:
      None{}

def cap_segment_iv.go2(+id: String, +ekind: String, evalue: String, sm: Maybe<+List<U32>>, im: Maybe<U64.U64>) -> (String & Bool):
  match sm:
    case Some{sb}:
      match im:
        case Some{index}:
          fin_bytes(id, ekind, evalue, Messages.segment_iv(sb, index))
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_segment_iv.go(+id: String, +ekind: String, evalue: String, +salt: String, +index: String) -> (String & Bool):
  cap_segment_iv.go2(id, ekind, evalue, hex_to_bytes(salt), segment_index(hex_to_bytes(index)))

def cap_segment_iv(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +salt <> rest:
      match rest:
        case +index <> tail:
          match tail:
            case Nil{}:
              cap_segment_iv.go(id, ekind, evalue, salt, index)
            case _:
              verdict_go(id, False{}, "too-many-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_payees_total.checked(+id: String, evalue: String, first_handle: Maybe<String>, first_share: Maybe<U32>, second_handle: Maybe<String>, second_share: Maybe<U32>) -> (String & Bool):
  match first_handle first_share second_handle second_share:
    case Some{a} Some{first} Some{b} Some{second}:
      payees : +List<Messages.KeyedPayee> = [Messages.KeyedPayee{a, first}, Messages.KeyedPayee{b, second}]
      expect_bool(id, Messages.payees_total_share_ok(payees), evalue)
    case _ _ _ _:
      verdict_go(id, False{}, "bad-hex")

def cap_payees_total(+id: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case first <> second <> Nil{}:
      cap_payees_total.checked(id, evalue, Some{"first"}, hex_to_u32(first), Some{"second"}, hex_to_u32(second))
    case first_handle <> first_share <> second_handle <> second_share <> Nil{}:
      cap_payees_total.checked(id, evalue, hex_to_string(first_handle), hex_to_u32(first_share), hex_to_string(second_handle), hex_to_u32(second_share))
    case _:
      verdict_go(id, False{}, "bad-payee-args")

def cap_pike_contact.go2(+id: String, +ekind: String, evalue: String, hm: Maybe<+List<U32>>, km: Maybe<+List<U32>>) -> (String & Bool):
  match hm:
    case Some{hb}:
      match km:
        case Some{kb}:
          fin_pike(id, ekind, evalue, Messages.pike_contact("a@b.co", hb, kb))
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_pike_contact.go(+id: String, +ekind: String, evalue: String, +h: String, +k: String) -> (String & Bool):
  cap_pike_contact.go2(id, ekind, evalue, hex_to_bytes(h), hex_to_bytes(k))

def cap_pike_contact(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +h <> rest:
      match rest:
        case +k <> tail:
          match tail:
            case Nil{}:
              cap_pike_contact.go(id, ekind, evalue, h, k)
            case _:
              verdict_go(id, False{}, "too-many-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_paymail.go2(+id: String, +ekind: String, evalue: String, m: Maybe<String>) -> (String & Bool):
  match m:
    case Some{s}:
      expect_bool(id, Messages.pike_string_ok(s), evalue)
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_paymail.go(+id: String, +ekind: String, evalue: String, +h: String) -> (String & Bool):
  cap_paymail.go2(id, ekind, evalue, hex_to_string(h))

def cap_paymail(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +h <> tail:
      match tail:
        case Nil{}:
          cap_paymail.go(id, ekind, evalue, h)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_totp.go2(+id: String, +ekind: String, evalue: String, m: Maybe<String>) -> (String & Bool):
  match m:
    case Some{s}:
      fin_totp(id, ekind, evalue, Messages.totp_code(s))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_totp.go(+id: String, +ekind: String, evalue: String, +h: String) -> (String & Bool):
  cap_totp.go2(id, ekind, evalue, hex_to_string(h))

def cap_totp(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +h <> tail:
      match tail:
        case Nil{}:
          cap_totp.go(id, ekind, evalue, h)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def lane_dispatch(cap: String, +id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match cap:
    case "signed-transcript":
      cap_signed_transcript(id, ekind, evalue, args)
    case "encrypted-transcript-brc":
      cap_encrypted_transcript(id, ekind, evalue, args, False{})
    case "encrypted-transcript-sdk":
      cap_encrypted_transcript(id, ekind, evalue, args, True{})
    case "invoice-sign":
      cap_arg1(id, ekind, evalue, args, 0)
    case "invoice-enc":
      cap_arg1(id, ekind, evalue, args, 1)
    case "invoice-release":
      cap_arg1(id, ekind, evalue, args, 2)
    case "keyed-symmetric":
      cap_arg1(id, ekind, evalue, args, 3)
    case "keyed-commitment":
      cap_arg1(id, ekind, evalue, args, 4)
    case "keyed-content-id":
      cap_arg1(id, ekind, evalue, args, 5)
    case "keyed-release-key-id":
      cap_keyed_release_key_id(id, ekind, evalue, args)
    case "segment-iv":
      cap_segment_iv(id, ekind, evalue, args)
    case "payees-total":
      cap_payees_total(id, evalue, args)
    case "pike-contact":
      cap_pike_contact(id, ekind, evalue, args)
    case "paymail":
      cap_paymail(id, ekind, evalue, args)
    case "totp-code":
      cap_totp(id, ekind, evalue, args)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_line.dispatch2(+cap: String, +id: String, rev: +List<String>) -> (String & Bool):
  match rev:
    case +evalue <> r1:
      match r1:
        case +ekind <> args_rev:
          +args = srev(args_rev, Nil{})
          lane_dispatch(cap, id, ekind, evalue, args)
        case _:
          ("FAIL short-line", False{})
    case _:
      ("FAIL short-line", False{})

def run_line.fields(+id: String, +cap: String, +rest: +List<String>) -> (String & Bool):
  run_line.dispatch2(cap, id, srev(rest, Nil{}))

def run_line.head(fields: +List<String>) -> (String & Bool):
  match fields:
    case +id <> rest:
      match rest:
        case +cap <> rest2:
          run_line.fields(id, cap, rest2)
        case _:
          ("FAIL bad-line empty", False{})
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_line.head(split_pipe(line))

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
      IO.bind(Unit, Unit, IO.print("usage: messages_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: messages_contract_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
