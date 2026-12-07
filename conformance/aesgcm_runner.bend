import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/crypto/aes_gcm.bend as Aes

# ==============================================================================
# AES-GCM regression runner (bsv-plan-aesgcm)
# Line format: <id>|<cap>|<arg hex...>|<expected.kind>|<expected.value>
# Capabilities:
#   aes-block | key | block            -> hex ciphertext block
#   gcm-enc   | key | iv | aad | pt     -> hex ciphertext||tag
#   gcm-dec   | key | iv | aad | ct | tag -> hex plaintext or error name
# ==============================================================================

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

def error_name(e: Aes.GcmError) -> String:
  match e:
    case Aes.BadByte{}:
      "BadByte"
    case Aes.BadKeyLength{}:
      "BadKeyLength"
    case Aes.EmptyIV{}:
      "EmptyIV"
    case Aes.BadTagLength{}:
      "BadTagLength"
    case Aes.AuthenticationFailed{}:
      "AuthenticationFailed"

def expect_hex.pick(+id: String, +computed: String, +evalue: String, is_hex: Bool, is_error: Bool) -> (String & Bool):
  match is_hex:
    case True{}:
      verdict_go(id, String.eq(computed, evalue), "hex-mismatch")
    case False{}:
      match is_error:
        case True{}:
          verdict_go(id, False{}, "expected-error-got-success")
        case False{}:
          verdict_go(id, False{}, "unknown-expected-kind")

def expect_hex(+id: String, computed: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_hex.pick(id, computed, evalue, String.eq(ekind, "hex"), String.eq(ekind, "error"))

def expect_dec.fail(+id: String, +name: String, +evalue: String, is_error: Bool) -> (String & Bool):
  match is_error:
    case True{}:
      verdict_go(id, String.eq(name, evalue), "wrong-error")
    case False{}:
      verdict_go(id, False{}, "expected-success-got-error")

def expect_dec(+id: String, r: Result<&2, &2, Aes.GcmError, +List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{pt}:
      expect_hex(id, hex_str_go(pt, SNil{}), ekind, evalue)
    case Fail{e}:
      expect_dec.fail(id, error_name(e), evalue, String.eq(ekind, "error"))

# aes-block lanes.
def aes_block.block(+id: String, +key: +List<U32>, +ekind: String, evalue: String, pb: Maybe<+List<U32>>) -> (String & Bool):
  match pb:
    case Some{block}:
      expect_hex(id, hex_str_go(Aes.aes_encrypt_block(block, key), SNil{}), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-block-hex")

def aes_block.key(+id: String, +block_hex: String, +ekind: String, evalue: String, pk: Maybe<+List<U32>>) -> (String & Bool):
  match pk:
    case Some{key}:
      aes_block.block(id, key, ekind, evalue, hex_to_bytes(block_hex))
    case None{}:
      verdict_go(id, False{}, "bad-key-hex")

# gcm-enc lanes.
def gcm_enc.result(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Aes.GcmError, Aes.GcmBundle>) -> (String & Bool):
  match r:
    case Done{bundle}:
      match bundle:
        case Aes.GcmBundle{+ciphertext, +tag}:
          expect_hex(id, hex_str_go(List.append(&2, U32, ciphertext, tag), SNil{}), ekind, evalue)
    case Fail{e}:
      expect_dec.fail(id, error_name(e), evalue, String.eq(ekind, "error"))

def gcm_enc.pt(+id: String, +key: +List<U32>, +iv: +List<U32>, +aad: +List<U32>, +ekind: String, evalue: String, ppt: Maybe<+List<U32>>) -> (String & Bool):
  match ppt:
    case Some{pt}:
      gcm_enc.result(id, ekind, evalue, Aes.aes_gcm_encrypt(pt, iv, key, aad))
    case None{}:
      verdict_go(id, False{}, "bad-pt-hex")

def gcm_enc.aad(+id: String, +key: +List<U32>, +iv: +List<U32>, +pt_hex: String, +ekind: String, evalue: String, paad: Maybe<+List<U32>>) -> (String & Bool):
  match paad:
    case Some{aad}:
      gcm_enc.pt(id, key, iv, aad, ekind, evalue, hex_to_bytes(pt_hex))
    case None{}:
      verdict_go(id, False{}, "bad-aad-hex")

def gcm_enc.iv(+id: String, +key: +List<U32>, +aad_hex: String, +pt_hex: String, +ekind: String, evalue: String, piv: Maybe<+List<U32>>) -> (String & Bool):
  match piv:
    case Some{iv}:
      gcm_enc.aad(id, key, iv, pt_hex, ekind, evalue, hex_to_bytes(aad_hex))
    case None{}:
      verdict_go(id, False{}, "bad-iv-hex")

def gcm_enc.key(+id: String, +iv_hex: String, +aad_hex: String, +pt_hex: String, +ekind: String, evalue: String, pk: Maybe<+List<U32>>) -> (String & Bool):
  match pk:
    case Some{key}:
      gcm_enc.iv(id, key, aad_hex, pt_hex, ekind, evalue, hex_to_bytes(iv_hex))
    case None{}:
      verdict_go(id, False{}, "bad-key-hex")

# gcm-dec lanes (ct||tag split in Bend by the generator-provided tag length field is avoided:
# ct and tag are separate args).
def gcm_dec.tag(+id: String, +key: +List<U32>, +iv: +List<U32>, +aad: +List<U32>, +ct: +List<U32>, +ekind: String, evalue: String, ptag: Maybe<+List<U32>>) -> (String & Bool):
  match ptag:
    case Some{tag}:
      expect_dec(id, Aes.aes_gcm_decrypt(ct, tag, iv, key, aad), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-tag-hex")

def gcm_dec.ct(+id: String, +key: +List<U32>, +iv: +List<U32>, +aad: +List<U32>, +tag_hex: String, +ekind: String, evalue: String, pct: Maybe<+List<U32>>) -> (String & Bool):
  match pct:
    case Some{ct}:
      gcm_dec.tag(id, key, iv, aad, ct, ekind, evalue, hex_to_bytes(tag_hex))
    case None{}:
      verdict_go(id, False{}, "bad-ct-hex")

def gcm_dec.aad(+id: String, +key: +List<U32>, +iv: +List<U32>, +ct_hex: String, +tag_hex: String, +ekind: String, evalue: String, paad: Maybe<+List<U32>>) -> (String & Bool):
  match paad:
    case Some{aad}:
      gcm_dec.ct(id, key, iv, aad, tag_hex, ekind, evalue, hex_to_bytes(ct_hex))
    case None{}:
      verdict_go(id, False{}, "bad-aad-hex")

def gcm_dec.iv(+id: String, +key: +List<U32>, +aad_hex: String, +ct_hex: String, +tag_hex: String, +ekind: String, evalue: String, piv: Maybe<+List<U32>>) -> (String & Bool):
  match piv:
    case Some{iv}:
      gcm_dec.aad(id, key, iv, ct_hex, tag_hex, ekind, evalue, hex_to_bytes(aad_hex))
    case None{}:
      verdict_go(id, False{}, "bad-iv-hex")

def gcm_dec.key(+id: String, +iv_hex: String, +aad_hex: String, +ct_hex: String, +tag_hex: String, +ekind: String, evalue: String, pk: Maybe<+List<U32>>) -> (String & Bool):
  match pk:
    case Some{key}:
      gcm_dec.iv(id, key, aad_hex, ct_hex, tag_hex, ekind, evalue, hex_to_bytes(iv_hex))
    case None{}:
      verdict_go(id, False{}, "bad-key-hex")

# Field dispatch.
def cap_block(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +key <> +r1:
      match r1:
        case +blk <> +r2:
          match r2:
            case +ek <> +r3:
              match r3:
                case +ev <> tail:
                  match tail:
                    case Nil{}:
                      aes_block.key(id, blk, ek, ev, hex_to_bytes(key))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_enc.r5(+id: String, +key: String, +iv: String, +aad: String, +pt: String, +ek: String, r5: +List<String>) -> (String & Bool):
  match r5:
    case +ev <> tail:
      match tail:
        case Nil{}:
          gcm_enc.key(id, iv, aad, pt, ek, ev, hex_to_bytes(key))
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_enc.r4(+id: String, +key: String, +iv: String, +aad: String, +pt: String, r4: +List<String>) -> (String & Bool):
  match r4:
    case +ek <> r5:
      cap_enc.r5(id, key, iv, aad, pt, ek, r5)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_enc.r3(+id: String, +key: String, +iv: String, +aad: String, r3: +List<String>) -> (String & Bool):
  match r3:
    case +pt <> r4:
      cap_enc.r4(id, key, iv, aad, pt, r4)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_enc.r2(+id: String, +key: String, +iv: String, r2: +List<String>) -> (String & Bool):
  match r2:
    case +aad <> r3:
      cap_enc.r3(id, key, iv, aad, r3)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_enc.r1(+id: String, +key: String, r1: +List<String>) -> (String & Bool):
  match r1:
    case +iv <> r2:
      cap_enc.r2(id, key, iv, r2)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_enc(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +key <> r1:
      cap_enc.r1(id, key, r1)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec.r6(+id: String, +key: String, +iv: String, +aad: String, +ct: String, +tag: String, +ek: String, r6: +List<String>) -> (String & Bool):
  match r6:
    case +ev <> tail:
      match tail:
        case Nil{}:
          gcm_dec.key(id, iv, aad, ct, tag, ek, ev, hex_to_bytes(key))
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec.r5(+id: String, +key: String, +iv: String, +aad: String, +ct: String, +tag: String, r5: +List<String>) -> (String & Bool):
  match r5:
    case +ek <> r6:
      cap_dec.r6(id, key, iv, aad, ct, tag, ek, r6)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec.r4(+id: String, +key: String, +iv: String, +aad: String, +ct: String, r4: +List<String>) -> (String & Bool):
  match r4:
    case +tag <> r5:
      cap_dec.r5(id, key, iv, aad, ct, tag, r5)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec.r3(+id: String, +key: String, +iv: String, +aad: String, r3: +List<String>) -> (String & Bool):
  match r3:
    case +ct <> r4:
      cap_dec.r4(id, key, iv, aad, ct, r4)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec.r2(+id: String, +key: String, +iv: String, r2: +List<String>) -> (String & Bool):
  match r2:
    case +aad <> r3:
      cap_dec.r3(id, key, iv, aad, r3)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec.r1(+id: String, +key: String, r1: +List<String>) -> (String & Bool):
  match r1:
    case +iv <> r2:
      cap_dec.r2(id, key, iv, r2)
    case _:
      verdict_go(id, False{}, "short-line")

def cap_dec(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +key <> r1:
      cap_dec.r1(id, key, r1)
    case _:
      verdict_go(id, False{}, "short-line")

def dispatch.dec(is_dec: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_dec:
    case True{}:
      cap_dec(id, fields)
    case False{}:
      verdict_go(id, False{}, "unknown-capability")

def dispatch.enc(is_enc: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_enc:
    case True{}:
      cap_enc(id, fields)
    case False{}:
      dispatch.dec(String.eq(cap, "gcm-dec"), id, cap, fields)

def dispatch.block(is_block: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_block:
    case True{}:
      cap_block(id, fields)
    case False{}:
      dispatch.enc(String.eq(cap, "gcm-enc"), id, cap, fields)

def dispatch.domain(is_domain: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_domain:
    case True{}:
      match fields:
        case +ekind <> evalue <> Nil{}:
          expect_dec(id, Aes.aes_gcm_decrypt([], [256, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], []), ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
    dispatch.block(String.eq(cap, "aes-block"), id, cap, fields)

def dispatch(+id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  dispatch.domain(String.eq(cap, "gcm-reject-wide-word"), id, cap, fields)

def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case Nil{}:
      ("FAIL bad-line empty", False{})
    case +id <> +rest:
      match rest:
        case Nil{}:
          ("FAIL " ++ id ++ " short-line", False{})
        case +cap <> +args:
          dispatch(id, cap, args)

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
      IO.bind(Unit, Unit, IO.print("usage: aesgcm_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: aesgcm_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
