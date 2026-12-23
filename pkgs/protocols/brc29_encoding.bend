import Base
import ./common.bend as Common

# ==============================================================================
# BRC-29: Simple Authenticated BSV P2PKH Payment Protocol — encoding & gating
#
# Pinned specification: ReferenceRepos/BRCs/payments/0029.md
#   SHA-256: 8339e10622f1529d9215e6af85dcd2babd29784f4fcdfc46578c8fc3fa17cf6b
#
# Implements deterministic BRC-29 rules in pure Bend:
#   1. Derivation text validation (0029.md:34-45, 119-121): exact UTF-8 text
#      preserved without base64 decode/re-encode; both prefix and suffix are
#      non-empty valid UTF-8 and combined "<prefix> <suffix>" <= 800 UTF-8 bytes
#      (matching Interface100.derivation_text_parts_ok and Brc43.make_key_id).
#   2. BRC-197 fixed-child transparent-listing detection (0029.md:32, 56-58):
#      exact triple (prefix="brc197", suffix="authority", sender=anyone=1*G).
#      Fixed prefix alone, "authority" alone, or anyone (1*G) alone is NOT flagged.
#   3. PeerPay JSON numeric byte-array codec (0029.md:92-94, 175-194):
#      - encode_peerpay_tx_bytes: non-empty bytes (each 0..255) -> "[b0,b1,...]"
#      - decode_peerpay_tx_bytes: strict RFC 8259 non-empty JSON array of
#        canonical integers 0..255 (rejects [], strings like "AAF/gP8=",
#        numeric-key objects {"0":0}, negative numbers, >255, floats, leading
#        zeros, string elements, trailing commas, trailing garbage).
#   4. Explicit base64 transport codec (0029.md:94, 187-194, e.g. BRC-105):
#      - encode_explicit_base64_tx_bytes / decode_explicit_base64_tx_bytes
#        (non-empty bytes; never accepted as a PeerPay numeric byte array).
# ==============================================================================

# Compressed SEC public key for private key 1 (1*G), the BRC-29 "anyone" key.
# 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
def anyone_pub_sec() -> +List<U32>:
  [2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11,
   7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]

def is_brc197_fixed_child(+prefix: String, +suffix: String, +sender_pub: +List<U32>) -> Bool:
  String.eq(prefix, "brc197") && String.eq(suffix, "authority") && Common.bytes_eq(sender_pub, anyone_pub_sec())

# --- UTF-8 derivation text bounds (exact parity with Interface100) ---

def str_to_cps(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, rest}:
      Con{x, str_to_cps(rest)}

def utf8_len_of_encoded(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, Nat>:
  match r:
    case Fail{_}:
      None{}
    case Done{bs}:
      Some{List.length(&2, U32, bs)}

def utf8_byte_len(+s: String) -> Maybe<&2, Nat>:
  utf8_len_of_encoded(Common.utf8_encode(str_to_cps(s)))

def derivation_parts_ok.lens(+pre: Maybe<&2, Nat>, +suf: Maybe<&2, Nat>) -> Bool:
  match pre suf:
    case Some{pn} Some{sn}:
      Nat.is_ge(pn, 1n) && Nat.is_ge(sn, 1n) && Nat.is_le((pn + 1n + sn : Nat), 800n)
    case _ _:
      False{}

def derivation_parts_ok(+prefix: String, +suffix: String) -> Bool:
  match prefix:
    case SNil{}:
      False{}
    case SCon{c1, t1}:
      match suffix:
        case SNil{}:
          False{}
        case SCon{c2, t2}:
          derivation_parts_ok.lens(utf8_byte_len(SCon{c1, t1}), utf8_byte_len(SCon{c2, t2}))

def brc29_invoice_string.gate(ok: Bool, +prefix: String, +suffix: String) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid BRC-29 derivationPrefix or derivationSuffix"}}
    case True{}:
      Done{String.concat(["2-3241645161d8-", prefix, " ", suffix])}

def brc29_invoice_string(+prefix: String, +suffix: String) -> Result<&2, &2, Common.Diagnostic, String>:
  brc29_invoice_string.gate(derivation_parts_ok(prefix, suffix), prefix, suffix)

# --- PeerPay JSON numeric byte-array encoder ---

def digit_char(+d: U32) -> Char:
  Chr{U32.add(48, d)}

def byte_decimal.one(+b: U32) -> String:
  SCon{digit_char(b), SNil{}}

def byte_decimal.two(+b: U32, lt10: Bool) -> String:
  match lt10:
    case True{}:
      byte_decimal.one(b)
    case False{}:
      SCon{digit_char(U32.div(b, 10)), SCon{digit_char(U32.mod(b, 10)), SNil{}}}

def byte_decimal.three(+b: U32, lt100: Bool) -> String:
  match lt100:
    case True{}:
      byte_decimal.two(b, U32.is_lt(b, 10))
    case False{}:
      +rem = U32.mod(b, 100)
      SCon{digit_char(U32.div(b, 100)), SCon{digit_char(U32.div(rem, 10)), SCon{digit_char(U32.mod(rem, 10)), SNil{}}}}

def byte_decimal(+b: U32) -> String:
  byte_decimal.three(b, U32.is_lt(b, 100))

def rev_chars(+xs: String, +acc: String) -> String:
  match xs:
    case SNil{}:
      acc
    case SCon{c, rest}:
      rev_chars(rest, SCon{c, acc})

def push_chars(+xs: String, +rev: String) -> String:
  match xs:
    case SNil{}:
      rev
    case SCon{c, rest}:
      push_chars(rest, SCon{c, rev})

def encode_peerpay_body(+bs: +List<U32>, +rev: String) -> String:
  match bs:
    case Nil{}:
      rev_chars(SCon{Chr{93}, rev}, SNil{})
    case Con{b, rest}:
      encode_peerpay_body(rest, push_chars(byte_decimal(b), SCon{Chr{44}, rev}))

def encode_peerpay_tx_bytes.nonempty(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match bs:
    case Nil{}:
      Fail{Common.Invalid{"PeerPay transaction byte array must be non-empty"}}
    case Con{b, rest}:
      Done{encode_peerpay_body(rest, push_chars(byte_decimal(b), SCon{Chr{91}, SNil{}}))}

def encode_peerpay_tx_bytes.gate(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"PeerPay transaction byte out of 0..255 range"}}
    case True{}:
      encode_peerpay_tx_bytes.nonempty(bs)

def encode_peerpay_tx_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  encode_peerpay_tx_bytes.gate(Common.bytes_ok(bs), bs)

# --- PeerPay JSON numeric byte-array strict single-pass DFA decoder ---

def is_json_ws(+b: U32) -> Bool:
  U32.is_eq(b, 32) || U32.is_eq(b, 9) || U32.is_eq(b, 10) || U32.is_eq(b, 13)

def is_digit(+b: U32) -> Bool:
  U32.is_ge(b, 48) && U32.is_le(b, 57)

def rev_u32(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case Con{x, rest}:
      rev_u32(rest, Con{x, acc})

type PpState is Data:
  PpBeforeOpen{}
  PpExpectNum{}
  PpAfterZero{}
  PpInNum{val: U32, digits: U32}
  PpAfterVal{}
  PpDone{}
  PpFail{err: Common.Diagnostic}

type PpAcc is Data:
  PpAcc{st: PpState, rev: +List<U32>}

def pp_step_before_open(ws: Bool, lbrack: Bool, +rev: +List<U32>) -> PpAcc:
  match ws lbrack:
    case True{} _:
      PpAcc{PpBeforeOpen{}, rev}
    case _ True{}:
      PpAcc{PpExpectNum{}, rev}
    case _ _:
      PpAcc{PpFail{Common.Invalid{"PeerPay transaction must be a JSON numeric array"}}, rev}

def pp_step_expect_nz(ok: Bool, +b: U32, +rev: +List<U32>) -> PpAcc:
  match ok:
    case True{}:
      PpAcc{PpInNum{U32.sub(b, 48), 1}, rev}
    case False{}:
      PpAcc{PpFail{Common.Invalid{"PeerPay byte array element is not a non-negative integer"}}, rev}

def pp_step_expect_num(ws: Bool, is_zero: Bool, +b: U32, +rev: +List<U32>) -> PpAcc:
  match ws is_zero:
    case True{} _:
      PpAcc{PpExpectNum{}, rev}
    case _ True{}:
      PpAcc{PpAfterZero{}, rev}
    case _ _:
      pp_step_expect_nz(U32.is_ge(b, 49) && U32.is_le(b, 57), b, rev)

def pp_step_after_val(ws: Bool, comma: Bool, rbrack: Bool, +rev: +List<U32>) -> PpAcc:
  match ws comma rbrack:
    case True{} _ _:
      PpAcc{PpAfterVal{}, rev}
    case _ True{} _:
      PpAcc{PpExpectNum{}, rev}
    case _ _ True{}:
      PpAcc{PpDone{}, rev}
    case _ _ _:
      PpAcc{PpFail{Common.Invalid{"expected ',' or ']' in PeerPay byte array"}}, rev}

def pp_step_after_zero(is_d: Bool, +b: U32, +rev: +List<U32>) -> PpAcc:
  match is_d:
    case True{}:
      PpAcc{PpFail{Common.Invalid{"PeerPay byte array element has leading zero"}}, rev}
    case False{}:
      pp_step_after_val(is_json_ws(b), U32.is_eq(b, 44), U32.is_eq(b, 93), Con{0, rev})

def pp_step_in_num_digit(lt3: Bool, +val: U32, +digits: U32, +b: U32, +rev: +List<U32>) -> PpAcc:
  match lt3:
    case False{}:
      PpAcc{PpFail{Common.Invalid{"PeerPay byte array element exceeds 255"}}, rev}
    case True{}:
      +next_val = U32.add(U32.mul(val, 10), U32.sub(b, 48))
      PpAcc{PpInNum{next_val, U32.add(digits, 1)}, rev}

def pp_step_in_num_end(le255: Bool, +val: U32, +b: U32, +rev: +List<U32>) -> PpAcc:
  match le255:
    case False{}:
      PpAcc{PpFail{Common.Invalid{"PeerPay byte array element exceeds 255"}}, rev}
    case True{}:
      pp_step_after_val(is_json_ws(b), U32.is_eq(b, 44), U32.is_eq(b, 93), Con{val, rev})

def pp_step_in_num(is_d: Bool, +val: U32, +digits: U32, +b: U32, +rev: +List<U32>) -> PpAcc:
  match is_d:
    case True{}:
      pp_step_in_num_digit(U32.is_lt(digits, 3), val, digits, b, rev)
    case False{}:
      pp_step_in_num_end(U32.is_le(val, 255), val, b, rev)

def pp_step_done(ws: Bool, +rev: +List<U32>) -> PpAcc:
  match ws:
    case True{}:
      PpAcc{PpDone{}, rev}
    case False{}:
      PpAcc{PpFail{Common.Invalid{"trailing bytes after PeerPay JSON array"}}, rev}

def pp_step(acc: PpAcc, +b: U32) -> PpAcc:
  match acc:
    case PpAcc{st, rev}:
      match st:
        case PpBeforeOpen{}:
          pp_step_before_open(is_json_ws(b), U32.is_eq(b, 91), rev)
        case PpExpectNum{}:
          pp_step_expect_num(is_json_ws(b), U32.is_eq(b, 48), b, rev)
        case PpAfterZero{}:
          pp_step_after_zero(is_digit(b), b, rev)
        case PpInNum{val, digits}:
          pp_step_in_num(is_digit(b), val, digits, b, rev)
        case PpAfterVal{}:
          pp_step_after_val(is_json_ws(b), U32.is_eq(b, 44), U32.is_eq(b, 93), rev)
        case PpDone{}:
          pp_step_done(is_json_ws(b), rev)
        case PpFail{e}:
          PpAcc{PpFail{e}, rev}

def pp_finish(acc: PpAcc) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match acc:
    case PpAcc{PpDone{}, rev}:
      Done{rev_u32(rev, Nil{})}
    case PpAcc{PpFail{e}, _}:
      Fail{e}
    case PpAcc{PpBeforeOpen{}, _}:
      Fail{Common.Invalid{"empty PeerPay transaction JSON"}}
    case PpAcc{_, _}:
      Fail{Common.Invalid{"unterminated PeerPay byte array"}}

def pp_run(+bs: +List<U32>, acc: PpAcc) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match bs:
    case Nil{}:
      pp_finish(acc)
    case Con{b, rest}:
      pp_run(rest, pp_step(acc, b))

def decode_peerpay_tx_bytes.gate(ok: Bool, +json_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid input byte domain"}}
    case True{}:
      pp_run(json_bytes, PpAcc{PpBeforeOpen{}, Nil{}})

def decode_peerpay_tx_bytes(+json_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  decode_peerpay_tx_bytes.gate(Common.bytes_ok(json_bytes), json_bytes)

# --- Explicit base64 transport codec (e.g. BRC-105 x-bsv-payment header) ---

def encode_explicit_base64_tx_bytes.nonempty(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match bs:
    case Nil{}:
      Fail{Common.Invalid{"base64 transaction bytes must be non-empty"}}
    case Con{_, _}:
      Done{Common.b64_encode(bs)}

def encode_explicit_base64_tx_bytes.gate(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"base64 transaction byte out of 0..255 range"}}
    case True{}:
      encode_explicit_base64_tx_bytes.nonempty(bs)

def encode_explicit_base64_tx_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  encode_explicit_base64_tx_bytes.gate(Common.bytes_ok(bs), bs)

def decode_explicit_base64_tx_bytes.check(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Nil{}}:
      Fail{Common.Invalid{"empty base64 transaction bytes"}}
    case Done{Con{b, rest}}:
      Done{Con{b, rest}}

def decode_explicit_base64_tx_bytes(+b64: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  decode_explicit_base64_tx_bytes.check(Common.b64_decode(b64))
