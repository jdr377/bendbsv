import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../primitives/u64.bend as U64
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/der.bend as Der
import ../crypto/ecdsa_limb.bend as EcdsaLimb

# ==============================================================================
# Protocol diagnostics and canonical byte encodings (bsv-plan-contract-base)
#
# Shared PURE building blocks for the BRC contract slices. Nothing in this
# module talks to a host, an OS, a clock or a network.
#
#   * Diagnostic: one closed failure family —
#       Invalid{why}           malformed input / failed checked boundary
#       Unsupported{why}       well-formed but not supported here (e.g. an
#                              unpinned schema version)
#       MissingDependency{why} a required named dependency/backend is absent
#       UntrustedAnchor{why}   an external anchor is required and not trusted
#       ResourceLimit{why}     a caller work limit refused the work; NOT a
#                              malformed encoding and NOT a protocol opinion
#     The five constructors are DISTINCT: a contract can never silently
#     report one class as another. `diagnostic_tag` assigns each a distinct
#     number. Opaque signatures (protocol names, key IDs, certificates) are
#     DATA, not authorization: decoding one proves bytes, never permission.
#   * ProtocolId is [securityLevel(1|2), protocolName(UTF-8, 5..400 bytes)]
#     and KeyId is UTF-8 1..800 bytes — per the VERIFY checks in
#     ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletResultValidation.ts
#     (`uint(result.protocolID[0], call, 'protocolID[0]', 2)`,
#     `string(result.protocolID[1], call, 'protocolID[1]', 5, 400)`,
#     `string(result.keyID, call, 'keyID', 1, 800)`), with byte lengths after
#     UTF-8 encoding (`utf8Bytes(value).length`), never character counts.
#     RegistryClient.ts repeats the same 5..400 protocol-name bound.
#   * SchemaVersion carries a major/minor pair; only the pinned version is
#     accepted, anything else is Unsupported — never "verified".
#   * Canonical encodings (the supported text boundary):
#       hex    even length; EMIT lowercase; decode accepts TS-compatible
#              case-insensitive digits (WalletByteEncoding.ts hexToBytes /
#             ^[0-9a-f]*$/iu); odd length or a non-hex byte is Invalid.
#       base64 RFC 4648 with mandatory padding, canonical alphabet only,
#              LENGTH a multiple of 4, padding ONLY in the final quantum and
#              ZERO trailing pad bits (WalletByteEncoding.ts base64ToBytes /
#              the endsWith('=='|'=') bit checks); anything else is Invalid.
#       utf8   strict WHATWG UTF-8: lead/continuation ranges enforced,
#              overlongs, surrogates and code points above U+10FFFF rejected,
#              truncated sequences rejected; encode rejects surrogates and
#              code points above U+10FFFF.
#   * Record validation helpers (all_true, expect_true) stay byte-oriented
#     and allocation-light.
#
# Host-to-Bend JSON value boundary (explicit adapter contract)
# -------------------------------------------------------------
# JSON parsing is a HOST ADAPTER concern (TypeScript/Rust). It is NOT
# implemented in this module and must not be simulated here. The boundary is:
#   * JSON string       -> Bend String (validated by utf8_decode when bytes
#                          are supplied; host must hand us UTF-8 bytes or an
#                          already-validated String — never a JS string with
#                          lone surrogates or unvalidated bytes)
#   * JSON number       -> NOT carried by this module. No Float crosses the
#                          boundary; integers travel as decimal strings or
#                          byte lists (host parses, this module checks bytes)
#   * JSON boolean/null -> named host constructors; never encoded as bytes
#                          by convention here (no truthy/falsy coercion)
#   * JSON array/object -> host adapter walks the JSON and constructs Bend
#                          records/lists through the checked constructors
#                          below; nothing reaches a Bend call unchecked
#   * NaN/Infinity      -> rejected by the host adapter; never a Bend value
# Results returned across the boundary are the checked constructors'
# Done/Fail outcomes; a host may re-encode them but may not widen Fail into
# success. An unsupported version or malformed bytes NEVER come back as a
# verified result — see the laws.
#
# Reconciliation of encodings with the pinned TS sources:
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/UTF8.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletByteEncoding.ts
# Reference TS is behavior-parity evidence, not a license to guess wire
# values; where this module is stricter in the REJECTION direction that is
# deliberate (a boundary either checks or it does not).
# ==============================================================================

# --------------------------------------------------------------------------
# Diagnostics: one closed failure family
# --------------------------------------------------------------------------

type Diagnostic is Data:
  Invalid{why: String}
  Unsupported{why: String}
  MissingDependency{why: String}
  UntrustedAnchor{why: String}
  ResourceLimit{why: String}

def diagnostic_tag(d: Diagnostic) -> U32:
  match d:
    case Invalid{_}:
      1
    case Unsupported{_}:
      2
    case MissingDependency{_}:
      3
    case UntrustedAnchor{_}:
      4
    case ResourceLimit{_}:
      5

def cont_lo(+b: U32, +lo: U32) -> Bool:
  # b in [lo, 191]; wrapping subtraction keeps tiny out-of-range values honest.
  U32.is_lt(U32.sub(b, lo), U32.sub(192, lo))

def in_u32(+b: U32, +lo: U32, +hi: U32) -> Bool:
  # b in [lo, hi]; wrapping subtraction keeps tiny out-of-range values honest.
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def is_ascii(+b: U32) -> Bool:
  U32.is_lt(b, 128)

def is_eq_char(+c: Char, code: U32) -> Bool:
  match c:
    case Chr{x}:
      U32.is_eq(x, code)

type Utf8St is Data:
  Utf8Lead{}                         # next byte is a lead byte
  Utf8Done{cp: U32}                  # a completed sequence's code point to cons
  Utf8Bad{d: Diagnostic}             # poisoned by a decode error
  Utf8K2{bits: U32}                  # 2-byte sequence, one continuation left
  Utf8K3a{bits: U32, lo: U32, hi: U32}  # 3-byte, first continuation in [lo, hi]
  Utf8K3b{bits: U32}                 # 3-byte, second (final) continuation left
  Utf8K4a{bits: U32, lo: U32, hi: U32}  # 4-byte, first continuation in [lo, hi]
  Utf8K4b{bits: U32}                 # 4-byte, second continuation left
  Utf8K4c{bits: U32}                 # 4-byte, third (final) continuation left

def utf8_kcont(bits: U32, b: U32, ok: Bool) -> Utf8St:
  match ok:
    case True{}:
      Utf8Done{(bits * 64 + U32.sub(b, 128) : U32)}
    case False{}:
      Utf8Bad{Invalid{"invalid UTF-8 continuation byte"}}

def utf8_k3a(bits: U32, b: U32, ok: Bool) -> Utf8St:
  match ok:
    case True{}:
      Utf8K3b{(bits * 64 + U32.sub(b, 128) : U32)}
    case False{}:
      Utf8Bad{Invalid{"invalid second UTF-8 byte"}}

def utf8_k4a(bits: U32, b: U32, ok: Bool) -> Utf8St:
  match ok:
    case True{}:
      Utf8K4b{(bits * 64 + U32.sub(b, 128) : U32)}
    case False{}:
      Utf8Bad{Invalid{"invalid second UTF-8 byte"}}

def utf8_k4b(bits: U32, b: U32, ok: Bool) -> Utf8St:
  match ok:
    case True{}:
      Utf8K4c{(bits * 64 + U32.sub(b, 128) : U32)}
    case False{}:
      Utf8Bad{Invalid{"invalid UTF-8 continuation byte"}}

def utf8_k4_f4(+b: U32, is_f4: Bool) -> Utf8St:
  match is_f4:
    case True{}:
      Utf8K4a{U32.sub(b, 240), 128, 143}
    case False{}:
      Utf8K4a{U32.sub(b, 240), 128, 191}

def utf8_k4_f0(+b: U32, is_f0: Bool) -> Utf8St:
  match is_f0:
    case True{}:
      Utf8K4a{U32.sub(b, 240), 144, 191}
    case False{}:
      utf8_k4_f4(b, U32.is_eq(b, 244))

def utf8_state_4byte(+b: U32, four: Bool) -> Utf8St:
  match four:
    case True{}:
      utf8_k4_f0(b, U32.is_eq(b, 240))
    case False{}:
      Utf8Bad{Invalid{"invalid UTF-8 lead byte"}}

def utf8_k3_ed(+b: U32, is_ed: Bool) -> Utf8St:
  match is_ed:
    case True{}:
      Utf8K3a{U32.sub(b, 224), 128, 159}
    case False{}:
      Utf8K3a{U32.sub(b, 224), 128, 191}

def utf8_k3_e0(+b: U32, is_e0: Bool) -> Utf8St:
  match is_e0:
    case True{}:
      Utf8K3a{U32.sub(b, 224), 160, 191}
    case False{}:
      utf8_k3_ed(b, U32.is_eq(b, 237))

def utf8_state_3byte(+b: U32, three: Bool) -> Utf8St:
  match three:
    case True{}:
      utf8_k3_e0(b, U32.is_eq(b, 224))
    case False{}:
      utf8_state_4byte(b, in_u32(b, 240, 244))

def utf8_k2_state(+b: U32, two: Bool) -> Utf8St:
  match two:
    case True{}:
      Utf8K2{U32.sub(b, 192)}
    case False{}:
      utf8_state_3byte(b, in_u32(b, 224, 239))

def utf8_state_ascii(+b: U32, ascii: Bool) -> Utf8St:
  match ascii:
    case True{}:
      Utf8Done{b}
    case False{}:
      utf8_k2_state(b, in_u32(b, 194, 223))

def utf8_decode_go(+bytes: +List<U32>, +acc: +List<U32>, st: Utf8St) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match bytes:
    case Nil{}:
      match st:
        case Utf8Lead{}:
          Done{Bytes.reverse(acc)}
        case Utf8Done{cp}:
          Done{Bytes.reverse(cp <> acc)}
        case Utf8Bad{d}:
          Fail{d}
        case _:
          Fail{Invalid{"truncated UTF-8 sequence"}}
    case +b <> +rest:
      match st:
        case Utf8Lead{}:
          utf8_decode_go(rest, acc, utf8_state_ascii(b, is_ascii(b)))
        case Utf8Done{cp}:
          utf8_decode_go(rest, cp <> acc, utf8_state_ascii(b, is_ascii(b)))
        case Utf8Bad{d}:
          Fail{d}
        case Utf8K2{bits}:
          utf8_decode_go(rest, acc, utf8_kcont(bits, b, cont_lo(b, 128)))
        case Utf8K3a{bits, lo, hi}:
          utf8_decode_go(rest, acc, utf8_k3a(bits, b, in_u32(b, lo, hi)))
        case Utf8K3b{bits}:
          utf8_decode_go(rest, acc, utf8_kcont(bits, b, cont_lo(b, 128)))
        case Utf8K4a{bits, lo, hi}:
          utf8_decode_go(rest, acc, utf8_k4a(bits, b, in_u32(b, lo, hi)))
        case Utf8K4b{bits}:
          utf8_decode_go(rest, acc, utf8_k4b(bits, b, cont_lo(b, 128)))
        case Utf8K4c{bits}:
          utf8_decode_go(rest, acc, utf8_kcont(bits, b, cont_lo(b, 128)))

def utf8_decode(+bytes: +List<U32>) -> Result<&2, &2, Diagnostic, +List<U32>>:
  utf8_decode_go(bytes, Nil{}, Utf8Lead{})

def utf8_validate_go(checked: Result<&2, &2, Diagnostic, +List<U32>>) -> Bool:
  match checked:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def utf8_validate(+bytes: +List<U32>) -> Bool:
  utf8_validate_go(utf8_decode(bytes))

def cp_le(+cp: U32, x: U32) -> Bool:
  U32.is_lt(cp, U32.add(x, 1))



def utf8_encode_4byte(+cp: U32, is_4: Bool) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match is_4:
    case True{}:
      +d3 = (cp / 262144 : U32)
      +r3 = (cp - d3 * 262144 : U32)
      +d2 = (r3 / 4096 : U32)
      +r2 = (r3 - d2 * 4096 : U32)
      +d1 = (r2 / 64 : U32)
      +d0 = (r2 - d1 * 64 : U32)
      Done{[U32.add(240, d3), U32.add(128, d2), U32.add(128, d1), U32.add(128, d0)]}
    case False{}:
      Fail{Invalid{"code point above U+10FFFF cannot be encoded"}}

def utf8_encode_surr(+cp: U32, is_surr: Bool) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match is_surr:
    case True{}:
      Fail{Invalid{"surrogate code point cannot be encoded"}}
    case False{}:
      +d2 = (cp / 4096 : U32)
      +r2 = (cp - d2 * 4096 : U32)
      +d1 = (r2 / 64 : U32)
      +d0 = (r2 - d1 * 64 : U32)
      Done{[U32.add(224, d2), U32.add(128, d1), U32.add(128, d0)]}


def utf8_encode_3byte(+cp: U32, is_3: Bool) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match is_3:
    case True{}:
      utf8_encode_surr(cp, in_u32(cp, 55296, 57343))
    case False{}:
      utf8_encode_4byte(cp, cp_le(cp, 1114111))


def utf8_encode_2byte(+cp: U32, is_2: Bool) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match is_2:
    case True{}:
      +d1 = (cp / 64 : U32)
      +d0 = (cp - d1 * 64 : U32)
      Done{[U32.add(192, d1), U32.add(128, d0)]}
    case False{}:
      utf8_encode_3byte(cp, cp_le(cp, 65535))


def utf8_encode_1byte(+cp: U32, is_1: Bool) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match is_1:
    case True{}:
      Done{[cp]}
    case False{}:
      utf8_encode_2byte(cp, cp_le(cp, 2047))


def utf8_encode_one(+cp: U32) -> Result<&2, &2, Diagnostic, +List<U32>>:
  utf8_encode_1byte(cp, cp_le(cp, 127))

def utf8_encode_go(+cps: +List<U32>, +acc: +List<U32>, pending: Maybe<Result<&2, &2, Diagnostic, +List<U32>>>) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match cps:
    case Nil{}:
      match pending:
        case None{}:
          Done{Bytes.reverse(acc)}
        case Some{one}:
          match one:
            case Done{bs}:
              Done{Bytes.reverse(List.append(&2, U32, Bytes.reverse(bs), acc))}
            case Fail{d}:
              Fail{d}
    case +cp <> +rest:
      match pending:
        case None{}:
          utf8_encode_go(rest, acc, Some{utf8_encode_one(cp)})
        case Some{one}:
          match one:
            case Done{bs}:
              utf8_encode_go(rest, List.append(&2, U32, Bytes.reverse(bs), acc), Some{utf8_encode_one(cp)})
            case Fail{d}:
              Fail{d}

def utf8_encode(+cps: +List<U32>) -> Result<&2, &2, Diagnostic, +List<U32>>:
  utf8_encode_go(cps, Nil{}, None{})

def has_control_one(+cp: U32) -> Bool:
  (cp_le(cp, 31) || in_u32(cp, 127, 159))

def has_control_character(+cps: +List<U32>) -> Bool:
  match cps:
    case Nil{}:
      False{}
    case +cp <> +rest:
      (has_control_one(cp) || has_control_character(rest))

# --------------------------------------------------------------------------
# Protocol identity, key identity, pinned schema version
# --------------------------------------------------------------------------

type ProtocolId is Data:
  ProtocolId{security: U32, name: +List<U32>}

type KeyId is Data:
  KeyId{bytes: +List<U32>}

type SchemaVersion is Data:
  SchemaVersion{major: U32, minor: U32}

def pinned_schema() -> SchemaVersion:
  SchemaVersion{1, 0}

def version_minor_go(+major: U32, +minor: U32, eq_minor: Bool) -> Result<&2, &2, Diagnostic, SchemaVersion>:
  match eq_minor:
    case True{}:
      Done{SchemaVersion{major, minor}}
    case False{}:
      Fail{Unsupported{"schema version is not the pinned version"}}

def version_major_go(+major: U32, +minor: U32, eq_major: Bool) -> Result<&2, &2, Diagnostic, SchemaVersion>:
  match eq_major:
    case True{}:
      version_minor_go(major, minor, U32.is_eq(minor, 0))
    case False{}:
      Fail{Unsupported{"schema version is not the pinned version"}}

def version_or_unsupported(+v: SchemaVersion) -> Result<&2, &2, Diagnostic, SchemaVersion>:
  match v:
    case SchemaVersion{major, minor}:
      version_major_go(major, minor, U32.is_eq(major, 1))

def security_level_ok(+security: U32) -> Bool:
  (U32.is_eq(security, 1) || U32.is_eq(security, 2))

def exactly_n_or_less(n: Nat, +xs: +List<U32>) -> Bool:
  # True when length(xs) <= n (structural; n stays tiny).
  match n:
    case 0n:
      Validated.rest_is_nil(xs)
    case 1n+p:
      match xs:
        case Nil{}:
          True{}
        case _ <> t:
          exactly_n_or_less(p, t)

def byte_length_in(min: Nat, max: Nat, +xs: +List<U32>) -> Bool:
  +lo_ok = Validated.count_at_least(min, xs)
  +hi_ok = exactly_n_or_less(max, xs)
  (lo_ok && hi_ok)

def protocol_id_utf8_go(+security: U32, +name: +List<U32>, utf8_ok: Bool) -> Result<&2, &2, Diagnostic, ProtocolId>:
  match utf8_ok:
    case True{}:
      Done{ProtocolId{security, name}}
    case False{}:
      Fail{Invalid{"protocol name is not valid UTF-8"}}

def protocol_id_bytes_go(+security: U32, +name: +List<U32>, bytes_ok: Bool) -> Result<&2, &2, Diagnostic, ProtocolId>:
  match bytes_ok:
    case True{}:
      protocol_id_utf8_go(security, name, utf8_validate(name))
    case False{}:
      Fail{Invalid{"protocol name bytes are out of range"}}

def protocol_id_len_go(+security: U32, +name: +List<U32>, len_ok: Bool) -> Result<&2, &2, Diagnostic, ProtocolId>:
  match len_ok:
    case True{}:
      protocol_id_bytes_go(security, name, Validated.bytes_ok(name))
    case False{}:
      Fail{Invalid{"protocol name must be 5-400 UTF-8 bytes"}}

def protocol_id_security_go(+security: U32, +name: +List<U32>, security_ok: Bool) -> Result<&2, &2, Diagnostic, ProtocolId>:
  match security_ok:
    case True{}:
      protocol_id_len_go(security, name, byte_length_in(5n, 400n, name))
    case False{}:
      Fail{Invalid{"protocol security level must be 1 or 2"}}

def protocol_id_or_invalid(+security: U32, +name: +List<U32>) -> Result<&2, &2, Diagnostic, ProtocolId>:
  protocol_id_security_go(security, name, security_level_ok(security))

def key_id_utf8_go(+bytes: +List<U32>, utf8_ok: Bool) -> Result<&2, &2, Diagnostic, KeyId>:
  match utf8_ok:
    case True{}:
      Done{KeyId{bytes}}
    case False{}:
      Fail{Invalid{"key id is not valid UTF-8"}}

def key_id_bytes_go(+bytes: +List<U32>, bytes_ok: Bool) -> Result<&2, &2, Diagnostic, KeyId>:
  match bytes_ok:
    case True{}:
      key_id_utf8_go(bytes, utf8_validate(bytes))
    case False{}:
      Fail{Invalid{"key id bytes are out of range"}}

def key_id_len_go(+bytes: +List<U32>, len_ok: Bool) -> Result<&2, &2, Diagnostic, KeyId>:
  match len_ok:
    case True{}:
      key_id_bytes_go(bytes, Validated.bytes_ok(bytes))
    case False{}:
      Fail{Invalid{"key id must be 1-800 UTF-8 bytes"}}

def key_id_or_invalid(+bytes: +List<U32>) -> Result<&2, &2, Diagnostic, KeyId>:
  key_id_len_go(bytes, byte_length_in(1n, 800n, bytes))

# --------------------------------------------------------------------------
# Small reusable record validation helpers
# --------------------------------------------------------------------------

def all_true(xs: List<Bool>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case h <> t:
      (h && all_true(t))

def expect_true(+ok: Bool, why: String) -> Result<&2, &2, Diagnostic, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{Invalid{why}}

# --------------------------------------------------------------------------
# Hex boundary: EMIT lowercase, even length; decode is TS-compatible
# (even length, case-insensitive digits); anything else is Invalid.
# --------------------------------------------------------------------------

def byte_list_copy(xs: List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      h <> byte_list_copy(t)

def hex_encode(bytes: List<U32>) -> String:
  Bytes.to_hex(bytes)

def hex_decode_go(parsed: Maybe<&1, List<&1, U32>>) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match parsed:
    case Some{bs}:
      Done{byte_list_copy(bs)}
    case None{}:
      Fail{Invalid{"invalid hexadecimal byte string"}}

def hex_decode(+s: String) -> Result<&2, &2, Diagnostic, +List<U32>>:
  hex_decode_go(Bytes.from_hex(s))

type B64Group is Data:
  B64Group{bytes: +List<U32>, padded: Bool}

# --------------------------------------------------------------------------
# Base64 boundary: RFC 4648, mandatory padding, length a multiple of 4,
# padding only in the final quantum, ZERO trailing pad bits; the canonical
# alphabet is '+' and '/'.
# --------------------------------------------------------------------------

def b64_val_slash(x: U32, slash: Bool) -> Maybe<U32>:
  match slash:
    case True{}:
      Some{63}
    case False{}:
      None{}

def b64_val_plus(+x: U32, plus: Bool) -> Maybe<U32>:
  match plus:
    case True{}:
      Some{62}
    case False{}:
      b64_val_slash(x, U32.is_eq(x, 47))

def b64_val_low(+x: U32, digit: Bool) -> Maybe<U32>:
  match digit:
    case True{}:
      Some{U32.add(U32.sub(x, 48), 52)}
    case False{}:
      b64_val_plus(x, U32.is_eq(x, 43))

def b64_val_lower(+x: U32, lower: Bool) -> Maybe<U32>:
  match lower:
    case True{}:
      Some{U32.add(U32.sub(x, 97), 26)}
    case False{}:
      b64_val_low(x, U32.is_lt(U32.sub(x, 48), 10))

def b64_val_upper(+x: U32, upper: Bool) -> Maybe<U32>:
  match upper:
    case True{}:
      Some{U32.sub(x, 65)}
    case False{}:
      b64_val_lower(x, U32.is_lt(U32.sub(x, 97), 26))

def b64_val(+c: Char) -> Maybe<U32>:
  match c:
    case Chr{x}:
      b64_val_upper(x, U32.is_lt(U32.sub(x, 65), 26))

def b64_char_dash(v: U32, plus: Bool) -> Char:
  match plus:
    case True{}:
      Chr{43}
    case False{}:
      Chr{47}

def b64_char_3(+v: U32, is_3: Bool) -> Char:
  match is_3:
    case True{}:
      Chr{U32.add(48, U32.sub(v, 52))}
    case False{}:
      b64_char_dash(v, U32.is_eq(v, 62))

def b64_char_2(+v: U32, is_2: Bool) -> Char:
  match is_2:
    case True{}:
      Chr{U32.add(97, U32.sub(v, 26))}
    case False{}:
      b64_char_3(v, U32.is_lt(v, 62))

def b64_char_1(+v: U32, is_1: Bool) -> Char:
  match is_1:
    case True{}:
      Chr{U32.add(65, v)}
    case False{}:
      b64_char_2(v, U32.is_lt(v, 52))

def b64_char(+v: U32) -> Char:
  b64_char_1(v, U32.is_lt(v, 26))

def b64_enc3(+b0: U32, +b1: U32, +b2: U32) -> String:
  +n = (b0 * 65536 + b1 * 256 + b2 : U32)
  +c1 = (n / 262144 : U32)
  +r1 = (n - c1 * 262144 : U32)
  +c2 = (r1 / 4096 : U32)
  +r2 = (r1 - c2 * 4096 : U32)
  +c3 = (r2 / 64 : U32)
  +c4 = (r2 - c3 * 64 : U32)
  SCon{b64_char(c1), SCon{b64_char(c2), SCon{b64_char(c3), SCon{b64_char(c4), SNil{}}}}}

def b64_enc2(+b0: U32, +b1: U32) -> String:
  +n = (b0 * 65536 + b1 * 256 : U32)
  +c1 = (n / 262144 : U32)
  +r1 = (n - c1 * 262144 : U32)
  +c2 = (r1 / 4096 : U32)
  +r2 = (r1 - c2 * 4096 : U32)
  +c3 = (r2 / 64 : U32)
  SCon{b64_char(c1), SCon{b64_char(c2), SCon{b64_char(c3), SCon{Chr{61}, SNil{}}}}}

def b64_enc1(+b0: U32) -> String:
  +n = (b0 * 65536 : U32)
  +c1 = (n / 262144 : U32)
  +r1 = (n - c1 * 262144 : U32)
  +c2 = (r1 / 4096 : U32)
  SCon{b64_char(c1), SCon{b64_char(c2), SCon{Chr{61}, SCon{Chr{61}, SNil{}}}}}

def b64_encode.go(bytes: +List<U32>, reversed: String) -> String:
  match bytes:
    case Nil{}:
      String.reverse(reversed)
    case b0 <> rest0:
      match rest0:
        case Nil{}:
          String.reverse(String.reverse.go(b64_enc1(b0), reversed))
        case b1 <> rest1:
          match rest1:
            case Nil{}:
              String.reverse(String.reverse.go(b64_enc2(b0, b1), reversed))
            case b2 <> rest2:
              b64_encode.go(rest2, String.reverse.go(b64_enc3(b0, b1, b2), reversed))

def b64_encode(bytes: +List<U32>) -> String:
  b64_encode.go(bytes, SNil{})

def b64_single(va: U32, +vb: U32, +vc: U32, bits_ok: Bool) -> Result<&2, &2, Diagnostic, B64Group>:
  match bits_ok:
    case True{}:
      +b1 = (va * 4 + vb / 16 : U32)
      +b2 = (U32.mod(vb, 16) * 16 + vc / 4 : U32)
      Done{B64Group{[b1, b2], True{}}}
    case False{}:
      Fail{Invalid{"non-canonical base64 trailing bits"}}

def b64_group_d_val(+va: U32, +vb: U32, +vc: U32, val_d: Maybe<U32>) -> Result<&2, &2, Diagnostic, B64Group>:
  match val_d:
    case Some{vd}:
      +b1 = (va * 4 + vb / 16 : U32)
      +b2 = (U32.mod(vb, 16) * 16 + vc / 4 : U32)
      +b3 = (U32.mod(vc, 4) * 64 + vd : U32)
      Done{B64Group{[b1, b2, b3], False{}}}
    case None{}:
      Fail{Invalid{"invalid base64 character"}}

def b64_group_d_full(+va: U32, +vb: U32, +vc: U32, +d: Char) -> Result<&2, &2, Diagnostic, B64Group>:
  b64_group_d_val(va, vb, vc, b64_val(d))

def b64_group_d_pad(+va: U32, +vb: U32, +vc: U32, +d: Char, is_pad: Bool) -> Result<&2, &2, Diagnostic, B64Group>:
  match is_pad:
    case True{}:
      b64_single(va, vb, vc, U32.is_eq(U32.mod(vc, 4), 0))
    case False{}:
      b64_group_d_full(va, vb, vc, d)

def b64_group_d(+va: U32, +vb: U32, +vc: U32, +d: Char) -> Result<&2, &2, Diagnostic, B64Group>:
  b64_group_d_pad(va, vb, vc, d, is_eq_char(d, 61))

def b64_double(va: U32, +vb: U32, bits_ok: Bool) -> Result<&2, &2, Diagnostic, B64Group>:
  match bits_ok:
    case True{}:
      Done{B64Group{[(va * 4 + vb / 16 : U32)], True{}}}
    case False{}:
      Fail{Invalid{"non-canonical base64 trailing bits"}}

def b64_group_c_val(+va: U32, +vb: U32, +c: Char, +d: Char, val_c: Maybe<U32>) -> Result<&2, &2, Diagnostic, B64Group>:
  match val_c:
    case Some{vc}:
      b64_group_d(va, vb, vc, d)
    case None{}:
      Fail{Invalid{"invalid base64 character"}}

def b64_group_c_dpad(va: U32, +vb: U32, +d: Char, d_is_pad: Bool) -> Result<&2, &2, Diagnostic, B64Group>:
  match d_is_pad:
    case True{}:
      b64_double(va, vb, U32.is_eq(U32.mod(vb, 16), 0))
    case False{}:
      Fail{Invalid{"invalid base64 padding"}}

def b64_group_c_pad(+va: U32, +vb: U32, +c: Char, +d: Char, is_pad: Bool) -> Result<&2, &2, Diagnostic, B64Group>:
  match is_pad:
    case True{}:
      b64_group_c_dpad(va, vb, d, is_eq_char(d, 61))
    case False{}:
      b64_group_c_val(va, vb, c, d, b64_val(c))

def b64_group_c(+va: U32, +vb: U32, +c: Char, +d: Char) -> Result<&2, &2, Diagnostic, B64Group>:
  b64_group_c_pad(va, vb, c, d, is_eq_char(c, 61))

def b64_group_b(+va: U32, +a: Char, +b: Char, +c: Char, +d: Char, val_b: Maybe<U32>) -> Result<&2, &2, Diagnostic, B64Group>:
  match val_b:
    case Some{vb}:
      b64_group_c(va, vb, c, d)
    case None{}:
      Fail{Invalid{"invalid base64 character"}}

def b64_group_a(+a: Char, +b: Char, +c: Char, +d: Char, val_a: Maybe<U32>) -> Result<&2, &2, Diagnostic, B64Group>:
  match val_a:
    case Some{va}:
      b64_group_b(va, a, b, c, d, b64_val(b))
    case None{}:
      Fail{Invalid{"invalid base64 character"}}

def b64_group(+a: Char, +b: Char, +c: Char, +d: Char) -> Result<&2, &2, Diagnostic, B64Group>:
  b64_group_a(a, b, c, d, b64_val(a))

def b64_bad_length() -> Diagnostic:
  Invalid{"base64 length is not a multiple of 4"}

def b64_decode_go(+s: String, +acc: +List<U32>, pending: Maybe<Result<&2, &2, Diagnostic, B64Group>>) -> Result<&2, &2, Diagnostic, +List<U32>>:
  match s:
    case SNil{}:
      match pending:
        case None{}:
          Done{Bytes.reverse(acc)}
        case Some{one}:
          match one:
            case Done{grp}:
              match grp:
                case B64Group{bs, _}:
                  Done{Bytes.reverse(List.append(&2, U32, Bytes.reverse(bs), acc))}
            case Fail{d}:
              Fail{d}
    case SCon{a, rest1}:
      match rest1:
        case SCon{b, rest2}:
          match rest2:
            case SCon{c, rest3}:
              match rest3:
                case SCon{d, rest4}:
                  match pending:
                    case None{}:
                      b64_decode_go(rest4, acc, Some{b64_group(a, b, c, d)})
                    case Some{one}:
                      match one:
                        case Done{grp}:
                          match grp:
                            case B64Group{bs, padded}:
                              match padded:
                                case True{}:
                                  Fail{Invalid{"base64 padding is only allowed in the final quantum"}}
                                case False{}:
                                  b64_decode_go(rest4, List.append(&2, U32, Bytes.reverse(bs), acc), Some{b64_group(a, b, c, d)})
                        case Fail{d}:
                          Fail{d}
                case SNil{}:
                  Fail{b64_bad_length()}
            case SNil{}:
              Fail{b64_bad_length()}
        case SNil{}:
          Fail{b64_bad_length()}

def b64_decode(+s: String) -> Result<&2, &2, Diagnostic, +List<U32>>:
  b64_decode_go(s, Nil{}, None{})

# ==============================================================================
# Shared checked primitives, big-endian order, SEC/DER/ECDSA, and U64 toolkit
# (bsv-plan-proto-common-primitives)
#
# Single canonical implementation for all pkgs/protocols/* modules:
#   * Byte-domain and fixed-width validators (`bytes_ok`, `hash32_ok`,
#     `hash20_ok`, `outpoint_ok`, `outpoint_bytes_ok`): always enforce both
#     exact structural length AND `Validated.bytes_ok` (rejecting any U32 >= 256).
#   * Byte-list equality (`bytes_eq`) and canonical big-endian lexicographic
#     comparison (`lex_cmp_be`, `lex_lt_be`, `lex_le_be`, `flip_cmp`).
#   * Real-crypto SEC public key checks (`sec_pubkey_ok`, `sec_compressed_ok`)
#     delegating to `Sec.decode_sec_pubkey` (range + curve equation, never
#     prefix-only).
#   * Strict DER signature syntax + optional low-S policy (`der_sig_ok`), and
#     full-width DER ECDSA verification (`verify_der_ecdsa`) delegating to
#     `Der.der_parse` + `EcdsaLimb.ecdsa_verify`.
#   * Checked U64 arithmetic (`u64_add_checked`, `u64_sub_checked`) and
#     comparison helpers (`u64_eq`, `u64_lt`, `u64_le`).
# ==============================================================================

def bool_not(b: Bool) -> Bool:
  Bool.not(b)

# --- Byte-domain and fixed-width validators ---

def bytes_ok(+xs: +List<U32>) -> Bool:
  Validated.bytes_ok(xs)

def exactly_n(+n: Nat, +xs: +List<U32>) -> Bool:
  Validated.count_at_least(n, xs) && Validated.rest_is_nil(Validated.drop_n(n, xs))

def exactly_20(+xs: +List<U32>) -> Bool:
  exactly_n(20n, xs)

def exactly_32(+xs: +List<U32>) -> Bool:
  Validated.exactly_32(xs)

def exactly_33(+xs: +List<U32>) -> Bool:
  exactly_n(33n, xs)

def hash32_ok(+xs: +List<U32>) -> Bool:
  Validated.exactly_32(xs) && Validated.bytes_ok(xs)

def hash20_ok(+xs: +List<U32>) -> Bool:
  exactly_20(xs) && Validated.bytes_ok(xs)

# BRC-12 outpoint pair (32-byte txid + U32 vout). Every U32 is a valid 32-bit
# unsigned output index; txid must satisfy exact 32-byte domain validation.
def outpoint_ok(+txid: +List<U32>, +vout: U32) -> Bool:
  hash32_ok(txid)

# 36-byte wire outpoint (32-byte txid || 4-byte LE vout).
def outpoint_bytes_ok(+bs: +List<U32>) -> Bool:
  exactly_n(36n, bs) && Validated.bytes_ok(bs)

# --- Byte-list equality and canonical big-endian lexicographic ordering ---

def bytes_eq(xs: +List<U32>, ys: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          True{}
        case Con{_, _}:
          False{}
    case Con{xh, xt}:
      match ys:
        case Nil{}:
          False{}
        case Con{yh, yt}:
          Bool.and(U32.is_eq(xh, yh), bytes_eq(xt, yt))

def flip_cmp(c: Cmp) -> Cmp:
  match c:
    case LT{}:
      GT{}
    case EQ{}:
      EQ{}
    case GT{}:
      LT{}

def cmp_then(head_cmp: Cmp, +tail_cmp: Cmp) -> Cmp:
  match head_cmp:
    case LT{}:
      LT{}
    case EQ{}:
      tail_cmp
    case GT{}:
      GT{}

# Canonical big-endian bytewise lexicographic comparison: head byte (index 0)
# decides first; on equal prefixes, shorter list compares LT.
def lex_cmp_be(+xs: +List<U32>, +ys: +List<U32>) -> Cmp:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          EQ{}
        case Con{_, _}:
          LT{}
    case Con{xh, xt}:
      match ys:
        case Nil{}:
          GT{}
        case Con{yh, yt}:
          cmp_then(U32.cmp(xh, yh), lex_cmp_be(xt, yt))

def lex_lt_be(+xs: +List<U32>, +ys: +List<U32>) -> Bool:
  Cmp.is_lt(lex_cmp_be(xs, ys))

def lex_le_be(+xs: +List<U32>, +ys: +List<U32>) -> Bool:
  Bool.not(Cmp.is_gt(lex_cmp_be(xs, ys)))

# --- Real-crypto SEC public key validators ---

def sec_decode_is_done(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

# Accepts compressed (33-byte 0x02/0x03) or uncompressed (65-byte 0x04) SEC1
# public keys that satisfy field range and the secp256k1 curve equation.
def sec_pubkey_ok(+bs: +List<U32>) -> Bool:
  sec_decode_is_done(Sec.decode_sec_pubkey(bs))

def sec_compressed_prefix_ok(+b: U32) -> Bool:
  U32.is_eq(b, 2) || U32.is_eq(b, 3)

def sec_compressed_ok.go(is_comp: Bool, +bs: +List<U32>) -> Bool:
  match is_comp:
    case True{}:
      sec_pubkey_ok(bs)
    case False{}:
      False{}

# Accepts only 33-byte compressed (0x02/0x03) on-curve secp256k1 public keys.
def sec_compressed_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      sec_compressed_ok.go(sec_compressed_prefix_ok(h), bs)

# --- Strict DER signature validation and full-width DER ECDSA verification ---

def der_sig_ok.parsed(r: Result<&2, &2, Der.DerError, Der.DerSignature>, +require_low_s: Bool) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{Der.DerSig{_, s}}:
      match require_low_s:
        case True{}:
          Bool.not(EcdsaLimb.low_s_violation(s))
        case False{}:
          True{}

def der_sig_ok(+der_bytes: +List<U32>, +require_low_s: Bool) -> Bool:
  der_sig_ok.parsed(Der.der_parse(der_bytes), require_low_s)

def ecdsa_limb_error_diag(e: EcdsaLimb.EcdsaLimbError) -> Diagnostic:
  match e:
    case EcdsaLimb.MalformedDigest{}:
      Invalid{"ECDSA digest must be 32 bytes"}
    case EcdsaLimb.ScalarLength{}:
      Invalid{"ECDSA scalar length invalid"}
    case EcdsaLimb.ZeroScalarR{}:
      Invalid{"ECDSA r scalar must be nonzero"}
    case EcdsaLimb.ZeroScalarS{}:
      Invalid{"ECDSA s scalar must be nonzero"}
    case EcdsaLimb.ScalarNotInRange{}:
      Invalid{"ECDSA scalar out of range"}
    case EcdsaLimb.LowSPolicy{}:
      Invalid{"ECDSA signature violates low-S policy"}
    case EcdsaLimb.PublicKeyInvalid{}:
      Invalid{"invalid SEC public key"}
    case EcdsaLimb.ScalarInverseFailed{}:
      Invalid{"ECDSA scalar inversion failed"}
    case EcdsaLimb.NormalizeFailed{}:
      Invalid{"ECDSA point normalization failed"}

def verify_der_ecdsa.result(r: Result<&2, &2, EcdsaLimb.EcdsaLimbError, Bool>) -> Result<&2, &2, Diagnostic, Bool>:
  match r:
    case Done{ok}:
      Done{ok}
    case Fail{e}:
      Fail{ecdsa_limb_error_diag(e)}

def verify_der_ecdsa.lows(bad_low_s: Bool, +digest32: +List<U32>, +r: Scalar.Scalar256, +s: Scalar.Scalar256, +pub_sec: +List<U32>, +require_low_s: Bool) -> Result<&2, &2, Diagnostic, Bool>:
  match bad_low_s:
    case True{}:
      Fail{Invalid{"ECDSA signature violates low-S policy"}}
    case False{}:
      verify_der_ecdsa.result(
        EcdsaLimb.ecdsa_verify(digest32, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), pub_sec, require_low_s))

def verify_der_ecdsa.parsed(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +digest32: +List<U32>, +pub_sec: +List<U32>, +require_low_s: Bool) -> Result<&2, &2, Diagnostic, Bool>:
  match parsed:
    case Fail{_}:
      Fail{Invalid{"invalid DER signature"}}
    case Done{Der.DerSig{+r, +s}}:
      verify_der_ecdsa.lows(require_low_s && EcdsaLimb.low_s_violation(s), digest32, r, s, pub_sec, require_low_s)

def verify_der_ecdsa.digest(ok: Bool, +digest32: +List<U32>, +der_bytes: +List<U32>, +pub_sec: +List<U32>, +require_low_s: Bool) -> Result<&2, &2, Diagnostic, Bool>:
  match ok:
    case False{}:
      Fail{Invalid{"ECDSA digest must be 32 bytes"}}
    case True{}:
      verify_der_ecdsa.parsed(Der.der_parse(der_bytes), digest32, pub_sec, require_low_s)

def verify_der_ecdsa(+digest32: +List<U32>, +der_bytes: +List<U32>, +pub_sec: +List<U32>, +require_low_s: Bool) -> Result<&2, &2, Diagnostic, Bool>:
  verify_der_ecdsa.digest(hash32_ok(digest32), digest32, der_bytes, pub_sec, require_low_s)

# --- Checked U64 arithmetic and comparisons ---

def u64_amount_result(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, Diagnostic, U64.U64>:
  match r:
    case Done{v}:
      Done{v}
    case Fail{U64.Overflow{}}:
      Fail{Invalid{"u64 addition overflow"}}
    case Fail{U64.Underflow{}}:
      Fail{Invalid{"u64 subtraction underflow"}}

def u64_add_checked(a: U64.U64, b: U64.U64) -> Result<&2, &2, Diagnostic, U64.U64>:
  u64_amount_result(U64.add(a, b))

def u64_sub_checked(a: U64.U64, b: U64.U64) -> Result<&2, &2, Diagnostic, U64.U64>:
  u64_amount_result(U64.sub(a, b))

def u64_eq(a: U64.U64, b: U64.U64) -> Bool:
  Cmp.is_eq(U64.cmp_u64(a, b))

def u64_lt(a: U64.U64, b: U64.U64) -> Bool:
  Cmp.is_lt(U64.cmp_u64(a, b))

def u64_le(a: U64.U64, b: U64.U64) -> Bool:
  Bool.not(Cmp.is_gt(U64.cmp_u64(a, b)))
