import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./certificates_real.bend as CertsReal

# ==============================================================================
# BRC-125 (PeerPay URIs) and BRC-235 (paymail profile records)
# (bsv-plan-cat-pay-identifiers)
# References: ReferenceRepos/BRCs/payments/0125.md (BRC-125 PeerPay URIs)
#             ReferenceRepos/BRCs/payments/0235.md (BRC-235 Paymail Public
#                                                  Profile Lookup)
#
# WHAT THIS MODULE IS
#   * BRC-125 URI syntax checks: `peerpay:<66 lower-hex identity-key>[?query]`,
#     `sats=1*DIGIT` (a value of 0 is "unspecified"), unknown extension params
#     ignored after their percent-encoding is checked for well-formedness, and
#     a whole-query scan for malformed `%` sequences.
#   * The specified identity bytes are carried verbatim in `PeerPayUri`; the
#     parser never normalises a key. URI identity keys are exactly 66 lowercase
#     hex chars for a 33-byte compressed secp256k1 key (prefix byte 02/03),
#     and the point must be on secp256k1 (Common.sec_compressed_ok) —
#     BRC-125 Wallet Handling / Security Considerations: wallets MUST
#     reject identity keys that are not valid compressed public keys.
#     BRC-235 certificate subject/certifier equality and reverse-lookup
#     queries compare case-insensitively (§5 rule 2, §8 rule 7).
#   * BRC-235 profile certificate (BRC-52 JSON form, parsed host-side) field
#     validation over a supplied typed record: type, subject == certifier,
#     zero revocation outpoint, canonical 32-byte base64 serial, paymail
#     handle@domain (all lowercase), RFC 3339 `issuedAt`, `released` tombstone,
#     and the §5 rule 7 limits (<= 32 fields, names < 50 bytes, values <= 1024
#     bytes). Client expectation checks (§8 rules 2/3/6/7) over the supplied
#     typed record.
#   * BRC-235 §4 handle syntax (1-32 of a-z0-9 . _ -, alphanumeric at each
#     end) and §6 lookup-query normalisation (trim, ASCII lowercase, strip an
#     @domain suffix that is a prefix of the domain, length 2..32, char class,
#     `.` and `..` refused).
#   * Address resolution (Paymail SRV + `.well-known/bsvalias`, DNSSEC chain,
#     capability template fetch), HTTPS delivery, JSON host parsing and BRC-52
#     signature verification are TYPED PORTS returning typed unavailable
#     results. Nothing here performs network, storage, signing or UI work.
#
# WHAT THIS MODULE IS NOT
#   * No identity-key normalisation or re-encoding. URIs carry the caller's
#     exact key bytes.
#   * No authentication of a profile or URI. Parsing proves bytes, never
#     permission; `signature_verify_availability()` is unavailable here.
#   * No destination resolution (`destination_resolution_availability()`), no
#     DNS/HTTPS execution, no well-known fetch.
#   * No whole-BRC conformance: BRC-29 execution, wallet prompts and the
#     BRC-235 host write path are out of this boundary.
# ==============================================================================

# --------------------------------------------------------------------------
# Bool helpers
# --------------------------------------------------------------------------

type PeerPayUri is Data:
  PeerPayUri{identity_key: +List<U32>, sats: Maybe<&2, U64.U64>}

type ProfilePortAvailability is Data:
  PayIdentUnavailable{}
  PayIdentAvailable{}

type FieldPair is Data:
  FieldPair{name: String, value: String}

type ProfileCert is Data:
  ProfileCert{cert_type: String, serial_number: String, subject: String, certifier: String, revocation_outpoint: String, fields: +List<FieldPair>}

type ProfileExpectation is Data:
  ProfileExpectation{domain: String, paymail: Maybe<&2, String>, identity_key: Maybe<&2, String>}

type ParamSplit is Data:
  ParamSplit{has_eq: Bool, name: +List<U32>, value: +List<U32>}

type DigestSt is Data:
  DigestSt{value: U64.U64, status: Nat, locked: Bool}

type Digest is Data:
  Digest{status: Nat, value: U64.U64}

type UriScan is Data:
  UriScan{seen: Bool, status: Nat, sats: U64.U64}

type SchemeCheck is Data:
  SchemeCheck{ok: Bool, rest: +List<U32>}

# Literal match on the exact 8 bytes of "peerpay:" (112 101 101 114 112 97 121 58).
def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

# --------------------------------------------------------------------------
# String/list helpers
# --------------------------------------------------------------------------

def string_cps(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{+c}, rest}:
      Con{c, string_cps(rest)}

def cps_to_string(+ps: +List<U32>) -> String:
  match ps:
    case Nil{}:
      SNil{}
    case Con{+c, +rest}:
      SCon{Chr{c}, cps_to_string(rest)}

def digit_u32(+x: U32) -> Bool:
  Common.in_u32(x, 48, 57)

def split_amp.go(+ps: +List<U32>, +cur: +List<U32>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match ps:
    case Nil{}:
      List.append(&2, List<&2, U32>, acc, [cur])
    case Con{38, +r}:
      split_amp.go(r, Nil{}, List.append(&2, List<&2, U32>, acc, [cur]))
    case Con{+c, +r}:
      split_amp.go(r, List.append(&2, U32, cur, [c]), acc)

def split_at.go(+ps: +List<U32>, +cur: +List<U32>, +acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match ps:
    case Nil{}:
      List.append(&2, List<&2, U32>, acc, [cur])
    case Con{64, +r}:
      split_at.go(r, Nil{}, List.append(&2, List<&2, U32>, acc, [cur]))
    case Con{+c, +r}:
      split_at.go(r, List.append(&2, U32, cur, [c]), acc)

def strip_lead(+ps: +List<U32>) -> +List<U32>:
  match ps:
    case Nil{}:
      Nil{}
    case Con{32, +r}:
      strip_lead(r)
    case Con{9, +r}:
      strip_lead(r)
    case Con{10, +r}:
      strip_lead(r)
    case Con{13, +r}:
      strip_lead(r)
    case Con{+c, +r}:
      Con{c, r}

def lower_pick(is_upper: Bool, +x: U32) -> U32:
  match is_upper:
    case True{}:
      (x + 32 : U32)
    case False{}:
      x

type SplitPair is Data:
  SplitPair{first: +List<U32>, rest: +List<U32>}

def cps_split_at.go(+n: Nat, +ps: +List<U32>, +acc: +List<U32>) -> SplitPair:
  match n:
    case 0n:
      SplitPair{acc, ps}
    case 1n+p:
      match ps:
        case Nil{}:
          SplitPair{acc, Nil{}}
        case Con{+c, +r}:
          cps_split_at.go(p, r, List.append(&2, U32, acc, [c]))

def utf8_byte_len.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Nat:
  match r:
    case Done{+bs}:
      List.length(&2, U32, bs)
    case Fail{_}:
      1048576n

# --------------------------------------------------------------------------
# Typed records and host ports
# --------------------------------------------------------------------------

def profile_port_str(+p: ProfilePortAvailability) -> String:
  match p:
    case PayIdentUnavailable{}:
      "unavailable"
    case PayIdentAvailable{}:
      "available"

# Destination resolution (Paymail SRV + `.well-known/bsvalias` discovery, or a
# fixed host) is an adapter; nothing in this module performs it.
def destination_resolution_availability() -> ProfilePortAvailability:
  PayIdentUnavailable{}

# BRC-52 signature verification of a profile certificate (§5 rule 3) is an
# adapter; parsing fields never proves a signature.
def signature_verify_availability() -> ProfilePortAvailability:
  PayIdentAvailable{}

# --------------------------------------------------------------------------
# Checked identity-key decode (66 hex chars, prefix byte 02/03)
# --------------------------------------------------------------------------

def identity_key_result.fin(pfx: Bool, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match pfx:
    case True{}:
      Done{bs}
    case False{}:
      Fail{Common.Invalid{"identity-key-prefix"}}

def identity_key_result.is(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def split_eq.go(+ps: +List<U32>, +name: +List<U32>, +value: +List<U32>, seen: Bool) -> ParamSplit:
  match ps:
    case Nil{}:
      ParamSplit{seen, name, value}
    case Con{61, +r}:
      match seen:
        case True{}:
          split_eq.go(r, name, List.append(&2, U32, value, [61]), True{})
        case False{}:
          split_eq.go(r, name, Nil{}, True{})
    case Con{+c, +r}:
      match seen:
        case True{}:
          split_eq.go(r, name, List.append(&2, U32, value, [c]), True{})
        case False{}:
          split_eq.go(r, List.append(&2, U32, name, [c]), value, False{})

def double_maybe.go(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{+v}:
      Some{v}
    case Fail{_}:
      None{}

def u64_times10.b10(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{+v}:
      Some{v}
    case Fail{_}:
      None{}

def add_digit.go(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{+v}:
      Some{v}
    case Fail{_}:
      None{}

# Loop state for the checked sats accumulator. status: 1 = digits seen and
# all checked ok so far, 5 = a non-digit or empty input was seen,
# 4 = a checked overflow happened; locked freezes the status sticky-once.
def digest_st_value(+st: DigestSt) -> U64.U64:
  match st:
    case DigestSt{+v, _, _}:
      v

def sats_advance.lock(+st: DigestSt, +bad: Nat) -> DigestSt:
  match st:
    case DigestSt{+v, +status, +locked}:
      match locked:
        case True{}:
          DigestSt{v, status, locked}
        case False{}:
          DigestSt{v, bad, True{}}

def sats_advance.replace(+st: DigestSt, +v: U64.U64) -> DigestSt:
  match st:
    case DigestSt{_, +status, +locked}:
      match locked:
        case True{}:
          DigestSt{v, status, locked}
        case False{}:
          DigestSt{v, 1n, False{}}

def scan_one.digest(+d: Digest) -> UriScan:
  match d:
    case Digest{+ds, +dv}:
      UriScan{True{}, ds, dv}

def scan_one.name_len(n: Nat, seen: Bool, status: Nat, sats: U64.U64) -> UriScan:
  match n:
    case 0n:
      UriScan{seen, 3n, sats}
    case _:
      UriScan{seen, status, sats}

def peerpay_unspecified_or_sats.go(zero: Bool, +value: U64.U64) -> Maybe<&2, U64.U64>:
  match zero:
    case True{}:
      None{}
    case False{}:
      Some{value}

def sats_fail_reason.overflow(is4: Bool, +status: Nat) -> Common.Diagnostic:
  match is4:
    case True{}:
      Common.Invalid{"sats-overflow"}
    case False{}:
      Common.Invalid{"sats-format"}

def peerpay_scheme(+cps: +List<U32>) -> SchemeCheck:
  match cps:
    case Con{112, +r1}:
      match r1:
        case Con{101, +r2}:
          match r2:
            case Con{101, +r3}:
              match r3:
                case Con{114, +r4}:
                  match r4:
                    case Con{112, +r5}:
                      match r5:
                        case Con{97, +r6}:
                          match r6:
                            case Con{121, +r7}:
                              match r7:
                                case Con{58, +r8}:
                                  SchemeCheck{True{}, r8}
                                case _:
                                  SchemeCheck{False{}, Nil{}}
                            case _:
                              SchemeCheck{False{}, Nil{}}
                        case _:
                          SchemeCheck{False{}, Nil{}}
                    case _:
                      SchemeCheck{False{}, Nil{}}
                case _:
                  SchemeCheck{False{}, Nil{}}
            case _:
              SchemeCheck{False{}, Nil{}}
        case _:
          SchemeCheck{False{}, Nil{}}
    case _:
      SchemeCheck{False{}, Nil{}}

def peerpay_uri_decision.go(+r: Result<&2, &2, Common.Diagnostic, PeerPayUri>) -> String:
  match r:
    case Done{PeerPayUri{_, +sats}}:
      match sats:
        case Some{_}:
          "ok:sats"
        case None{}:
          "ok:unspecified"
    case Fail{Common.Invalid{+why}}:
      "rejected:" ++ why
    case Fail{_}:
      "rejected:unsupported"

# --------------------------------------------------------------------------
# BRC-235 §4 handle syntax (1-32 of a-z0-9 . _ -, alphanumeric at each end)
# --------------------------------------------------------------------------

def last_char.go(+ps: +List<U32>, prev: U32) -> U32:
  match ps:
    case Nil{}:
      prev
    case Con{+c, +r}:
      last_char.go(r, c)

def paymail_reason.domain(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "rejected:paymail-domain"

# --------------------------------------------------------------------------
# BRC-235: RFC 3339 issuedAt shape (shape and numeric ranges; calendar
# validity is a host concern, recorded as a dependency)
# --------------------------------------------------------------------------

def rfc_char_at.go(+ps: +List<U32>, +i: Nat, acc: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match ps:
    case Nil{}:
      acc
    case Con{+c, +r}:
      match i:
        case 0n:
          Some{c}
        case 1n+p:
          rfc_char_at.go(r, p, acc)

def rfc_pos_eq.go(+m: Maybe<&2, U32>, +sep: U32) -> Bool:
  match m:
    case Some{+c}:
      U32.is_eq(c, sep)
    case None{}:
      False{}

def rfc_digits_at.lo(+m: Maybe<&2, U32>, +a: U32) -> U32:
  match m:
    case Some{+b}:
      U32.add(U32.mul(U32.sub(a, 48), 10), U32.sub(b, 48))
    case None{}:
      255

def find_field.hit(+found: Maybe<&2, String>, +v: String) -> Maybe<&2, String>:
  match found:
    case Some{_}:
      found
    case None{}:
      Some{v}

def cert_type_ok(+cert: ProfileCert) -> Bool:
  match cert:
    case ProfileCert{+cert_type, _, _, _, _, _}:
      String.eq(cert_type, "SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=")

def cert_subject_certifier_decision.fin(eq: Bool) -> String:
  match eq:
    case True{}:
      "ok"
    case False{}:
      "rejected:subject-certifier"

def cert_revocation_ok(+cert: ProfileCert) -> Bool:
  match cert:
    case ProfileCert{_, _, _, _, +outpoint, _}:
      String.eq(outpoint, "0000000000000000000000000000000000000000000000000000000000000000.0")

def cert_serial_ok.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{+bs}:
      Nat.is_eq(List.length(&2, U32, bs), 32n)

def cert_tombstone.go(+m: Maybe<&2, String>) -> Bool:
  match m:
    case Some{+v}:
      String.eq(v, "true")
    case None{}:
      False{}

def cert_issued_at_decision.shape(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "rejected:issued-at"

def profile_reverse_check.cmp(eq: Bool) -> String:
  match eq:
    case True{}:
      "accepted"
    case False{}:
      "rejected:subject-mismatch"

def dots_only(+ps: +List<U32>) -> Bool:
  match ps:
    case Nil{}:
      True{}
    case Con{46, +r}:
      dots_only(r)
    case _:
      False{}

def lookup_query_decision.go(+r: Result<&2, &2, Common.Diagnostic, String>) -> String:
  match r:
    case Done{+q}:
      "ok:" ++ q
    case Fail{Common.Invalid{+why}}:
      "rejected:" ++ why
    case Fail{_}:
      "rejected:unsupported"

def lower_hex_u32(+x: U32) -> Bool:
  or_bool(Common.in_u32(x, 48, 57), Common.in_u32(x, 97, 102))

def hex_u32(+x: U32) -> Bool:
  or_bool(or_bool(Common.in_u32(x, 48, 57), Common.in_u32(x, 65, 70)), Common.in_u32(x, 97, 102))

def lower_alnum_u32(+x: U32) -> Bool:
  or_bool(Common.in_u32(x, 48, 57), Common.in_u32(x, 97, 122))

def handle_char_u32(+x: U32) -> Bool:
  or_bool(or_bool(Common.in_u32(x, 48, 57), Common.in_u32(x, 97, 122)), or_bool(or_bool(U32.is_eq(x, 46), U32.is_eq(x, 95)), U32.is_eq(x, 45)))

def is_ws_u32(+c: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(c, 32), U32.is_eq(c, 9)), or_bool(U32.is_eq(c, 10), U32.is_eq(c, 13)))

def identity_prefix_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Con{+b0, _}:
      or_bool(U32.is_eq(b0, 2), U32.is_eq(b0, 3))
    case Nil{}:
      False{}

# --------------------------------------------------------------------------
# PeerPay URI parsing (BRC-125)
# --------------------------------------------------------------------------

def finish_query.special(special: Bool, +ps: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match special:
    case True{}:
      Fail{Common.Invalid{"query-special"}}
    case False{}:
      Done{cps_to_string(ps)}

def rfc_pos_digit.go(+m: Maybe<&2, U32>) -> Bool:
  match m:
    case Some{+c}:
      digit_u32(c)
    case None{}:
      False{}

def split_amp(+ps: +List<U32>) -> +List<+List<U32>>:
  split_amp.go(ps, Nil{}, Nil{})

def split_at(+ps: +List<U32>) -> +List<+List<U32>>:
  split_at.go(ps, Nil{}, Nil{})

def trim_cps(+ps: +List<U32>) -> +List<U32>:
  strip_lead(List.reverse(&2, U32, strip_lead(List.reverse(&2, U32, ps))))

def lower_code(+x: U32) -> U32:
  lower_pick(U32.is_lt(U32.sub(x, 65), 26), x)

def cps_split_at(+n: Nat, +ps: +List<U32>) -> SplitPair:
  cps_split_at.go(n, ps, Nil{})

# Byte length of a supplied string via strict UTF-8 (BRC-235 limits are in
# bytes, not characters). Undecodable input reports a huge length; callers
# treat the limits check as failed either way.
def utf8_byte_len(+s: String) -> Nat:
  utf8_byte_len.go(Common.utf8_encode(string_cps(s)))

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def identity_key_result.prefix(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match bs:
    case Con{+b0, +rest}:
      identity_key_result.fin(or_bool(U32.is_eq(b0, 2), U32.is_eq(b0, 3)), Con{b0, rest})
    case Nil{}:
      Fail{Common.Invalid{"identity-key"}}

def split_eq(+ps: +List<U32>) -> ParamSplit:
  split_eq.go(ps, Nil{}, Nil{}, False{})

def double_maybe(+x: U64.U64) -> Maybe<&2, U64.U64>:
  double_maybe.go(U64.add(x, x))

def u64_times10.b8(+c: Maybe<&2, U64.U64>, +a2: U64.U64) -> Maybe<&2, U64.U64>:
  match c:
    case None{}:
      None{}
    case Some{+c2}:
      u64_times10.b10(U64.add(c2, a2))

def add_digit(+acc: U64.U64, +d: U32) -> Maybe<&2, U64.U64>:
  add_digit.go(U64.add(acc, U64.U64{d, 0}))

def sats_advance.from_add(+s: Maybe<&2, U64.U64>, +t2: U64.U64, +st: DigestSt) -> DigestSt:
  match s:
    case None{}:
      sats_advance.lock(st, 4n)
    case Some{+v}:
      sats_advance.replace(st, v)

def peerpay_unspecified_or_sats(+value: U64.U64) -> Maybe<&2, U64.U64>:
  peerpay_unspecified_or_sats.go(U64.is_zero(value), value)

def sats_fail_reason.param(is3: Bool, +status: Nat) -> Common.Diagnostic:
  match is3:
    case True{}:
      Common.Invalid{"bad-param"}
    case False{}:
      sats_fail_reason.overflow(Nat.is_eq(status, 4n), status)

def rfc_char_at(+ps: +List<U32>, +i: Nat) -> Maybe<&2, U32>:
  rfc_char_at.go(ps, i, None{})

def find_field.pick(+found: Maybe<&2, String>, eq: Bool, +v: String) -> Maybe<&2, String>:
  match eq:
    case True{}:
      find_field.hit(found, v)
    case False{}:
      found

def cert_serial_ok(+cert: ProfileCert) -> Bool:
  match cert:
    case ProfileCert{_, +serial_number, _, _, _, _}:
      cert_serial_ok.go(Common.b64_decode(serial_number))

def handle_ends_ok.first(first_ok: Bool, +rest: +List<U32>, +h: U32) -> Bool:
  match first_ok:
    case False{}:
      False{}
    case True{}:
      match rest:
        case Nil{}:
          True{}
        case _:
          lower_alnum_u32(last_char.go(rest, h))

def lower_cps(+ps: +List<U32>) -> +List<U32>:
  match ps:
    case Nil{}:
      Nil{}
    case Con{+c, +r}:
      Con{lower_code(c), lower_cps(r)}

def lower_ascii(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{+c}, rest}:
      SCon{Chr{lower_code(c)}, lower_ascii(rest)}

def cps_starts_with.go(+ps: +List<U32>, +pre: +List<U32>, +acc: Bool) -> Bool:
  match ps:
    case Nil{}:
      match pre:
        case Nil{}:
          acc
        case Con{_, _}:
          False{}
    case Con{+x, +xr}:
      match pre:
        case Nil{}:
          acc
        case Con{+h, +t}:
          cps_starts_with.go(xr, t, andb(acc, U32.is_eq(x, h)))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case Con{_, _}:
          False{}
    case Con{+x, +xa}:
      match b:
        case Nil{}:
          False{}
        case Con{+y, +xb}:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def all_lower_hex.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      all_lower_hex.go(r, andb(ok, lower_hex_u32(x)))

def all_hex.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      all_hex.go(r, andb(ok, hex_u32(x)))

def pct_check.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{37, +r}:
      match r:
        case Nil{}:
          False{}
        case Con{+a, +r2}:
          match r2:
            case Nil{}:
              False{}
            case Con{+b, +r3}:
              pct_check.go(r3, andb(andb(ok, hex_u32(a)), hex_u32(b)))
    case Con{_, +r}:
      pct_check.go(r, ok)

def all_digit.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      all_digit.go(r, andb(ok, digit_u32(x)))

def no_uppercase_ascii.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      no_uppercase_ascii.go(r, andb(ok, notb(Common.in_u32(x, 65, 90))))

def handle_len_ok(+ps: +List<U32>) -> Bool:
  andb(Nat.is_le(1n, List.length(&2, U32, ps)), Nat.is_le(List.length(&2, U32, ps), 32n))

def handle_class.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      handle_class.go(r, andb(ok, handle_char_u32(x)))

def rfc_in_range(+v: U32, +lo: U32, +hi: U32) -> Bool:
  andb(U32.is_ge(v, lo), U32.is_le(v, hi))

def rfc_frac_all.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      rfc_frac_all.go(r, andb(ok, digit_u32(x)))

def all_fields_within_limits.pair(name_len: Nat, value_len: Nat) -> Bool:
  andb(Nat.is_lt(name_len, 50n), Nat.is_le(value_len, 1024n))

def suffix_ok.go(+suf: +List<U32>, +dom: +List<U32>) -> Bool:
  match suf:
    case Nil{}:
      True{}
    case Con{+h, +t}:
      match dom:
        case Nil{}:
          False{}
        case Con{+d, +dt}:
          andb(U32.is_eq(h, d), suffix_ok.go(t, dt))

def query_class.go(+ps: +List<U32>, +ok: Bool) -> Bool:
  match ps:
    case Nil{}:
      ok
    case Con{+x, +r}:
      query_class.go(r, andb(ok, handle_char_u32(x)))

# Refuse `.` and `..` (path segments with special meaning to URL parsers).
def finish_query.cls(ok: Bool, +ps: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"query-chars"}}
    case True{}:
      finish_query.special(andb(dots_only(ps), Nat.is_le(List.length(&2, U32, ps), 2n)), ps)

def identity_key_result.decode(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{+d}:
      Fail{d}
    case Done{+bs}:
      identity_key_result.prefix(bs)

def map_split_eq(+xs: +List<+List<U32>>) -> +List<ParamSplit>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{+h, +t}:
      Con{split_eq(h), map_split_eq(t)}

def u64_times10.b4(+b: Maybe<&2, U64.U64>, +a2: U64.U64) -> Maybe<&2, U64.U64>:
  match b:
    case None{}:
      None{}
    case Some{+b2}:
      u64_times10.b8(double_maybe(b2), a2)

def sats_advance.from_t(+t: Maybe<&2, U64.U64>, +d: U32, +st: DigestSt) -> DigestSt:
  match t:
    case None{}:
      sats_advance.lock(st, 4n)
    case Some{+t2}:
      sats_advance.from_add(add_digit(t2, d), t2, st)

def sats_fail_reason.dup(is2: Bool, +status: Nat) -> Common.Diagnostic:
  match is2:
    case True{}:
      Common.Invalid{"duplicate-sats"}
    case False{}:
      sats_fail_reason.param(Nat.is_eq(status, 3n), status)

def rfc_pos_digit(+ps: +List<U32>, +i: Nat) -> Bool:
  rfc_pos_digit.go(rfc_char_at(ps, i))

def rfc_pos_eq(+ps: +List<U32>, +i: Nat, +sep: U32) -> Bool:
  rfc_pos_eq.go(rfc_char_at(ps, i), sep)

def rfc_digits_at.hi(+m: Maybe<&2, U32>, +ps: +List<U32>, +i: Nat) -> U32:
  match m:
    case Some{+a}:
      rfc_digits_at.lo(rfc_char_at(ps, Nat.add(i, 1n)), a)
    case None{}:
      255

def find_field.go(+fields: +List<FieldPair>, +name: String, +found: Maybe<&2, String>) -> Maybe<&2, String>:
  match fields:
    case Nil{}:
      found
    case Con{FieldPair{+n, +v}, rest}:
      find_field.go(rest, name, find_field.pick(found, String.eq(n, name), v))

def handle_ends_ok(+ps: +List<U32>) -> Bool:
  match ps:
    case Nil{}:
      False{}
    case Con{+h, +rest}:
      handle_ends_ok.first(lower_alnum_u32(h), rest, h)

def cps_starts_with(+ps: +List<U32>, +pre: +List<U32>) -> Bool:
  cps_starts_with.go(ps, pre, True{})

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def all_lower_hex(+ps: +List<U32>) -> Bool:
  all_lower_hex.go(ps, True{})

def all_hex(+ps: +List<U32>) -> Bool:
  all_hex.go(ps, True{})

# Every '%' must be followed by exactly two HEXDIG (RFC 3986 §2.1,
# case-insensitive). A lone or truncated percent is malformed.
def pct_check(+ps: +List<U32>) -> Bool:
  pct_check.go(ps, True{})

def all_digit(+ps: +List<U32>) -> Bool:
  match ps:
    case Nil{}:
      False{}
    case _:
      all_digit.go(ps, True{})

def no_uppercase_ascii(+ps: +List<U32>) -> Bool:
  no_uppercase_ascii.go(ps, True{})

def handle_class_ok(+ps: +List<U32>) -> Bool:
  handle_class.go(ps, True{})

def rfc_frac_all(+ps: +List<U32>) -> Bool:
  match ps:
    case Nil{}:
      False{}
    case _:
      rfc_frac_all.go(ps, True{})

def all_fields_within_limits.go(+fields: +List<FieldPair>, +ok: Bool) -> Bool:
  match fields:
    case Nil{}:
      ok
    case Con{FieldPair{+n, +v}, rest}:
      all_fields_within_limits.go(rest, andb(ok, all_fields_within_limits.pair(utf8_byte_len(n), utf8_byte_len(v))))

def finish_query.max(ok: Bool, +ps: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"query-long"}}
    case True{}:
      finish_query.cls(query_class.go(ps, True{}), ps)

def identity_key_result.hex(ok: Bool, +s: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity-key"}}
    case True{}:
      identity_key_result.decode(Common.hex_decode(s))

def u64_times10.b2(+a: Maybe<&2, U64.U64>) -> Maybe<&2, U64.U64>:
  match a:
    case None{}:
      None{}
    case Some{+a2}:
      u64_times10.b4(double_maybe(a2), a2)

def sats_advance.main(is_d: Bool, +t: Maybe<&2, U64.U64>, +c: U32, +st: DigestSt) -> DigestSt:
  match is_d:
    case False{}:
      sats_advance.lock(st, 5n)
    case True{}:
      sats_advance.from_t(t, U32.sub(c, 48), st)

def sats_fail_reason(+status: Nat) -> Common.Diagnostic:
  sats_fail_reason.dup(Nat.is_eq(status, 2n), status)

def rfc_fixed_ok(+ps: +List<U32>) -> Bool:
  andb(rfc_pos_digit(ps, 0n), andb(rfc_pos_digit(ps, 1n), andb(rfc_pos_digit(ps, 2n), andb(rfc_pos_digit(ps, 3n), andb(rfc_pos_eq(ps, 4n, 45), andb(rfc_pos_digit(ps, 5n), andb(rfc_pos_digit(ps, 6n), andb(rfc_pos_eq(ps, 7n, 45), andb(rfc_pos_digit(ps, 8n), andb(rfc_pos_digit(ps, 9n), andb(rfc_pos_eq(ps, 10n, 84), andb(rfc_pos_digit(ps, 11n), andb(rfc_pos_digit(ps, 12n), andb(rfc_pos_eq(ps, 13n, 58), andb(rfc_pos_digit(ps, 14n), andb(rfc_pos_digit(ps, 15n), andb(rfc_pos_eq(ps, 16n, 58), andb(rfc_pos_digit(ps, 17n), rfc_pos_digit(ps, 18n)))))))))))))))))))

def rfc_tail_zulu(+ps: +List<U32>, +n: Nat) -> Bool:
  andb(Nat.is_eq(n, 20n), rfc_pos_eq(ps, 19n, 90))

def rfc_tail_offset.sign(+m: Maybe<&2, U32>, +ps: +List<U32>) -> Bool:
  match m:
    case Some{+c}:
      andb(or_bool(U32.is_eq(c, 43), U32.is_eq(c, 45)), andb(rfc_pos_digit(ps, 20n), andb(rfc_pos_digit(ps, 21n), andb(rfc_pos_eq(ps, 22n, 58), andb(rfc_pos_digit(ps, 23n), rfc_pos_digit(ps, 24n))))))
    case None{}:
      False{}

def rfc_digits_at(+ps: +List<U32>, +i: Nat) -> U32:
  rfc_digits_at.hi(rfc_char_at(ps, i), ps, i)

def find_field(+fields: +List<FieldPair>, +name: String) -> Maybe<&2, String>:
  find_field.go(fields, name, None{})

def paymail_reason.handle(ok: Bool, +d: +List<U32>, +domain: String) -> String:
  match ok:
    case False{}:
      "rejected:paymail-handle"
    case True{}:
      paymail_reason.domain(bytes_eq(d, string_cps(lower_ascii(domain))))

def cert_subject_certifier_decision.cmp2(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +sb: +List<U32>) -> String:
  match r:
    case Fail{_}:
      "rejected:key"
    case Done{+cb}:
      cert_subject_certifier_decision.fin(bytes_eq(sb, cb))

def profile_reverse_check.subject(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +qb: +List<U32>) -> String:
  match r:
    case Done{+sb}:
      profile_reverse_check.cmp(bytes_eq(sb, qb))
    case Fail{_}:
      "rejected:key"

def handle_cps_ok(+ps: +List<U32>) -> Bool:
  andb(handle_len_ok(ps), andb(handle_class_ok(ps), handle_ends_ok(ps)))

def rfc_tail_frac.split2(+t: SplitPair) -> Bool:
  match t:
    case SplitPair{+body, _}:
      rfc_frac_all(body)

def all_fields_within_limits(+fields: +List<FieldPair>) -> Bool:
  andb(Nat.is_le(List.length(&2, FieldPair, fields), 32n), all_fields_within_limits.go(fields, True{}))

def finish_query.min(ok: Bool, +ps: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"query-short"}}
    case True{}:
      finish_query.max(Nat.is_le(List.length(&2, U32, ps), 32n), ps)

def identity_key_result.len(ok: Bool, +s: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity-key"}}
    case True{}:
      identity_key_result.hex(all_hex(string_cps(s)), s)

def u64_times10(+x: U64.U64) -> Maybe<&2, U64.U64>:
  u64_times10.b2(double_maybe(x))

def parse_peerpay_scan.status(ok: Bool, zero: Bool, status: Nat, sats: U64.U64, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match ok:
    case True{}:
      Done{PeerPayUri{bs, peerpay_unspecified_or_sats(sats)}}
    case False{}:
      match zero:
        case True{}:
          Done{PeerPayUri{bs, None{}}}
        case False{}:
          Fail{sats_fail_reason(status)}

def rfc_tail_offset.gate(ok: Bool, +ps: +List<U32>, +n: Nat) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      rfc_tail_offset.sign(rfc_char_at(ps, 19n), ps)

def rfc_range_ok(+ps: +List<U32>) -> Bool:
  andb(andb(rfc_in_range(rfc_digits_at(ps, 5n), 1, 12), rfc_in_range(rfc_digits_at(ps, 8n), 1, 31)), andb(andb(rfc_in_range(rfc_digits_at(ps, 11n), 0, 23), rfc_in_range(rfc_digits_at(ps, 14n), 0, 59)), rfc_in_range(rfc_digits_at(ps, 17n), 0, 59)))

def cert_paymail_field(+cert: ProfileCert) -> Maybe<&2, String>:
  match cert:
    case ProfileCert{_, _, _, _, _, +fields}:
      find_field(fields, "paymail")

def cert_issued_at_field(+cert: ProfileCert) -> Maybe<&2, String>:
  match cert:
    case ProfileCert{_, _, _, _, _, +fields}:
      find_field(fields, "issuedAt")

def cert_released_field(+cert: ProfileCert) -> Maybe<&2, String>:
  match cert:
    case ProfileCert{_, _, _, _, _, +fields}:
      find_field(fields, "released")

def handle_ok(+s: String) -> Bool:
  handle_cps_ok(string_cps(s))

# BRC-235 §5.6: paymail is handle@domain, all lowercase; the domain is the
# domain the profile is published under (case-sensitive compare against the
# lowercase form, §8 rule 2).
def paymail_ok.split(+parts: +List<+List<U32>>, +domain: String) -> Bool:
  match parts:
    case Con{h, Con{d, Nil{}}}:
      andb(handle_cps_ok(h), bytes_eq(d, string_cps(lower_ascii(domain))))
    case _:
      False{}

def paymail_reason.split(+parts: +List<+List<U32>>, +domain: String) -> String:
  match parts:
    case Con{h, Con{d, Nil{}}}:
      paymail_reason.handle(handle_cps_ok(h), d, domain)
    case _:
      "rejected:paymail-form"

def rfc_tail_frac.split(+t: SplitPair, +n: Nat) -> Bool:
  match t:
    case SplitPair{_, +inner}:
      rfc_tail_frac.split2(cps_split_at(Nat.sub(n, 21n), inner))

def cert_fields_ok(+cert: ProfileCert) -> Bool:
  match cert:
    case ProfileCert{_, _, _, _, _, +fields}:
      all_fields_within_limits(fields)

def finish_query(+ps: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  finish_query.min(Nat.is_le(2n, List.length(&2, U32, ps)), ps)

def identity_key_result(+s: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  identity_key_result.len(U32.is_eq(U32.from_nat(List.length(&2, U32, string_cps(s))), 66), s)

def sats_digits.go(+ps: +List<U32>, +st: DigestSt) -> Digest:
  match ps:
    case Nil{}:
      match st:
        case DigestSt{+v, +status, _}:
          Digest{status, v}
    case Con{+c, +r}:
      sats_digits.go(r, sats_advance.main(digit_u32(c), u64_times10(digest_st_value(st)), c, st))

def parse_peerpay_scan(state: UriScan, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match state:
    case UriScan{+seen, +status, +sats}:
      +is1 = Nat.is_eq(status, 1n)
      +is0 = Nat.is_eq(status, 0n)
      parse_peerpay_scan.status(is1, is0, status, sats, bs)

def rfc_tail_offset(+ps: +List<U32>, +n: Nat) -> Bool:
  rfc_tail_offset.gate(Nat.is_eq(n, 25n), ps, n)

def cert_tombstone(+cert: ProfileCert) -> Bool:
  cert_tombstone.go(cert_released_field(cert))

def paymail_ok.go(ok: Bool, +paymail: String, +domain: String) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      paymail_ok.split(split_at(string_cps(paymail)), domain)

def paymail_reason.go(ok: Bool, +paymail: String, +domain: String) -> String:
  match ok:
    case False{}:
      "rejected:paymail-case"
    case True{}:
      paymail_reason.split(split_at(string_cps(paymail)), domain)

def rfc_tail_frac.pre(dot: Bool, z: Bool, +ps: +List<U32>, +n: Nat) -> Bool:
  match dot:
    case False{}:
      False{}
    case True{}:
      match z:
        case False{}:
          False{}
        case True{}:
          rfc_tail_frac.split(cps_split_at(20n, ps), n)

def normalize_lookup_query.suffix(ok: Bool, +head: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"query-suffix"}}
    case True{}:
      finish_query(head)

def is_identity_key_hex(+s: String) -> Bool:
  identity_key_result.is(identity_key_result(s))

def cert_subject_certifier_decision.cmp(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +certifier: String) -> String:
  match r:
    case Fail{_}:
      "rejected:key"
    case Done{+sb}:
      cert_subject_certifier_decision.cmp2(identity_key_result(certifier), sb)

def cert_subject_bytes(+cert: ProfileCert) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match cert:
    case ProfileCert{_, _, +subject, _, _, _}:
      identity_key_result(subject)

def sats_digits(+ps: +List<U32>) -> Digest:
  match ps:
    case Nil{}:
      Digest{5n, U64.U64{0, 0}}
    case _:
      sats_digits.go(ps, DigestSt{U64.U64{0, 0}, 5n, False{}})

# status: 0 = no sats seen, 1 = sats parsed ok, 2 = duplicate sats, 3 = bad
# param, 4 = sats overflow, 5 = sats bad format. status >= 2 is sticky.
def paymail_ok(+paymail: String, +domain: String) -> Bool:
  paymail_ok.go(no_uppercase_ascii(string_cps(paymail)), paymail, domain)

def paymail_reason(+paymail: String, +domain: String) -> String:
  paymail_reason.go(no_uppercase_ascii(string_cps(paymail)), paymail, domain)

def rfc_tail_frac.gate(ok: Bool, +ps: +List<U32>, +n: Nat) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      rfc_tail_frac.pre(rfc_pos_eq(ps, 19n, 46), rfc_pos_eq(ps, Nat.sub(n, 1n), 90), ps, n)

def normalize_lookup_query.split(+parts: +List<+List<U32>>, +dom: +List<U32>) -> Result<&2, &2, Common.Diagnostic, String>:
  match parts:
    case Con{head, Nil{}}:
      finish_query(head)
    case Con{head, Con{suffix, Nil{}}}:
      normalize_lookup_query.suffix(suffix_ok.go(suffix, dom), head)
    case _:
      Fail{Common.Invalid{"query-at"}}

def cert_subject_certifier_decision.keys(both: Bool, +subject: String, +certifier: String) -> String:
  match both:
    case False{}:
      "rejected:key"
    case True{}:
      cert_subject_certifier_decision.cmp(identity_key_result(subject), certifier)

def profile_reverse_check.key(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +cert: ProfileCert) -> String:
  match r:
    case Fail{_}:
      "rejected:query-key"
    case Done{+qb}:
      profile_reverse_check.subject(cert_subject_bytes(cert), qb)

def scan_one.seen(seen: Bool, +value: +List<U32>, sats: U64.U64) -> UriScan:
  match seen:
    case True{}:
      UriScan{True{}, 2n, sats}
    case False{}:
      scan_one.digest(sats_digits(value))

def rfc_tail_frac(+ps: +List<U32>, +n: Nat) -> Bool:
  rfc_tail_frac.gate(Nat.is_le(22n, n), ps, n)

def normalize_lookup_query(+query: String, +domain: String) -> Result<&2, &2, Common.Diagnostic, String>:
  normalize_lookup_query.split(split_at(lower_cps(trim_cps(string_cps(query)))), lower_cps(string_cps(domain)))

def cert_subject_certifier_decision(+cert: ProfileCert) -> String:
  match cert:
    case ProfileCert{_, _, +subject, +certifier, _, _}:
      cert_subject_certifier_decision.keys(andb(is_identity_key_hex(subject), is_identity_key_hex(certifier)), subject, certifier)

def profile_reverse_check(+cert: ProfileCert, +identity_key: Maybe<&2, String>) -> String:
  match identity_key:
    case None{}:
      "accepted"
    case Some{+queried}:
      profile_reverse_check.key(identity_key_result(queried), cert)

def scan_one.sats(is_sats: Bool, +name: +List<U32>, +value: +List<U32>, seen: Bool, status: Nat, sats: U64.U64) -> UriScan:
  match is_sats:
    case True{}:
      scan_one.seen(seen, value, sats)
    case False{}:
      scan_one.name_len(List.length(&2, U32, name), seen, status, sats)

def rfc_tail_ok(+ps: +List<U32>, +n: Nat) -> Bool:
  or_bool(or_bool(rfc_tail_zulu(ps, n), rfc_tail_frac(ps, n)), rfc_tail_offset(ps, n))

def lookup_query_decision(+query: String, +domain: String) -> String:
  lookup_query_decision.go(normalize_lookup_query(query, domain))

def profile_expectation_tail.cmp(eq: Bool, +cert: ProfileCert, +identity_key: Maybe<&2, String>) -> String:
  match eq:
    case False{}:
      "rejected:paymail-exact"
    case True{}:
      profile_reverse_check(cert, identity_key)

def scan_one.eq(has_eq: Bool, +name: +List<U32>, +value: +List<U32>, seen: Bool, status: Nat, sats: U64.U64) -> UriScan:
  match has_eq:
    case False{}:
      UriScan{seen, 3n, sats}
    case True{}:
      scan_one.sats(bytes_eq(name, [115, 97, 116, 115]), name, value, seen, status, sats)

def rfc3339_ok.gate(ok: Bool, +s: String) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      andb(andb(rfc_fixed_ok(string_cps(s)), rfc_range_ok(string_cps(s))), rfc_tail_ok(string_cps(s), List.length(&2, U32, string_cps(s))))

# --------------------------------------------------------------------------
# BRC-235: profile certificate (BRC-52 JSON form, host-parsed; this module
# checks the field relationships, never the signature)
# --------------------------------------------------------------------------

def profile_expectation_tail.want(+m: Maybe<&2, String>, +want: String, +cert: ProfileCert, +identity_key: Maybe<&2, String>) -> String:
  match m:
    case Some{+have}:
      profile_expectation_tail.cmp(String.eq(want, have), cert, identity_key)
    case None{}:
      "rejected:missing-paymail"

def scan_one.pick(+p: ParamSplit, seen: Bool, status: Nat, sats: U64.U64) -> UriScan:
  match p:
    case ParamSplit{+has_eq, +name, +value}:
      scan_one.eq(has_eq, name, value, seen, status, sats)

def rfc3339_ok(+s: String) -> Bool:
  rfc3339_ok.gate(Nat.is_le(20n, List.length(&2, U32, string_cps(s))), s)

def profile_expectation_tail(+cert: ProfileCert, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match paymail:
    case Some{+want}:
      profile_expectation_tail.want(cert_paymail_field(cert), want, cert, identity_key)
    case None{}:
      profile_reverse_check(cert, identity_key)

def scan_one.gate(ok: Bool, +p: ParamSplit, seen: Bool, status: Nat, sats: U64.U64) -> UriScan:
  match ok:
    case False{}:
      UriScan{seen, status, sats}
    case True{}:
      scan_one.pick(p, seen, status, sats)

def cert_issued_at_decision.some(+m: Maybe<&2, String>) -> String:
  match m:
    case None{}:
      "rejected:missing-issued-at"
    case Some{+v}:
      cert_issued_at_decision.shape(rfc3339_ok(v))

def profile_paymail_gate(r: String, +cert: ProfileCert, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match r:
    case "ok":
      profile_expectation_tail(cert, paymail, identity_key)
    case _:
      r

# --------------------------------------------------------------------------
# BRC-235 §6: lookup query normalisation (client side; the host performs the
# same normalisation again before searching). Lowercase ASCII fold, trim
# ASCII whitespace, strip an @domain suffix that is a prefix of the domain
# (an empty suffix also strips, matching the host rule for a domain still
# being typed), then enforce length 2..32, char class and the refusal of
# `.` and `..`.
# --------------------------------------------------------------------------

def scan_one(+p: ParamSplit, state: UriScan) -> UriScan:
  match state:
    case UriScan{+seen, +status, +sats}:
      scan_one.gate(Nat.is_lt(status, 2n), p, seen, status, sats)

def cert_issued_at_decision(+cert: ProfileCert) -> String:
  cert_issued_at_decision.some(cert_issued_at_field(cert))

def scan_params(+params: +List<ParamSplit>, state: UriScan) -> UriScan:
  match params:
    case Nil{}:
      state
    case Con{+p, +rest}:
      scan_params(rest, scan_one(p, state))

def profile_paymail_then_issued.reason(r: String, +cert: ProfileCert) -> String:
  match r:
    case "ok":
      cert_issued_at_decision(cert)
    case _:
      r

# Full client-side decision over a supplied profile certificate and the
# supplied typed expectation. The signature rule (§5 rule 3) is NOT decided
# here: `signature_verify_availability()` is the typed port, currently
# unavailable, and this function never claims authentication.
def sats_scan_of(+query: +List<U32>) -> UriScan:
  scan_params(map_split_eq(split_amp(query)), UriScan{False{}, 0n, U64.U64{0, 0}})

def profile_paymail_then_issued.some(+m: Maybe<&2, String>, +cert: ProfileCert, +domain: String) -> String:
  match m:
    case None{}:
      "rejected:missing-paymail"
    case Some{+p}:
      profile_paymail_then_issued.reason(paymail_reason(p, domain), cert)

def parse_peerpay_pct(ok: Bool, +query: +List<U32>, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"bad-escaping"}}
    case True{}:
      parse_peerpay_scan(sats_scan_of(query), bs)

def profile_paymail_then_issued(+cert: ProfileCert, +domain: String) -> String:
  profile_paymail_then_issued.some(cert_paymail_field(cert), cert, domain)

def parse_peerpay_query(+query: +List<U32>, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match query:
    case Nil{}:
      Fail{Common.Invalid{"empty-query"}}
    case _:
      parse_peerpay_pct(pct_check(query), query, bs)

def profile_tombstone_gate(tombed: Bool, +cert: ProfileCert, +domain: String, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match tombed:
    case True{}:
      "rejected:tombstone"
    case False{}:
      profile_paymail_gate(profile_paymail_then_issued(cert, domain), cert, paymail, identity_key)

def parse_peerpay_after(+after: +List<U32>, +bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match after:
    case Nil{}:
      Done{PeerPayUri{bs, None{}}}
    case Con{63, +query}:
      parse_peerpay_query(query, bs)
    case Con{_, _}:
      Fail{Common.Invalid{"trailing-bytes"}}

def profile_limits_gate(ok: Bool, +cert: ProfileCert, +domain: String, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match ok:
    case False{}:
      "rejected:field-limits"
    case True{}:
      profile_tombstone_gate(cert_tombstone(cert), cert, domain, paymail, identity_key)

def parse_peerpay_curve(ok: Bool, +bs: +List<U32>, +after: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity-key-not-on-curve"}}
    case True{}:
      parse_peerpay_after(after, bs)

def parse_peerpay_prefix(ok: Bool, +bs: +List<U32>, +after: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity-key-prefix"}}
    case True{}:
      parse_peerpay_curve(Common.sec_compressed_ok(bs), bs, after)

def profile_serial_gate(ok: Bool, +cert: ProfileCert, +domain: String, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match ok:
    case False{}:
      "rejected:serial"
    case True{}:
      profile_limits_gate(cert_fields_ok(cert), cert, domain, paymail, identity_key)

def parse_peerpay_key_decode(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +after: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match r:
    case Fail{+d}:
      Fail{d}
    case Done{+bs}:
      parse_peerpay_prefix(identity_prefix_ok(bs), bs, after)

def profile_revocation_gate(ok: Bool, +cert: ProfileCert, +domain: String, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match ok:
    case False{}:
      "rejected:revocation-outpoint"
    case True{}:
      profile_serial_gate(cert_serial_ok(cert), cert, domain, paymail, identity_key)

def parse_peerpay_key_hex(ok: Bool, +key: +List<U32>, +after: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity-key"}}
    case True{}:
      parse_peerpay_key_decode(Common.hex_decode(cps_to_string(key)), after)

def profile_subject_gate(d: String, +cert: ProfileCert, +domain: String, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match d:
    case "ok":
      profile_revocation_gate(cert_revocation_ok(cert), cert, domain, paymail, identity_key)
    case _:
      d

def parse_peerpay_key_len(ok: Bool, +key: +List<U32>, +after: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity-key"}}
    case True{}:
      parse_peerpay_key_hex(all_lower_hex(key), key, after)

def profile_type_gate(ok: Bool, +cert: ProfileCert, +domain: String, +paymail: Maybe<&2, String>, +identity_key: Maybe<&2, String>) -> String:
  match ok:
    case False{}:
      "rejected:type"
    case True{}:
      profile_subject_gate(cert_subject_certifier_decision(cert), cert, domain, paymail, identity_key)

def parse_peerpay_split(+t: SplitPair) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match t:
    case SplitPair{+key, +after}:
      parse_peerpay_key_len(U32.is_eq(U32.from_nat(List.length(&2, U32, key)), 66), key, after)

def profile_expectation_decision(+cert: ProfileCert, +expectation: ProfileExpectation) -> String:
  match expectation:
    case ProfileExpectation{+domain, +paymail, +identity_key}:
      profile_type_gate(cert_type_ok(cert), cert, domain, paymail, identity_key)

def parse_peerpay_scheme.go(+sc: SchemeCheck) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  match sc:
    case SchemeCheck{False{}, _}:
      Fail{Common.Invalid{"scheme"}}
    case SchemeCheck{True{}, rest}:
      parse_peerpay_split(cps_split_at(66n, rest))

def parse_peerpay_scheme(+cps: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  parse_peerpay_scheme.go(peerpay_scheme(cps))

def parse_peerpay_uri(+uri: String) -> Result<&2, &2, Common.Diagnostic, PeerPayUri>:
  parse_peerpay_scheme(string_cps(uri))

def peerpay_uri_decision(+uri: String) -> String:
  peerpay_uri_decision.go(parse_peerpay_uri(uri))

# ==============================================================================
# Real BRC-235 Profile Certificate & BRC-125 Payment Request ECDSA Verification
# (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def verify_paymail_profile_certificate.sig(v: CertsReal.SigValidity) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match v:
    case CertsReal.SigValid{}: Done{Unit{}}
    case CertsReal.SigInvalid{}: Fail{Common.Invalid{"BRC-235 profile certificate BRC-52 signature invalid"}}

def verify_paymail_profile_certificate.self(self_signed: Bool, +cert: CertsReal.Certificate) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match self_signed:
    case False{}: Fail{Common.Invalid{"BRC-235 profile certificate subject must equal certifier"}}
    case True{}: verify_paymail_profile_certificate.sig(CertsReal.verify_certificate_signature(cert))

def verify_paymail_profile_certificate(+cert: CertsReal.Certificate) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match cert:
    case CertsReal.Certificate{t, s, +sub, +cf, rtx, rv, f, sig}:
      verify_paymail_profile_certificate.self(
        Common.bytes_eq(sub, cf),
        CertsReal.Certificate{t, s, sub, cf, rtx, rv, f, sig})

def verify_signed_payment_request.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"payment request ECDSA signature invalid"}}

def verify_signed_payment_request.gate(ok: Bool, +uri_bytes: +List<U32>, +sig_der: +List<U32>, +identity_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid payment request byte domain or identity key"}}
    case True{}: verify_signed_payment_request.sig(Common.verify_der_ecdsa(Hash.sha256(uri_bytes), sig_der, identity_pub, False{}))

def verify_signed_payment_request(+uri_bytes: +List<U32>, +sig_der: +List<U32>, +identity_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Common.bytes_ok(uri_bytes) && Common.bytes_ok(sig_der) && Common.sec_compressed_ok(identity_pub)
  verify_signed_payment_request.gate(ok, uri_bytes, sig_der, identity_pub)
