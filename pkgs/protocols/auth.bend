import Base
import ./common.bend as Common
import ../primitives/validated.bend as Validated
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize
import ../primitives/hash.bend as Hash
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/brc42_contract.bend as Bkds
import ../crypto/der.bend as Der

# ==============================================================================
# Auth transcript contracts (bsv-plan-cat-auth)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/peer-to-peer/0103.md  BRC-103 (Mutual Authentication)
#   ReferenceRepos/BRCs/peer-to-peer/0104.md  BRC-104 (HTTP Transport for BRC-103)
#   ReferenceRepos/BRCs/peer-to-peer/0138.md  BRC-138 (Single-Use Signed Proofs)
#   ReferenceRepos/BRCs/peer-to-peer/0182.md  BRC-182 (Pairwise Authentication)
#   ReferenceRepos/ts-stack/packages/sdk/src/auth/ (reference only; not executed here)
#
# WHAT THIS MODULE IS:
#   The named, checked boundary for four authentication transcript forms:
#     1. BRC-103 mutual-authentication handshake records
#        (initialRequest / initialResponse, version, identityKey, nonces,
#        signature presence, the nonce echo rule)
#     2. BRC-138 single-use request proof records
#        (action, identityKey, expiresAt, nonce; canonical encoding;
#        freshness against a SUPPLIED now; single-use REPLAY against a
#        SUPPLIED consumed-nonce set)
#     3. BRC-104 HTTP transport signed-transcript records (request-id, method,
#        path rules, signed header selection/ordering, response status)
#     4. BRC-182 pairwise authentication rules (pairwise flag validity,
#        the admin-pairwise invoice text, the TOFU site-key binding shapes)
#
# WHAT THIS MODULE IS NOT:
#   * No signature creation or verification. Every operation the wallet
#     performs for BRC-100 is an explicit port with a typed UNAVAILABLE
#     result (see the port section). A proof is never "verified" here.
#   * No network, storage, clock, RNG or UI operation. expiresAt freshness is
#     checked against a SUPPLIED now; replay is checked against a SUPPLIED
#     set of consumed nonce bytes; nothing reads or advances a clock or a
#     store.
#   * No JSON parse or emit. JSON is the wire for BRC-103 messages; records
#     here are typed values. UTF-8 validation of string fields is the
#     bytes-level boundary this module checks.
#   * No authentication decision is produced by this module. The verdicts are
#     the validators' Result<&2, &2, AuthError, T> values themselves.
#
# THE SUPPLIED-STATE RULE:
#   Replay/time/cache handling is supplied state (the consumed-nonce set,
#   the current time, the supplied window and skew), never an unverified
#   Boolean flag. The signature check is a PORT, not a flag. Parsing signed
#   bytes never proves authentication.
#
# ENCODING RULES PRESERVED:
#   * BRC-103 identity keys are 33-byte compressed secp256k1 keys (shape
#     only); nonces are exactly 32 bytes; signatures are a 1..72-byte DER
#     presence check only.
#   * BRC-138 canonical encoding S = action "\n" identityKey "\n"
#     decimal(expiresAt) "\n" nonce, UTF-8 bytes; H || VarInt(len(P)) || P
#     when a request payload is bound. VarInt here is CompactSize (the
#     in-tree interpretation of "VarInt" everywhere else: BRC-52 framing,
#     BRC-74 BUMP, BRC-62 BEEF). No other integer codec is invented.
#   * expiresAt is carried as its canonical decimal ASCII digits (the base-10
#     string; 1..19 bytes, no leading zeros except "0" itself). The signed
#     bytes embed exactly those digits.
#   * BRC-104 header inclusion rules: `authorization` (client and server),
#     `content-type` (CLIENT ONLY), any header with prefix `x-bsv-` except
#     `x-bsv-auth-` (i.e. `x-bsv-auth-*` headers are excluded ALWAYS).
#     Header names are compared case-insensitively (lowercased) and the
#     included set is ordered lexicographically by lowercased name.
#   * BRC-182 invoice = `2-admin pairwise-<site key hex> <version>`; the
#     version is decimal, no leading zeros, >= 1.
#
# NOT MODELLED HERE (see planning/requirements/auth.md):
#   * The length-prefix codec for BRC-104 method/path/query/body and the
#     negative `-1` sentinel codec are UNSPECIFIED in the BRC-104 text
#     (AMBIGUITY A2 / GAP G6). This module therefore implements the signed
#     header selection/ordering and record validation only; it never emits
#     signing preimage bytes.
#   * JSON canonicalization/parsing; RFC 8785; W3C VC projection.
#   * The session state machine beyond the nonce-echo boundary (certificates,
#     general payloads, payment headers: out of this bead's coherent set).
#   * Deriving pairwise keys, certificate trust, transport security, nonce
#     generation, clock: ports or host concerns.
# ==============================================================================

type AuthError is Data:
  BadVersion{}
  BadMessageType{}
  BadIdentityKey{}
  BadNonce{}
  BadSignature{}
  BadEcho{}
  BadAction{}
  BadExpiresAt{}
  BadProof{}
  BadNonceBytes{}
  BadRequestId{}
  BadMethod{}
  BadPath{}
  BadQuery{}
  BadHeader{}
  BadStatus{}
  BadPairwise{}
  BadDomain{}
  NotFresh{}
  Replay{}
  MissingDependency{}

# ==============================================================================
# Shared small helpers (structural; no hidden decoding).
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def at(+xs: +List<U32>, +n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case +h <> t 1n+p:
      at(t, p)

def exactly_n(+n: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, bs), n)

def at_least(+n: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(n, List.length(&2, U32, bs))

def utf8_printable_byte(+b: U32) -> Bool:
  U32.is_lt(U32.sub(b, 32), 95)

def utf8_printable.go(+bs: +List<U32>, +acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      utf8_printable.go(t, acc && utf8_printable_byte(b))

def utf8_printable(+bs: +List<U32>) -> Bool:
  utf8_printable.go(bs, True{})

def ascii_lower.go(+b: U32, +upper: Bool) -> U32:
  match upper:
    case True{}:
      U32.add(b, 32)
    case False{}:
      b

def is_digit(+b: U32) -> Bool:
  U32.is_lt(U32.sub(b, 48), 10)

def is_lower_hex.digit(+b: U32, +digit: Bool) -> Bool:
  match digit:
    case True{}:
      True{}
    case False{}:
      U32.is_lt(U32.sub(b, 97), 6)

def is_lower_hex(+b: U32) -> Bool:
  is_lower_hex.digit(b, is_digit(b))

def is_upper_letter(+b: U32) -> Bool:
  U32.is_lt(U32.sub(b, 65), 26)

def ascii_lower(+b: U32) -> U32:
  ascii_lower.go(b, is_upper_letter(b))

def is_lower_letter(+b: U32) -> Bool:
  U32.is_lt(U32.sub(b, 97), 26)

def is_space(+b: U32) -> Bool:
  U32.is_eq(b, 32)

def is_action_byte.dig(+b: U32, +dig: Bool) -> Bool:
  match dig:
    case True{}:
      True{}
    case False{}:
      is_space(b)

def is_action_byte.low(+b: U32, +low: Bool) -> Bool:
  match low:
    case True{}:
      True{}
    case False{}:
      is_action_byte.dig(b, is_digit(b))

def is_action_byte.up(+b: U32, +up: Bool) -> Bool:
  match up:
    case True{}:
      True{}
    case False{}:
      is_action_byte.low(b, is_lower_letter(b))

def is_action_byte(+b: U32) -> Bool:
  is_action_byte.up(b, is_upper_letter(b))

def prefix_ok.pick(+p: U32, +eq2: Bool) -> Bool:
  match eq2:
    case True{}:
      True{}
    case False{}:
      U32.is_eq(p, 3)

def prefix_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case +p <> t:
      prefix_ok.pick(p, U32.is_eq(p, 2))
    case Nil{}:
      False{}

def identity_key_ok.chk(+bs: +List<U32>, +gate2: Bool) -> Bool:
  match gate2:
    case False{}:
      False{}
    case True{}:
      prefix_ok(bs)

def identity_key_ok(+bs: +List<U32>) -> Bool:
  identity_key_ok.chk(bs, exactly_n(33n, bs))

def nonce32_ok(+bs: +List<U32>) -> Bool:
  exactly_n(32n, bs)

def signature_presence_ok(+bs: +List<U32>) -> Bool:
  at_least(1n, bs) && Nat.is_le(List.length(&2, U32, bs), 72n)

def list_contains(+haystack: +List<+List<U32>>, +needle: +List<U32>, +found: Bool) -> Bool:
  match haystack:
    case Nil{}:
      found
    case +h <> t:
      list_contains(t, needle, found || bytes_eq(h, needle))

def every_action_byte(+bs: +List<U32>, +ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +b <> t:
      every_action_byte(t, ok && is_action_byte(b))

def every_lower_hex(+bs: +List<U32>, +ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +b <> t:
      every_lower_hex(t, ok && is_lower_hex(b))

def every_digit(+bs: +List<U32>, +ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +b <> t:
      every_digit(t, ok && is_digit(b))

# ==============================================================================
# 1. BRC-103 handshake boundary
# ==============================================================================

type AuthMessageType is Data:
  InitialRequestType{}
  InitialResponseType{}
  CertificateRequestType{}
  CertificateResponseType{}
  GeneralType{}

type InitialRequest is Data:
  InitialRequest{version: +List<U32>, identity_key: +List<U32>, initial_nonce: +List<U32>}

type InitialResponse is Data:
  InitialResponse{version: +List<U32>, identity_key: +List<U32>, initial_nonce: +List<U32>, your_nonce: +List<U32>, signature: +List<U32>}

type PendingSession is Data:
  PendingSession{peer_identity_key: +List<U32>, session_nonce: +List<U32>, peer_nonce: +List<U32>}

def initial_request.go(+version_okb: Bool, +key_ok: Bool, +nonce_ok: Bool, +version: +List<U32>, +identity_key: +List<U32>, +initial_nonce: +List<U32>) -> Result<&2, &2, AuthError, InitialRequest>:
  match version_okb:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match key_ok:
        case False{}:
          Fail{BadIdentityKey{}}
        case True{}:
          match nonce_ok:
            case False{}:
              Fail{BadNonce{}}
            case True{}:
              Done{InitialRequest{version, identity_key, initial_nonce}}

def initial_request(+version: +List<U32>, +identity_key: +List<U32>, +initial_nonce: +List<U32>) -> Result<&2, &2, AuthError, InitialRequest>:
  initial_request.go(utf8_printable(version) && at_least(1n, version) && Nat.is_le(List.length(&2, U32, version), 32n),
                     identity_key_ok(identity_key), nonce32_ok(initial_nonce), version, identity_key, initial_nonce)

def initial_response.go(+version_okb: Bool, +key_ok: Bool, +nonces_ok: Bool, +sig_ok: Bool, +version: +List<U32>, +identity_key: +List<U32>, +initial_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthError, InitialResponse>:
  match version_okb:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match key_ok:
        case False{}:
          Fail{BadIdentityKey{}}
        case True{}:
          match nonces_ok:
            case False{}:
              Fail{BadNonce{}}
            case True{}:
              match sig_ok:
                case False{}:
                  Fail{BadSignature{}}
                case True{}:
                  Done{InitialResponse{version, identity_key, initial_nonce, your_nonce, signature}}

def initial_response(+version: +List<U32>, +identity_key: +List<U32>, +initial_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthError, InitialResponse>:
  initial_response.go(utf8_printable(version) && at_least(1n, version) && Nat.is_le(List.length(&2, U32, version), 32n),
                      identity_key_ok(identity_key), nonce32_ok(initial_nonce) && nonce32_ok(your_nonce),
                      signature_presence_ok(signature), version, identity_key, initial_nonce, your_nonce, signature)

def pending_session(+req: InitialRequest) -> PendingSession:
  match req:
    case InitialRequest{+version, +identity_key, initial_nonce}:
      PendingSession{identity_key, initial_nonce, Nil{}}

def advance_session.chk(+identity_key: +List<U32>, +initial_nonce: +List<U32>, +session_nonce: +List<U32>, +echo_ok: Bool) -> Result<&2, &2, AuthError, PendingSession>:
  match echo_ok:
    case False{}:
      Fail{BadEcho{}}
    case True{}:
      Done{PendingSession{identity_key, session_nonce, initial_nonce}}

def advance_session(+pending: PendingSession, +resp: InitialResponse) -> Result<&2, &2, AuthError, PendingSession>:
  match pending:
    case PendingSession{+peer_identity_key, session_nonce, +peer_nonce}:
      match resp:
        case InitialResponse{+version, +identity_key, initial_nonce, your_nonce, +signature}:
          advance_session.chk(identity_key, initial_nonce, session_nonce, bytes_eq(your_nonce, session_nonce))

def message_type_go.chk(+bs: +List<U32>, +gate4: Bool, +gate5: Bool, +gate6: Bool, +gate7: Bool, +gate8: Bool) -> Maybe<&2, AuthMessageType>:
  match gate4:
    case True{}:
      Some{InitialRequestType{}}
    case False{}:
      match gate5:
        case True{}:
          Some{InitialResponseType{}}
        case False{}:
          match gate6:
            case True{}:
              Some{CertificateRequestType{}}
            case False{}:
              match gate7:
                case True{}:
                  Some{CertificateResponseType{}}
                case False{}:
                  match gate8:
                    case True{}:
                      Some{GeneralType{}}
                    case False{}:
                      None{}

def message_type_go(+bs: +List<U32>) -> Maybe<&2, AuthMessageType>:
  message_type_go.chk(bs, bytes_eq(bs, [105, 110, 105, 116, 105, 97, 108, 82, 101, 113, 117, 101, 115, 116]), bytes_eq(bs, [105, 110, 105, 116, 105, 97, 108, 82, 101, 115, 112, 111, 110, 115, 101]), bytes_eq(bs, [99, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101, 82, 101, 113, 117, 101, 115, 116]), bytes_eq(bs, [99, 101, 114, 116, 105, 102, 105, 99, 97, 116, 101, 82, 101, 115, 112, 111, 110, 115, 101]), bytes_eq(bs, [103, 101, 110, 101, 114, 97, 108]))

def message_type(+bs: +List<U32>) -> Maybe<&2, AuthMessageType>:
  message_type_go(bs)

# ==============================================================================
# 2. BRC-138 single-use signed request proof
# ==============================================================================

type ProofData is Data:
  ProofData{action: +List<U32>, identity_key: +List<U32>, expires_at: +List<U32>, nonce: +List<U32>}

def bytes_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      bytes_to_string_go(t, acc ++ SCon{Chr{b}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string_go(bs, SNil{})

def string_to_bytes_go(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, rest}:
      string_to_bytes_go(rest, List.append(&2, U32, acc, [c]))

def string_to_bytes(+s: String) -> +List<U32>:
  string_to_bytes_go(s, Nil{})

def nib.chk(+n: U32, +gate9: Bool) -> Char:
  match gate9:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib(+n: U32) -> Char:
  nib.chk(n, U32.is_lt(n, 10))

def hex_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      hex_string_go(t, acc ++ SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.mod(b, 16)), SNil{}}})

def hex_string(+bs: +List<U32>) -> String:
  hex_string_go(bs, SNil{})

def u32_shl4(+x: U32) -> U32:
  # x * 16 (wrapping; the byte-domain truncation is intended)
  +t = U32.add(x, x)
  +f = U32.add(t, t)
  +e = U32.add(f, f)
  U32.add(e, e)

def hex_digit_value.chk(+b: U32, +gate10: Bool, +gate11: Bool) -> Maybe<&2, U32>:
  match gate10:
    case True{}:
      Some{U32.sub(b, 48)}
    case False{}:
      match gate11:
        case True{}:
          Some{U32.add(U32.sub(b, 97), 10)}
        case False{}:
          None{}

def hex_digit_value(+b: U32) -> Maybe<&2, U32>:
  hex_digit_value.chk(b, is_digit(b), U32.is_lt(U32.sub(b, 97), 6))

def hex_unpack.pair.chk(+hi: U32, +lo: U32, +gate12: Maybe<&2, U32>, +gate13: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match gate12:
    case Some{h}:
      match gate13:
        case Some{l}:
          Some{U32.add(u32_shl4(h), l)}
        case None{}:
          None{}
    case None{}:
      None{}

def hex_unpack.pair(+hi: U32, +lo: U32) -> Maybe<&2, U32>:
  hex_unpack.pair.chk(hi, lo, hex_digit_value(hi), hex_digit_value(lo))

def hex_unpack.go(+rest: +List<U32>, +acc: +List<U32>, pair: Maybe<&2, U32>) -> Maybe<&2, +List<U32>>:
  match rest:
    case Nil{}:
      match pair:
        case None{}:
          None{}
        case Some{+p}:
          Some{List.append(&2, U32, acc, [p])}
    case +hi2 <> t2:
      match t2:
        case Nil{}:
          match pair:
            case None{}:
              None{}
            case Some{_}:
              None{}
        case +lo2 <> rest2:
          match pair:
            case None{}:
              None{}
            case Some{+p}:
              hex_unpack.go(rest2, List.append(&2, U32, acc, [p]), hex_unpack.pair(hi2, lo2))

def hex_unpack(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}:
      Some{Nil{}}
    case +hi <> t:
      match t:
        case Nil{}:
          None{}
        case +lo <> rest:
          hex_unpack.go(rest, Nil{}, hex_unpack.pair(hi, lo))

def identity_key_hex_ok.chk(+bs: +List<U32>, +gate15: Maybe<&2, +List<U32>>) -> Bool:
  match gate15:
    case None{}:
      False{}
    case Some{decoded}:
      exactly_n(33n, decoded) && identity_key_ok(decoded)

def identity_key_hex_ok(+bs: +List<U32>) -> Bool:
  identity_key_hex_ok.chk(bs, hex_unpack(bs))

def proof_action_ok(+action: +List<U32>) -> Bool:
  at_least(1n, action) && Nat.is_le(List.length(&2, U32, action), 64n) && every_action_byte(action, True{})

def proof_identity_key_ok(+bs: +List<U32>) -> Bool:
  exactly_n(66n, bs) && every_lower_hex(bs, True{}) && identity_key_hex_ok(bs)

def canonical_leading_digit(+digits: +List<U32>) -> Bool:
  match digits:
    case +first <> Nil{}:
      True{}
    case +first <> _ <> _:
      U32.is_gt(first, 48)
    case Nil{}:
      False{}

def expires_at_digits_ok(+digits: +List<U32>) -> Bool:
  every_digit(digits, at_least(1n, digits)) && Nat.is_le(List.length(&2, U32, digits), 19n) && canonical_leading_digit(digits)

def u64_from_nat_lo(+n: Nat) -> U64.U64:
  U64.U64{U32.from_nat(n), 0}

def u64_result_to_maybe(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{v}:
      Some{v}
    case Fail{_}:
      None{}

def u64_add_maybe(+a: Maybe<&2, U64.U64>, +b: U64.U64) -> Maybe<&2, U64.U64>:
  match a:
    case None{}:
      None{}
    case Some{x}:
      u64_result_to_maybe(U64.add(x, b))

def u64_sub_maybe(+a: Maybe<&2, U64.U64>, +b: U64.U64) -> Maybe<&2, U64.U64>:
  match a:
    case None{}:
      None{}
    case Some{x}:
      u64_result_to_maybe(U64.sub(x, b))

def u64_add_maybes(+a: Maybe<&2, U64.U64>, +b: Maybe<&2, U64.U64>) -> Maybe<&2, U64.U64>:
  match a:
    case None{}:
      None{}
    case Some{x}:
      match b:
        case None{}:
          None{}
        case Some{y}:
          u64_result_to_maybe(U64.add(x, y))

def u64_double_maybe(+m: Maybe<&2, U64.U64>) -> Maybe<&2, U64.U64>:
  match m:
    case None{}:
      None{}
    case Some{x}:
      u64_result_to_maybe(U64.add(x, x))

def u64_ten_mul_maybe(+m: Maybe<&2, U64.U64>) -> Maybe<&2, U64.U64>:
  +t = u64_double_maybe(m)
  +f = u64_double_maybe(t)
  +e = u64_double_maybe(f)
  u64_add_maybes(e, t)

def expires_at_parse.go(+fuel: Nat, +acc: Maybe<&2, U64.U64>, +digits: +List<U32>) -> Maybe<&2, U64.U64>:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match digits:
        case Nil{}:
          acc
        case +b <> t:
          expires_at_parse.go(p, u64_add_maybe(u64_ten_mul_maybe(acc), U64.U64{U32.sub(b, 48), 0}), t)

def expires_at_parse(+digits: +List<U32>) -> Maybe<&2, U64.U64>:
  expires_at_parse.go(List.length(&2, U32, digits), Some{U64.U64{0, 0}}, digits)

def u64_le.chk(+a: U64.U64, +b: U64.U64, +gate16: Cmp) -> Bool:
  match gate16:
    case LT{}:
      True{}
    case EQ{}:
      True{}
    case GT{}:
      False{}

def u64_le(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_le.chk(a, b, U64.cmp_u64(a, b))

def u64_lt.chk(+a: U64.U64, +b: U64.U64, +gate17: Cmp) -> Bool:
  match gate17:
    case LT{}:
      True{}
    case EQ{}:
      False{}
    case GT{}:
      False{}

def u64_lt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_lt.chk(a, b, U64.cmp_u64(a, b))

def proof_nonce_bytes_ok.chk(+bs: +List<U32>, +gate18: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match gate18:
    case Fail{_}:
      False{}
    case Done{decoded}:
      exactly_n(32n, decoded)

def proof_nonce_bytes_ok(+bs: +List<U32>) -> Bool:
  proof_nonce_bytes_ok.chk(bs, Common.b64_decode(bytes_to_string(bs)))

def proof_nonce_bytes.chk(+bs: +List<U32>, +gate19: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match gate19:
    case Fail{_}:
      None{}
    case Done{decoded}:
      Some{decoded}

def proof_nonce_bytes(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  proof_nonce_bytes.chk(bs, Common.b64_decode(bytes_to_string(bs)))

def u64_ten_parse_ok.chk(+digits: +List<U32>, +gate20: Maybe<&2, U64.U64>) -> Bool:
  match gate20:
    case None{}:
      False{}
    case Some{_}:
      True{}

def u64_ten_parse_ok(+digits: +List<U32>) -> Bool:
  u64_ten_parse_ok.chk(digits, expires_at_parse(digits))

def proof_data_ok.go(+action_ok: Bool, +key_ok: Bool, +expiry_ok: Bool, +nonce_ok: Bool, +action: +List<U32>, +identity_key: +List<U32>, +expires_at: +List<U32>, +nonce: +List<U32>) -> Result<&2, &2, AuthError, ProofData>:
  match action_ok:
    case False{}:
      Fail{BadAction{}}
    case True{}:
      match key_ok:
        case False{}:
          Fail{BadIdentityKey{}}
        case True{}:
          match expiry_ok:
            case False{}:
              Fail{BadExpiresAt{}}
            case True{}:
              match nonce_ok:
                case False{}:
                  Fail{BadNonceBytes{}}
                case True{}:
                  Done{ProofData{action, identity_key, expires_at, nonce}}

def proof_data_ok(+action: +List<U32>, +identity_key: +List<U32>, +expires_at: +List<U32>, +nonce: +List<U32>) -> Result<&2, &2, AuthError, ProofData>:
  proof_data_ok.go(proof_action_ok(action), proof_identity_key_ok(identity_key), expires_at_digits_ok(expires_at) && u64_ten_parse_ok(expires_at), proof_nonce_bytes_ok(nonce), action, identity_key, expires_at, nonce)

def proof_canonical_bytes(+data: ProofData, +has_payload: Bool, +payload: +List<U32>) -> +List<U32>:
  match data:
    case ProofData{action, identity_key, expires_at, nonce}:
      match has_payload:
        case False{}:
          +line1 = List.append(&2, U32, action, [10])
          +line2 = List.append(&2, U32, identity_key, [10])
          +line3 = List.append(&2, U32, expires_at, [10])
          List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, line1, line2), line3), nonce)
        case True{}:
          +line1 = List.append(&2, U32, action, [10])
          +line2 = List.append(&2, U32, identity_key, [10])
          +line3 = List.append(&2, U32, expires_at, [10])
          +head = List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, line1, line2), line3), nonce)
          +payload_len = u64_from_nat_lo(List.length(&2, U32, payload))
          List.append(&2, U32, List.append(&2, U32, head, CompactSize.encode(payload_len)), payload)

def proof_fresh.check_le(+span: U64.U64, +limit: U64.U64, +le_ok: Bool) -> Result<&2, &2, AuthError, Unit>:
  match le_ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{NotFresh{}}

def proof_fresh.check_limit(+span: U64.U64, +window: U64.U64, +skew: U64.U64, +limit_m: Maybe<&2, U64.U64>) -> Result<&2, &2, AuthError, Unit>:
  match limit_m:
    case None{}:
      Fail{BadExpiresAt{}}
    case Some{limit}:
      proof_fresh.check_le(span, limit, u64_le(span, limit))

def proof_fresh.check_span(+now: U64.U64, +window: U64.U64, +skew: U64.U64, +expiry: U64.U64, +span_m: Maybe<&2, U64.U64>, +lt_ok: Bool) -> Result<&2, &2, AuthError, Unit>:
  match span_m:
    case None{}:
      Fail{BadExpiresAt{}}
    case Some{span}:
      match lt_ok:
        case False{}:
          Fail{NotFresh{}}
        case True{}:
          proof_fresh.check_limit(span, window, skew, u64_add_maybe(Some{window}, skew))

def proof_fresh.go(+m: Maybe<&2, U64.U64>, +now: U64.U64, +window: U64.U64, +skew: U64.U64) -> Result<&2, &2, AuthError, Unit>:
  match m:
    case None{}:
      Fail{BadExpiresAt{}}
    case Some{expiry}:
      proof_fresh.check_span(now, window, skew, expiry, u64_sub_maybe(Some{expiry}, now), u64_lt(now, expiry))

def proof_fresh(+now: U64.U64, +window: U64.U64, +skew: U64.U64, +data: ProofData) -> Result<&2, &2, AuthError, Unit>:
  match data:
    case ProofData{+action, +identity_key, expires_at, +nonce}:
      proof_fresh.go(expires_at_parse(expires_at), now, window, skew)

def proof_single_use.chk(+nonce_bytes: +List<U32>, +seen_nonces: +List<+List<U32>>, +gate25: Bool) -> Result<&2, &2, AuthError, Unit>:
  match gate25:
    case True{}:
      Fail{Replay{}}
    case False{}:
      Done{Unit{}}

def proof_single_use(+nonce_bytes: +List<U32>, +seen_nonces: +List<+List<U32>>) -> Result<&2, &2, AuthError, Unit>:
  proof_single_use.chk(nonce_bytes, seen_nonces, list_contains(seen_nonces, nonce_bytes, False{}))

def proof_action_matches(+expected_action: +List<U32>, +data: ProofData) -> Bool:
  match data:
    case ProofData{action, +identity_key, +expires_at, +nonce}:
      bytes_eq(action, expected_action)

# ==============================================================================
# 3. BRC-104 HTTP transport signed-transcript boundary
# ==============================================================================

type AuthHeader is Data:
  AuthHeader{name: +List<U32>, value: +List<U32>}

type HttpRequestAuth is Data:
  HttpRequestAuth{request_id: +List<U32>, method: +List<U32>, path: +List<U32>, query: Maybe<&2, +List<U32>>, headers: +List<AuthHeader>, body: Maybe<&2, +List<U32>>}

type HttpResponseAuth is Data:
  HttpResponseAuth{request_id: +List<U32>, status: U32, headers: +List<AuthHeader>, body: Maybe<&2, +List<U32>>}

def every_printable_nonspace(+bs: +List<U32>, +ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +b <> t:
      every_printable_nonspace(t, ok && (U32.is_le(33, b) && U32.is_le(b, 126)))

def http_request_id_ok(+bs: +List<U32>) -> Bool:
  exactly_n(32n, bs)

def http_method_ok(+bs: +List<U32>) -> Bool:
  every_printable_nonspace(bs, at_least(1n, bs) && Nat.is_le(List.length(&2, U32, bs), 32n))

def http_path_ok(+bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), 2048n)

def http_query_ok(+bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), 2048n)

def http_signing_path(+path: +List<U32>) -> +List<U32>:
  # BRC-104 §6.7.1: an empty path is signed as "/".
  match path:
    case Nil{}:
      [47]
    case _:
      path

def http_status_ok(+s: U32) -> Bool:
  U32.is_le(100, s) && U32.is_le(s, 999)

def auth_header_name_ok(+bs: +List<U32>) -> Bool:
  every_printable_nonspace(bs, at_least(1n, bs) && Nat.is_le(List.length(&2, U32, bs), 64n))

def auth_header_value_ok(+bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), 4096n)

def auth_header_ok(+h: AuthHeader) -> Bool:
  match h:
    case AuthHeader{name, value}:
      auth_header_name_ok(name) && auth_header_value_ok(value)

def lowercase_bytes(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +b <> t:
      Con{ascii_lower(b), lowercase_bytes(t)}

def starts_with_go(+bs: +List<U32>, +prefix: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      match prefix:
        case Nil{}:
          True{}
        case +p <> pt:
          False{}
    case +b <> t:
      match prefix:
        case Nil{}:
          True{}
        case +p <> pt:
          U32.is_eq(b, p) && starts_with_go(t, pt)

def starts_with(+bs: +List<U32>, +prefix: +List<U32>) -> Bool:
  starts_with_go(bs, prefix)

def is_authorization_lower(+lower_name: +List<U32>) -> Bool:
  bytes_eq(lower_name, [97, 117, 116, 104, 111, 114, 105, 122, 97, 116, 105, 111, 110])

def is_content_type_lower(+lower_name: +List<U32>) -> Bool:
  bytes_eq(lower_name, [99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101])

def has_x_bsv_prefix(+lower_name: +List<U32>) -> Bool:
  starts_with(lower_name, [120, 45, 98, 115, 118, 45])

def has_x_bsv_auth_prefix(+lower_name: +List<U32>) -> Bool:
  starts_with(lower_name, [120, 45, 98, 115, 118, 45, 97, 117, 116, 104, 45])

def header_included_lower(+lower_name: +List<U32>, +serving: Bool) -> Bool:
  # BRC-104 §6.2/§6.3: authorization (client and server); content-type
  # (CLIENT ONLY -- servers sign neither content-type nor the
  # x-bsv-auth-* family); any x-bsv- header otherwise.
  (is_authorization_lower(lower_name)
   || (is_content_type_lower(lower_name) && notb(serving))
   || (has_x_bsv_prefix(lower_name) && notb(has_x_bsv_auth_prefix(lower_name))))

def bytes_le.go(+a: +List<U32>, +b: +List<U32>, +decided: Bool, +acc: Bool, cmp: Cmp) -> Bool:
  match a:
    case Nil{}:
      acc
    case +x <> xt:
      match b:
        case Nil{}:
          match decided:
            case True{}:
              acc
            case False{}:
              False{}
        case +y <> yt:
          match decided:
            case True{}:
              match cmp:
                case LT{}:
                  bytes_le.go(xt, yt, True{}, acc, U32.cmp(x, y))
                case EQ{}:
                  bytes_le.go(xt, yt, True{}, acc, U32.cmp(x, y))
                case GT{}:
                  bytes_le.go(xt, yt, True{}, acc, U32.cmp(x, y))
            case False{}:
              match cmp:
                case LT{}:
                  bytes_le.go(xt, yt, True{}, True{}, U32.cmp(x, y))
                case EQ{}:
                  bytes_le.go(xt, yt, False{}, acc, U32.cmp(x, y))
                case GT{}:
                  bytes_le.go(xt, yt, True{}, False{}, U32.cmp(x, y))

def bytes_le(+a: +List<U32>, +b: +List<U32>) -> Bool:
  # lexicographic "a <= b" on byte lists
  match a:
    case Nil{}:
      True{}
    case +x <> xt:
      match b:
        case Nil{}:
          False{}
        case +y <> yt:
          bytes_le.go(xt, yt, False{}, True{}, U32.cmp(x, y))

def insert_sorted_go(+rest: +List<AuthHeader>, +hname: +List<U32>, +hvalue: +List<U32>, +xname: +List<U32>, +xvalue: +List<U32>, +h_le: Bool) -> +List<AuthHeader>:
  match rest:
    case Nil{}:
      match h_le:
        case True{}:
          Con{AuthHeader{hname, hvalue}, Con{AuthHeader{xname, xvalue}, Nil{}}}
        case False{}:
          Con{AuthHeader{xname, xvalue}, Con{AuthHeader{hname, hvalue}, Nil{}}}
    case +nhead <> nrest:
      match nhead:
        case AuthHeader{nname, nvalue}:
          match h_le:
            case True{}:
              Con{AuthHeader{hname, hvalue}, Con{AuthHeader{xname, xvalue}, Con{AuthHeader{nname, nvalue}, nrest}}}
            case False{}:
              Con{AuthHeader{xname, xvalue}, insert_sorted_go(nrest, hname, hvalue, nname, nvalue, bytes_le(lowercase_bytes(hname), lowercase_bytes(nname)))}

def insert_header_sorted(+h: AuthHeader, +acc: +List<AuthHeader>) -> +List<AuthHeader>:
  match h:
    case AuthHeader{hname, hvalue}:
      match acc:
        case Nil{}:
          Con{AuthHeader{hname, hvalue}, Nil{}}
        case +x <> rest:
          match x:
            case AuthHeader{xname, xvalue}:
              insert_sorted_go(rest, hname, hvalue, xname, xvalue, bytes_le(lowercase_bytes(hname), lowercase_bytes(xname)))

def insert_all_go(+xs: +List<AuthHeader>, +acc: +List<AuthHeader>) -> +List<AuthHeader>:  match xs:
    case Nil{}:
      acc
    case +h <> t:
      insert_all_go(t, insert_header_sorted(h, acc))

def sort_headers(+xs: +List<AuthHeader>) -> +List<AuthHeader>:
  # canonically order the signed subset: lexicographic by lowercased name
  insert_all_go(xs, Nil{})

def inc_cons(+include: Bool, +h: AuthHeader, +acc: +List<AuthHeader>) -> +List<AuthHeader>:
  match include:
    case True{}:
      Con{h, acc}
    case False{}:
      acc

def included_headers_collect(+headers: +List<AuthHeader>, +serving: Bool, +acc: +List<AuthHeader>) -> +List<AuthHeader>:
  match headers:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case AuthHeader{hname, hvalue}:
          included_headers_collect(t, serving, inc_cons(header_included_lower(lowercase_bytes(hname), serving), AuthHeader{hname, hvalue}, acc))

def http_included_headers(+headers: +List<AuthHeader>, +serving: Bool) -> +List<AuthHeader>:
  # The signed subset, ordered canonically. Never the full header set.
  insert_all_go(included_headers_collect(headers, serving, Nil{}), Nil{})
def header_dupes.go(+headers: +List<AuthHeader>, +seen_lowered: +List<+List<U32>>, +ok: Bool) -> Bool:
  match headers:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case AuthHeader{hname, +value}:
          +lower_name = lowercase_bytes(hname)
          header_dupes.go(t, Con{lower_name, seen_lowered}, ok && notb(list_contains(seen_lowered, lower_name, False{})))

def headers_no_dupes(+headers: +List<AuthHeader>) -> Bool:
  header_dupes.go(headers, Nil{}, True{})

def headers_all_ok(+headers: +List<AuthHeader>) -> Bool:
  match headers:
    case Nil{}:
      True{}
    case +h <> t:
      auth_header_ok(h) && headers_all_ok(t)

def http_request_ok.chk(+request_id: +List<U32>, +method: +List<U32>, +path: +List<U32>, +query: Maybe<&2, +List<U32>>, +headers: +List<AuthHeader>, +body: Maybe<&2, +List<U32>>, +gate29: Bool, +gate30: Bool, +gate31: Bool, +gate32: Bool, +gate33: Bool) -> Result<&2, &2, AuthError, HttpRequestAuth>:
  match gate29:
    case False{}:
      Fail{BadRequestId{}}
    case True{}:
      match gate30:
        case False{}:
          Fail{BadMethod{}}
        case True{}:
          match gate31:
            case False{}:
              Fail{BadPath{}}
            case True{}:
              match gate32:
                case False{}:
                  Fail{BadHeader{}}
                case True{}:
                  match gate33:
                    case False{}:
                      Fail{BadHeader{}}
                    case True{}:
                      Done{HttpRequestAuth{request_id, method, path, query, headers, body}}

def http_request_ok(+request_id: +List<U32>, +method: +List<U32>, +path: +List<U32>, +query: Maybe<&2, +List<U32>>, +headers: +List<AuthHeader>, +body: Maybe<&2, +List<U32>>) -> Result<&2, &2, AuthError, HttpRequestAuth>:
  http_request_ok.chk(request_id, method, path, query, headers, body, http_request_id_ok(request_id), http_method_ok(method), http_path_ok(path), headers_no_dupes(headers), headers_all_ok(headers))

def http_response_ok.chk(+request_id: +List<U32>, +status: U32, +headers: +List<AuthHeader>, +body: Maybe<&2, +List<U32>>, +gate34: Bool, +gate35: Bool, +gate36: Bool, +gate37: Bool) -> Result<&2, &2, AuthError, HttpResponseAuth>:
  match gate34:
    case False{}:
      Fail{BadRequestId{}}
    case True{}:
      match gate35:
        case False{}:
          Fail{BadStatus{}}
        case True{}:
          match gate36:
            case False{}:
              Fail{BadHeader{}}
            case True{}:
              match gate37:
                case False{}:
                  Fail{BadHeader{}}
                case True{}:
                  Done{HttpResponseAuth{request_id, status, headers, body}}

# ==============================================================================
# 4. BRC-182 pairwise authentication boundary
# ==============================================================================

type PairwiseFlags is Data:
  PairwiseFlags{pairwise: Bool, identity_key: Bool, privileged: Bool}

type PairwiseBinding is Data:
  PairwiseBinding{domain: +List<U32>, site_key: +List<U32>}

def http_response_ok(+request_id: +List<U32>, +status: U32, +headers: +List<AuthHeader>, +body: Maybe<&2, +List<U32>>) -> Result<&2, &2, AuthError, HttpResponseAuth>:
  http_response_ok.chk(request_id, status, headers, body, http_request_id_ok(request_id), http_status_ok(status), headers_no_dupes(headers), headers_all_ok(headers))

def pairwise_flags_ok(+flags: PairwiseFlags) -> Result<&2, &2, AuthError, Unit>:
  match flags:
    case PairwiseFlags{pairwise, identity_key, privileged}:
      match pairwise:
        case True{}:
          match identity_key:
            case True{}:
              Fail{BadPairwise{}}
            case False{}:
              match privileged:
                case True{}:
                  Fail{BadPairwise{}}
                case False{}:
                  Done{Unit{}}
        case False{}:
          Done{Unit{}}

def canonical_version_digit(+digits: +List<U32>) -> Bool:
  match digits:
    case +first <> Nil{}:
      U32.is_gt(first, 48)
    case +first <> _ <> _:
      U32.is_gt(first, 48)
    case Nil{}:
      False{}

def pairwise_version_ok(+digits: +List<U32>) -> Bool:
  every_digit(digits, at_least(1n, digits) && Nat.is_le(List.length(&2, U32, digits), 10n)) && canonical_version_digit(digits)

def pairwise_site_key_ok(+bs: +List<U32>) -> Bool:
  identity_key_ok(bs)

def prefix_admin_pairwise() -> +List<U32>:
  [50, 45, 97, 100, 109, 105, 110, 32, 112, 97, 105, 114, 119, 105, 115, 101, 45]

def pairwise_invoice.chk(+site_key: +List<U32>, +version_digits: +List<U32>, +gate38: Bool, +gate39: Bool) -> Maybe<&2, +List<U32>>:
  # BRC-182 §1: invoice = "2-admin pairwise-<site key hex> <version>".
  match gate38:
    case False{}:
      None{}
    case True{}:
      match gate39:
        case False{}:
          None{}
        case True{}:
          +hex_id = string_to_bytes(hex_string(site_key))
          +with_space = List.append(&2, U32, prefix_admin_pairwise(), hex_id)
          +with_version = List.append(&2, U32, with_space, [32])
          +invoice = List.append(&2, U32, with_version, version_digits)
          Some{invoice}

def pairwise_invoice(+site_key: +List<U32>, +version_digits: +List<U32>) -> Maybe<&2, +List<U32>>:
  pairwise_invoice.chk(site_key, version_digits, pairwise_site_key_ok(site_key), pairwise_version_ok(version_digits))

def domain_ok(+bs: +List<U32>) -> Bool:
  # The calling domain the wallet attributes the request to (BRC-182 §Terminology,
  # "Calling domain"). Printable visible ASCII, 1..253 bytes, no space. The BRC
  # does not define a domain grammar; this is the conservative shape check only.
  every_printable_nonspace(bs, at_least(1n, bs) && Nat.is_le(List.length(&2, U32, bs), 253n))

def pairwise_binding_ok.chk(+domain: +List<U32>, +site_key: +List<U32>, +gate40: Bool, +gate41: Bool) -> Result<&2, &2, AuthError, PairwiseBinding>:
  match gate40:
    case False{}:
      Fail{BadDomain{}}
    case True{}:
      match gate41:
        case False{}:
          Fail{BadIdentityKey{}}
        case True{}:
          Done{PairwiseBinding{domain, site_key}}

def pairwise_binding_ok(+domain: +List<U32>, +site_key: +List<U32>) -> Result<&2, &2, AuthError, PairwiseBinding>:
  pairwise_binding_ok.chk(domain, site_key, domain_ok(domain), pairwise_site_key_ok(site_key))

# ==============================================================================
# 5. Explicit ports with typed unavailable results
# ==============================================================================

type AuthPortAvailability is Data:
  Available{}
  Unavailable{}

def proof_signing_availability() -> AuthPortAvailability:
  Unavailable{}

def proof_signature_verification_availability() -> AuthPortAvailability:
  Available{}

def single_use_store_availability() -> AuthPortAvailability:
  Unavailable{}

def http_transport_availability() -> AuthPortAvailability:
  Unavailable{}

def http_signature_verification_availability() -> AuthPortAvailability:
  Unavailable{}

def pairwise_derivation_availability() -> AuthPortAvailability:
  Available{}

def needed_crypto_result() -> Result<&2, &2, AuthError, Unit>:
  Fail{MissingDependency{}}

def transcript_signature_unavailable() -> Result<&2, &2, AuthError, Unit>:
  Fail{MissingDependency{}}

# ==============================================================================
# 6. Verified BRC-138 proofs, BRC-182 pairwise derivation & BRC-103 signatures
# ==============================================================================

type VerifiedProof is Data:
  VerifiedProof{
    authenticated_identity_key: +List<U32>,
    action: +List<U32>,
    nonce_bytes: +List<U32>,
    next_seen_nonces: +List<+List<U32>>
  }

type PairwiseKey is Data:
  PairwiseKey{
    private_key: +List<U32>,
    public_key: +List<U32>,
    invoice: +List<U32>
  }

def verify_identity_key_on_curve.curve(res: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +sec: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  match res:
    case Done{_}:
      Done{sec}
    case Fail{_}:
      Fail{BadIdentityKey{}}

def verify_identity_key_on_curve.shape(ok: Bool, +sec: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      verify_identity_key_on_curve.curve(Sec.decode_sec_pubkey(sec), sec)

def verify_identity_key_on_curve(+sec: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  verify_identity_key_on_curve.shape(Validated.bytes_ok(sec) && identity_key_ok(sec), sec)

def decode_verified_hex_key.maybe(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, AuthError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadIdentityKey{}}
    case Some{bs}:
      verify_identity_key_on_curve(bs)

def decode_verified_hex_key.shape(ok: Bool, +hex_bs: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      decode_verified_hex_key.maybe(hex_unpack(hex_bs))

def decode_verified_hex_key(+hex_bs: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  decode_verified_hex_key.shape(proof_identity_key_ok(hex_bs), hex_bs)

def priv_pub.res(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, AuthError, +List<U32>>:
  match r:
    case Done{sec}:
      Done{sec}
    case Fail{_}:
      Fail{BadIdentityKey{}}

def priv_pub.bytes(ok: Bool, +priv: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadIdentityKey{}}
    case True{}:
      priv_pub.res(Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(priv)))

def priv_pub(+priv: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  priv_pub.bytes(Validated.bytes_ok(priv), priv)

def brc43_level2_invoice.go(p: Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, k: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, AuthError, Brc43Contract.Invoice43>:
  match p k:
    case Done{pn} Done{ki}:
      Done{Brc43Contract.Invoice43{Brc43Contract.Level2{}, pn, ki}}
    case _ _:
      Fail{BadProof{}}

def brc43_level2_invoice(+protocol_name: String, +key_id: String) -> Result<&2, &2, AuthError, Brc43Contract.Invoice43>:
  brc43_level2_invoice.go(Brc43Contract.make_protocol_name(protocol_name), Brc43Contract.make_key_id(key_id))

def sign_brc43.der(r: Result<&2, &2, Der.DerError, +List<U32>>) -> Result<&2, &2, AuthError, +List<U32>>:
  match r:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      Fail{BadSignature{}}

def sign_brc43.scalars2(+r: Scalar.Scalar256, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, AuthError, +List<U32>>:
  match sm:
    case None{}:
      Fail{BadSignature{}}
    case Some{+s}:
      sign_brc43.der(Der.der_encode(Der.DerSig{r, s}))

def sign_brc43.scalars(rm: Maybe<&1, Scalar.Scalar256>, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, AuthError, +List<U32>>:
  match rm:
    case None{}:
      Fail{BadSignature{}}
    case Some{+r}:
      sign_brc43.scalars2(r, sm)

def sign_brc43.sig(r: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>) -> Result<&2, &2, AuthError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadSignature{}}
    case Done{Ecl.EcdsaSignature{rb, sb}}:
      sign_brc43.scalars(Scalar.secret_from_bytes(rb), Scalar.secret_from_bytes(sb))

def sign_brc43.child(master: +List<U32>, r: Result<&2, &2, Common.Diagnostic, Brc43Contract.DerivationResult>, +digest: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  match r:
    case Done{Brc43Contract.ChildPrivate{child_priv}}:
      sign_brc43.sig(Bkds.sign.child(master, digest, child_priv))
    case _:
      Fail{BadSignature{}}

def verify_brc43.ecdsa(r: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Result<&2, &2, AuthError, Unit>:
  match r:
    case Done{True{}}:
      Done{Unit{}}
    case _:
      Fail{BadSignature{}}

def verify_brc43.pub(pub_res: Result<&2, &2, Common.Diagnostic, +List<U32>>, +digest: +List<U32>, der: Der.DerSignature) -> Result<&2, &2, AuthError, Unit>:
  match pub_res der:
    case Done{child_pub} Der.DerSig{r, s}:
      verify_brc43.ecdsa(Ecl.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), child_pub, False{}))
    case _ _:
      Fail{BadSignature{}}

def verify_brc43.der(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +verifier_priv: +List<U32>, +signer_pub: +List<U32>, +invoice: Brc43Contract.Invoice43, +digest: +List<U32>) -> Result<&2, &2, AuthError, Unit>:
  match parsed:
    case Fail{_}:
      Fail{BadSignature{}}
    case Done{der}:
      verify_brc43.pub(Brc43Contract.derive_public_key_with_target(verifier_priv, invoice, Brc43Contract.Explicit{signer_pub}, False{}), digest, der)

def require_auth_bool(ok: Bool, +err: AuthError) -> Result<&2, &2, AuthError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{err}

def require_nonce_decoded(m: Maybe<&2, +List<U32>>) -> Result<&2, &2, AuthError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadNonceBytes{}}
    case Some{bs}:
      Done{bs}

# BRC-138 client proof creation (explicit caller-supplied key)
def sign_brc138_proof.data(+client_priv: +List<U32>, +verifier_pub: +List<U32>, +protocol_name: String, +data: ProofData, has_payload: Bool, +payload: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  match data:
    case ProofData{action, identity_key, expires_at, nonce}:
      do Result<&2, &2, AuthError, +List<U32>>:
        _ : ProofData <- proof_data_ok(action, identity_key, expires_at, nonce)
        client_pub : +List<U32> <- priv_pub(client_priv)
        claimed_pub : +List<U32> <- decode_verified_hex_key(identity_key)
        _ : Unit <- require_auth_bool(bytes_eq(client_pub, claimed_pub), BadIdentityKey{})
        v_pub : +List<U32> <- verify_identity_key_on_curve(verifier_pub)
        _ : Unit <- require_auth_bool(Validated.bytes_ok(payload), BadProof{})
        invoice : Brc43Contract.Invoice43 <- brc43_level2_invoice(protocol_name, bytes_to_string(nonce))
        sig : +List<U32> <- sign_brc43.child(client_priv, Brc43Contract.derive_child(client_priv, invoice, Brc43Contract.Explicit{v_pub}, Brc43Contract.Private{}), Hash.sha256(proof_canonical_bytes(data, has_payload, payload)))
        return sig

def sign_brc138_proof(+client_priv: +List<U32>, +verifier_pub: +List<U32>, +protocol_name: String, +data: ProofData, has_payload: Bool, +payload: +List<U32>) -> Result<&2, &2, AuthError, +List<U32>>:
  sign_brc138_proof.data(client_priv, verifier_pub, protocol_name, data, has_payload, payload)

# BRC-138 §Verifying a proof: 1.Shape -> 2.Action -> 3.Freshness -> 4.Signature -> 5.Single-use
def verify_brc138_proof(+verifier_priv: +List<U32>, +protocol_name: String, +expected_action: +List<U32>, +now: U64.U64, +window: U64.U64, +skew: U64.U64, +seen_nonces: +List<+List<U32>>, +data: ProofData, has_payload: Bool, +payload: +List<U32>, +signature_der: +List<U32>) -> Result<&2, &2, AuthError, VerifiedProof>:
  match data:
    case ProofData{action, identity_key, expires_at, nonce}:
      do Result<&2, &2, AuthError, VerifiedProof>:
        # 1. Shape & byte domains
        +checked : ProofData <- proof_data_ok(action, identity_key, expires_at, nonce)
        _ : +List<U32> <- priv_pub(verifier_priv)
        +client_pub : +List<U32> <- decode_verified_hex_key(identity_key)
        _ : Unit <- require_auth_bool(Validated.bytes_ok(payload), BadProof{})
        _ : Unit <- require_auth_bool(Validated.bytes_ok(signature_der), BadSignature{})
        +nonce_bs : +List<U32> <- require_nonce_decoded(proof_nonce_bytes(nonce))
        # 2. Action
        _ : Unit <- require_auth_bool(proof_action_matches(expected_action, checked), BadAction{})
        # 3. Freshness
        _ : Unit <- proof_fresh(now, window, skew, checked)
        # 4. Signature (runs BEFORE single-use so invalid proofs cannot pollute the store)
        invoice : Brc43Contract.Invoice43 <- brc43_level2_invoice(protocol_name, bytes_to_string(nonce))
        _ : Unit <- verify_brc43.der(Der.der_parse(signature_der), verifier_priv, client_pub, invoice, Hash.sha256(proof_canonical_bytes(checked, has_payload, payload)))
        # 5. Single-use replay check
        _ : Unit <- proof_single_use(nonce_bs, seen_nonces)
        return VerifiedProof{client_pub, action, nonce_bs, Con{nonce_bs, seen_nonces}}

# BRC-182 §1 Pairwise key derivation (counterparty = self, invoice = "2-admin pairwise-<site_key> <version>")
def derive_pairwise_key.child(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>, +inv: +List<U32>) -> Result<&2, &2, AuthError, PairwiseKey>:
  match r:
    case Fail{_}:
      Fail{BadPairwise{}}
    case Done{+pw_priv}:
      do Result<&2, &2, AuthError, PairwiseKey>:
        pw_pub : +List<U32> <- priv_pub(pw_priv)
        return PairwiseKey{pw_priv, pw_pub, inv}

def derive_pairwise_key.inv(m: Maybe<&2, +List<U32>>, +master_priv: +List<U32>, +master_pub: +List<U32>) -> Result<&2, &2, AuthError, PairwiseKey>:
  match m:
    case None{}:
      Fail{BadPairwise{}}
    case Some{+inv}:
      derive_pairwise_key.child(Brc42Limb.brc42_child_private(master_priv, master_pub, inv), inv)

def derive_pairwise_key(+master_priv: +List<U32>, +site_key: +List<U32>, +version_digits: +List<U32>) -> Result<&2, &2, AuthError, PairwiseKey>:
  do Result<&2, &2, AuthError, PairwiseKey>:
    master_pub : +List<U32> <- priv_pub(master_priv)
    s_pub : +List<U32> <- verify_identity_key_on_curve(site_key)
    pk : PairwiseKey <- derive_pairwise_key.inv(pairwise_invoice(s_pub, version_digits), master_priv, master_pub)
    return pk

# BRC-182 §5 Pairwise payment key derivation (BRC-29 protocol [2, "3241645161d8"])
def str_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, t}:
      Con{c, str_bytes(t)}

def brc29_payment_invoice(+prefix: String, +suffix: String) -> +List<U32>:
  str_bytes("2-3241645161d8-" ++ prefix ++ " " ++ suffix)

def brc42_pub_res(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, AuthError, +List<U32>>:
  match r:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      Fail{BadPairwise{}}

def derive_pairwise_payment_public_key(+sender_priv: +List<U32>, +recipient_pub: +List<U32>, +prefix: String, +suffix: String) -> Result<&2, &2, AuthError, +List<U32>>:
  do Result<&2, &2, AuthError, +List<U32>>:
    _ : +List<U32> <- priv_pub(sender_priv)
    r_pub : +List<U32> <- verify_identity_key_on_curve(recipient_pub)
    out : +List<U32> <- brc42_pub_res(Brc42Limb.brc42_child_public(sender_priv, r_pub, brc29_payment_invoice(prefix, suffix)))
    return out

def derive_pairwise_payment_private_key.step(pw: PairwiseKey, +sender_pub: +List<U32>, +prefix: String, +suffix: String) -> Result<&2, &2, AuthError, +List<U32>>:
  match pw:
    case PairwiseKey{pw_priv, _, _}:
      brc42_pub_res(Brc42Limb.brc42_child_private(pw_priv, sender_pub, brc29_payment_invoice(prefix, suffix)))

def derive_pairwise_payment_private_key(+master_priv: +List<U32>, +site_key: +List<U32>, +version_digits: +List<U32>, +sender_pub: +List<U32>, +prefix: String, +suffix: String) -> Result<&2, &2, AuthError, +List<U32>>:
  do Result<&2, &2, AuthError, +List<U32>>:
    pw : PairwiseKey <- derive_pairwise_key(master_priv, site_key, version_digits)
    s_pub : +List<U32> <- verify_identity_key_on_curve(sender_pub)
    out : +List<U32> <- derive_pairwise_payment_private_key.step(pw, s_pub, prefix, suffix)
    return out

# BRC-103 §6.1 initialResponse real signature verification ([2, "auth message signature"])
def verify_initial_response_signature(+local_priv: +List<U32>, +peer_pub: +List<U32>, +local_nonce: +List<U32>, +peer_nonce: +List<U32>, +signature_der: +List<U32>) -> Result<&2, &2, AuthError, Unit>:
  do Result<&2, &2, AuthError, Unit>:
    _ : +List<U32> <- priv_pub(local_priv)
    p_pub : +List<U32> <- verify_identity_key_on_curve(peer_pub)
    _ : Unit <- require_auth_bool(Validated.bytes_ok(local_nonce) && nonce32_ok(local_nonce), BadNonce{})
    _ : Unit <- require_auth_bool(Validated.bytes_ok(peer_nonce) && nonce32_ok(peer_nonce), BadNonce{})
    _ : Unit <- require_auth_bool(Validated.bytes_ok(signature_der), BadSignature{})
    +key_id : String <- Done{Common.b64_encode(local_nonce) ++ " " ++ Common.b64_encode(peer_nonce)}
    invoice : Brc43Contract.Invoice43 <- brc43_level2_invoice("auth message signature", key_id)
    +preimage : +List<U32> <- Done{List.append(&2, U32, local_nonce, peer_nonce)}
    _ : Unit <- verify_brc43.der(Der.der_parse(signature_der), local_priv, p_pub, invoice, Hash.sha256(preimage))
    return Unit{}
