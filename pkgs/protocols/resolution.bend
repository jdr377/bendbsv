import Base
import ./auth.bend as Auth
import ./bsv21_validate.bend as Bsv21
import ./common.bend as Common
import ../crypto/brc43_contract.bend as Brc43
import ../crypto/key_linkage.bend as KeyLink
import ../script/binary.bend as Script
import ../script/templates.bend as Templates
import ../script/templates_extra.bend as Extra
import ../transactions/tx_bytes.bend as Tx
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ./overlay_core.bend as Core
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package

# ==============================================================================
# BRC-26 / BRC-35 / BRC-167 hash-resolution, KV and CHIRP boundary
# (bsv-plan-cat-resolution)
# References: ReferenceRepos/BRCs/overlays/0026.md (Universal Hash Resolution)
#             ReferenceRepos/BRCs/overlays/0035.md (Layered Key-Value Store)
#             ReferenceRepos/BRCs/overlays/0167.md (CHIRP v1)
#             ReferenceRepos/ts-stack/packages/sdk/src/kvstore (cross-check only)
#
# WHAT THIS MODULE IS
#   * BRC-26 (UHRP): the advertisement-token boundary — protocol prefix
#     `1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG`, 32-byte content hash, HTTPS URL,
#     UTF-8 decimal `expiryTime`/`contentLength` fields parsed with checked
#     uint64 arithmetic (fail clean, never round). Storage/fetching of the
#     advertised bytes is NOT performed here; availability is external.
#   * BRC-35 (KV): the global and local KV token record boundaries. Global:
#     protocolID/key/value/controller/tags/signature field records (raw
#     bytes). Both token profiles parse canonical key-first PushDrop.
#     The signature payload is the byte concatenation of fields in emitted
#     order. Controller = 33 raw compressed-secp256k1 bytes, prefix 0x02/0x03
#     (see AMBIGUITY ledger note: the literal "hex string bytes" reading of
#     the BRC-35 text is unresolvable against the interoperable wire form the
#     BRC declares as its basis; the raw-bytes reading is implemented).
#     Local: verify the wallet-derived lock and open BRC-2 values. The global
#     query-schema records validate the mandated at-least-one-selector rule and
#     the all/any/asc/desc enumerations; omitted tagQueryMode defaults to
#     "all" (documented, not re-derivable from bytes).
#   * BRC-167 (CHIRP v1): the immutable Merkle-object node boundary — common
#     prefix (`CHIRP` magic, majorVersion 1, nodeKind 0|1), canonical
#     CompactSize (via the shared checked codec), 41-byte child references
#     (kind 0|1, uint64 big-endian logicalLength, 32-byte object hash), the
#     256-child and 65536-byte node ceilings, the 16384-byte aggregate
#     extension ceiling, ascending nonzero extension types with type 0
#     reserved, unknown critical (even) extensions rejected, known
#     `mediaType` (type 1, root only, 3..127 bytes, lower-case ASCII IANA
#     token charset, exactly one '/') validated, and the empty-stream rule
#     (logicalLength 0 ⇒ childCount 0 and contentHash = SHA-256 of empty).
#     `chirp_object_hash_check` computes SHA-256 of an object and compares it
#     against an expected 32-byte identifier (verified against the pinned
#     BRC-167 golden vectors). `chirp_advert_binding_ok` checks a UHRP
#     advertisement against the exact CHIRP root bytes it names
#     (contentHash == SHA-256(root bytes) and contentLength == byte length).
#   * `chirp://<rootIdentifier>` URI boundary: lower-case scheme, double- or
#     compact-slash forms, Base58Check validation of the identifier
#     (canonical Base58 decode, exactly ce00+32 payload bytes plus the
#     4-byte double-SHA256 checksum, re-encode equality), no
#     userinfo/port/path/query/fragment possible by alphabet, canonical
#     `uhrp://<rootIdentifier>` derivation.
#   * `ls_kvstore` / `tm_kvstore` canonical name recognition (BRC-35
#     Conformance Appendix C).
#
# WHAT THIS MODULE IS NOT
#   * Global KV checks its controller-derived lock and DER field signature.
#     UHRP advertisement authentication is a separate boundary.
#   * Not a storage/fetch layer, no HTTP, no resolver scheduling, no exchange,
#     no upload session — typed Unavailable ports (`uhrp_resolve_availability`,
#     `chirp_storage_availability`, `chirp_fetch_availability`).
#   * Not a content store, not a Merkle traversal engine: closure completeness,
#     traversal depth and availability are resolver duties elsewhere.
#   * CHIRP profile-1 canonical construction (boundary algorithm, fanout) is
#     NOT verified by the parser; the node carries lengths and hashes, so an
#     unknown profile MAY be parsed but never claimed canonical (BRC-167
#     §Registry and forward compatibility). Recorded in the ledger.
#   * No contentHash verification for non-empty streams (the logical content
#     is never present at this boundary); empty-stream rule IS verified.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type ResolutionError is Data:
  BadPrefix{}
  BadAddress{}
  BadHashLength{}
  BadUrl{}
  BadDecimal{}
  DecimalOverflow{}
  BadProtocolId{}
  BadController{}
  BadSignature{}
  BadTags{}
  BadFieldCount{}
  BadSelector{}
  BadTagQueryMode{}
  BadSortOrder{}
  BadMagic{}
  BadMajorVersion{}
  BadNodeKind{}
  BadChildKind{}
  BadChildCount{}
  BadCompactSize{}
  LengthOverflow{}
  LengthMismatch{}
  BadExtension{}
  BadNodeSize{}
  TruncatedNode{}
  TrailingBytes{}
  ContentHashEmptyMismatch{}
  NodeHashMismatch{}
  BadChirpUri{}
  BadByte{}

type ResolutionOk is Data:
  ResolutionOk{}

type DecTriple is Data:
  DecTriple{value: U64.U64, badd: Bool, ovf: Bool}

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  # b in [lo, hi]; wrapping subtraction keeps tiny out-of-range values honest.
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(target, List.length(&2, U32, bs))

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target) && Nat.is_le(target, List.length(&2, U32, bs))

def byte_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          byte_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  byte_eq.go(a, b, True{})

def u32_gt(+a: U32, +b: U32) -> Bool:
  U32.is_lt(b, a)

def cmp_is_gt(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def cmp_is_eq(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_gt(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_gt(U64.cmp_u64(x, y))

def u64_eq(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_eq(U64.cmp_u64(x, y))

def u64_add_lo_or_ov(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, ResolutionError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{LengthOverflow{}}
    case Done{v}:
      Done{v}

def string_bytes_go(+pref: +List<U32>, +s: String, ok: Bool) -> Bool:
  match pref:
    case Nil{}:
      ok
    case +p <> pt:
      match s:
        case SNil{}:
          False{}
        case SCon{c, rest}:
          match c:
            case Chr{x}:
              string_bytes_go(pt, rest, andb(ok, U32.is_eq(x, p)))

def starts_bytes(+s: String, +pref: +List<U32>) -> Bool:
  string_bytes_go(pref, s, True{})

def starts_with_https(+s: String) -> Bool:
  starts_bytes(s, [104, 116, 116, 112, 115, 58, 47, 47])

def string_drop_n(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      s
    case 1n+p:
      match s:
        case SCon{_, rest}:
          string_drop_n(p, rest)
        case SNil{}:
          SNil{}

def remainder_bytes_ok(+s: String, ok: Bool) -> Bool:
  # Printable ASCII 33..126 only: no spaces, no controls, no DEL.
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 33, 126)
          remainder_bytes_ok(rest, andb(ok, pok))

def remainder_at_least(+s: String) -> Bool:
  Nat.is_le(1n, string_len_bytes(s))

def is_printable_remainder(+s: String) -> Bool:
  andb(remainder_at_least(s), remainder_bytes_ok(s, True{}))

def http_url_body_go(pfx: Bool, +s: String) -> Bool:
  match pfx:
    case False{}:
      False{}
    case True{}:
      is_printable_remainder(string_drop_n(8n, s))

def http_url_body_ok(+s: String) -> Bool:
  +pfx = starts_with_https(s)
  http_url_body_go(pfx, s)

# ==============================================================================
# Shared checked decimal uint64 parser (BRC-26 expiryTime/contentLength)
# ==============================================================================

def resolution_result_ok(r: Result<&2, &2, ResolutionError, ResolutionOk>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def decimal_result_ok(r: Result<&2, &2, ResolutionError, U64.U64>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

# A (value, bad-digit, overflow) triple threaded through the digit loop: the
# only legal way to fold branch outcomes through a Bend match without
# touching let-bound scrutinees.
def decn_u(u: U64.U64, badd: Bool, ovf: Bool) -> DecTriple:
  match u:
    case U64.U64{+lo, +hi}:
      +l2 = (lo + lo : U32)
      +h2 = (hi + hi : U32)
      +c_lo = U32.is_lt(l2, lo)
      +h2f = (h2 + U64.carry_bit(c_lo) : U32)
      +ov_h1 = U32.is_lt(h2, hi)
      +ov_h2 = U32.is_lt(h2f, h2)
      DecTriple{U64.U64{l2, h2f}, badd, (ovf || (ov_h1 || ov_h2 : Bool) : Bool)}

def decn(pair: DecTriple) -> DecTriple:
  match pair:
    case DecTriple{value, badd, ovf}:
      decn_u(value, badd, ovf)

def dec_add_limbs(ua: U64.U64, ub: U64.U64, ba: Bool, bb: Bool, oa: Bool, ob: Bool) -> DecTriple:
  match ua:
    case U64.U64{+alo, +ahi}:
      match ub:
        case U64.U64{+blo, +bhi}:
          +lsum = (alo + blo : U32)
          +hsum = (ahi + bhi : U32)
          +c_lo = U32.is_lt(lsum, alo)
          +hfin = (hsum + U64.carry_bit(c_lo) : U32)
          +ov_h1 = U32.is_lt(hsum, ahi)
          +ov_h2 = U32.is_lt(hfin, hsum)
          +badd = (ba || bb : Bool)
          +ovf = (oa || (ob || (ov_h1 || ov_h2 : Bool) : Bool) : Bool)
          DecTriple{U64.U64{lsum, hfin}, badd, ovf}

def dec_add(a: DecTriple, b: DecTriple) -> DecTriple:
  match a:
    case DecTriple{ua, ba, oa}:
      match b:
        case DecTriple{ub, bb, ob}:
          dec_add_limbs(ua, ub, ba, bb, oa, ob)

def dec10d(acc: U64.U64, +d: U32, d_ok: Bool) -> DecTriple:
  # acc*10 + d; every limb step overflow-tracked; never rounds or truncates.
  match d_ok:
    case False{}:
      DecTriple{acc, True{}, False{}}
    case True{}:
      +t2 = decn(DecTriple{acc, False{}, False{}})
      +t4 = decn(t2)
      +t8 = decn(t4)
      +t10 = dec_add(t8, t2)
      dec_add(t10, DecTriple{U64.U64{d, 0}, False{}, False{}})

def dec10d_trip(trip: DecTriple, +x: U32, d_ok: Bool) -> DecTriple:
  match trip:
    case DecTriple{value, badd, ovf}:
      match badd:
        case True{}:
          DecTriple{value, True{}, ovf}
        case False{}:
          match ovf:
            case True{}:
              DecTriple{value, badd, True{}}
            case False{}:
              dec10d(value, U32.sub(x, 48), d_ok)

def decimal_finish(trip: DecTriple) -> Result<&2, &2, ResolutionError, U64.U64>:
  match trip:
    case DecTriple{value, badd, ovf}:
      match badd:
        case True{}:
          Fail{BadDecimal{}}
        case False{}:
          match ovf:
            case True{}:
              Fail{DecimalOverflow{}}
            case False{}:
              Done{value}

def decimal_uint64_go(+s: String, +trip: DecTriple) -> Result<&2, &2, ResolutionError, U64.U64>:
  match s:
    case SNil{}:
      decimal_finish(trip)
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +d_ok = code_in(x, 48, 57)
          decimal_uint64_go(rest, dec10d_trip(trip, x, d_ok))

def decimal_start(empty: Bool, +s: String) -> Result<&2, &2, ResolutionError, U64.U64>:
  match empty:
    case True{}:
      Fail{BadDecimal{}}
    case False{}:
      decimal_uint64_go(s, DecTriple{U64.U64{0, 0}, False{}, False{}})

def decimal_uint64_check(+s: String) -> Result<&2, &2, ResolutionError, U64.U64>:
  # UTF-8 decimal uint64 (BRC-26 expiryTime/contentLength; BRC-167 upload
  # session retentionSeconds). Empty input rejected; every digit checked;
  # overflow fails clean as DecimalOverflow (never rounds or truncates).
  +len = string_len_bytes(s)
  +empty = Nat.is_le(len, 0n)
  decimal_start(empty, s)

# ==============================================================================
# BRC-26 (UHRP) advertisement-token boundary
# ==============================================================================

type UhrpAdvert is Data:
  UhrpAdvert{prefix: String, address: String, content_hash: +List<U32>, url: String, expiry_time: String, content_length: String, signature: +List<U32>}

def uhrp_url_ok(+s: String) -> Bool:
  http_url_body_ok(s)

def uhrp_advert_pick(p_ok: Bool, a_ok: Bool, h_ok: Bool, u_ok: Bool, e_ok: Bool, c_ok: Bool, s_ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match p_ok:
    case False{}:
      Fail{BadPrefix{}}
    case True{}:
      match a_ok:
        case False{}:
          Fail{BadAddress{}}
        case True{}:
          match h_ok:
            case False{}:
              Fail{BadHashLength{}}
            case True{}:
              match u_ok:
                case False{}:
                  Fail{BadUrl{}}
                case True{}:
                  match e_ok:
                    case False{}:
                      Fail{BadDecimal{}}
                    case True{}:
                      match c_ok:
                        case False{}:
                          Fail{BadDecimal{}}
                        case True{}:
                          match s_ok:
                            case False{}:
                              Fail{BadSignature{}}
                            case True{}:
                              Done{ResolutionOk{}}

def uhrp_advert_ok(+t: UhrpAdvert) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # BRC-26 §Specification: prefix `1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG`,
  # 32-byte content hash, HTTPS URL, UTF-8 decimal expiryTime/contentLength,
  # nonempty signature. The address is the base58 version of the host public
  # key; the BRC pins no further grammar (nonempty only).
  match t:
    case UhrpAdvert{prefix, address, content_hash, url, expiry_time, content_length, signature}:
      +p_ok = String.eq(prefix, "1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG")
      +a_ok = Nat.is_le(1n, string_len_bytes(address))
      +h_ok = exactly_n(32n, content_hash)
      +u_ok = uhrp_url_ok(url)
      +e_ok = decimal_result_ok(decimal_uint64_check(expiry_time))
      +c_ok = decimal_result_ok(decimal_uint64_check(content_length))
      +s_ok = at_least_n(1n, signature)
      uhrp_advert_pick(p_ok, a_ok, h_ok, u_ok, e_ok, c_ok, s_ok)

# ==============================================================================
# BRC-35 (KV) global and local token record boundaries
# ==============================================================================

type GlobalKvToken is Data:
  # Fields as emitted (raw bytes) and signed in this exact order.
  GlobalKvToken{protocol_id: +List<U32>, key: +List<U32>, value: +List<U32>, controller: +List<U32>, tags: Maybe<&2, +List<U32>>, signature: +List<U32>}

def controller_prefix_ok(+k: +List<U32>) -> Bool:
  match k:
    case Nil{}:
      False{}
    case +h <> _:
      or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def controller_go(len_ok: Bool, pref_ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match len_ok:
    case False{}:
      Fail{BadController{}}
    case True{}:
      match pref_ok:
        case False{}:
          Fail{BadController{}}
        case True{}:
          Done{ResolutionOk{}}

def controller_check(+k: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # BRC-35 §2.2: controller is "encoded as the raw bytes of the controller’s
  # compressed public key hex string"; the field table repeats "bytes of
  # compressed public key hex". The interoperable wire form the BRC declares
  # as its basis carries the 33 raw compressed-key bytes (ts-stack decodes
  # field 4 as exactly 33 bytes); implemented here. Prefix must be 0x02/0x03.
  # The authenticated output path checks the point and lock derivation.
  +len_ok = exactly_n(33n, k)
  +pref_ok = controller_prefix_ok(k)
  controller_go(len_ok, pref_ok)

def list_first_eq(+bs: +List<U32>, +code: U32) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      U32.is_eq(h, code)

def list_last_eq(+bs: +List<U32>, +code: U32) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      match t:
        case Nil{}:
          U32.is_eq(h, code)
        case _:
          list_last_eq(t, code)

def list_nonempty(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _:
      True{}

def list_first_bracket(+bs: +List<U32>, +code: U32) -> Bool:
  list_first_eq(bs, code)

def list_last_bracket(+bs: +List<U32>, +code: U32) -> Bool:
  list_last_eq(bs, code)

def inner_nonempty(+bs: +List<U32>, +whole: Bool) -> Bool:
  # bracket-shaped and strictly longer than the two brackets themselves
  match whole:
    case False{}:
      False{}
    case True{}:
      Nat.is_le(3n, List.length(&2, U32, bs))

def bracket_shape_ok(+bs: +List<U32>) -> Bool:
  +first_ok = list_first_bracket(bs, 91)
  +last_ok = list_last_bracket(bs, 93)
  andb(andb(first_ok, last_ok), inner_nonempty(bs, True{}))

def protocol_id_go(shape_ok: Bool, nonempty: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match shape_ok:
    case False{}:
      Fail{BadProtocolId{}}
    case True{}:
      match nonempty:
        case False{}:
          Fail{BadProtocolId{}}
        case True{}:
          Done{ResolutionOk{}}

def protocol_id_check(+p: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # Shape-lite only: the field must be a nonempty UTF-8 JSON array of the
  # wallet protocol tuple: '[' ... ']'. Full JSON parsing is deliberately NOT
  # performed here (out of boundary); see the ledger.
  +shape = bracket_shape_ok(p)
  +nonempty = list_nonempty(p)
  protocol_id_go(shape, nonempty)

def tags_go(shape_ok: Bool, nonempty: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match shape_ok:
    case False{}:
      Fail{BadTags{}}
    case True{}:
      match nonempty:
        case False{}:
          Fail{BadTags{}}
        case True{}:
          Done{ResolutionOk{}}

def tags_check(+t: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # Tags, when present, are the UTF-8 JSON serialization of an array of
  # strings; same shape-lite rule as the protocol tuple. Full JSON parsing is
  # deliberately NOT performed; see the ledger.
  +shape = bracket_shape_ok(t)
  +nonempty = list_nonempty(t)
  tags_go(shape, nonempty)

def one_of_tags(+t: Maybe<&2, +List<U32>>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match t:
    case None{}:
      Done{ResolutionOk{}}
    case Some{b}:
      tags_check(b)

def signature_go(ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match ok:
    case True{}:
      Done{ResolutionOk{}}
    case False{}:
      Fail{BadSignature{}}

def signature_check(+s: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # Field 6 (or trailing local signature) must be nonempty bytes. DER
  # structure is crypto/encoding territory and is not validated here.
  +ok = list_nonempty(s) && Common.bytes_ok(s)
  signature_go(ok)

def global_kv_token_pick(p_res: Result<&2, &2, ResolutionError, ResolutionOk>, c_res: Result<&2, &2, ResolutionError, ResolutionOk>, sig_res: Result<&2, &2, ResolutionError, ResolutionOk>, t_res: Result<&2, &2, ResolutionError, ResolutionOk>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match p_res:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match c_res:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match sig_res:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              t_res

def global_kv_token_ok(+t: GlobalKvToken) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # The two interoperable global forms (tagged / legacy no-tags) are both
  # accepted via the tags Optional. The signature payload is the byte
  # concatenation of the fields in emitted order (BRC-35 §3.3), computed by
  # global_signature_payload. This record helper checks shape.
  match t:
    case GlobalKvToken{protocol_id, key, value, controller, tags, signature}:
      +p_res = protocol_id_check(protocol_id)
      +c_res = controller_check(controller)
      +sig_res = signature_check(signature)
      +t_res = one_of_tags(tags)
      global_kv_token_pick(p_res, c_res, sig_res, t_res)

def global_signature_payload_ext(+base: +List<U32>, +tags: Maybe<&2, +List<U32>>) -> +List<U32>:
  match tags:
    case None{}:
      base
    case Some{b}:
      List.append(&2, U32, base, b)

def global_signature_payload(+t: GlobalKvToken) -> +List<U32>:
  # protocolID || key || value || controller (|| tags), exactly as emitted.
  # Raw bytes are concatenated verbatim; nothing is re-serialized.
  match t:
    case GlobalKvToken{protocol_id, key, value, controller, tags, _}:
      +base = List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, protocol_id, key), value), controller)
      global_signature_payload_ext(base, tags)

def local_field_count_go(ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match ok:
    case True{}:
      Done{ResolutionOk{}}
    case False{}:
      Fail{BadFieldCount{}}

def local_field_count_ok(+n: Nat) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # BRC-35 §4.4: local payloads MUST contain one or two fields; zero or
  # more than two fields MUST be treated as invalid local KV tokens.
  +is1 = Nat.is_le(n, 1n) && Nat.is_le(1n, n)
  +is2 = Nat.is_le(n, 2n) && Nat.is_le(2n, n)
  local_field_count_go(is1 || is2)

# --- global query schema (BRC-35 §3.5) ---

type KvQuery is Data:
  KvQuery{+key: Maybe<&2, String>, +controller: Maybe<&2, String>, +protocol_id: Maybe<&2, String>, +tags: Maybe<&2, +List<String>>, +tag_query_mode: Maybe<&2, String>, +sort_order: Maybe<&2, String>, +limit: Maybe<&2, U32>, +skip: Maybe<&2, U32>}

def query_one_selector(+q: KvQuery) -> Bool:
  match q:
    case KvQuery{+key, +controller, +protocol_id, +tags, _, _, _, _}:
      match key:
        case Some{_}:
          True{}
        case None{}:
          match controller:
            case Some{_}:
              True{}
            case None{}:
              match protocol_id:
                case Some{_}:
                  True{}
                case None{}:
                  match tags:
                    case Some{_}:
                      True{}
                    case None{}:
                      False{}

def query_sort_pick(ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match ok:
    case True{}:
      Done{ResolutionOk{}}
    case False{}:
      Fail{BadSortOrder{}}

def query_sort_go(+q: KvQuery) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match q:
    case KvQuery{_, _, _, _, _, +sort_order, _, _}:
      match sort_order:
        case None{}:
          Done{ResolutionOk{}}
        case Some{o}:
          +asc = String.eq(o, "asc")
          +desc = String.eq(o, "desc")
          query_sort_pick(asc || desc)

def query_mode_pick(ok: Bool, +q: KvQuery) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match ok:
    case False{}:
      Fail{BadTagQueryMode{}}
    case True{}:
      query_sort_go(q)

def query_mode_go(+q: KvQuery) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match q:
    case KvQuery{_, _, _, _, +tag_query_mode, +sort_order, _, _}:
      match tag_query_mode:
        case None{}:
          query_sort_go(q)
        case Some{m}:
          +all = String.eq(m, "all")
          +any = String.eq(m, "any")
          query_mode_pick(all || any, q)

def kv_query_check_go(selector: Bool, +q: KvQuery) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match selector:
    case False{}:
      Fail{BadSelector{}}
    case True{}:
      query_mode_go(q)

def kv_query_check(+q: KvQuery) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  +selector = query_one_selector(q)
  kv_query_check_go(selector, q)

def kv_query_ok(+q: KvQuery) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # BRC-35 §3.5: at least one selector from key, controller, protocolID, or
  # tags (MUST). tagQueryMode, when present, is "all"|"any"; omitted means
  # "all" (documented default, not an error). sortOrder, when present, is
  # "asc"|"desc". limit/skip are plain integers; no bounds are pinned by the
  # BRC and none are invented.
  kv_query_check(q)

def kv_canonical_name_ok(+s: String) -> Bool:
  # BRC-35 §3.1 / Conformance Appendix C: canonical public names.
  String.eq(s, "ls_kvstore") || String.eq(s, "tm_kvstore")

# ==============================================================================
# BRC-167 (CHIRP v1) node boundary
# ==============================================================================

type ChirpCommon is Data:
  ChirpCommon{node_kind: U32, rest: Cursor.Cursor}

type ChirpU32Read is Data:
  ChirpU32Read{value: U32, rest: Cursor.Cursor}

type ChirpU64Read is Data:
  ChirpU64Read{value: U64.U64, rest: Cursor.Cursor}

type ChirpChildRead is Data:
  ChirpChildRead{child_kind: U32, logical_length: U64.U64, rest: Cursor.Cursor}

type ChirpChildren is Data:
  ChirpChildren{sum: U64.U64, rest: Cursor.Cursor}

type U64Sum is Data:
  U64Sum{value: U64.U64, ok: Bool}

type ChirpExtSt is Data:
  ChirpExtSt{total: U64.U64, prev: U64.U64, bad: Bool}

type ChirpExtTypeRead is Data:
  ChirpExtTypeRead{value: U64.U64, rest: Cursor.Cursor}

type ChirpExtRead is Data:
  ChirpExtRead{etype: U64.U64, ext_len: U64.U64, rest: Cursor.Cursor}

def u64_sum_of(r: Result<&2, &2, U64.AmountError, U64.U64>) -> U64Sum:
  match r:
    case Fail{_}:
      U64Sum{U64.U64{0, 0}, False{}}
    case Done{v}:
      U64Sum{v, True{}}

def u64_even(x: U64.U64) -> Bool:
  match x:
    case U64.U64{lo, _}:
      U32.is_eq(U32.and(lo, 1), 0)

def child_kind_ok(+x: U32) -> Bool:
  U32.is_eq(x, 0) || U32.is_eq(x, 1)

def chirp_fixed_inner(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, ResolutionError, Cursor.CursorExact>:
  match r:
    case Fail{_}:
      Fail{TruncatedNode{}}
    case Done{rec}:
      Done{rec}

def chirp_fixed_go(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, Cursor.CursorExact>:
  chirp_fixed_inner(Cursor.read_exact(n, n, c))

def chirp_read_u8_go(r: Result<&2, &2, ResolutionError, Cursor.CursorExact>) -> Result<&2, &2, ResolutionError, ChirpU32Read>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{bytes, rest}:
          match bytes:
            case [b]:
              Done{ChirpU32Read{b, rest}}
            case _:
              Fail{TruncatedNode{}}

def chirp_read_u8(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpU32Read>:
  chirp_read_u8_go(chirp_fixed_go(1, c))

def chirp_read_u16_go(rec: Cursor.CursorExact) -> Result<&2, &2, ResolutionError, ChirpU32Read>:
  match rec:
    case Cursor.CursorExact{bytes, rest}:
      match bytes:
        case [b0, b1]:
          Done{ChirpU32Read{(b0 * 256 + b1 : U32), rest}}
        case _:
          Fail{TruncatedNode{}}

def chirp_read_u16_res(r: Result<&2, &2, ResolutionError, Cursor.CursorExact>) -> Result<&2, &2, ResolutionError, ChirpU32Read>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      chirp_read_u16_go(rec)

def chirp_read_u16(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpU32Read>:
  chirp_read_u16_res(chirp_fixed_go(2, c))

def chirp_read_u64_be_inner(m: Maybe<U64.U64>, +rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpU64Read>:
  match m:
    case None{}:
      Fail{TruncatedNode{}}
    case Some{v}:
      Done{ChirpU64Read{v, rest}}

def chirp_read_u64_be_go(rec: Cursor.CursorExact) -> Result<&2, &2, ResolutionError, ChirpU64Read>:
  match rec:
    case Cursor.CursorExact{+bytes, rest}:
      m = U64.from_be_bytes(bytes)
      chirp_read_u64_be_inner(m, rest)

def chirp_read_u64_be_res(r: Result<&2, &2, ResolutionError, Cursor.CursorExact>) -> Result<&2, &2, ResolutionError, ChirpU64Read>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      chirp_read_u64_be_go(rec)

def chirp_read_u64_be(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpU64Read>:
  chirp_read_u64_be_res(chirp_fixed_go(8, c))

def chirp_magic_pick(mok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match mok:
    case True{}:
      Done{rest}
    case False{}:
      Fail{BadMagic{}}

def chirp_read_magic_go(r: Result<&2, &2, ResolutionError, Cursor.CursorExact>) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{bytes, rest}:
          +mok = bytes_eq(bytes, [67, 72, 73, 82, 80])
          chirp_magic_pick(mok, rest)

def chirp_read_magic(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  chirp_read_magic_go(chirp_fixed_go(5, c))

def chirp_read_kind_go(r: Result<&2, &2, ResolutionError, ChirpU32Read>) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r2}:
      match r2:
        case ChirpU32Read{value, rest3}:
          Done{ChirpCommon{value, rest3}}

def chirp_read_minor_kind_go(r: Result<&2, &2, ResolutionError, ChirpU32Read>) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r}:
      match r:
        case ChirpU32Read{_, rest2}:
          chirp_read_kind_go(chirp_read_u8(rest2))

def chirp_read_minor_kind(rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  # minorVersion: any value accepted within major version 1 (the BRC allows
  # a consumer to accept higher minor versions).
  chirp_read_minor_kind_go(chirp_read_u8(rest))

def chirp_read_major_pick(is_one: Bool, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  match is_one:
    case True{}:
      chirp_read_minor_kind(rest)
    case False{}:
      Fail{BadMajorVersion{}}

def chirp_read_major_go(r: Result<&2, &2, ResolutionError, ChirpU32Read>) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r}:
      match r:
        case ChirpU32Read{value, rest}:
          +is_one = U32.is_eq(value, 1)
          chirp_read_major_pick(is_one, rest)

def chirp_read_major(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  chirp_read_major_go(chirp_read_u8(c))

def chirp_common_prefix_go(r: Result<&2, &2, ResolutionError, Cursor.Cursor>) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rest}:
      chirp_read_major(rest)

def chirp_common_prefix(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpCommon>:
  chirp_common_prefix_go(chirp_read_magic(c))

def chirp_child_kind_step3(r: Result<&2, &2, ResolutionError, Cursor.CursorExact>, +child_kind: U32, +value: U64.U64) -> Result<&2, &2, ResolutionError, ChirpChildRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{_, r4}:
          Done{ChirpChildRead{child_kind, value, r4}}

def chirp_child_kind_go(r: Result<&2, &2, ResolutionError, ChirpU64Read>, +child_kind: U32) -> Result<&2, &2, ResolutionError, ChirpChildRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r64}:
      match r64:
        case ChirpU64Read{value, r3}:
          chirp_child_kind_step3(chirp_fixed_go(32, r3), child_kind, value)

def chirp_child_kind_pick(kind_ok: Bool, child_kind: U32, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpChildRead>:
  match kind_ok:
    case False{}:
      Fail{BadChildKind{}}
    case True{}:
      chirp_child_kind_go(chirp_read_u64_be(rest), child_kind)

def chirp_read_child_go(r: Result<&2, &2, ResolutionError, ChirpU32Read>) -> Result<&2, &2, ResolutionError, ChirpChildRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r}:
      match r:
        case ChirpU32Read{+value, rest}:
          +kind_ok = child_kind_ok(value)
          chirp_child_kind_pick(kind_ok, value, rest)

def chirp_read_child(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpChildRead>:
  chirp_read_child_go(chirp_read_u8(c))

def chirp_next_read_child(p: Nat, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpChildRead>:
  match p:
    case 0n:
      Done{ChirpChildRead{0, U64.U64{0, 0}, rest}}
    case 1n+_:
      chirp_read_child(rest)

def chirp_children_finish(ok: Bool, sum: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpChildren>:
  match ok:
    case True{}:
      Done{ChirpChildren{sum, rest}}
    case False{}:
      Fail{LengthOverflow{}}

def chirp_read_children(+n: Nat, +cr: Result<&2, &2, ResolutionError, ChirpChildRead>, +usum: U64Sum) -> Result<&2, &2, ResolutionError, ChirpChildren>:
  match n:
    case 0n:
      match cr:
        case Fail{e}:
          Fail{e}
        case Done{ext}:
          match ext:
            case ChirpChildRead{_, _, rest}:
              match usum:
                case U64Sum{sum, ok}:
                  chirp_children_finish(ok, sum, rest)
    case 1n+p:
      match cr:
        case Fail{e}:
          Fail{e}
        case Done{rd}:
          match rd:
            case ChirpChildRead{_, logical_length, rest}:
              match usum:
                case U64Sum{sum, ok}:
                  match ok:
                    case False{}:
                      Fail{LengthOverflow{}}
                    case True{}:
                      chirp_read_children(p, chirp_next_read_child(p, rest), u64_sum_of(U64.add(sum, logical_length)))

def chirp_children_entry(zero: Bool, count: U32, c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpChildren>:
  match zero:
    case True{}:
      chirp_read_children(0n, Done{ChirpChildRead{0, U64.U64{0, 0}, c}}, U64Sum{U64.U64{0, 0}, True{}})
    case False{}:
      chirp_read_children(U32.to_nat(count), chirp_read_child(c), U64Sum{U64.U64{0, 0}, True{}})

def chirp_decode_count_go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, ResolutionError, CompactSize.CompactOut>:
  # Canonical-minimal CompactSize (NonMinimal and Truncated both rejected).
  match r:
    case Fail{e}:
      match e:
        case CompactSize.Truncated{}:
          Fail{TruncatedNode{}}
        case CompactSize.NonMinimal{}:
          Fail{BadCompactSize{}}
        case CompactSize.ResourceLimit{}:
          Fail{BadCompactSize{}}
    case Done{compact}:
      Done{compact}

def chirp_to_count_child_go(r: Result<&2, &2, CompactSize.CompactError, U32>) -> Result<&2, &2, ResolutionError, U32>:
  match r:
    case Fail{_}:
      Fail{BadChildCount{}}
    case Done{count}:
      Done{count}

def chirp_to_count_ext_go(r: Result<&2, &2, CompactSize.CompactError, U32>) -> Result<&2, &2, ResolutionError, U32>:
  match r:
    case Fail{_}:
      Fail{BadExtension{}}
    case Done{count}:
      Done{count}

def is_media_special(+x: U32) -> Bool:
  or_bool(U32.is_eq(x, 33),
    or_bool(U32.is_eq(x, 35),
      or_bool(U32.is_eq(x, 36),
        or_bool(U32.is_eq(x, 38),
          or_bool(U32.is_eq(x, 43),
            or_bool(U32.is_eq(x, 45),
              or_bool(U32.is_eq(x, 46),
                or_bool(U32.is_eq(x, 47),
                  or_bool(U32.is_eq(x, 94),
                    U32.is_eq(x, 95))))))))))

def media_type_byte_ok(+x: U32) -> Bool:
  # Lower-case ASCII IANA token charset; '/' (47) is allowed exactly once.
  or_bool(code_in(x, 48, 57),
    or_bool(code_in(x, 97, 122), is_media_special(x)))

def media_type_go(+bs: +List<U32>, ok: Bool, +slashes: U32) -> Bool:
  match bs:
    case Nil{}:
      andb(ok, U32.is_eq(slashes, 1))
    case +h <> t:
      +slash = U32.is_eq(h, 47)
      +c_ok = media_type_byte_ok(h)
      +new_slashes = (slashes + U64.carry_bit(slash) : U32)
      media_type_go(t, andb(ok, c_ok), new_slashes)

def media_bytes_ok(+bs: +List<U32>) -> Bool:
  # exactly one '/', all bytes in the lower-case IANA token charset
  media_type_go(bs, True{}, 0)

def chirp_media_ok_pick(ok: Bool, rest: Cursor.Cursor, etype: U64.U64, elen: U64.U64) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  match ok:
    case True{}:
      Done{ChirpExtRead{etype, elen, rest}}
    case False{}:
      Fail{BadExtension{}}

def chirp_ext_value_pick(t1: Bool, root_ok: Bool, +bytes: +List<U32>, rest: Cursor.Cursor, +etype: U64.U64, +elen: U64.U64) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  match t1:
    case False{}:
      Done{ChirpExtRead{etype, elen, rest}}
    case True{}:
      match root_ok:
        case False{}:
          Fail{BadExtension{}}
        case True{}:
          +le3 = u64_gt(elen, U64.U64{2, 0})
          +le127 = notb(u64_gt(elen, U64.U64{127, 0}))
          +range_ok = andb(le3, le127)
          +ok = andb(range_ok, media_bytes_ok(bytes))
          chirp_media_ok_pick(ok, rest, etype, elen)

def chirp_ext_type_go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, ResolutionError, ChirpExtTypeRead>:
  match r:
    case Fail{_}:
      Fail{BadCompactSize{}}
    case Done{compact}:
      match compact:
        case CompactSize.CompactOut{value, rest}:
          Done{ChirpExtTypeRead{value, rest}}

def chirp_ext_type(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ChirpExtTypeRead>:
  chirp_ext_type_go(CompactSize.decode(c))

def u64_to_u32_small_go(hi_zero: Bool, lo: U32) -> Result<&2, &2, ResolutionError, U32>:
  match hi_zero:
    case True{}:
      Done{lo}
    case False{}:
      Fail{BadExtension{}}

def u64_to_u32_small(v: U64.U64) -> Result<&2, &2, ResolutionError, U32>:
  match v:
    case U64.U64{lo, hi}:
      u64_to_u32_small_go(U32.is_eq(hi, 0), lo)

def u64_ext_len_check(too_big: Bool, elen: U64.U64) -> Result<&2, &2, ResolutionError, U32>:
  match too_big:
    case True{}:
      Fail{BadExtension{}}
    case False{}:
      u64_to_u32_small(elen)

def chirp_ext_step_bytes(ev: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +etype: U64.U64, +elen: U64.U64, +node_kind: U32) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  match ev:
    case Fail{_}:
      Fail{TruncatedNode{}}
    case Done{ev2}:
      match ev2:
        case Cursor.CursorExact{bytes, r3}:
          +root_ok = U32.is_eq(node_kind, 0)
          +t1 = u64_eq(etype, U64.U64{1, 0})
          chirp_ext_value_pick(t1, root_ok, bytes, r3, etype, elen)

def chirp_ext_step_value(lf: Result<&2, &2, ResolutionError, U32>, +etype: U64.U64, +elen: U64.U64, r2: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  match lf:
    case Fail{e}:
      Fail{e}
    case Done{len32}:
      chirp_ext_step_bytes(Cursor.read_exact(65536, len32, r2), etype, elen, node_kind)

def chirp_ext_step_len(lr: Result<&2, &2, ResolutionError, CompactSize.CompactOut>, +etype: U64.U64, +node_kind: U32) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  match lr:
    case Fail{e}:
      Fail{e}
    case Done{lc}:
      match lc:
        case CompactSize.CompactOut{+elen_u64, r2}:
          +too_big = u64_gt(elen_u64, U64.U64{16384, 0})
          chirp_ext_step_value(u64_ext_len_check(too_big, elen_u64), etype, elen_u64, r2, node_kind)

def chirp_ext_step_type(tr: Result<&2, &2, ResolutionError, ChirpExtTypeRead>, +node_kind: U32) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  match tr:
    case Fail{e}:
      Fail{e}
    case Done{tr2}:
      match tr2:
        case ChirpExtTypeRead{etype, r1}:
          chirp_ext_step_len(chirp_decode_count_go(CompactSize.decode(r1)), etype, node_kind)

def chirp_ext_read_next(+rest: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  # Read one extension record: type (CompactSize), length (CompactSize), value.
  # The mediaType extension (type 1, root only, 3..127 bytes, lower-case
  # IANA token charset, exactly one '/') is validated inline here; every
  # other odd type is advisory and accepted uninterpreted; even types are
  # rejected by the fold (unknown critical). Type 0 is reserved and rejected
  # by the fold's ascending rule.
  chirp_ext_step_type(chirp_ext_type(rest), node_kind)

def chirp_ext_fold_inner(u: U64Sum, prev: U64.U64, bad: Bool, +etype: U64.U64) -> ChirpExtSt:
  match u:
    case U64Sum{value, ok}:
      +gt = u64_gt(etype, prev)
      +is_even = u64_even(etype)
      +bad_add = notb(ok)
      +ng = notb(gt)
      +nb = (bad || (ng || (is_even || bad_add : Bool) : Bool) : Bool)
      ChirpExtSt{value, etype, nb}

def chirp_ext_fold(st: ChirpExtSt, +etype: U64.U64, +ext_len: U64.U64) -> ChirpExtSt:
  match st:
    case ChirpExtSt{total, prev, bad}:
      chirp_ext_fold_inner(u64_sum_of(U64.add(total, ext_len)), prev, bad, etype)

def chirp_ext_finish_size(too_big: Bool, er: Result<&2, &2, ResolutionError, ChirpExtRead>) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match too_big:
    case True{}:
      Fail{BadExtension{}}
    case False{}:
      match er:
        case Fail{e}:
          Fail{e}
        case Done{ext}:
          match ext:
            case ChirpExtRead{_, _, rest}:
              Done{rest}

def chirp_ext_finish_next(bad: Bool, total: U64.U64, er: Result<&2, &2, ResolutionError, ChirpExtRead>) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match bad:
    case True{}:
      Fail{BadExtension{}}
    case False{}:
      +too_big = u64_gt(total, U64.U64{16384, 0})
      chirp_ext_finish_size(too_big, er)

def chirp_ext_finish(st: ChirpExtSt, er: Result<&2, &2, ResolutionError, ChirpExtRead>) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match st:
    case ChirpExtSt{total, _, bad}:
      chirp_ext_finish_next(bad, total, er)

def chirp_ext_next(p: Nat, rest: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, ChirpExtRead>:
  # The next pending extension read, or a sentinel when the vector is exhausted.
  match p:
    case 0n:
      Done{ChirpExtRead{U64.U64{0, 0}, U64.U64{0, 0}, rest}}
    case 1n+_:
      chirp_ext_read_next(rest, node_kind)

def chirp_ext_loop(+n: Nat, +er: Result<&2, &2, ResolutionError, ChirpExtRead>, +st: ChirpExtSt, +node_kind: U32) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match n:
    case 0n:
      chirp_ext_finish(st, er)
    case 1n+p:
      match er:
        case Fail{e}:
          Fail{e}
        case Done{ext}:
          match ext:
            case ChirpExtRead{etype, ext_len, rest}:
              +st2 = chirp_ext_fold(st, etype, ext_len)
              chirp_ext_loop(p, chirp_ext_next(p, rest, node_kind), st2, node_kind)

def chirp_ext_start_zero(zero: Bool, count: U32, rest: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match zero:
    case True{}:
      chirp_ext_loop(0n, Done{ChirpExtRead{U64.U64{0, 0}, U64.U64{0, 0}, rest}}, ChirpExtSt{U64.U64{0, 0}, U64.U64{0, 0}, False{}}, node_kind)
    case False{}:
      chirp_ext_loop(U32.to_nat(count), chirp_ext_read_next(rest, node_kind), ChirpExtSt{U64.U64{0, 0}, U64.U64{0, 0}, False{}}, node_kind)

def chirp_ext_start_count(r: Result<&2, &2, ResolutionError, U32>, rest: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+count}:
      +zero = U32.is_eq(count, 0)
      chirp_ext_start_zero(zero, count, rest, node_kind)

def chirp_ext_start_outer(r: Result<&2, &2, ResolutionError, CompactSize.CompactOut>, +c: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{compact}:
      match compact:
        case CompactSize.CompactOut{value, rest}:
          chirp_ext_start_count(chirp_to_count_ext_go(CompactSize.to_count(value, 256)), rest, node_kind)

def chirp_ext_start(+c: Cursor.Cursor, +node_kind: U32) -> Result<&2, &2, ResolutionError, Cursor.Cursor>:
  # node_kind 0 = root (mediaType allowed), 1 = branch (mediaType rejected)
  chirp_ext_start_outer(chirp_decode_count_go(CompactSize.decode(c)), c, node_kind)

# ==============================================================================
# BRC-167 node assembly (common prefix -> root/branch -> extensions -> EOF)
# ==============================================================================

def chirp_node_end(rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match rest:
    case Cursor.Cursor{bytes}:
      match bytes:
        case Nil{}:
          Done{ResolutionOk{}}
        case _:
          Fail{TrailingBytes{}}

def chirp_root_end(r: Result<&2, &2, ResolutionError, Cursor.Cursor>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rest}:
      chirp_node_end(rest)

def chirp_root_extensions(rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  chirp_root_end(chirp_ext_start(rest, 0))

def chirp_branch_end(r: Result<&2, &2, ResolutionError, Cursor.Cursor>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rest}:
      chirp_node_end(rest)

def chirp_branch_extensions(rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  chirp_branch_end(chirp_ext_start(rest, 1))

def chirp_empty_hash_pick(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match ok:
    case True{}:
      chirp_root_extensions(rest)
    case False{}:
      Fail{ContentHashEmptyMismatch{}}

def chirp_empty_rule_pick(zero_len: Bool, zero_count: Bool, +content_hash: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match zero_len:
    case False{}:
      chirp_root_extensions(rest)
    case True{}:
      match zero_count:
        case False{}:
          Fail{LengthMismatch{}}
        case True{}:
          +hash_ok = bytes_eq(content_hash, Hash.sha256(Nil{}))
          chirp_empty_hash_pick(hash_ok, rest)

def chirp_root_sum_pick(sum_ok: Bool, logical_length: U64.U64, +orig_cc: U64.U64, +content_hash: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match sum_ok:
    case False{}:
      Fail{LengthMismatch{}}
    case True{}:
      +zero_len = U64.is_zero(logical_length)
      +zero_count = U64.is_zero(orig_cc)
      chirp_empty_rule_pick(zero_len, zero_count, content_hash, rest)

def chirp_root_step(r: Result<&2, &2, ResolutionError, ChirpChildren>, +logical_length: U64.U64, +content_hash: +List<U32>, +orig_cc: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{kids}:
      match kids:
        case ChirpChildren{sum, rest}:
          +sum_ok = u64_eq(sum, logical_length)
          chirp_root_sum_pick(sum_ok, logical_length, orig_cc, content_hash, rest)

def chirp_root_count(r: Result<&2, &2, ResolutionError, U32>, r4: Cursor.Cursor, +logical_length: U64.U64, +content_hash: +List<U32>, +orig_cc: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+count}:
      +zero = U32.is_eq(count, 0)
      chirp_root_step(chirp_children_entry(zero, count, r4), logical_length, content_hash, orig_cc)

def chirp_root_cc_go(r: Result<&2, &2, ResolutionError, CompactSize.CompactOut>, +logical_length: U64.U64, +content_hash: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{compact}:
      match compact:
        case CompactSize.CompactOut{+cc, r4}:
          chirp_root_count(chirp_to_count_child_go(CompactSize.to_count(cc, 256)), r4, logical_length, content_hash, cc)

def chirp_root_hash_go(hr: Result<&2, &2, ResolutionError, Cursor.CursorExact>, +logical_length: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match hr:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{content_hash, r3}:
          chirp_root_cc_go(chirp_decode_count_go(CompactSize.decode(r3)), logical_length, content_hash)

def chirp_root_len_be(r: Result<&2, &2, ResolutionError, ChirpU64Read>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rl64}:
      match rl64:
        case ChirpU64Read{logical_length, r2}:
          chirp_root_hash_go(chirp_fixed_go(32, r2), logical_length)

def chirp_root_len_res(r: Result<&2, &2, ResolutionError, ChirpU32Read>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{r16}:
      match r16:
        case ChirpU32Read{_, rest}:
          chirp_root_len_be(chirp_read_u64_be(rest))

def chirp_parse_root(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # chunkingProfile uint16 is read and accepted (any value); a resolver that
  # does not understand the profile still applies every generic rule below
  # and MUST NOT claim profile-1 canonical construction.
  chirp_root_len_res(chirp_read_u16(c))

def chirp_branch_sum_pick(sum_ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match sum_ok:
    case False{}:
      Fail{LengthMismatch{}}
    case True{}:
      chirp_branch_extensions(rest)

def chirp_branch_step(r: Result<&2, &2, ResolutionError, ChirpChildren>, +logical_length: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{kids}:
      match kids:
        case ChirpChildren{sum, rest}:
          +sum_ok = u64_eq(sum, logical_length)
          chirp_branch_sum_pick(sum_ok, rest)

def chirp_branch_end_count(zero: Bool, +count: U32, r3: Cursor.Cursor, +logical_length: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match zero:
    case True{}:
      Fail{BadChildCount{}}
    case False{}:
      chirp_branch_step(chirp_children_entry(U32.is_eq(count, 0), count, r3), logical_length)

def chirp_branch_count(r: Result<&2, &2, ResolutionError, U32>, r3: Cursor.Cursor, +logical_length: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+count}:
      +zero = U32.is_eq(count, 0)
      chirp_branch_end_count(zero, count, r3, logical_length)

def chirp_branch_cc_start(r: Result<&2, &2, ResolutionError, CompactSize.CompactOut>, +logical_length: U64.U64) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{compact}:
      match compact:
        case CompactSize.CompactOut{cc, r3}:
          chirp_branch_count(chirp_to_count_child_go(CompactSize.to_count(cc, 256)), r3, logical_length)

def chirp_branch_len_be(r: Result<&2, &2, ResolutionError, ChirpU64Read>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rl64}:
      match rl64:
        case ChirpU64Read{logical_length, r2}:
          chirp_branch_cc_start(chirp_decode_count_go(CompactSize.decode(r2)), logical_length)

def chirp_parse_branch(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # Branch nodes carry no profile field; 1..256 children; sum of child
  # logicalLengths MUST equal the branch logicalLength.
  chirp_branch_len_be(chirp_read_u64_be(c))

def chirp_dispatch_pick(is_root: Bool, is_branch: Bool, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match is_root:
    case True{}:
      chirp_parse_root(rest)
    case False{}:
      match is_branch:
        case True{}:
          chirp_parse_branch(rest)
        case False{}:
          Fail{BadNodeKind{}}

def chirp_dispatch(+node_kind: U32, rest: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  +is_root = U32.is_eq(node_kind, 0)
  +is_branch = U32.is_eq(node_kind, 1)
  chirp_dispatch_pick(is_root, is_branch, rest)

def chirp_node_common_go(r: Result<&2, &2, ResolutionError, ChirpCommon>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{common}:
      match common:
        case ChirpCommon{node_kind, rest}:
          chirp_dispatch(node_kind, rest)

def chirp_node_common(c: Cursor.Cursor) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  chirp_node_common_go(chirp_common_prefix(c))

def chirp_node_ok_cursor(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match m:
    case None{}:
      Fail{BadByte{}}
    case Some{c}:
      chirp_node_common(c)

def chirp_node_ok_go(size_ok: Bool, +bs: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match size_ok:
    case False{}:
      Fail{BadNodeSize{}}
    case True{}:
      chirp_node_ok_cursor(Cursor.new_cursor(bs))

def chirp_node_ok(+bs: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # BRC-167 §Resource exhaustion: no node larger than 65,536 bytes.
  +size_ok = Nat.is_le(List.length(&2, U32, bs), 65536n)
  chirp_node_ok_go(size_ok, bs)

def chirp_object_hash_pick(ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match ok:
    case True{}:
      Done{ResolutionOk{}}
    case False{}:
      Fail{NodeHashMismatch{}}

def chirp_object_hash_len_go(len_ok: Bool, +obj_bytes: +List<U32>, +expected_hash: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match len_ok:
    case False{}:
      Fail{BadHashLength{}}
    case True{}:
      +ok = bytes_eq(Hash.sha256(obj_bytes), expected_hash)
      chirp_object_hash_pick(ok)

def chirp_object_hash_check(+obj_bytes: +List<U32>, +expected_hash: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # Object hash = SHA-256 of the exact stored object bytes (BRC-167 §Cryptographic
  # Construction). Verified against the pinned BRC-167 golden vectors.
  +len_ok = exactly_n(32n, expected_hash)
  chirp_object_hash_len_go(len_ok, obj_bytes, expected_hash)

def chirp_binding_len_pick(len_ok: Bool) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match len_ok:
    case True{}:
      Done{ResolutionOk{}}
    case False{}:
      Fail{LengthMismatch{}}

def chirp_binding_decimal(r: Result<&2, &2, ResolutionError, U64.U64>, +root_len: U32) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{dv}:
      chirp_binding_len_pick(u64_eq(dv, U64.U64{root_len, 0}))

def chirp_binding_go(hash_ok: Bool, dr: Result<&2, &2, ResolutionError, U64.U64>, +root_len: U32) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match hash_ok:
    case False{}:
      Fail{NodeHashMismatch{}}
    case True{}:
      chirp_binding_decimal(dr, root_len)

def chirp_advert_binding_ok(+advert: UhrpAdvert, +root_bytes: +List<U32>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  # Binds a UHRP advertisement to the exact CHIRP root bytes it names:
  # contentHash == SHA-256(root bytes) and contentLength == root-byte length.
  # Does NOT revalidate the whole advertisement (uhrp_advert_ok is separate)
  # and does NOT verify any signature (port).
  match advert:
    case UhrpAdvert{_, _, content_hash, _, _, content_length, _}:
      +len_u32 = U32.from_nat(List.length(&2, U32, root_bytes))
      +hash_ok = bytes_eq(content_hash, Hash.sha256(root_bytes))
      +dr = decimal_uint64_check(content_length)
      chirp_binding_go(hash_ok, dr, len_u32)

# ==============================================================================
# chirp:// URI boundary
# ==============================================================================

def starts_chirp_double(+s: String) -> Bool:
  starts_bytes(s, [99, 104, 105, 114, 112, 58, 47, 47])

def starts_chirp_compact(+s: String) -> Bool:
  +double = starts_chirp_double(s)
  andb(starts_bytes(s, [99, 104, 105, 114, 112, 58]), notb(double))

def base58_code_ok(+x: U32) -> Bool:
  or_bool(code_in(x, 49, 57),
    or_bool(code_in(x, 65, 72),
      or_bool(code_in(x, 74, 78),
        or_bool(code_in(x, 80, 90),
          or_bool(code_in(x, 97, 107),
            code_in(x, 109, 122))))))

def c58.val6b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 65)}
    case False{}:
      None{}
def c58.val6(+code: U32) -> Maybe<U32>:
  c58.val6b(code, U32.is_lt(U32.sub(code, 109), 14))
def c58.val5b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 64)}
    case False{}:
      c58.val6(code)
def c58.val5(+code: U32) -> Maybe<U32>:
  c58.val5b(code, U32.is_lt(U32.sub(code, 97), 11))
def c58.val4b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 58)}
    case False{}:
      c58.val5(code)
def c58.val4(+code: U32) -> Maybe<U32>:
  c58.val4b(code, U32.is_lt(U32.sub(code, 80), 11))
def c58.val3b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 57)}
    case False{}:
      c58.val4(code)
def c58.val3(+code: U32) -> Maybe<U32>:
  c58.val3b(code, U32.is_lt(U32.sub(code, 74), 5))
def c58.val2b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 56)}
    case False{}:
      c58.val3(code)
def c58.val2(+code: U32) -> Maybe<U32>:
  c58.val2b(code, U32.is_lt(U32.sub(code, 65), 8))
def c58.val1b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 49)}
    case False{}:
      c58.val2(code)
def c58.val(+code: U32) -> Maybe<U32>:
  c58.val1b(code, U32.is_lt(U32.sub(code, 49), 9))

def c58.digit_char(+c: Char) -> Maybe<U32>:
  match c:
    case Chr{x}:
      c58.val(x)

def c58.radix_carry.high(more: Bool, low: U32, high: U32) -> +List<U32>:
  match more:
    case True{}:
      [low, high]
    case False{}:
      [low]

def c58.radix_carry(done: Bool, +radix: U32, +carry: U32) -> +List<U32>:
  match done:
    case True{}:
      Nil{}
    case False{}:
      +high = U32.div(carry, radix)
      c58.radix_carry.high(U32.is_lt(0, high), U32.mod(carry, radix), high)

def c58.radix_step(digits: +List<U32>, +from: U32, +to: U32, +carry: U32) -> +List<U32>:
  match digits:
    case Nil{}:
      c58.radix_carry(U32.is_eq(carry, 0), to, carry)
    case digit <> tail:
      +sum = U32.add(U32.mul(digit, from), carry)
      Con{U32.mod(sum, to), c58.radix_step(tail, from, to, U32.div(sum, to))}

def c58.decode.go(+s: String, val: Maybe<U32>, +digits: +List<U32>) -> Maybe<&2, +List<U32>>:
  match s val:
    case SNil{} None{}:
      None{}
    case SNil{} Some{digit}:
      Some{Bytes.reverse(c58.radix_step(digits, 58, 256, digit))}
    case SCon{head, tail} None{}:
      None{}
    case SCon{head, tail} Some{digit}:
      c58.decode.go(tail, c58.digit_char(head), c58.radix_step(digits, 58, 256, digit))

def c58.decode(+s: String) -> Maybe<&2, +List<U32>>:
  c58.decode.go(s, Some{0}, Nil{})

def c58.alphabet() -> String:
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def c58.char_at(chars: String, index: Nat) -> Char:
  match chars:
    case SNil{}:
      Chr{49}
    case SCon{h, t}:
      match index:
        case 0n:
          h
        case 1n+n:
          c58.char_at(t, n)

def c58.encode_text(digits: +List<U32>, acc: String) -> String:
  match digits:
    case Nil{}:
      acc
    case digit <> tail:
      c58.encode_text(tail, SCon{c58.char_at(c58.alphabet(), U32.to_nat(digit)), acc})

def c58.encode_digits(bytes: +List<U32>, digits: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      c58.encode_text(digits, SNil{})
    case byte <> tail:
      c58.encode_digits(tail, c58.radix_step(digits, 256, 58, byte))

def c58.leading_zero(+bytes: +List<U32>) -> Bool:
  match bytes:
    case h <> _:
      U32.is_eq(h, 0)
    case Nil{}:
      False{}

def c58.encode_leading(+bytes: +List<U32>, +head_zero: Bool) -> String:
  match bytes head_zero:
    case h <> t True{}:
      "1" ++ c58.encode_leading(t, c58.leading_zero(t))
    case _ _:
      c58.encode_digits(bytes, Nil{})

def c58.encode(+bytes: +List<U32>) -> String:
  c58.encode_leading(bytes, c58.leading_zero(bytes))

def bytes_take_n.go(+bs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match bs n:
    case _ 0n:
      acc
    case Nil{} _:
      acc
    case +h <> +t 1n+p:
      bytes_take_n.go(t, p, List.append(&2, U32, acc, [h]))

def bytes_take_n(+bs: +List<U32>, n: Nat) -> +List<U32>:
  bytes_take_n.go(bs, n, Nil{})

def bytes_drop_n(n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n bs:
    case 0n _:
      bs
    case _ Nil{}:
      Nil{}
    case 1n+p _ <> +t:
      bytes_drop_n(p, t)

def base58_walk(+s: String, ok: Bool, +n: Nat) -> Bool:
  match s:
    case SNil{}:
      andb(andb(ok, Nat.is_le(1n, n)), Nat.is_le(n, 64n))
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +c_ok = base58_code_ok(x)
          base58_walk(rest, andb(ok, c_ok), (n + 1n : Nat))

def chirp58.prefix_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Con{206, Con{0, _}}:
      True{}
    case _:
      False{}

def chirp_uri_ident_pick(ok: Bool, +id: String) -> Maybe<&2, String>:
  match ok:
    case True{}:
      Some{id}
    case False{}:
      None{}

def chirp_uri_ident_checks(+bs: +List<U32>, +id: String) -> Maybe<&2, String>:
  # BRC-167/BRC-26: Base58Check(ce00 || 32-byte hash) — exactly 38 decoded
  # bytes, ce00 prefix, double-SHA256 checksum, canonical re-encoding.
  +payload = bytes_take_n(bs, 34n)
  +ok = andb(exactly_n(38n, bs), andb(chirp58.prefix_ok(bs), andb(bytes_eq(bytes_drop_n(34n, bs), bytes_take_n(Hash.hash256(payload), 4n)), String.eq(c58.encode(bs), id))))
  chirp_uri_ident_pick(ok, id)

def chirp_uri_ident_decode(dec: Maybe<&2, +List<U32>>, +id: String) -> Maybe<&2, String>:
  match dec:
    case None{}:
      None{}
    case Some{+bs}:
      chirp_uri_ident_checks(bs, id)

def chirp_uri_ident_gate(ok: Bool, +id: String) -> Maybe<&2, String>:
  match ok:
    case False{}:
      None{}
    case True{}:
      chirp_uri_ident_decode(c58.decode(id), id)

def chirp_uri_ident(+id: String) -> Maybe<&2, String>:
  chirp_uri_ident_gate(base58_walk(id, True{}, 0n), id)

def chirp_uri_parts_go(d: Bool, c: Bool, +s: String) -> Maybe<&2, String>:
  match d:
    case True{}:
      Some{string_drop_n(8n, s)}
    case False{}:
      match c:
        case True{}:
          Some{string_drop_n(6n, s)}
        case False{}:
          None{}

def chirp_uri_parts(+s: String) -> Maybe<&2, String>:
  +d = starts_chirp_double(s)
  +c = starts_chirp_compact(s)
  chirp_uri_parts_go(d, c, s)

def chirp_uri_id_go(m: Maybe<&2, String>) -> Maybe<&2, String>:
  match m:
    case None{}:
      None{}
    case Some{id}:
      chirp_uri_ident(id)

def chirp_uri_id(+s: String) -> Maybe<&2, String>:
  chirp_uri_id_go(chirp_uri_parts(s))

def chirp_uri_ok_go(m: Maybe<&2, String>) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  match m:
    case None{}:
      Fail{BadChirpUri{}}
    case Some{_}:
      Done{ResolutionOk{}}

def chirp_uri_ok(+s: String) -> Result<&2, &2, ResolutionError, ResolutionOk>:
  chirp_uri_ok_go(chirp_uri_id(s))

def chirp_uri_decision.result(r: Result<&2, &2, ResolutionError, ResolutionOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{_}:
      "rejected:chirp-uri"

def chirp_uri_decision(+s: String) -> String:
  # String decision entry (mirrors PayIdentifiers.peerpay_uri_decision and
  # Idisc.brc202_did_key_decision) for the public library/consumer boundary:
  # "ok" exactly when chirp_uri_ok succeeds, else "rejected:chirp-uri".
  # The parser itself is unchanged: only lowercase `chirp://`/`chirp:` schemes
  # are accepted (BRC-167 producers MUST emit lowercase; uppercase-scheme
  # canonicalisation is not performed here).
  chirp_uri_decision.result(chirp_uri_ok(s))

def chirp_to_uhrp_url_go(m: Maybe<&2, String>) -> Maybe<&2, String>:
  match m:
    case None{}:
      None{}
    case Some{id}:
      Some{"uhrp://" ++ id}

def chirp_to_uhrp_url(+s: String) -> Maybe<&2, String>:
  chirp_to_uhrp_url_go(chirp_uri_id(s))

# ==============================================================================
# Host ports (storage, fetch, resolution, crypto — never performed here)
# ==============================================================================

type ResolutionPortAvailability is Data:
  ResolutionUnavailable{}
  ResolutionAvailable{}

def uhrp_resolve_availability() -> ResolutionPortAvailability:
  # ls_uhrp lookup execution (BRC-24/BRC-26) is a host duty.
  ResolutionUnavailable{}

def chirp_storage_availability() -> ResolutionPortAvailability:
  # Storing and serving closure objects is a host duty.
  ResolutionUnavailable{}

def chirp_fetch_availability() -> ResolutionPortAvailability:
  # HTTP GET of the /chirp/v1/... object routes is a host duty.
  ResolutionUnavailable{}

def kv_lock_link_availability() -> ResolutionPortAvailability:
  # BRC-35 global public-counterparty linkage.
  ResolutionAvailable{}

def kv_signature_verify_availability() -> ResolutionPortAvailability:
  # BRC-35 global signature over the concatenated semantic payload.
  ResolutionAvailable{}

def kv_encrypt_decrypt_availability() -> ResolutionPortAvailability:
  # BRC-35 local BRC-2 encryption and authenticated opening.
  ResolutionAvailable{}

# BRC-35 §§3.2, 3.3 and 5. The key-first PushDrop envelope supplies
# the protocol tuple and key scope. Authenticate the exact emitted fields.
type KvVerificationError is Data:
  InvalidKvValue{}
  InvalidKvScript{}
  InvalidKvFieldCount{}
  InvalidKvProtocol{}
  InvalidKvKey{}
  InvalidKvController{}
  InvalidKvValueEncoding{}
  InvalidKvTags{}
  InvalidKvCiphertext{}
  KvLockMismatch{}
  InvalidKvSignature{}
  KvVerificationLimit{}

type VerifiedGlobalKv is Data:
  VerifiedGlobalKv{token: GlobalKvToken, invoice: Brc43.Invoice43, locking_key: +List<U32>}

def kv_protocol_name.end(rest: +List<U32>, name: Brc43.ProtocolName) -> Result<&2, &2, KvVerificationError, Brc43.ProtocolName>:
  match rest:
    case Nil{}: Done{name}
    case _ : Fail{InvalidKvProtocol{}}

def kv_protocol_name.tail(close: +List<U32>, r: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>) -> Result<&2, &2, KvVerificationError, Brc43.ProtocolName>:
  match close r:
    case 93 <> tail Done{name}: kv_protocol_name.end(Bsv21.skip_ws(tail), name)
    case _ _: Fail{InvalidKvProtocol{}}

def kv_protocol_name(parsed: Maybe<&2, Bsv21.JsonStrOut>) -> Result<&2, &2, KvVerificationError, Brc43.ProtocolName>:
  match parsed:
    case None{}: Fail{InvalidKvProtocol{}}
    case Some{Bsv21.JsonStrOut{bytes, rest}}:
      kv_protocol_name.tail(Bsv21.skip_ws(rest), Brc43.make_protocol_name(Auth.bytes_to_string(bytes)))

def kv_protocol_tuple(separator: +List<U32>, level: Result<&2, &2, Common.Diagnostic, Brc43.SecurityLevel>, key: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, KvVerificationError, Brc43.Invoice43>:
  match separator level key:
    case 44 <> rest Done{security} Done{id}:
      do Result<&2, &2, KvVerificationError, Brc43.Invoice43>:
        protocol : Brc43.ProtocolName <- kv_protocol_name(Bsv21.parse_json_str(Bsv21.skip_ws(rest)))
        return Brc43.Invoice43{security, protocol, id}
    case _ _ Fail{_}: Fail{InvalidKvKey{}}
    case _ _ _: Fail{InvalidKvProtocol{}}

def kv_protocol_level(bytes: +List<U32>, key: +List<U32>) -> Result<&2, &2, KvVerificationError, Brc43.Invoice43>:
  match bytes:
    case level <> rest:
      kv_protocol_tuple(Bsv21.skip_ws(rest), Brc43.parse_security_level_code(level), Common.key_id_or_invalid(key))
    case Nil{}: Fail{InvalidKvProtocol{}}

def kv_protocol_open(bytes: +List<U32>, key: +List<U32>) -> Result<&2, &2, KvVerificationError, Brc43.Invoice43>:
  match bytes:
    case 91 <> rest: kv_protocol_level(Bsv21.skip_ws(rest), key)
    case _: Fail{InvalidKvProtocol{}}

def kv_protocol_invoice(protocol: +List<U32>, key: +List<U32>) -> Result<&2, &2, KvVerificationError, Brc43.Invoice43>:
  kv_protocol_open(Bsv21.skip_ws(protocol), key)

def kv_json_end(bytes: +List<U32>) -> Bool:
  match bytes:
    case Nil{}: True{}
    case _: False{}

type KvTagStep is Data:
  KvTagsInvalid{}
  KvTagsEnd{}
  KvTagsContinue{remaining: +List<U32>}

def kv_tag_end(end: Bool) -> KvTagStep:
  match end:
    case True{}: KvTagsEnd{}
    case False{}: KvTagsInvalid{}

def kv_tag_delimiter(bytes: +List<U32>, scalar_value: Bool) -> KvTagStep:
  match bytes scalar_value:
    case 93 <> end True{}:
      kv_tag_end(kv_json_end(Bsv21.skip_ws(end)))
    case 44 <> another True{}: KvTagsContinue{Bsv21.skip_ws(another)}
    case _ _: KvTagsInvalid{}

def kv_tag_next(parsed: Maybe<&2, Bsv21.JsonStrOut>) -> KvTagStep:
  match parsed:
    case None{}: KvTagsInvalid{}
    case Some{Bsv21.JsonStrOut{tag, rest}}:
      kv_tag_delimiter(Bsv21.skip_ws(rest), Common.utf8_validate(tag))

def kv_tag_loop(fuel: Nat, step: KvTagStep) -> Bool:
  match fuel step:
    case _ KvTagsInvalid{}: False{}
    case _ KvTagsEnd{}: True{}
    case 0n KvTagsContinue{_}: False{}
    case 1n+next KvTagsContinue{rest}:
      kv_tag_loop(next, kv_tag_next(Bsv21.parse_json_str(rest)))

def kv_tags_body(+bytes: +List<U32>) -> Bool:
  match bytes:
    case 93 <> rest: kv_json_end(Bsv21.skip_ws(rest))
    case _: kv_tag_loop(List.length(&2, U32, bytes), KvTagsContinue{bytes})

def kv_tags_open(bytes: +List<U32>) -> Bool:
  match bytes:
    case 91 <> rest: kv_tags_body(Bsv21.skip_ws(rest))
    case _: False{}

def kv_tags_valid(tags: Maybe<&2, +List<U32>>) -> Bool:
  match tags:
    case None{}: True{}
    case Some{bytes}: kv_tags_open(Bsv21.skip_ws(bytes))

def kv_key_first(instructions: +List<Script.Instruction>) -> Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>:
  match instructions:
    case key <> check <> p <> k <> v <> controller <> signature <> Script.ObjectCode{109, d1, False{}} <> Script.ObjectCode{109, d2, False{}} <> Script.ObjectCode{117, d3, False{}} <> Nil{}:
      Extra.recognize_pushdrop_instrs(p <> k <> v <> controller <> signature <> Script.ObjectCode{117, d3, False{}} <> Script.ObjectCode{109, d1, False{}} <> Script.ObjectCode{109, d2, False{}} <> key <> check <> Nil{})
    case key <> check <> p <> k <> v <> controller <> tags <> signature <> Script.ObjectCode{109, d1, False{}} <> Script.ObjectCode{109, d2, False{}} <> Script.ObjectCode{109, d3, False{}} <> Nil{}:
      Extra.recognize_pushdrop_instrs(p <> k <> v <> controller <> tags <> signature <> Script.ObjectCode{109, d1, False{}} <> Script.ObjectCode{109, d2, False{}} <> Script.ObjectCode{109, d3, False{}} <> key <> check <> Nil{})
    case _: Fail{Common.Invalid{"invalid global KV PushDrop envelope"}}

def kv_signature_result(r: Result<&2, &2, Common.Diagnostic, Bool>, verified: VerifiedGlobalKv) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match r:
    case Done{True{}}: Done{verified}
    case _: Fail{InvalidKvSignature{}}

def kv_lock_matches(matches: Bool, +key: +List<U32>, +invoice: Brc43.Invoice43, +token: GlobalKvToken, signature: +List<U32>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match matches:
    case False{}: Fail{KvLockMismatch{}}
    case True{}:
      kv_signature_result(Common.verify_der_ecdsa(Hash.sha256(global_signature_payload(token)), signature, key, False{}), VerifiedGlobalKv{token, invoice, key})

def kv_verify_lock(derived: Result<&2, &2, Common.Diagnostic, +List<U32>>, +lock: +List<U32>, invoice: Brc43.Invoice43, token: GlobalKvToken, signature: +List<U32>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match derived:
    case Fail{_}: Fail{InvalidKvController{}}
    case Done{key}: kv_lock_matches(Common.bytes_eq(key, lock), lock, invoice, token, signature)

def kv_verify_fields(invoice_result: Result<&2, &2, KvVerificationError, Brc43.Invoice43>, identity_ok: Bool, value_ok: Bool, tags_ok: Bool, +token: GlobalKvToken, lock: +List<U32>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match invoice_result identity_ok value_ok tags_ok:
    case Fail{error} _ _ _: Fail{error}
    case Done{_} False{} _ _: Fail{InvalidKvController{}}
    case Done{_} True{} False{} _: Fail{InvalidKvValueEncoding{}}
    case Done{_} True{} True{} False{}: Fail{InvalidKvTags{}}
    case Done{+invoice} True{} True{} True{}:
      match token:
        case GlobalKvToken{_, _, _, controller, _, signature}:
          kv_verify_lock(Brc43.derive_public_key_with_target(Brc43.one_priv_bytes(), invoice, Brc43.Explicit{controller}, False{}), lock, invoice, token, signature)

def kv_verify_token(+token: GlobalKvToken, lock: +List<U32>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match token:
    case GlobalKvToken{protocol, key, value, controller, tags, _}:
      kv_verify_fields(kv_protocol_invoice(protocol, key), Common.sec_compressed_ok(controller), Common.utf8_validate(value), kv_tags_valid(tags), token, lock)

def kv_verified_fields(parsed: Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match parsed:
    case Fail{_}: Fail{InvalidKvScript{}}
    case Done{Extra.PushDropLock{p <> k <> v <> controller <> signature <> Nil{}, Templates.SecPubKey{lock}}}:
      kv_verify_token(GlobalKvToken{p, k, v, controller, None{}, signature}, lock)
    case Done{Extra.PushDropLock{p <> k <> v <> controller <> tags <> signature <> Nil{}, Templates.SecPubKey{lock}}}:
      kv_verify_token(GlobalKvToken{p, k, v, controller, Some{tags}, signature}, lock)
    case Done{_}: Fail{InvalidKvFieldCount{}}

def kv_parse_script(r: Result<&2, &2, Script.ScriptError, Script.Script>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match r:
    case Fail{_}: Fail{InvalidKvScript{}}
    case Done{Script.Script{instructions}}: kv_verified_fields(kv_key_first(instructions))

def kv_output_amount(positive: Bool, fits: Bool, bytes: +List<U32>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match positive fits:
    case False{} _: Fail{InvalidKvValue{}}
    case True{} False{}: Fail{KvVerificationLimit{}}
    case True{} True{}: kv_parse_script(Script.parse_script(bytes))

def kv_output_checked(amount: Result<&2, &2, Tx.TxWireError, U64.U64>, +bytes: +List<U32>) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match amount:
    case Fail{_}: Fail{InvalidKvValue{}}
    case Done{sats}: kv_output_amount(notb(U64.is_zero(sats)), Nat.is_le(List.length(&2, U32, bytes), 1048576n), bytes)

def verify_global_kv_output(+output: Tx.TxOutBytes) -> Result<&2, &2, KvVerificationError, VerifiedGlobalKv>:
  match output:
    case Tx.TxOutBytes{_, script}: kv_output_checked(Tx.sat64(output), script)

# Exact tuple reads compose BRC-24 output evidence with BRC-35 token checks.
# An authenticated token for another tuple is irrelevant to this lookup.
type KvReadScope is Data:
  KvReadScope{protocol_id: +List<U32>, key: +List<U32>, controller: +List<U32>}

type VerifiedKvLookupEntry is Data:
  VerifiedKvLookupEntry{txid: +List<U32>, output_index: U32, verified: VerifiedGlobalKv}

type KvLookupError is Data:
  KvLookupInvalidScope{error: KvVerificationError}
  KvLookupInvalidEvidence{error: Core.LookupVerificationError}

def kv_same_invoice(a: Brc43.Invoice43, b: Brc43.Invoice43) -> Bool:
  match a b:
    case Brc43.Invoice43{level, name, Common.KeyId{key}} Brc43.Invoice43{want_level, want_name, Common.KeyId{want_key}}:
      U32.is_eq(Brc43.level_byte(level), Brc43.level_byte(want_level)) &&
        Common.bytes_eq(Brc43.protocol_name_bytes(name), Brc43.protocol_name_bytes(want_name)) &&
        Common.bytes_eq(key, want_key)

def kv_lookup_match(matches: Bool, entry: VerifiedKvLookupEntry) -> Maybe<&2, VerifiedKvLookupEntry>:
  match matches:
    case True{}: Some{entry}
    case False{}: None{}

def kv_lookup_entry(result: Result<&2, &2, KvVerificationError, VerifiedGlobalKv>, invoice: Brc43.Invoice43, controller: +List<U32>, txid: +List<U32>, index: U32) -> Maybe<&2, VerifiedKvLookupEntry>:
  match result:
    case Fail{_}: None{}
    case Done{+verified}:
      match verified:
        case VerifiedGlobalKv{GlobalKvToken{_, _, _, signer, _, _}, actual, _}:
          kv_lookup_match(kv_same_invoice(actual, invoice) && Common.bytes_eq(signer, controller),
            VerifiedKvLookupEntry{txid, index, verified})

def kv_lookup_add(found: Maybe<&2, VerifiedKvLookupEntry>, entries: +List<VerifiedKvLookupEntry>) -> +List<VerifiedKvLookupEntry>:
  match found:
    case None{}: entries
    case Some{entry}: entry <> entries

def kv_lookup_entries(outputs: +List<Core.VerifiedLookupOutput>, +invoice: Brc43.Invoice43, +controller: +List<U32>, entries: +List<VerifiedKvLookupEntry>) -> +List<VerifiedKvLookupEntry>:
  match outputs:
    case Nil{}: List.reverse(&2, VerifiedKvLookupEntry, entries)
    case Core.VerifiedLookupOutput{txid, index, output, _} <> rest:
      +found = kv_lookup_entry(verify_global_kv_output(output), invoice, controller, txid, index)
      kv_lookup_entries(rest, invoice, controller, kv_lookup_add(found, entries))

def kv_lookup_evidence(result: Result<&2, &2, Core.LookupVerificationError, +List<Core.VerifiedLookupOutput>>, invoice: Brc43.Invoice43, controller: +List<U32>) -> Result<&2, &2, KvLookupError, +List<VerifiedKvLookupEntry>>:
  match result:
    case Fail{error}: Fail{KvLookupInvalidEvidence{error}}
    case Done{outputs}: Done{kv_lookup_entries(outputs, invoice, controller, Nil{})}

def kv_lookup_scope(invoice: Result<&2, &2, KvVerificationError, Brc43.Invoice43>, valid_controller: Bool, controller: +List<U32>, answer: Core.LookupAnswer, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KvLookupError, +List<VerifiedKvLookupEntry>>:
  match invoice valid_controller:
    case Fail{error} _: Fail{KvLookupInvalidScope{error}}
    case Done{_} False{}: Fail{KvLookupInvalidScope{InvalidKvController{}}}
    case Done{wanted} True{}: kv_lookup_evidence(Core.verify_lookup_answer(answer, view, policy), wanted, controller)

# The caller selects the expected tuple independently of the response, and
# supplies a trusted chain view. Returned inclusion and signature evidence
# do not assert that an output is currently live.
def verify_global_kv_lookup(scope: KvReadScope, answer: Core.LookupAnswer, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, KvLookupError, +List<VerifiedKvLookupEntry>>:
  match scope:
    case KvReadScope{protocol, key, +controller}:
      kv_lookup_scope(kv_protocol_invoice(protocol, key), Common.sec_compressed_ok(controller), controller, answer, view, policy)

# BRC-35 §§4.4, 4.5. Basket and key scope come from a trusted local wallet
# query. The optional second field has no effect on the local value.
type LocalKvEncoding is Data:
  LocalKvEncrypted{}
  LocalKvPlaintext{}

type LocalKvFields is Data:
  LocalKvFields{value: +List<U32>, locking_key: +List<U32>}

def local_kv_key_first(instructions: +List<Script.Instruction>) -> Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>:
  match instructions:
    case key <> check <> value <> Script.ObjectCode{117, d, False{}} <> Nil{}:
      Extra.recognize_pushdrop_instrs(value <> Script.ObjectCode{117, d, False{}} <> key <> check <> Nil{})
    case key <> check <> value <> opaque <> Script.ObjectCode{109, d, False{}} <> Nil{}:
      Extra.recognize_pushdrop_instrs(value <> opaque <> Script.ObjectCode{109, d, False{}} <> key <> check <> Nil{})
    case _: Fail{Common.Invalid{"invalid local KV PushDrop envelope"}}

def local_kv_fields(parsed: Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>) -> Result<&2, &2, KvVerificationError, LocalKvFields>:
  match parsed:
    case Done{Extra.PushDropLock{value <> Nil{}, Templates.SecPubKey{key}}}:
      Done{LocalKvFields{value, key}}
    case Done{Extra.PushDropLock{value <> _ <> Nil{}, Templates.SecPubKey{key}}}:
      Done{LocalKvFields{value, key}}
    case _: Fail{InvalidKvScript{}}

def local_kv_parse(parsed: Result<&2, &2, Script.ScriptError, Script.Script>) -> Result<&2, &2, KvVerificationError, LocalKvFields>:
  match parsed:
    case Fail{_}: Fail{InvalidKvScript{}}
    case Done{Script.Script{instructions}}: local_kv_fields(local_kv_key_first(instructions))

def local_kv_output(positive: Bool, size_ok: Bool, script: +List<U32>) -> Result<&2, &2, KvVerificationError, LocalKvFields>:
  match positive size_ok:
    case False{} _: Fail{InvalidKvValue{}}
    case True{} False{}: Fail{KvVerificationLimit{}}
    case True{} True{}: local_kv_parse(Script.parse_script(script))

def local_kv_output.amount(amount: Result<&2, &2, Tx.TxWireError, U64.U64>, +script: +List<U32>) -> Result<&2, &2, KvVerificationError, LocalKvFields>:
  match amount:
    case Fail{_}: Fail{InvalidKvValue{}}
    case Done{sats}:
      local_kv_output(notb(U64.is_zero(sats)), Nat.is_le(List.length(&2, U32, script), 2098176n), script)

def local_kv_scope(name: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, key: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, KvVerificationError, Brc43.Invoice43>:
  match name key:
    case Fail{_} _: Fail{InvalidKvProtocol{}}
    case Done{_} Fail{_}: Fail{InvalidKvKey{}}
    case Done{protocol} Done{id}: Done{Brc43.Invoice43{Brc43.Level2{}, protocol, id}}

def local_kv_identity(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match r:
    case Fail{_}: Fail{InvalidKvController{}}
    case Done{key}: Done{key}

def local_kv_utf8(valid: Bool, value: +List<U32>) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match valid:
    case False{}: Fail{InvalidKvValueEncoding{}}
    case True{}: Done{value}

def local_kv_decoded(decoded: Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match decoded:
    case Fail{_}: Fail{InvalidKvCiphertext{}}
    case Done{+value}: local_kv_utf8(Common.utf8_validate(value), value)

def local_kv_open(matches: Bool, encoding: LocalKvEncoding, +value: +List<U32>, identity: +List<U32>, priv: +List<U32>, invoice: Brc43.Invoice43) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match matches encoding:
    case False{} _: Fail{KvLockMismatch{}}
    case True{} LocalKvPlaintext{}: local_kv_utf8(Common.utf8_validate(value), value)
    case True{} LocalKvEncrypted{}: local_kv_decoded(KeyLink.brc2_decrypt(priv, identity, Brc43.invoice43_bytes(invoice), value))

def local_kv_match(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, lock: +List<U32>, encoding: LocalKvEncoding, value: +List<U32>, identity: +List<U32>, priv: +List<U32>, invoice: Brc43.Invoice43) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match r:
    case Fail{_}: Fail{InvalidKvController{}}
    case Done{derived}: local_kv_open(Common.bytes_eq(derived, lock), encoding, value, identity, priv, invoice)

def local_kv_read.fields(fields: LocalKvFields, +invoice: Brc43.Invoice43, +priv: +List<U32>, +identity: +List<U32>, encoding: LocalKvEncoding) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match fields:
    case LocalKvFields{value, lock}:
      local_kv_match(Brc43.derive_public_key_with_target(priv, invoice, Brc43.Explicit{identity}, False{}), lock, encoding, value, identity, priv, invoice)

def read_local_kv_output(context: String, key: String, +priv: +List<U32>, encoding: LocalKvEncoding, +output: Tx.TxOutBytes) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match output:
    case Tx.TxOutBytes{_, script}:
      do Result<&2, &2, KvVerificationError, +List<U32>>:
        fields : LocalKvFields <- local_kv_output.amount(Tx.sat64(output), script)
        invoice : Brc43.Invoice43 <- local_kv_scope(Brc43.make_protocol_name(context), Brc43.make_key_id(key))
        identity : +List<U32> <- local_kv_identity(Brc43.counterparty_sec_bytes(priv, Brc43.Self{}))
        value : +List<U32> <- local_kv_read.fields(fields, invoice, priv, identity, encoding)
        return value

def local_kv_encrypted(r: Result<&2, &2, KeyLink.KeyLinkError, +List<U32>>) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  match r:
    case Fail{_}: Fail{InvalidKvCiphertext{}}
    case Done{ciphertext}: Done{ciphertext}

# The wallet supplies a fresh 32-byte IV. This returns the encrypted
# semantic field for a local PushDrop output.
def encrypt_local_kv_value(context: String, key: String, +priv: +List<U32>, iv: +List<U32>, +value: +List<U32>) -> Result<&2, &2, KvVerificationError, +List<U32>>:
  do Result<&2, &2, KvVerificationError, +List<U32>>:
    plaintext : +List<U32> <- local_kv_utf8(Common.utf8_validate(value), value)
    invoice : Brc43.Invoice43 <- local_kv_scope(Brc43.make_protocol_name(context), Brc43.make_key_id(key))
    identity : +List<U32> <- local_kv_identity(Brc43.counterparty_sec_bytes(priv, Brc43.Self{}))
    ciphertext : +List<U32> <- local_kv_encrypted(KeyLink.brc2_encrypt(priv, identity, Brc43.invoice43_bytes(invoice), iv, plaintext))
    return ciphertext
