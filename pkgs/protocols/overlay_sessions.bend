import Base
import auth.bend as Auth
import auth_real.bend as AuthReal
import common.bend as Common
import bsv21_validate.bend as Bsv21
import overlay_core.bend as Core
import private_remittance.bend as Remittance
import ../crypto/brc43_contract.bend as Brc43
import messages_real.bend as Msg
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage
import ../merkle/bump_wire.bend as BumpWire
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_validate.bend as ReleaseGraph
import ../transactions/beef_wire.bend as ReleaseBeef
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as Prevout
import ../transactions/validate.bend as TxValidate

# ==============================================================================
# BRC-178 / BRC-194 / BRC-196 overlay market and session boundary
# (bsv-plan-cat-overlay-sessions)
# References: ReferenceRepos/BRCs/overlays/0178.md (Race-Settled Collection Markets)
#             ReferenceRepos/BRCs/overlays/0194.md (Overlay Capabilities and
#               Non-Final Proposal Sessions)
#             ReferenceRepos/BRCs/overlays/0196.md (STEAK with POTATOES)
#             ReferenceRepos/ts-stack/packages/overlays (cross-check only)
#
# WHAT THIS MODULE IS
#   * BRC-178 (Race-Settled Collection Markets): the typed client-side
#     boundary — query objects (class, identity keys, threshold/topK bounds,
#     floor fee >= 1, topK >= threshold unless threshold == 1, 32-byte nonce,
#     expiry nonempty), attestation records and their fully specified
#     preimage string, threshold eligibility (`t` DISTINCT host identity keys
#     attesting the same contentHash), arrival-order ranking of attestations,
#     delivery payload verification (SHA-256 + exact size), grant records,
#     and the `/economic/params` advertisement. The square-root payout split
#     is deliberately NOT implemented (binary64 semantics; no IEEE-754
#     sqrt/div exists at this boundary) — see the ledger. Signature checks,
#     payout construction and broadcasts are ports/events.
#   * BRC-194 (Capabilities and Non-Final Proposal Sessions): the capability
#     manifest (version, identity, canonical HTTPS base, chain, services with
#     unique (kind,name), profiles with unique ids, authentication/payment
#     enumerations, positive byte bounds, 1..32 profiles per service, <=256
#     services, issuedAt <= expiresAt, the kind/profile matrix incl. the
#     root-eviction name rule and the 0194 selection registry), the canonical
#     base-URL boundary (HTTPS A-labels, omitted default port, RFC 3986
#     percent escapes uppercase-hex only, no dot segments, no empty intermediate
#     segments, no terminal slash, root path empty, canonical bracketed IPv6;
#     IDNA conversion is the caller's duty), the typed proposal envelope (version, service,
#     chain, policy id/digest, channel, revision/previous contract, author,
#     sorted deduplicated recipients and anchors, operation, issuedAt <
#     expiresAt <= issuedAt + maxLifetimeSeconds), the
#     `active|withdrawn|expired|finalizing|finalization-failed|finalized`
#     state record with validation per state, and the specified pure
#     proposal transitions (absent->active->{withdrawn, expired, finalizing};
#     finalizing->{finalized, finalization-failed}; everything else rejected).
#   * BRC-196 (STEAK with POTATOES): the typed purchase records —
#     PurchaseTerms (the prepare result; recoveryUntil >= purchaseUntil +
#     86400 checked), ReleasePolicy (local-admission | processor-accepted |
#     mined with positive confirmations), ReleaseEvidence (policy-consistent
#     evidence binding incl. checked tipHeight-height+1 >= confirmations),
#     PurchaseSubmit, PurchaseResult (the status-binding matrix from §5:
#     STEAK required only in admitted-delivery-pending/delivery-failed/delivered;
#     potatoes + releaseEvidence exactly in delivered; decision exactly in
#     admission-rejected/delivery-failed; prepared/expired carry no txid and
#     no purchase commitment; post-reservation statuses carry txid, and
#     purchase commitment for the 197 domain), Potatoes body, and the
#     purchase state machine (absent->prepared; prepared->{admission-pending,
#     expired}; admission-pending->{admission-rejected, admitted-delivery-pending};
#     admission-rejected->{admission-pending, admitted-delivery-pending};
#     admitted-delivery-pending->{delivered, delivery-failed};
#     delivered->delivered; all else rejected).
#
# AUTHENTICATION AND ADAPTER INPUTS
#   BRC-178 signed attestations and deliveries use real BRC-77 verification.
#   BRC-194 authenticated packet sessions use real BRC-103/104 transcripts.
#   The caller supplies trusted time, the selected service and profile,
#   and scoped session state. Persist accepted state before acting on it.
#   Transaction evidence, manifest and proposal packet verification,
#   canonical JSON construction and settlement remain caller duties.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type SessionError is Data:
  BadClass{}
  BadClientKey{}
  BadNonce{}
  BadExpires{}
  BadMaxFee{}
  BadFloorFee{}
  BadThreshold{}
  BadTopK{}
  BadHintKey{}
  BadAttestedKey{}
  BadContentHash{}
  BadPayloadSize{}
  BadQuotedFee{}
  BadSignature{}
  BadIdentity{}
  BadBaseUrl{}
  BadPathEscape{}
  BadScheme{}
  BadPort{}
  BadHost{}
  BadIPv6{}
  BadUserInfo{}
  BadChain{}
  BadOutpoint{}
  BadService{}
  BadKind{}
  BadRuleId{}
  BadRulesDigest{}
  BadProfileId{}
  BadAuthentication{}
  BadPayment{}
  BadProfileBounds{}
  BadDuplicateService{}
  BadDuplicateProfile{}
  BadIssuedExpires{}
  BadPolicyId{}
  BadPolicyDigest{}
  BadChannel{}
  BadRevision{}
  BadRecipients{}
  BadAnchors{}
  BadLifetime{}
  BadStatus{}
  BadTransition{}
  BadReleasePolicy{}
  BadEvidence{}
  BadHeights{}
  BadTerms{}
  BadRequestBytes{}
  BadPotatoes{}
  BadRecipient{}
  BadMessageBox{}
  BadRanking{}
  BadGrant{}
  BadParams{}
  BadVersion{}
  BadRequestId{}
  BadServiceBounds{}
  BadCriticalExtension{}
  BadAcquisitionId{}
  BadRequestDigest{}
  BadAssetId{}
  BadTermsDigest{}
  BadEvidenceDigest{}
  BadTimestamp{}

type SessionOk is Data:
  SessionOk{}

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

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  # b in [lo, hi]; wrapping subtraction keeps tiny out-of-range values honest.
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target) && Nat.is_le(target, List.length(&2, U32, bs))

def at_most_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target)

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(target, List.length(&2, U32, bs))

def list_nonempty(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _:
      True{}

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def string_nonempty(+s: String) -> Bool:
  Nat.is_le(1n, string_len_bytes(s))

def string_rest_ascii(+s: String, ok: Bool) -> Bool:
  # printable ASCII 33..126 only (no spaces, no controls, no DEL)
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 33, 126)
          string_rest_ascii(rest, andb(ok, pok))

def string_printable_nonempty(+s: String) -> Bool:
  andb(string_nonempty(s), string_rest_ascii(s, True{}))

def string_text_rest(+s: String, ok: Bool) -> Bool:
  # free text: space (32) through printable tilde (126); no controls, no DEL
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 32, 126)
          string_text_rest(rest, andb(ok, pok))

def string_text_nonempty(+s: String) -> Bool:
  andb(string_nonempty(s), string_text_rest(s, True{}))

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

def cmp_first(c: Cmp) -> Cmp:
  match c:
    case EQ{}:
      EQ{}
    case r:
      r

def cmp_prefer(state: Cmp, c: Cmp) -> Cmp:
  match state:
    case EQ{}:
      c
    case r:
      r

def bytes_cmp_lt_or(acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      LT{}
    case r:
      r

def bytes_cmp_gt_or(acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      GT{}
    case r:
      r

# BRC-194 §6: anchor/recipient order is unsigned bytewise lexicographic from
# the FIRST differing byte; prefixes decide only when both lists are equal up
# to the shorter length. Equal bytes never overwrite an earlier difference.
def bytes_cmp.go(+a: +List<U32>, +b: +List<U32>, acc: Cmp) -> Cmp:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          bytes_cmp_lt_or(acc)
    case +x <> xa:
      match b:
        case Nil{}:
          bytes_cmp_gt_or(acc)
        case +y <> xb:
          bytes_cmp.go(xa, xb, cmp_prefer(acc, U32.cmp(x, y)))

def bytes_cmp(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  bytes_cmp.go(a, b, EQ{})

def cmp_is_lt_bool(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def cmp_is_gt_bool(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def cmp_is_eq_bool(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def prefix_ok(+k: +List<U32>) -> Bool:
  # SEC-1 compressed encoding: prefix 0x02 or 0x03.
  match k:
    case Nil{}:
      False{}
    case +h <> _:
      or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def compressed_key_ok(+k: +List<U32>) -> Bool:
  andb(exactly_n(33n, k), prefix_ok(k))

def hex32_ok(+bs: +List<U32>) -> Bool:
  exactly_n(32n, bs)

def cmp_not_lt(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

def u64_ge(x: U64.U64, y: U64.U64) -> Bool:
  cmp_not_lt(U64.cmp_u64(x, y))

def u64_eq(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_eq_bool(U64.cmp_u64(x, y))

def u64_gt(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_gt_bool(U64.cmp_u64(x, y))

def add_or_err(r: Result<&2, &2, U64.AmountError, U64.U64>, tag: SessionError) -> Result<&2, &2, SessionError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{tag}
    case Done{v}:
      Done{v}

# ==============================================================================
# BRC-178 (Race-Settled Collection Markets) — query records
# ==============================================================================

def class_ok(+s: String) -> Bool:
  String.eq(s, "message-list") || or_bool(String.eq(s, "message-body"), or_bool(String.eq(s, "overlay-lookup"), String.eq(s, "relay-lookup")))

def u32_in_1_64(+x: U32) -> Bool:
  # threshold/topK bounds: 1..64 (BRC-178 / BRC-194 selection registry)
  U32.is_lt(0, x) && U32.is_lt(x, 65)

def fee_order_ok(+max_fee: U64.U64, +floor: U64.U64) -> Bool:
  u64_ge(max_fee, floor)

def u64_floor_ok(+x: U64.U64) -> Bool:
  notb(U64.is_zero(x))

def u32_le(+a: U32, +b: U32) -> Bool:
  U32.is_lt(a, b) || U32.is_eq(a, b)

def topk_sufficient(+k: U32, +t: U32) -> Bool:
  # t >= 1 is enforced by the threshold check; t == 1 lifts the topK >= t rule.
  or_bool(U32.is_eq(t, 1), u32_le(t, k))

def query_topk_ok(+t: U32, +k: U32) -> Bool:
  # topK in 1..64; topK >= t unless t == 1 (BRC-178 §Default parameters).
  andb(u32_in_1_64(k), topk_sufficient(k, t))


# ==============================================================================
# BRC-194 §6 — shared Chain/Outpoint boundary
# ==============================================================================

type Chain is Data:
  Chain{network: String, genesis_hash: +List<U32>}

type Outpoint is Data:
  Outpoint{network: String, genesis_hash: +List<U32>, txid: +List<U32>, output_index: U32}

def chain_pick(n_ok: Bool, g_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match n_ok:
    case False{}:
      Fail{BadChain{}}
    case True{}:
      match g_ok:
        case False{}:
          Fail{BadChain{}}
        case True{}:
          Done{SessionOk{}}

def chain_ok(+c: Chain) -> Result<&2, &2, SessionError, SessionOk>:
  match c:
    case Chain{network, genesis_hash}:
      +n_ok = string_printable_nonempty(network)
      +g_ok = hex32_ok(genesis_hash)
      chain_pick(n_ok, g_ok)

def outpoint_pick(n_ok: Bool, g_ok: Bool, t_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match n_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match g_ok:
        case False{}:
          Fail{BadOutpoint{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadOutpoint{}}
            case True{}:
              Done{SessionOk{}}


def outpoint_ok(+o: Outpoint) -> Result<&2, &2, SessionError, SessionOk>:
  match o:
    case Outpoint{network, genesis_hash, txid, _}:
      +n_ok = string_printable_nonempty(network)
      +g_ok = hex32_ok(genesis_hash)
      +t_ok = hex32_ok(txid)
      outpoint_pick(n_ok, g_ok, t_ok)


def record_network(+o: Outpoint) -> String:
  match o:
    case Outpoint{network, _, _, _}:
      network

def record_genesis(+o: Outpoint) -> +List<U32>:
  match o:
    case Outpoint{_, genesis_hash, _, _}:
      genesis_hash

def record_txid(+o: Outpoint) -> +List<U32>:
  match o:
    case Outpoint{_, _, txid, _}:
      txid

def record_output_index(+o: Outpoint) -> U32:
  match o:
    case Outpoint{_, _, _, output_index}:
      output_index


def finish_lt(state: Cmp) -> Cmp:
  match state:
    case EQ{}:
      LT{}
    case r:
      r

def finish_gt(state: Cmp) -> Cmp:
  match state:
    case EQ{}:
      GT{}
    case r:
      r

def code_of(c: Char) -> U32:
  match c:
    case Chr{x}:
      x

def cmp_chars_codes(c1: Char, c2: Char, state: Cmp) -> Cmp:
  cmp_prefer(state, U32.cmp(code_of(c1), code_of(c2)))

def string_cmp.go(+a: String, +b: String, +state: Cmp) -> Cmp:
  match a b:
    case SNil{} SNil{}:
      state
    case SNil{} _:
      finish_lt(state)
    case _ SNil{}:
      finish_gt(state)
    case SCon{c1, rest1} SCon{c2, rest2}:
      string_cmp.go(rest1, rest2, cmp_chars_codes(c1, c2, state))

def string_cmp(+a: String, +b: String) -> Cmp:
  string_cmp.go(a, b, EQ{})

def anchor_cmp_txid_go(c3: Cmp, +a: Outpoint, +b: Outpoint) -> Cmp:
  match c3:
    case EQ{}:
      U32.cmp(record_output_index(a), record_output_index(b))
    case r:
      r
def anchor_cmp_txid(+a: Outpoint, +b: Outpoint) -> Cmp:
  anchor_cmp_txid_go(bytes_cmp(record_txid(a), record_txid(b)), a, b)
def anchor_cmp_genesis_go(c2: Cmp, +a: Outpoint, +b: Outpoint) -> Cmp:
  match c2:
    case EQ{}:
      anchor_cmp_txid(a, b)
    case r:
      r
def anchor_cmp_genesis(+a: Outpoint, +b: Outpoint) -> Cmp:
  anchor_cmp_genesis_go(bytes_cmp(record_genesis(a), record_genesis(b)), a, b)
def anchor_cmp_go(c1: Cmp, +a: Outpoint, +b: Outpoint) -> Cmp:
  match c1:
    case EQ{}:
      anchor_cmp_genesis(a, b)
    case r:
      r
def cmp_not_gt(c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}
def anchor_cmp(+a: Outpoint, +b: Outpoint) -> Cmp:
  anchor_cmp_go(string_cmp(record_network(a), record_network(b)), a, b)






def anchor_le(+a: Outpoint, +b: Outpoint) -> Bool:
  cmp_not_gt(anchor_cmp(a, b))
def anchor_lt(+a: Outpoint, +b: Outpoint) -> Bool:
  cmp_is_lt_bool(anchor_cmp(a, b))
def anchor_eq(+a: Outpoint, +b: Outpoint) -> Bool:
  cmp_is_eq_bool(anchor_cmp(a, b))




# ==============================================================================
# BRC-194 §6 — canonical base URL boundary
# ==============================================================================


def starts_bytes_go(+pref: +List<U32>, +s: String, ok: Bool) -> Bool:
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
              starts_bytes_go(pt, rest, andb(ok, U32.is_eq(x, p)))

def starts_bytes(+s: String, +pref: +List<U32>) -> Bool:
  starts_bytes_go(pref, s, True{})

def starts_bytes_https_http(+s: String, local_http: Bool) -> Bool:
  match local_http:
    case True{}:
      or_bool(starts_bytes(s, [104, 116, 116, 112, 115, 58, 47, 47]), starts_bytes(s, [104, 116, 116, 112, 58, 47, 47]))
    case False{}:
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

def string_contains_char(+s: String, +code: U32) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          or_bool(U32.is_eq(x, code), string_contains_char(rest, code))

type AuthSplit is Data:
  AuthSplit{authority: String, rest: String}

def authority_scan_go(+s: String, +acc: String) -> AuthSplit:
  match s:
    case SNil{}:
      AuthSplit{acc, SNil{}}
    case SCon{c, rest}:
      match c:
        case Chr{47}:
          AuthSplit{acc, rest}
        case _:
          authority_scan_go(rest, acc ++ SCon{c, SNil{}})

type ColonSplit is Data:
  ColonSplit{before: String, after: Maybe<&2, String>}

def find_first_colon_go(+s: String, +acc: String) -> ColonSplit:
  match s:
    case SNil{}:
      ColonSplit{acc, None{}}
    case SCon{c, rest}:
      match c:
        case Chr{58}:
          ColonSplit{acc, Some{rest}}
        case _:
          find_first_colon_go(rest, acc ++ SCon{c, SNil{}})

def host_char_ok(+x: U32) -> Bool:
  # lowercase A-label charset: a-z, 0-9, '-'
  or_bool(code_in(x, 97, 122), or_bool(code_in(x, 48, 57), U32.is_eq(x, 45)))

def is_alnum(+x: U32) -> Bool:
  # A-label boundary charset: letters and digits (no '-')
  or_bool(code_in(x, 97, 122), code_in(x, 48, 57))

type HostParts is Data:
  HostParts{host: String, port: Maybe<&2, String>}

type LabelSt is Data:
  LabelSt{ok: Bool, len: Nat, good_end: Bool}

def label_valid(ok: Bool, +len: Nat, good_end: Bool) -> Bool:
  andb(andb(ok, Nat.is_le(1n, len)), andb(Nat.is_le(len, 63n), good_end))

def cur_len_gt0(+n: Nat) -> Bool:
  Nat.is_le(1n, n)

def host_scan(+s: String, +ok: Bool, +cur: LabelSt, +total: Nat) -> Bool:
  match s:
    case SNil{}:
      match cur:
        case LabelSt{cur_ok, cur_len, cur_end}:
          andb(ok, label_valid(cur_ok, cur_len, cur_end))
    case SCon{c, rest}:
      match c:
        case Chr{46}:
          match cur:
            case LabelSt{cur_ok, cur_len, cur_end}:
              +label_ok = label_valid(cur_ok, cur_len, cur_end)
              host_scan(rest, andb(ok, label_ok), LabelSt{True{}, 0n, False{}}, (total + 1n : Nat))
        case Chr{x}:
          match cur:
            case LabelSt{cur_ok, cur_len, _}:
              +other_ok = host_char_ok(x)
              +first_ok = or_bool(cur_len_gt0(cur_len), is_alnum(x))
              +end_ok = is_alnum(x)
              host_scan(rest, ok, LabelSt{andb(cur_ok, andb(other_ok, first_ok)), (cur_len + 1n : Nat), end_ok}, (total + 1n : Nat))

def host_scan_total(+s: String, +ok: Bool) -> Bool:
  host_scan(s, ok, LabelSt{True{}, 0n, False{}}, 0n)

def host_ok(+s: String) -> Bool:
  # A-labels: charset per byte, per-label length 1..63, labels start and end
  # with a letter or digit, no empty labels, total <= 253 bytes.
  +total_ok = Nat.is_le(string_len_bytes(s), 253n)
  host_scan_total(s, total_ok)

# --- path: RFC 3986 printable ASCII, '%' uppercase-hex escapes with the
#     forbidden-byte rule, no raw/encoded dot segments, no empty segments,
#     no trailing slash ---

def path_byte_ok(+x: U32) -> Bool:
  andb(code_in(x, 33, 126), notb(U32.is_eq(x, 92)))

def dot_inc_sat(cap: Bool, +dots: Nat) -> Nat:
  match cap:
    case True{}:
      dots
    case False{}:
      (dots + 1n : Nat)

def dot_inc_go(is_dot: Bool, +dots: Nat) -> Nat:
  match is_dot:
    case True{}:
      dot_inc_sat(Nat.is_le(2n, dots), dots)
    case False{}:
      dots

def dot_inc(+dots: Nat, +x: U32) -> Nat:
  dot_inc_go(U32.is_eq(x, 46), dots)

def seg_valid(+len: Nat, +dots: Nat, +other: Bool) -> Bool:
  +nonempty = Nat.is_le(1n, len)
  +dotseg = andb(notb(other), Nat.is_le(len, 2n))
  andb(nonempty, notb(dotseg))

def is_hex_upper(+x: U32) -> Bool:
  or_bool(code_in(x, 48, 57), code_in(x, 65, 70))

def sub_55_or_48(le: Bool, +x: U32) -> U32:
  match le:
    case True{}:
      U32.sub(x, 48)
    case False{}:
      U32.sub(x, 55)

def is_unreserved_byte(+x: U32) -> Bool:
  # RFC 3986 unreserved: A-Z / a-z / 0-9 / '-' '.' '_' '~'
  or_bool(code_in(x, 48, 57),
    or_bool(code_in(x, 65, 90),
      or_bool(code_in(x, 97, 122),
        or_bool(or_bool(U32.is_eq(x, 45), U32.is_eq(x, 46)),
                or_bool(U32.is_eq(x, 95), U32.is_eq(x, 126))))))

def pct_forbidden_val(hi_v: U32, lo_v: U32) -> Bool:
  # NUL, '/', backslash, '.', '%', or any unreserved byte
  +v = (hi_v * 16 + lo_v : U32)
  or_bool(U32.is_eq(v, 0),
    or_bool(U32.is_eq(v, 47),
      or_bool(U32.is_eq(v, 92),
        or_bool(U32.is_eq(v, 46),
          or_bool(U32.is_eq(v, 37),
            is_unreserved_byte(v))))))

def port_digits_ok(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          port_digits_ok(rest, andb(ok, code_in(x, 48, 57)))

def five_cmp_five(d_lt3: Bool, d_eq3: Bool, +e: U32) -> Bool:
  match d_lt3:
    case True{}:
      True{}
    case False{}:
      match d_eq3:
        case False{}:
          False{}
        case True{}:
          code_in(e, 48, 53)

def not_leading_zero(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{Chr{48}, rest}:
      match rest:
        case SNil{}:
          True{}
        case _:
          False{}
    case SCon{_, _}:
      True{}

def port_matches(+p: String, +want: String) -> Bool:
  String.eq(p, want)

def authority_scan(+s: String) -> AuthSplit:
  authority_scan_go(s, SNil{})

def find_first_colon(+s: String) -> ColonSplit:
  find_first_colon_go(s, SNil{})

def split_host_port_finish(+c: ColonSplit) -> HostParts:
  match c:
    case ColonSplit{before, after}:
      HostParts{before, after}

def split_host_port(+s: String) -> HostParts:
  split_host_port_finish(find_first_colon(s))

def hex_digit_val(+x: U32) -> U32:
  +le = code_in(x, 48, 57)
  sub_55_or_48(le, x)

def path_scan(+s: String, +ok: Bool, +seg_len: Nat, +seg_dots: Nat, +seg_other: Bool) -> Bool:
  match s:
    case SNil{}:
      andb(ok, seg_valid(seg_len, seg_dots, seg_other))
    case SCon{c, rest}:
      match c:
        case Chr{47}:
          +v = seg_valid(seg_len, seg_dots, seg_other)
          path_scan(rest, andb(ok, v), 0n, 0n, False{})
        case Chr{37}:
          match rest:
            case SCon{c1, rest2}:
              match c1:
                case Chr{h1}:
                  match rest2:
                    case SCon{c2, rest3}:
                      match c2:
                        case Chr{h2}:
                          +h1_ok = is_hex_upper(h1)
                          +h2_ok = is_hex_upper(h2)
                          +bad = pct_forbidden_val(hex_digit_val(h1), hex_digit_val(h2))
                          path_scan(rest3, andb(ok, andb(andb(h1_ok, h2_ok), notb(bad))), (seg_len + 1n : Nat), seg_dots, True{})
                    case SNil{}:
                      andb(ok, False{})
                case _:
                  path_scan(rest, andb(ok, False{}), (seg_len + 1n : Nat), seg_dots, True{})
            case SNil{}:
              andb(ok, False{})
        case Chr{x}:
          +pok = path_byte_ok(x)
          +dots = dot_inc(seg_dots, x)
          +is_dot = U32.is_eq(x, 46)
          path_scan(rest, andb(ok, pok), (seg_len + 1n : Nat), dots, or_bool(seg_other, notb(is_dot)))

# --- port: digits only, 1..5 chars, no leading zeros, <= 65535;
#     default ports (:443 https, :80 local http) must be omitted ---

def five_cmp_four(c_lt5: Bool, c_eq5: Bool, +d: U32, +e: U32) -> Bool:
  match c_lt5:
    case True{}:
      True{}
    case False{}:
      match c_eq5:
        case False{}:
          False{}
        case True{}:
          +d_lt3 = code_in(d, 48, 50)
          +d_eq3 = U32.is_eq(d, 51)
          five_cmp_five(d_lt3, d_eq3, e)

def five_cmp_three(b_lt5: Bool, b_eq5: Bool, +c: U32, +d: U32, +e: U32) -> Bool:
  match b_lt5:
    case True{}:
      True{}
    case False{}:
      match b_eq5:
        case False{}:
          False{}
        case True{}:
          +c_lt5 = code_in(c, 48, 52)
          +c_eq5 = U32.is_eq(c, 53)
          five_cmp_four(c_lt5, c_eq5, d, e)

def five_cmp_two(a_lt6: Bool, a_eq6: Bool, +b: U32, +c: U32, +d: U32, +e: U32) -> Bool:
  match a_lt6:
    case True{}:
      True{}
    case False{}:
      match a_eq6:
        case False{}:
          False{}
        case True{}:
          +b_lt5 = code_in(b, 48, 52)
          +b_eq5 = U32.is_eq(b, 53)
          five_cmp_three(b_lt5, b_eq5, c, d, e)

def five_cmp_one(+a: U32, +b: U32, +c: U32, +d: U32, +e: U32) -> Bool:
  +a_lt6 = code_in(a, 48, 53)
  +a_eq6 = U32.is_eq(a, 54)
  five_cmp_two(a_lt6, a_eq6, b, c, d, e)

def five_le_4(+a: U32, +b: U32, +c: U32, +d: U32, +rest4: String) -> Bool:
  match rest4:
    case SCon{Chr{e}, SNil{}}:
      five_cmp_one(a, b, c, d, e)
    case _:
      False{}

def five_le_3(+a: U32, +b: U32, +c: U32, +rest3: String) -> Bool:
  match rest3:
    case SCon{Chr{d}, rest4}:
      five_le_4(a, b, c, d, rest4)
    case SNil{}:
      False{}

def five_le_2(+a: U32, +b: U32, +rest2: String) -> Bool:
  match rest2:
    case SCon{Chr{c}, rest3}:
      five_le_3(a, b, c, rest3)
    case SNil{}:
      False{}

def five_le_1(+a: U32, +rest1: String) -> Bool:
  match rest1:
    case SCon{Chr{b}, rest2}:
      five_le_2(a, b, rest2)
    case SNil{}:
      False{}

def five_digit_le_body(+s: String) -> Bool:
  match s:
    case SCon{Chr{a}, rest1}:
      five_le_1(a, rest1)
    case SNil{}:
      False{}

def five_digit_le_go(+s: String) -> Bool:
  match s:
    case _:
      five_digit_le_body(s)

def five_digit_le(+s: String) -> Bool:
  # s is exactly 5 ASCII digits; compare against "65535" digitwise
  match s:
    case _:
      five_digit_le_go(s)

def port_le_65535_go(len: Nat, +s: String) -> Bool:
  match len:
    case 1n:
      True{}
    case 2n:
      True{}
    case 3n:
      True{}
    case 4n:
      True{}
    case 5n:
      five_digit_le(s)
    case _:
      False{}

def port_le_65535(+s: String) -> Bool:
  port_le_65535_go(string_len_bytes(s), s)

def port_ok_go(len_ok: Bool, digits_ok: Bool, nz_ok: Bool, +s: String) -> Bool:
  match len_ok:
    case False{}:
      False{}
    case True{}:
      match digits_ok:
        case False{}:
          False{}
        case True{}:
          match nz_ok:
            case False{}:
              False{}
            case True{}:
              port_le_65535(s)

def port_ok(+s: String) -> Bool:
  # digits only, 1..5 chars, no leading zeros, <= 65535
  +len = string_len_bytes(s)
  +len_ok = andb(Nat.is_le(1n, len), Nat.is_le(len, 5n))
  +digits_ok = port_digits_ok(s, True{})
  +nz_ok = not_leading_zero(s)
  port_ok_go(len_ok, digits_ok, nz_ok, s)


# ==============================================================================
# BRC-194 §6 — canonical base URL top-level validator
# ==============================================================================

def canonical_default_port_ok(+port: String, is_https: Bool) -> Bool:
  match is_https:
    case True{}:
      notb(String.eq(port, "443"))
    case False{}:
      notb(String.eq(port, "80"))

def canonical_path_pick(ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      Fail{BadPathEscape{}}

def canonical_path_scan(+path: String) -> Result<&2, &2, SessionError, SessionOk>:
  canonical_path_pick(path_scan(path, True{}, 0n, 0n, False{}))

def canonical_path_start(empty: Bool, +path: String) -> Result<&2, &2, SessionError, SessionOk>:
  match empty:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      canonical_path_scan(path)

def canonical_path(+path: String) -> Result<&2, &2, SessionError, SessionOk>:
  # empty canonical path (root) is fine; a path that does not end with '/'
  # is fine; otherwise it must pass the path scan.
  +len = string_len_bytes(path)
  +empty = Nat.is_le(len, 0n)
  canonical_path_start(empty, path)

def canonical_path_check(host_ok: Bool, +path: String) -> Result<&2, &2, SessionError, SessionOk>:
  match host_ok:
    case False{}:
      Fail{BadHost{}}
    case True{}:
      canonical_path(path)

def canonical_port_finish(port_ok: Bool, default_ok: Bool, +path: String) -> Result<&2, &2, SessionError, SessionOk>:
  match port_ok:
    case False{}:
      Fail{BadPort{}}
    case True{}:
      match default_ok:
        case False{}:
          Fail{BadPort{}}
        case True{}:
          canonical_path(path)

def canonical_port_check(host_ok: Bool, +port: String, +path: String, is_https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match host_ok:
    case False{}:
      Fail{BadHost{}}
    case True{}:
      +port_ok = port_ok(port)
      +port_default_ok = canonical_default_port_ok(port, is_https)
      canonical_port_finish(port_ok, port_default_ok, path)

def canonical_authority_port(+host: String, port: Maybe<&2, String>, +path: String, is_https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match port:
    case None{}:
      canonical_path_check(host_ok(host), path)
    case Some{p}:
      canonical_port_check(host_ok(host), p, path, is_https)

def canonical_authority_split(parts: HostParts, +path: String, is_https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match parts:
    case HostParts{host, port}:
      canonical_authority_port(host, port, path, is_https)


# BRC-194 §6 / RFC 5952. Decode the literal separately from its URI port.
type Ipv6Split is Data:
  Ipv6Split{prefix: String, suffix: Maybe<&2, String>}

def ipv6_split(text: String, prefix: String) -> Ipv6Split:
  match text:
    case SNil{}: Ipv6Split{prefix, None{}}
    case SCon{Chr{58}, SCon{Chr{58}, rest}}: Ipv6Split{prefix, Some{rest}}
    case SCon{c, rest}: ipv6_split(rest, prefix ++ SCon{c, SNil{}})

def ipv6_digit(+c: U32) -> Bool:
  code_in(c, 48, 57) || code_in(c, 97, 102)

def ipv6_word_chars(text: String, valid: Bool) -> Bool:
  match text:
    case SNil{}: valid
    case SCon{Chr{c}, tail}: ipv6_word_chars(tail, valid && ipv6_digit(c))

def ipv6_word_value(text: String, +acc: U32) -> U32:
  match text:
    case SNil{}: acc
    case SCon{Chr{c}, tail}: ipv6_word_value(tail, U32.add(U32.mul(acc, 16), Bsv21.hex_any_val(c)))

def ipv6_word_ok(+text: String) -> Bool:
  not_leading_zero(text) && Nat.is_le(string_len_bytes(text), 4n) && ipv6_word_chars(text, True{})

type Ipv6Words is Data:
  Ipv6Words{words: +List<U32>, count: Nat}

def ipv6_split_word_ok(split: ColonSplit) -> Bool:
  match split:
    case ColonSplit{word, _}: ipv6_word_ok(word)

def ipv6_read_words(fuel: Nat, split: ColonSplit, reversed: +List<U32>, +count: Nat, ok: Bool) -> Maybe<&2, Ipv6Words>:
  match fuel split ok:
    case 1n+_ ColonSplit{word, None{}} True{}:
      Some{Ipv6Words{Bytes.reverse(ipv6_word_value(word, 0) <> reversed), (count + 1n : Nat)}}
    case 1n+p ColonSplit{word, Some{tail}} True{}:
      +next : ColonSplit = find_first_colon(tail)
      ipv6_read_words(p, next, ipv6_word_value(word, 0) <> reversed, (count + 1n : Nat), ipv6_split_word_ok(next))
    case _ _ _: None{}

def ipv6_side(text: String) -> Maybe<&2, Ipv6Words>:
  match text:
    case SNil{}: Some{Ipv6Words{Nil{}, 0n}}
    case SCon{c, tail}:
      +split : ColonSplit = find_first_colon(SCon{c, tail})
      ipv6_read_words(8n, split, Nil{}, 0n, ipv6_split_word_ok(split))

type Ipv6Gap is Data:
  Ipv6Gap{start: Nat, width: Nat}

def ipv6_next_zero(words: +List<U32>) -> Bool:
  match words:
    case Nil{}: False{}
    case w <> _: U32.is_eq(w, 0)

def ipv6_gap_choose(longer: Bool, old: Ipv6Gap, start: Nat, width: Nat) -> Ipv6Gap:
  match longer:
    case True{}: Ipv6Gap{start, width}
    case False{}: old

def ipv6_longer_gap(+old: Ipv6Gap, start: Nat, +width: Nat) -> Ipv6Gap:
  match old:
    case Ipv6Gap{_, previous}: ipv6_gap_choose(Nat.is_lt(previous, width), old, start, width)

def ipv6_find_gap(words: +List<U32>, +pos: Nat, +run_start: Nat, run_width: Nat, best: Ipv6Gap, zero: Bool) -> Ipv6Gap:
  match words zero:
    case Nil{} _: best
    case Con{_, +tail} False{}:
      ipv6_find_gap(tail, (pos + 1n : Nat), (pos + 1n : Nat), 0n, best, ipv6_next_zero(tail))
    case Con{_, +tail} True{}:
      +width = (run_width + 1n : Nat)
      ipv6_find_gap(tail, (pos + 1n : Nat), run_start, width, ipv6_longer_gap(best, run_start, width), ipv6_next_zero(tail))

def ipv6_gap_matches(best: Ipv6Gap, start: Nat, +width: Nat, compressed: Bool) -> Bool:
  match best compressed:
    case Ipv6Gap{_, best_width} False{}: Nat.is_le(best_width, 1n)
    case Ipv6Gap{best_start, best_width} True{}:
      Nat.is_le(2n, width) && Nat.is_eq(width, best_width) && Nat.is_eq(start, best_start)

def ipv6_ipv4_prefix(words: +List<U32>) -> Bool:
  match words:
    case 0 <> (0 <> (0 <> (0 <> (0 <> (65535 <> _))))): True{}
    case 0 <> (0 <> (0 <> (0 <> (65535 <> (0 <> _))))): True{}
    case _: False{}

def ipv6_hex_canonical(+words: +List<U32>, start: Nat, width: Nat, compressed: Bool) -> Bool:
  notb(ipv6_ipv4_prefix(words)) &&
    ipv6_gap_matches(ipv6_find_gap(words, 0n, 0n, 0n, Ipv6Gap{0n, 0n}, ipv6_next_zero(words)), start, width, compressed)

def ipv6_fill_gap(n: Nat, tail: +List<U32>) -> +List<U32>:
  match n:
    case 0n: tail
    case 1n+p: ipv6_fill_gap(p, 0 <> tail)

def ipv6_join(fits: Bool, start: Nat, +width: Nat, left: +List<U32>, right: +List<U32>) -> Bool:
  match fits:
    case False{}: False{}
    case True{}: ipv6_hex_canonical(List.append(&2, U32, left, ipv6_fill_gap(width, right)), start, width, True{})

def ipv6_compressed(left: Maybe<&2, Ipv6Words>, right: Maybe<&2, Ipv6Words>) -> Bool:
  match left right:
    case Some{Ipv6Words{a, +m}} Some{Ipv6Words{b, n}}:
      +count = (m + n : Nat)
      ipv6_join(Nat.is_le(count, 6n), m, Nat.sub(8n, count), a, b)
    case _ _: False{}

def ipv6_uncompressed(value: Maybe<&2, Ipv6Words>) -> Bool:
  match value:
    case Some{Ipv6Words{words, 8n}}: ipv6_hex_canonical(words, 0n, 0n, False{})
    case _: False{}

def ipv6_check_split(parts: Ipv6Split) -> Bool:
  match parts:
    case Ipv6Split{prefix, None{}}: ipv6_uncompressed(ipv6_side(prefix))
    case Ipv6Split{prefix, Some{suffix}}: ipv6_compressed(ipv6_side(prefix), ipv6_side(suffix))

# RFC 5952 §5 uses dotted IPv4 for the mapped and translated /96 prefixes.
# The prefix is already in its maximal compressed spelling.
type Ipv4Part is Data:
  Ipv4Part{part: String, rest: Maybe<&2, String>}

def ipv4_split(text: String, part: String) -> Ipv4Part:
  match text:
    case SNil{}: Ipv4Part{part, None{}}
    case SCon{Chr{46}, tail}: Ipv4Part{part, Some{tail}}
    case SCon{c, tail}: ipv4_split(tail, part ++ SCon{c, SNil{}})

def ipv4_decimal_ok(parsed: Result<&2, &2, Bsv21.Bsv21ValidError, U64.U64>) -> Bool:
  match parsed:
    case Done{U64.U64{n, 0}}: U32.is_le(n, 255)
    case _: False{}

def ipv4_octet(+octet: String) -> Bool:
  Nat.is_le(string_len_bytes(octet), 3n) &&
    ipv4_decimal_ok(Bsv21.parse_decimal_u64_strict(Auth.string_to_bytes(octet)))

def ipv4_dotted(fuel: Nat, part: Ipv4Part) -> Bool:
  match fuel part:
    case 1n+0n Ipv4Part{octet, None{}}: ipv4_octet(octet)
    case 1n+p Ipv4Part{octet, Some{tail}}: ipv4_octet(octet) && ipv4_dotted(p, ipv4_split(tail, SNil{}))
    case _ _: False{}

def ipv6_mixed_suffix(+text: String) -> Bool:
  match text:
    case SCon{Chr{48}, SCon{Chr{58}, rest}}: ipv4_dotted(4n, ipv4_split(rest, SNil{}))
    case _: ipv4_dotted(4n, ipv4_split(text, SNil{}))

def ipv6_mixed(text: String) -> Bool:
  match text:
    case SCon{Chr{58}, SCon{Chr{58}, SCon{Chr{102}, SCon{Chr{102}, SCon{Chr{102}, SCon{Chr{102}, SCon{Chr{58}, rest}}}}}}}:
      ipv6_mixed_suffix(rest)
    case _: False{}

def ipv6_address_ok(+text: String) -> Bool:
  ipv6_check_split(ipv6_split(text, SNil{})) || ipv6_mixed(text)

type Ipv6Authority is Data:
  Ipv6Authority{literal: String, suffix: String}
  Ipv6MissingClose{}

def ipv6_close(text: String, literal: String) -> Ipv6Authority:
  match text:
    case SNil{}: Ipv6MissingClose{}
    case SCon{Chr{93}, rest}: Ipv6Authority{literal, rest}
    case SCon{c, rest}: ipv6_close(rest, literal ++ SCon{c, SNil{}})

def ipv6_authority_tail(tail: String, ok: Bool, path: String, https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match tail ok:
    case _ False{}: Fail{BadIPv6{}}
    case SNil{} True{}: canonical_path(path)
    case SCon{Chr{58}, port} True{}: canonical_port_check(True{}, port, path, https)
    case _ True{}: Fail{BadIPv6{}}

def ipv6_authority_finish(parts: Ipv6Authority, path: String, https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match parts:
    case Ipv6MissingClose{}: Fail{BadIPv6{}}
    case Ipv6Authority{literal, suffix}: ipv6_authority_tail(suffix, ipv6_address_ok(literal), path, https)

def canonical_ipv6_authority(authority: String, path: String, https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match authority:
    case SCon{Chr{91}, rest}: ipv6_authority_finish(ipv6_close(rest, SNil{}), path, https)
    case _: Fail{BadIPv6{}}

def canonical_authority_route(is_ipv6: Bool, +authority: String, +path: String, is_https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match is_ipv6:
    case True{}:
      canonical_ipv6_authority(authority, path, is_https)
    case False{}:
      +host_parts = split_host_port(authority)
      canonical_authority_split(host_parts, path, is_https)

def canonical_authority(+authority: String, +path: String, is_https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  +is_ipv6 = starts_bytes(authority, [91])
  canonical_authority_route(is_ipv6, authority, path, is_https)

def canonical_host_steps.root(has_slash: Bool, authority: String, is_https: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match has_slash:
    case True{}: Fail{BadPathEscape{}}
    case False{}: canonical_authority(authority, SNil{}, is_https)

def canonical_host_steps(split: AuthSplit, is_https: Bool, rest: String) -> Result<&2, &2, SessionError, SessionOk>:
  match split:
    case AuthSplit{authority, SNil{}}:
      canonical_host_steps.root(string_contains_char(rest, 47), authority, is_https)
    case AuthSplit{authority, path}: canonical_authority(authority, path, is_https)

def canonical_host_path(+s: String, is_https: Bool, +pfx_len: Nat) -> Result<&2, &2, SessionError, SessionOk>:
  +rest = string_drop_n(pfx_len, s)
  +split = authority_scan(rest)
  canonical_host_steps(split, is_https, rest)

def canonical_scheme_go(pfx_ok: Bool, is_https: Bool, +s: String) -> Result<&2, &2, SessionError, SessionOk>:
  match pfx_ok:
    case False{}:
      Fail{BadScheme{}}
    case True{}:
      match is_https:
        case True{}:
          canonical_host_path(s, True{}, 8n)
        case False{}:
          canonical_host_path(s, False{}, 7n)

def canonical_scheme_pick(+s: String, local_http: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  +pfx_ok = starts_bytes_https_http(s, local_http)
  +is_https = starts_bytes(s, [104, 116, 116, 112, 115, 58, 47, 47])
  canonical_scheme_go(pfx_ok, is_https, s)

def canonical_base_steps(len_ok: Bool, has_q: Bool, has_hash: Bool, has_at: Bool, +s: String, local_http: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match len_ok:
    case False{}:
      Fail{BadBaseUrl{}}
    case True{}:
      match has_q:
        case True{}:
          Fail{BadBaseUrl{}}
        case False{}:
          match has_hash:
            case True{}:
              Fail{BadBaseUrl{}}
            case False{}:
              match has_at:
                case True{}:
                  Fail{BadUserInfo{}}
                case False{}:
                  canonical_scheme_pick(s, local_http)

def canonical_base_ok(+s: String, local_http: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  # Canonical bases are ASCII URI strings, at most 2048 bytes (checked), with:
  #   scheme https (or http for a local development preset), lowercase host
  #   labels, omitted default port, no userinfo/query/fragment, a path with no
  #   trailing slash or dot segments; percent escapes uppercase hex; and
  #   canonical bracketed IPv6 literals.
  +len_ok = Nat.is_le(string_len_bytes(s), 2048n)
  +has_q = string_contains_char(s, 63)
  +has_hash = string_contains_char(s, 35)
  +has_at = string_contains_char(s, 64)
  canonical_base_steps(len_ok, has_q, has_hash, has_at, s, local_http)

def two_pow_32() -> Nat:
  (4294967295n + 1n : Nat)

type SizeDiv10 is Data:
  SizeDiv10{quotient: U64.U64, digit: U32}

# Divide four base-65536 limbs by ten. Each partial dividend fits in U32
# because the remainder carried from the preceding limb is at most nine.
def size_div10(+lo: U32, +hi: U32) -> SizeDiv10:
  +part3 = U32.shrn(hi, 16n)
  +part2 = U32.add(U32.shln(U32.mod(part3, 10), 16n), U32.and(hi, 65535))
  +part1 = U32.add(U32.shln(U32.mod(part2, 10), 16n), U32.shrn(lo, 16n))
  +part0 = U32.add(U32.shln(U32.mod(part1, 10), 16n), U32.and(lo, 65535))
  +next_lo = U32.or(U32.shln(U32.div(part1, 10), 16n), U32.div(part0, 10))
  +next_hi = U32.or(U32.shln(U32.div(part3, 10), 16n), U32.div(part2, 10))
  SizeDiv10{U64.U64{next_lo, next_hi}, U32.mod(part0, 10)}

def size_div10_quotient(+qr: SizeDiv10) -> U64.U64:
  match qr:
    case SizeDiv10{q, _}:
      q

def size_div10_prepend(+qr: SizeDiv10, +suffix: String) -> String:
  match qr:
    case SizeDiv10{_, digit}:
      SCon{Chr{U32.add(48, digit)}, suffix}

def u64_hi_zero(+x: U64.U64) -> Bool:
  match x:
    case U64.U64{_, hi}:
      U32.is_eq(hi, 0)

def size_decimal.go(+steps: Nat, +pending: U64.U64, +suffix: String, stopped: Bool) -> String:
  match steps pending stopped:
    case _ U64.U64{lo, _} True{}:
      U32.show(lo) ++ suffix
    case 1n+rest U64.U64{+lo, +hi} False{}:
      +qr = size_div10(lo, hi)
      +quotient = size_div10_quotient(qr)
      size_decimal.go(rest, quotient, size_div10_prepend(qr, suffix), u64_hi_zero(quotient))
    case 0n _ False{}:
      suffix

def size_decimal(+size: U64.U64) -> String:
  # Ten divisions reduce even the largest U64 to a value below 2^32.
  size_decimal.go(10n, size, "", u64_hi_zero(size))

def u64_of_nat_check(ok: Bool, +n: Nat) -> Maybe<&2, U64.U64>:
  match ok:
    case True{}:
      Some{U64.U64{U32.from_nat(Nat.mod(n, two_pow_32())), U32.from_nat(Nat.div(n, two_pow_32()))}}
    case False{}:
      None{}

def u64_of_nat(+n: Nat) -> Maybe<&2, U64.U64>:
  +q = Nat.div(n, two_pow_32())
  u64_of_nat_check(Nat.is_le(q, 4294967295n), n)

def length_eq_u64_pick(+m: Maybe<&2, U64.U64>, +target: U64.U64) -> Bool:
  match m:
    case Some{l}:
      u64_eq(l, target)
    case None{}:
      False{}

def length_eq_u64(+bs: +List<U32>, +target: U64.U64) -> Bool:
  length_eq_u64_pick(u64_of_nat(List.length(&2, U32, bs)), target)

# ==============================================================================
# BRC-178 (Race-Settled Collection Markets) — query records
# ==============================================================================

def hints_ok(+xs: +List<+List<U32>>) -> Bool:
  # hostSetHint entries: optional host identity keys, each SEC-1 compressed
  match xs:
    case Nil{}:
      True{}
    case +x <> rest:
      andb(compressed_key_ok(x), hints_ok(rest))

def query_fee_ok(+max_fee: U64.U64, +floor_fee: U64.U64) -> Bool:
  u64_ge(max_fee, floor_fee)

def floor_fee_ok(+floor_fee: U64.U64) -> Bool:
  u64_floor_ok(floor_fee)

type MarketQuery is Data:
  # BRC-178 §Query identifier. `expires` is an ISO 8601 string (carried
  # opaquely; full RFC 3339 validation is a host duty — see ledger). `raceMs`
  # has no specified bound (see ledger). `nonce` is 32 bytes hex. `params`
  # are fixed to BRC-33 message-box fields.
  MarketQuery{class: String, client: +List<U32>, host_set_hint: +List<+List<U32>>, recipient: +List<U32>, message_box: String, max_fee: U64.U64, floor_fee: U64.U64, threshold: U32, top_k: U32, race_ms: U32, expires: String, nonce: +List<U32>}

def market_query_pick(cl_ok: Bool, c_ok: Bool, h_ok: Bool, r_ok: Bool, mb_ok: Bool, fl_ok: Bool, fee_ok: Bool, t_ok: Bool, k_ok: Bool, e_ok: Bool, n_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match cl_ok:
    case False{}:
      Fail{BadClientKey{}}
    case True{}:
      match c_ok:
        case False{}:
          Fail{BadClass{}}
        case True{}:
          match h_ok:
            case False{}:
              Fail{BadHintKey{}}
            case True{}:
              match r_ok:
                case False{}:
                  Fail{BadRecipient{}}
                case True{}:
                  match mb_ok:
                    case False{}:
                      Fail{BadMessageBox{}}
                    case True{}:
                      match fl_ok:
                        case False{}:
                          Fail{BadFloorFee{}}
                        case True{}:
                          match fee_ok:
                            case False{}:
                              Fail{BadMaxFee{}}
                            case True{}:
                              match t_ok:
                                case False{}:
                                  Fail{BadThreshold{}}
                                case True{}:
                                  match k_ok:
                                    case False{}:
                                      Fail{BadTopK{}}
                                    case True{}:
                                      match e_ok:
                                        case False{}:
                                          Fail{BadExpires{}}
                                        case True{}:
                                          match n_ok:
                                            case False{}:
                                              Fail{BadNonce{}}
                                            case True{}:
                                              Done{SessionOk{}}

def market_query_ok(+q: MarketQuery) -> Result<&2, &2, SessionError, SessionOk>:
  match q:
    case MarketQuery{class, client, host_set_hint, recipient, message_box, max_fee, floor_fee, threshold, top_k, _, expires, nonce}:
      +c_ok = class_ok(class)
      +cl_ok = compressed_key_ok(client)
      +h_ok = hints_ok(host_set_hint)
      +r_ok = compressed_key_ok(recipient)
      +mb_ok = string_printable_nonempty(message_box)
      +fl_ok = floor_fee_ok(floor_fee)
      +fee_ok = query_fee_ok(max_fee, floor_fee)
      +t_ok = u32_in_1_64(threshold)
      +k_ok = query_topk_ok(threshold, top_k)
      +e_ok = string_printable_nonempty(expires)
      +n_ok = hex32_ok(nonce)
      market_query_pick(cl_ok, c_ok, h_ok, r_ok, mb_ok, fl_ok, fee_ok, t_ok, k_ok, e_ok, n_ok)

# ==============================================================================
# BRC-178 — attestation records and the preimage string
# ==============================================================================

type Attestation is Data:
  # BRC-178 §Attestation payload. `attested_at` is host-claimed and untrusted
  # for ranking (carried opaquely). `signature` is a BRC-77 packet signature
  # by `host`; verify_market_attestation checks its signed preimage.
  Attestation{packet_type: String, query_id: +List<U32>, host: +List<U32>, content_hash: +List<U32>, payload_size: U64.U64, quoted_fee_sats: U64.U64, attested_at: String, signature: +List<U32>}

def attestation_type_ok(+s: String) -> Bool:
  String.eq(s, "attest")

def attestation_pick(t_ok: Bool, q_ok: Bool, h_ok: Bool, c_ok: Bool, f_ok: Bool, a_ok: Bool, s_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match t_ok:
    case False{}:
      Fail{BadClass{}}
    case True{}:
      match q_ok:
        case False{}:
          Fail{BadNonce{}}
        case True{}:
          match h_ok:
            case False{}:
              Fail{BadAttestedKey{}}
            case True{}:
              match c_ok:
                case False{}:
                  Fail{BadContentHash{}}
                case True{}:
                  match f_ok:
                    case False{}:
                      Fail{BadQuotedFee{}}
                    case True{}:
                      match a_ok:
                        case False{}:
                          Fail{BadTimestamp{}}
                        case True{}:
                          match s_ok:
                            case False{}:
                              Fail{BadSignature{}}
                            case True{}:
                              Done{SessionOk{}}

def attestation_ok(+a: Attestation) -> Result<&2, &2, SessionError, SessionOk>:
  match a:
    case Attestation{packet_type, query_id, host, content_hash, _, quoted_fee_sats, attested_at, signature}:
      +t_ok = attestation_type_ok(packet_type)
      +q_ok = hex32_ok(query_id)
      +h_ok = compressed_key_ok(host)
      +c_ok = hex32_ok(content_hash)
      # payload_size is a payload byte count; any U64 is structurally fine.
      +f_ok = u64_floor_ok(quoted_fee_sats)
      +a_ok = string_printable_nonempty(attested_at)
      +s_ok = list_nonempty(signature) && Common.bytes_ok(signature)
      attestation_pick(t_ok, q_ok, h_ok, c_ok, f_ok, a_ok, s_ok)

def hex_encode(+bs: +List<&2, U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      Bytes.byte_hex(h) ++ hex_encode(t)

def attestation_preimage(+query_id: +List<U32>, +host: +List<U32>, +content_hash: +List<U32>, +payload_size: U64.U64) -> String:
  # BRC-178 §Attestation preimage: UTF-8 lines joined by '\n', no trailing
  # separator. queryId/host/contentHash are the lowercase hex strings the
  # host received; payloadSize is rendered in decimal.
  "BRC-178 attestation\n" ++ hex_encode(query_id) ++ "\n" ++ hex_encode(host) ++ "\n" ++ hex_encode(content_hash) ++ "\n" ++ size_decimal(payload_size)

# ==============================================================================
# BRC-178 — delivery records and complete-payload integrity
# ==============================================================================

type Delivery is Data:
  # BRC-178 §Host collect response. `supplement` (BEEF etc.) is out of the
  # hashed preimage and carried opaquely via the omitted field — see ledger.
  # `signature` is a BRC-77 packet signature by `host` over the delivery
  # preimage checked by verify_market_delivery.
  Delivery{packet_type: String, query_id: +List<U32>, host: +List<U32>, content_hash: +List<U32>, payload_size: U64.U64, payload: +List<U32>, signature: +List<U32>}

def delivery_type_ok(+s: String) -> Bool:
  String.eq(s, "payload")

def delivery_pick(t_ok: Bool, q_ok: Bool, h_ok: Bool, c_ok: Bool, sig_ok: Bool, len_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match t_ok:
    case False{}:
      Fail{BadClass{}}
    case True{}:
      match q_ok:
        case False{}:
          Fail{BadNonce{}}
        case True{}:
          match h_ok:
            case False{}:
              Fail{BadAttestedKey{}}
            case True{}:
              match c_ok:
                case False{}:
                  Fail{BadContentHash{}}
                case True{}:
                      match sig_ok:
                        case False{}:
                          Fail{BadSignature{}}
                        case True{}:
                          match len_ok:
                            case False{}:
                              Fail{BadPayloadSize{}}
                            case True{}:
                              Done{SessionOk{}}

def delivery_ok(+d: Delivery) -> Result<&2, &2, SessionError, SessionOk>:
  match d:
    case Delivery{packet_type, query_id, host, content_hash, payload_size, payload, signature}:
      +t_ok = delivery_type_ok(packet_type)
      +q_ok = hex32_ok(query_id)
      +h_ok = compressed_key_ok(host)
      +c_ok = hex32_ok(content_hash)
      # payload_size is a payload byte count; must equal the payload length.
      +sig_ok = list_nonempty(signature) && Common.bytes_ok(signature)
      +len_ok = length_eq_u64(payload, payload_size) && Common.bytes_ok(payload)
      delivery_pick(t_ok, q_ok, h_ok, c_ok, sig_ok, len_ok)

def delivery_hash_ok(+content_hash: +List<U32>, +payload: +List<U32>) -> Bool:
  # The client MUST hash the entire received payload; a prefix never suffices.
  Common.bytes_ok(payload) && Common.hash32_ok(content_hash) && bytes_eq(Hash.sha256(payload), content_hash)

def delivery_preimage(+query_id: +List<U32>, +host: +List<U32>, +content_hash: +List<U32>, +payload_size: U64.U64) -> String:
  # BRC-178 §Delivery preimage: same shape as the attestation preimage with a
  # different leading tag, so one cannot be replayed as the other.
  "BRC-178 payload\n" ++ hex_encode(query_id) ++ "\n" ++ hex_encode(host) ++ "\n" ++ hex_encode(content_hash) ++ "\n" ++ size_decimal(payload_size)

# ==============================================================================
# BRC-178 — race ranking, threshold eligibility
# ==============================================================================

def attestation_content_hash(+a: Attestation) -> +List<U32>:
  match a:
    case Attestation{_, _, _, content_hash, _, _, _, _}:
      content_hash

def attestation_host(+a: Attestation) -> +List<U32>:
  match a:
    case Attestation{_, _, host, _, _, _, _, _}:
      host

def race_ranking_step(keep: Bool, h: Attestation, +rest: +List<Attestation>) -> +List<Attestation>:
  match keep:
    case True{}:
      Con{h, rest}
    case False{}:
      rest

def race_ranking(+xs: +List<Attestation>, +winning_hash: +List<U32>) -> +List<Attestation>:
  # BRC-178 §Client ranking step 6: hosts attesting the winning hash, sorted
  # by client-measured arrival time. The receive-ordered list filtered by
  # winning hash IS that order; sorting an unordered arrival list is the
  # host/client send path's measurement, never reordered here.
  match xs:
    case Nil{}:
      Nil{}
    case Con{+h, t}:
      race_ranking_step(bytes_eq(attestation_content_hash(h), winning_hash), h, race_ranking(t, winning_hash))

def member_key(+hk: +List<U32>, +seen: +List<+List<U32>>) -> Bool:
  match seen:
    case Nil{}:
      False{}
    case +h <> +t:
      or_bool(bytes_eq(h, hk), member_key(hk, t))

def list_len_keys(+xs: +List<+List<U32>>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_keys(t) + 1n : Nat)

def snoc_keys(+xs: +List<+List<U32>>, +k: +List<U32>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Con{k, Nil{}}
    case +h <> +t:
      Con{h, snoc_keys(t, k)}

def seen_step2(is_dup: Bool, +hk: +List<U32>, +seen: +List<+List<U32>>) -> +List<+List<U32>>:
  match is_dup:
    case True{}:
      seen
    case False{}:
      snoc_keys(seen, hk)

def seen_step(is_match: Bool, is_dup: Bool, +hk: +List<U32>, +seen: +List<+List<U32>>) -> +List<+List<U32>>:
  match is_match:
    case True{}:
      seen_step2(is_dup, hk, seen)
    case False{}:
      seen

def distinct_hosts(+xs: +List<Attestation>, +winning_hash: +List<U32>, +seen: +List<+List<U32>>) -> Nat:
  # BRC-178 §Eligibility threshold: count DISTINCT host identity keys attesting
  # the given content hash.
  match xs:
    case Nil{}:
      list_len_keys(seen)
    case Con{+h, t}:
      distinct_hosts(t, winning_hash, seen_step(bytes_eq(attestation_content_hash(h), winning_hash), member_key(attestation_host(h), seen), attestation_host(h), seen))

def threshold_met(+t: U32, +count: Nat) -> Bool:
  Nat.is_le(U32.to_nat(t), count)

# ==============================================================================
# BRC-178 — collection grant, /economic/params, collect request
# ==============================================================================

type CollectionGrant is Data:
  # BRC-178 §Sender-funded collection grants. `transaction` is an Atomic
  # BEEF (BRC-95); SPV verification is out of scope here (see ports).
  CollectionGrant{satoshis: U64.U64, expires: String, min_threshold: U32, transaction: +List<U32>}

def grant_pick(f_ok: Bool, e_ok: Bool, t_ok: Bool, b_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match f_ok:
    case False{}:
      Fail{BadGrant{}}
    case True{}:
      match e_ok:
        case False{}:
          Fail{BadExpires{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadThreshold{}}
            case True{}:
              match b_ok:
                case False{}:
                  Fail{BadRequestBytes{}}
                case True{}:
                  Done{SessionOk{}}

def collection_grant_ok(+g: CollectionGrant) -> Result<&2, &2, SessionError, SessionOk>:
  match g:
    case CollectionGrant{satoshis, expires, min_threshold, transaction}:
      # A grant MUST meet the (protocol) floor fee; the effective floor may be
      # higher at the hosts chosen.
      +f_ok = u64_floor_ok(satoshis)
      +e_ok = string_printable_nonempty(expires)
      +t_ok = u32_in_1_64(min_threshold)
      +b_ok = list_nonempty(transaction)
      grant_pick(f_ok, e_ok, t_ok, b_ok)

def classes_printable(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(string_printable_nonempty(h), classes_printable(t))

type EconomicParams is Data:
  # BRC-178 §HTTP binding `/economic/params`. `classes` entries are accepted
  # if nonempty printable (not restricted to the four defined classes — see
  # ledger). `minPayoutSats`/`maxQueryTtlMs` carry no specified bound.
  EconomicParams{version: U32, host: +List<U32>, threshold: U32, top_k: U32, floor_fee_sats: U64.U64, min_payout_sats: U64.U64, max_query_ttl_ms: U64.U64, classes: +List<String>}

def params_pick(v_ok: Bool, h_ok: Bool, t_ok: Bool, k_ok: Bool, f_ok: Bool, c_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match h_ok:
        case False{}:
          Fail{BadAttestedKey{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadThreshold{}}
            case True{}:
              match k_ok:
                case False{}:
                  Fail{BadTopK{}}
                case True{}:
                  match f_ok:
                    case False{}:
                      Fail{BadFloorFee{}}
                    case True{}:
                      match c_ok:
                        case False{}:
                          Fail{BadParams{}}
                        case True{}:
                          Done{SessionOk{}}

def list_nonempty_str(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def economic_params_ok(+p: EconomicParams) -> Result<&2, &2, SessionError, SessionOk>:
  match p:
    case EconomicParams{version, host, threshold, top_k, floor_fee_sats, _, _, classes}:
      +v_ok = U32.is_eq(version, 1)
      +h_ok = compressed_key_ok(host)
      +t_ok = u32_in_1_64(threshold)
      +k_ok = u32_in_1_64(top_k)
      +f_ok = u64_floor_ok(floor_fee_sats)
      +c_ok = andb(list_nonempty_str(classes), classes_printable(classes))
      params_pick(v_ok, h_ok, t_ok, k_ok, f_ok, c_ok)

type PaymentObject is Data:
  # The transport decoder supplies the Atomic BEEF bytes. The derivation
  # strings retain their wire spelling for the canonical query/rank check.
  PaymentObject{derivation_prefix: String, derivation_suffix: String, transaction: +List<U32>}

def payment_pick(p_ok: Bool, s_ok: Bool, t_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match p_ok:
    case False{}:
      Fail{BadPayment{}}
    case True{}:
      match s_ok:
        case False{}:
          Fail{BadPayment{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadRequestBytes{}}
            case True{}:
              Done{SessionOk{}}

def payment_object_ok(+p: PaymentObject) -> Result<&2, &2, SessionError, SessionOk>:
  match p:
    case PaymentObject{derivation_prefix, derivation_suffix, transaction}:
      +p_ok = string_printable_nonempty(derivation_prefix)
      +s_ok = string_printable_nonempty(derivation_suffix)
      +t_ok = list_nonempty(transaction) && Common.bytes_ok(transaction)
      payment_pick(p_ok, s_ok, t_ok)

def list_nonempty_keys(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def ranking_ok(+xs: +List<+List<U32>>) -> Bool:
  # BRC-178 §Phase 2: ordered host identity keys, fastest first; the length
  # MUST NOT exceed 64. Duplicate hosts are NOT rejected here (the spec does
  # not forbid them in the ranking — see ledger).
  andb(list_nonempty_keys(xs), andb(Nat.is_le(list_len_keys(xs), 64n), hints_ok(xs)))

type CollectRequest is Data:
  # BRC-178 §Collect request. `grant` is present iff the recipient spends a
  # sender-funded collection grant instead of their own wallet.
  CollectRequest{packet_type: String, query_id: +List<U32>, content_hash: +List<U32>, ranking: +List<+List<U32>>, payment: PaymentObject, grant: Maybe<&2, CollectionGrant>}

def collect_pick(t_ok: Bool, q_ok: Bool, c_ok: Bool, r_ok: Bool, p_res: Result<&2, &2, SessionError, SessionOk>, g_res: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, SessionError, SessionOk>:
  match t_ok:
    case False{}:
      Fail{BadClass{}}
    case True{}:
      match q_ok:
        case False{}:
          Fail{BadNonce{}}
        case True{}:
          match c_ok:
            case False{}:
              Fail{BadContentHash{}}
            case True{}:
              match r_ok:
                case False{}:
                  Fail{BadRanking{}}
                case True{}:
                  match p_res:
                    case Fail{e}:
                      Fail{e}
                    case Done{_}:
                      match g_res:
                        case Fail{e}:
                          Fail{e}
                        case Done{_}:
                          Done{SessionOk{}}

def collect_grant_res(+m: Maybe<&2, CollectionGrant>) -> Result<&2, &2, SessionError, SessionOk>:
  match m:
    case None{}:
      Done{SessionOk{}}
    case Some{g}:
      collection_grant_ok(g)

def collect_request_ok(+c: CollectRequest) -> Result<&2, &2, SessionError, SessionOk>:
  match c:
    case CollectRequest{packet_type, query_id, content_hash, ranking, payment, grant}:
      +t_ok = String.eq(packet_type, "collect")
      +q_ok = hex32_ok(query_id)
      +c_ok = hex32_ok(content_hash)
      +r_ok = ranking_ok(ranking)
      +p_res = payment_object_ok(payment)
      +g_res = collect_grant_res(grant)
      collect_pick(t_ok, q_ok, c_ok, r_ok, p_res, g_res)

# ==============================================================================
# BRC-178 / BRC-194 / BRC-196 — ports
# ==============================================================================

type SessionPortAvailability is Data:
  SessionAvailable{}

def signature_verify_availability() -> SessionPortAvailability:
  SessionAvailable{}

def collection_beef_verify_availability() -> SessionPortAvailability:
  # BRC-178 ranked collect payments and overlay-lookup supplements.
  SessionAvailable{}

def u64_le(x: U64.U64, y: U64.U64) -> Bool:
  cmp_not_gt(U64.cmp_u64(x, y))

def u64_lt(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_lt_bool(U64.cmp_u64(x, y))

def add_or_err64(x: U64.U64, y: U64.U64, tag: SessionError) -> Result<&2, &2, SessionError, U64.U64>:
  add_or_err(U64.add(x, y), tag)

def sub_or_err64_finish(r: Result<&2, &2, U64.AmountError, U64.U64>, tag: SessionError) -> Result<&2, &2, SessionError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{tag}
    case Done{v}:
      Done{v}

def sub_or_err64(x: U64.U64, y: U64.U64, tag: SessionError) -> Result<&2, &2, SessionError, U64.U64>:
  sub_or_err64_finish(U64.sub(x, y), tag)

# ==============================================================================
# BRC-194 (Capabilities and Non-Final Proposal Sessions) — capability manifest
# ==============================================================================

type ServiceKind is Data:
  KindLookup{}
  KindTopic{}
  KindCoordination{}

def kind_is_lookup(k: ServiceKind) -> Bool:
  match k:
    case KindLookup{}:
      True{}
    case _:
      False{}

def kind_is_topic(k: ServiceKind) -> Bool:
  match k:
    case KindTopic{}:
      True{}
    case _:
      False{}

def kind_is_coordination(k: ServiceKind) -> Bool:
  match k:
    case KindCoordination{}:
      True{}
    case _:
      False{}

def kind_eq(a: ServiceKind, b: ServiceKind) -> Bool:
  match a:
    case KindLookup{}:
      kind_is_lookup(b)
    case KindTopic{}:
      kind_is_topic(b)
    case KindCoordination{}:
      kind_is_coordination(b)

type Authentication is Data:
  AuthNone{}
  AuthBrc103{}

def auth_is_none(a: Authentication) -> Bool:
  match a:
    case AuthNone{}:
      True{}
    case _:
      False{}

def auth_is_brc103(a: Authentication) -> Bool:
  match a:
    case AuthBrc103{}:
      True{}
    case _:
      False{}

type Payment is Data:
  PayNone{}
  PayBrc105{}
  PayCovenant{}

def pay_is_none(p: Payment) -> Bool:
  match p:
    case PayNone{}:
      True{}
    case _:
      False{}

def pay_is_brc105(p: Payment) -> Bool:
  match p:
    case PayBrc105{}:
      True{}
    case _:
      False{}

def pay_is_covenant(p: Payment) -> Bool:
  match p:
    case PayCovenant{}:
      True{}
    case _:
      False{}

type AuthReq is Data:
  # lookup-live-v1 is the only profile permitting none|brc103; every other
  # version-1 profile requires brc103.
  AuthNoneOrBrc103{}
  AuthBrc103Only{}

type PayReq is Data:
  # Each version-1 profile fixes exactly one payment arrangement; a different
  # arrangement needs a distinct profile (BRC-194 §2).
  PayNoneOnly{}
  PayBrc105Only{}
  PayCovenantOnly{}

type ProfileRule is Data:
  ProfileRule{kind: ServiceKind, auth_req: AuthReq, pay_req: PayReq, required_name: Maybe<&2, String>}

def profile_rule_six(+hit_six: Bool, +id: String) -> Maybe<&2, ProfileRule>:
  match hit_six:
    case True{}:
      Some{ProfileRule{KindCoordination{}, AuthBrc103Only{}, PayNoneOnly{}, Some{"root-advertisements"}}}
    case False{}:
      None{}

def profile_rule_five(+hit_five: Bool, +id: String) -> Maybe<&2, ProfileRule>:
  match hit_five:
    case True{}:
      Some{ProfileRule{KindTopic{}, AuthBrc103Only{}, PayCovenantOnly{}, None{}}}
    case False{}:
      profile_rule_six(String.eq(id, "https://bsv.brc.dev/overlays/0199#root-eviction-v1"), id)

def profile_rule_four(+hit_four: Bool, +id: String) -> Maybe<&2, ProfileRule>:
  match hit_four:
    case True{}:
      Some{ProfileRule{KindLookup{}, AuthBrc103Only{}, PayBrc105Only{}, None{}}}
    case False{}:
      profile_rule_five(String.eq(id, "https://bsv.brc.dev/overlays/0196#steak-potatoes-v1"), id)

def profile_rule_three(+hit_three: Bool, +id: String) -> Maybe<&2, ProfileRule>:
  match hit_three:
    case True{}:
      Some{ProfileRule{KindTopic{}, AuthBrc103Only{}, PayNoneOnly{}, None{}}}
    case False{}:
      profile_rule_four(String.eq(id, "https://bsv.brc.dev/overlays/0195#paid-lookup-v1"), id)

def profile_rule_two(+hit_two: Bool, +id: String) -> Maybe<&2, ProfileRule>:
  match hit_two:
    case True{}:
      Some{ProfileRule{KindTopic{}, AuthBrc103Only{}, PayNoneOnly{}, None{}}}
    case False{}:
      profile_rule_three(String.eq(id, "https://bsv.brc.dev/overlays/0195#private-publish-v1"), id)

def profile_rule_one(+hit_one: Bool, +id: String) -> Maybe<&2, ProfileRule>:
  match hit_one:
    case True{}:
      Some{ProfileRule{KindLookup{}, AuthNoneOrBrc103{}, PayNoneOnly{}, None{}}}
    case False{}:
      profile_rule_two(String.eq(id, "https://bsv.brc.dev/overlays/0194#proposal-v1"), id)

def profile_rule(+id: String) -> Maybe<&2, ProfileRule>:
  # The BRC-194 §2 version-1 registry is closed for this boundary; unlisted
  # profile IRIs are rejected (see ledger).
  profile_rule_one(String.eq(id, "https://bsv.brc.dev/overlays/0193#lookup-live-v1"), id)

def auth_req_ok(+req: AuthReq, +a: Authentication) -> Bool:
  match req:
    case AuthNoneOrBrc103{}:
      True{}
    case AuthBrc103Only{}:
      auth_is_brc103(a)

def pay_req_ok(+req: PayReq, +p: Payment) -> Bool:
  match req:
    case PayNoneOnly{}:
      pay_is_none(p)
    case PayBrc105Only{}:
      pay_is_brc105(p)
    case PayCovenantOnly{}:
      pay_is_covenant(p)

def name_rule_ok(+required: Maybe<&2, String>, +svc_name: String) -> Bool:
  match required:
    case None{}:
      True{}
    case Some{want}:
      String.eq(want, svc_name)

type ServiceRules is Data:
  # `parameters` is the public parameter object; its schema is registered
  # per rules.id and validated by the policy installation, not here (GAP —
  # see ledger). Bytes are carried opaquely.
  ServiceRules{id: String, parameters: +List<U32>}

type ProfileEntry is Data:
  ProfileEntry{id: String, authentication: Authentication, payment: Payment, max_request_bytes: U32, max_response_bytes: U32, parameters: +List<U32>}

type ServiceEntry is Data:
  ServiceEntry{name: String, kind: ServiceKind, rules: ServiceRules, rules_digest: +List<U32>, profiles: +List<ProfileEntry>}

def list_len_profiles(+xs: +List<ProfileEntry>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_profiles(t) + 1n : Nat)

def list_len_services(+xs: +List<ServiceEntry>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_services(t) + 1n : Nat)

def dup_profile_id(+a: ProfileEntry, +b: ProfileEntry) -> Bool:
  match a:
    case ProfileEntry{+a_id, _, _, _, _, _}:
      match b:
        case ProfileEntry{+b_id, _, _, _, _, _}:
          String.eq(a_id, b_id)

def no_profile_id_dup(+h: ProfileEntry, +xs: +List<ProfileEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +o <> +t:
      andb(notb(dup_profile_id(h, o)), no_profile_id_dup(h, t))

def profile_ids_unique(+xs: +List<ProfileEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(no_profile_id_dup(h, t), profile_ids_unique(t))

def profiles_shape_ok(+xs: +List<ProfileEntry>) -> Bool:
  # BRC-194 §6: Profile parameter arrays have 1–32 unique entries.
  +n = list_len_profiles(xs)
  andb(Nat.is_le(1n, n), Nat.is_le(n, 32n))

def profile_matrix_pick(kind_ok: Bool, auth_ok: Bool, pay_ok: Bool, name_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match kind_ok:
    case False{}:
      Fail{BadKind{}}
    case True{}:
      match auth_ok:
        case False{}:
          Fail{BadAuthentication{}}
        case True{}:
          match pay_ok:
            case False{}:
              Fail{BadPayment{}}
            case True{}:
              match name_ok:
                case False{}:
                  Fail{BadService{}}
                case True{}:
                  Done{SessionOk{}}

def profile_rule_check(+m: Maybe<&2, ProfileRule>, +a: Authentication, +pay: Payment, +kind: ServiceKind, +name: String) -> Result<&2, &2, SessionError, SessionOk>:
  match m:
    case None{}:
      Fail{BadProfileId{}}
    case Some{rule}:
      match rule:
        case ProfileRule{rule_kind, rule_auth, rule_pay, rule_name}:
          profile_matrix_pick(kind_eq(rule_kind, kind), auth_req_ok(rule_auth, a), pay_req_ok(rule_pay, pay), name_rule_ok(rule_name, name))

def profile_pick(id_ok: Bool, mb_ok: Bool, ms_ok: Bool, rule: Maybe<&2, ProfileRule>, +a: Authentication, +pay: Payment, +kind: ServiceKind, +name: String) -> Result<&2, &2, SessionError, SessionOk>:
  match id_ok:
    case False{}:
      Fail{BadProfileId{}}
    case True{}:
      match mb_ok:
        case False{}:
          Fail{BadProfileBounds{}}
        case True{}:
          match ms_ok:
            case False{}:
              Fail{BadProfileBounds{}}
            case True{}:
              profile_rule_check(rule, a, pay, kind, name)

def profile_ok(+p: ProfileEntry, +svc_kind: ServiceKind, +svc_name: String) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-194 §1–2: positive byte bounds (MUST be positive), known profile IRI,
  # kind/auth/payment matrix incl. the root-eviction name rule.
  match p:
    case ProfileEntry{+id, authentication, payment, max_request_bytes, max_response_bytes, _}:
      +id_ok = string_printable_nonempty(id)
      +mb_ok = U32.is_lt(0, max_request_bytes)
      +ms_ok = U32.is_lt(0, max_response_bytes)
      +rule = profile_rule(id)
      profile_pick(id_ok, mb_ok, ms_ok, rule, authentication, payment, svc_kind, svc_name)

def profiles_each_combine(r: Result<&2, &2, SessionError, SessionOk>, next: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, SessionError, SessionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      next

def profiles_each_ok(+xs: +List<ProfileEntry>, +svc_kind: ServiceKind, +svc_name: String) -> Result<&2, &2, SessionError, SessionOk>:
  match xs:
    case Nil{}:
      Done{SessionOk{}}
    case Con{+h, t}:
      profiles_each_combine(profile_ok(h, svc_kind, svc_name), profiles_each_ok(t, svc_kind, svc_name))

def dup_service_pair(+a: ServiceEntry, +b: ServiceEntry) -> Bool:
  match a:
    case ServiceEntry{+a_name, a_kind, _, _, _}:
      match b:
        case ServiceEntry{+b_name, b_kind, _, _, _}:
          andb(kind_eq(a_kind, b_kind), String.eq(a_name, b_name))

def no_service_dup(+h: ServiceEntry, +xs: +List<ServiceEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +o <> +t:
      andb(notb(dup_service_pair(h, o)), no_service_dup(h, t))

def services_unique(+xs: +List<ServiceEntry>) -> Bool:
  # BRC-194 §1: Clients MUST reject duplicate (kind,name) services.
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(no_service_dup(h, t), services_unique(t))

def services_shape_ok(+xs: +List<ServiceEntry>) -> Bool:
  # BRC-194 §1: the complete manifest is limited to 256 services.
  Nat.is_le(list_len_services(xs), 256n)

def service_pick(name_ok: Bool, rid_ok: Bool, digest_ok: Bool, shape_ok: Bool, ids_ok: Bool, each_res: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, SessionError, SessionOk>:
  match name_ok:
    case False{}:
      Fail{BadService{}}
    case True{}:
      match rid_ok:
        case False{}:
          Fail{BadRuleId{}}
        case True{}:
          match digest_ok:
            case False{}:
              Fail{BadRulesDigest{}}
            case True{}:
              match shape_ok:
                case False{}:
                  Fail{BadProfileBounds{}}
                case True{}:
                  match ids_ok:
                    case False{}:
                      Fail{BadDuplicateProfile{}}
                    case True{}:
                      each_res

def service_ok(+s: ServiceEntry) -> Result<&2, &2, SessionError, SessionOk>:
  match s:
    case ServiceEntry{+name, kind, rules, rules_digest, +profiles}:
      match rules:
        case ServiceRules{r_id, _}:
          +name_ok = string_printable_nonempty(name)
          +rid_ok = string_printable_nonempty(r_id)
          +digest_ok = hex32_ok(rules_digest)
          +shape_ok = profiles_shape_ok(profiles)
          +ids_ok = profile_ids_unique(profiles)
          +each_res = profiles_each_ok(profiles, kind, name)
          service_pick(name_ok, rid_ok, digest_ok, shape_ok, ids_ok, each_res)

def critical_ok(+xs: +List<String>) -> Bool:
  # This boundary cannot assess unknown critical extensions; any listed
  # critical extension fails closed (BRC-194 §6 / BRC-192 critical rule).
  match xs:
    case Nil{}:
      True{}
    case _:
      False{}

def chain_ok_bool(+c: Chain) -> Bool:
  match c:
    case Chain{network, genesis_hash}:
      andb(string_printable_nonempty(network), hex32_ok(genesis_hash))

def outpoint_ok_bool(+o: Outpoint) -> Bool:
  match o:
    case Outpoint{network, genesis_hash, txid, _}:
      andb(string_printable_nonempty(network), andb(hex32_ok(genesis_hash), hex32_ok(txid)))

type Capabilities is Data:
  # BRC-194 §1 `Capabilities`. `extensions` is not modeled (opaque at this
  # boundary; unknown extensions with listed criticals fail closed). The
  # 256 KiB complete-manifest bound and the digest("capabilities", body)
  # over JCS bytes are host duties (see ledger). `critical` MUST be empty.
  Capabilities{version: U32, identity: +List<U32>, base_url: String, chain: Chain, issued_at: U64.U64, expires_at: U64.U64, services: +List<ServiceEntry>, critical: +List<String>}

def services_each_combine(r: Result<&2, &2, SessionError, SessionOk>, next: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, SessionError, SessionOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      next

def services_each_ok(+xs: +List<ServiceEntry>) -> Result<&2, &2, SessionError, SessionOk>:
  match xs:
    case Nil{}:
      Done{SessionOk{}}
    case Con{+h, t}:
      services_each_combine(service_ok(h), services_each_ok(t))

def capabilities_pick(v_ok: Bool, i_ok: Bool, b_res: Result<&2, &2, SessionError, SessionOk>, c_ok: Bool, t_ok: Bool, svc_ok: Bool, dup_ok: Bool, each_res: Result<&2, &2, SessionError, SessionOk>, crit_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match i_ok:
        case False{}:
          Fail{BadIdentity{}}
        case True{}:
          match b_res:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match c_ok:
                case False{}:
                  Fail{BadChain{}}
                case True{}:
                  match t_ok:
                    case False{}:
                      Fail{BadIssuedExpires{}}
                    case True{}:
                      match svc_ok:
                        case False{}:
                          Fail{BadServiceBounds{}}
                        case True{}:
                          match dup_ok:
                            case False{}:
                              Fail{BadDuplicateService{}}
                            case True{}:
                              match each_res:
                                case Fail{e}:
                                  Fail{e}
                                case Done{_}:
                                  match crit_ok:
                                    case False{}:
                                      Fail{BadCriticalExtension{}}
                                    case True{}:
                                      Done{SessionOk{}}

def capabilities_ok(+c: Capabilities, local_http: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-194 §1: version==1, identity key, canonical base URL (HTTPS unless a
  # local development preset), chain, issuedAt <= expiresAt, <= 256 services,
  # duplicate (kind,name) rejected, per-service 1–32 unique profiles and the
  # profile matrix, no listed critical extensions. Signature verification
  # (BRC-77), the digest("capabilities", body) commitment, and any listed
  # critical extension are out of this boundary (ports/GAP — see ledger).
  match c:
    case Capabilities{version, identity, base_url, chain, issued_at, expires_at, +services, critical}:
      +v_ok = U32.is_eq(version, 1)
      +i_ok = compressed_key_ok(identity)
      +b_res = canonical_base_ok(base_url, local_http)
      +c_ok = chain_ok_bool(chain)
      +t_ok = u64_le(issued_at, expires_at)
      +svc_ok = services_shape_ok(services)
      +dup_ok = services_unique(services)
      +each_res = services_each_ok(services)
      +crit_ok = critical_ok(critical)
      capabilities_pick(v_ok, i_ok, b_res, c_ok, t_ok, svc_ok, dup_ok, each_res, crit_ok)

# ==============================================================================
# BRC-194 §6 — owned anchor sets and the non-final proposal model
# ==============================================================================

def anchor_order_ok(+xs: +List<Outpoint>) -> Bool:
  # strictly increasing — anchors in a proposal are duplicate-free.
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      match t:
        case Nil{}:
          True{}
        case Con{+n, _}:
          andb(anchor_lt(h, n), anchor_order_ok(t))

def anchors_each_ok(+xs: +List<Outpoint>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(outpoint_ok_bool(h), anchors_each_ok(t))

def keys_sorted_strict(+xs: +List<+List<U32>>) -> Bool:
  # Recipients: duplicate-free, strictly increasing by bytes (BRC-194 §3).
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      match t:
        case Nil{}:
          True{}
        case Con{+n, _}:
          andb(cmp_is_lt_bool(bytes_cmp(h, n)), keys_sorted_strict(t))

type ProposalOperation is Data:
  OpUpdate{}
  OpWithdraw{}

type ProposalPolicyRef is Data:
  ProposalPolicyRef{id: String, digest: +List<U32>}

type ProposalBody is Data:
  # BRC-194 §3 `ProposalBody`. `payload` is the policy's canonical format and
  # is carried opaquely (policy work is local; see ledger). `transaction`,
  # when present, is raw Bitcoin transaction bytes, not trusted BEEF. Empty
  # recipient lists are structurally permitted by the generic envelope (the
  # author-document-v1 profile bounds 1–32; see ledger).
  ProposalBody{version: U32, service: String, chain: Chain, policy: ProposalPolicyRef, channel: +List<U32>, revision: U64.U64, previous: Maybe<&2, +List<U32>>, author: +List<U32>, recipients: +List<+List<U32>>, anchors: +List<Outpoint>, issued_at: U64.U64, expires_at: U64.U64, operation: ProposalOperation, payload: +List<U32>, transaction: Maybe<&2, +List<U32>>}

def prev_is_some(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def prev_hex32_ok(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{bs}:
      hex32_ok(bs)

def revision_binding_ok(zero: Bool, prev_some: Bool) -> Bool:
  # Revision zero requires previous=null; every next revision names the
  # previous body's digest (BRC-194 §3). The digest itself is carried
  # opaquely — its verification is the policy's (GAP — see ledger).
  match zero:
    case True{}:
      notb(prev_some)
    case False{}:
      prev_some

def txn_ok(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{bs}:
      list_nonempty(bs)

def lifetime_bound_ok(duration: Result<&2, &2, U64.AmountError, U64.U64>, maximum: U64.U64) -> Bool:
  match duration:
    case Fail{_}:
      False{}
    case Done{elapsed}:
      u64_le(elapsed, maximum)

def proposal_body_pick(v_ok: Bool, svc_ok: Bool, c_ok: Bool, pid_ok: Bool, pdig_ok: Bool, ch_ok: Bool, rev_ok: Bool, prev_ok: Bool, author_ok: Bool, rec_ok: Bool, anc_order_ok: Bool, anc_each_ok: Bool, ie_ok: Bool, life_ok: Bool, txn_ok_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match svc_ok:
        case False{}:
          Fail{BadService{}}
        case True{}:
          match c_ok:
            case False{}:
              Fail{BadChain{}}
            case True{}:
              match pid_ok:
                case False{}:
                  Fail{BadPolicyId{}}
                case True{}:
                  match pdig_ok:
                    case False{}:
                      Fail{BadPolicyDigest{}}
                    case True{}:
                      match ch_ok:
                        case False{}:
                          Fail{BadChannel{}}
                        case True{}:
                          match rev_ok:
                            case False{}:
                              Fail{BadRevision{}}
                            case True{}:
                              match prev_ok:
                                case False{}:
                                  Fail{BadRevision{}}
                                case True{}:
                                  match author_ok:
                                    case False{}:
                                      Fail{BadIdentity{}}
                                    case True{}:
                                      match rec_ok:
                                        case False{}:
                                          Fail{BadRecipients{}}
                                        case True{}:
                                          match anc_order_ok:
                                            case False{}:
                                              Fail{BadAnchors{}}
                                            case True{}:
                                              match anc_each_ok:
                                                case False{}:
                                                  Fail{BadOutpoint{}}
                                                case True{}:
                                                  match ie_ok:
                                                    case False{}:
                                                      Fail{BadIssuedExpires{}}
                                                    case True{}:
                                                      match life_ok:
                                                        case False{}:
                                                          Fail{BadLifetime{}}
                                                        case True{}:
                                                          match txn_ok_ok:
                                                            case False{}:
                                                              Fail{BadRequestBytes{}}
                                                            case True{}:
                                                              Done{SessionOk{}}

def proposal_body_ok(+p: ProposalBody, +max_lifetime: U64.U64) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-194 §3: version==1, service/chain/policy/channel shape, revision zero
  # requires no previous and next revision requires one, author key,
  # recipients duplicate-free and bytewise increasing, anchors duplicate-free
  # and strictly sorted by (network,genesisHash,txid,outputIndex), expiry
  # strictly after issuedAt and at most issuedAt + maxLifetimeSeconds
  # (checked duration). Policy comparison/CAS semantics are separate
  # (see ledger).
  match p:
    case ProposalBody{version, service, chain, policy, channel, revision, +previous, author, +recipients, +anchors, +issued_at, +expires_at, _, _, transaction}:
      match policy:
        case ProposalPolicyRef{p_id, p_digest}:
          +v_ok = U32.is_eq(version, 1)
          +svc_ok = string_printable_nonempty(service)
          +c_ok = chain_ok_bool(chain)
          +pid_ok = string_printable_nonempty(p_id)
          +pdig_ok = hex32_ok(p_digest)
          +ch_ok = hex32_ok(channel)
          +zero = u64_eq(revision, U64.U64{0, 0})
          +rev_ok = revision_binding_ok(zero, prev_is_some(previous))
          +prev_ok = prev_hex32_ok(previous)
          +author_ok = compressed_key_ok(author)
          +rec_ok = andb(hints_ok(recipients), keys_sorted_strict(recipients))
          +anc_order_ok = anchor_order_ok(anchors)
          +anc_each_ok = anchors_each_ok(anchors)
          +ie_ok = u64_lt(issued_at, expires_at)
          +life_ok = lifetime_bound_ok(U64.sub(expires_at, issued_at), max_lifetime)
          +txn_ok_ok = txn_ok(transaction)
          proposal_body_pick(v_ok, svc_ok, c_ok, pid_ok, pdig_ok, ch_ok, rev_ok, prev_ok, author_ok, rec_ok, anc_order_ok, anc_each_ok, ie_ok, life_ok, txn_ok_ok)

# ==============================================================================
# BRC-194 §6 — proposal lifecycle state record and pure transitions
# ==============================================================================

type ProposalStatus is Data:
  ProposalAbsent{}
  ProposalActive{}
  ProposalWithdrawn{}
  ProposalExpired{}
  ProposalFinalizing{}
  ProposalFinalizationFailed{}
  ProposalFinalized{}

type ProposalState is Data:
  # BRC-194 §6 `ProposalState`. `steak` is the BRC-22 STEAK object carried
  # opaquely; `assessment_context_id` names the selected chain context
  # (§6). `operation_id` carries BRC-193 retry-ID constraints — only
  # nonempty printable is enforced here (see ledger).
  ProposalState{status: ProposalStatus, recorded_at: U64.U64, operation_id: Maybe<&2, String>, txid: Maybe<&2, +List<U32>>, reason: Maybe<&2, String>, global_outcome: Maybe<&2, String>, steak: Maybe<&2, +List<U32>>, assessment_context_id: Maybe<&2, String>}

def none_str(+m: Maybe<&2, String>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def none_bytes(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def some_str_printable(+m: Maybe<&2, String>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{s}:
      string_printable_nonempty(s)

def some_hex32(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{bs}:
      hex32_ok(bs)

def some_nonempty_bytes(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{bs}:
      list_nonempty(bs)

def some_unknown_outcome(+m: Maybe<&2, String>) -> Bool:
  # §6: globalOutcome is exactly the string "unknown".
  match m:
    case None{}:
      False{}
    case Some{s}:
      String.eq(s, "unknown")

def proposal_state_quiet(+op: Maybe<&2, String>, +txid: Maybe<&2, +List<U32>>, +reason: Maybe<&2, String>, +outcome: Maybe<&2, String>, +steak: Maybe<&2, +List<U32>>, +ctx: Maybe<&2, String>) -> Bool:
  # active / withdrawn / expired: only recordedAt is present (§6).
  andb(none_str(op), andb(none_bytes(txid), andb(none_str(reason), andb(none_str(outcome), andb(none_bytes(steak), none_str(ctx))))))

def proposal_state_finalizing(+op: Maybe<&2, String>, +txid: Maybe<&2, +List<U32>>, +reason: Maybe<&2, String>, +outcome: Maybe<&2, String>, +steak: Maybe<&2, +List<U32>>, +ctx: Maybe<&2, String>) -> Bool:
  andb(some_str_printable(op), andb(some_hex32(txid), andb(none_str(reason), andb(none_str(outcome), andb(none_bytes(steak), none_str(ctx))))))

def some_text_nonempty(+m: Maybe<&2, String>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{s}:
      string_text_nonempty(s)

def proposal_state_failed(+op: Maybe<&2, String>, +txid: Maybe<&2, +List<U32>>, +reason: Maybe<&2, String>, +outcome: Maybe<&2, String>, +steak: Maybe<&2, +List<U32>>, +ctx: Maybe<&2, String>) -> Bool:
  andb(some_str_printable(op), andb(some_hex32(txid), andb(some_text_nonempty(reason), andb(some_unknown_outcome(outcome), andb(none_bytes(steak), none_str(ctx))))))

def proposal_state_finalized(+op: Maybe<&2, String>, +txid: Maybe<&2, +List<U32>>, +reason: Maybe<&2, String>, +outcome: Maybe<&2, String>, +steak: Maybe<&2, +List<U32>>, +ctx: Maybe<&2, String>) -> Bool:
  andb(some_str_printable(op), andb(some_hex32(txid), andb(some_nonempty_bytes(steak), andb(some_str_printable(ctx), andb(none_str(reason), none_str(outcome))))))

def proposal_state_route(+status: ProposalStatus, +op: Maybe<&2, String>, +txid: Maybe<&2, +List<U32>>, +reason: Maybe<&2, String>, +outcome: Maybe<&2, String>, +steak: Maybe<&2, +List<U32>>, +ctx: Maybe<&2, String>) -> Bool:
  match status:
    case ProposalAbsent{}:
      False{}
    case ProposalActive{}:
      proposal_state_quiet(op, txid, reason, outcome, steak, ctx)
    case ProposalWithdrawn{}:
      proposal_state_quiet(op, txid, reason, outcome, steak, ctx)
    case ProposalExpired{}:
      proposal_state_quiet(op, txid, reason, outcome, steak, ctx)
    case ProposalFinalizing{}:
      proposal_state_finalizing(op, txid, reason, outcome, steak, ctx)
    case ProposalFinalizationFailed{}:
      proposal_state_failed(op, txid, reason, outcome, steak, ctx)
    case ProposalFinalized{}:
      proposal_state_finalized(op, txid, reason, outcome, steak, ctx)

def proposal_state_pick(ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      Fail{BadStatus{}}

def proposal_state_ok(+s: ProposalState) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-194 §6: the status-binding matrix. Terminal states are
  # finalization-failed / finalized / withdrawn / expired.
  match s:
    case ProposalState{status, _, operation_id, txid, reason, global_outcome, steak, assessment_context_id}:
      proposal_state_pick(proposal_state_route(status, operation_id, txid, reason, global_outcome, steak, assessment_context_id))

def proposal_to_is_active(+to: ProposalStatus) -> Bool:
  match to:
    case ProposalActive{}:
      True{}
    case _:
      False{}

def proposal_to_is_awaiting(+to: ProposalStatus) -> Bool:
  match to:
    case ProposalWithdrawn{}:
      True{}
    case ProposalExpired{}:
      True{}
    case ProposalFinalizing{}:
      True{}
    case _:
      False{}

def proposal_to_is_outcome(+to: ProposalStatus) -> Bool:
  match to:
    case ProposalFinalized{}:
      True{}
    case ProposalFinalizationFailed{}:
      True{}
    case _:
      False{}

def proposal_transition_pair(+from: ProposalStatus, +to: ProposalStatus) -> Bool:
  # BRC-194 §3–6 pure transitions: absent→active; active→{withdrawn,
  # expired, finalizing}; finalizing→{finalized, finalization-failed}.
  # Everything else is rejected; terminal states have no outgoing edge.
  match from:
    case ProposalAbsent{}:
      proposal_to_is_active(to)
    case ProposalActive{}:
      proposal_to_is_awaiting(to)
    case ProposalFinalizing{}:
      proposal_to_is_outcome(to)
    case ProposalWithdrawn{}:
      False{}
    case ProposalExpired{}:
      False{}
    case ProposalFinalizationFailed{}:
      False{}
    case ProposalFinalized{}:
      False{}

def proposal_transition_pick(ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      Fail{BadTransition{}}

def proposal_transition_ok(+from: ProposalStatus, +to: ProposalStatus) -> Result<&2, &2, SessionError, SessionOk>:
  proposal_transition_pick(proposal_transition_pair(from, to))

# ==============================================================================
# BRC-196 (STEAK with POTATOES) — release policy and release evidence
# ==============================================================================

type ReleasePolicy is Data:
  PolicyLocalAdmission{}
  PolicyProcessorAccepted{identity: +List<U32>, policy: String}
  PolicyMined{confirmations: U32}

def release_policy_ok_bool(+p: ReleasePolicy) -> Bool:
  match p:
    case PolicyLocalAdmission{}:
      True{}
    case PolicyProcessorAccepted{identity, policy}:
      andb(compressed_key_ok(identity), string_printable_nonempty(policy))
    case PolicyMined{confirmations}:
      U32.is_lt(0, confirmations)

type BlockEvidence is Data:
  # BRC-196 §2: `height`/`tip_height` are not trusted; they are checked
  # against the confirmations arithmetic here and against the chain context
  # by the tracker (GAP — the chain-tracker context is external, see ledger).
  BlockEvidence{block_hash: +List<U32>, height: U64.U64, tip_hash: +List<U32>, tip_height: U64.U64, beef: +List<U32>, context_id: String, chain_policy_digest: +List<U32>}

def block_pick(h_ok: Bool, t_ok: Bool, d_ok: Bool, b_ok: Bool, c_ok: Bool, order_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match h_ok:
    case False{}:
      Fail{BadEvidence{}}
    case True{}:
      match t_ok:
        case False{}:
          Fail{BadEvidence{}}
        case True{}:
          match d_ok:
            case False{}:
              Fail{BadEvidence{}}
            case True{}:
              match b_ok:
                case False{}:
                  Fail{BadRequestBytes{}}
                case True{}:
                  match c_ok:
                    case False{}:
                      Fail{BadEvidence{}}
                    case True{}:
                      match order_ok:
                        case False{}:
                          Fail{BadHeights{}}
                        case True{}:
                          Done{SessionOk{}}

def block_evidence_ok(+b: BlockEvidence) -> Result<&2, &2, SessionError, SessionOk>:
  match b:
    case BlockEvidence{block_hash, height, tip_hash, tip_height, beef, context_id, chain_policy_digest}:
      +h_ok = hex32_ok(block_hash)
      +t_ok = hex32_ok(tip_hash)
      +d_ok = hex32_ok(chain_policy_digest)
      +b_ok = list_nonempty(beef)
      +c_ok = string_printable_nonempty(context_id)
      +order_ok = u64_ge(tip_height, height)
      block_pick(h_ok, t_ok, d_ok, b_ok, c_ok, order_ok)

def release_span_step(+sub_res: Result<&2, &2, SessionError, U64.U64>) -> Result<&2, &2, SessionError, U64.U64>:
  match sub_res:
    case Fail{_}:
      Fail{BadHeights{}}
    case Done{span}:
      add_or_err64(span, U64.U64{1, 0}, BadHeights{})

def release_span_ge(+add_res: Result<&2, &2, SessionError, U64.U64>, +confirmations: U32) -> Bool:
  match add_res:
    case Fail{_}:
      False{}
    case Done{span_plus}:
      u64_ge(span_plus, U64.U64{confirmations, 0})

def block_confirmations_ok(+confirmations: U32, +be: Maybe<&2, BlockEvidence>) -> Bool:
  # BRC-196 §2: checked tipHeight - height + 1 >= confirmations.
  match be:
    case None{}:
      False{}
    case Some{b}:
      match b:
        case BlockEvidence{block_hash, height, tip_hash, tip_height, beef, context_id, chain_policy_digest}:
          +h_ok = hex32_ok(block_hash)
          +t_ok = hex32_ok(tip_hash)
          +d_ok = hex32_ok(chain_policy_digest)
          +b_ok = list_nonempty(beef)
          +c_ok = string_printable_nonempty(context_id)
          +order_ok = u64_ge(tip_height, height)
          +span_ok = release_span_ge(release_span_step(sub_or_err64(tip_height, height, BadHeights{})), confirmations)
          +ht_ok = andb(h_ok, t_ok)
          +db_ok = andb(d_ok, b_ok)
          +htdb_ok = andb(ht_ok, db_ok)
          +co_ok = andb(c_ok, order_ok)
          +acc_ok = andb(htdb_ok, co_ok)
          andb(acc_ok, span_ok)

def none_block(+m: Maybe<&2, BlockEvidence>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def mined_positive(+c: U32) -> Bool:
  U32.is_lt(0, c)

def release_evidence_consistent_bool(+policy: ReleasePolicy, +pe: Maybe<&2, +List<U32>>, +be: Maybe<&2, BlockEvidence>) -> Bool:
  # BRC-196 §2 policy-consistency: local-admission has neither optional
  # field; processor-accepted requires processorEvidence and forbids
  # blockEvidence; mined requires blockEvidence and forbids processorEvidence,
  # with positive confirmations and the checked tipHeight-height+1 rule.
  match policy:
    case PolicyLocalAdmission{}:
      andb(none_bytes(pe), none_block(be))
    case PolicyProcessorAccepted{_, _}:
      andb(some_nonempty_bytes(pe), none_block(be))
    case PolicyMined{+confirmations}:
      andb(none_bytes(pe), andb(mined_positive(confirmations), block_confirmations_ok(confirmations, be)))

type ReleaseEvidence is Data:
  ReleaseEvidence{chain: Chain, txid: +List<U32>, policy: ReleasePolicy, accepted_at: U64.U64, processor_evidence: Maybe<&2, +List<U32>>, block_evidence: Maybe<&2, BlockEvidence>}

def release_evidence_ok_bool(+e: ReleaseEvidence) -> Bool:
  match e:
    case ReleaseEvidence{+chain, txid, +policy, _, processor_evidence, block_evidence}:
      andb(chain_ok_bool(chain), andb(hex32_ok(txid), andb(release_policy_ok_bool(policy), release_evidence_consistent_bool(policy, processor_evidence, block_evidence))))

def evidence_consistent_pick(ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      Fail{BadEvidence{}}

def mined_central_pick(order_ok: Bool, h_ok: Bool, t_ok: Bool, d_ok: Bool, b_ok: Bool, c_ok: Bool, span_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match order_ok:
    case False{}:
      Fail{BadHeights{}}
    case True{}:
      match h_ok:
        case False{}:
          Fail{BadEvidence{}}
        case True{}:
          match t_ok:
            case False{}:
              Fail{BadEvidence{}}
            case True{}:
              match d_ok:
                case False{}:
                  Fail{BadEvidence{}}
                case True{}:
                  match b_ok:
                    case False{}:
                      Fail{BadRequestBytes{}}
                    case True{}:
                      match c_ok:
                        case False{}:
                          Fail{BadEvidence{}}
                        case True{}:
                          match span_ok:
                            case False{}:
                              Fail{BadEvidence{}}
                            case True{}:
                              Done{SessionOk{}}

def mined_central(+confirmations: U32, +b: BlockEvidence) -> Result<&2, &2, SessionError, SessionOk>:
  match b:
    case BlockEvidence{block_hash, height, tip_hash, tip_height, beef, context_id, chain_policy_digest}:
      +h_ok = hex32_ok(block_hash)
      +t_ok = hex32_ok(tip_hash)
      +d_ok = hex32_ok(chain_policy_digest)
      +b_ok = list_nonempty(beef)
      +c_ok = string_printable_nonempty(context_id)
      +order_ok = u64_ge(tip_height, height)
      +span_ok = release_span_ge(release_span_step(sub_or_err64(tip_height, height, BadHeights{})), confirmations)
      mined_central_pick(order_ok, h_ok, t_ok, d_ok, b_ok, c_ok, span_ok)

def evidence_mined_block(+confirmations: U32, +be: Maybe<&2, BlockEvidence>) -> Result<&2, &2, SessionError, SessionOk>:
  match be:
    case None{}:
      Fail{BadEvidence{}}
    case Some{+b}:
      mined_central(confirmations, b)

def mined_res_gate(ok: Bool, +confirmations: U32, +pe: Maybe<&2, +List<U32>>, +be: Maybe<&2, BlockEvidence>) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case False{}:
      Fail{BadReleasePolicy{}}
    case True{}:
      match pe:
        case Some{_}:
          Fail{BadEvidence{}}
        case None{}:
          evidence_mined_block(confirmations, be)

def evidence_mined_res(+confirmations: U32, +pe: Maybe<&2, +List<U32>>, +be: Maybe<&2, BlockEvidence>) -> Result<&2, &2, SessionError, SessionOk>:
  mined_res_gate(mined_positive(confirmations), confirmations, pe, be)

def release_evidence_route(+policy: ReleasePolicy, +pe: Maybe<&2, +List<U32>>, +be: Maybe<&2, BlockEvidence>) -> Result<&2, &2, SessionError, SessionOk>:
  match policy:
    case PolicyLocalAdmission{}:
      evidence_consistent_pick(andb(none_bytes(pe), none_block(be)))
    case PolicyProcessorAccepted{identity, pol}:
      evidence_consistent_pick(andb(andb(compressed_key_ok(identity), string_printable_nonempty(pol)), andb(some_nonempty_bytes(pe), none_block(be))))
    case PolicyMined{+confirmations}:
      evidence_mined_res(confirmations, pe, be)

def release_evidence_chain(c_ok: Bool, t_ok: Bool, route: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, SessionError, SessionOk>:
  match c_ok:
    case False{}:
      Fail{BadChain{}}
    case True{}:
      match t_ok:
        case False{}:
          Fail{BadEvidence{}}
        case True{}:
          match route:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              Done{SessionOk{}}

def release_policy_pick(ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      Fail{BadReleasePolicy{}}

def release_policy_ok(+p: ReleasePolicy) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-196 §1–2: mined requires a positive confirmation count; processor
  # acceptance requires an identity and a named policy (the registered IRI
  # `https://bsv.brc.dev/overlays/0196#processor-attestation-v1` — arbitrary
  # policy strings are carried opaquely, see ledger).
  release_policy_pick(release_policy_ok_bool(p))

def release_evidence_ok(+e: ReleaseEvidence) -> Result<&2, &2, SessionError, SessionOk>:
  match e:
    case ReleaseEvidence{+chain, txid, +policy, _, processor_evidence, block_evidence}:
      +route = release_evidence_route(policy, processor_evidence, block_evidence)
      release_evidence_chain(chain_ok_bool(chain), hex32_ok(txid), route)

# ==============================================================================
# BRC-196 — purchase terms (the prepare result)
# ==============================================================================

type DomainEvidence is Data:
  # BRC-196 §1: `domainEvidence` is an installed immutable schema IRI; bytes
  # are carried opaquely (schema validation is a host/policy duty — GAP).
  DomainEvidence{schema: String, bytes: +List<U32>}

type PurchaseTerms is Data:
  # BRC-196 §1 `PurchaseTerms` (signed by the seller as `purchase-terms`; the
  # signature is not verified here — a port). The listing outpoint shares the
  # BRC-194 §6 boundary shape.
  PurchaseTerms{version: U32, acquisition_id: +List<U32>, request_digest: +List<U32>, seller: +List<U32>, recipient: +List<U32>, topic: String, listing: Outpoint, asset_id: +List<U32>, terms_digest: +List<U32>, domain_profile: String, domain_evidence: DomainEvidence, release_policy: ReleasePolicy, purchase_until: U64.U64, recovery_until: U64.U64}

def terms_floor_ok(+add_res: Result<&2, &2, SessionError, U64.U64>, +recovery_until: U64.U64) -> Bool:
  match add_res:
    case Fail{_}:
      False{}
    case Done{floor}:
      u64_ge(recovery_until, floor)

def purchase_terms_pick(v_ok: Bool, aid_ok: Bool, rd_ok: Bool, s_ok: Bool, r_ok: Bool, t_ok: Bool, l_ok: Bool, a_ok: Bool, td_ok: Bool, p_ok: Bool, sc_ok: Bool, db_ok: Bool, pol_ok: Bool, dl_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match aid_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match rd_ok:
            case False{}:
              Fail{BadRequestDigest{}}
            case True{}:
              match s_ok:
                case False{}:
                  Fail{BadIdentity{}}
                case True{}:
                  match r_ok:
                    case False{}:
                      Fail{BadRecipient{}}
                    case True{}:
                      match t_ok:
                        case False{}:
                          Fail{BadService{}}
                        case True{}:
                          match l_ok:
                            case False{}:
                              Fail{BadOutpoint{}}
                            case True{}:
                              match a_ok:
                                case False{}:
                                  Fail{BadAssetId{}}
                                case True{}:
                                  match td_ok:
                                    case False{}:
                                      Fail{BadTermsDigest{}}
                                    case True{}:
                                      match p_ok:
                                        case False{}:
                                          Fail{BadTerms{}}
                                        case True{}:
                                          match sc_ok:
                                            case False{}:
                                              Fail{BadEvidence{}}
                                            case True{}:
                                              match db_ok:
                                                case False{}:
                                                  Fail{BadEvidence{}}
                                                case True{}:
                                                  match pol_ok:
                                                    case False{}:
                                                      Fail{BadReleasePolicy{}}
                                                    case True{}:
                                                      match dl_ok:
                                                        case False{}:
                                                          Fail{BadTerms{}}
                                                        case True{}:
                                                          Done{SessionOk{}}

def purchase_terms_ok(+t: PurchaseTerms) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-196 §1: recoveryUntil >= purchaseUntil + 86400 (checked U64 add),
  # releasePolicy well-formed, domain evidence schema named. Acquisition ID
  # and request digest derivations are host duties (GAP — JCS digests).
  match t:
    case PurchaseTerms{version, acquisition_id, request_digest, seller, recipient, topic, listing, asset_id, terms_digest, domain_profile, domain_evidence, release_policy, +purchase_until, +recovery_until}:
      match domain_evidence:
        case DomainEvidence{schema, bytes}:
          +v_ok = U32.is_eq(version, 1)
          +aid_ok = hex32_ok(acquisition_id)
          +rd_ok = hex32_ok(request_digest)
          +s_ok = compressed_key_ok(seller)
          +r_ok = compressed_key_ok(recipient)
          +t_ok = string_printable_nonempty(topic)
          +l_ok = outpoint_ok_bool(listing)
          +a_ok = hex32_ok(asset_id)
          +td_ok = hex32_ok(terms_digest)
          +p_ok = string_printable_nonempty(domain_profile)
          +sc_ok = string_printable_nonempty(schema)
          +db_ok = list_nonempty(bytes)
          +pol_ok = release_policy_ok_bool(release_policy)
          +dl_ok = terms_floor_ok(add_or_err64(purchase_until, U64.U64{86400, 0}, BadTerms{}), recovery_until)
          purchase_terms_pick(v_ok, aid_ok, rd_ok, s_ok, r_ok, t_ok, l_ok, a_ok, td_ok, p_ok, sc_ok, db_ok, pol_ok, dl_ok)

type PurchaseSubmit is Data:
  PurchaseSubmit{version: U32, acquisition_id: +List<U32>, txid: +List<U32>, beef: +List<U32>}

def purchase_submit_pick(v_ok: Bool, aid_ok: Bool, tx_ok: Bool, beef_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match aid_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match tx_ok:
            case False{}:
              Fail{BadOutpoint{}}
            case True{}:
              match beef_ok:
                case False{}:
                  Fail{BadRequestBytes{}}
                case True{}:
                  Done{SessionOk{}}

def purchase_submit_ok(+s: PurchaseSubmit) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-196 §2: the submitted transaction is carried as raw BEEF bytes; its
  # verification (SPV) is a port. Every input is verified by the topic, not
  # at this boundary.
  match s:
    case PurchaseSubmit{version, acquisition_id, txid, beef}:
      +v_ok = U32.is_eq(version, 1)
      +aid_ok = hex32_ok(acquisition_id)
      +tx_ok = hex32_ok(txid)
      +beef_ok = list_nonempty(beef)
      purchase_submit_pick(v_ok, aid_ok, tx_ok, beef_ok)

# ==============================================================================
# BRC-196 §5 — status binding matrix, purchase transitions, envelope
# ==============================================================================

type PurchaseStatus is Data:
  PurchaseAbsent{}
  PurchasePrepared{}
  PurchaseAdmissionPending{}
  PurchaseAdmissionRejected{}
  PurchaseAdmittedDeliveryPending{}
  PurchaseDeliveryFailed{}
  PurchaseDelivered{}
  PurchaseExpired{}

type PurchaseDecision is Data:
  # decision is required exactly in admission-rejected / delivery-failed
  # (BRC-196 §5); evidence content is policy-bounded canonical bytes.
  PurchaseDecision{reason: String, policy: ReleasePolicy, evidence: +List<U32>, decided_at: U64.U64, global_outcome: String}

def purchase_decision_ok_bool(+d: PurchaseDecision) -> Bool:
  match d:
    case PurchaseDecision{reason, +policy, evidence, _, global_outcome}:
      +r_ok = string_text_nonempty(reason)
      +p_ok = release_policy_ok_bool(policy)
      +ev_ok = list_nonempty(evidence)
      +g_ok = String.eq(global_outcome, "unknown")
      andb(andb(r_ok, p_ok), andb(ev_ok, g_ok))

def decision_valid(+m: Maybe<&2, PurchaseDecision>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{d}:
      purchase_decision_ok_bool(d)

def none_decision(+m: Maybe<&2, PurchaseDecision>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def purchase_result_prepared(txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  # Prepared / expired carry no txid and no purchase commitment (§5).
  andb(none_bytes(txid), andb(none_bytes(com), andb(none_bytes(steak), andb(none_bytes(pot), none_decision(dec)))))

def purchase_result_pending(txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  # admission-pending: txid + purchase commitment; no STEAK yet.
  andb(some_hex32(txid), andb(some_hex32(com), andb(none_bytes(steak), andb(none_bytes(pot), none_decision(dec)))))

def purchase_result_rejected(txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  # admission-rejected: txid + commitment; STEAK not present; decision required.
  andb(some_hex32(txid), andb(some_hex32(com), andb(none_bytes(steak), andb(none_bytes(pot), decision_valid(dec)))))

def purchase_result_admitted(txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  # admitted-delivery-pending: STEAK required; POTATOES not yet; no decision.
  andb(some_hex32(txid), andb(some_hex32(com), andb(some_nonempty_bytes(steak), andb(none_bytes(pot), none_decision(dec)))))

def purchase_result_failed(txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  # delivery-failed: STEAK required; POTATOES absent; decision required.
  andb(some_hex32(txid), andb(some_hex32(com), andb(some_nonempty_bytes(steak), andb(none_bytes(pot), decision_valid(dec)))))

def purchase_result_delivered(txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  # delivered: STEAK and POTATOES required exactly here; no decision.
  andb(some_hex32(txid), andb(some_hex32(com), andb(some_nonempty_bytes(steak), andb(some_nonempty_bytes(pot), none_decision(dec)))))

def purchase_result_route(+status: PurchaseStatus, txid: Maybe<&2, +List<U32>>, com: Maybe<&2, +List<U32>>, steak: Maybe<&2, +List<U32>>, pot: Maybe<&2, +List<U32>>, dec: Maybe<&2, PurchaseDecision>) -> Bool:
  match status:
    case PurchaseAbsent{}:
      False{}
    case PurchasePrepared{}:
      purchase_result_prepared(txid, com, steak, pot, dec)
    case PurchaseAdmissionPending{}:
      purchase_result_pending(txid, com, steak, pot, dec)
    case PurchaseAdmissionRejected{}:
      purchase_result_rejected(txid, com, steak, pot, dec)
    case PurchaseAdmittedDeliveryPending{}:
      purchase_result_admitted(txid, com, steak, pot, dec)
    case PurchaseDeliveryFailed{}:
      purchase_result_failed(txid, com, steak, pot, dec)
    case PurchaseDelivered{}:
      purchase_result_delivered(txid, com, steak, pot, dec)
    case PurchaseExpired{}:
      purchase_result_prepared(txid, com, steak, pot, dec)

type PurchaseResult is Data:
  # BRC-196 §2/§5 `PurchaseResult`. `purchaseCommitment` (the BRC-197
  # purchase commitment, full 32-byte preimage-derived value) is mandatory
  # for every post-reservation status in this domain; prepared/expired carry
  # none. Commitment derivation is a host duty (GAP — SHA256d of a signed
  # preimage). `recovery_until` is the promise deadline; any U64 is carried.
  PurchaseResult{version: U32, acquisition_id: +List<U32>, txid: Maybe<&2, +List<U32>>, purchase_commitment: Maybe<&2, +List<U32>>, status: PurchaseStatus, steak: Maybe<&2, +List<U32>>, potatoes: Maybe<&2, +List<U32>>, recovery_until: U64.U64, decision: Maybe<&2, PurchaseDecision>}

def purchase_result_pick(v_ok: Bool, aid_ok: Bool, b_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match aid_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match b_ok:
            case False{}:
              Fail{BadStatus{}}
            case True{}:
              Done{SessionOk{}}

def purchase_result_ok(+r: PurchaseResult) -> Result<&2, &2, SessionError, SessionOk>:
  match r:
    case PurchaseResult{version, acquisition_id, txid, purchase_commitment, status, steak, potatoes, _, decision}:
      +v_ok = U32.is_eq(version, 1)
      +aid_ok = hex32_ok(acquisition_id)
      +b_ok = purchase_result_route(status, txid, purchase_commitment, steak, potatoes, decision)
      purchase_result_pick(v_ok, aid_ok, b_ok)

def purchase_to_is_prepared(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchasePrepared{}:
      True{}
    case _:
      False{}

def purchase_to_is_expired(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchaseExpired{}:
      True{}
    case _:
      False{}

def purchase_to_is_admission_pending(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchaseAdmissionPending{}:
      True{}
    case _:
      False{}

def purchase_to_is_pending_outcome(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchaseAdmissionRejected{}:
      True{}
    case PurchaseAdmittedDeliveryPending{}:
      True{}
    case _:
      False{}

def purchase_to_is_outcome(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchaseDelivered{}:
      True{}
    case PurchaseDeliveryFailed{}:
      True{}
    case _:
      False{}

def purchase_to_is_delivered(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchaseDelivered{}:
      True{}
    case _:
      False{}

def purchase_to_is_admitted(+to: PurchaseStatus) -> Bool:
  match to:
    case PurchaseAdmittedDeliveryPending{}:
      True{}
    case _:
      False{}

def purchase_transition_pair(+from: PurchaseStatus, +to: PurchaseStatus) -> Bool:
  # BRC-196 §5 state table: absent→prepared; prepared→{admission-pending,
  # expired}; admission-pending→{admission-rejected,
  # admitted-delivery-pending}; admission-rejected→{admission-pending,
  # admitted-delivery-pending}; admitted-delivery-pending→{delivered,
  # delivery-failed}; delivered→delivered. All else rejected.
  match from:
    case PurchaseAbsent{}:
      purchase_to_is_prepared(to)
    case PurchasePrepared{}:
      or_bool(purchase_to_is_admission_pending(to), purchase_to_is_expired(to))
    case PurchaseAdmissionPending{}:
      purchase_to_is_pending_outcome(to)
    case PurchaseAdmissionRejected{}:
      or_bool(purchase_to_is_admission_pending(to), purchase_to_is_admitted(to))
    case PurchaseAdmittedDeliveryPending{}:
      purchase_to_is_outcome(to)
    case PurchaseDelivered{}:
      purchase_to_is_delivered(to)
    case PurchaseDeliveryFailed{}:
      False{}
    case PurchaseExpired{}:
      False{}

def purchase_transition_pick(ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match ok:
    case True{}:
      Done{SessionOk{}}
    case False{}:
      Fail{BadTransition{}}

def purchase_transition_ok(+from: PurchaseStatus, +to: PurchaseStatus) -> Result<&2, &2, SessionError, SessionOk>:
  purchase_transition_pick(purchase_transition_pair(from, to))

type CurrentAlias is Data:
  # An independently verified equivalent transaction (BRC-196 §3); its BEEF
  # must target the exact txid and prove the same purchase commitment (the
  # tracker/SPV duty is external — GAP).
  CurrentAlias{txid: +List<U32>, beef: +List<U32>}

def current_alias_ok(+m: Maybe<&2, CurrentAlias>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{a}:
      match a:
        case CurrentAlias{+txid, beef}:
          andb(hex32_ok(txid), list_nonempty(beef))

type PurchaseEnvelope is Data:
  # PurchaseEnvelope = { result, releaseEvidence?, currentAlias? } (BRC-196
  # §2). releaseEvidence is required exactly in delivered and forbidden
  # otherwise; currentAlias is never release evidence and never gates the
  # transition.
  PurchaseEnvelope{result: PurchaseResult, release_evidence: Maybe<&2, ReleaseEvidence>, current_alias: Maybe<&2, CurrentAlias>}

def status_is_delivered(+s: PurchaseStatus) -> Bool:
  match s:
    case PurchaseDelivered{}:
      True{}
    case _:
      False{}

def result_status_is_delivered(+r: PurchaseResult) -> Bool:
  match r:
    case PurchaseResult{_, _, _, _, status, _, _, _, _}:
      status_is_delivered(status)

def some_release_evidence_ok(+m: Maybe<&2, ReleaseEvidence>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{e}:
      release_evidence_ok_bool(e)

def no_release_evidence(+m: Maybe<&2, ReleaseEvidence>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def evidence_binding(delivered: Bool, +m: Maybe<&2, ReleaseEvidence>) -> Bool:
  match delivered:
    case True{}:
      some_release_evidence_ok(m)
    case False{}:
      no_release_evidence(m)

def envelope_pick(r_res: Result<&2, &2, SessionError, SessionOk>, env_ok: Bool, alias_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match r_res:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match env_ok:
        case False{}:
          Fail{BadEvidence{}}
        case True{}:
          match alias_ok:
            case False{}:
              Fail{BadOutpoint{}}
            case True{}:
              Done{SessionOk{}}

def envelope_ok(+e: PurchaseEnvelope) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-196 §2: structural check for submit and recovery. Only delivered
  # carries POTATOES and releaseEvidence. authenticate_purchase_delivery
  # checks the signed transaction and policy against retained terms.
  match e:
    case PurchaseEnvelope{result, release_evidence, current_alias}:
      +delivered = result_status_is_delivered(result)
      +r_res = purchase_result_ok(result)
      +env_ok = evidence_binding(delivered, release_evidence)
      +alias_ok = current_alias_ok(current_alias)
      envelope_pick(r_res, env_ok, alias_ok)

type PotatoesBody is Data:
  # BRC-196 §2 `PotatoesBody`. `schema` names the installed secret schema
  # (recipient binding, content/key commitment, licensing evidence); the
  # installed schema validates the bytes. The seller signs type `potatoes`,
  # which authenticate_purchase_delivery verifies. `purchaseCommitment` is
  # mandatory in this domain (BRC-197).
  PotatoesBody{version: U32, acquisition_id: +List<U32>, request_digest: +List<U32>, seller: +List<U32>, recipient: +List<U32>, topic: String, txid: +List<U32>, purchase_commitment: +List<U32>, asset_id: +List<U32>, terms_digest: +List<U32>, release_policy: ReleasePolicy, evidence_digest: +List<U32>, schema: String, secret: +List<U32>, issued_at: U64.U64, recovery_until: U64.U64}

def potatoes_pick(v_ok: Bool, aid_ok: Bool, rd_ok: Bool, s_ok: Bool, r_ok: Bool, t_ok: Bool, tx_ok: Bool, pc_ok: Bool, a_ok: Bool, td_ok: Bool, pol_ok: Bool, ed_ok: Bool, sc_ok: Bool, sec_ok: Bool) -> Result<&2, &2, SessionError, SessionOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match aid_ok:
        case False{}:
          Fail{BadAcquisitionId{}}
        case True{}:
          match rd_ok:
            case False{}:
              Fail{BadRequestDigest{}}
            case True{}:
              match s_ok:
                case False{}:
                  Fail{BadIdentity{}}
                case True{}:
                  match r_ok:
                    case False{}:
                      Fail{BadRecipient{}}
                    case True{}:
                      match t_ok:
                        case False{}:
                          Fail{BadService{}}
                        case True{}:
                          match tx_ok:
                            case False{}:
                              Fail{BadOutpoint{}}
                            case True{}:
                              match pc_ok:
                                case False{}:
                                  Fail{BadTerms{}}
                                case True{}:
                                  match a_ok:
                                    case False{}:
                                      Fail{BadAssetId{}}
                                    case True{}:
                                      match td_ok:
                                        case False{}:
                                          Fail{BadTermsDigest{}}
                                        case True{}:
                                          match pol_ok:
                                            case False{}:
                                              Fail{BadReleasePolicy{}}
                                            case True{}:
                                              match ed_ok:
                                                case False{}:
                                                  Fail{BadEvidenceDigest{}}
                                                case True{}:
                                                  match sc_ok:
                                                    case False{}:
                                                      Fail{BadEvidence{}}
                                                    case True{}:
                                                      match sec_ok:
                                                        case False{}:
                                                          Fail{BadPotatoes{}}
                                                        case True{}:
                                                          Done{SessionOk{}}

def potatoes_ok(+p: PotatoesBody) -> Result<&2, &2, SessionError, SessionOk>:
  # BRC-196 §2: structural checks for digests, policy, schema and secret.
  # The signed delivery verifier recomputes evidenceDigest from the
  # exact canonical ReleaseEvidence record.
  match p:
    case PotatoesBody{version, acquisition_id, request_digest, seller, recipient, topic, txid, purchase_commitment, asset_id, terms_digest, release_policy, evidence_digest, schema, secret, _, _}:
      +v_ok = U32.is_eq(version, 1)
      +aid_ok = hex32_ok(acquisition_id)
      +rd_ok = hex32_ok(request_digest)
      +s_ok = compressed_key_ok(seller)
      +r_ok = compressed_key_ok(recipient)
      +t_ok = string_printable_nonempty(topic)
      +tx_ok = hex32_ok(txid)
      +pc_ok = hex32_ok(purchase_commitment)
      +a_ok = hex32_ok(asset_id)
      +td_ok = hex32_ok(terms_digest)
      +pol_ok = release_policy_ok_bool(release_policy)
      +ed_ok = hex32_ok(evidence_digest)
      +sc_ok = string_printable_nonempty(schema)
      +sec_ok = list_nonempty(secret)
      potatoes_pick(v_ok, aid_ok, rd_ok, s_ok, r_ok, t_ok, tx_ok, pc_ok, a_ok, td_ok, pol_ok, ed_ok, sc_ok, sec_ok)

# BRC-194 §1 authenticated packet session. These bindings come from the
# selected manifest and local endpoint policy. Retain them for recovery.
type OverlaySessionBinding is Data:
  OverlaySessionBinding{capability_digest: +List<U32>, profile: String, peer: +List<U32>, expires_at: U64.U64, max_request_bytes: U32, max_response_bytes: U32}

type OverlayRequestTarget is Data:
  OverlayRequestTarget{method: +List<U32>, path: +List<U32>, query: Maybe<&2, +List<U32>>}

type OverlayHttpProof is Data:
  OverlayHttpProof{version: +List<U32>, peer: +List<U32>, message_nonce: +List<U32>, session_nonce: +List<U32>, signature: +List<U32>}

type OverlayAuthenticationError is Data:
  TransportAuthenticationFailed{error: AuthReal.AuthRealError}
  OverlaySelectionMismatch{}
  OverlaySessionExpired{}
  OverlayPeerMismatch{}
  OverlayTargetMismatch{}
  OverlayBodyTooLarge{}

def selected_header.step(hit: Bool, value: +List<U32>, expected: +List<U32>, rest: Bool) -> Bool:
  match hit:
    case True{}: Common.bytes_eq(value, expected)
    case False{}: rest

def selected_header(headers: +List<Auth.AuthHeader>, +name: +List<U32>, +expected: +List<U32>) -> Bool:
  match headers:
    case Nil{}: False{}
    case Auth.AuthHeader{actual, value} <> rest:
      selected_header.step(Common.bytes_eq(Auth.lowercase_bytes(actual), name), value, expected, selected_header(rest, name, expected))

def selection_matches(+headers: +List<Auth.AuthHeader>, +digest: +List<U32>, +profile: String) -> Bool:
  Common.hash32_ok(digest) && string_printable_nonempty(profile) &&
  selected_header(headers, Auth.string_to_bytes("x-bsv-overlay-capability"), Auth.string_to_bytes(hex_encode(digest))) &&
  selected_header(headers, Auth.string_to_bytes("x-bsv-overlay-profile"), Auth.string_to_bytes(profile))

def optional_bytes_eq(a: Maybe<&2, +List<U32>>, b: Maybe<&2, +List<U32>>) -> Bool:
  match a b:
    case None{} None{}: True{}
    case Some{x} Some{y}: Common.bytes_eq(x, y)
    case _ _: False{}

def overlay_body_fits(body: Maybe<&2, +List<U32>>, limit: U32) -> Bool:
  match body:
    case None{}: True{}
    case Some{bytes}: Nat.is_le(List.length(&2, U32, bytes), U32.to_nat(limit))

def overlay_session_checks(current: Bool, peer_ok: Bool, selected: Bool, fits: Bool) -> Result<&2, &2, OverlayAuthenticationError, Unit>:
  match current peer_ok selected fits:
    case False{} _ _ _: Fail{OverlaySessionExpired{}}
    case True{} False{} _ _: Fail{OverlayPeerMismatch{}}
    case True{} True{} False{} _: Fail{OverlaySelectionMismatch{}}
    case True{} True{} True{} False{}: Fail{OverlayBodyTooLarge{}}
    case True{} True{} True{} True{}: Done{Unit{}}

def overlay_session_check(+session: OverlaySessionBinding, +now: U64.U64, +peer: +List<U32>, +headers: +List<Auth.AuthHeader>, +body: Maybe<&2, +List<U32>>, response: Bool) -> Result<&2, &2, OverlayAuthenticationError, Unit>:
  match session response:
    case OverlaySessionBinding{digest, profile, expected_peer, until, _, max_response} True{}:
      overlay_session_checks(u64_lt(now, until), Common.bytes_eq(peer, expected_peer), selection_matches(headers, digest, profile), overlay_body_fits(body, max_response))
    case OverlaySessionBinding{digest, profile, expected_peer, until, max_request, _} False{}:
      overlay_session_checks(u64_lt(now, until), Common.bytes_eq(peer, expected_peer), selection_matches(headers, digest, profile), overlay_body_fits(body, max_request))

def overlay_request_target(req: Auth.HttpRequestAuth, target: OverlayRequestTarget) -> Bool:
  match req target:
    case Auth.HttpRequestAuth{_, method, path, query, _, _} OverlayRequestTarget{expected_method, expected_path, expected_query}:
      Common.bytes_eq(method, expected_method) && Common.bytes_eq(path, expected_path) && optional_bytes_eq(query, expected_query)

def authenticated_overlay_request.finish(checks: Result<&2, &2, OverlayAuthenticationError, Unit>, target_matches: Bool, verified: AuthReal.AuthenticatedHttpRequest) -> Result<&2, &2, OverlayAuthenticationError, AuthReal.AuthenticatedHttpRequest>:
  match checks target_matches:
    case Fail{err} _: Fail{err}
    case Done{_} False{}: Fail{OverlayTargetMismatch{}}
    case Done{_} True{}: Done{verified}

def authenticated_overlay_request.result(result: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>, session: OverlaySessionBinding, now: U64.U64, target: OverlayRequestTarget) -> Result<&2, &2, OverlayAuthenticationError, AuthReal.AuthenticatedHttpRequest>:
  match result:
    case Fail{err}: Fail{TransportAuthenticationFailed{err}}
    case Done{+verified}:
      match verified:
        case AuthReal.AuthenticatedHttpRequest{_, peer, +req}:
          match req:
            case Auth.HttpRequestAuth{_, _, _, _, headers, body}:
              authenticated_overlay_request.finish(overlay_session_check(session, now, peer, headers, body, False{}), overlay_request_target(req, target), verified)

def verify_overlay_request(state: AuthReal.AuthState, +time: AuthReal.TimePolicy, local_key: +List<U32>, proof: OverlayHttpProof, request: Auth.HttpRequestAuth, session: OverlaySessionBinding, target: OverlayRequestTarget) -> Result<&2, &2, OverlayAuthenticationError, AuthReal.AuthenticatedHttpRequest>:
  match time proof:
    case AuthReal.TimePolicy{now, _, _} OverlayHttpProof{version, peer, nonce, session_nonce, signature}:
      authenticated_overlay_request.result(AuthReal.verify_http_request(state, time, local_key, request, version, peer, nonce, session_nonce, signature), session, now, target)

def authenticated_overlay_response.finish(checks: Result<&2, &2, OverlayAuthenticationError, Unit>, verified: AuthReal.AuthenticatedHttpResponse) -> Result<&2, &2, OverlayAuthenticationError, AuthReal.AuthenticatedHttpResponse>:
  match checks:
    case Fail{err}: Fail{err}
    case Done{_}: Done{verified}

def authenticated_overlay_response.result(result: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpResponse>, session: OverlaySessionBinding, now: U64.U64) -> Result<&2, &2, OverlayAuthenticationError, AuthReal.AuthenticatedHttpResponse>:
  match result:
    case Fail{err}: Fail{TransportAuthenticationFailed{err}}
    case Done{+verified}:
      match verified:
        case AuthReal.AuthenticatedHttpResponse{_, peer, Auth.HttpResponseAuth{_, _, headers, body}}:
          authenticated_overlay_response.finish(overlay_session_check(session, now, peer, headers, body, True{}), verified)

def verify_overlay_response(state: AuthReal.AuthState, +time: AuthReal.TimePolicy, local_key: +List<U32>, proof: OverlayHttpProof, response: Auth.HttpResponseAuth, session: OverlaySessionBinding, expected_request_id: +List<U32>) -> Result<&2, &2, OverlayAuthenticationError, AuthReal.AuthenticatedHttpResponse>:
  match time proof:
    case AuthReal.TimePolicy{now, _, _} OverlayHttpProof{version, peer, nonce, session_nonce, signature}:
      authenticated_overlay_response.result(AuthReal.verify_http_response(state, time, local_key, expected_request_id, response, version, peer, nonce, session_nonce, signature), session, now)

# BRC-178 packet authentication follows BRC-77. The expected peer comes
# from the BRC-103 session, and the deadline comes from the open query.
type MarketSessionClaim is Data:
  MarketSessionClaim{query_id: +List<U32>, peer: +List<U32>, expires_at: U64.U64}

type MarketPacketError is Data:
  InvalidMarketRecord{error: SessionError}
  ExpiredMarketQuery{}
  MarketQueryMismatch{}
  MarketHostMismatch{}
  MarketCommitmentMismatch{}
  InvalidMarketPayload{}
  MarketSignatureFailed{error: Msg.MsgError}

def market_packet_context.choose(current: Bool, query: Bool, peer: Bool) -> Result<&2, &2, MarketPacketError, Unit>:
  match current query peer:
    case False{} _ _: Fail{ExpiredMarketQuery{}}
    case True{} False{} _: Fail{MarketQueryMismatch{}}
    case True{} True{} False{}: Fail{MarketHostMismatch{}}
    case True{} True{} True{}: Done{Unit{}}

def market_packet_context(session: MarketSessionClaim, now: U64.U64, query: +List<U32>, host: +List<U32>) -> Result<&2, &2, MarketPacketError, Unit>:
  match session:
    case MarketSessionClaim{expected_query, peer, expires_at}:
      market_packet_context.choose(u64_lt(now, expires_at), Common.bytes_eq(query, expected_query), Common.bytes_eq(host, peer))

def market_signature.result(result: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  match result:
    case Fail{err}: Fail{MarketSignatureFailed{err}}
    case Done{signed}: Done{signed}

def market_signature.signer(matches: Bool, +preimage: +List<U32>, envelope: Msg.SignedEnvelope, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  match matches:
    case False{}: Fail{MarketHostMismatch{}}
    case True{}:
      market_signature.result(Msg.verify_signed(preimage, envelope, verifier_key))

def market_signature.envelope(r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, preimage: +List<U32>, host: +List<U32>, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  match r:
    case Fail{err}: Fail{MarketSignatureFailed{err}}
    case Done{+envelope}:
      match envelope:
        case Msg.SignedEnvelope{signer, _, _, _}:
          market_signature.signer(Common.bytes_eq(signer, host), preimage, envelope, verifier_key)

def market_signature(preimage: String, signature: +List<U32>, host: +List<U32>, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  market_signature.envelope(Msg.parse_signed(signature), Auth.string_to_bytes(preimage), host, verifier_key)

# This result authenticates the specified preimage. Quoted fee and claimed
# attestation time are outside that preimage.
def verify_market_attestation.context(context: Result<&2, &2, MarketPacketError, Unit>, a: Attestation, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  match context:
    case Fail{err}: Fail{err}
    case Done{_}:
      match a:
        case Attestation{_, query, +host, hash, size, _, _, sig}:
          market_signature(attestation_preimage(query, host, hash, size), sig, host, verifier_key)

def verify_market_attestation.record(shape: Result<&2, &2, SessionError, SessionOk>, session: MarketSessionClaim, now: U64.U64, +a: Attestation, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  match shape:
    case Fail{err}: Fail{InvalidMarketRecord{err}}
    case Done{_}:
      match a:
        case Attestation{_, query, host, _, _, _, _, _}:
          verify_market_attestation.context(market_packet_context(session, now, query, host), a, verifier_key)

def verify_market_attestation(session: MarketSessionClaim, now: U64.U64, +a: Attestation, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>:
  verify_market_attestation.record(attestation_ok(a), session, now, a, verifier_key)

def market_delivery_payload(result: Result<&2, &2, MarketPacketError, Msg.AuthenticatedSigned>, payload: +List<U32>) -> Result<&2, &2, MarketPacketError, +List<U32>>:
  match result:
    case Fail{err}: Fail{err}
    case Done{_}: Done{payload}

def market_delivery_hash(commitment_ok: Bool, payload_ok: Bool, d: Delivery, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, +List<U32>>:
  match commitment_ok payload_ok d:
    case False{} _ _: Fail{MarketCommitmentMismatch{}}
    case True{} False{} _: Fail{InvalidMarketPayload{}}
    case True{} True{} Delivery{_, query, +host, hash, size, payload, sig}:
      market_delivery_payload(market_signature(delivery_preimage(query, host, hash, size), sig, host, verifier_key), payload)

def verify_market_delivery.context(context: Result<&2, &2, MarketPacketError, Unit>, expected_hash: +List<U32>, expected_size: U64.U64, +d: Delivery, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, +List<U32>>:
  match context:
    case Fail{err}: Fail{err}
    case Done{_}:
      match d:
        case Delivery{_, _, _, +hash, size, payload, _}:
          market_delivery_hash(Common.bytes_eq(hash, expected_hash) && Common.u64_eq(size, expected_size), delivery_hash_ok(hash, payload), d, verifier_key)

def verify_market_delivery.record(shape: Result<&2, &2, SessionError, SessionOk>, session: MarketSessionClaim, now: U64.U64, expected_hash: +List<U32>, expected_size: U64.U64, +d: Delivery, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, +List<U32>>:
  match shape:
    case Fail{err}: Fail{InvalidMarketRecord{err}}
    case Done{_}:
      match d:
        case Delivery{_, query, host, _, _, _, _}:
          verify_market_delivery.context(market_packet_context(session, now, query, host), expected_hash, expected_size, d, verifier_key)

def verify_market_delivery(session: MarketSessionClaim, now: U64.U64, expected_hash: +List<U32>, expected_size: U64.U64, +d: Delivery, verifier_key: +List<U32>) -> Result<&2, &2, MarketPacketError, +List<U32>>:
  verify_market_delivery.record(delivery_ok(d), session, now, expected_hash, expected_size, d, verifier_key)

# BRC-178 §Canonical payload hashing: the signed bytes contain the
# outpoint section only. The independent supplement must resolve it.
type MarketLookupError is Data:
  MarketLookupSignature{error: MarketPacketError}
  MarketLookupEvidence{error: Core.LookupVerificationError}
  MarketLookupNoncanonical{}
  MarketLookupSupplementMismatch{}
  MarketLookupLimit{}

def market_context_bytes(context: Maybe<&2, +List<U32>>) -> +List<U32>:
  match context:
    case None{}: Nil{}
    case Some{value}: value

def market_lookup_entry_cmp(a: Core.LookupCompactEntry, b: Core.LookupCompactEntry) -> Cmp:
  match a b:
    case Core.LookupCompactEntry{txid_a, index_a, ctx_a} Core.LookupCompactEntry{txid_b, index_b, ctx_b}:
      +index_cmp = U64.cmp_u64(U64.U64{index_a, 0}, U64.U64{index_b, 0})
      cmp_prefer(cmp_prefer(bytes_cmp(txid_a, txid_b), index_cmp),
        bytes_cmp(market_context_bytes(ctx_a), market_context_bytes(ctx_b)))

def market_lookup_ordered(entries: +List<Core.LookupCompactEntry>) -> Bool:
  match entries:
    case +a <> (+b <> rest): cmp_is_lt_bool(market_lookup_entry_cmp(a, b)) && market_lookup_ordered(b <> rest)
    case _: True{}

def market_lookup_evidence(~a: Data, r: Result<&2, &2, Core.LookupVerificationError, a>) -> Result<&2, &2, MarketLookupError, a>:
  match r:
    case Fail{error}: Fail{MarketLookupEvidence{error}}
    case Done{value}: Done{value}

def market_lookup_gate(same_suffix: Bool, ordered: Bool) -> Result<&2, &2, MarketLookupError, Unit>:
  match same_suffix ordered:
    case False{} _: Fail{MarketLookupSupplementMismatch{}}
    case True{} False{}: Fail{MarketLookupNoncanonical{}}
    case True{} True{}: Done{Unit{}}

def market_lookup_verify(+answer: Core.LookupAnswer, supplement: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketLookupError, +List<Core.VerifiedLookupOutput>>:
  match answer:
    case Core.LookupCompact{_, entries, beef}:
      do Result<&2, &2, MarketLookupError, +List<Core.VerifiedLookupOutput>>:
        _ : Unit <- market_lookup_gate(Common.bytes_eq(beef, supplement), market_lookup_ordered(entries))
        outputs : +List<Core.VerifiedLookupOutput> <- market_lookup_evidence(+List<Core.VerifiedLookupOutput>, Core.verify_lookup_answer(answer, view, policy))
        return outputs
    case _: Fail{MarketLookupSupplementMismatch{}}

def market_lookup_bounded(too_large: Bool, signed: Result<&2, &2, MarketPacketError, +List<U32>>, +supplement: +List<U32>, limits: Core.CompactLookupLimits, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketLookupError, +List<Core.VerifiedLookupOutput>>:
  match too_large signed:
    case True{} _: Fail{MarketLookupLimit{}}
    case False{} Fail{error}: Fail{MarketLookupSignature{error}}
    case False{} Done{payload}:
      do Result<&2, &2, MarketLookupError, +List<Core.VerifiedLookupOutput>>:
        answer : Core.LookupAnswer <- market_lookup_evidence(Core.LookupAnswer,
          Core.decode_compact_lookup_answer(List.append(&2, U32, payload, supplement), limits))
        outputs : +List<Core.VerifiedLookupOutput> <- market_lookup_verify(answer, supplement, view, policy)
        return outputs

def verify_market_lookup_delivery(session: MarketSessionClaim, now: U64.U64, hash: +List<U32>, size: U64.U64, +delivery: Delivery, verifier_key: +List<U32>, +supplement: +List<U32>, limits: Core.CompactLookupLimits, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketLookupError, +List<Core.VerifiedLookupOutput>>:
  match delivery:
    case Delivery{_, _, _, _, _, payload, _}:
      market_lookup_bounded(Validated.count_at_least(1048577n, payload) || Validated.count_at_least(1048577n, supplement),
        verify_market_delivery(session, now, hash, size, delivery, verifier_key), supplement, limits, view, policy)

# BRC-178 §Collect request: verify this host's single payout from an
# authenticated payer. The frozen floor is the host's remainder-free
# minimum for the selected quote/rank. Wallet settlement is a separate step.
type MarketCollectContext is Data:
  MarketCollectContext{query_id: +List<U32>, content_hash: +List<U32>, payer: +List<U32>, host: +List<U32>, expires_at: U64.U64, minimum_satoshis: U64.U64}

type VerifiedMarketPayment is Data:
  VerifiedMarketPayment{txid: +List<U32>, output_index: U32, rank: U32, satoshis: U64.U64}

type MarketCollectError is Data:
  MarketCollectShape{error: SessionError}
  MarketCollectExpired{}
  MarketCollectCommitment{}
  MarketCollectHostKey{}
  MarketCollectRanking{}
  MarketCollectDerivation{}
  MarketCollectLimit{}
  MarketCollectProof{error: SpvPackage.PackageError}
  MarketCollectMissingOutput{}
  MarketCollectDuplicateOutput{}
  MarketCollectInsufficient{}

def market_collect_rank.step(unique: Bool, matches: Bool, index: U32, found: Maybe<&2, U32>) -> Result<&2, &2, MarketCollectError, Maybe<&2, U32>>:
  match unique matches:
    case False{} _: Fail{MarketCollectRanking{}}
    case True{} True{}: Done{Some{index}}
    case True{} False{}: Done{found}

def market_collect_rank(ranking: +List<+List<U32>>, +host: +List<U32>, +index: U32, +seen: +List<+List<U32>>, state: Result<&2, &2, MarketCollectError, Maybe<&2, U32>>) -> Result<&2, &2, MarketCollectError, U32>:
  match ranking state:
    case _ Fail{error}: Fail{error}
    case Nil{} Done{Some{rank}}: Done{rank}
    case Nil{} Done{None{}}: Fail{MarketCollectRanking{}}
    case +key <> rest Done{found}:
      +next = market_collect_rank.step(notb(member_key(key, seen)), Common.bytes_eq(key, host), index, found)
      market_collect_rank(rest, host, U32.add(index, 1), key <> seen, next)

type MarketPayout is Data:
  MarketPayout{index: U32, output: Tx.TxOutBytes}

def market_payout_record(matches: Bool, output: Tx.TxOutBytes, index: U32, found: Maybe<&2, MarketPayout>) -> Result<&2, &2, MarketCollectError, Maybe<&2, MarketPayout>>:
  match matches found:
    case True{} Some{_}: Fail{MarketCollectDuplicateOutput{}}
    case True{} None{}: Done{Some{MarketPayout{index, output}}}
    case False{} _: Done{found}

def market_payout_find(outputs: +List<Tx.TxOutBytes>, +script: +List<U32>, +index: U32, found: Maybe<&2, MarketPayout>) -> Result<&2, &2, MarketCollectError, MarketPayout>:
  match outputs found:
    case Nil{} None{}: Fail{MarketCollectMissingOutput{}}
    case Nil{} Some{result}: Done{result}
    case Tx.TxOutBytes{amount, +locking} <> rest current:
      do Result<&2, &2, MarketCollectError, MarketPayout>:
        next : Maybe<&2, MarketPayout> <- market_payout_record(Common.bytes_eq(script, locking), Tx.TxOutBytes{amount, locking}, index, current)
        payout : MarketPayout <- market_payout_find(rest, script, U32.add(index, 1), next)
        return payout

def market_collect_require(ok: Bool, error: MarketCollectError) -> Result<&2, &2, MarketCollectError, Unit>:
  match ok:
    case False{}: Fail{error}
    case True{}: Done{Unit{}}

def market_collect_amount(amount: Result<&2, &2, Tx.TxWireError, U64.U64>, minimum: U64.U64, txid: +List<U32>, index: U32, rank: U32) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match amount:
    case Fail{_}: Fail{MarketCollectInsufficient{}}
    case Done{+paid}:
      do Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
        _ : Unit <- market_collect_require(notb(U64.is_zero(paid)) && u64_le(minimum, paid), MarketCollectInsufficient{})
        return VerifiedMarketPayment{txid, index, rank, paid}

def market_collect_amount.payout(payout: MarketPayout, minimum: U64.U64, txid: +List<U32>, rank: U32) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match payout:
    case MarketPayout{index, output}: market_collect_amount(Tx.sat64(output), minimum, txid, index, rank)

def market_collect_subject(tx: Maybe<&2, Tx.TransactionBytes>, script: +List<U32>, minimum: U64.U64, txid: +List<U32>, rank: U32) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match tx:
    case None{}: Fail{MarketCollectMissingOutput{}}
    case Some{Tx.TransactionBytes{_, _, outputs, _}}:
      do Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
        payout : MarketPayout <- market_payout_find(outputs, script, 0, None{})
        paid : VerifiedMarketPayment <- market_collect_amount.payout(payout, minimum, txid, rank)
        return paid

def market_collect_verified(verification: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, beef: ReleaseBeef.BeefV2, script: +List<U32>, minimum: U64.U64, rank: U32) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match verification beef:
    case Fail{error} _: Fail{MarketCollectProof{error}}
    case Done{SpvPackage.FullSpvVerified{+id, _}} ReleaseBeef.BeefV2{_, txs}:
      market_collect_subject(Remittance.find_subject_tx(txs, id), script, minimum, id, rank)

def market_collect_atomic(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, script: +List<U32>, minimum: U64.U64, rank: U32, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match parsed:
    case Fail{error}: Fail{MarketCollectProof{SpvPackage.AtomicFailure{error}}}
    case Done{+parts}:
      match parts:
        case Atomic.AtomicParts{_, beef}: market_collect_verified(SpvPackage.verify_atomic_wire(Done{parts}, view, policy), beef, script, minimum, rank)

def market_collect_key(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, error: MarketCollectError) -> Result<&2, &2, MarketCollectError, +List<U32>>:
  match r:
    case Done{key}: Done{key}
    case Fail{_}: Fail{error}

def market_collect_bind(context: MarketCollectContext, now: U64.U64, collect: CollectRequest, +host_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match context collect:
    case MarketCollectContext{expected_query, expected_hash, payer, +host, expiry, minimum} CollectRequest{_, +query, hash, ranking, PaymentObject{+prefix, +suffix, beef}, _}:
      do Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
        _ : Unit <- market_collect_require(u64_lt(now, expiry), MarketCollectExpired{})
        _ : Unit <- market_collect_require(Common.bytes_eq(query, expected_query) && Common.bytes_eq(hash, expected_hash), MarketCollectCommitment{})
        +rank : U32 <- market_collect_rank(ranking, host, 1, Nil{}, Done{None{}})
        _ : Unit <- market_collect_require(String.eq(prefix, Common.b64_encode(query)) && String.eq(suffix, Common.b64_encode([0, rank])), MarketCollectDerivation{})
        derived_host : +List<U32> <- market_collect_key(Brc43.counterparty_sec_bytes(host_key, Brc43.Self{}), MarketCollectHostKey{})
        _ : Unit <- market_collect_require(Common.bytes_eq(derived_host, host), MarketCollectHostKey{})
        child : +List<U32> <- market_collect_key(Remittance.derive_brc29_payment_pubkey(host_key, payer, prefix, suffix, True{}), MarketCollectDerivation{})
        verified : VerifiedMarketPayment <- market_collect_atomic(Atomic.atomic_parse(beef), Remittance.brc29_p2pkh_script(child), minimum, rank, view, policy)
        return verified

def market_collect_shape(shape: Result<&2, &2, SessionError, SessionOk>, context: MarketCollectContext, now: U64.U64, collect: CollectRequest, host_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match shape:
    case Fail{error}: Fail{MarketCollectShape{error}}
    case Done{_}: market_collect_bind(context, now, collect, host_key, view, policy)

def market_collect_bounded(too_large: Bool, context: MarketCollectContext, now: U64.U64, +collect: CollectRequest, host_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match too_large:
    case True{}: Fail{MarketCollectLimit{}}
    case False{}: market_collect_shape(collect_request_ok(collect), context, now, collect, host_key, view, policy)

def verify_market_collect(context: MarketCollectContext, now: U64.U64, +collect: CollectRequest, host_key: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MarketCollectError, VerifiedMarketPayment>:
  match collect:
    case CollectRequest{_, _, _, _, PaymentObject{_, _, beef}, _}:
      market_collect_bounded(Validated.count_at_least(1048577n, beef), context, now, collect, host_key, view, policy)

# Shared BRC-192 canonical string and UTF-8 representation.
def json_codepoints.go(s: String, reversed: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}: Bytes.reverse(reversed)
    case SCon{Chr{code}, rest}: json_codepoints.go(rest, code <> reversed)

def json_codepoints(s: String) -> +List<U32>:
  json_codepoints.go(s, Nil{})

def json_escape_control(+code: U32) -> String:
  match code:
    case 8: "\\b"
    case 9: "\\t"
    case 10: "\\n"
    case 12: "\\f"
    case 13: "\\r"
    case _: "\\u00" ++ Bytes.byte_hex(code)

def json_escape_printable(+code: U32) -> String:
  match code:
    case 34: "\\\""
    case 92: "\\\\"
    case _: SCon{Chr{code}, SNil{}}

def json_escape_char(+code: U32, control: Bool) -> String:
  match control:
    case True{}: json_escape_control(code)
    case False{}: json_escape_printable(code)

def json_escape_string.go(s: String, escaped: String) -> String:
  match s:
    case SNil{}: escaped
    case SCon{Chr{+code}, rest}:
      json_escape_string.go(rest, escaped ++ json_escape_char(code, U32.is_lt(code, 32)))

def json_escape_string(s: String) -> String:
  json_escape_string.go(s, SNil{})

def packet_json_string(s: String) -> String:
  "\"" ++ json_escape_string(s) ++ "\""

# BRC-194 §§3–6, installed author-document-v1 policy. The adapter supplies
# the authenticated caller, selected policy parameters and trusted clock.
type AuthorDocumentPolicy is Data:
  AuthorDocumentPolicy{chain: Chain, service: String, max_text_bytes: U32, max_lifetime: U64.U64, future_allowance: U64.U64, authors: +List<+List<U32>>}

type VerifiedDocumentProposal is Data:
  VerifiedDocumentProposal{body: ProposalBody, proposal_id: +List<U32>, signed_wire: +List<U32>}

type DocumentProposalError is Data:
  DocumentProposalWireInvalid{}
  DocumentProposalWireLimit{}
  DocumentProposalUnsupportedExtension{}
  DocumentProposalShape{error: SessionError}
  DocumentPolicyUnsupported{}
  DocumentProposalSelectionMismatch{}
  DocumentAuthorUnauthorized{}
  DocumentRecipientsInvalid{}
  DocumentAnchorsInvalid{}
  DocumentTransactionForbidden{}
  DocumentTextInvalid{}
  DocumentProposalSignatureFailed{error: Msg.MsgError}
  DocumentProposalSignerMismatch{}
  DocumentProposalVerifierNotAnyone{}
  DocumentProposalExpired{}
  DocumentProposalFutureIssued{}
  DocumentProposalRevisionConflict{}
  DocumentProposalTerminal{}

def author_document_policy_id() -> String:
  "https://bsv.brc.dev/overlays/0194#author-document-v1"

def author_document_policy_digest(maximum: U32) -> +List<U32>:
  Hash.sha256(json_codepoints("BRC-OUTPUT/1/proposal-policy" ++ SCon{Chr{0}, SNil{}} ++
    "{\"id\":" ++ packet_json_string(author_document_policy_id()) ++
    ",\"parameters\":{\"maxTextBytes\":" ++ size_decimal(U64.U64{maximum, 0}) ++ "}}"))

def author_document_ref_matches(ref: ProposalPolicyRef, +maximum: U32) -> Bool:
  match ref:
    case ProposalPolicyRef{id, digest}:
      code_in(maximum, 1, 4096) && String.eq(id, author_document_policy_id()) &&
      Common.bytes_eq(digest, author_document_policy_digest(maximum))

def proposal_chain_equal(a: Chain, b: Chain) -> Bool:
  match a b:
    case Chain{an, ah} Chain{bn, bh}: String.eq(an, bn) && Common.bytes_eq(ah, bh)

def document_identity_in(+identity: +List<U32>, identities: +List<+List<U32>>) -> Bool:
  match identities:
    case Nil{}: False{}
    case first <> rest: Common.bytes_eq(first, identity) || document_identity_in(identity, rest)

def document_identity_keys_ok(keys: +List<+List<U32>>) -> Bool:
  match keys:
    case Nil{}: True{}
    case first <> rest: Msg.valid_compressed(first) && document_identity_keys_ok(rest)

def document_recipient_set_ok(+author: +List<U32>, +keys: +List<+List<U32>>) -> Bool:
  document_identity_in(author, keys) && Nat.is_le(list_len_keys(keys), 32n) && document_identity_keys_ok(keys)

def document_anchors_ok(chain: Chain, anchors: +List<Outpoint>) -> Bool:
  match anchors:
    case Nil{}: True{}
    case Outpoint{network, genesis, txid, _} <> Nil{}:
      Common.hash32_ok(txid) && proposal_chain_equal(chain, Chain{network, genesis})
    case _: False{}

def document_proposal_shape(r: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match r:
    case Fail{error}: Fail{DocumentProposalShape{error}}
    case Done{_}: Done{Unit{}}

def document_proposal_context(policy_ok: Bool, selection: Bool, author: Bool, recipients: Bool, anchors: Bool, hash_shapes: Bool, has_tx: Bool) -> Result<&2, &2, DocumentProposalError, Unit>:
  match policy_ok selection author recipients anchors hash_shapes has_tx:
    case False{} _ _ _ _ _ _: Fail{DocumentPolicyUnsupported{}}
    case True{} False{} _ _ _ _ _: Fail{DocumentProposalSelectionMismatch{}}
    case True{} True{} False{} _ _ _ _: Fail{DocumentAuthorUnauthorized{}}
    case True{} True{} True{} False{} _ _ _: Fail{DocumentRecipientsInvalid{}}
    case True{} True{} True{} True{} False{} _ _: Fail{DocumentAnchorsInvalid{}}
    case True{} True{} True{} True{} True{} False{} _: Fail{DocumentProposalShape{BadChannel{}}}
    case True{} True{} True{} True{} True{} True{} True{}: Fail{DocumentTransactionForbidden{}}
    case True{} True{} True{} True{} True{} True{} False{}: Done{Unit{}}

def document_proposal_prev_bytes(previous: Maybe<&2, +List<U32>>) -> Bool:
  match previous:
    case None{}: True{}
    case Some{digest}: Common.hash32_ok(digest)

def document_check_policy(installed: AuthorDocumentPolicy, caller: +List<U32>, proposal: ProposalBody) -> Result<&2, &2, DocumentProposalError, Unit>:
  match installed proposal:
    case AuthorDocumentPolicy{chain, service, maximum, lifetime, _, authors} ProposalBody{_, given_service, +given_chain, policy, channel, _, previous, +author, recipients, anchors, _, _, _, _, transaction}:
      document_proposal_context(author_document_ref_matches(policy, maximum) && notb(U64.is_zero(lifetime)),
        String.eq(service, given_service) && proposal_chain_equal(chain, given_chain),
        Common.bytes_eq(caller, author) && document_identity_in(author, authors),
        document_recipient_set_ok(author, recipients), document_anchors_ok(given_chain, anchors),
        Common.hash32_ok(channel) && document_proposal_prev_bytes(previous), prev_is_some(transaction))

def document_text_fits(bytes: +List<U32>, full: Bool, +left: U32) -> Bool:
  match bytes full:
    case Nil{} _: True{}
    case _ True{}: False{}
    case (_ <> rest) False{}: document_text_fits(rest, U32.is_eq(left, 1), U32.sub(left, 1))

def document_text_matches(value: Bool) -> Result<&2, &2, DocumentProposalError, Unit>:
  match value:
    case True{}: Done{Unit{}}
    case False{}: Fail{DocumentTextInvalid{}}

def document_valid_text(fits: Bool, payload: +List<U32>, canonical: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match fits canonical:
    case True{} Done{bytes}: document_text_matches(Common.bytes_eq(payload, bytes))
    case _ _: Fail{DocumentTextInvalid{}}

def document_text_encoding(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +maximum: U32, text: String, payload: +List<U32>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match r:
    case Fail{_}: Fail{DocumentTextInvalid{}}
    case Done{bytes}:
      document_valid_text(document_text_fits(bytes, U32.is_eq(maximum, 0), maximum), payload,
        Common.utf8_encode(json_codepoints("{\"text\":" ++ packet_json_string(text) ++ "}")))

def document_signature_verdict(r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match r:
    case Fail{error}: Fail{DocumentProposalSignatureFailed{error}}
    case Done{_}: Done{Unit{}}

def document_signature_roles(author: Bool, public: Bool, preimage: +List<U32>, envelope: Msg.SignedEnvelope) -> Result<&2, &2, DocumentProposalError, Unit>:
  match author public:
    case False{} _: Fail{DocumentProposalSignerMismatch{}}
    case True{} False{}: Fail{DocumentProposalVerifierNotAnyone{}}
    case True{} True{}: document_signature_verdict(Msg.verify_signed(preimage, envelope, Nil{}))

def document_proposal_signature(parsed: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, author: +List<U32>, preimage: +List<U32>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match parsed:
    case Fail{error}: Fail{DocumentProposalSignatureFailed{error}}
    case Done{+envelope}:
      match envelope:
        case Msg.SignedEnvelope{signer, verifier, _, _}:
          document_signature_roles(Common.bytes_eq(author, signer), Common.bytes_eq(verifier, [0]), preimage, envelope)

type DocumentProposalHead is Data:
  DocumentProposalHead{proposal: VerifiedDocumentProposal, status: ProposalStatus}

type DocumentPutChange is Data:
  RecordDocumentProposal{head: DocumentProposalHead}
  ReplayDocumentProposal{head: DocumentProposalHead}

def document_read_allowed(proposal: VerifiedDocumentProposal, +caller: +List<U32>, locally_allowed: +List<+List<U32>>) -> Bool:
  match proposal:
    case VerifiedDocumentProposal{ProposalBody{_, _, _, _, _, _, _, _, recipients, _, _, _, _, _, _}, _, _}:
      document_identity_in(caller, recipients) && document_identity_in(caller, locally_allowed)

def document_is_update(operation: ProposalOperation) -> Bool:
  match operation:
    case OpUpdate{}: True{}
    case OpWithdraw{}: False{}

def document_proposal_status(operation: ProposalOperation) -> ProposalStatus:
  match operation:
    case OpUpdate{}: ProposalActive{}
    case OpWithdraw{}: ProposalWithdrawn{}

def document_body_before_expiry(body: ProposalBody, now: U64.U64) -> Bool:
  match body:
    case ProposalBody{_, _, _, _, _, _, _, _, _, _, _, expires, _, _, _}:
      u64_lt(now, expires)

def document_before_expiry(proposal: VerifiedDocumentProposal, now: U64.U64) -> Bool:
  match proposal:
    case VerifiedDocumentProposal{body, _, _}: document_body_before_expiry(body, now)

def document_future_fits(r: Result<&2, &2, U64.AmountError, U64.U64>, allowance: U64.U64) -> Bool:
  match r:
    case Fail{_}: True{}
    case Done{ahead}: u64_le(ahead, allowance)

def document_future_ok(proposal: VerifiedDocumentProposal, now: U64.U64, allowance: U64.U64) -> Bool:
  match proposal:
    case VerifiedDocumentProposal{ProposalBody{_, _, _, _, _, _, _, _, _, _, issued, _, _, _, _}, _, _}:
      document_future_fits(U64.sub(issued, now), allowance)

def document_keys_equal(a: +List<+List<U32>>, b: +List<+List<U32>>) -> Bool:
  match a b:
    case Nil{} Nil{}: True{}
    case Con{ak, ar} Con{bk, br}: Common.bytes_eq(ak, bk) && document_keys_equal(ar, br)
    case _ _: False{}

def document_anchor_sets_equal(a: +List<Outpoint>, b: +List<Outpoint>) -> Bool:
  match a b:
    case Nil{} Nil{}: True{}
    case Con{first, Nil{}} Con{other, Nil{}}: anchor_eq(first, other)
    case _ _: False{}

def document_policy_refs_equal(a: ProposalPolicyRef, b: ProposalPolicyRef) -> Bool:
  match a b:
    case ProposalPolicyRef{ai, ad} ProposalPolicyRef{bi, bd}: String.eq(ai, bi) && Common.bytes_eq(ad, bd)

def document_head_fields_match(old: ProposalBody, next: ProposalBody) -> Bool:
  match old next:
    case ProposalBody{_, os, oc, op, och, _, _, oa, orc, oan, _, _, _, _, _} ProposalBody{_, ns, nc, np, nch, _, _, na, nrc, nan, _, _, _, _, _}:
      String.eq(os, ns) && proposal_chain_equal(oc, nc) && document_policy_refs_equal(op, np) &&
      Common.bytes_eq(och, nch) && Common.bytes_eq(oa, na) && document_keys_equal(orc, nrc) && document_anchor_sets_equal(oan, nan)

def document_revision_matches(next: Result<&2, &2, U64.AmountError, U64.U64>, rev: U64.U64, previous: Maybe<&2, +List<U32>>, digest: +List<U32>) -> Bool:
  match next previous:
    case Done{expected} Some{id}: u64_eq(expected, rev) && Common.bytes_eq(id, digest)
    case _ _: False{}

def document_is_successor(old: ProposalBody, next: ProposalBody, digest: +List<U32>) -> Bool:
  match old next:
    case ProposalBody{_, _, _, _, _, revision, _, _, _, _, _, _, _, _, _} ProposalBody{_, _, _, _, _, new_rev, previous, _, _, _, _, _, _, _, _}:
      document_revision_matches(U64.add(revision, U64.U64{1, 0}), new_rev, previous, digest)

def document_put_advance(active: Bool, fresh: Bool, future: Bool, linked: Bool, +new: VerifiedDocumentProposal) -> Result<&2, &2, DocumentProposalError, DocumentPutChange>:
  match active fresh future linked:
    case False{} _ _ _: Fail{DocumentProposalTerminal{}}
    case True{} False{} _ _: Fail{DocumentProposalExpired{}}
    case True{} True{} False{} _: Fail{DocumentProposalFutureIssued{}}
    case True{} True{} True{} False{}: Fail{DocumentProposalRevisionConflict{}}
    case True{} True{} True{} True{}:
      match new:
        case VerifiedDocumentProposal{ProposalBody{_, _, _, _, _, _, _, _, _, _, _, _, operation, _, _}, _, _}:
          Done{RecordDocumentProposal{DocumentProposalHead{new, document_proposal_status(operation)}}}

def document_status_active(status: ProposalStatus) -> Bool:
  match status:
    case ProposalActive{}: True{}
    case _: False{}

def document_put_initial(+new: VerifiedDocumentProposal, +now: U64.U64, allowance: U64.U64) -> Result<&2, &2, DocumentProposalError, DocumentPutChange>:
  match new:
    case VerifiedDocumentProposal{ProposalBody{_, _, _, _, _, revision, _, _, _, _, _, _, operation, _, _}, _, _}:
      document_put_advance(True{}, document_before_expiry(new, now), document_future_ok(new, now, allowance),
        U64.is_zero(revision) && document_is_update(operation), new)

def document_put_compare(same: Bool, previous: DocumentProposalHead, +new: VerifiedDocumentProposal, +now: U64.U64, allowance: U64.U64) -> Result<&2, &2, DocumentProposalError, DocumentPutChange>:
  match same previous new:
    case True{} _ _: Done{ReplayDocumentProposal{previous}}
    case False{} DocumentProposalHead{VerifiedDocumentProposal{+old_body, +digest, _}, status} VerifiedDocumentProposal{+body, _, _}:
      document_put_advance(document_status_active(status), document_body_before_expiry(old_body, now) && document_before_expiry(new, now),
        document_future_ok(new, now, allowance), document_head_fields_match(old_body, body) && document_is_successor(old_body, body, digest), new)

def document_put_prior(+head: DocumentProposalHead, digest: +List<U32>, incoming: VerifiedDocumentProposal, now: U64.U64, allowance: U64.U64) -> Result<&2, &2, DocumentProposalError, DocumentPutChange>:
  match head:
    case DocumentProposalHead{VerifiedDocumentProposal{_, existing, _}, _}:
      document_put_compare(Common.bytes_eq(existing, digest), head, incoming, now, allowance)

def prepare_document_put_change(prior: Maybe<&2, DocumentProposalHead>, +incoming: VerifiedDocumentProposal, now: U64.U64, allowance: U64.U64) -> Result<&2, &2, DocumentProposalError, DocumentPutChange>:
  match prior incoming:
    case None{} _: document_put_initial(incoming, now, allowance)
    case Some{head} VerifiedDocumentProposal{_, digest, _}:
      document_put_prior(head, digest, incoming, now, allowance)

# The caller has just authenticated the incoming packet. Reapply current
# configured authority and use the selected profile's future window.
def prepare_document_put(+installed: AuthorDocumentPolicy, caller: +List<U32>, prior: Maybe<&2, DocumentProposalHead>, +incoming: VerifiedDocumentProposal, now: U64.U64) -> Result<&2, &2, DocumentProposalError, DocumentPutChange>:
  match installed incoming:
    case AuthorDocumentPolicy{_, _, _, _, allowance, _} VerifiedDocumentProposal{body, _, _}:
      do Result<&2, &2, DocumentProposalError, DocumentPutChange>:
        _ : Unit <- document_check_policy(installed, caller, body)
        change : DocumentPutChange <- prepare_document_put_change(prior, incoming, now, allowance)
        return change

# BRC-194 §6. Reserve only after checking current authority, exact head,
# claim, SPV and the installed policy's output and optional anchor relation.
type DocumentFinalizeRequest is Data:
  DocumentFinalizeRequest{version: U32, operation_id: String, service: String, proposal_id: +List<U32>, beef: +List<U32>, txid: +List<U32>}

type DocumentFinalization is Data:
  DocumentFinalization{caller: +List<U32>, service: String, operation_id: String, proposal_id: +List<U32>, txid: +List<U32>, raw_transaction: +List<U32>}

type DocumentFinalizeError is Data:
  InvalidDocumentFinalizeRequest{}
  DocumentFinalizePolicyError{error: DocumentProposalError}
  DocumentFinalizeWrongHead{}
  DocumentFinalizeInactive{}
  DocumentFinalizeExpired{}
  DocumentFinalizePackageFailed{error: Core.LookupVerificationError}
  DocumentFinalizeSubjectMismatch{}
  DocumentFinalizeTransactionMissing{}
  DocumentFinalizeCommitmentMismatch{}
  DocumentFinalizeAnchorMismatch{}

def document_operation_chars(id: String, ok: Bool) -> Bool:
  match id:
    case SNil{}: ok
    case SCon{Chr{+c}, rest}:
      document_operation_chars(rest, ok && (code_in(c, 65, 90) || code_in(c, 97, 122) || code_in(c, 48, 57) || U32.is_eq(c, 95) || U32.is_eq(c, 45)))

def document_operation_id_ok(+id: String) -> Bool:
  +len = string_len_bytes(id)
  Nat.is_le(16n, len) && Nat.is_le(len, 128n) && document_operation_chars(id, True{})

def document_finalize_guard(valid: Bool, current: Bool, active: Bool, fresh: Bool) -> Result<&2, &2, DocumentFinalizeError, Unit>:
  match valid current active fresh:
    case False{} _ _ _: Fail{InvalidDocumentFinalizeRequest{}}
    case True{} False{} _ _: Fail{DocumentFinalizeWrongHead{}}
    case True{} True{} False{} _: Fail{DocumentFinalizeInactive{}}
    case True{} True{} True{} False{}: Fail{DocumentFinalizeExpired{}}
    case True{} True{} True{} True{}: Done{Unit{}}

def document_finalize_policy(r: Result<&2, &2, DocumentProposalError, Unit>) -> Result<&2, &2, DocumentFinalizeError, Unit>:
  match r:
    case Fail{error}: Fail{DocumentFinalizePolicyError{error}}
    case Done{ok}: Done{ok}

def document_commitment_script(id: +List<U32>) -> +List<U32>:
  List.append(&2, U32, [0, 106, 36, 80, 82, 80, 49], id)

def document_commitment_matches(outputs: +List<Tx.TxOutBytes>, id: +List<U32>) -> Bool:
  match outputs:
    case Nil{}: False{}
    case Tx.TxOutBytes{satoshis, script} <> _:
      Common.bytes_eq(satoshis, [1, 0, 0, 0, 0, 0, 0, 0]) && Common.bytes_eq(script, document_commitment_script(id))

def document_anchor_consumed(anchors: +List<Outpoint>, inputs: +List<Tx.TxInBytes>) -> Bool:
  match anchors inputs:
    case Nil{} _: True{}
    case Con{Outpoint{_, _, txid, index}, Nil{}} Con{Tx.TxInBytes{+prevout, _, _}, _}:
      match prevout:
        case Prevout.Outpoint{actual, vout}:
          notb(TxValidate.prevout_is_coinbase(prevout)) && Common.bytes_eq(Bytes.reverse(txid), actual) && U32.is_eq(index, vout)
    case _ _: False{}

def document_finalize_relation(commitment_ok: Bool, anchor_ok: Bool, tx: Tx.TransactionBytes) -> Result<&2, &2, DocumentFinalizeError, +List<U32>>:
  match commitment_ok anchor_ok:
    case False{} _: Fail{DocumentFinalizeCommitmentMismatch{}}
    case True{} False{}: Fail{DocumentFinalizeAnchorMismatch{}}
    case True{} True{}: Done{Tx.serialize(tx)}

def document_finalize_tx(found: Maybe<&2, Tx.TransactionBytes>, id: +List<U32>, anchors: +List<Outpoint>) -> Result<&2, &2, DocumentFinalizeError, +List<U32>>:
  match found:
    case None{}: Fail{DocumentFinalizeTransactionMissing{}}
    case Some{+tx}:
      match tx:
        case Tx.TransactionBytes{_, inputs, outputs, _}:
          document_finalize_relation(document_commitment_matches(outputs, id), document_anchor_consumed(anchors, inputs), tx)

def document_finalize_subject(equal: Bool, found: Maybe<&2, Tx.TransactionBytes>, id: +List<U32>, anchors: +List<Outpoint>) -> Result<&2, &2, DocumentFinalizeError, +List<U32>>:
  match equal:
    case False{}: Fail{DocumentFinalizeSubjectMismatch{}}
    case True{}: document_finalize_tx(found, id, anchors)

def document_finalize_package(r: Result<&2, &2, Core.LookupVerificationError, Core.LookupPackage>, declared: +List<U32>, id: +List<U32>, anchors: +List<Outpoint>) -> Result<&2, &2, DocumentFinalizeError, +List<U32>>:
  match r:
    case Fail{error}: Fail{DocumentFinalizePackageFailed{error}}
    case Done{Core.LookupPackage{+subject, records}}:
      document_finalize_subject(Common.bytes_eq(subject, Bytes.reverse(declared)), Remittance.find_subject_tx(records, subject), id, anchors)

def document_finalize_prepare(+body: ProposalBody, id: +List<U32>, status: ProposalStatus, request: DocumentFinalizeRequest, installed: AuthorDocumentPolicy, +caller: +List<U32>, now: U64.U64, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, DocumentFinalizeError, DocumentFinalization>:
  match body request:
    case ProposalBody{_, actual_service, _, _, _, _, _, _, _, anchors, _, _, _, _, _} DocumentFinalizeRequest{version, +operation, +service, +named, +beef, +txid}:
      do Result<&2, &2, DocumentFinalizeError, DocumentFinalization>:
        _ : Unit <- document_finalize_policy(document_check_policy(installed, caller, body))
        _ : Unit <- document_finalize_guard(U32.is_eq(version, 1) && document_operation_id_ok(operation) &&
          Common.hash32_ok(named) && Common.hash32_ok(txid) && list_nonempty(beef),
          String.eq(service, actual_service) && Common.bytes_eq(named, id), document_status_active(status), document_body_before_expiry(body, now))
        raw : +List<U32> <- document_finalize_package(Core.lookup_package(beef, view, policy), txid, named, anchors)
        return DocumentFinalization{caller, service, operation, named, txid, raw}

# This value is ready for the adapter's compare-and-swap and durable admission
# reservation. It does not represent a committed admission or a mined result.
def prepare_document_finalization(installed: AuthorDocumentPolicy, caller: +List<U32>, head: DocumentProposalHead, request: DocumentFinalizeRequest, now: U64.U64, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, DocumentFinalizeError, DocumentFinalization>:
  match head:
    case DocumentProposalHead{VerifiedDocumentProposal{body, id, _}, status}:
      document_finalize_prepare(body, id, status, request, installed, caller, now, view, policy)

# Canonical JSON shared by signed overlay packets and reachability tokens.
type PacketJson is Data:
  PacketObject{members: +List<PacketMember>}
  PacketArray{elements: +List<PacketJson>}
  PacketString{text: String}
  PacketInteger{value: PacketJsonInteger}
  PacketWideInteger{}
  PacketBoolean{value: Bool}
  PacketNull{}

type PacketMember is Data:
  PacketMember{key: String, value: PacketJson}

type PacketJsonError is Data:
  PacketJsonInvalid{}
  PacketJsonLimit{}

type PacketJsonInteger is Data:
  PacketJsonInteger{magnitude: U64.U64, negative: Bool}

type PacketValueOut is Data:
  PacketValueOut{value: PacketJson, rest: +List<U32>}

type PacketStringOut is Data:
  PacketStringOut{text: String, rest: +List<U32>}

type PacketCodeOut is Data:
  PacketCodeOut{code: U32, rest: +List<U32>}

def packet_json_hex_quad(valid: Bool, a: U32, b: U32, c: U32, d: U32, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match valid:
    case False{}: Fail{PacketJsonInvalid{}}
    case True{}:
      +code = U32.add(U32.mul(Bsv21.hex_any_val(a), 4096), U32.add(U32.mul(Bsv21.hex_any_val(b), 256), U32.add(U32.mul(Bsv21.hex_any_val(c), 16), Bsv21.hex_any_val(d))))
      Done{PacketCodeOut{code, rest}}

def packet_json_read_hex_quad(bytes: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match bytes:
    case +a <> (+b <> (+c <> (+d <> rest))):
      packet_json_hex_quad(Bsv21.is_hex_any(a) && Bsv21.is_hex_any(b) && Bsv21.is_hex_any(c) && Bsv21.is_hex_any(d), a, b, c, d, rest)
    case _: Fail{PacketJsonInvalid{}}

def packet_json_surrogate_pair(valid: Bool, high: U32, low: U32, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match valid:
    case False{}: Fail{PacketJsonInvalid{}}
    case True{}:
      Done{PacketCodeOut{U32.add(65536, U32.add(U32.mul(U32.sub(high, 55296), 1024), U32.sub(low, 56320))), rest}}

def packet_json_low_surrogate(high: U32, parsed: Result<&2, &2, PacketJsonError, PacketCodeOut>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match parsed:
    case Fail{error}: Fail{error}
    case Done{PacketCodeOut{+low, rest}}:
      packet_json_surrogate_pair(code_in(low, 56320, 57343), high, low, rest)

def packet_json_high_surrogate(high: U32, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match rest:
    case 92 <> (117 <> digits): packet_json_low_surrogate(high, packet_json_read_hex_quad(digits))
    case _: Fail{PacketJsonInvalid{}}

def packet_json_unicode_code(high: Bool, low: Bool, code: U32, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match high low:
    case True{} _: packet_json_high_surrogate(code, rest)
    case False{} True{}: Fail{PacketJsonInvalid{}}
    case False{} False{}: Done{PacketCodeOut{code, rest}}

def packet_json_unicode_escape(parsed: Result<&2, &2, PacketJsonError, PacketCodeOut>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match parsed:
    case Fail{error}: Fail{error}
    case Done{PacketCodeOut{+code, rest}}:
      packet_json_unicode_code(code_in(code, 55296, 56319), code_in(code, 56320, 57343), code, rest)

def packet_json_simple_escape(code: Maybe<&2, U32>, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match code:
    case None{}: Fail{PacketJsonInvalid{}}
    case Some{c}: Done{PacketCodeOut{c, rest}}

def packet_json_string_escape(bytes: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match bytes:
    case Nil{}: Fail{PacketJsonInvalid{}}
    case 117 <> hex: packet_json_unicode_escape(packet_json_read_hex_quad(hex))
    case c <> rest: packet_json_simple_escape(Bsv21.parse_json_str.esc_simple(c), rest)

def packet_json_plain_char(control: Bool, c: U32, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match control:
    case True{}: Fail{PacketJsonInvalid{}}
    case False{}: Done{PacketCodeOut{c, rest}}

def packet_json_read_char(bytes: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketCodeOut>:
  match bytes:
    case Nil{}: Fail{PacketJsonInvalid{}}
    case 92 <> rest: packet_json_string_escape(rest)
    case +c <> rest: packet_json_plain_char(U32.is_lt(c, 32), c, rest)

def packet_json_read_string(fuel: Nat, step: Result<&2, &2, PacketJsonError, PacketCodeOut>, acc: String) -> Result<&2, &2, PacketJsonError, PacketStringOut>:
  match fuel step:
    case 0n _: Fail{PacketJsonLimit{}}
    case 1n+_ Fail{error}: Fail{error}
    case 1n+p Done{PacketCodeOut{code, rest}}:
      match rest:
        case 34 <> after: Done{PacketStringOut{String.reverse(SCon{Chr{code}, acc}), after}}
        case first <> after: packet_json_read_string(p, packet_json_read_char(first <> after), SCon{Chr{code}, acc})
        case Nil{}: Fail{PacketJsonInvalid{}}

def packet_json_start_string(bytes: +List<U32>, fuel: Nat) -> Result<&2, &2, PacketJsonError, PacketStringOut>:
  match bytes:
    case 34 <> rest: Done{PacketStringOut{SNil{}, rest}}
    case first <> rest: packet_json_read_string(fuel, packet_json_read_char(first <> rest), SNil{})
    case Nil{}: Fail{PacketJsonInvalid{}}

def packet_json_integer_bound(fits: Bool, zero: Bool, magnitude: U64.U64, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match fits zero:
    case False{} _: Fail{PacketJsonInvalid{}}
    case True{} True{}: Done{PacketValueOut{PacketInteger{PacketJsonInteger{magnitude, False{}}}, rest}}
    case True{} False{}: Done{PacketValueOut{PacketInteger{PacketJsonInteger{magnitude, negative}}, rest}}

def packet_json_integer_done(parsed: Result<&2, &2, Bsv21.Bsv21ValidError, U64.U64>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match parsed:
    case Fail{_}: Fail{PacketJsonInvalid{}}
    case Done{+n}:
      packet_json_integer_bound(u64_le(n, U64.U64{4294967295, 2097151}), U64.is_zero(n), n, negative, rest)

def packet_json_digit_head(bytes: +List<U32>) -> Bool:
  match bytes:
    case Nil{}: False{}
    case c <> _: code_in(c, 48, 57)

def packet_json_read_integer(+bytes: +List<U32>, digit: Bool, +negative: Bool, acc: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match bytes digit:
    case Con{+h, +rest} True{}: packet_json_read_integer(rest, packet_json_digit_head(rest), negative, h <> acc)
    case _ _: packet_json_integer_done(Bsv21.parse_decimal_u64_strict(Bytes.reverse(acc)), negative, bytes)

def packet_json_start_integer(+bytes: +List<U32>, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  packet_json_read_integer(bytes, packet_json_digit_head(bytes), negative, Nil{})


# RFC 8259 number syntax for the BRC-192 safe-integer subset. Keep the decimal
# coefficient and scale separate to avoid rounding a fraction into an integer.
type PacketDecimalDigits is Data:
  PacketDecimalDigits{reversed: +List<U32>, count: U32, rest: +List<U32>}

def packet_decimal_collect(+bytes: +List<U32>, digit: Bool, reversed: +List<U32>, +count: U32) -> PacketDecimalDigits:
  match bytes digit:
    case Con{c, +tail} True{}:
      packet_decimal_collect(tail, packet_json_digit_head(tail), c <> reversed, U32.add(count, 1))
    case _ _: PacketDecimalDigits{reversed, count, bytes}

def packet_decimal_zero_head(bytes: +List<U32>) -> Bool:
  match bytes:
    case c <> _: U32.is_eq(c, 48)
    case Nil{}: False{}

def packet_decimal_zeros(+bytes: +List<U32>, zero: Bool) -> +List<U32>:
  match bytes zero:
    case Con{_, +tail} True{}:
      packet_decimal_zeros(tail, packet_decimal_zero_head(tail))
    case _ _: bytes

def packet_decimal_value(too_many: Bool, digits: +List<U32>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match too_many:
    case True{}: Fail{PacketJsonInvalid{}}
    case False{}: packet_json_integer_done(Bsv21.parse_decimal_u64_strict(digits), negative, rest)

def packet_decimal_magnitude(+digits: +List<U32>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  packet_decimal_value(Validated.count_at_least(17n, digits), digits, negative, rest)

def packet_decimal_extend(fuel: Nat, remaining: Bool, +count: U32, reversed: +List<U32>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match fuel remaining:
    case _ False{}: packet_decimal_magnitude(Bytes.reverse(reversed), negative, rest)
    case 0n True{}: Fail{PacketJsonInvalid{}}
    case 1n+p True{}:
      packet_decimal_extend(p, notb(U32.is_eq(count, 1)), U32.sub(count, 1), 48 <> reversed, negative, rest)

def packet_decimal_drop(+reversed: +List<U32>, remaining: Bool, +count: U32, zero: Bool, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match reversed remaining zero:
    case _ False{} _: packet_decimal_magnitude(Bytes.reverse(reversed), negative, rest)
    case Con{_, +tail} True{} True{}:
      packet_decimal_drop(tail, notb(U32.is_eq(count, 1)), U32.sub(count, 1), packet_decimal_zero_head(tail), negative, rest)
    case _ _ _: Fail{PacketJsonInvalid{}}

def packet_decimal_scale(extend: Bool, +shift: U32, +reversed: +List<U32>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match extend:
    case True{}: packet_decimal_extend(16n, notb(U32.is_eq(shift, 0)), shift, reversed, negative, rest)
    case False{}: packet_decimal_drop(reversed, notb(U32.is_eq(shift, 0)), shift, packet_decimal_zero_head(reversed), negative, rest)

type PacketDecimalExponent is Data:
  PacketDecimalExponent{negative: Bool, magnitude: U32, rest: +List<U32>}

def packet_decimal_positive_scale(extend: Bool, magnitude: U32, fraction: U32, reversed: +List<U32>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match extend:
    case True{}: packet_decimal_scale(True{}, U32.sub(magnitude, fraction), reversed, negative, rest)
    case False{}: packet_decimal_scale(False{}, U32.sub(fraction, magnitude), reversed, negative, rest)

def packet_decimal_signed_scale(exp_negative: Bool, +magnitude: U32, +fraction: U32, reversed: +List<U32>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match exp_negative:
    case True{}: packet_decimal_scale(False{}, U32.add(magnitude, fraction), reversed, negative, rest)
    case False{}:
      packet_decimal_positive_scale(U32.is_le(fraction, magnitude), magnitude, fraction, reversed, negative, rest)

def packet_decimal_normalize(digits: +List<U32>, +fraction: U32, negative: Bool, exponent: PacketDecimalExponent) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match digits exponent:
    case Nil{} PacketDecimalExponent{_, _, rest}:
      packet_json_integer_bound(True{}, True{}, U64.U64{0, 0}, False{}, rest)
    case _ PacketDecimalExponent{exp_negative, magnitude, rest}:
      packet_decimal_signed_scale(exp_negative, magnitude, fraction, Bytes.reverse(digits), negative, rest)

def packet_decimal_cap(fits: Bool, n: U32) -> U32:
  match fits:
    case True{}: n
    case False{}: 1048577

def packet_decimal_saturate(+n: U32) -> U32:
  packet_decimal_cap(U32.is_le(n, 1048577), n)

def packet_decimal_exponent_bound(+magnitude: U32, digit: U32) -> U32:
  # Saturation is beyond any coefficient span in a 1 MiB BRC-199 packet.
  packet_decimal_saturate(U32.add(U32.mul(magnitude, 10), U32.sub(digit, 48)))

def packet_decimal_exponent_scan(+bytes: +List<U32>, digit: Bool, magnitude: U32, +negative: Bool) -> PacketDecimalExponent:
  match bytes digit:
    case Con{c, +tail} True{}:
      packet_decimal_exponent_scan(tail, packet_json_digit_head(tail), packet_decimal_exponent_bound(magnitude, c), negative)
    case _ _: PacketDecimalExponent{negative, magnitude, bytes}

def packet_decimal_exp_start(valid: Bool, bytes: +List<U32>, sign: Bool, coefficient: +List<U32>, fraction: U32, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match valid:
    case False{}: Fail{PacketJsonInvalid{}}
    case True{}: packet_decimal_normalize(coefficient, fraction, negative, packet_decimal_exponent_scan(bytes, True{}, 0, sign))

def packet_decimal_exp_sign(+bytes: +List<U32>, coefficient: +List<U32>, fraction: U32, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match bytes:
    case 43 <> +tail: packet_decimal_exp_start(packet_json_digit_head(tail), tail, False{}, coefficient, fraction, negative)
    case 45 <> +tail: packet_decimal_exp_start(packet_json_digit_head(tail), tail, True{}, coefficient, fraction, negative)
    case _: packet_decimal_exp_start(packet_json_digit_head(bytes), bytes, False{}, coefficient, fraction, negative)

def packet_decimal_suffix(+rest: +List<U32>, coefficient: +List<U32>, fraction: U32, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match rest:
    case 69 <> tail: packet_decimal_exp_sign(tail, coefficient, fraction, negative)
    case 101 <> tail: packet_decimal_exp_sign(tail, coefficient, fraction, negative)
    case _: packet_decimal_normalize(coefficient, fraction, negative, PacketDecimalExponent{False{}, 0, rest})

def packet_decimal_finish(+rest: +List<U32>, reversed: +List<U32>, fraction: U32, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  +forward : +List<U32> = Bytes.reverse(reversed)
  packet_decimal_suffix(rest, packet_decimal_zeros(forward, packet_decimal_zero_head(forward)), fraction, negative)

def packet_decimal_fraction(parsed: PacketDecimalDigits, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match parsed:
    case PacketDecimalDigits{reversed, count, rest}: packet_decimal_finish(rest, reversed, count, negative)

def packet_decimal_fraction_start(digit: Bool, rest: +List<U32>, reversed: +List<U32>, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match digit:
    case False{}: Fail{PacketJsonInvalid{}}
    case True{}: packet_decimal_fraction(packet_decimal_collect(rest, True{}, reversed, 0), negative)

def packet_decimal_whole(parsed: PacketDecimalDigits, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match parsed:
    case PacketDecimalDigits{reversed, _, Con{46, +rest}}:
      packet_decimal_fraction_start(packet_json_digit_head(rest), rest, reversed, negative)
    case PacketDecimalDigits{reversed, _, rest}: packet_decimal_finish(rest, reversed, 0, negative)

def packet_decimal_start.valid(valid: Bool, bytes: +List<U32>, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match valid:
    case False{}: Fail{PacketJsonInvalid{}}
    case True{}: packet_decimal_whole(packet_decimal_collect(bytes, True{}, Nil{}, 0), negative)

def packet_decimal_start(+bytes: +List<U32>, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match bytes:
    case 48 <> rest: packet_decimal_whole(PacketDecimalDigits{[48], 1, rest}, negative)
    case _: packet_decimal_start.valid(packet_json_digit_head(bytes), bytes, negative)

# Preserve the classification of an integer too wide for a canary height or
# sequence, so the version field can still be classified without rounding.
def packet_canary_wide(+bytes: +List<U32>, digit: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match bytes digit:
    case Con{_, +rest} True{}: packet_canary_wide(rest, packet_json_digit_head(rest))
    case _ _: Done{PacketValueOut{PacketWideInteger{}, bytes}}

def packet_canary_integer_bound(fits: Bool, amount: U64.U64, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match fits:
    case True{}: Done{PacketValueOut{PacketInteger{PacketJsonInteger{amount, negative}}, rest}}
    case False{}: Done{PacketValueOut{PacketWideInteger{}, rest}}

def packet_canary_digits_done(parsed: Result<&2, &2, Bsv21.Bsv21ValidError, U64.U64>, negative: Bool, rest: +List<U32>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match parsed:
    case Fail{_}: Fail{PacketJsonInvalid{}}
    case Done{+amount}:
      packet_canary_integer_bound(u64_le(amount, U64.U64{4294967295, 2097151}), amount, negative, rest)

def packet_canary_digits(+bytes: +List<U32>, room: Nat, +negative: Bool, +rev: +List<U32>, digit: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match bytes room digit:
    case Con{_, +rest} 0n True{}: packet_canary_wide(rest, packet_json_digit_head(rest))
    case Con{head, +rest} 1n+left True{}:
      packet_canary_digits(rest, left, negative, head <> rev, packet_json_digit_head(rest))
    case _ _ _:
      packet_canary_digits_done(Bsv21.parse_decimal_u64_strict(Bytes.reverse(rev)), negative, bytes)

def packet_canary_start(+bytes: +List<U32>, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match bytes:
    case 48 <> rest:
      Done{PacketValueOut{PacketInteger{PacketJsonInteger{U64.U64{0, 0}, False{}}}, rest}}
    case _:
      packet_canary_digits(bytes, 16n, negative, [], packet_json_digit_head(bytes))

type PacketJsonDialect is Data:
  PacketBrc145{}
  PacketBrc192{}
  PacketBrc192Eviction{}
  PacketBrc211{}
  PacketBrc38{}

def packet_json_number(dialect: PacketJsonDialect, bytes: +List<U32>, negative: Bool) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match dialect:
    case PacketBrc192{}: packet_decimal_start(bytes, negative)
    case PacketBrc192Eviction{}: packet_decimal_start(bytes, negative)
    case PacketBrc211{}: packet_json_start_integer(bytes, negative)
    case PacketBrc38{}: packet_json_start_integer(bytes, negative)
    case PacketBrc145{}: packet_canary_start(bytes, negative)

# BRC-199 BEEF strings may use the enclosing 1 MiB request budget.
def packet_json_value_string_limit(dialect: PacketJsonDialect) -> Nat:
  match dialect:
    case PacketBrc192Eviction{}: 1048576n
    case _: 8192n

def packet_json_string_value(r: Result<&2, &2, PacketJsonError, PacketStringOut>) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match r:
    case Fail{error}: Fail{error}
    case Done{PacketStringOut{text, rest}}: Done{PacketValueOut{PacketString{text}, rest}}

type PacketReadFrame is Data:
  PacketListFrame{reversed: +List<PacketJson>}
  PacketObjectFrame{key: String, members: +List<PacketMember>}

type PacketReadState is Data:
  PacketReadValue{bytes: +List<U32>, frames: +List<PacketReadFrame>, depth: Nat}
  PacketReadObjectKey{bytes: +List<U32>, members: +List<PacketMember>, frames: +List<PacketReadFrame>, depth: Nat}
  PacketReadResult{parsed: Result<&2, &2, PacketJsonError, PacketValueOut>, frames: +List<PacketReadFrame>, depth: Nat}

def packet_json_ascii_key(key: String, ok: Bool) -> Bool:
  match key:
    case SNil{}: ok
    case SCon{Chr{c}, tail}: packet_json_ascii_key(tail, ok && U32.is_lt(c, 128))

def packet_json_member_key(member: PacketMember) -> String:
  match member:
    case PacketMember{key, _}: key

def packet_utf16_word(+code: U32, bmp: Bool, reverse: +List<U32>) -> +List<U32>:
  match bmp:
    case True{}: code <> reverse
    case False{}:
      U32.add(56320, U32.mod(U32.sub(code, 65536), 1024)) <>
        (U32.add(55296, U32.div(U32.sub(code, 65536), 1024)) <> reverse)

def packet_utf16(text: String, reverse: +List<U32>) -> +List<U32>:
  match text:
    case SNil{}: Bytes.reverse(reverse)
    case SCon{Chr{+code}, tail}: packet_utf16(tail, packet_utf16_word(code, U32.is_lt(code, 65536), reverse))

def packet_json_key_cmp(a: String, b: String) -> Cmp:
  bytes_cmp(packet_utf16(a, Nil{}), packet_utf16(b, Nil{}))

def packet_json_member_cmp(field: PacketMember, members: +List<PacketMember>) -> Cmp:
  match members:
    case Nil{}: LT{}
    case head <> _: packet_json_key_cmp(packet_json_member_key(field), packet_json_member_key(head))

def packet_json_add_member(members: +List<PacketMember>, cmp: Cmp, +field: PacketMember) -> Result<&2, &2, PacketJsonError, +List<PacketMember>>:
  match members cmp:
    case Nil{} _: Done{[field]}
    case Con{head, tail} LT{}: Done{field <> (head <> tail)}
    case _ EQ{}: Fail{PacketJsonInvalid{}}
    case Con{head, +tail} GT{}:
      do Result<&2, &2, PacketJsonError, +List<PacketMember>>:
        sorted : +List<PacketMember> <- packet_json_add_member(tail, packet_json_member_cmp(field, tail), field)
        return head <> sorted

def packet_json_read_error(error: PacketJsonError) -> PacketReadState:
  PacketReadResult{Fail{error}, Nil{}, 0n}

def packet_json_value_ready(value: PacketJson, rest: +List<U32>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  PacketReadResult{Done{PacketValueOut{value, rest}}, frames, depth}

def packet_json_list_next(bytes: +List<U32>, reversed: +List<PacketJson>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match bytes:
    case 93 <> rest:
      packet_json_value_ready(PacketArray{List.reverse(&2, PacketJson, reversed)}, rest, frames, (depth + 1n : Nat))
    case 44 <> rest: PacketReadValue{Bsv21.skip_ws(rest), PacketListFrame{reversed} <> frames, depth}
    case _: packet_json_read_error(PacketJsonInvalid{})

def packet_json_object_next(sorted: Result<&2, &2, PacketJsonError, +List<PacketMember>>, bytes: +List<U32>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match sorted bytes:
    case Fail{error} _: packet_json_read_error(error)
    case Done{members} Con{125, rest}: packet_json_value_ready(PacketObject{members}, rest, frames, (depth + 1n : Nat))
    case Done{members} Con{44, rest}: PacketReadObjectKey{Bsv21.skip_ws(rest), members, frames, depth}
    case _ _: packet_json_read_error(PacketJsonInvalid{})

def packet_json_colon(bytes: +List<U32>, ascii: Bool, key: String, members: +List<PacketMember>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match bytes ascii:
    case Con{58, rest} True{}:
      PacketReadValue{Bsv21.skip_ws(rest), PacketObjectFrame{key, members} <> frames, depth}
    case _ _: packet_json_read_error(PacketJsonInvalid{})

def packet_json_key_admitted(dialect: PacketJsonDialect, key: String) -> Bool:
  match dialect:
    case PacketBrc192{}: True{}
    case PacketBrc192Eviction{}: True{}
    case PacketBrc211{}: packet_json_ascii_key(key, True{})
    case PacketBrc38{}: True{}
    case PacketBrc145{}: packet_json_ascii_key(key, True{})

def packet_json_key_read(dialect: PacketJsonDialect, parsed: Result<&2, &2, PacketJsonError, PacketStringOut>, members: +List<PacketMember>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match parsed:
    case Fail{error}: packet_json_read_error(error)
    case Done{PacketStringOut{+key, rest}}:
      packet_json_colon(Bsv21.skip_ws(rest), packet_json_key_admitted(dialect, key), key, members, frames, depth)

def packet_json_key_start(dialect: PacketJsonDialect, bytes: +List<U32>, members: +List<PacketMember>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match bytes:
    case 34 <> rest: packet_json_key_read(dialect, packet_json_start_string(rest, 8192n), members, frames, depth)
    case _: packet_json_read_error(PacketJsonInvalid{})

def packet_json_list_start(bytes: +List<U32>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match bytes:
    case 93 <> rest: packet_json_value_ready(PacketArray{Nil{}}, rest, frames, (depth + 1n : Nat))
    case c <> rest: PacketReadValue{c <> rest, PacketListFrame{Nil{}} <> frames, depth}
    case Nil{}: packet_json_read_error(PacketJsonInvalid{})

def packet_json_object_start(dialect: PacketJsonDialect, bytes: +List<U32>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  match bytes:
    case 125 <> rest: packet_json_value_ready(PacketObject{Nil{}}, rest, frames, (depth + 1n : Nat))
    case c <> rest: packet_json_key_start(dialect, c <> rest, Nil{}, frames, depth)
    case Nil{}: packet_json_read_error(PacketJsonInvalid{})

def packet_json_value_start(dialect: PacketJsonDialect, bytes: +List<U32>, +depth: Nat, frames: +List<PacketReadFrame>) -> PacketReadState:
  match bytes depth:
    case _ 0n: packet_json_read_error(PacketJsonLimit{})
    case Con{123, rest} 1n+p: packet_json_object_start(dialect, Bsv21.skip_ws(rest), frames, p)
    case Con{91, rest} 1n+p: packet_json_list_start(Bsv21.skip_ws(rest), frames, p)
    case Con{34, rest} 1n+_: PacketReadResult{packet_json_string_value(packet_json_start_string(rest, packet_json_value_string_limit(dialect))), frames, depth}
    case Con{45, rest} 1n+_: PacketReadResult{packet_json_number(dialect, rest, True{}), frames, depth}
    case Con{116, Con{114, Con{117, Con{101, rest}}}} 1n+_:
      packet_json_value_ready(PacketBoolean{True{}}, rest, frames, depth)
    case Con{102, Con{97, Con{108, Con{115, Con{101, rest}}}}} 1n+_:
      packet_json_value_ready(PacketBoolean{False{}}, rest, frames, depth)
    case Con{110, Con{117, Con{108, Con{108, rest}}}} 1n+_:
      packet_json_value_ready(PacketNull{}, rest, frames, depth)
    case Con{c, rest} 1n+_: PacketReadResult{packet_json_number(dialect, c <> rest, False{}), frames, depth}
    case Nil{} 1n+_: packet_json_read_error(PacketJsonInvalid{})

def packet_json_object_append(key: String, value: PacketJson, +members: +List<PacketMember>, rest: +List<U32>, frames: +List<PacketReadFrame>, depth: Nat) -> PacketReadState:
  +field : PacketMember = PacketMember{key, value}
  packet_json_object_next(packet_json_add_member(members, packet_json_member_cmp(field, members), field), Bsv21.skip_ws(rest), frames, depth)

def packet_json_read_loop(fuel: Nat, state: PacketReadState, +dialect: PacketJsonDialect) -> Result<&2, &2, PacketJsonError, PacketValueOut>:
  match fuel state:
    case 0n _: Fail{PacketJsonLimit{}}
    case 1n+p PacketReadValue{bytes, frames, depth}:
      packet_json_read_loop(p, packet_json_value_start(dialect, bytes, depth, frames), dialect)
    case 1n+p PacketReadObjectKey{bytes, members, frames, depth}:
      packet_json_read_loop(p, packet_json_key_start(dialect, bytes, members, frames, depth), dialect)
    case 1n+_ PacketReadResult{Fail{error}, _, _}: Fail{error}
    case 1n+_ PacketReadResult{Done{out}, Nil{}, _}: Done{out}
    case 1n+p PacketReadResult{Done{PacketValueOut{value, rest}}, Con{PacketListFrame{reversed}, frames}, depth}:
      packet_json_read_loop(p, packet_json_list_next(Bsv21.skip_ws(rest), value <> reversed, frames, depth), dialect)
    case 1n+p PacketReadResult{Done{PacketValueOut{value, rest}}, Con{PacketObjectFrame{key, members}, frames}, depth}:
      packet_json_read_loop(p, packet_json_object_append(key, value, members, rest, frames, depth), dialect)

def packet_json_body_finish(rest: +List<U32>, members: +List<PacketMember>) -> Result<&2, &2, PacketJsonError, +List<PacketMember>>:
  match rest:
    case Nil{}: Done{members}
    case _: Fail{PacketJsonInvalid{}}

def packet_json_body_result(parsed: Result<&2, &2, PacketJsonError, PacketValueOut>) -> Result<&2, &2, PacketJsonError, +List<PacketMember>>:
  match parsed:
    case Fail{error}: Fail{error}
    case Done{PacketValueOut{PacketObject{members}, rest}}: packet_json_body_finish(Bsv21.skip_ws(rest), members)
    case Done{_}: Fail{PacketJsonInvalid{}}

def packet_json_body_utf8(dialect: PacketJsonDialect, decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, PacketJsonError, +List<PacketMember>>:
  match decoded:
    case Fail{_}: Fail{PacketJsonInvalid{}}
    case Done{codes}: packet_json_body_result(packet_json_read_loop(32768n, PacketReadValue{Bsv21.skip_ws(codes), Nil{}, 32n}, dialect))

def packet_json_signed_decimal(negative: Bool, magnitude: U64.U64) -> String:
  match negative:
    case False{}: size_decimal(magnitude)
    case True{}: "-" ++ size_decimal(magnitude)

def packet_json_render_bool(value: Bool) -> String:
  match value:
    case False{}: "false"
    case True{}: "true"

type PacketRenderTask is Data:
  PacketRenderValue{value: PacketJson}
  PacketRenderObject{members: +List<PacketMember>, separator: String}
  PacketRenderArray{elements: +List<PacketJson>, separator: String}

def packet_json_render_loop(fuel: Nat, pending: +List<PacketRenderTask>, acc: String) -> Result<&2, &2, PacketJsonError, String>:
  match fuel pending:
    case 0n _: Fail{PacketJsonLimit{}}
    case 1n+_ Nil{}: Done{acc}
    case 1n+p Con{PacketRenderValue{PacketObject{members}}, rest}:
      packet_json_render_loop(p, PacketRenderObject{members, ""} <> rest, acc ++ "{")
    case 1n+p Con{PacketRenderValue{PacketArray{elements}}, rest}:
      packet_json_render_loop(p, PacketRenderArray{elements, ""} <> rest, acc ++ "[")
    case 1n+p Con{PacketRenderValue{PacketString{text}}, rest}:
      packet_json_render_loop(p, rest, acc ++ packet_json_string(text))
    case 1n+p Con{PacketRenderValue{PacketInteger{PacketJsonInteger{magnitude, negative}}}, rest}:
      packet_json_render_loop(p, rest, acc ++ packet_json_signed_decimal(negative, magnitude))
    case 1n+_ Con{PacketRenderValue{PacketWideInteger{}}, _}: Fail{PacketJsonInvalid{}}
    case 1n+p Con{PacketRenderValue{PacketBoolean{value}}, rest}:
      packet_json_render_loop(p, rest, acc ++ packet_json_render_bool(value))
    case 1n+p Con{PacketRenderValue{PacketNull{}}, rest}:
      packet_json_render_loop(p, rest, acc ++ "null")
    case 1n+p Con{PacketRenderObject{Nil{}, _}, rest}:
      packet_json_render_loop(p, rest, acc ++ "}")
    case 1n+p Con{PacketRenderObject{Con{PacketMember{key, value}, members}, separator}, rest}:
      packet_json_render_loop(p, PacketRenderValue{value} <> (PacketRenderObject{members, ","} <> rest), acc ++ separator ++ packet_json_string(key) ++ ":")
    case 1n+p Con{PacketRenderArray{Nil{}, _}, rest}:
      packet_json_render_loop(p, rest, acc ++ "]")
    case 1n+p Con{PacketRenderArray{Con{value, elements}, separator}, rest}:
      packet_json_render_loop(p, PacketRenderValue{value} <> (PacketRenderArray{elements, ","} <> rest), acc ++ separator)

def packet_json_member_matches(members: +List<PacketMember>, name: String) -> Bool:
  match members:
    case Nil{}: False{}
    case PacketMember{key, _} <> _: String.eq(key, name)

def packet_json_member_loop(members: +List<PacketMember>, matches: Bool, +name: String) -> Maybe<&2, PacketJson>:
  match members matches:
    case Nil{} _: None{}
    case Con{PacketMember{_, value}, _} True{}: Some{value}
    case Con{_, +rest} False{}:
      packet_json_member_loop(rest, packet_json_member_matches(rest, name), name)

def packet_json_member(+members: +List<PacketMember>, +name: String) -> Maybe<&2, PacketJson>:
  packet_json_member_loop(members, packet_json_member_matches(members, name), name)


# BRC-194 signed capability discovery and exact profile selection.
type CapabilityError is Data:
  CapabilityJsonInvalid{}
  CapabilityResourceLimit{}
  CapabilityShapeInvalid{error: SessionError}
  CapabilityUnsupportedExtension{}
  CapabilityParametersInvalid{}
  CapabilityRulesDigestMismatch{}
  CapabilitySignatureFailed{error: Msg.MsgError}
  CapabilitySignerMismatch{}
  CapabilityVerifierNotAnyone{}
  CapabilityEndpointMismatch{}
  CapabilityChainMismatch{}
  CapabilityClockRejected{}
  CapabilityProfileMissing{}
  CapabilityRulesNotInstalled{}
  CapabilityProfileRequiresHttps{}

type CapabilityExpectation is Data:
  CapabilityExpectation{identity: +List<U32>, base_url: String, chain: Chain, peer: Maybe<&2, +List<U32>>, local_http: Bool, now: U64.U64, max_age: U64.U64, future_allowance: U64.U64}

type VerifiedCapabilities is Data:
  VerifiedCapabilities{body: Capabilities, digest: +List<U32>, canonical_body: +List<U32>}

def capability_require(ok: Bool, error: CapabilityError) -> Result<&2, &2, CapabilityError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def capability_json_result.r(~a: Data, r: Result<&2, &2, PacketJsonError, a>) -> Result<&2, &2, CapabilityError, a>:
  match r:
    case Done{value}: Done{value}
    case Fail{PacketJsonLimit{}}: Fail{CapabilityResourceLimit{}}
    case Fail{PacketJsonInvalid{}}: Fail{CapabilityJsonInvalid{}}

def capability_utf8(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, CapabilityError, +List<U32>>:
  match r:
    case Done{bytes}: Done{bytes}
    case Fail{_}: Fail{CapabilityJsonInvalid{}}

def capability_render(value: PacketJson, prefix: String) -> Result<&2, &2, CapabilityError, +List<U32>>:
  do Result<&2, &2, CapabilityError, +List<U32>>:
    canonical : String <- capability_json_result.r(String, packet_json_render_loop(32768n, [PacketRenderValue{value}], prefix))
    bytes : +List<U32> <- capability_utf8(Common.utf8_encode(json_codepoints(canonical)))
    return bytes

def capability_object(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, +List<PacketMember>>:
  match value:
    case Some{PacketObject{members}}: Done{members}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_array(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, +List<PacketJson>>:
  match value:
    case Some{PacketArray{items}}: Done{items}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_text(field: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, String>:
  match field:
    case Some{PacketString{value}}: Done{value}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_text_field(members: +List<PacketMember>, key: String) -> Result<&2, &2, CapabilityError, String>:
  capability_text(packet_json_member(members, key))

def capability_u32(field: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, U32>:
  match field:
    case Some{PacketInteger{PacketJsonInteger{U64.U64{lo, 0}, False{}}}}: Done{lo}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_canonical_bytes(canonical: Bool, bytes: +List<U32>) -> Result<&2, &2, CapabilityError, +List<U32>>:
  match canonical:
    case True{}: Done{bytes}
    case False{}: Fail{CapabilityJsonInvalid{}}

def capability_read_hex(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, original: String) -> Result<&2, &2, CapabilityError, +List<U32>>:
  match decoded:
    case Done{+bytes}: capability_canonical_bytes(String.eq(hex_encode(bytes), original), bytes)
    case Fail{_}: Fail{CapabilityJsonInvalid{}}

def capability_hex(members: +List<PacketMember>, key: String) -> Result<&2, &2, CapabilityError, +List<U32>>:
  do Result<&2, &2, CapabilityError, +List<U32>>:
    +text : String <- capability_text_field(members, key)
    decoded : +List<U32> <- capability_read_hex(Common.hex_decode(text), text)
    return decoded

def capability_u64_decimal(r: Result<&2, &2, Bsv21.Bsv21ValidError, U64.U64>) -> Result<&2, &2, CapabilityError, U64.U64>:
  match r:
    case Done{num}: Done{num}
    case Fail{_}: Fail{CapabilityJsonInvalid{}}

def capability_u64(members: +List<PacketMember>, key: String) -> Result<&2, &2, CapabilityError, U64.U64>:
  do Result<&2, &2, CapabilityError, U64.U64>:
    text : String <- capability_text_field(members, key)
    value : U64.U64 <- capability_u64_decimal(Bsv21.parse_decimal_u64_strict(json_codepoints(text)))
    return value

def capability_name_in(+key: String, names: +List<String>) -> Bool:
  match names:
    case Nil{}: False{}
    case name <> tail: String.eq(key, name) || capability_name_in(key, tail)

def capability_closed(fields: +List<PacketMember>, +names: +List<String>) -> Bool:
  match fields:
    case Nil{}: True{}
    case PacketMember{key, _} <> tail: capability_name_in(key, names) && capability_closed(tail, names)

def capability_optional_object(field: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, +List<PacketMember>>:
  match field:
    case None{}: Done{Nil{}}
    case Some{PacketObject{members}}: Done{members}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_optional_array(field: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, +List<PacketJson>>:
  match field:
    case None{}: Done{Nil{}}
    case Some{PacketArray{items}}: Done{items}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_iri.rest(s: String) -> Bool:
  match s:
    case SCon{_, _}: True{}
    case SNil{}: False{}

def capability_iri.scheme(s: String, alpha: Bool) -> Bool:
  match s alpha:
    case SCon{Chr{58}, rest} True{}: capability_iri.rest(rest)
    case SCon{Chr{+c}, rest} True{}:
      capability_iri.scheme(rest, code_in(c, 65, 90) || code_in(c, 97, 122) || code_in(c, 48, 57) ||
        U32.is_eq(c, 43) || U32.is_eq(c, 45) || U32.is_eq(c, 46))
    case _ _: False{}

def capability_absolute_iri(value: String) -> Bool:
  match value:
    case SCon{Chr{+c}, rest}: capability_iri.scheme(rest, code_in(c, 65, 90) || code_in(c, 97, 122))
    case SNil{}: False{}

def capability_extension_keys(fields: +List<PacketMember>) -> Bool:
  match fields:
    case Nil{}: True{}
    case PacketMember{key, _} <> rest: capability_absolute_iri(key) && capability_extension_keys(rest)

def capability_extension_present(field: Maybe<&2, PacketJson>) -> Bool:
  match field:
    case None{}: False{}
    case Some{_}: True{}

def capability_critical_keys(critical: +List<PacketJson>, +extensions: +List<PacketMember>, +seen: +List<String>) -> Bool:
  match critical:
    case Nil{}: True{}
    case PacketString{+key} <> rest:
      capability_extension_present(packet_json_member(extensions, key)) &&
        notb(capability_name_in(key, seen)) && capability_critical_keys(rest, extensions, key <> seen)
    case _: False{}

def capability_empty_array(items: +List<PacketJson>) -> Bool:
  match items:
    case Nil{}: True{}
    case _ : False{}

def capability_extensions(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, Unit>:
  do Result<&2, &2, CapabilityError, Unit>:
    +extensions : +List<PacketMember> <- capability_optional_object(packet_json_member(fields, "extensions"))
    +critical : +List<PacketJson> <- capability_optional_array(packet_json_member(fields, "critical"))
    _ : Unit <- capability_require(Nat.is_le(List.length(&2, PacketMember, extensions), 32n) &&
      Nat.is_le(List.length(&2, PacketJson, critical), 32n) && capability_extension_keys(extensions) &&
      capability_critical_keys(critical, extensions, Nil{}), CapabilityJsonInvalid{})
    ok : Unit <- capability_require(capability_empty_array(critical), CapabilityUnsupportedExtension{})
    return ok

def capability_chain(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, Chain>:
  do Result<&2, &2, CapabilityError, Chain>:
    _ : Unit <- capability_require(capability_closed(fields, ["network", "genesisHash"]), CapabilityJsonInvalid{})
    network : String <- capability_text_field(fields, "network")
    genesis : +List<U32> <- capability_hex(fields, "genesisHash")
    return Chain{network, genesis}

def capability_kind(text: String) -> Result<&2, &2, CapabilityError, ServiceKind>:
  match text:
    case "lookup": Done{KindLookup{}}
    case "topic": Done{KindTopic{}}
    case "coordination": Done{KindCoordination{}}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_auth(text: String) -> Result<&2, &2, CapabilityError, Authentication>:
  match text:
    case "none": Done{AuthNone{}}
    case "brc103": Done{AuthBrc103{}}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_payment(text: String) -> Result<&2, &2, CapabilityError, Payment>:
  match text:
    case "none": Done{PayNone{}}
    case "brc105": Done{PayBrc105{}}
    case "covenant": Done{PayCovenant{}}
    case _: Fail{CapabilityJsonInvalid{}}

def capability_prefix(domain: String) -> String:
  "BRC-OUTPUT/1/" ++ domain ++ SCon{Chr{0}, SNil{}}

def capability_rules(+fields: +List<PacketMember>, digest: +List<U32>) -> Result<&2, &2, CapabilityError, ServiceRules>:
  do Result<&2, &2, CapabilityError, ServiceRules>:
    _ : Unit <- capability_require(capability_closed(fields, ["id", "parameters"]), CapabilityJsonInvalid{})
    +id : String <- capability_text_field(fields, "id")
    _ : Unit <- capability_require(capability_absolute_iri(id), CapabilityParametersInvalid{})
    parameters : +List<PacketMember> <- capability_object(packet_json_member(fields, "parameters"))
    canonical : +List<U32> <- capability_render(PacketObject{fields}, capability_prefix("service-rules"))
    _ : Unit <- capability_require(Common.bytes_eq(Hash.sha256(canonical), digest), CapabilityRulesDigestMismatch{})
    bytes : +List<U32> <- capability_render(PacketObject{parameters}, "")
    return ServiceRules{id, bytes}

def capability_u32_min(r: Result<&2, &2, CapabilityError, U32>, minimum: U32) -> Bool:
  match r:
    case Done{value}: U32.is_le(minimum, value)
    case Fail{_}: False{}

def capability_u64_min(r: Result<&2, &2, CapabilityError, U64.U64>, minimum: U32) -> Bool:
  match r:
    case Done{value}: u64_le(U64.U64{minimum, 0}, value)
    case Fail{_}: False{}

def capability_profile_u32(fields: +List<PacketMember>, key: String, minimum: U32) -> Bool:
  capability_u32_min(capability_u32(packet_json_member(fields, key)), minimum)

def capability_profile_u64(fields: +List<PacketMember>, key: String, minimum: U32) -> Bool:
  capability_u64_min(capability_u64(fields, key), minimum)

def capability_iri_list(items: +List<PacketJson>, +seen: +List<String>) -> Bool:
  match items:
    case Nil{}: True{}
    case PacketString{+name} <> rest:
      capability_absolute_iri(name) && notb(capability_name_in(name, seen)) && capability_iri_list(rest, name <> seen)
    case _: False{}

def capability_array_size(+items: +List<PacketJson>) -> Bool:
  +size = List.length(&2, PacketJson, items)
  Nat.is_le(1n, size) && Nat.is_le(size, 32n)

def capability_profile_array(field: Maybe<&2, PacketJson>, valid: @+items: +List<PacketJson> -> Bool) -> Bool:
  match field:
    case Some{PacketArray{+items}}: capability_array_size(items) && valid(items)
    case _: False{}

def capability_known_iris(+items: +List<PacketJson>) -> Bool:
  capability_iri_list(items, Nil{})

def capability_processor_identity(parsed: Result<&2, &2, CapabilityError, +List<U32>>) -> Bool:
  match parsed:
    case Done{bytes}: Msg.valid_compressed(bytes)
    case Fail{_}: False{}

def capability_iri_field(parsed: Result<&2, &2, CapabilityError, String>) -> Bool:
  match parsed:
    case Done{iri}: capability_absolute_iri(iri)
    case Fail{_}: False{}

def capability_release_kind(kind: Result<&2, &2, CapabilityError, String>, +fields: +List<PacketMember>) -> Bool:
  match kind:
    case Done{"local-admission"}: capability_closed(fields, ["kind"])
    case Done{"processor-accepted"}:
      capability_closed(fields, ["kind", "identity", "policy"]) &&
        capability_processor_identity(capability_hex(fields, "identity")) && capability_iri_field(capability_text_field(fields, "policy"))
    case Done{"mined"}: capability_closed(fields, ["kind", "confirmations"]) && capability_profile_u32(fields, "confirmations", 1)
    case _: False{}

def capability_release_policy(value: Maybe<&2, PacketJson>) -> Bool:
  match value:
    case Some{PacketObject{+fields}}: capability_release_kind(capability_text_field(fields, "kind"), fields)
    case _: False{}

def capability_bytes_in(+item: +List<U32>, values: +List<+List<U32>>) -> Bool:
  match values:
    case Nil{}: False{}
    case value <> rest: Common.bytes_eq(item, value) || capability_bytes_in(item, rest)

def capability_release_list(fuel: Nat, items: +List<PacketJson>, +seen: +List<+List<U32>>, encoded: Result<&2, &2, CapabilityError, +List<U32>>) -> Bool:
  match fuel items encoded:
    case _ Nil{} _: True{}
    case 1n+_ Con{first, Nil{}} Done{+bytes}:
      capability_release_policy(Some{first}) && notb(capability_bytes_in(bytes, seen))
    case 1n+p Con{first, Con{+next, tail}} Done{+bytes}:
      capability_release_policy(Some{first}) && notb(capability_bytes_in(bytes, seen)) &&
        capability_release_list(p, next <> tail, bytes <> seen, capability_render(next, ""))
    case _ _ _: False{}

def capability_release_policies(+items: +List<PacketJson>) -> Bool:
  match items:
    case Nil{}: False{}
    case +first <> rest: capability_release_list(32n, first <> rest, Nil{}, capability_render(first, ""))

def capability_policy_digest_matches(encoded: Result<&2, &2, CapabilityError, +List<U32>>, digest: Result<&2, &2, CapabilityError, +List<U32>>) -> Bool:
  match encoded digest:
    case Done{bytes} Done{expected}: Common.bytes_eq(Hash.sha256(bytes), expected)
    case _ _: False{}

def capability_proposal_policy_commit(id: Result<&2, &2, CapabilityError, String>, params: Result<&2, &2, CapabilityError, +List<PacketMember>>, digest: Result<&2, &2, CapabilityError, +List<U32>>) -> Bool:
  match id params:
    case Done{+iri} Done{fields}:
      capability_absolute_iri(iri) && capability_policy_digest_matches(capability_render(
        PacketObject{[PacketMember{"id", PacketString{iri}}, PacketMember{"parameters", PacketObject{fields}}]},
        capability_prefix("proposal-policy")), digest)
    case _ _: False{}

def capability_proposal_policy(+fields: +List<PacketMember>) -> Bool:
  capability_closed(fields, ["id", "digest", "parameters"]) &&
    capability_proposal_policy_commit(capability_text_field(fields, "id"),
      capability_object(packet_json_member(fields, "parameters")), capability_hex(fields, "digest"))

def capability_policy_unique(fuel: Nat, items: +List<PacketJson>, +seen: +List<+List<U32>>, +digest: Result<&2, &2, CapabilityError, +List<U32>>) -> Bool:
  match fuel items digest:
    case _ Nil{} _: True{}
    case 1n+_ Con{_, Nil{}} Done{id}: notb(capability_bytes_in(id, seen))
    case 1n+p Con{_, Con{PacketObject{+fields}, tail}} Done{+id}:
      notb(capability_bytes_in(id, seen)) &&
        capability_policy_unique(p, PacketObject{fields} <> tail, id <> seen, capability_hex(fields, "digest"))
    case _ _ _: False{}

def capability_check_policies(items: +List<PacketJson>) -> Bool:
  match items:
    case Nil{}: True{}
    case PacketObject{fields} <> rest: capability_proposal_policy(fields) && capability_check_policies(rest)
    case _: False{}

def capability_policy_list(+items: +List<PacketJson>) -> Bool:
  match items:
    case PacketObject{+fields} <> _:
      capability_check_policies(items) && capability_policy_unique(32n, items, Nil{}, capability_hex(fields, "digest"))
    case _: False{}

def capability_profile_parameters(id: String, +p: +List<PacketMember>) -> Bool:
  match id:
    case "https://bsv.brc.dev/overlays/0193#lookup-live-v1":
      capability_closed(p, ["replaySeconds", "sessionSeconds", "maxObservations", "maxWaitMs"]) &&
        capability_profile_u64(p, "replaySeconds", 1) && capability_profile_u64(p, "sessionSeconds", 1) &&
        capability_profile_u32(p, "maxObservations", 1) && capability_profile_u32(p, "maxWaitMs", 0)
    case "https://bsv.brc.dev/overlays/0194#proposal-v1":
      capability_closed(p, ["policies", "maxLifetimeSeconds", "retentionSeconds"]) &&
        capability_profile_u64(p, "maxLifetimeSeconds", 1) && capability_profile_u64(p, "retentionSeconds", 1) &&
        capability_profile_array(packet_json_member(p, "policies"), capability_policy_list)
    case "https://bsv.brc.dev/overlays/0195#private-publish-v1":
      capability_closed(p, ["maxPrivateBytes", "schemas"]) && capability_profile_u32(p, "maxPrivateBytes", 1) &&
        capability_profile_array(packet_json_member(p, "schemas"), capability_known_iris)
    case "https://bsv.brc.dev/overlays/0195#paid-lookup-v1":
      capability_closed(p, ["recoverySeconds", "acceptancePolicy"]) && capability_profile_u64(p, "recoverySeconds", 86400) &&
        capability_release_policy(packet_json_member(p, "acceptancePolicy"))
    case "https://bsv.brc.dev/overlays/0196#steak-potatoes-v1":
      capability_closed(p, ["recoverySeconds", "releasePolicies", "domainProfiles"]) && capability_profile_u64(p, "recoverySeconds", 86400) &&
        capability_profile_array(packet_json_member(p, "releasePolicies"), capability_release_policies) &&
        capability_profile_array(packet_json_member(p, "domainProfiles"), capability_known_iris)
    case "https://bsv.brc.dev/overlays/0199#root-eviction-v1":
      capability_closed(p, ["maxTargets", "maxLifetimeSeconds"]) && capability_profile_u32(p, "maxTargets", 1) &&
        capability_profile_u64(p, "maxLifetimeSeconds", 1)
    case _: False{}

def capability_profile(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, ProfileEntry>:
  do Result<&2, &2, CapabilityError, ProfileEntry>:
    _ : Unit <- capability_require(capability_closed(fields, ["id", "authentication", "payment", "maxRequestBytes", "maxResponseBytes", "parameters"]), CapabilityJsonInvalid{})
    +id : String <- capability_text_field(fields, "id")
    auth_text : String <- capability_text_field(fields, "authentication")
    auth : Authentication <- capability_auth(auth_text)
    payment_text : String <- capability_text_field(fields, "payment")
    payment : Payment <- capability_payment(payment_text)
    req : U32 <- capability_u32(packet_json_member(fields, "maxRequestBytes"))
    resp : U32 <- capability_u32(packet_json_member(fields, "maxResponseBytes"))
    +params : +List<PacketMember> <- capability_object(packet_json_member(fields, "parameters"))
    _ : Unit <- capability_require(capability_profile_parameters(id, params), CapabilityParametersInvalid{})
    canonical : +List<U32> <- capability_render(PacketObject{params}, "")
    return ProfileEntry{id, auth, payment, req, resp, canonical}

def capability_profiles(items: +List<PacketJson>) -> Result<&2, &2, CapabilityError, +List<ProfileEntry>>:
  match items:
    case Nil{}: Done{Nil{}}
    case PacketObject{fields} <> rest:
      do Result<&2, &2, CapabilityError, +List<ProfileEntry>>:
        profile : ProfileEntry <- capability_profile(fields)
        after : +List<ProfileEntry> <- capability_profiles(rest)
        return profile <> after
    case _: Fail{CapabilityJsonInvalid{}}

def capability_service(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, ServiceEntry>:
  do Result<&2, &2, CapabilityError, ServiceEntry>:
    _ : Unit <- capability_require(capability_closed(fields, ["name", "kind", "rules", "rulesDigest", "profiles"]), CapabilityJsonInvalid{})
    name : String <- capability_text_field(fields, "name")
    kind_text : String <- capability_text_field(fields, "kind")
    service_kind : ServiceKind <- capability_kind(kind_text)
    +digest : +List<U32> <- capability_hex(fields, "rulesDigest")
    rule_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "rules"))
    rules : ServiceRules <- capability_rules(rule_fields, digest)
    +entries : +List<PacketJson> <- capability_array(packet_json_member(fields, "profiles"))
    _ : Unit <- capability_require(capability_array_size(entries), CapabilityParametersInvalid{})
    profiles : +List<ProfileEntry> <- capability_profiles(entries)
    return ServiceEntry{name, service_kind, rules, digest, profiles}

def capability_services(items: +List<PacketJson>) -> Result<&2, &2, CapabilityError, +List<ServiceEntry>>:
  match items:
    case Nil{}: Done{Nil{}}
    case PacketObject{fields} <> rest:
      do Result<&2, &2, CapabilityError, +List<ServiceEntry>>:
        service : ServiceEntry <- capability_service(fields)
        after : +List<ServiceEntry> <- capability_services(rest)
        return service <> after
    case _: Fail{CapabilityJsonInvalid{}}

def capability_project(+fields: +List<PacketMember>, identity: +List<U32>) -> Result<&2, &2, CapabilityError, Capabilities>:
  do Result<&2, &2, CapabilityError, Capabilities>:
    _ : Unit <- capability_require(capability_closed(fields, ["version", "identity", "baseURL", "chain", "issuedAt", "expiresAt", "services", "extensions", "critical"]), CapabilityJsonInvalid{})
    _ : Unit <- capability_extensions(fields)
    version : U32 <- capability_u32(packet_json_member(fields, "version"))
    base : String <- capability_text_field(fields, "baseURL")
    chain_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "chain"))
    chain : Chain <- capability_chain(chain_fields)
    issued_at : U64.U64 <- capability_u64(fields, "issuedAt")
    expires_at : U64.U64 <- capability_u64(fields, "expiresAt")
    +entries : +List<PacketJson> <- capability_array(packet_json_member(fields, "services"))
    _ : Unit <- capability_require(Nat.is_le(List.length(&2, PacketJson, entries), 256n), CapabilityResourceLimit{})
    services : +List<ServiceEntry> <- capability_services(entries)
    return Capabilities{version, identity, base, chain, issued_at, expires_at, services, Nil{}}

def capability_peer_matches(peer: Maybe<&2, +List<U32>>, identity: +List<U32>) -> Bool:
  match peer:
    case None{}: True{}
    case Some{key}: Common.bytes_eq(key, identity)

def capability_shape(result: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, CapabilityError, Unit>:
  match result:
    case Fail{error}: Fail{CapabilityShapeInvalid{error}}
    case Done{_}: Done{Unit{}}

def capability_context(+body: Capabilities, expected: CapabilityExpectation) -> Result<&2, &2, CapabilityError, Unit>:
  match body expected:
    case Capabilities{_, +identity, base, chain, +issued, expires, _, _} CapabilityExpectation{pin, url, expected_chain, peer, local_http, +now, max_age, future_allowance}:
      do Result<&2, &2, CapabilityError, Unit>:
        _ : Unit <- capability_require(Common.bytes_eq(pin, identity) && capability_peer_matches(peer, identity) &&
          String.eq(base, url), CapabilityEndpointMismatch{})
        _ : Unit <- capability_require(proposal_chain_equal(chain, expected_chain), CapabilityChainMismatch{})
        _ : Unit <- capability_shape(capabilities_ok(body, local_http))
        time_ok : Unit <- capability_require(u64_lt(now, expires) &&
          document_future_fits(U64.sub(issued, now), future_allowance) &&
          document_future_fits(U64.sub(now, issued), max_age), CapabilityClockRejected{})
        return time_ok

def capability_signature_verdict(r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> Result<&2, &2, CapabilityError, Unit>:
  match r:
    case Fail{error}: Fail{CapabilitySignatureFailed{error}}
    case Done{_}: Done{Unit{}}

def capability_verify_roles(signer_ok: Bool, public: Bool, preimage: +List<U32>, envelope: Msg.SignedEnvelope) -> Result<&2, &2, CapabilityError, Unit>:
  match signer_ok public:
    case False{} _: Fail{CapabilitySignerMismatch{}}
    case True{} False{}: Fail{CapabilityVerifierNotAnyone{}}
    case True{} True{}: capability_signature_verdict(Msg.verify_signed(preimage, envelope, Nil{}))

def capability_verify_signature(parsed: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, identity: +List<U32>, preimage: +List<U32>) -> Result<&2, &2, CapabilityError, Unit>:
  match parsed:
    case Fail{error}: Fail{CapabilitySignatureFailed{error}}
    case Done{+envelope}:
      match envelope:
        case Msg.SignedEnvelope{signer, verifier, _, _}:
          capability_verify_roles(Common.bytes_eq(signer, identity), Common.bytes_eq(verifier, [0]), preimage, envelope)

def capability_signed_body(+fields: +List<PacketMember>, signature: +List<U32>, expected: CapabilityExpectation) -> Result<&2, &2, CapabilityError, VerifiedCapabilities>:
  do Result<&2, &2, CapabilityError, VerifiedCapabilities>:
    +identity : +List<U32> <- capability_hex(fields, "identity")
    +canonical : +List<U32> <- capability_render(PacketObject{fields}, "")
    +preimage : +List<U32> = List.append(&2, U32, json_codepoints(capability_prefix("capabilities")), canonical)
    _ : Unit <- capability_verify_signature(Msg.parse_signed(signature), identity, preimage)
    +body : Capabilities <- capability_project(fields, identity)
    _ : Unit <- capability_context(body, expected)
    return VerifiedCapabilities{body, Hash.sha256(preimage), canonical}

def capability_decoded_base64(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, CapabilityError, +List<U32>>:
  match decoded:
    case Fail{_}: Fail{CapabilityJsonInvalid{}}
    case Done{bytes}: Done{bytes}

def capability_decode_packet(+members: +List<PacketMember>, expected: CapabilityExpectation) -> Result<&2, &2, CapabilityError, VerifiedCapabilities>:
  do Result<&2, &2, CapabilityError, VerifiedCapabilities>:
    _ : Unit <- capability_require(capability_closed(members, ["body", "signature"]), CapabilityJsonInvalid{})
    fields : +List<PacketMember> <- capability_object(packet_json_member(members, "body"))
    encoded : String <- capability_text_field(members, "signature")
    signature : +List<U32> <- capability_decoded_base64(Common.b64_decode(encoded))
    verified : VerifiedCapabilities <- capability_signed_body(fields, signature, expected)
    return verified

def verify_capabilities_size(too_large: Bool, wire: +List<U32>, expected: CapabilityExpectation) -> Result<&2, &2, CapabilityError, VerifiedCapabilities>:
  match too_large:
    case True{}: Fail{CapabilityResourceLimit{}}
    case False{}:
      do Result<&2, &2, CapabilityError, VerifiedCapabilities>:
        members : +List<PacketMember> <- capability_json_result.r(+List<PacketMember>, packet_json_body_utf8(PacketBrc192{}, Common.utf8_decode(wire)))
        verified : VerifiedCapabilities <- capability_decode_packet(members, expected)
        return verified

# The expected base URL and identity are supplied by trusted endpoint policy.
def verify_capabilities(+wire: +List<U32>, expected: CapabilityExpectation) -> Result<&2, &2, CapabilityError, VerifiedCapabilities>:
  verify_capabilities_size(Validated.count_at_least(262145n, wire), wire, expected)

# BRC-194 SignedProposal uses the same strict BRC-192 JSON representation
# as discovery. The interpreted policy fields and the signed bytes come
# from one parse of the complete body.
def document_wire_result(~a: Data, parsed: Result<&2, &2, CapabilityError, a>) -> Result<&2, &2, DocumentProposalError, a>:
  match parsed:
    case Done{value}: Done{value}
    case Fail{CapabilityResourceLimit{}}: Fail{DocumentProposalWireLimit{}}
    case Fail{CapabilityUnsupportedExtension{}}: Fail{DocumentProposalUnsupportedExtension{}}
    case Fail{_}: Fail{DocumentProposalWireInvalid{}}

def document_wire_base64_canonical(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, encoded: String) -> Result<&2, &2, CapabilityError, +List<U32>>:
  match decoded:
    case Done{+bytes}: capability_canonical_bytes(String.eq(Common.b64_encode(bytes), encoded), bytes)
    case Fail{_}: Fail{CapabilityJsonInvalid{}}

def document_wire_base64(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, +List<U32>>:
  do Result<&2, &2, CapabilityError, +List<U32>>:
    +encoded : String <- capability_text(value)
    bytes : +List<U32> <- document_wire_base64_canonical(Common.b64_decode(encoded), encoded)
    return bytes

def document_wire_hex_text(+value: String) -> Result<&2, &2, CapabilityError, +List<U32>>:
  capability_read_hex(Common.hex_decode(value), value)

def document_wire_previous(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, Maybe<&2, +List<U32>>>:
  match value:
    case Some{PacketNull{}}: Done{None{}}
    case Some{PacketString{text}}:
      do Result<&2, &2, CapabilityError, Maybe<&2, +List<U32>>>:
        digest : +List<U32> <- document_wire_hex_text(text)
        return Some{digest}
    case _: Fail{CapabilityJsonInvalid{}}

def document_wire_transaction(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, Maybe<&2, +List<U32>>>:
  match value:
    case None{}: Done{None{}}
    case Some{field}:
      do Result<&2, &2, CapabilityError, Maybe<&2, +List<U32>>>:
        tx : +List<U32> <- document_wire_base64(Some{field})
        return Some{tx}

def document_wire_operation(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, ProposalOperation>:
  match value:
    case Some{PacketString{"update"}}: Done{OpUpdate{}}
    case Some{PacketString{"withdraw"}}: Done{OpWithdraw{}}
    case _: Fail{CapabilityJsonInvalid{}}

def document_wire_policy(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, ProposalPolicyRef>:
  do Result<&2, &2, CapabilityError, ProposalPolicyRef>:
    _ : Unit <- capability_require(capability_closed(fields, ["id", "digest"]), CapabilityJsonInvalid{})
    id : String <- capability_text_field(fields, "id")
    digest : +List<U32> <- capability_hex(fields, "digest")
    return ProposalPolicyRef{id, digest}

def document_wire_outpoint_chain(chain: Chain, txid: +List<U32>, index: U32) -> Outpoint:
  match chain:
    case Chain{network, genesis}: Outpoint{network, genesis, txid, index}

def document_wire_outpoint(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, Outpoint>:
  do Result<&2, &2, CapabilityError, Outpoint>:
    _ : Unit <- capability_require(capability_closed(fields, ["chain", "txid", "outputIndex"]), CapabilityJsonInvalid{})
    chain_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "chain"))
    chain : Chain <- capability_chain(chain_fields)
    txid : +List<U32> <- capability_hex(fields, "txid")
    index : U32 <- capability_u32(packet_json_member(fields, "outputIndex"))
    return document_wire_outpoint_chain(chain, txid, index)

def document_wire_anchors(items: +List<PacketJson>) -> Result<&2, &2, CapabilityError, +List<Outpoint>>:
  match items:
    case Nil{}: Done{Nil{}}
    case PacketObject{fields} <> tail:
      do Result<&2, &2, CapabilityError, +List<Outpoint>>:
        anchor : Outpoint <- document_wire_outpoint(fields)
        rest : +List<Outpoint> <- document_wire_anchors(tail)
        return anchor <> rest
    case _: Fail{CapabilityJsonInvalid{}}

def document_wire_recipients(items: +List<PacketJson>) -> Result<&2, &2, CapabilityError, +List<+List<U32>>>:
  match items:
    case Nil{}: Done{Nil{}}
    case PacketString{text} <> tail:
      do Result<&2, &2, CapabilityError, +List<+List<U32>>>:
        key : +List<U32> <- document_wire_hex_text(text)
        rest : +List<+List<U32>> <- document_wire_recipients(tail)
        return key <> rest
    case _: Fail{CapabilityJsonInvalid{}}

type DocumentWireBound is Data:
  DocumentWireBoundValue{value: PacketJson}
  DocumentWireBoundArray{items: +List<PacketJson>}
  DocumentWireBoundObject{members: +List<PacketMember>}

def document_wire_value_limited(fuel: Nat, pending: +List<DocumentWireBound>, fits: Bool) -> Bool:
  match fuel pending fits:
    case 0n _ _: False{}
    case _ _ False{}: False{}
    case _ Nil{} True{}: True{}
    case 1n+p DocumentWireBoundValue{PacketObject{+members}} <> rest True{}:
      document_wire_value_limited(p, DocumentWireBoundObject{members} <> rest, Nat.is_le(List.length(&2, PacketMember, members), 256n))
    case 1n+p DocumentWireBoundValue{PacketArray{+items}} <> rest True{}:
      document_wire_value_limited(p, DocumentWireBoundArray{items} <> rest, Nat.is_le(List.length(&2, PacketJson, items), 4096n))
    case 1n+p DocumentWireBoundObject{PacketMember{_, value} <> tail} <> rest True{}:
      document_wire_value_limited(p, DocumentWireBoundValue{value} <> (DocumentWireBoundObject{tail} <> rest), True{})
    case 1n+p DocumentWireBoundArray{value <> tail} <> rest True{}:
      document_wire_value_limited(p, DocumentWireBoundValue{value} <> (DocumentWireBoundArray{tail} <> rest), True{})
    case 1n+p Con{_, rest} True{}:
      document_wire_value_limited(p, rest, True{})

def document_wire_body(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, ProposalBody>:
  do Result<&2, &2, CapabilityError, ProposalBody>:
    _ : Unit <- capability_require(document_wire_value_limited(131072n, [DocumentWireBoundValue{PacketObject{fields}}], True{}), CapabilityResourceLimit{})
    _ : Unit <- capability_require(capability_closed(fields, ["version", "service", "chain", "policy", "channel", "revision", "previous", "author", "recipients", "anchors", "issuedAt", "expiresAt", "operation", "payload", "transaction", "extensions", "critical"]), CapabilityJsonInvalid{})
    _ : Unit <- capability_extensions(fields)
    version : U32 <- capability_u32(packet_json_member(fields, "version"))
    service : String <- capability_text_field(fields, "service")
    chain_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "chain"))
    chain : Chain <- capability_chain(chain_fields)
    policy_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "policy"))
    policy : ProposalPolicyRef <- document_wire_policy(policy_fields)
    channel : +List<U32> <- capability_hex(fields, "channel")
    revision : U64.U64 <- capability_u64(fields, "revision")
    previous : Maybe<&2, +List<U32>> <- document_wire_previous(packet_json_member(fields, "previous"))
    author : +List<U32> <- capability_hex(fields, "author")
    recipient_fields : +List<PacketJson> <- capability_array(packet_json_member(fields, "recipients"))
    recipients : +List<+List<U32>> <- document_wire_recipients(recipient_fields)
    anchor_fields : +List<PacketJson> <- capability_array(packet_json_member(fields, "anchors"))
    anchors : +List<Outpoint> <- document_wire_anchors(anchor_fields)
    issued_at : U64.U64 <- capability_u64(fields, "issuedAt")
    expires_at : U64.U64 <- capability_u64(fields, "expiresAt")
    operation : ProposalOperation <- document_wire_operation(packet_json_member(fields, "operation"))
    payload : +List<U32> <- document_wire_base64(packet_json_member(fields, "payload"))
    transaction : Maybe<&2, +List<U32>> <- document_wire_transaction(packet_json_member(fields, "transaction"))
    return ProposalBody{version, service, chain, policy, channel, revision, previous, author, recipients, anchors, issued_at, expires_at, operation, payload, transaction}

def document_payload_parsed(parsed: Result<&2, &2, PacketJsonError, +List<PacketMember>>, maximum: U32, payload: +List<U32>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match parsed:
    case Done{PacketMember{"text", PacketString{+text}} <> Nil{}}:
      document_text_encoding(Common.utf8_encode(json_codepoints(text)), maximum, text, payload)
    case _: Fail{DocumentTextInvalid{}}

def document_payload_within_cap(fits: Bool, maximum: U32, +payload: +List<U32>) -> Result<&2, &2, DocumentProposalError, Unit>:
  match fits:
    case False{}: Fail{DocumentTextInvalid{}}
    case True{}: document_payload_parsed(packet_json_body_utf8(PacketBrc192{}, Common.utf8_decode(payload)), maximum, payload)

def document_check_payload(+maximum: U32, +payload: +List<U32>) -> Result<&2, &2, DocumentProposalError, Unit>:
  # A canonical JSON escape can encode one byte of text as six bytes.
  document_payload_within_cap(document_text_fits(payload, False{}, U32.add(U32.mul(maximum, 6), 11)), maximum, payload)

type DocumentWireEnvelope is Data:
  DocumentWireEnvelope{fields: +List<PacketMember>, signature: +List<U32>}

def document_wire_envelope(+members: +List<PacketMember>) -> Result<&2, &2, CapabilityError, DocumentWireEnvelope>:
  do Result<&2, &2, CapabilityError, DocumentWireEnvelope>:
    _ : Unit <- capability_require(capability_closed(members, ["body", "signature"]), CapabilityJsonInvalid{})
    fields : +List<PacketMember> <- capability_object(packet_json_member(members, "body"))
    signature : +List<U32> <- document_wire_base64(packet_json_member(members, "signature"))
    return DocumentWireEnvelope{fields, signature}

def document_wire_verify(+installed: AuthorDocumentPolicy, caller: +List<U32>, +body: ProposalBody, +fields: +List<PacketMember>, signature: +List<U32>, wire: +List<U32>) -> Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
  match installed body:
    case AuthorDocumentPolicy{_, _, maximum, lifetime, _, _} ProposalBody{_, _, _, _, _, _, _, author, _, _, _, _, _, payload, _}:
      do Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
        _ : Unit <- document_proposal_shape(proposal_body_ok(body, lifetime))
        _ : Unit <- document_check_policy(installed, caller, body)
        _ : Unit <- document_check_payload(maximum, payload)
        +preimage : +List<U32> <- document_wire_result(+List<U32>, capability_render(PacketObject{fields}, capability_prefix("proposal")))
        _ : Unit <- document_proposal_signature(Msg.parse_signed(signature), author, preimage)
        return VerifiedDocumentProposal{body, Hash.sha256(preimage), wire}

def document_wire_verify_envelope(packet: DocumentWireEnvelope, installed: AuthorDocumentPolicy, caller: +List<U32>, wire: +List<U32>) -> Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
  match packet:
    case DocumentWireEnvelope{+fields, signature}:
      do Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
        body : ProposalBody <- document_wire_result(ProposalBody, document_wire_body(fields))
        verified : VerifiedDocumentProposal <- document_wire_verify(installed, caller, body, fields, signature, wire)
        return verified

def document_wire_check(fits: Bool, installed: AuthorDocumentPolicy, caller: +List<U32>, +wire: +List<U32>) -> Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
  match fits:
    case False{}: Fail{DocumentProposalWireLimit{}}
    case True{}:
      do Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
        members : +List<PacketMember> <- document_wire_result(+List<PacketMember>, capability_json_result.r(+List<PacketMember>, packet_json_body_utf8(PacketBrc192{}, Common.utf8_decode(wire))))
        packet : DocumentWireEnvelope <- document_wire_result(DocumentWireEnvelope, document_wire_envelope(members))
        verified : VerifiedDocumentProposal <- document_wire_verify_envelope(packet, installed, caller, wire)
        return verified

def document_wire_fits(+max_wire_bytes: U32, +wire: +List<U32>) -> Bool:
  notb(U32.is_eq(max_wire_bytes, 0)) &&
    document_text_fits(wire, False{}, max_wire_bytes) &&
    document_text_fits(wire, False{}, 262144)

def authenticate_document_proposal(installed: AuthorDocumentPolicy, caller: +List<U32>, +wire: +List<U32>, max_wire_bytes: U32) -> Result<&2, &2, DocumentProposalError, VerifiedDocumentProposal>:
  document_wire_check(document_wire_fits(max_wire_bytes, wire), installed, caller, wire)

# BRC-196 §6 processor-accepted evidence is an explicitly trusted
# assertion about the exact transaction and assessment time.
type TrustedReleaseProcessor is Data:
  TrustedReleaseProcessor{identity: +List<U32>, chain: Chain}

type VerifiedProcessorAcceptance is Data:
  VerifiedProcessorAcceptance{identity: +List<U32>, chain: Chain, txid: +List<U32>, accepted_at: U64.U64}

type ProcessorAcceptanceError is Data:
  ProcessorAcceptanceWrongMode{}
  ProcessorAcceptanceUnsupportedPolicy{}
  ProcessorAcceptanceUntrusted{}
  ProcessorAcceptanceBadEvidence{}
  ProcessorAcceptanceMalformed{}
  ProcessorAcceptanceNoncanonical{}
  ProcessorAcceptanceLimit{}
  ProcessorAcceptanceBindingMismatch{}
  ProcessorAcceptanceSignature{error: CapabilityError}

def processor_attestation_policy() -> String:
  "https://bsv.brc.dev/overlays/0196#processor-attestation-v1"

def processor_acceptance_read(~a: Data, parsed: Result<&2, &2, CapabilityError, a>) -> Result<&2, &2, ProcessorAcceptanceError, a>:
  match parsed:
    case Done{value}: Done{value}
    case Fail{CapabilityResourceLimit{}}: Fail{ProcessorAcceptanceLimit{}}
    case Fail{_}: Fail{ProcessorAcceptanceMalformed{}}

def processor_acceptance_require(ok: Bool, error: ProcessorAcceptanceError) -> Result<&2, &2, ProcessorAcceptanceError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def processor_acceptance_claim(+fields: +List<PacketMember>, identity: +List<U32>) -> Result<&2, &2, CapabilityError, VerifiedProcessorAcceptance>:
  do Result<&2, &2, CapabilityError, VerifiedProcessorAcceptance>:
    _ : Unit <- capability_require(capability_closed(fields, ["version", "chain", "txid", "policy", "acceptedAt"]), CapabilityJsonInvalid{})
    version : U32 <- capability_u32(packet_json_member(fields, "version"))
    +policy : String <- capability_text_field(fields, "policy")
    _ : Unit <- capability_require(U32.is_eq(version, 1) && String.eq(policy, processor_attestation_policy()), CapabilityJsonInvalid{})
    chain_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "chain"))
    chain : Chain <- capability_chain(chain_fields)
    +txid : +List<U32> <- capability_hex(fields, "txid")
    _ : Unit <- capability_require(Common.hash32_ok(txid), CapabilityJsonInvalid{})
    accepted : U64.U64 <- capability_u64(fields, "acceptedAt")
    return VerifiedProcessorAcceptance{identity, chain, txid, accepted}

def processor_acceptance_bound(claim: VerifiedProcessorAcceptance, chain: Chain, txid: +List<U32>, accepted: U64.U64) -> Bool:
  match claim:
    case VerifiedProcessorAcceptance{_, stated_chain, stated_txid, stated_time}:
      proposal_chain_equal(chain, stated_chain) && Common.bytes_eq(txid, stated_txid) && u64_eq(accepted, stated_time)

def processor_acceptance_signature(r: Result<&2, &2, CapabilityError, Unit>) -> Result<&2, &2, ProcessorAcceptanceError, Unit>:
  match r:
    case Done{ok}: Done{ok}
    case Fail{error}: Fail{ProcessorAcceptanceSignature{error}}

def processor_acceptance_verify(packet: DocumentWireEnvelope, +identity: +List<U32>, chain: Chain, txid: +List<U32>, accepted: U64.U64) -> Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>:
  match packet:
    case DocumentWireEnvelope{+fields, signature}:
      do Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>:
        +claim : VerifiedProcessorAcceptance <- processor_acceptance_read(VerifiedProcessorAcceptance, processor_acceptance_claim(fields, identity))
        _ : Unit <- processor_acceptance_require(processor_acceptance_bound(claim, chain, txid, accepted), ProcessorAcceptanceBindingMismatch{})
        preimage : +List<U32> <- processor_acceptance_read(+List<U32>, capability_render(PacketObject{fields}, capability_prefix("processor-acceptance")))
        _ : Unit <- processor_acceptance_signature(capability_verify_signature(Msg.parse_signed(signature), identity, preimage))
        return claim

def processor_acceptance_envelope(+wire: +List<U32>, identity: +List<U32>, chain: Chain, txid: +List<U32>, accepted: U64.U64) -> Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>:
  do Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>:
    +members : +List<PacketMember> <- processor_acceptance_read(+List<PacketMember>, capability_json_result.r(+List<PacketMember>, packet_json_body_utf8(PacketBrc192{}, Common.utf8_decode(wire))))
    canonical : +List<U32> <- processor_acceptance_read(+List<U32>, capability_render(PacketObject{members}, ""))
    _ : Unit <- processor_acceptance_require(Common.bytes_eq(wire, canonical), ProcessorAcceptanceNoncanonical{})
    packet : DocumentWireEnvelope <- processor_acceptance_read(DocumentWireEnvelope, document_wire_envelope(members))
    verified : VerifiedProcessorAcceptance <- processor_acceptance_verify(packet, identity, chain, txid, accepted)
    return verified

def release_chain_matches(+given: Chain, expected: Chain) -> Bool:
  match given:
    case Chain{network, genesis}:
      Common.hash32_ok(genesis) && Nat.is_le(string_len_bytes(network), 1024n) && proposal_chain_equal(given, expected)

def processor_acceptance_checked(policy: Bool, trusted: Bool, shape: Bool, fits: Bool, wire: +List<U32>, identity: +List<U32>, chain: Chain, txid: +List<U32>, accepted: U64.U64) -> Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>:
  match policy trusted shape fits:
    case False{} _ _ _: Fail{ProcessorAcceptanceUnsupportedPolicy{}}
    case True{} False{} _ _: Fail{ProcessorAcceptanceUntrusted{}}
    case True{} True{} False{} _: Fail{ProcessorAcceptanceBadEvidence{}}
    case True{} True{} True{} False{}: Fail{ProcessorAcceptanceLimit{}}
    case True{} True{} True{} True{}: processor_acceptance_envelope(wire, identity, chain, txid, accepted)

def verify_processor_release(+evidence: ReleaseEvidence, trusted: Maybe<&2, TrustedReleaseProcessor>) -> Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>:
  match evidence trusted:
    case ReleaseEvidence{+chain, +txid, PolicyProcessorAccepted{+identity, policy}, accepted, Some{+wire}, None{}} Some{TrustedReleaseProcessor{pin, expected_chain}}:
      processor_acceptance_checked(String.eq(policy, processor_attestation_policy()), Common.bytes_eq(identity, pin),
        release_evidence_ok_bool(evidence) && Common.hash32_ok(txid) && release_chain_matches(chain, expected_chain),
        document_text_fits(wire, False{}, 8192), wire, identity, chain, txid, accepted)
    case ReleaseEvidence{_, _, PolicyProcessorAccepted{_, _}, _, _, _} None{}: Fail{ProcessorAcceptanceUntrusted{}}
    case ReleaseEvidence{_, _, PolicyProcessorAccepted{_, _}, _, _, _} _: Fail{ProcessorAcceptanceBadEvidence{}}
    case _ _: Fail{ProcessorAcceptanceWrongMode{}}

# The adapter supplies a locally selected chain view and its policy ID.
# The verifier checks the evidence inside that snapshot. The publishing
# adapter must still check it is the current snapshot at commit.
type MinedReleaseContext is Data:
  MinedReleaseContext{chain: Chain, context_id: String, chain_policy_digest: +List<U32>, view: Spv.ChainView}

type MinedReleaseLimits is Data:
  MinedReleaseLimits{max_beef_bytes: U32, max_headers: U32}

type VerifiedMinedRelease is Data:
  VerifiedMinedRelease{chain: Chain, txid: +List<U32>, block_hash: +List<U32>, height: U64.U64, tip_hash: +List<U32>, tip_height: U64.U64, context_id: String, chain_policy_digest: +List<U32>}

type MinedReleaseError is Data:
  MinedReleaseWrongMode{}
  MinedReleaseBadEvidence{}
  MinedReleaseChangedContext{}
  MinedReleaseUntrustedAnchor{}
  MinedReleaseLimit{}
  MinedReleaseUnknownBlock{}
  MinedReleaseWrongBlock{}
  MinedReleaseWrongTip{}
  MinedReleaseTargetNotProven{}
  MinedReleasePackageFailed{error: SpvPackage.PackageError}

def mined_release_require(ok: Bool, error: MinedReleaseError) -> Result<&2, &2, MinedReleaseError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def mined_release_header_at(headers: +List<Spv.BlockHeader>, remaining: Result<&2, &2, SessionError, U64.U64>, at_height: Bool) -> Maybe<&2, Spv.BlockHeader>:
  match headers remaining at_height:
    case Nil{} _ _: None{}
    case _ Fail{_} _: None{}
    case Con{header, _} Done{_} True{}: Some{header}
    case Con{_, tail} Done{+offset} False{}:
      mined_release_header_at(tail, sub_or_err64(offset, U64.U64{1, 0}, BadHeights{}), u64_eq(offset, U64.U64{1, 0}))

def mined_release_block(found: Maybe<&2, Spv.BlockHeader>, block_hash: +List<U32>) -> Result<&2, &2, MinedReleaseError, Unit>:
  match found:
    case None{}: Fail{MinedReleaseUnknownBlock{}}
    case Some{header}: mined_release_require(Common.bytes_eq(block_hash, Spv.header_id(header)), MinedReleaseWrongBlock{})

def mined_release_block_at(offset: Result<&2, &2, SessionError, U64.U64>, headers: +List<Spv.BlockHeader>, block_hash: +List<U32>) -> Result<&2, &2, MinedReleaseError, Unit>:
  match offset:
    case Fail{_}: Fail{MinedReleaseUnknownBlock{}}
    case Done{+distance}: mined_release_block(mined_release_header_at(headers, Done{distance}, U64.is_zero(distance)), block_hash)

def mined_release_tip(headers: +List<Spv.BlockHeader>, next_height: Result<&2, &2, SessionError, U64.U64>, +remaining: U32, exhausted: Bool, +tip_hash: +List<U32>, +tip_height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match headers next_height exhausted:
    case _ _ True{}: Fail{MinedReleaseLimit{}}
    case _ Fail{_} False{}: Fail{MinedReleaseWrongTip{}}
    case Nil{} Done{_} False{}: Fail{MinedReleaseUnknownBlock{}}
    case Con{header, Nil{}} Done{height} False{}:
      mined_release_require(u64_eq(height, tip_height) && Common.bytes_eq(Spv.header_id(header), tip_hash), MinedReleaseWrongTip{})
    case Con{_, tail} Done{height} False{}:
      mined_release_tip(tail, add_or_err64(height, U64.U64{1, 0}, BadHeights{}), U32.sub(remaining, 1), U32.is_eq(remaining, 1), tip_hash, tip_height)

def mined_release_record_matches(records: +List<ReleaseBeef.BeefV2Record>, txid: +List<U32>) -> Bool:
  match records:
    case ReleaseBeef.RawBeefV2{tx, _} <> _: Common.bytes_eq(Tx.txid(tx), txid)
    case _: False{}

def mined_release_bump_index(records: +List<ReleaseBeef.BeefV2Record>, +txid: +List<U32>, matches: Bool) -> ReleaseBeef.BumpIndex:
  match records matches:
    case Nil{} _: ReleaseBeef.NoBump{}
    case ReleaseBeef.RawBeefV2{_, bump} <> _ True{}: bump
    case Con{_, +tail} _: mined_release_bump_index(tail, txid, mined_release_record_matches(tail, txid))

def mined_release_bump_height(bump: Maybe<BumpWire.Bump>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match bump:
    case None{}: Fail{MinedReleaseTargetNotProven{}}
    case Some{BumpWire.Bump{block_height, _, _}}:
      mined_release_require(u64_eq(block_height, height), MinedReleaseTargetNotProven{})

def mined_release_bump_at(index: ReleaseBeef.BumpIndex, bumps: +List<BumpWire.Bump>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match index:
    case ReleaseBeef.NoBump{}: Fail{MinedReleaseTargetNotProven{}}
    case ReleaseBeef.BumpAt{offset}: mined_release_bump_height(ReleaseGraph.bumps_at(bumps, offset), height)

def mined_release_proven(verified: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, beef: ReleaseBeef.BeefV2, +txid: +List<U32>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match verified beef:
    case Fail{SpvPackage.UntrustedAnchor{}} _: Fail{MinedReleaseUntrustedAnchor{}}
    case Fail{error} _: Fail{MinedReleasePackageFailed{error}}
    case Done{_} ReleaseBeef.BeefV2{bumps, +records}:
      mined_release_bump_at(mined_release_bump_index(records, txid, mined_release_record_matches(records, txid)), bumps, height)

def mined_release_ordinary(parsed: Result<&2, &2, ReleaseBeef.BeefWireError, ReleaseBeef.BeefV2>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, txid: +List<U32>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match parsed:
    case Fail{error}: Fail{MinedReleasePackageFailed{SpvPackage.WireFailure{error}}}
    case Done{+beef}: mined_release_proven(SpvPackage.verify_beef_v2(beef, view, policy), beef, txid, height)

def mined_release_atomic_subject(matches: Bool, parsed: Atomic.AtomicParts, beef: ReleaseBeef.BeefV2, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, txid: +List<U32>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match matches:
    case False{}: Fail{MinedReleaseTargetNotProven{}}
    case True{}: mined_release_proven(SpvPackage.verify_atomic_wire(Done{parsed}, view, policy), beef, txid, height)

def mined_release_atomic(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, +txid: +List<U32>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match parsed:
    case Fail{error}: Fail{MinedReleasePackageFailed{SpvPackage.AtomicFailure{error}}}
    case Done{+parts}:
      match parts:
        case Atomic.AtomicParts{subject, beef}:
          mined_release_atomic_subject(Common.bytes_eq(subject, txid), parts, beef, view, policy, txid, height)

def mined_release_package(+beef: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, txid: +List<U32>, height: U64.U64) -> Result<&2, &2, MinedReleaseError, Unit>:
  match beef:
    case Con{1, Con{1, Con{1, Con{1, _}}}}:
      mined_release_atomic(Atomic.atomic_parse(beef), view, policy, txid, height)
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      mined_release_ordinary(Core.lookup_package.v1(ReleaseBeef.deserialize_checked(beef)), view, policy, txid, height)
    case _: mined_release_ordinary(ReleaseBeef.deserialize_v2_checked(beef), view, policy, txid, height)

def mined_release_match_view(+view: Spv.ChainView, policy: SpvPackage.PackagePolicy, limits: MinedReleaseLimits, +chain: Chain, +txid: +List<U32>, block: BlockEvidence) -> Result<&2, &2, MinedReleaseError, VerifiedMinedRelease>:
  match view limits block:
    case Spv.ChainView{Spv.NoAnchor{}, _, _} _ _: Fail{MinedReleaseUntrustedAnchor{}}
    case Spv.CanonicalChainView{_} _ _: Fail{MinedReleaseUntrustedAnchor{}}
    case Spv.ChainView{Spv.Anchor{_}, +base, +headers} MinedReleaseLimits{+max_bytes, +max_headers} BlockEvidence{+block_hash, +height, +tip_hash, +tip_height, +beef, context_id, digest}:
      do Result<&2, &2, MinedReleaseError, VerifiedMinedRelease>:
        _ : Unit <- mined_release_require(document_text_fits(beef, U32.is_eq(max_bytes, 0), max_bytes), MinedReleaseLimit{})
        _ : Unit <- mined_release_tip(headers, Done{base}, max_headers, U32.is_eq(max_headers, 0), tip_hash, tip_height)
        _ : Unit <- mined_release_block_at(sub_or_err64(height, base, BadHeights{}), headers, block_hash)
        _ : Unit <- mined_release_package(beef, view, policy, txid, height)
        return VerifiedMinedRelease{chain, txid, block_hash, height, tip_hash, tip_height, context_id, digest}

def mined_release_context(block: BlockEvidence, +given_chain: Chain, expected: Chain, context_id: String, digest: +List<U32>) -> Bool:
  match block:
    case BlockEvidence{_, _, _, _, _, given_id, given_digest}:
      release_chain_matches(given_chain, expected) && String.eq(given_id, context_id) && Common.bytes_eq(given_digest, digest)

def mined_release_domain(txid: +List<U32>, block: BlockEvidence) -> Bool:
  match block:
    case BlockEvidence{hash, _, tip, _, _, _, policy}:
      Common.hash32_ok(txid) && Common.hash32_ok(hash) && Common.hash32_ok(tip) && Common.hash32_ok(policy)

def verify_mined_release(+evidence: ReleaseEvidence, context: MinedReleaseContext, limits: MinedReleaseLimits, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, MinedReleaseError, VerifiedMinedRelease>:
  match evidence context:
    case ReleaseEvidence{+chain, +txid, PolicyMined{_}, _, None{}, Some{+block}} MinedReleaseContext{expected, id, digest, view}:
      do Result<&2, &2, MinedReleaseError, VerifiedMinedRelease>:
        _ : Unit <- mined_release_require(release_evidence_ok_bool(evidence) && mined_release_domain(txid, block), MinedReleaseBadEvidence{})
        _ : Unit <- mined_release_require(mined_release_context(block, chain, expected, id, digest), MinedReleaseChangedContext{})
        proved : VerifiedMinedRelease <- mined_release_match_view(view, policy, limits, chain, txid, block)
        return proved
    case ReleaseEvidence{_, _, PolicyMined{_}, _, _, _} _: Fail{MinedReleaseBadEvidence{}}
    case _ _: Fail{MinedReleaseWrongMode{}}

# BRC-196 delivered purchase verification. The adapter supplies the retained
# terms and the independently verified, historically associated candidate.
# The returned packet describes issuance. The installed secret schema owns
# recipient decryption, rights and content/key validation.
type PurchaseDeliveryContext is Data:
  PurchaseDeliveryContext{terms: PurchaseTerms, recipient: +List<U32>, historical_txid: +List<U32>, candidate_commitment: +List<U32>, secret_schema: String, max_wire_bytes: U32}

type PurchaseReleaseContext is Data:
  PurchaseLocalRelease{}
  PurchaseProcessorRelease{trusted: TrustedReleaseProcessor}
  PurchaseMinedRelease{context: MinedReleaseContext, limits: MinedReleaseLimits, policy: SpvPackage.PackagePolicy}

type AuthenticatedPurchaseDelivery is Data:
  AuthenticatedPurchaseDelivery{envelope: PurchaseEnvelope, potatoes: PotatoesBody, packet_digest: +List<U32>}

type PurchaseDeliveryError is Data:
  PurchaseDeliveryMalformed{}
  PurchaseDeliveryLimit{}
  PurchaseDeliveryUnsupportedDomain{}
  PurchaseDeliveryInvalidShape{error: SessionError}
  PurchaseDeliveryWrongBinding{}
  PurchaseDeliveryWrongEvidence{}
  PurchaseDeliveryWrongReleaseMode{}
  PurchaseDeliverySignature{error: CapabilityError}
  PurchaseDeliveryProcessor{error: ProcessorAcceptanceError}
  PurchaseDeliveryMined{error: MinedReleaseError}

def brc197_purchase_profile() -> String:
  "https://bsv.brc.dev/tokens/0197#listing-purchase-v1"

def purchase_delivery_read(~a: Data, r: Result<&2, &2, CapabilityError, a>) -> Result<&2, &2, PurchaseDeliveryError, a>:
  match r:
    case Done{value}: Done{value}
    case Fail{CapabilityResourceLimit{}}: Fail{PurchaseDeliveryLimit{}}
    case Fail{_}: Fail{PurchaseDeliveryMalformed{}}

def purchase_delivery_require(ok: Bool, error: PurchaseDeliveryError) -> Result<&2, &2, PurchaseDeliveryError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def purchase_delivery_shape(r: Result<&2, &2, SessionError, SessionOk>) -> Result<&2, &2, PurchaseDeliveryError, Unit>:
  match r:
    case Done{_}: Done{Unit{}}
    case Fail{error}: Fail{PurchaseDeliveryInvalidShape{error}}

def purchase_wire_hash(fields: +List<PacketMember>, name: String) -> Result<&2, &2, CapabilityError, +List<U32>>:
  do Result<&2, &2, CapabilityError, +List<U32>>:
    +hash : +List<U32> <- capability_hex(fields, name)
    _ : Unit <- capability_require(Common.hash32_ok(hash), CapabilityJsonInvalid{})
    return hash

def purchase_wire_policy_kind(kind: String, +fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, ReleasePolicy>:
  match kind:
    case "local-admission":
      do Result<&2, &2, CapabilityError, ReleasePolicy>:
        _ : Unit <- capability_require(capability_closed(fields, ["kind"]), CapabilityJsonInvalid{})
        return PolicyLocalAdmission{}
    case "processor-accepted":
      do Result<&2, &2, CapabilityError, ReleasePolicy>:
        _ : Unit <- capability_require(capability_closed(fields, ["kind", "identity", "policy"]), CapabilityJsonInvalid{})
        identity : +List<U32> <- capability_hex(fields, "identity")
        policy : String <- capability_text_field(fields, "policy")
        return PolicyProcessorAccepted{identity, policy}
    case "mined":
      do Result<&2, &2, CapabilityError, ReleasePolicy>:
        _ : Unit <- capability_require(capability_closed(fields, ["kind", "confirmations"]), CapabilityJsonInvalid{})
        n : U32 <- capability_u32(packet_json_member(fields, "confirmations"))
        return PolicyMined{n}
    case _: Fail{CapabilityJsonInvalid{}}

def purchase_wire_policy(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, ReleasePolicy>:
  do Result<&2, &2, CapabilityError, ReleasePolicy>:
    +fields : +List<PacketMember> <- capability_object(value)
    kind : String <- capability_text_field(fields, "kind")
    policy : ReleasePolicy <- purchase_wire_policy_kind(kind, fields)
    return policy

def purchase_policy_equal(left: ReleasePolicy, right: ReleasePolicy) -> Bool:
  match left right:
    case PolicyLocalAdmission{} PolicyLocalAdmission{}: True{}
    case PolicyProcessorAccepted{a, p} PolicyProcessorAccepted{b, q}: Common.bytes_eq(a, b) && String.eq(p, q)
    case PolicyMined{a} PolicyMined{b}: U32.is_eq(a, b)
    case _ _: False{}

def purchase_wire_block(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, Maybe<&2, BlockEvidence>>:
  do Result<&2, &2, CapabilityError, Maybe<&2, BlockEvidence>>:
    _ : Unit <- capability_require(capability_closed(fields, ["blockHash", "height", "tipHash", "tipHeight", "beef", "contextId", "chainPolicyDigest"]), CapabilityJsonInvalid{})
    block : +List<U32> <- purchase_wire_hash(fields, "blockHash")
    height : U64.U64 <- capability_u64(fields, "height")
    tip : +List<U32> <- purchase_wire_hash(fields, "tipHash")
    tip_height : U64.U64 <- capability_u64(fields, "tipHeight")
    beef : +List<U32> <- document_wire_base64(packet_json_member(fields, "beef"))
    context_id : String <- capability_text_field(fields, "contextId")
    digest : +List<U32> <- purchase_wire_hash(fields, "chainPolicyDigest")
    return Some{BlockEvidence{block, height, tip, tip_height, beef, context_id, digest}}

def purchase_optional_block(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, Maybe<&2, BlockEvidence>>:
  match value:
    case None{}: Done{None{}}
    case Some{PacketObject{fields}}: purchase_wire_block(fields)
    case _: Fail{CapabilityJsonInvalid{}}

def purchase_wire_evidence(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, ReleaseEvidence>:
  do Result<&2, &2, CapabilityError, ReleaseEvidence>:
    _ : Unit <- capability_require(capability_closed(fields, ["chain", "txid", "policy", "acceptedAt", "processorEvidence", "blockEvidence"]), CapabilityJsonInvalid{})
    chain_fields : +List<PacketMember> <- capability_object(packet_json_member(fields, "chain"))
    chain : Chain <- capability_chain(chain_fields)
    txid : +List<U32> <- purchase_wire_hash(fields, "txid")
    policy : ReleasePolicy <- purchase_wire_policy(packet_json_member(fields, "policy"))
    accepted : U64.U64 <- capability_u64(fields, "acceptedAt")
    processor : Maybe<&2, +List<U32>> <- document_wire_transaction(packet_json_member(fields, "processorEvidence"))
    block : Maybe<&2, BlockEvidence> <- purchase_optional_block(packet_json_member(fields, "blockEvidence"))
    return ReleaseEvidence{chain, txid, policy, accepted, processor, block}

def purchase_wire_potatoes(+fields: +List<PacketMember>) -> Result<&2, &2, CapabilityError, PotatoesBody>:
  do Result<&2, &2, CapabilityError, PotatoesBody>:
    _ : Unit <- capability_require(capability_closed(fields, ["version", "acquisitionId", "requestDigest", "seller", "recipient", "topic", "txid", "purchaseCommitment", "assetId", "termsDigest", "releasePolicy", "evidenceDigest", "schema", "secret", "issuedAt", "recoveryUntil"]), CapabilityJsonInvalid{})
    version : U32 <- capability_u32(packet_json_member(fields, "version"))
    acquisition : +List<U32> <- purchase_wire_hash(fields, "acquisitionId")
    request : +List<U32> <- purchase_wire_hash(fields, "requestDigest")
    seller : +List<U32> <- capability_hex(fields, "seller")
    +recipient : +List<U32> <- capability_hex(fields, "recipient")
    _ : Unit <- capability_require(Msg.valid_compressed(recipient), CapabilityJsonInvalid{})
    topic : String <- capability_text_field(fields, "topic")
    txid : +List<U32> <- purchase_wire_hash(fields, "txid")
    commitment : +List<U32> <- purchase_wire_hash(fields, "purchaseCommitment")
    asset : +List<U32> <- purchase_wire_hash(fields, "assetId")
    terms : +List<U32> <- purchase_wire_hash(fields, "termsDigest")
    policy : ReleasePolicy <- purchase_wire_policy(packet_json_member(fields, "releasePolicy"))
    evidence : +List<U32> <- purchase_wire_hash(fields, "evidenceDigest")
    schema : String <- capability_text_field(fields, "schema")
    secret : +List<U32> <- document_wire_base64(packet_json_member(fields, "secret"))
    issued : U64.U64 <- capability_u64(fields, "issuedAt")
    recovery : U64.U64 <- capability_u64(fields, "recoveryUntil")
    return PotatoesBody{version, acquisition, request, seller, recipient, topic, txid, commitment, asset, terms, policy, evidence, schema, secret, issued, recovery}

def purchase_wire_indices(items: +List<PacketJson>) -> Bool:
  match items:
    case Nil{}: True{}
    case PacketInteger{PacketJsonInteger{U64.U64{_, 0}, False{}}} <> rest: purchase_wire_indices(rest)
    case _: False{}

def purchase_wire_index_array(field: Maybe<&2, PacketJson>, optional: Bool) -> Bool:
  match field optional:
    case None{} True{}: True{}
    case Some{PacketArray{+items}} _: Nat.is_le(List.length(&2, PacketJson, items), 4096n) && purchase_wire_indices(items)
    case _ _: False{}

def purchase_wire_steak(members: +List<PacketMember>) -> Bool:
  match members:
    case Nil{}: True{}
    case PacketMember{_, PacketObject{+fields}} <> tail:
      capability_closed(fields, ["outputsToAdmit", "coinsToRetain", "coinsRemoved"]) &&
        purchase_wire_index_array(packet_json_member(fields, "outputsToAdmit"), False{}) &&
        purchase_wire_index_array(packet_json_member(fields, "coinsToRetain"), False{}) &&
        purchase_wire_index_array(packet_json_member(fields, "coinsRemoved"), True{}) &&
        purchase_wire_steak(tail)
    case _: False{}

def purchase_wire_result(+fields: +List<PacketMember>, topic: String) -> Result<&2, &2, CapabilityError, PurchaseResult>:
  do Result<&2, &2, CapabilityError, PurchaseResult>:
    _ : Unit <- capability_require(capability_closed(fields, ["version", "acquisitionId", "txid", "purchaseCommitment", "status", "steak", "potatoes", "recoveryUntil"]), CapabilityJsonInvalid{})
    version : U32 <- capability_u32(packet_json_member(fields, "version"))
    acquisition : +List<U32> <- purchase_wire_hash(fields, "acquisitionId")
    txid : +List<U32> <- purchase_wire_hash(fields, "txid")
    commitment : +List<U32> <- purchase_wire_hash(fields, "purchaseCommitment")
    status : String <- capability_text_field(fields, "status")
    _ : Unit <- capability_require(String.eq(status, "delivered"), CapabilityJsonInvalid{})
    +steak : +List<PacketMember> <- capability_object(packet_json_member(fields, "steak"))
    _ : Unit <- capability_require(capability_extension_present(packet_json_member(steak, topic)) && purchase_wire_steak(steak), CapabilityJsonInvalid{})
    steak_bytes : +List<U32> <- capability_render(PacketObject{steak}, "")
    potatoes : +List<PacketMember> <- capability_object(packet_json_member(fields, "potatoes"))
    potatoes_bytes : +List<U32> <- capability_render(PacketObject{potatoes}, "")
    recovery : U64.U64 <- capability_u64(fields, "recoveryUntil")
    return PurchaseResult{version, acquisition, Some{txid}, Some{commitment}, PurchaseDelivered{}, Some{steak_bytes}, Some{potatoes_bytes}, recovery, None{}}

def purchase_wire_alias(value: Maybe<&2, PacketJson>) -> Result<&2, &2, CapabilityError, Maybe<&2, CurrentAlias>>:
  match value:
    case None{}: Done{None{}}
    case Some{PacketObject{+fields}}:
      do Result<&2, &2, CapabilityError, Maybe<&2, CurrentAlias>>:
        _ : Unit <- capability_require(capability_closed(fields, ["txid", "beef"]), CapabilityJsonInvalid{})
        txid : +List<U32> <- purchase_wire_hash(fields, "txid")
        beef : +List<U32> <- document_wire_base64(packet_json_member(fields, "beef"))
        return Some{CurrentAlias{txid, beef}}
    case _: Fail{CapabilityJsonInvalid{}}

def purchase_delivery_frozen(+body: PotatoesBody, delivery: PurchaseDeliveryContext, result: PurchaseResult) -> Bool:
  match body delivery result:
    case PotatoesBody{_, +id, request, seller, +recipient, topic, +txid, +commitment, asset, digest, policy, _, schema, _, _, +recovery}
      PurchaseDeliveryContext{PurchaseTerms{_, aid, rd, who, saved_recipient, service, _, asset_id, terms, _, _, saved_policy, _, until}, account, historical, candidate, expected_schema, _}
      PurchaseResult{_, result_id, Some{result_tx}, Some{result_commitment}, PurchaseDelivered{}, _, _, result_until, None{}}:
      Common.bytes_eq(id, aid) && Common.bytes_eq(id, result_id) && Common.bytes_eq(request, rd) &&
        Common.bytes_eq(seller, who) && Common.bytes_eq(recipient, saved_recipient) && Common.bytes_eq(recipient, account) &&
        String.eq(topic, service) && Common.bytes_eq(txid, historical) && Common.bytes_eq(txid, result_tx) &&
        Common.bytes_eq(commitment, candidate) && Common.bytes_eq(commitment, result_commitment) &&
        Common.bytes_eq(asset, asset_id) && Common.bytes_eq(digest, terms) &&
        purchase_policy_equal(policy, saved_policy) && String.eq(schema, expected_schema) &&
        capability_absolute_iri(schema) && u64_eq(recovery, until) && u64_eq(recovery, result_until)
    case _ _ _: False{}

def purchase_release_matches(body: PotatoesBody, evidence: ReleaseEvidence, listing: Outpoint, digest: +List<U32>) -> Bool:
  match body evidence listing:
    case PotatoesBody{_, _, _, _, _, _, txid, _, _, _, policy, expected, _, _, _, _}
      ReleaseEvidence{chain, actual, given, _, _, _} Outpoint{network, genesis, _, _}:
      proposal_chain_equal(chain, Chain{network, genesis}) && Common.bytes_eq(txid, actual) &&
        purchase_policy_equal(policy, given) && Common.bytes_eq(digest, expected)

def purchase_delivery_processor_result(r: Result<&2, &2, ProcessorAcceptanceError, VerifiedProcessorAcceptance>) -> Result<&2, &2, PurchaseDeliveryError, Unit>:
  match r:
    case Fail{error}: Fail{PurchaseDeliveryProcessor{error}}
    case Done{_}: Done{Unit{}}

def purchase_delivery_mined_result(r: Result<&2, &2, MinedReleaseError, VerifiedMinedRelease>) -> Result<&2, &2, PurchaseDeliveryError, Unit>:
  match r:
    case Fail{error}: Fail{PurchaseDeliveryMined{error}}
    case Done{_}: Done{Unit{}}

def purchase_mined_internal(evidence: ReleaseEvidence) -> ReleaseEvidence:
  match evidence:
    case ReleaseEvidence{chain, txid, policy, accepted, processor, Some{BlockEvidence{block, height, tip, tip_height, beef, id, digest}}}:
      ReleaseEvidence{chain, Bytes.reverse(txid), policy, accepted, processor, Some{BlockEvidence{Bytes.reverse(block), height, Bytes.reverse(tip), tip_height, beef, id, digest}}}
    case _: evidence

def purchase_delivery_release(+evidence: ReleaseEvidence, verifier: PurchaseReleaseContext) -> Result<&2, &2, PurchaseDeliveryError, Unit>:
  match evidence verifier:
    case ReleaseEvidence{_, _, PolicyLocalAdmission{}, _, _, _} PurchaseLocalRelease{}: Done{Unit{}}
    case ReleaseEvidence{_, _, PolicyProcessorAccepted{_, _}, _, _, _} PurchaseProcessorRelease{trusted}:
      purchase_delivery_processor_result(verify_processor_release(evidence, Some{trusted}))
    case ReleaseEvidence{_, _, PolicyMined{_}, _, _, _} PurchaseMinedRelease{context, limits, policy}:
      purchase_delivery_mined_result(verify_mined_release(purchase_mined_internal(evidence), context, limits, policy))
    case _ _: Fail{PurchaseDeliveryWrongReleaseMode{}}

def purchase_delivery_signature(r: Result<&2, &2, CapabilityError, Unit>) -> Result<&2, &2, PurchaseDeliveryError, Unit>:
  match r:
    case Done{ok}: Done{ok}
    case Fail{error}: Fail{PurchaseDeliverySignature{error}}

def purchase_delivery_bind(+envelope: PurchaseEnvelope, packet: DocumentWireEnvelope, release_digest: +List<U32>, +context: PurchaseDeliveryContext, release: PurchaseReleaseContext) -> Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
  match envelope packet context:
    case PurchaseEnvelope{+result, Some{+evidence}, _} DocumentWireEnvelope{+fields, signature}
      PurchaseDeliveryContext{PurchaseTerms{_, _, _, seller, _, _, listing, _, _, _, _, _, _, _}, _, _, _, _, _}:
      do Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
        _ : Unit <- purchase_delivery_shape(envelope_ok(envelope))
        +body : PotatoesBody <- purchase_delivery_read(PotatoesBody, purchase_wire_potatoes(fields))
        _ : Unit <- purchase_delivery_shape(potatoes_ok(body))
        _ : Unit <- purchase_delivery_require(purchase_delivery_frozen(body, context, result), PurchaseDeliveryWrongBinding{})
        _ : Unit <- purchase_delivery_require(purchase_release_matches(body, evidence, listing, release_digest), PurchaseDeliveryWrongEvidence{})
        +preimage : +List<U32> <- purchase_delivery_read(+List<U32>, capability_render(PacketObject{fields}, capability_prefix("potatoes")))
        _ : Unit <- purchase_delivery_signature(capability_verify_signature(Msg.parse_signed(signature), seller, preimage))
        _ : Unit <- purchase_delivery_release(evidence, release)
        return AuthenticatedPurchaseDelivery{envelope, body, Hash.sha256(preimage)}
    case _ _ _: Fail{PurchaseDeliveryMalformed{}}

def purchase_delivery_project(+members: +List<PacketMember>, +context: PurchaseDeliveryContext, release: PurchaseReleaseContext) -> Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
  match context:
    case PurchaseDeliveryContext{+terms, _, _, _, _, _}:
      match terms:
        case PurchaseTerms{_, _, _, _, _, topic, _, _, _, profile, _, _, _, _}:
          do Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
            _ : Unit <- purchase_delivery_require(String.eq(profile, brc197_purchase_profile()), PurchaseDeliveryUnsupportedDomain{})
            _ : Unit <- purchase_delivery_shape(purchase_terms_ok(terms))
            _ : Unit <- purchase_delivery_require(capability_closed(members, ["result", "releaseEvidence", "currentAlias"]), PurchaseDeliveryMalformed{})
            +result_fields : +List<PacketMember> <- purchase_delivery_read(+List<PacketMember>, capability_object(packet_json_member(members, "result")))
            result : PurchaseResult <- purchase_delivery_read(PurchaseResult, purchase_wire_result(result_fields, topic))
            pot_fields : +List<PacketMember> <- purchase_delivery_read(+List<PacketMember>, capability_object(packet_json_member(result_fields, "potatoes")))
            packet : DocumentWireEnvelope <- purchase_delivery_read(DocumentWireEnvelope, document_wire_envelope(pot_fields))
            +evidence_fields : +List<PacketMember> <- purchase_delivery_read(+List<PacketMember>, capability_object(packet_json_member(members, "releaseEvidence")))
            evidence : ReleaseEvidence <- purchase_delivery_read(ReleaseEvidence, purchase_wire_evidence(evidence_fields))
            preimage : +List<U32> <- purchase_delivery_read(+List<U32>, capability_render(PacketObject{evidence_fields}, capability_prefix("release-evidence")))
            alias : Maybe<&2, CurrentAlias> <- purchase_delivery_read(Maybe<&2, CurrentAlias>, purchase_wire_alias(packet_json_member(members, "currentAlias")))
            verified : AuthenticatedPurchaseDelivery <- purchase_delivery_bind(PurchaseEnvelope{result, Some{evidence}, alias}, packet, Hash.sha256(preimage), context, release)
            return verified

def purchase_delivery_ingress(fits: Bool, wire: +List<U32>, context: PurchaseDeliveryContext, release: PurchaseReleaseContext) -> Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
  match fits:
    case False{}: Fail{PurchaseDeliveryLimit{}}
    case True{}:
      do Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
        fields : +List<PacketMember> <- purchase_delivery_read(+List<PacketMember>, capability_json_result.r(+List<PacketMember>, packet_json_body_utf8(PacketBrc192{}, Common.utf8_decode(wire))))
        result : AuthenticatedPurchaseDelivery <- purchase_delivery_project(fields, context, release)
        return result

def authenticate_purchase_delivery(+wire: +List<U32>, +context: PurchaseDeliveryContext, release: PurchaseReleaseContext) -> Result<&2, &2, PurchaseDeliveryError, AuthenticatedPurchaseDelivery>:
  match context:
    case PurchaseDeliveryContext{_, _, _, _, _, +limit}:
      purchase_delivery_ingress(notb(U32.is_eq(limit, 0)) &&
        notb(Validated.count_at_least(1048577n, wire)) && document_text_fits(wire, False{}, limit), wire, context, release)

type CapabilitySelection is Data:
  CapabilitySelection{binding: OverlaySessionBinding, service: String, kind: ServiceKind, rules: ServiceRules, rules_digest: +List<U32>, profile: ProfileEntry, chain: Chain}

type CapabilitySelector is Data:
  CapabilitySelector{service: String, kind: ServiceKind, profile: String, installed_rules_digest: +List<U32>}

def capability_match_service(ok: Bool, entry: ServiceEntry) -> Maybe<&2, ServiceEntry>:
  match ok:
    case True{}: Some{entry}
    case False{}: None{}

def capability_service_match(+entry: ServiceEntry, name: String, kind: ServiceKind) -> Maybe<&2, ServiceEntry>:
  match entry:
    case ServiceEntry{given, given_kind, _, _, _}:
      capability_match_service(String.eq(given, name) && kind_eq(given_kind, kind), entry)

def capability_match_profile(ok: Bool, entry: ProfileEntry) -> Maybe<&2, ProfileEntry>:
  match ok:
    case True{}: Some{entry}
    case False{}: None{}

def capability_profile_match(+entry: ProfileEntry, id: String) -> Maybe<&2, ProfileEntry>:
  match entry:
    case ProfileEntry{given, _, _, _, _, _}: capability_match_profile(String.eq(given, id), entry)

def capability_find_service(services: +List<ServiceEntry>, +name: String, +kind: ServiceKind, previous: Maybe<&2, ServiceEntry>) -> Maybe<&2, ServiceEntry>:
  match services previous:
    case _ Some{found}: Some{found}
    case Nil{} None{}: None{}
    case Con{+entry, rest} None{}:
      capability_find_service(rest, name, kind, capability_service_match(entry, name, kind))

def capability_find_profile(profiles: +List<ProfileEntry>, +id: String, previous: Maybe<&2, ProfileEntry>) -> Maybe<&2, ProfileEntry>:
  match profiles previous:
    case _ Some{found}: Some{found}
    case Nil{} None{}: None{}
    case Con{+entry, rest} None{}:
      capability_find_profile(rest, id, capability_profile_match(entry, id))

def capability_binding(+entry: ProfileEntry, cap: +List<U32>, peer: +List<U32>, expires: U64.U64, name: String, kind: ServiceKind, rules: ServiceRules, digest: +List<U32>, chain: Chain) -> Result<&2, &2, CapabilityError, CapabilitySelection>:
  match entry:
    case ProfileEntry{id, _, _, req, resp, _}:
      Done{CapabilitySelection{OverlaySessionBinding{cap, id, peer, expires, req, resp}, name, kind, rules, digest, entry, chain}}

def capability_local_profile(entry: ProfileEntry) -> Bool:
  match entry:
    case ProfileEntry{id, _, _, _, _, _}: String.eq(id, "https://bsv.brc.dev/overlays/0193#lookup-live-v1")

def capability_transport_allowed(ok: Bool, entry: ProfileEntry, cap: +List<U32>, peer: +List<U32>, expires: U64.U64, name: String, kind: ServiceKind, rules: ServiceRules, digest: +List<U32>, chain: Chain) -> Result<&2, &2, CapabilityError, CapabilitySelection>:
  match ok:
    case False{}: Fail{CapabilityProfileRequiresHttps{}}
    case True{}: capability_binding(entry, cap, peer, expires, name, kind, rules, digest, chain)

def capability_select_transport(+entry: ProfileEntry, cap: +List<U32>, peer: +List<U32>, expires: U64.U64, name: String, kind: ServiceKind, rules: ServiceRules, digest: +List<U32>, chain: Chain) -> Result<&2, &2, CapabilityError, CapabilitySelection>:
  capability_transport_allowed(capability_local_profile(entry), entry, cap, peer, expires, name, kind, rules, digest, chain)

def capability_http_base(base: String) -> Bool:
  starts_bytes_go([104, 116, 116, 112, 58], base, True{})

def capability_profile_selection(profile: Maybe<&2, ProfileEntry>, rules_installed: Bool, local_http: Bool, capability_digest: +List<U32>, peer: +List<U32>, expires: U64.U64, name: String, kind: ServiceKind, rules: ServiceRules, digest: +List<U32>, chain: Chain) -> Result<&2, &2, CapabilityError, CapabilitySelection>:
  match profile rules_installed local_http:
    case None{} _ _: Fail{CapabilityProfileMissing{}}
    case Some{_} False{} _: Fail{CapabilityRulesNotInstalled{}}
    case Some{+entry} True{} True{}:
      capability_select_transport(entry, capability_digest, peer, expires, name, kind, rules, digest, chain)
    case Some{+entry} True{} False{}:
      capability_binding(entry, capability_digest, peer, expires, name, kind, rules, digest, chain)

def capability_select_service(found: Maybe<&2, ServiceEntry>, selected_profile: String, installed_rules: +List<U32>, local_http: Bool, capability_digest: +List<U32>, peer: +List<U32>, expires: U64.U64, chain: Chain) -> Result<&2, &2, CapabilityError, CapabilitySelection>:
  match found:
    case None{}: Fail{CapabilityProfileMissing{}}
    case Some{ServiceEntry{name, kind, rules, +digest, profiles}}:
      capability_profile_selection(capability_find_profile(profiles, selected_profile, None{}),
        Common.bytes_eq(digest, installed_rules), local_http, capability_digest, peer, expires, name, kind, rules, digest, chain)

def select_capability(verified: VerifiedCapabilities, selection: CapabilitySelector, now: U64.U64) -> Result<&2, &2, CapabilityError, CapabilitySelection>:
  match verified selection:
    case VerifiedCapabilities{Capabilities{_, peer, base, chain, _, +expires, services, _}, digest, _} CapabilitySelector{service, kind, profile, installed_rules}:
      do Result<&2, &2, CapabilityError, CapabilitySelection>:
        _ : Unit <- capability_require(u64_lt(now, expires), CapabilityClockRejected{})
        selected : CapabilitySelection <- capability_select_service(capability_find_service(services, service, kind, None{}),
          profile, installed_rules, capability_http_base(base), digest, peer, expires, chain)
        return selected
