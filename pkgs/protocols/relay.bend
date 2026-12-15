import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../primitives/fe256.bend as Fe256
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/secp256k1_limb.bend as SecpLimb
import ../crypto/inverse256.bend as Inverse
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/der.bend as Der
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/beef_wire.bend as BeefWire
import ./common.bend as Common

# ==============================================================================
# Message relay, mailbox delivery and session upgrades (bsv-plan-cat-relay)
# References: ReferenceRepos/BRCs/peer-to-peer/0033.md (BRC-33 PeerServ Message Relay Interface)
#             ReferenceRepos/BRCs/peer-to-peer/0034.md (BRC-34 PeerServ Host Interconnect Protocol)
#             ReferenceRepos/BRCs/peer-to-peer/0231.md (BRC-231 Binary Encoding for the Message Relay Interface)
#             ReferenceRepos/BRCs/peer-to-peer/0232.md (BRC-232 Unsolicited Transaction Delivery to a BRC-169 Mailbox)
#             ReferenceRepos/BRCs/peer-to-peer/0246.md (BRC-246 Session Upgrade: BRC-33 Messages over WebRTPay)
#
# WHAT THIS MODULE IS
#   * Pure, typed validators for the request/response records of the message
#     relay stack:
#       - BRC-33 JSON API: sendMessage / listMessages / acknowledgeMessage
#         requests and responses. Response status must be exactly "success".
#         messageId on the JSON wire is an integer; the host adapter hands it
#         over as a canonical decimal string, bound to at most 15 digits
#         (< 2^53, a JavaScript-safe integer) with no leading zeros.
#         messageBox: 1..128 UTF-8 bytes (ts-stack MAX_MESSAGE_BOX_BYTES),
#         no control characters. body: nonempty, at most 4 MiB UTF-8 bytes
#         (ts-stack MAX_MESSAGE_BODY_BYTES). ack lists: 1..1000 entries
#         (ts-stack MAX_ACKNOWLEDGMENT_IDS).
#       - BRC-231 binary (DAG-CBOR) profile: the same endpoints; recipient/sender
#         are bstr(33) compressed identity keys (validated as byte lists); body
#         is bstr delivered as submitted (opaque bytes, ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤4 MiB); messageId is a
#         tstr (ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤256 UTF-8 bytes, ts-stack MAX_MESSAGE_ID_BYTES) on list entries
#         and on ack lists; sendMessage carries NO messageId in the binary
#         profile. Content-Type negotiation is a transport concern.
#   * BRC-34 PHIP: advertisement token discriminant ("PHIP"), operator and
#     recipient identity keys (66 lowercase hex, compressed), the FQDN domain
#     rules (lowercase, RFC 1123 labels, total ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤253 bytes, ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¥2 labels), the
#     optional box-regex field (opaque, ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤512 UTF-8 bytes work bound; "ALL" when
#     absent), and the recipient-signature message template
#     `<host key> <host domain> <box regex | ALL>` (pure construction only;
#     signing/verification are ports). The routing endpoints /authorizeRouting
#     ({message, signature}) and /propagateMessage ({originalSender,
#     keyLinkage, signedMessage, senderSignature}) are record-checked: key
#     shapes, bounds, and the message-template consistency for authorizeRouting.
#   * BRC-232: the MIME envelope framing boundary of the delivery payload ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â
#     CRLF line endings, exactly one CRLF CRLF terminating the header block,
#     header names [A-Za-z0-9-] (folding rejected), exactly one Content-Type
#     with the exact value (case-insensitive) application/vnd.metanet.transaction+cbor
#     and NO parameters, exactly one Content-Transfer-Encoding: binary
#     (case-insensitive), headers ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤ 8 KiB, the complete decrypted entity ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤ 32 MiB.
#     Multipart and unsupported transfer encodings are rejected. The DAG-CBOR
#     body is NOT parsed (host adapter duty).
#   * BRC-246: signalling-plane and session-message boundary ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â the `messages`
#     purpose discriminant; the device identifier (1..128 chars from
#     [A-Za-z0-9._-]); the `msg` / `ack` session frames (id 1..64 printable
#     ASCII; msg body ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â°Ãƒâ€šÃ‚Â¤ 256 KiB (protocol bound); ack carries no body); the
#     simultaneous-dial tiebreak (compare "identityKey\ndevice" bytewise;
#     the lexicographically lower endpoint keeps its dial).
#
# WHAT THIS MODULE IS NOT
#   * No CBOR codec, no JSON parser, no signature creation/verification, no
#     key derivation, no network, no storage, no sockets, no connection state.
#     Delivery, connection state and sessions are explicit ports with typed
#     Unavailable results.
#   * No capability/admission checks on relays (message-box reachability,
#     fees, retention, blacklists). No PHIP overlay admission (BRC-48 token
#     bytes are a separate boundary). No revocation/admission attestation
#     interpretation (BRC-232 delivery semantics). No BRC-175/256 swap
#     semantics (those are the offline-swaps boundary).
#   * Parsing any of these records never proves delivery, admission,
#     authentication or intent.
#   * No encoding is invented: the host adapter hands over typed strings and
#     byte lists. The fixtures exercise the actual validator entrypoints with
#     cited field values only.
# ==============================================================================

# A closed failure family for the relay boundary.
type RelayError is Data:
  BadStatus{}              # response status != "success"
  BadRecipient{}           # recipient/sender not a 33-byte compressed key
  BadMessageBox{}          # messageBox empty, over 128 bytes or has control characters
  BadBody{}                # body empty or malformed
  BadMessageId{}           # messageId malformed (bad integer shape / bad tstr / absent)
  BadMessageCount{}        # messageIds list empty or over 1000 entries (work bound)
  BadPhip{}                # PHIP token discriminant wrong
  BadPhipKey{}             # PHIP operator/recipient identity key malformed
  BadDomain{}              # not a lowercase FQDN (RFC 1123 labels)
  BadRouting{}             # routing endpoint record malformed
  BadSignature{}           # signature absent, undecodable, empty or malformed
  BadMime{}                # BRC-232 MIME framing violation
  BadDevice{}              # device id not [A-Za-z0-9._-]{1,128}
  BadSessionMessage{}      # t not in {msg, ack} / id 1..64 / shape violations
  BadSignalling{}          # BRC-246 purpose is not "messages"
  ResourceLimitExceeded{}  # a caller work bound refused the input; NOT a protocol opinion

def relay_error_tag(e: RelayError) -> String:
  match e:
    case BadStatus{}:
      "rejected:status"
    case BadRecipient{}:
      "rejected:recipient"
    case BadMessageBox{}:
      "rejected:message-box"
    case BadBody{}:
      "rejected:body"
    case BadMessageId{}:
      "rejected:message-id"
    case BadMessageCount{}:
      "rejected:message-count"
    case BadPhip{}:
      "rejected:phip"
    case BadPhipKey{}:
      "rejected:phip-key"
    case BadDomain{}:
      "rejected:domain"
    case BadRouting{}:
      "rejected:routing"
    case BadSignature{}:
      "rejected:signature"
    case BadMime{}:
      "rejected:mime"
    case BadDevice{}:
      "rejected:device"
    case BadSessionMessage{}:
      "rejected:session-message"
    case BadSignalling{}:
      "rejected:signalling"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"

def reject(e: RelayError) -> String:
  relay_error_tag(e)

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

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def nat_eq.go(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          True{}
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_eq.go(p, q)

def nat_eq(a: Nat, b: Nat) -> Bool:
  nat_eq.go(a, b)

def nat_le.go(a: Nat, +b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_le.go(p, q, acc)

def nat_le(a: Nat, b: Nat) -> Bool:
  nat_le.go(a, b, True{})

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> +xa:
      match b:
        case Nil{}:
          False{}
        case +y <> +xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def lower_hex_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = or_bool(code_in(c, 48, 57), code_in(c, 97, 102))
      lower_hex_ok.go(rest, andb(ok, pok))

def lower_hex_ok(+s: String) -> Bool:
  lower_hex_ok.go(s, True{})

def hex_decode(s: Maybe<&1, List<&1, U32>>) -> Maybe<&2, +List<U32>>:
  match s:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def str_at_least(n: Nat, +s: String) -> Bool:
  nat_le(n, string_len_bytes(s))

def str_at_most(n: Nat, +s: String) -> Bool:
  nat_le(string_len_bytes(s), n)

# --------------------------------------------------------------------------
# Generic length probe (counts bytes, caps at budget+1, tracks overflow)
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Byte/string length probes (U32 domain; over == input strictly longer than limit)
# --------------------------------------------------------------------------

type ProbeCount is Data:
  ProbeCount{count: U32, over: Bool}

type Step is Data:
  Step{remaining: U32, count: U32, over: Bool}

def u32_count.go(+xs: +List<U32>, st: Step) -> ProbeCount:
  # over == (input strictly longer than limit); count saturates at limit
  match xs:
    case Nil{}:
      match st:
        case Step{remaining, count, over}:
          ProbeCount{count, over}
    case +h <> +t:
      match st:
        case Step{remaining, count, over}:
          match remaining:
            case 0:
              u32_count.go(t, Step{0, count, True{}})
            case _:
              u32_count.go(t, Step{U32.sub(remaining, 1), U32.add(count, 1), over})

def str_count.go(+s: String, st: Step) -> ProbeCount:
  match s:
    case SNil{}:
      match st:
        case Step{remaining, count, over}:
          ProbeCount{count, over}
    case SCon{_, rest}:
      match st:
        case Step{remaining, count, over}:
          match remaining:
            case 0:
              str_count.go(rest, Step{0, count, True{}})
            case _:
              str_count.go(rest, Step{U32.sub(remaining, 1), U32.add(count, 1), over})

def probe_over(c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      notb(over)

def probe_at_least_u32(min: U32, c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, _}:
      U32.is_le(min, count)

def probe_eq_u32(want: U32, c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      andb(notb(over), U32.is_eq(count, want))

def str_len_check_le(limit: U32, +s: String) -> Bool:
  probe_over(str_count.go(s, Step{limit, 0, False{}}))

# --------------------------------------------------------------------------
# Identity keys (66 lowercase hex / bstr(33)) ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â relay boundary
# --------------------------------------------------------------------------

type KeyProbe is Data:
  KeyProbe{len: Nat, parity_ok: Bool}

def key_probe.go(+xs: +List<U32>, +acc: Nat, +parity_ok: Bool, +first: Bool) -> KeyProbe:
  match xs:
    case Nil{}:
      KeyProbe{acc, parity_ok}
    case +h <> +t:
      match first:
        case True{}:
          +pk = or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))
          key_probe.go(t, (acc + 1n : Nat), pk, False{})
        case False{}:
          key_probe.go(t, (acc + 1n : Nat), parity_ok, False{})

def compressed_key_probe(p: KeyProbe) -> Bool:
  match p:
    case KeyProbe{+len, parity_ok}:
      andb(nat_eq(len, 33n), parity_ok)

def compressed_key_bytes_ok(+bs: +List<U32>) -> Bool:
  compressed_key_probe(key_probe.go(bs, 0n, False{}, True{}))

def compressed_key_maybe_ok(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      compressed_key_bytes_ok(bs)
    case None{}:
      False{}

def relay_hex_key_ok(+s: String) -> Bool:
  andb(str_at_least(66n, s), andb(str_at_most(66n, s), andb(lower_hex_ok(s), compressed_key_maybe_ok(hex_decode(Bytes.from_hex(s))))))

# --------------------------------------------------------------------------
# Decimal integer string (canonical, JS-safe): 1..15 digits, no leading zeros
# --------------------------------------------------------------------------

type DigProbe is Data:
  DigProbe{bad: Bool, count: Nat, first_zero: Bool, first: Bool}

def count_up(n: Nat) -> Nat:
  match n:
    case 0n:
      1n
    case _:
      (n + 1n : Nat)

def dig_probe.go(+s: String, +bad: Bool, +count: Nat, +first_zero: Bool, +first: Bool) -> DigProbe:
  match s:
    case SNil{}:
      DigProbe{bad, count, first_zero, first}
    case SCon{Chr{c}, rest}:
      +pok = code_in(c, 48, 57)
      +iz = U32.is_eq(c, 48)
      +nz = or_bool(andb(first, iz), andb(notb(first), first_zero))
      dig_probe.go(rest, or_bool(bad, notb(pok)), count_up(count), nz, False{})

def count_ok(+n: Nat, bound: Nat, ok: Bool) -> Bool:
  # n <= bound (here: count <= 15), walked with a shadow bound; n and bound both shrink together
  match n:
    case 0n:
      ok
    case 1n+p:
      match bound:
        case 0n:
          False{}
        case 1n+q:
          count_ok(p, q, ok)

def zero_count(+n: Nat) -> Bool:
  nat_le(n, 1n)

def some_count(+n: Nat) -> Bool:
  # 1..15 digits
  match n:
    case 0n:
      False{}
    case 1n+p:
      count_ok(p, 14n, True{})

def dig_final.check(bad: Bool, count: Nat, first_zero: Bool) -> Bool:
  match bad:
    case True{}:
      False{}
    case False{}:
      match first_zero:
        case True{}:
          zero_count(count)
        case False{}:
          some_count(count)

def dig_probe.final(p: DigProbe) -> Bool:
  match p:
    case DigProbe{bad, count, first_zero, _}:
      dig_final.check(bad, count, first_zero)

def decimal_int_ok(+s: String) -> Bool:
  dig_probe.final(dig_probe.go(s, False{}, 0n, False{}, True{}))

# --------------------------------------------------------------------------
# messageBox: 1..128 UTF-8 bytes, no control characters
# --------------------------------------------------------------------------

def no_control_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = andb(notb(code_in(c, 0, 31)), notb(U32.is_eq(c, 127)))
      no_control_ok.go(rest, andb(ok, pok))

def no_control_ok(+s: String) -> Bool:
  no_control_ok.go(s, True{})

def message_box_ok(+s: String) -> Bool:
  andb(str_at_least(1n, s), andb(str_len_check_le(128, s), no_control_ok(s)))

# --------------------------------------------------------------------------
# body
# --------------------------------------------------------------------------

def body_str_ok(+s: String) -> Bool:
  # nonempty, at most 4 MiB UTF-8 bytes (ts-stack MAX_MESSAGE_BODY_BYTES)
  andb(str_at_least(1n, s), str_len_check_le(4194304, s))

def body_bytes_check(over: Bool, count: U32) -> Bool:
  match over:
    case True{}:
      False{}
    case False{}:
      U32.is_le(1, count)

def body_bytes_probe(c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      body_bytes_check(over, count)

def body_bytes_ok(+bs: +List<U32>) -> Bool:
  body_bytes_probe(u32_count.go(bs, Step{4194304, 0, False{}}))

# --------------------------------------------------------------------------
# messageId (tstr, binary profile): 1..256 UTF-8 bytes
# --------------------------------------------------------------------------

def message_id_tstr_ok(+s: String) -> Bool:
  andb(str_at_least(1n, s), str_len_check_le(256, s))

# --------------------------------------------------------------------------
# status (JSON response envelope): exactly "success"
# --------------------------------------------------------------------------

def relay_status_ok(+s: String) -> Bool:
  String.eq(s, "success")

# --------------------------------------------------------------------------
# ack lists
# --------------------------------------------------------------------------

type AckProbe is Data:
  AckProbe{count: Nat, over: Bool, ok_all: Bool}

def ack_probe_dec.go(+xs: +List<String>, budget: Nat, count: Nat, over: Bool, ok_all: Bool) -> AckProbe:
  match xs:
    case Nil{}:
      AckProbe{count, over, ok_all}
    case +h <> +t:
      match budget:
        case 0n:
          ack_probe_dec.go(t, 0n, (count + 1n : Nat), True{}, andb(ok_all, decimal_int_ok(h)))
        case 1n+p:
          ack_probe_dec.go(t, p, (count + 1n : Nat), over, andb(ok_all, decimal_int_ok(h)))

def ack_probe_tstr.go(+xs: +List<String>, budget: Nat, count: Nat, over: Bool, ok_all: Bool) -> AckProbe:
  match xs:
    case Nil{}:
      AckProbe{count, over, ok_all}
    case +h <> +t:
      match budget:
        case 0n:
          ack_probe_tstr.go(t, 0n, (count + 1n : Nat), True{}, andb(ok_all, message_id_tstr_ok(h)))
        case 1n+p:
          ack_probe_tstr.go(t, p, (count + 1n : Nat), over, andb(ok_all, message_id_tstr_ok(h)))

def ack_count_pick(over: Bool, ok_all: Bool, count: Nat) -> Bool:
  match over:
    case True{}:
      False{}
    case False{}:
      andb(ok_all, nat_le(1n, count))

def ack_count_ok(p: AckProbe) -> Bool:
  match p:
    case AckProbe{+count, over, ok_all}:
      ack_count_pick(over, ok_all, count)

def brc33_ack_ok(+ids: +List<String>) -> Bool:
  ack_count_ok(ack_probe_dec.go(ids, 1000n, 0n, False{}, True{}))

def brc231_ack_ok(+ids: +List<String>) -> Bool:
  ack_count_ok(ack_probe_tstr.go(ids, 1000n, 0n, False{}, True{}))

# --------------------------------------------------------------------------
# Domain (lowercase FQDN: RFC 1123 labels, total <= 253 bytes, >= 2 labels)
# --------------------------------------------------------------------------

def nat_gt(a: Nat, b: Nat) -> Bool:
  notb(nat_le(a, b))

def domain_char_ok(+c: U32) -> Bool:
  or_bool(or_bool(code_in(c, 97, 122), code_in(c, 48, 57)), U32.is_eq(c, 45))

type DomainProbe is Data:
  DomainProbe{bad: Bool, dot: Bool, total: Nat}

def domain_label_bad(label_start: Bool, prev_dash: Bool, label: Nat) -> Bool:
  # empty label, label ending in '-', or label longer than 63 bytes
  or_bool(label_start, or_bool(prev_dash, nat_gt(label, 63n)))

def domain_probe.finish(bad: Bool, dot: Bool, label: Nat, total: Nat, prev_dash: Bool, label_start: Bool) -> DomainProbe:
  DomainProbe{or_bool(bad, domain_label_bad(label_start, prev_dash, label)), dot, total}

def domain_probe.go(+s: String, +bad: Bool, +dot: Bool, label: Nat, total: Nat, prev_dash: Bool, label_start: Bool) -> DomainProbe:
  match s:
    case SNil{}:
      match total:
        case 0n:
          DomainProbe{True{}, dot, total}
        case _:
          domain_probe.finish(bad, dot, label, total, prev_dash, label_start)
    case SCon{Chr{c}, rest}:
      match c:
        case 46:
          +bad2 = or_bool(bad, domain_label_bad(label_start, prev_dash, label))
          domain_probe.go(rest, bad2, True{}, 0n, (total + 1n : Nat), False{}, True{})
        case _:
          +ok = domain_char_ok(c)
          +start_dash = andb(label_start, U32.is_eq(c, 45))
          +bad2 = or_bool(bad, or_bool(notb(ok), start_dash))
          domain_probe.go(rest, bad2, dot, (label + 1n : Nat), (total + 1n : Nat), U32.is_eq(c, 45), False{})

def domain_probe.final_check(bad: Bool, dot: Bool, total: Nat) -> Bool:
  match bad:
    case True{}:
      False{}
    case False{}:
      andb(dot, nat_le(total, 253n))

def domain_probe.ok(p: DomainProbe) -> Bool:
  match p:
    case DomainProbe{bad, dot, total}:
      domain_probe.final_check(bad, dot, total)

def domain_ok(+s: String) -> Bool:
  domain_probe.ok(domain_probe.go(s, False{}, False{}, 0n, 0n, False{}, True{}))

# --------------------------------------------------------------------------
# signature template + PHIP message parsing helpers
# --------------------------------------------------------------------------

def find_space.go(+s: String, +pos: Nat) -> Nat:
  # index of the first ASCII space (0x20), or the string length when absent
  match s:
    case SNil{}:
      pos
    case SCon{Chr{32}, _}:
      pos
    case SCon{Chr{_}, rest}:
      find_space.go(rest, (pos + 1n : Nat))

def find_space(+s: String) -> Nat:
  find_space.go(s, 0n)

def str_take(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      SNil{}
    case 1n+p:
      match s:
        case SCon{c, rest}:
          SCon{c, str_take(p, rest)}
        case SNil{}:
          SNil{}

def str_drop(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      s
    case 1n+p:
      match s:
        case SCon{_, rest}:
          str_drop(p, rest)
        case SNil{}:
          SNil{}

def printable_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = code_in(c, 33, 126)
      printable_ok.go(rest, andb(ok, pok))

def printable_ok(+s: String) -> Bool:
  printable_ok.go(s, True{})

# --------------------------------------------------------------------------
# Signature presence/width probe (lowercase hex, 1..1024 decoded bytes)
# --------------------------------------------------------------------------

def sig_state.zero(zero: Bool) -> U32:
  match zero:
    case True{}:
      2
    case False{}:
      1

def sig_state.count(over: Bool, count: U32) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      sig_state.zero(U32.is_eq(count, 0))

def signature_probe_count(c: ProbeCount) -> U32:
  match c:
    case ProbeCount{+count, over}:
      sig_state.count(over, count)

def sig_after_decode(m: Maybe<&2, +List<U32>>) -> U32:
  match m:
    case Some{bs}:
      signature_probe_count(u32_count.go(bs, Step{1024, 0, False{}}))
    case None{}:
      2

def sig_state.check(lower_ok: Bool, +s: String) -> U32:
  match lower_ok:
    case True{}:
      sig_after_decode(hex_decode(Bytes.from_hex(s)))
    case False{}:
      2

def signature_hex_state(+s: String) -> U32:
  # 0 = missing (empty), 1 = ok, 2 = malformed, 3 = over the work bound
  match s:
    case SNil{}:
      0
    case SCon{_, _}:
      sig_state.check(lower_hex_ok(s), s)

# --------------------------------------------------------------------------
# Hex-bytes probe (for opaque byte string fields)
# --------------------------------------------------------------------------

def bytes_state.zero(at_least: Bool) -> U32:
  match at_least:
    case True{}:
      1
    case False{}:
      2

def opaque_bytes.zero(over: Bool, at_least: Bool) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      bytes_state.zero(at_least)

def opaque_bytes.check(c: ProbeCount, min: U32) -> U32:
  match c:
    case ProbeCount{+count, over}:
      opaque_bytes.zero(over, U32.is_le(min, count))

def opaque_bytes.go(+m: Maybe<&2, +List<U32>>, min: U32, max: U32) -> U32:
  match m:
    case Some{bs}:
      opaque_bytes.check(u32_count.go(bs, Step{max, 0, False{}}), min)
    case None{}:
      2

def opaque_bytes_state(+s: String, min: U32, max: U32) -> U32:
  opaque_bytes.go(hex_decode(Bytes.from_hex(s)), min, max)
# --------------------------------------------------------------------------
# PHIP advertisement (BRC-34 ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§PHIP Token Protocol) and routing endpoints
# --------------------------------------------------------------------------

type AuthorizeParts is Data:
  AuthorizeParts{first: String, rest: String}

def phip_message.regex(is_empty: Bool, +host_key: String, +domain: String, +box_regex: String) -> String:
  match is_empty:
    case True{}:
      host_key ++ " " ++ domain ++ " ALL"
    case False{}:
      host_key ++ " " ++ domain ++ " " ++ box_regex

def phip_signature_message(+host_key: String, +domain: String, +box_regex: String) -> String:
  # BRC-34 ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§Recipient Signature: `<host key> <host domain> <box regex | ALL>`
  phip_message.regex(String.eq(box_regex, ""), host_key, domain, box_regex)

def phip_token.regex_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(ResourceLimitExceeded{})
def phip_token.regex(+box_regex: String) -> String:
  # the box regex is opaque to this boundary; bound it as a work limit only
  phip_token.regex_pick(str_len_check_le(512, box_regex))
def phip_token.recipient_pick(ok: Bool, +box_regex: String) -> String:
  match ok:
    case False{}:
      reject(BadPhipKey{})
    case True{}:
      phip_token.regex(box_regex)
def phip_token.recipient(+recipient_key: String, +box_regex: String) -> String:
  phip_token.recipient_pick(relay_hex_key_ok(recipient_key), box_regex)
def phip_token.domain_pick(ok: Bool, +recipient_key: String, +box_regex: String) -> String:
  match ok:
    case False{}:
      reject(BadDomain{})
    case True{}:
      phip_token.recipient(recipient_key, box_regex)
def phip_token.domain(+domain: String, +recipient_key: String, +box_regex: String) -> String:
  phip_token.domain_pick(domain_ok(domain), recipient_key, box_regex)
def phip_token.operator_pick(ok: Bool, +domain: String, +recipient_key: String, +box_regex: String) -> String:
  match ok:
    case False{}:
      reject(BadPhipKey{})
    case True{}:
      phip_token.domain(domain, recipient_key, box_regex)
def phip_token.operator(+operator_key: String, +domain: String, +recipient_key: String, +box_regex: String) -> String:
  phip_token.operator_pick(relay_hex_key_ok(operator_key), domain, recipient_key, box_regex)
def phip_token.gate(ok: Bool, +operator_key: String, +domain: String, +recipient_key: String, +box_regex: String) -> String:
  match ok:
    case False{}:
      reject(BadPhip{})
    case True{}:
      phip_token.operator(operator_key, domain, recipient_key, box_regex)
def phip_token_decision(+discriminant: String, +operator_key: String, +domain: String, +recipient_key: String, +box_regex: String) -> String:
  phip_token.gate(String.eq(discriminant, "PHIP"), operator_key, domain, recipient_key, box_regex)

def phip_authorize.split1(+message: String) -> AuthorizeParts:
  AuthorizeParts{str_take(find_space(message), message), str_drop((find_space(message) + 1n : Nat), message)}

def phip_authorize.split2(+rem: String) -> AuthorizeParts:
  AuthorizeParts{str_take(find_space(rem), rem), str_drop((find_space(rem) + 1n : Nat), rem)}

def phip_authorize.sig_pick(sg: U32) -> String:
  match sg:
    case 0:
      reject(BadSignature{})
    case 1:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadSignature{})
def phip_authorize.sig(+signature_hex: String) -> String:
  phip_authorize.sig_pick(signature_hex_state(signature_hex))
def phip_authorize.regex_pick(ok: Bool, +signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRouting{})
    case True{}:
      phip_authorize.sig(signature_hex)
def phip_authorize.regex(+regex: String, +signature_hex: String) -> String:
  phip_authorize.regex_pick(andb(str_at_least(1n, regex), str_len_check_le(512, regex)), signature_hex)
def phip_authorize.check_dom_pick(ok: Bool, +regex: String, +signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRouting{})
    case True{}:
      phip_authorize.regex(regex, signature_hex)
def phip_authorize.check_dom(+domain: String, +regex: String, +signature_hex: String) -> String:
  phip_authorize.check_dom_pick(domain_ok(domain), regex, signature_hex)
def phip_authorize.dom_p2(+p: AuthorizeParts, +signature_hex: String) -> String:
  match p:
    case AuthorizeParts{+first, +rest}:
      phip_authorize.check_dom(first, rest, signature_hex)
def phip_authorize.dom(+rem1: String, +signature_hex: String) -> String:
  phip_authorize.dom_p2(phip_authorize.split2(rem1), signature_hex)
def phip_authorize.check_key_pick(ok: Bool, +rem1: String, +signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRouting{})
    case True{}:
      phip_authorize.dom(rem1, signature_hex)
def phip_authorize.check_key(+key: String, +rem1: String, +signature_hex: String) -> String:
  phip_authorize.check_key_pick(relay_hex_key_ok(key), rem1, signature_hex)
def phip_authorize.check_p1(+p: AuthorizeParts, +signature_hex: String) -> String:
  match p:
    case AuthorizeParts{+first, +rest}:
      phip_authorize.check_key(first, rest, signature_hex)
def phip_authorize.check(+message: String, +signature_hex: String) -> String:
  phip_authorize.check_p1(phip_authorize.split1(message), signature_hex)
def phip_authorize.gate(ok: Bool, +message: String, +signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRouting{})
    case True{}:
      phip_authorize.check(message, signature_hex)
def phip_authorize_decision(+message: String, +signature_hex: String) -> String:
  # /authorizeRouting { message, signature }; message must match the BRC-34 template:
  # `<host key> <host domain> <box regex | ALL>`
  phip_authorize.gate(andb(str_at_least(3n, message), str_len_check_le(2048, message)), message, signature_hex)

def phip_propagate.sig_pick(sg: U32) -> String:
  match sg:
    case 0:
      reject(BadSignature{})
    case 1:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadSignature{})
def phip_propagate.sig(+sender_signature_hex: String) -> String:
  phip_propagate.sig_pick(signature_hex_state(sender_signature_hex))
def phip_propagate.message_pick(st: U32, +sender_signature_hex: String) -> String:
  match st:
    case 1:
      phip_propagate.sig(sender_signature_hex)
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadRouting{})
def phip_propagate.message(+signed_message_hex: String, +sender_signature_hex: String) -> String:
  phip_propagate.message_pick(opaque_bytes_state(signed_message_hex, 1, 16777216), sender_signature_hex)
def phip_propagate.linkage_pick(st: U32, +signed_message_hex: String, +sender_signature_hex: String) -> String:
  match st:
    case 1:
      phip_propagate.message(signed_message_hex, sender_signature_hex)
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadRouting{})
def phip_propagate.linkage(+key_linkage_hex: String, +signed_message_hex: String, +sender_signature_hex: String) -> String:
  phip_propagate.linkage_pick(opaque_bytes_state(key_linkage_hex, 1, 1024), signed_message_hex, sender_signature_hex)
def phip_propagate.sender(ok: Bool, +key_linkage_hex: String, +signed_message_hex: String, +sender_signature_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRouting{})
    case True{}:
      phip_propagate.linkage(key_linkage_hex, signed_message_hex, sender_signature_hex)
def phip_propagate_decision(+original_sender_hex: String, +key_linkage_hex: String, +signed_message_hex: String, +sender_signature_hex: String) -> String:
  # /propagateMessage { originalSender, keyLinkage, signedMessage, senderSignature }
  phip_propagate.sender(relay_hex_key_ok(original_sender_hex), key_linkage_hex, signed_message_hex, sender_signature_hex)

# --------------------------------------------------------------------------
# BRC-232: MIME envelope framing boundary of the delivery payload
# Names and values are matched case-insensitively (folded to lowercase) per the
# BRC-232 framing rules ("Header field names and media type are
# case-insensitive"). The comparison is against the pinned lowercase constants.
# --------------------------------------------------------------------------

type MimePhase is Data:
  MimeName{}
  MimeValue{}
  MimeAfterCR{}

# Reversed constants (bytes_eq compares cons-prepended reversed byte lists).
def ct_rev() -> +List<U32>:
  [101, 112, 121, 116, 45, 116, 110, 101, 116, 110, 111, 99]

def cte_rev() -> +List<U32>:
  [103, 110, 105, 100, 111, 99, 110, 101, 45, 114, 101, 102, 115, 110, 97, 114, 116, 45, 116, 110, 101, 116, 110, 111, 99]

def ct_value_rev() -> +List<U32>:
  [114, 111, 98, 99, 43, 110, 111, 105, 116, 99, 97, 115, 110, 97, 114, 116, 46, 116, 101, 110, 97, 116, 101, 109, 46, 100, 110, 118, 47, 110, 111, 105, 116, 97, 99, 105, 108, 112, 112, 97]

def bin_rev() -> +List<U32>:
  [121, 114, 97, 110, 105, 98]

type MimeLine is Data:
  MimeLine{name: +List<U32>, value: +List<U32>, value_started: Bool, semi_seen: Bool, name_bad: Bool}

type MimeProbe is Data:
  MimeProbe{bad: Bool, ct: Nat, cte: Nat, seen_ct: Bool, seen_cte: Bool, hlen: Nat, total: U32, entity: Bool, phase: MimePhase, pending_entity: Bool, total_over: Bool}

def mime_name_char_ok(+c: U32) -> Bool:
  or_bool(or_bool(code_in(c, 65, 90), code_in(c, 97, 122)), or_bool(code_in(c, 48, 57), U32.is_eq(c, 45)))

def fold_char.upper(upper: Bool, +c: U32) -> U32:
  match upper:
    case True{}:
      U32.add(c, 32)
    case False{}:
      c

def fold_char(+c: U32) -> U32:
  # ASCII case-insensitive fold (A-Z -> a-z); header names and the media type
  # are case-insensitive per the BRC-232 framing rules.
  fold_char.upper(U32.is_lt(U32.sub(c, 65), 26), c)

# ---- line-end handlers: build the next probe; each is terminal and returns
# ---- a MimeProbe that the caller passes back into `mime_probe.go`.

def mime_probe.value_ct(+bad: Bool, ct2: Nat, cte: Nat, seen_ct: Bool, seen_cte: Bool, hlen: Nat, total: U32, total_over: Bool, +value: +List<U32>, semi_seen: Bool, name_bad: Bool) -> MimeProbe:
  +val_ok = bytes_eq(value, ct_value_rev())
  +bad2 = or_bool(bad, or_bool(name_bad, or_bool(or_bool(seen_ct, semi_seen), notb(val_ok))))
  MimeProbe{bad2, ct2, cte, True{}, seen_cte, (hlen + 1n : Nat), total, False{}, MimeAfterCR{}, False{}, total_over}

def mime_probe.value_cte(+bad: Bool, ct: Nat, cte2: Nat, seen_ct: Bool, seen_cte: Bool, hlen: Nat, total: U32, total_over: Bool, +value: +List<U32>, name_bad: Bool) -> MimeProbe:
  +val_ok = bytes_eq(value, bin_rev())
  +bad2 = or_bool(bad, or_bool(name_bad, or_bool(seen_cte, notb(val_ok))))
  MimeProbe{bad2, ct, cte2, seen_ct, True{}, (hlen + 1n : Nat), total, False{}, MimeAfterCR{}, False{}, total_over}

def mime_probe.value_advisory(+bad: Bool, ct: Nat, cte: Nat, seen_ct: Bool, seen_cte: Bool, hlen: Nat, total: U32, total_over: Bool, +value: +List<U32>, name_bad: Bool) -> MimeProbe:
  MimeProbe{or_bool(bad, name_bad), ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeAfterCR{}, False{}, total_over}

def mime_probe.value_branch(+bad: Bool, ct: Nat, cte: Nat, seen_ct: Bool, seen_cte: Bool, hlen: Nat, total: U32, total_over: Bool, +value: +List<U32>, semi_seen: Bool, name_bad: Bool, is_ct: Bool, is_cte: Bool) -> MimeProbe:
  match is_ct:
    case True{}:
      mime_probe.value_ct(bad, (ct + 1n : Nat), cte, seen_ct, seen_cte, hlen, total, total_over, value, semi_seen, name_bad)
    case False{}:
      match is_cte:
        case True{}:
          mime_probe.value_cte(bad, ct, (cte + 1n : Nat), seen_ct, seen_cte, hlen, total, total_over, value, name_bad)
        case False{}:
          mime_probe.value_advisory(bad, ct, cte, seen_ct, seen_cte, hlen, total, total_over, value, name_bad)

# hlen counts every byte consumed before the entity phase (header block
# as transmitted, including the terminating CRLFCRLF); BRC-232 bounds
# headers to 8 KiB before large allocation.
def finish_bad2(hlen: Nat, ct: Nat, cte: Nat) -> Bool:
  or_bool(notb(nat_le(hlen, 8192n)), or_bool(notb(nat_eq(ct, 1n)), notb(nat_eq(cte, 1n))))

def mime_probe.finish_final(+bad: Bool, ct: Nat, cte: Nat, hlen: Nat, total_ok: Bool) -> MimeProbe:
  MimeProbe{or_bool(bad, finish_bad2(hlen, ct, cte)), 0n, 0n, False{}, False{}, 0n, 0, True{}, MimeName{}, False{}, notb(total_ok)}

def mime_probe.finish_entity(+bad: Bool, ct: Nat, cte: Nat, hlen: Nat, total: U32) -> MimeProbe:
  mime_probe.finish_final(bad, ct, cte, hlen, U32.is_le(total, 33554432))

def mime_probe.finish(+bad: Bool, ct: Nat, cte: Nat, hlen: Nat, total: U32, entity: Bool) -> MimeProbe:
  match entity:
    case True{}:
      mime_probe.finish_entity(bad, ct, cte, hlen, total)
    case False{}:
      MimeProbe{True{}, 0n, 0n, False{}, False{}, 0n, 0, False{}, MimeName{}, False{}, False{}}

def u32_sat_next(count: U32) -> U32:
  # entity byte counter, saturated at 33 MiB (the BRC-232 entity bound is 32 MiB)
  match count:
    case 33554433:
      count
    case _:
      U32.add(count, 1)

def mime_probe.go(+bs: +List<U32>, +p: MimeProbe, +l: MimeLine) -> MimeProbe:
  match bs:
    case Nil{}:
      match p:
        case MimeProbe{+bad, ct, cte, _, _, hlen, total, entity, _, _, _}:
          mime_probe.finish(bad, ct, cte, hlen, total, entity)
    case +h <> +t:
      match h:
        case 13:
          match p:
            case MimeProbe{+bad, ct, cte, seen_ct, seen_cte, hlen, total, entity, phase, pending_entity, total_over}:
              match entity:
                case True{}:
                  mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, hlen, u32_sat_next(total), True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                case False{}:
                  match phase:
                    case MimeName{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          match name:
                            case Nil{}:
                              mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeAfterCR{}, True{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                            case _:
                              mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeAfterCR{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                    case MimeValue{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, mime_probe.value_branch(bad, ct, cte, seen_ct, seen_cte, hlen, total, total_over, value, semi_seen, name_bad, bytes_eq(name, ct_rev()), bytes_eq(name, cte_rev())), MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                    case MimeAfterCR{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
        case 58:
          match p:
            case MimeProbe{+bad, ct, cte, seen_ct, seen_cte, hlen, total, entity, phase, pending_entity, total_over}:
              match entity:
                case True{}:
                  mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, hlen, u32_sat_next(total), True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                case False{}:
                  match phase:
                    case MimeName{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          match name:
                            case Nil{}:
                              mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                            case _:
                              mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, Nil{}, False{}, False{}, name_bad})
                    case MimeValue{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, Con{fold_char(h), value}, True{}, semi_seen, name_bad})
                    case MimeAfterCR{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
        case 10:
          match p:
            case MimeProbe{+bad, ct, cte, seen_ct, seen_cte, hlen, total, entity, phase, pending_entity, total_over}:
              match entity:
                case True{}:
                  mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, hlen, u32_sat_next(total), True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                case False{}:
                  match phase:
                    case MimeName{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Con{fold_char(h), name}, value, value_started, semi_seen, or_bool(name_bad, True{})})
                    case MimeValue{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, Con{fold_char(h), value}, True{}, semi_seen, name_bad})
                    case MimeAfterCR{}:
                      match pending_entity:
                        case True{}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                        case False{}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
        case 32:
          match p:
            case MimeProbe{+bad, ct, cte, seen_ct, seen_cte, hlen, total, entity, phase, pending_entity, total_over}:
              match entity:
                case True{}:
                  mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, hlen, u32_sat_next(total), True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                case False{}:
                  match phase:
                    case MimeName{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                    case MimeValue{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          match value_started:
                            case True{}:
                              mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, Con{fold_char(h), value}, True{}, semi_seen, name_bad})
                            case False{}:
                              mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, value, False{}, semi_seen, name_bad})
                    case MimeAfterCR{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
        case 9:
          match p:
            case MimeProbe{+bad, ct, cte, seen_ct, seen_cte, hlen, total, entity, phase, pending_entity, total_over}:
              match entity:
                case True{}:
                  mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, hlen, u32_sat_next(total), True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                case False{}:
                  match phase:
                    case MimeName{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                    case MimeValue{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          match value_started:
                            case True{}:
                              mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, Con{fold_char(h), value}, True{}, semi_seen, name_bad})
                            case False{}:
                              mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, value, False{}, semi_seen, name_bad})
                    case MimeAfterCR{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
        case +hc:
          match p:
            case MimeProbe{+bad, ct, cte, seen_ct, seen_cte, hlen, total, entity, phase, pending_entity, total_over}:
              match entity:
                case True{}:
                  mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, hlen, u32_sat_next(total), True{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})
                case False{}:
                  match phase:
                    case MimeName{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Con{fold_char(hc), name}, value, value_started, semi_seen, or_bool(name_bad, notb(mime_name_char_ok(hc)))})
                    case MimeValue{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{bad, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeValue{}, False{}, total_over}, MimeLine{name, Con{fold_char(hc), value}, True{}, or_bool(semi_seen, U32.is_eq(hc, 59)), name_bad})
                    case MimeAfterCR{}:
                      match l:
                        case MimeLine{+name, +value, +value_started, +semi_seen, +name_bad}:
                          mime_probe.go(t, MimeProbe{True{}, ct, cte, seen_ct, seen_cte, (hlen + 1n : Nat), total, False{}, MimeName{}, False{}, total_over}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}})

def mime_probe.result2(total_over: Bool, bad: Bool) -> String:
  match total_over:
    case True{}:
      "rejected:resource-limit"
    case False{}:
      match bad:
        case True{}:
          "rejected:mime"
        case False{}:
          "accepted"

def mime_probe.result(p: MimeProbe) -> String:
  match p:
    case MimeProbe{+bad, _, _, _, _, _, _, _, _, _, total_over}:
      mime_probe.result2(total_over, bad)

def brc232_mime_decision(+bytes: +List<U32>) -> String:
  mime_probe.result(mime_probe.go(bytes, MimeProbe{False{}, 0n, 0n, False{}, False{}, 0n, 0, False{}, MimeName{}, False{}, False{}}, MimeLine{Nil{}, Nil{}, False{}, False{}, False{}}))

# --------------------------------------------------------------------------
# BRC-246: signalling purpose, device addressing, session frames, dial tiebreak
# --------------------------------------------------------------------------

def session_id_ok(+s: String) -> Bool:
  andb(str_at_least(1n, s), andb(str_len_check_le(64, s), printable_ok(s)))

def device_char_ok(+c: U32) -> Bool:
  or_bool(or_bool(code_in(c, 48, 57), code_in(c, 65, 90)),
    or_bool(code_in(c, 97, 122), or_bool(U32.is_eq(c, 46), or_bool(U32.is_eq(c, 95), U32.is_eq(c, 45)))))

def device_chars_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = device_char_ok(c)
      device_chars_ok.go(rest, andb(ok, pok))

def device_chars_ok(+s: String) -> Bool:
  device_chars_ok.go(s, True{})

def brc246_device_ok(+s: String) -> Bool:
  # device: 1..128 chars from [A-Za-z0-9._-]
  andb(str_at_least(1n, s), andb(str_len_check_le(128, s), device_chars_ok(s)))

def brc246_purpose_ok(+s: String) -> Bool:
  # the plaintext purpose discriminant for this BRC
  String.eq(s, "messages")

def brc246_purpose_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadSignalling{})

def brc246_purpose_decision(+s: String) -> String:
  brc246_purpose_pick(brc246_purpose_ok(s))

def brc246_device_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadDevice{})

def brc246_device_decision(+s: String) -> String:
  brc246_device_pick(brc246_device_ok(s))

def str_lt.pick_cmp(c: Cmp, tail: Bool) -> Bool:
  match c:
    case LT{}:
      True{}
    case EQ{}:
      tail
    case GT{}:
      False{}

def str_lt.go(+a: String, +b: String) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          False{}
        case _:
          True{}
    case SCon{Chr{x}, xa}:
      match b:
        case SNil{}:
          False{}
        case SCon{Chr{y}, xb}:
          str_lt.pick_cmp(U64.cmp_u64(U64.U64{0, x}, U64.U64{0, y}), str_lt.go(xa, xb))

def str_lt(+a: String, +b: String) -> Bool:
  str_lt.go(a, b)

def brc246.dial(ids_eq: Bool, +a_id: String, +a_dev: String, +b_id: String, +b_dev: String) -> Bool:
  match ids_eq:
    case True{}:
      str_lt(a_dev, b_dev)
    case False{}:
      str_lt(a_id, b_id)

def brc246_dial_before(+a_id: String, +a_dev: String, +b_id: String, +b_dev: String) -> Bool:
  # simultaneous-dial tiebreak: the endpoint whose "identityKey\ndevice" sorts
  # lower keeps its dial (BRC-246 Ã‚Â§4). '\n' (0x0A) is below every identifier
  # character, so comparing id-then-device is equivalent to comparing the
  # concatenated string.
  brc246.dial(String.eq(a_id, b_id), a_id, a_dev, b_id, b_dev)

def body_bytes_state5(at_least: Bool) -> U32:
  match at_least:
    case True{}:
      0
    case False{}:
      2
def body_bytes_state4(over: Bool, count: U32) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      body_bytes_state5(U32.is_le(1, count))
def body_bytes_state3(c: ProbeCount) -> U32:
  match c:
    case ProbeCount{+count, over}:
      body_bytes_state4(over, count)
def body_bytes_state2(+m: Maybe<&2, +List<U32>>) -> U32:
  match m:
    case Some{bs}:
      body_bytes_state3(u32_count.go(bs, Step{4194304, 0, False{}}))
    case None{}:
      2
def brc231_ack_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessageCount{})

# --------------------------------------------------------------------------
# BRC-231 binary (DAG-CBOR) profile decisions
# --------------------------------------------------------------------------
def brc231_entry.body_pick(st: U32) -> String:
  match st:
    case 0:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadBody{})
def brc231_entry.body(+body_hex: String) -> String:
  brc231_entry.body_pick(body_bytes_state2(hex_decode(Bytes.from_hex(body_hex))))
def brc231_entry.sender_pick(ok: Bool, +body_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRecipient{})
    case True{}:
      brc231_entry.body(body_hex)
def brc231_entry.sender(+sender_hex: String, +body_hex: String) -> String:
  brc231_entry.sender_pick(compressed_key_maybe_ok(hex_decode(Bytes.from_hex(sender_hex))), body_hex)
def brc231_entry.id(ok: Bool, +sender_hex: String, +body_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadMessageId{})
    case True{}:
      brc231_entry.sender(sender_hex, body_hex)
def brc231_list_entry_decision(+message_id: String, +sender_hex: String, +body_hex: String) -> String:
  brc231_entry.id(message_id_tstr_ok(message_id), sender_hex, body_hex)
def brc231_send.body_pick(st: U32) -> String:
  match st:
    case 0:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadBody{})
def brc231_send.body(+body_hex: String) -> String:
  brc231_send.body_pick(body_bytes_state2(hex_decode(Bytes.from_hex(body_hex))))
def brc231_send.box_pick(ok: Bool, +body_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadMessageBox{})
    case True{}:
      brc231_send.body(body_hex)
def brc231_send.box(+message_box: String, +body_hex: String) -> String:
  brc231_send.box_pick(message_box_ok(message_box), body_hex)
def brc231_send.gate(ok: Bool, +message_box: String, +body_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadRecipient{})
    case True{}:
      brc231_send.box(message_box, body_hex)
def brc231_send_decision(+recipient_hex: String, +message_box: String, +body_hex: String) -> String:
  # recipient/sender are bstr(33) compressed keys as raw bytes
  brc231_send.gate(compressed_key_maybe_ok(hex_decode(Bytes.from_hex(recipient_hex))), message_box, body_hex)
def ack_tail2(at_least: Bool) -> U32:
  match at_least:
    case True{}:
      1
    case False{}:
      2
def ack_tail(ok_all: Bool, at_least: Bool) -> U32:
  match ok_all:
    case True{}:
      ack_tail2(at_least)
    case False{}:
      3

def brc231_ack_state3(over: Bool, ok_all: Bool, count: Nat) -> U32:
  match over:
    case True{}:
      2
    case False{}:
      ack_tail(ok_all, nat_le(1n, count))
def brc231_ack_state2(p: AckProbe) -> U32:
  match p:
    case AckProbe{+count, over, ok_all}:
      brc231_ack_state3(over, ok_all, count)
def brc231_ack_state(+ids: +List<String>) -> U32:
  brc231_ack_state2(ack_probe_tstr.go(ids, 1000n, 0n, False{}, True{}))
def brc231_ack_state_decision(st: U32) -> String:
  match st:
    case 1:
      "accepted"
    case 2:
      reject(BadMessageCount{})
    case _:
      reject(BadMessageId{})

def brc33_ack_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessageCount{})
def brc33_ack_state3(over: Bool, ok_all: Bool, count: Nat) -> U32:
  match over:
    case True{}:
      2
    case False{}:
      ack_tail(ok_all, nat_le(1n, count))
def brc33_ack_state2(p: AckProbe) -> U32:
  match p:
    case AckProbe{+count, over, ok_all}:
      brc33_ack_state3(over, ok_all, count)
def brc33_ack_state(+ids: +List<String>) -> U32:
  brc33_ack_state2(ack_probe_dec.go(ids, 1000n, 0n, False{}, True{}))
def brc33_ack_state_decision(st: U32) -> String:
  match st:
    case 1:
      "accepted"
    case 2:
      reject(BadMessageCount{})
    case _:
      reject(BadMessageId{})

def brc231_ack_decision(+ids: +List<String>) -> String:
  brc231_ack_state_decision(brc231_ack_state(ids))

def brc33_ack_decision(+ids: +List<String>) -> String:
  brc33_ack_state_decision(brc33_ack_state(ids))
def body_state.pick(ok: Bool) -> U32:
  match ok:
    case True{}:
      0
    case False{}:
      3
def body_state(+s: String) -> U32:
  match s:
    case SNil{}:
      2
    case SCon{_, _}:
      body_state.pick(str_len_check_le(4194304, s))

def brc33_entry.body_pick(st: U32) -> String:
  match st:
    case 0:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadBody{})

# --------------------------------------------------------------------------
# ack list decisions (BRC-33 JSON integers / BRC-231 tstr)
# --------------------------------------------------------------------------
def brc33_entry.body(+body: String) -> String:
  brc33_entry.body_pick(body_state(body))
def brc33_entry.sender_pick(ok: Bool, +body: String) -> String:
  match ok:
    case False{}:
      reject(BadRecipient{})
    case True{}:
      brc33_entry.body(body)
def brc33_entry.sender(+sender: String, +body: String) -> String:
  brc33_entry.sender_pick(relay_hex_key_ok(sender), body)
def brc33_entry.id(ok: Bool, +sender: String, +body: String) -> String:
  match ok:
    case False{}:
      reject(BadMessageId{})
    case True{}:
      brc33_entry.sender(sender, body)
def brc33_message_entry_decision(+message_id: String, +sender: String, +body: String) -> String:
  brc33_entry.id(decimal_int_ok(message_id), sender, body)
def brc33_list.box_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessageBox{})
def brc33_list_request_decision(+message_box: String) -> String:
  brc33_list.box_pick(message_box_ok(message_box))
def brc33_send.msg_id_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessageId{})
def brc33_send.msg_id(+message_id: String) -> String:
  match message_id:
    case SNil{}:
      "accepted"
    case SCon{_, _}:
      brc33_send.msg_id_pick(str_len_check_le(256, message_id))
def brc33_send.body_pick(st: U32, +message_id: String) -> String:
  match st:
    case 0:
      brc33_send.msg_id(message_id)
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadBody{})
def brc33_send.body(+body: String, +message_id: String) -> String:
  brc33_send.body_pick(body_state(body), message_id)
def brc33_send.box_pick(ok: Bool, +body: String, +message_id: String) -> String:
  match ok:
    case False{}:
      reject(BadMessageBox{})
    case True{}:
      brc33_send.body(body, message_id)
def brc33_send.box(+message_box: String, +body: String, +message_id: String) -> String:
  brc33_send.box_pick(message_box_ok(message_box), body, message_id)
def brc33_send.gate(ok: Bool, +message_box: String, +body: String, +message_id: String) -> String:
  match ok:
    case False{}:
      reject(BadRecipient{})
    case True{}:
      brc33_send.box(message_box, body, message_id)
def brc33_send_decision(+recipient: String, +message_box: String, +body: String, +message_id: String) -> String:
  # message_id "" means the optional member is absent
  brc33_send.gate(relay_hex_key_ok(recipient), message_box, body, message_id)
def relay_status_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadStatus{})
def relay_status_decision(+status: String) -> String:
  relay_status_pick(relay_status_ok(status))
def brc246.ack_body(+body_hex: String) -> String:
  # an ack frame carries no body member
  match body_hex:
    case SNil{}:
      "accepted"
    case _:
      reject(BadSessionMessage{})
# --------------------------------------------------------------------------
# BRC-33 JSON relay API decisions
# --------------------------------------------------------------------------
def brc246.ack_id(ok: Bool, +body_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadSessionMessage{})
    case True{}:
      brc246.ack_body(body_hex)
def brc246.ack(+id: String, +body_hex: String) -> String:
  brc246.ack_id(session_id_ok(id), body_hex)
def brc246.msg_body_pick(st: U32) -> String:
  match st:
    case 1:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadSessionMessage{})
def brc246.msg_body(+body_hex: String) -> String:
  # msg body: <= 256 KiB (protocol bound); an empty body is allowed at this boundary
  brc246.msg_body_pick(opaque_bytes_state(body_hex, 0, 262144))
def brc246.msg_id(ok: Bool, +body_hex: String) -> String:
  match ok:
    case False{}:
      reject(BadSessionMessage{})
    case True{}:
      brc246.msg_body(body_hex)
def brc246.msg(+id: String, +body_hex: String) -> String:
  brc246.msg_id(session_id_ok(id), body_hex)
def brc246.gate(is_msg: Bool, is_ack: Bool, +id: String, +body_hex: String) -> String:
  match is_msg:
    case True{}:
      brc246.msg(id, body_hex)
    case False{}:
      match is_ack:
        case True{}:
          brc246.ack(id, body_hex)
        case False{}:
          reject(BadSessionMessage{})

def brc246_session_message_decision(+t: String, +id: String, +body_hex: String) -> String:
  brc246.gate(String.eq(t, "msg"), String.eq(t, "ack"), id, body_hex)

# ==============================================================================
# Host ports (delivery, connection state, session upgrades, mailbox storage)
# ==============================================================================

type RelayPortAvailability is Data:
  RelayUnavailable{}
  RelayAvailable{}

def delivery_availability() -> RelayPortAvailability:
  RelayUnavailable{}

def connection_state_availability() -> RelayPortAvailability:
  RelayUnavailable{}

def session_upgrade_availability() -> RelayPortAvailability:
  RelayUnavailable{}

def message_box_storage_availability() -> RelayPortAvailability:
  RelayUnavailable{}

def mailbox_delivery_availability() -> RelayPortAvailability:
  RelayUnavailable{}

def relay_port_str(+p: RelayPortAvailability) -> String:
  match p:
    case RelayUnavailable{}:
      "unavailable"
    case RelayAvailable{}:
      "available"

# ==============================================================================
# Checked cryptographic & wire verification (BRC-34 PHIP, BRC-69, BRC-232)
# ==============================================================================

def relay_bytes_eq_go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      relay_bytes_eq_go(xt, yt, eq && U32.is_eq(x, y))

def relay_bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  relay_bytes_eq_go(a, b, True{})

def relay_anyone_priv() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def relay_string_to_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, rest}:
      c <> relay_string_to_bytes(rest)

def verify_id_key_curve(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, +pub33: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{_}:
      Done{pub33}
    case Fail{_}:
      Fail{Common.Invalid{"identity key is not a valid compressed secp256k1 point"}}

def verify_id_key_shape(ok: Bool, +pub33: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity key must be 33 valid bytes"}}
    case True{}:
      verify_id_key_curve(Sec.decode_sec_pubkey(pub33), pub33)

def verify_identity_key_bytes(+pub33: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  verify_id_key_shape(Validated.bytes_ok(pub33) && Nat.is_eq(List.length(&2, U32, pub33), 33n), pub33)

def verify_id_key_hex_decoded(m: Maybe<&1, List<&1, U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match m:
    case None{}:
      Fail{Common.Invalid{"identity key hex is malformed"}}
    case Some{bs}:
      verify_identity_key_bytes(Common.byte_list_copy(bs))

def verify_id_key_hex_gate(ok: Bool, +hex_key: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"identity key must be 66 lowercase hex compressed SEC key"}}
    case True{}:
      verify_id_key_hex_decoded(Bytes.from_hex(hex_key))

def verify_identity_key_hex(+hex_key: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  verify_id_key_hex_gate(relay_hex_key_ok(hex_key), hex_key)

def relay_ecdsa_verdict(r: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Done{True{}}:
      Done{Unit{}}
    case Done{False{}}:
      Fail{Common.Invalid{"ECDSA signature verification failed"}}
    case Fail{_}:
      Fail{Common.Invalid{"ECDSA signature verification error"}}

def relay_verify_der_parsed(r: Result<&2, &2, Der.DerError, Der.DerSignature>, +pub33: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{_}:
      Fail{Common.Invalid{"DER signature malformed"}}
    case Done{Der.DerSig{+r_sc, +s_sc}}:
      relay_ecdsa_verdict(Ecl.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r_sc), Scalar.scalar_to_be_bytes(s_sc), pub33, False{}))

def relay_verify_der_bytes(ok: Bool, +pub33: +List<U32>, +msg: +List<U32>, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"signature or message byte out of 0..255 domain"}}
    case True{}:
      relay_verify_der_parsed(Der.der_parse(sig_der), pub33, Hash.sha256(msg))

def relay_verify_der_sig(+pub33: +List<U32>, +msg: +List<U32>, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  relay_verify_der_bytes(Validated.bytes_ok(msg) && Validated.bytes_ok(sig_der), pub33, msg, sig_der)

# BRC-34 §Recipient Signature: BRC-43 level 1, protocol "PHIP authorization", key "1", counterparty anyone.
def phip_auth_invoice_go(pr: Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, kr: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, Common.Diagnostic, Brc43Contract.Invoice43>:
  match pr:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match kr:
        case Fail{e}:
          Fail{e}
        case Done{k}:
          Done{Brc43Contract.Invoice43{Brc43Contract.Level1{}, p, k}}

def phip_auth_invoice() -> Result<&2, &2, Common.Diagnostic, Brc43Contract.Invoice43>:
  phip_auth_invoice_go(Brc43Contract.make_protocol_name("PHIP authorization"), Brc43Contract.make_key_id("1"))

# BRC-34 §Token Creation Process: BRC-43 level 2, protocol "PHIP", key "1", counterparty anyone.
def phip_locking_invoice_go(pr: Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, kr: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, Common.Diagnostic, Brc43Contract.Invoice43>:
  match pr:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      match kr:
        case Fail{e}:
          Fail{e}
        case Done{k}:
          Done{Brc43Contract.Invoice43{Brc43Contract.Level2{}, p, k}}

def phip_locking_invoice() -> Result<&2, &2, Common.Diagnostic, Brc43Contract.Invoice43>:
  phip_locking_invoice_go(Brc43Contract.make_protocol_name("PHIP"), Brc43Contract.make_key_id("1"))

def phip_derive_with_anyone(+inv: Brc43Contract.Invoice43, +identity_pub33: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  Brc43Contract.derive_public_key_with_target(relay_anyone_priv(), inv, Brc43Contract.Explicit{identity_pub33}, False{})

def phip_domain_regex_ok(+domain: String, +box_regex: String) -> Bool:
  match box_regex:
    case SNil{}:
      domain_ok(domain)
    case SCon{_, _}:
      domain_ok(domain) && str_len_check_le(512, box_regex)

def phip_rec_step4(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +operator_key_hex: String, +domain: String, +box_regex: String, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+derived_pub}:
      relay_verify_der_sig(derived_pub, relay_string_to_bytes(phip_signature_message(operator_key_hex, domain, box_regex)), sig_der)

def phip_rec_step3(r: Result<&2, &2, Common.Diagnostic, Brc43Contract.Invoice43>, +rec_pub: +List<U32>, +operator_key_hex: String, +domain: String, +box_regex: String, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+inv}:
      phip_rec_step4(phip_derive_with_anyone(inv, rec_pub), operator_key_hex, domain, box_regex, sig_der)

def phip_rec_step2(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +operator_key_hex: String, +domain: String, +box_regex: String, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rec_pub}:
      phip_rec_step3(phip_auth_invoice(), rec_pub, operator_key_hex, domain, box_regex, sig_der)

def phip_rec_step1(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      phip_rec_step2(verify_identity_key_hex(recipient_key_hex), operator_key_hex, domain, box_regex, sig_der)

def phip_rec_verify_fields(ok: Bool, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"PHIP domain or box regex invalid"}}
    case True{}:
      phip_rec_step1(verify_identity_key_hex(operator_key_hex), operator_key_hex, domain, box_regex, recipient_key_hex, sig_der)

def verify_phip_recipient_signature(+operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  phip_rec_verify_fields(phip_domain_regex_ok(domain, box_regex), operator_key_hex, domain, box_regex, recipient_key_hex, sig_der)

def phip_lock_brc42_res(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{+pub33}:
      Done{pub33}
    case Fail{_}:
      Fail{Common.Invalid{"BRC-42 PHIP locking key derivation failed"}}

def phip_lock_step1(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+op_pub}:
      # BRC-34 §Token Creation Process: level 2, protocol "PHIP" (normalized "phip"), keyID "1", counterparty anyone.
      # Uses Brc42Limb directly because legacy BRC-34 "phip" (4 bytes) predates BRC-43's 5-byte protocol-name floor.
      phip_lock_brc42_res(Brc42Limb.brc42_child_public(relay_anyone_priv(), op_pub, [50, 45, 112, 104, 105, 112, 45, 49]))

def derive_phip_operator_locking_key(+operator_key_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  phip_lock_step1(verify_identity_key_bytes(operator_key_bytes))

def phip_tok_step5(r: Result<&2, &2, Common.Diagnostic, Unit>, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +recipient_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      verify_phip_recipient_signature(operator_key_hex, domain, box_regex, recipient_key_hex, recipient_sig_der)

def phip_tok_step4(eq: Bool, +lock_pub: +List<U32>, +token_fields_payload: +List<U32>, +operator_sig_der: +List<U32>, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +recipient_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match eq:
    case False{}:
      Fail{Common.Invalid{"BRC-48 locking key does not match BRC-42/43 PHIP derivation"}}
    case True{}:
      phip_tok_step5(relay_verify_der_sig(lock_pub, token_fields_payload, operator_sig_der), operator_key_hex, domain, box_regex, recipient_key_hex, recipient_sig_der)

def phip_tok_step3(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +lock_pub: +List<U32>, +token_fields_payload: +List<U32>, +operator_sig_der: +List<U32>, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +recipient_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+expected_lock}:
      phip_tok_step4(relay_bytes_eq(lock_pub, expected_lock), lock_pub, token_fields_payload, operator_sig_der, operator_key_hex, domain, box_regex, recipient_key_hex, recipient_sig_der)

def phip_tok_step2(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +op_pub: +List<U32>, +token_fields_payload: +List<U32>, +operator_sig_der: +List<U32>, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +recipient_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+lock_pub}:
      phip_tok_step3(derive_phip_operator_locking_key(op_pub), lock_pub, token_fields_payload, operator_sig_der, operator_key_hex, domain, box_regex, recipient_key_hex, recipient_sig_der)

def phip_tok_step1(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +locking_pub33: +List<U32>, +token_fields_payload: +List<U32>, +operator_sig_der: +List<U32>, +operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +recipient_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+op_pub}:
      phip_tok_step2(verify_identity_key_bytes(locking_pub33), op_pub, token_fields_payload, operator_sig_der, operator_key_hex, domain, box_regex, recipient_key_hex, recipient_sig_der)

def verify_phip_token_signatures(+operator_key_hex: String, +domain: String, +box_regex: String, +recipient_key_hex: String, +recipient_sig_der: +List<U32>, +locking_pub33: +List<U32>, +token_fields_payload: +List<U32>, +operator_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  phip_tok_step1(verify_identity_key_hex(operator_key_hex), locking_pub33, token_fields_payload, operator_sig_der, operator_key_hex, domain, box_regex, recipient_key_hex, recipient_sig_der)

# BRC-34 §Message Delivery Endpoint (POST /propagateMessage):
# Compute child public key = originalSender + keyLinkage (BRC-69 Method 2 point addition)
# and verify senderSignature over SHA-256(signedMessage).
def relay_point_norm(r: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{Common.Invalid{"BRC-69 point normalization failed"}}
    case Done{p}:
      match p:
        case SecpLimb.Infinity{}:
          Fail{Common.Invalid{"BRC-69 sum is point at infinity"}}
        case SecpLimb.Jacobian{x, y, _}:
          Done{Sec.encode_sec_pubkey(x, y)}

def relay_add_sec_decoded(r1: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, r2: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r1:
    case Fail{_}:
      Fail{Common.Invalid{"originalSender key is not on secp256k1"}}
    case Done{Sec.SecPubKey{x1, y1}}:
      match r2:
        case Fail{_}:
          Fail{Common.Invalid{"keyLinkage point is not on secp256k1"}}
        case Done{Sec.SecPubKey{x2, y2}}:
          relay_point_norm(SecpLimb.affine_normalize(SecpLimb.CheckedAdd(SecpLimb.Jacobian{x1, y1, Fe256.one256()}, SecpLimb.Jacobian{x2, y2, Fe256.one256()})))

def phip_prop_step4(r: Result<&2, &2, Common.Diagnostic, Unit>, +child_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{child_pub}

def phip_prop_step3(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +signed_message: +List<U32>, +sender_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+child_pub}:
      phip_prop_step4(relay_verify_der_sig(child_pub, signed_message, sender_sig_der), child_pub)

def phip_prop_step2(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +p1: +List<U32>, +signed_message: +List<U32>, +sender_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+p2}:
      phip_prop_step3(relay_add_sec_decoded(Sec.decode_sec_pubkey(p1), Sec.decode_sec_pubkey(p2)), signed_message, sender_sig_der)

def phip_prop_step1(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, +key_linkage_point33: +List<U32>, +signed_message: +List<U32>, +sender_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+p1}:
      phip_prop_step2(verify_identity_key_bytes(key_linkage_point33), p1, signed_message, sender_sig_der)

def verify_phip_propagated_message(+original_sender_pub33: +List<U32>, +key_linkage_point33: +List<U32>, +signed_message: +List<U32>, +sender_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  phip_prop_step1(verify_identity_key_bytes(original_sender_pub33), key_linkage_point33, signed_message, sender_sig_der)

# BRC-232 §Authenticated content framing & §Body and wallet mapping:
# Validates MIME entity, verifies contentHash == SHA-256(mime_bytes), parses ordinary
# BRC-62 BEEF V1 or BRC-96 BEEF V2, and confirms a subject transaction whose independently
# computed TXID (reversed to display order) matches subject_txid_display32.
def brc232_beef_v1_has_txid(+txs: +List<BeefWire.BeefTxBytes>, +want_wire_txid: +List<U32>) -> Bool:
  match txs:
    case Nil{}:
      False{}
    case BeefWire.BeefTxBytes{+tx, _} <> +rest:
      relay_bytes_eq(TBytes.txid(tx), want_wire_txid) || brc232_beef_v1_has_txid(rest, want_wire_txid)

def brc232_beef_v2_has_txid(+txs: +List<BeefWire.BeefV2Record>, +want_wire_txid: +List<U32>) -> Bool:
  match txs:
    case Nil{}:
      False{}
    case BeefWire.RawBeefV2{+tx, _} <> +rest:
      relay_bytes_eq(TBytes.txid(tx), want_wire_txid) || brc232_beef_v2_has_txid(rest, want_wire_txid)
    case BeefWire.TxidOnlyV2{_} <> +rest:
      brc232_beef_v2_has_txid(rest, want_wire_txid)

def brc232_txid_found_gate(found: Bool, +subject_wire_txid: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match found:
    case True{}:
      Done{subject_wire_txid}
    case False{}:
      Fail{Common.Invalid{"BRC-232 subject txid not found as full transaction in BEEF"}}

def brc232_check_beef_v2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +want_wire_txid: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{Common.Invalid{"BRC-232 BEEF payload is not valid BEEF V1 or V2"}}
    case Done{BeefWire.BeefV2{_, +txs}}:
      brc232_txid_found_gate(brc232_beef_v2_has_txid(txs, want_wire_txid), want_wire_txid)

def brc232_check_beef_v1(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +beef_bytes: +List<U32>, +want_wire_txid: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{BeefWire.BeefV1{_, +txs}}:
      brc232_txid_found_gate(brc232_beef_v1_has_txid(txs, want_wire_txid), want_wire_txid)
    case Fail{_}:
      brc232_check_beef_v2(BeefWire.deserialize_v2_checked(beef_bytes), want_wire_txid)

def brc232_hash_gate(hash_ok: Bool, +beef_bytes: +List<U32>, +subject_wire_txid: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match hash_ok:
    case False{}:
      Fail{Common.Invalid{"BRC-232 contentHash does not match SHA-256 of MIME entity"}}
    case True{}:
      brc232_check_beef_v1(BeefWire.deserialize_checked(beef_bytes), beef_bytes, subject_wire_txid)

def brc232_mime_gate(mime_ok: Bool, +mime_bytes: +List<U32>, +expected_content_hash32: +List<U32>, +subject_txid_display32: +List<U32>, +beef_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match mime_ok:
    case False{}:
      Fail{Common.Invalid{"BRC-232 MIME entity invalid"}}
    case True{}:
      brc232_hash_gate(relay_bytes_eq(Hash.sha256(mime_bytes), expected_content_hash32), beef_bytes, Bytes.reverse(subject_txid_display32))

def brc232_inputs_gate(ok: Bool, +mime_bytes: +List<U32>, +expected_content_hash32: +List<U32>, +subject_txid_display32: +List<U32>, +beef_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"BRC-232 inputs contain non-byte value or non-32-byte hash"}}
    case True{}:
      brc232_mime_gate(String.eq(brc232_mime_decision(mime_bytes), "accepted"), mime_bytes, expected_content_hash32, subject_txid_display32, beef_bytes)

def verify_brc232_delivery_evidence(+mime_bytes: +List<U32>, +expected_content_hash32: +List<U32>, +subject_txid_display32: +List<U32>, +beef_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  +ok = Validated.bytes_ok(mime_bytes) && Validated.bytes_ok(expected_content_hash32) && Validated.exactly_32(expected_content_hash32) && Validated.bytes_ok(subject_txid_display32) && Validated.exactly_32(subject_txid_display32) && Validated.bytes_ok(beef_bytes)
  brc232_inputs_gate(ok, mime_bytes, expected_content_hash32, subject_txid_display32, beef_bytes)
