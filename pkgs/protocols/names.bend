import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/brc43_contract.bend as Brc43
import ./common.bend as Common
import ./identity_discovery.bend as Idisc

# ==============================================================================
# Consensus-unique name tokens — identity binding and verified resolution
# (bsv-plan-cat-names)
# References: ReferenceRepos/BRCs/tokens/0174.md (BRC-174 Consensus-Unique Name Tokens -
#             Identity Binding and Verified Resolution)
#
# WHAT THIS MODULE IS
#   * Pure, typed validators for the records of the name-token boundary:
#       - Canonical name syntax (BRC-174: names are strings over `a-z`, `0-9`,
#         `-`; the grammar is exactly that alphabet, nonempty; the BRC pins no
#         length bound, so a documented 255-byte work bound is enforced as a
#         caller work limit, never as a protocol opinion).
#       - The identity binding (BRC-174 section 3): a signed PushDrop carried on
#         the name token's CURRENT output. `fields[0]` is the asserted identity
#         public key, 33 bytes (validated as a byte list, compressed secp256k1).
#         `keyID` MUST be `opns:{txid}_{vout}` referencing the input outpoint
#         spent to create the output carrying the binding (checked for shape:
#         `opns:` + 64 lowercase hex txid + `_` + 1..10 decimal digits).
#         `protocol` = `[0, 'p 1sat']`, `counterparty` = `anyone`, `forSelf` =
#         true (checked literally). Field signature REQUIRED - presence and
#         width only; verification is a port. The locking public key derivation
#         and the field signature verification are ports.
#       - Presentation slots (BRC-174 section 3.1): positional, optional,
#         trailing unset slots MUST be omitted (a trailing empty push is
#         rejected); slot 1 a UTF-8 display name (no control characters, at
#         most 256 bytes, a documented work bound); slot 2 an avatar as a
#         36-byte origin outpoint (txid||vout, exactly 36 bytes - measured);
#         slots past 2 carry no meaning at this boundary and are ignored
#         without rejection (section 3.2 MUST preserve, section 3.1 MUST NOT
#         reject unrecognized slots).
#       - Verified resolution REQUEST (BRC-174 section 4): a candidate current
#         outpoint from an index (name + txid 64 lowercase hex + vout 1..10
#         decimal digits; the name must satisfy the syntax boundary). The
#         returned output index is used as given (BEEF index rule, section 4
#         step 1) - this boundary validates the outpoint record only.
#       - Verified resolution RESULT (BRC-174 section 4 step 8 outcome): name
#         + tip outpoint + EXACTLY the 33-byte compressed asserted identity
#         key + origin outpoint (the name -> origin anchoring is caller-
#         supplied validated EVIDENCE - see below). The result record is what
#         a client may act on after section 4 steps 2-7; this module validates
#         the record, never the cryptography behind it.
#       - Outpoint records (txid/vout) shared by request, candidate and
#         result: txid exactly 64 lowercase hex; vout a nonempty decimal string
#         of 1..10 digits (work bound; leading zeros not forbidden by the BRC).
#       - The confusability skeleton is REUSED from BRC-169 section 2.3 (via
#         ./identity_discovery.bend) as BRC-174 section 9 (Security
#         Considerations) prescribes - this module does not reinvent it.
#
# WHAT THIS MODULE IS NOT
#   * No BEEF parsing, no merkle verification, no script evaluation, no
#     PushDrop decoding, no key derivation, no signature creation/verification,
#     no network/index access, no storage, no clock, no UI. Chain history
#     evidence (tip-to-origin walk, origin-to-namespace-root descent), BEEF
#     verification, script validation, field signature verification and the
#     unspent check are explicit ports with typed Unavailable results.
#   * Uniqueness is a consensus property enforced by the namespace covenant;
#     this boundary cannot prove it from bytes. It is established by validated
#     chain-history evidence supplied by the caller (via the chain-history
#     port), never by a lookup string. Provenance for uniqueness/history/
#     ancestry is therefore EVIDENCE, not search.
#   * Parsing any of these records proves shape and byte bounds only. It never
#     proves control of an identity key, freshness of a binding, uniqueness
#     of a name, or the authenticity of an origin. Spending the name token
#     voids the identity binding (section 7) - re-verify before each
#     value-moving action.
#   * No encoding is invented: JSON/BEEF parsing is a host-adapter duty (see
#     pkgs/protocols/common.bend). Integers travel as canonical decimal
#     strings or U32 words; byte strings travel as byte lists.
# ==============================================================================

# A closed failure family for the names boundary.
type NamesError is Data:
  BadName{}               # name empty, over the work bound, or outside [a-z0-9-]
  BadOutpoint{}           # outpoint record malformed (txid or vout)
  BadNamespace{}          # namespace root outpoint malformed or unconfigured
  BadKeyId{}              # keyID not opns:{txid}_{vout}
  BadIdentityKey{}        # identity key not a 33-byte compressed secp256k1 key
  BadBinding{}            # binding record mismatch (protocol/counterparty/forSelf)
  BadSignature{}          # field signature absent, undecodable or over the bound
  BadSlots{}              # presentation slots: trailing empty push / bound / display rules
  BadAvatar{}             # slot 2 avatar not a 36-byte origin outpoint
  ResourceLimitExceeded{} # a caller work bound refused the input; NOT a protocol opinion

def names_error_tag(e: NamesError) -> String:
  match e:
    case BadName{}:
      "rejected:name"
    case BadOutpoint{}:
      "rejected:outpoint"
    case BadNamespace{}:
      "rejected:namespace"
    case BadKeyId{}:
      "rejected:key-id"
    case BadIdentityKey{}:
      "rejected:identity-key"
    case BadBinding{}:
      "rejected:binding"
    case BadSignature{}:
      "rejected:signature"
    case BadSlots{}:
      "rejected:slots"
    case BadAvatar{}:
      "rejected:avatar"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"

def reject(e: NamesError) -> String:
  names_error_tag(e)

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

type ProbeCount is Data:
  ProbeCount{count: U32, over: Bool}

type Step is Data:
  Step{remaining: U32, count: U32, over: Bool}

def u32_count.go(+xs: +List<U32>, st: Step) -> ProbeCount:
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

def str_len_check_le(limit: U32, +s: String) -> Bool:
  probe_over(str_count.go(s, Step{limit, 0, False{}}))

def count_up(n: Nat) -> Nat:
  match n:
    case 0n:
      1n
    case _:
      (n + 1n : Nat)

# --------------------------------------------------------------------------
# Identity keys (33-byte compressed secp256k1, byte lists)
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

def identity_key_hex_ok(+s: String) -> Bool:
  andb(str_at_least(66n, s), andb(str_at_most(66n, s), andb(lower_hex_ok(s), compressed_key_maybe_ok(hex_decode(Bytes.from_hex(s))))))

# --------------------------------------------------------------------------
# Decimal digits (canonical unsigned; no JS-safe bound - outpoint vout is U32)
# --------------------------------------------------------------------------

type DigProbe is Data:
  DigProbe{bad: Bool, count: Nat, first_zero: Bool, first: Bool}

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
  match n:
    case 0n:
      ok
    case 1n+p:
      match bound:
        case 0n:
          False{}
        case 1n+q:
          count_ok(p, q, ok)

def some_count(+n: Nat) -> Bool:
  # 1..15 digits
  match n:
    case 0n:
      False{}
    case 1n+p:
      count_ok(p, 14n, True{})

def dig_probe.final(p: DigProbe) -> Bool:
  match p:
    case DigProbe{bad, count, first_zero, _}:
      # leading zeros tolerated (BRC-174 does not forbid them for vout);
      # count must be 1..15 digits - value range is a U32 concern for outpoints
      match bad:
        case True{}:
          False{}
        case False{}:
          some_count(count)

def decimal_digits_ok(+s: String) -> Bool:
  dig_probe.final(dig_probe.go(s, False{}, 0n, False{}, True{}))

# --------------------------------------------------------------------------
# BRC-174: canonical name syntax
#   names are strings over `a-z`, `0-9`, `-` - the alphabet is the whole rule.
#   The BRC pins no length bound; a 255-byte work bound is enforced as a
#   caller work limit, never as a protocol opinion.
# --------------------------------------------------------------------------

def name_char_ok(+c: U32) -> Bool:
  or_bool(or_bool(code_in(c, 97, 122), code_in(c, 48, 57)), U32.is_eq(c, 45))

def name_chars_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = name_char_ok(c)
      name_chars_ok.go(rest, andb(ok, pok))

def name_chars_ok(+s: String) -> Bool:
  name_chars_ok.go(s, True{})

def brc174_name_nonempty(+name: String) -> String:
  match name:
    case SNil{}:
      reject(BadName{})
    case _:
      "accepted"

def brc174_name_gate(ok: Bool, +name: String) -> String:
  match ok:
    case True{}:
      brc174_name_nonempty(name)
    case False{}:
      reject(BadName{})

def brc174_name_decision(+name: String) -> String:
  brc174_name_gate(andb(str_len_check_le(255, name), name_chars_ok(name)), name)

def brc174_name_ok(+name: String) -> Bool:
  String.eq(brc174_name_decision(name), "accepted")

# --------------------------------------------------------------------------
# Outpoint records: txid (64 lowercase hex) || vout (decimal digits)
# --------------------------------------------------------------------------

def txid_ok(+s: String) -> Bool:
  andb(str_at_least(64n, s), andb(str_at_most(64n, s), lower_hex_ok(s)))

def vout_ok(+s: String) -> Bool:
  decimal_digits_ok(s)

def brc174_outpoint_vout(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadOutpoint{})

def brc174_outpoint_txid(ok: Bool, +vout: String) -> String:
  match ok:
    case True{}:
      brc174_outpoint_vout(vout_ok(vout))
    case False{}:
      reject(BadOutpoint{})

def brc174_outpoint_decision(+txid_hex: String, +vout: String) -> String:
  brc174_outpoint_txid(txid_ok(txid_hex), vout)

# --------------------------------------------------------------------------
# keyID: `opns:{txid}_{vout}` of the input outpoint spent to create the
# output carrying the binding (BRC-174 section 3, keyID row)
# --------------------------------------------------------------------------

def find_underscore.go(+s: String, +pos: Nat) -> Nat:
  match s:
    case SNil{}:
      pos
    case SCon{Chr{95}, _}:
      pos
    case SCon{Chr{_}, rest}:
      find_underscore.go(rest, (pos + 1n : Nat))

def find_underscore(+s: String) -> Nat:
  find_underscore.go(s, 0n)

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

def key_id_prefix_ok(+s: String) -> Bool:
  String.eq(str_take(5n, s), "opns:")

def brc174_key_id_body(ok: Bool) -> String:
  match ok:
    case True{}:
      # no trailing garbage after vout: str_drop consumed it whole
      "accepted"
    case False{}:
      reject(BadKeyId{})

def brc174_key_id_split(+body: String) -> String:
  +u = find_underscore(body)
  brc174_key_id_body(andb(txid_ok(str_take(u, body)), vout_ok(str_drop((u + 1n : Nat), body))))

def brc174_key_id_prefix(ok: Bool, +body: String) -> String:
  match ok:
    case True{}:
      brc174_key_id_split(body)
    case False{}:
      reject(BadKeyId{})

def brc174_key_id_len(ok: Bool, +key_id: String) -> String:
  match ok:
    case True{}:
      brc174_key_id_prefix(key_id_prefix_ok(key_id), str_drop(5n, key_id))
    case False{}:
      reject(ResourceLimitExceeded{})

def brc174_key_id_decision(+key_id: String) -> String:
  # keyID = `opns:` + 64 hex txid + `_` + 1..15 digit vout = 85 bytes max;
  # a 96-byte work bound precedes the scans so adversarial inputs stay cheap
  brc174_key_id_len(str_len_check_le(96, key_id), key_id)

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

def sig_after_decode.der(der_ok: Bool, +bs: +List<U32>) -> U32:
  match der_ok:
    case True{}:
      signature_probe_count(u32_count.go(bs, Step{1024, 0, False{}}))
    case False{}:
      2

def sig_after_decode(m: Maybe<&2, +List<U32>>) -> U32:
  match m:
    case Some{+bs}:
      sig_after_decode.der(Common.der_sig_ok(bs, False{}), bs)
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

# ==============================================================================
# BRC-174 section 3: the identity binding record
#   protocol `[0, 'p 1sat']`; counterparty `anyone`; keyID `opns:{txid}_{vout}`;
#   `forSelf` true; fields[0] the asserted identity key (33 bytes compressed);
#   field signature REQUIRED (presence and width checked here; verification is
#   a port). The locking public key derivation from the asserted key is also
#   a port.
# ==============================================================================

def brc174.sig_pick(sg: U32) -> String:
  match sg:
    case 0:
      reject(BadSignature{})
    case 1:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadSignature{})

def brc174.id_key_pick(ok: Bool, +field_signature_hex: String) -> String:
  match ok:
    case True{}:
      brc174.sig_pick(signature_hex_state(field_signature_hex))
    case False{}:
      reject(BadIdentityKey{})

def brc174.key_id_pick(ok: Bool, +id_key: +List<U32>, +field_signature_hex: String) -> String:
  match ok:
    case True{}:
      brc174.id_key_pick(compressed_key_bytes_ok(id_key), field_signature_hex)
    case False{}:
      reject(BadKeyId{})

def brc174.cp_pick(ok: Bool, +key_id: String, +id_key: +List<U32>, +field_signature_hex: String) -> String:
  match ok:
    case True{}:
      brc174.key_id_pick(String.eq(brc174_key_id_decision(key_id), "accepted"), id_key, field_signature_hex)
    case False{}:
      reject(BadBinding{})

def brc174.for_self_pick(+for_self: Bool, +counterparty: String, +key_id: String, +id_key: +List<U32>, +field_signature_hex: String) -> String:
  match for_self:
    case True{}:
      brc174.cp_pick(String.eq(counterparty, "anyone"), key_id, id_key, field_signature_hex)
    case False{}:
      reject(BadBinding{})

def brc174.protocol_pick(ok: Bool, +for_self: Bool, +counterparty: String, +key_id: String, +id_key: +List<U32>, +field_signature_hex: String) -> String:
  match ok:
    case True{}:
      brc174.for_self_pick(for_self, counterparty, key_id, id_key, field_signature_hex)
    case False{}:
      reject(BadBinding{})

def brc174_binding_decision(+protocol_id: String, +for_self: Bool, +counterparty: String, +key_id: String, +id_key: +List<U32>, +field_signature_hex: String) -> String:
  # BRC-174 section 3: protocol is [0, 'p 1sat']; counterparty is anyone;
  # forSelf is true; keyID binds the input outpoint; fields[0] is the asserted
  # key. The signature itself is verified behind a port - never here.
  brc174.protocol_pick(String.eq(protocol_id, "[0, 'p 1sat']"), for_self, counterparty, key_id, id_key, field_signature_hex)

# ==============================================================================
# Presentation slots (BRC-174 section 3.1)
#   Positional, optional. Trailing unset slots MUST be omitted - a trailing
#   empty push is rejected. Slot 1 a UTF-8 display name (no control characters,
#   at most 256 bytes - a documented work bound, not a protocol bound).
#   Slot 2 an avatar as a 36-byte origin outpoint - carried here hex-encoded
#   (72 lowercase hex chars; the BRC pins no wire encoding for the slot, so
#   this boundary documents its own - an outpoint is 36 bytes on-chain).
#   Slots past 2 are unrecognized slots: never rejected (section 3.2), never
#   interpreted at this boundary.
# ==============================================================================

def no_control_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = andb(notb(code_in(c, 0, 31)), notb(U32.is_eq(c, 127)))
      no_control_ok.go(rest, andb(ok, pok))

def no_control_ok(+s: String) -> Bool:
  no_control_ok.go(s, True{})

def slot_display_ok(+s: String) -> Bool:
  andb(str_len_check_le(256, s), no_control_ok(s))

def bytes_len_eq.go(+bs: +List<U32>, +acc: Nat) -> Nat:
  match bs:
    case Nil{}:
      acc
    case +h <> +t:
      bytes_len_eq.go(t, (acc + 1n : Nat))

def avatar_bytes_ok(+bs: +List<U32>) -> Bool:
  nat_eq(bytes_len_eq.go(bs, 0n), 36n)

def avatar_hex_decode_ok(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      avatar_bytes_ok(bs)
    case None{}:
      False{}

def avatar_hex_ok(+s: String) -> Bool:
  andb(str_at_least(72n, s), andb(str_at_most(72n, s), andb(lower_hex_ok(s), avatar_hex_decode_ok(hex_decode(Bytes.from_hex(s))))))

def slot_display_check(ok: Bool) -> U32:
  match ok:
    case True{}:
      0
    case False{}:
      1

def slot_avatar_check(ok: Bool) -> U32:
  match ok:
    case True{}:
      0
    case False{}:
      2

type SlotProbe is Data:
  SlotProbe{over: Bool, kind: U32, last_empty: Bool}

def slot_kind_keep(k2: U32, kind: U32) -> U32:
  # first non-zero kind wins (deterministic failure attribution)
  match kind:
    case 0:
      k2
    case _:
      kind

def slot_walk.go(+slots: +List<String>, remaining: U32, over: Bool, kind: U32, last_empty: Bool) -> SlotProbe:
  # remaining counts down from 8: 8 = scanning slot 1, 7 = slot 2, else slot 3+.
  # slot 3+ carries no meaning at this boundary and is never interpreted.
  match slots:
    case Nil{}:
      SlotProbe{over, kind, last_empty}
    case +h <> +t:
      match h:
        case SNil{}:
          match remaining:
            case 8:
              slot_walk.go(t, 7, over, kind, True{})
            case 7:
              slot_walk.go(t, 6, over, kind, True{})
            case 0:
              slot_walk.go(t, 0, True{}, kind, True{})
            case _:
              slot_walk.go(t, U32.sub(remaining, 1), over, kind, True{})
        case SCon{_, _}:
          match remaining:
            case 8:
              slot_walk.go(t, 7, over, slot_kind_keep(slot_display_check(slot_display_ok(h)), kind), False{})
            case 7:
              slot_walk.go(t, 6, over, slot_kind_keep(slot_avatar_check(avatar_hex_ok(h)), kind), False{})
            case 0:
              slot_walk.go(t, 0, True{}, kind, False{})
            case _:
              slot_walk.go(t, U32.sub(remaining, 1), over, kind, False{})

def brc174.slots_kind(kind: U32) -> String:
  match kind:
    case 1:
      reject(BadSlots{})
    case 2:
      reject(BadAvatar{})
    case _:
      "accepted"

def brc174.slots_empty(last_empty: Bool, kind: U32) -> String:
  match last_empty:
    case True{}:
      reject(BadSlots{})
    case False{}:
      brc174.slots_kind(kind)

def brc174.slots_over(over: Bool, last_empty: Bool, kind: U32) -> String:
  match over:
    case True{}:
      reject(ResourceLimitExceeded{})
    case False{}:
      brc174.slots_empty(last_empty, kind)

def brc174.slots_final(p: SlotProbe) -> String:
  match p:
    case SlotProbe{over, kind, last_empty}:
      brc174.slots_over(over, last_empty, kind)

def brc174_slots_decision(+slots: +List<String>) -> String:
  brc174.slots_final(slot_walk.go(slots, 8, False{}, 0, False{}))

# ==============================================================================
# BRC-174 section 4: verified resolution REQUEST and RESULT records
#
# A resolver MUST perform steps 2-7 locally; the records below are what the
# caller holds BEFORE the verification walk (the request: which name, under
# which configured namespace root) and AFTER it (the result: name, current
# tip outpoint, the origin outpoint the walk anchored to, and the asserted
# identity key). Chain history evidence is caller-supplied validated EVIDENCE
# - never a lookup string; the descent walk itself is a port.
# ==============================================================================

def brc174.outpoint_tail(+txid_hex: String, +vout: String) -> String:
  brc174_outpoint_decision(txid_hex, vout)

def brc174.namespace_pick(+got: String) -> String:
  match got:
    case "accepted":
      "accepted"
    case _:
      reject(BadNamespace{})

def brc174.namespace_tail(+txid_hex: String, +vout: String) -> String:
  brc174.namespace_pick(brc174_outpoint_decision(txid_hex, vout))

def brc174.name_gate(ok: Bool, +txid_hex: String, +vout: String) -> String:
  match ok:
    case True{}:
      brc174.outpoint_tail(txid_hex, vout)
    case False{}:
      reject(BadName{})

def brc174.request_gate(ok: Bool, +txid_hex: String, +vout: String) -> String:
  match ok:
    case True{}:
      brc174.namespace_tail(txid_hex, vout)
    case False{}:
      reject(BadName{})

def brc174_candidate_decision(+name: String, +candidate_txid_hex: String, +candidate_vout: String) -> String:
  # step 1 (index answer): the returned BEEF carries the output index - the
  # resolver MUST use it as given, not search the transaction (step 1 rule;
  # this boundary validates the outpoint record only)
  brc174.name_gate(String.eq(brc174_name_decision(name), "accepted"), candidate_txid_hex, candidate_vout)

def brc174_resolution_request_decision(+name: String, +namespace_root_txid_hex: String, +namespace_root_vout: String) -> String:
  # step 0 (before any lookup): the configured namespace root (section 2.2 -
  # explicit client configuration; a missing root is a configuration error,
  # not a name error)
  brc174.request_gate(String.eq(brc174_name_decision(name), "accepted"), namespace_root_txid_hex, namespace_root_vout)

def brc174.result_id_key(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadIdentityKey{})

def brc174.result_origin(ok: Bool, +id_key_hex: String) -> String:
  match ok:
    case True{}:
      brc174.result_id_key(identity_key_hex_ok(id_key_hex))
    case False{}:
      reject(BadOutpoint{})

def brc174.result_tip(ok: Bool, +origin_txid_hex: String, +origin_vout: String, +id_key_hex: String) -> String:
  match ok:
    case True{}:
      brc174.result_origin(String.eq(brc174_outpoint_decision(origin_txid_hex, origin_vout), "accepted"), id_key_hex)
    case False{}:
      reject(BadOutpoint{})

def brc174.result_name(ok: Bool, +tip_txid_hex: String, +tip_vout: String, +origin_txid_hex: String, +origin_vout: String, +id_key_hex: String) -> String:
  match ok:
    case True{}:
      brc174.result_tip(String.eq(brc174_outpoint_decision(tip_txid_hex, tip_vout), "accepted"), origin_txid_hex, origin_vout, id_key_hex)
    case False{}:
      reject(BadName{})

def brc174_resolution_result_decision(+name: String, +tip_txid_hex: String, +tip_vout: String, +origin_txid_hex: String, +origin_vout: String, +id_key_hex: String) -> String:
  # step 8 outcome, as an evidence record: the name, the current tip
  # outpoint, the origin outpoint the tip-to-origin walk anchored to, and the
  # asserted identity key read from fields[0]. Evidence ancestry (tip->origin,
  # origin->root) is NOT re-checked here - those are ports.
  brc174.result_name(String.eq(brc174_name_decision(name), "accepted"), tip_txid_hex, tip_vout, origin_txid_hex, origin_vout, id_key_hex)

# ==============================================================================
# Confusable names (BRC-174 section 9 / BRC-169 section 2.3)
# ==============================================================================

def brc174_confusable_skeleton(+s: String) -> String:
  # BRC-174 section 9 says clients SHOULD reuse the BRC-169 skeleton rather
  # than reinvent one; this is the documented reuse point.
  Idisc.brc169_skeleton(s)

# ==============================================================================
# BRC-174 §3 Real Key Derivation & Field Signature Verification
# (bsv-plan-proto-identity-markets-real)
# ==============================================================================

def opns_anyone_priv() -> +List<U32>:
  [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]

def opns_str_bytes(s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, rest}:
      Con{c, opns_str_bytes(rest)}

def derive_opns_lock_pubkey.brc42(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{Common.Invalid{"opns BRC-42 key derivation failed"}}
    case Done{pub_sec}:
      Done{pub_sec}

def derive_opns_lock_pubkey.inv(rk: Result<&2, &2, Common.Diagnostic, Common.KeyId>, +asserted_id_key: +List<U32>, +key_id: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match rk:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      # BRC-174 §3 uses the privileged BRC-98 permissioned protocol `[0, 'p 1sat']`
      # (counterparty `anyone`, `forSelf = true`), so the canonical invoice is
      # `"0-p 1sat-" ++ key_id` after validating `key_id` against both BRC-174 and BRC-43.
      +inv_bytes = opns_str_bytes(String.concat(["0-p 1sat-", key_id]))
      derive_opns_lock_pubkey.brc42(Brc42Limb.brc42_child_public(opns_anyone_priv(), asserted_id_key, inv_bytes))

def derive_opns_lock_pubkey.gate(ok: Bool, +asserted_id_key: +List<U32>, +key_id: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid opns key_id or asserted identity public key"}}
    case True{}:
      derive_opns_lock_pubkey.inv(Brc43.make_key_id(key_id), asserted_id_key, key_id)

def derive_opns_lock_pubkey(+asserted_id_key: +List<U32>, +key_id: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  +ok = String.eq(brc174_key_id_decision(key_id), "accepted") && Common.sec_compressed_ok(asserted_id_key)
  derive_opns_lock_pubkey.gate(ok, asserted_id_key, key_id)

def verify_opns_binding.sig(rs: Result<&2, &2, Common.Diagnostic, Bool>, +lock_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match rs:
    case Fail{e}:
      Fail{e}
    case Done{True{}}:
      Done{lock_pub}
    case Done{False{}}:
      Fail{Common.Invalid{"opns field ECDSA signature verification failed"}}

def verify_opns_binding.match_lock(eq: Bool, +lock_pub: +List<U32>, +fields_payload: +List<U32>, +field_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match eq:
    case False{}:
      Fail{Common.Invalid{"opns locking public key does not match BRC-43 derivation"}}
    case True{}:
      verify_opns_binding.sig(Common.verify_der_ecdsa(Hash.sha256(fields_payload), field_sig_der, lock_pub, False{}), lock_pub)

def verify_opns_binding.derived(rd: Result<&2, &2, Common.Diagnostic, +List<U32>>, +expected_lock_pubkey: +List<U32>, +fields_payload: +List<U32>, +field_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match rd:
    case Fail{e}:
      Fail{e}
    case Done{+lock_pub}:
      verify_opns_binding.match_lock(Common.bytes_eq(lock_pub, expected_lock_pubkey), lock_pub, fields_payload, field_sig_der)

def verify_opns_binding.bytes(ok: Bool, +asserted_id_key: +List<U32>, +key_id: String, +expected_lock_pubkey: +List<U32>, +fields_payload: +List<U32>, +field_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"invalid opns binding byte domain or locking public key"}}
    case True{}:
      verify_opns_binding.derived(derive_opns_lock_pubkey(asserted_id_key, key_id), expected_lock_pubkey, fields_payload, field_sig_der)

def verify_opns_binding(+asserted_id_key: +List<U32>, +key_id: String, +expected_lock_pubkey: +List<U32>, +fields_payload: +List<U32>, +field_sig_der: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  +ok = Common.sec_compressed_ok(expected_lock_pubkey) && Common.bytes_ok(fields_payload) && Common.bytes_ok(field_sig_der)
  verify_opns_binding.bytes(ok, asserted_id_key, key_id, expected_lock_pubkey, fields_payload, field_sig_der)

# ==============================================================================
# Host ports (chain-history evidence, BEEF/script verification, index access,
# unspent check remain external; field signature & lock-key derivation are wired)
# ==============================================================================

type NamePortAvailability is Data:
  NameUnavailable{}
  NameAvailable{}

def chain_history_evidence_availability() -> NamePortAvailability:
  NameUnavailable{}

def beef_verification_availability() -> NamePortAvailability:
  NameUnavailable{}

def script_evaluation_availability() -> NamePortAvailability:
  NameUnavailable{}

def field_signature_availability() -> NamePortAvailability:
  NameAvailable{}

def lock_key_derivation_availability() -> NamePortAvailability:
  NameAvailable{}

def unspent_check_availability() -> NamePortAvailability:
  NameUnavailable{}

def index_lookup_availability() -> NamePortAvailability:
  NameUnavailable{}

def name_port_str(+p: NamePortAvailability) -> String:
  match p:
    case NameUnavailable{}:
      "unavailable"
    case NameAvailable{}:
      "available"
