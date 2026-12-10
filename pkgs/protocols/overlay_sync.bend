import Base
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ./common.bend as Common
import ./overlay_adverts.bend as Advert
import ../transactions/tx_bytes.bend as TBytes
import ../primitives/hash.bend as Hash
import ../merkle/tree.bend as Tree
import ../merkle/bump_wire.bend as Bump
import ../merkle/spv.bend as Spv
import ../primitives/validated.bend as Validated
import ./overlay_sessions.bend as Json

# ==============================================================================
# BRC-88 / BRC-136 overlay synchronization boundaries (bsv-plan-cat-overlay-sync)
# References: ReferenceRepos/BRCs/overlays/0088.md (SHIP/SLAP)
#             ReferenceRepos/BRCs/overlays/0136.md (BRC-136 Block-Anchored Overlay Sync)
#
# WHAT THIS MODULE IS
#   * BRC-88 (SHIP/SLAP): the named contract boundary. Typed SHIP/SLAP
#     advertisement token records (Field 1 literal `SHIP`/`SLAP` semantics,
#     33-byte compressed identity key, host base URL, topic/service name) with
#     the production HTTPS rule and the local-development HTTP allowance
#     recorded; a node-local `AdvertiserState` type kept strictly separate
#     from wire records (local generation state is never a wire field); the
#     `tm_`/`ls_` name expectations checked. Admission verifies signed
#     PushDrop outputs through the advertisement module.
#   * BRC-136 (Block-Anchored Overlay Synchronization via BASM): the named
#     Topic Block Anchor (TBA) record and its **defined binary encoding**:
#       topic_len varint || topic UTF-8 || block_height uint32-LE ||
#       block_hash 32B (internal order) || basm_root 32B (internal order) ||
#       admitted_count varint
#     Encode/decode roundtrips are exact; hashes are exchanged in internal
#     byte order as the BRC mandates; `internal_to_display`/`display_to_internal`
#     are the only sanctioned order conversions. The six reconciliation
#     messages are typed records (TIP_ANCHOR_REQUEST/RESPONSE frontier records);
#     BASM construction, anchored verification, TAC extension and in-block
#     list differences run here. The host drives the reconciliation exchange.
#   * Local generation state vs wire fields are separate types end to end:
#     `AdvertiserState` (node-local) is never encoded; `ShipToken`/`SlapToken`
#     and `Tba` (wire) carry only wire fields.
#
# The host owns the reconciliation transport, topic admission, selected chain
# context, and JSON conversion for TBAs.
# ==============================================================================

type SyncError is Data:
  Truncated{}
  ExcessBytes{}
  HashLength{}
  TopicEncoding{}
  TokenTag{}
  IdentityKeyLength{}
  HostUrlRule{}
  TopicPrefix{}
  ServicePrefix{}

# ==============================================================================
# Shared helpers
# ==============================================================================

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

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  eq_nat(List.length(&2, U32, bs), target)

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(target, List.length(&2, U32, bs))

def rev_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_bytes.go(t, Con{h, acc})

def rev_bytes(+xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  rev_bytes.go(xs, acc)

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

def put_u32_le(+x: U32) -> +List<U32>:
  Con{U32.and(x, 255), Con{U32.and(U32.shrn(x, 8n), 255), Con{U32.and(U32.shrn(x, 16n), 255), Con{U32.and(U32.shrn(x, 24n), 255), Nil{}}}}}

def u64_eq.chk(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def is_tm_chars(c1: Char, c2: Char, c3: Char) -> Bool:
  match c1:
    case Chr{116}:
      match c2:
        case Chr{109}:
          match c3:
            case Chr{95}:
              True{}
            case _:
              False{}
        case _:
          False{}
    case _:
      False{}

def is_ls_chars(c1: Char, c2: Char, c3: Char) -> Bool:
  match c1:
    case Chr{108}:
      match c2:
        case Chr{115}:
          match c3:
            case Chr{95}:
              True{}
            case _:
              False{}
        case _:
          False{}
    case _:
      False{}

def starts_with_tm(+s: String) -> Bool:
  match s:
    case SCon{c1, rest}:
      match rest:
        case SCon{c2, rest2}:
          match rest2:
            case SCon{c3, _}:
              is_tm_chars(c1, c2, c3)
            case _:
              False{}
        case _:
          False{}
    case SNil{}:
      False{}

def starts_with_ls(+s: String) -> Bool:
  match s:
    case SCon{c1, rest}:
      match rest:
        case SCon{c2, rest2}:
          match rest2:
            case SCon{c3, _}:
              is_ls_chars(c1, c2, c3)
            case _:
              False{}
        case _:
          False{}
    case SNil{}:
      False{}

def char_eq.num(+x: U32, p: Char) -> Bool:
  match p:
    case Chr{y}:
      U32.is_eq(x, y)

def char_eq(c: Char, p: Char) -> Bool:
  match c:
    case Chr{x}:
      char_eq.num(x, p)

def starts_with(+s: String, +pre: String) -> Bool:
  match s:
    case SNil{}:
      match pre:
        case SNil{}:
          True{}
        case SCon{_, _}:
          False{}
    case SCon{c1, rest}:
      match pre:
        case SNil{}:
          True{}
        case SCon{p1, pret}:
          andb(char_eq(c1, p1), starts_with(rest, pret))

def string_bytes.go(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      rev_bytes(acc, Nil{})
    case SCon{Chr{code}, rest}:
      string_bytes.go(rest, Con{code, acc})
    case SCon{_, rest}:
      string_bytes.go(rest, Con{255, acc})

def string_bytes(+s: String) -> +List<U32>:
  string_bytes.go(s, Nil{})

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def topic_bytes_ok(+bs: +List<U32>) -> Bool:
  andb(Common.utf8_validate(bs), at_least_n(1n, bs))

def host_scheme_ok(+host: String) -> Bool:
  or_bool(starts_with(host, "https://"), or_bool(starts_with(host, "http://localhost:"), starts_with(host, "http://127.0.0.1:")))

def host_url_ok(+host: String) -> Bool:
  andb(at_least_n(8n, string_bytes(host)), host_scheme_ok(host))

# ==============================================================================
# BRC-136 (Block-Anchored Overlay Synchronization via BASM) — TBA boundary
# ==============================================================================

type Tba is Data:
  Tba{topic: +List<U32>, block_height: U32, block_hash: +List<U32>, basm_root: +List<U32>, admitted_count: U64.U64}

type TipAnchorRequest is Data:
  TipAnchorRequest{topic: +List<U32>, tip_height: U32}

type TipAnchorResponse is Data:
  TipAnchorResponse{topic: +List<U32>, tip_height: U32, tac: +List<U32>}

type TbaOk is Data:
  TbaOk{}

type TbaMatch is Data:
  TbaSame{}
  TbaDifferent{}

def internal_to_display(+h: +List<U32>) -> +List<U32>:
  rev_bytes(h, Nil{})

def display_to_internal(+h: +List<U32>) -> +List<U32>:
  rev_bytes(h, Nil{})

def tba_matches(+a: Tba, +b: Tba) -> Bool:
  match a:
    case Tba{ta, ha, bha, ra, ca}:
      match b:
        case Tba{tb, hb, bhb, rb, cb}:
          andb(andb(bytes_eq(ta, tb), U32.is_eq(ha, hb)), andb(bytes_eq(bha, bhb), andb(bytes_eq(ra, rb), u64_eq(ca, cb))))

def u64_from_nat_lo(+n: Nat) -> U64.U64:
  U64.U64{U32.from_nat(n), 0}

def list_len_simple.go(+xs: +List<U32>, +acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      list_len_simple.go(t, (acc + 1n : Nat))

def list_len_simple(+xs: +List<U32>) -> Nat:
  list_len_simple.go(xs, 0n)

def list_len_u64(+xs: +List<U32>) -> U64.U64:
  u64_from_nat_lo(list_len_simple(xs))

def tba_bytes(+t: Tba) -> +List<U32>:
  match t:
    case Tba{topic, block_height, block_hash, basm_root, admitted_count}:
      List.append(&2, U32, CompactSize.encode(list_len_u64(topic)), List.append(&2, U32, topic, List.append(&2, U32, put_u32_le(block_height), List.append(&2, U32, block_hash, List.append(&2, U32, basm_root, CompactSize.encode(admitted_count))))))

def encode_tba.basm(r_ok: Bool, +t: Tba) -> Result<&2, &2, SyncError, +List<U32>>:
  match r_ok:
    case False{}:
      Fail{HashLength{}}
    case True{}:
      Done{tba_bytes(t)}

def encode_tba.root(h_ok: Bool, r_ok: Bool, +t: Tba) -> Result<&2, &2, SyncError, +List<U32>>:
  match h_ok:
    case False{}:
      Fail{HashLength{}}
    case True{}:
      encode_tba.basm(r_ok, t)

def encode_tba.go(t_ok: Bool, h_ok: Bool, r_ok: Bool, +t: Tba) -> Result<&2, &2, SyncError, +List<U32>>:
  match t_ok:
    case False{}:
      Fail{TopicEncoding{}}
    case True{}:
      encode_tba.root(h_ok, r_ok, t)

def encode_tba(+t: Tba) -> Result<&2, &2, SyncError, +List<U32>>:
  match t:
    case Tba{topic, block_height, block_hash, basm_root, admitted_count}:
      +t_ok = topic_bytes_ok(topic)
      +h_ok = exactly_n(32n, block_hash)
      +r_ok = exactly_n(32n, basm_root)
      encode_tba.go(t_ok, h_ok, r_ok, t)

def decode_end.chk(+topic: +List<U32>, height: U32, block_hash: +List<U32>, basm_root: +List<U32>, count: U64.U64, n: Nat) -> Result<&2, &2, SyncError, Tba>:
  match n:
    case 0n:
      Done{Tba{topic, height, block_hash, basm_root, count}}
    case 1n+_:
      Fail{ExcessBytes{}}

def decode_end(+topic: +List<U32>, height: U32, block_hash: +List<U32>, basm_root: +List<U32>, count: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  decode_end.chk(topic, height, block_hash, basm_root, count, Cursor.remaining(rest))

# ==============================================================================
# BRC-88 (SHIP/SLAP) — advertisement propagation boundary
#
# Wire records carry ONLY the token fields defined by the BRC; node-local
# AdvertiserState is kept strictly separate. The output admission path
# verifies the locking key and the field signature.
# ==============================================================================

def decode_count3(+topic: +List<U32>, height: U32, block_hash: +List<U32>, basm_root: +List<U32>, compact: CompactSize.CompactOut) -> Result<&2, &2, SyncError, Tba>:
  match compact:
    case CompactSize.CompactOut{value, rest}:
      decode_end(topic, height, block_hash, basm_root, value, rest)

def decode_count2(+topic: +List<U32>, height: U32, block_hash: +List<U32>, basm_root: +List<U32>, r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, SyncError, Tba>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{compact}:
      decode_count3(topic, height, block_hash, basm_root, compact)

def decode_count(+topic: +List<U32>, height: U32, block_hash: +List<U32>, basm_root: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  decode_count2(topic, height, block_hash, basm_root, CompactSize.decode(rest))

def decode_root3(+topic: +List<U32>, height: U32, block_hash: +List<U32>, ex: Cursor.CursorExact) -> Result<&2, &2, SyncError, Tba>:
  match ex:
    case Cursor.CursorExact{bytes, rest}:
      decode_count(topic, height, block_hash, bytes, rest)

def decode_root2(+topic: +List<U32>, height: U32, block_hash: +List<U32>, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, SyncError, Tba>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{ex}:
      decode_root3(topic, height, block_hash, ex)

def decode_root(+topic: +List<U32>, height: U32, block_hash: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  decode_root2(topic, height, block_hash, Cursor.read_exact(4294967295, 32, rest))

def decode_hash3(+topic: +List<U32>, height: U32, ex: Cursor.CursorExact) -> Result<&2, &2, SyncError, Tba>:
  match ex:
    case Cursor.CursorExact{bytes, rest}:
      decode_root(topic, height, bytes, rest)

def decode_hash2(+topic: +List<U32>, height: U32, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, SyncError, Tba>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{ex}:
      decode_hash3(topic, height, ex)

def decode_hash(+topic: +List<U32>, height: U32, rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  decode_hash2(topic, height, Cursor.read_exact(4294967295, 32, rest))

def decode_height3(+topic: +List<U32>, cu: Cursor.CursorU32) -> Result<&2, &2, SyncError, Tba>:
  match cu:
    case Cursor.CursorU32{value, rest}:
      decode_hash(topic, value, rest)

def decode_height2(+topic: +List<U32>, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, SyncError, Tba>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{cu}:
      decode_height3(topic, cu)

def decode_height(+topic: +List<U32>, m: Maybe<Cursor.Cursor>) -> Result<&2, &2, SyncError, Tba>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{cursor}:
      decode_height2(topic, Cursor.read_u32_le(cursor))

def decode_topic.check2(ok: Bool, +topic: +List<U32>, +rest_bytes: +List<U32>) -> Result<&2, &2, SyncError, Tba>:
  match ok:
    case False{}:
      Fail{TopicEncoding{}}
    case True{}:
      decode_height(topic, Cursor.new_cursor(rest_bytes))

def decode_topic.check(+topic: +List<U32>, +rest_bytes: +List<U32>) -> Result<&2, &2, SyncError, Tba>:
  decode_topic.check2(topic_bytes_ok(topic), topic, rest_bytes)

def decode_topic.pair(pair: (+List<U32> & +List<U32>)) -> Result<&2, &2, SyncError, Tba>:
  match pair:
    case (topic, rest_bytes):
      decode_topic.check(topic, rest_bytes)

def decode_topic.fits(+bytes: +List<U32>, +lo: U32, +ok: Bool) -> Result<&2, &2, SyncError, Tba>:
  match ok:
    case False{}:
      Fail{Truncated{}}
    case True{}:
      decode_topic.pair(Cursor.split_take(lo, bytes))

def decode_topic.take(+lo: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  match rest:
    case Cursor.Cursor{bytes}:
      decode_topic.fits(bytes, lo, Cursor.fits(bytes, lo))

def decode_topic.hi.chk(+hi: U32, +lo: U32, +rest: Cursor.Cursor, zero: Bool) -> Result<&2, &2, SyncError, Tba>:
  match zero:
    case False{}:
      Fail{Truncated{}}
    case True{}:
      decode_topic.take(lo, rest)

def decode_topic.hi(+hi: U32, +lo: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  decode_topic.hi.chk(hi, lo, rest, U32.is_eq(hi, 0))

def decode_topic(value: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, SyncError, Tba>:
  match value:
    case U64.U64{lo, hi}:
      decode_topic.hi(hi, lo, rest)

def decode_varint3(compact: CompactSize.CompactOut) -> Result<&2, &2, SyncError, Tba>:
  match compact:
    case CompactSize.CompactOut{value, rest}:
      decode_topic(value, rest)

def decode_varint2(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, SyncError, Tba>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{compact}:
      decode_varint3(compact)

def decode_varint(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, SyncError, Tba>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{cursor}:
      decode_varint2(CompactSize.decode(cursor))

def decode_tba(+bs: +List<U32>) -> Result<&2, &2, SyncError, Tba>:
  decode_varint(Cursor.new_cursor(bs))

# BRC-136 canonical JSON uses display-order hashes. The binary form and
# the verified anchor both hold the hashes in internal byte order.
type TbaJsonError is Data:
  TbaJsonMalformed{}
  TbaJsonLimit{}
  TbaJsonShape{error: SyncError}

def tba_json_read(~a: Data, parsed: Result<&2, &2, Json.CapabilityError, a>) -> Result<&2, &2, TbaJsonError, a>:
  match parsed:
    case Done{value}: Done{value}
    case Fail{Json.CapabilityResourceLimit{}}: Fail{TbaJsonLimit{}}
    case Fail{_}: Fail{TbaJsonMalformed{}}

def tba_json_count(field: Maybe<&2, Json.PacketJson>) -> Result<&2, &2, Json.CapabilityError, U64.U64>:
  match field:
    case Some{Json.PacketInteger{Json.PacketJsonInteger{count, False{}}}}: Done{count}
    case _: Fail{Json.CapabilityJsonInvalid{}}

def tba_json_utf8(parsed: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, TbaJsonError, +List<U32>>:
  match parsed:
    case Done{value}: Done{value}
    case Fail{_}: Fail{TbaJsonShape{TopicEncoding{}}}

def tba_json_anchor(topic_ok: Bool, hashes_ok: Bool, anchor: Tba) -> Result<&2, &2, TbaJsonError, Tba>:
  match topic_ok hashes_ok:
    case False{} _: Fail{TbaJsonShape{TopicEncoding{}}}
    case True{} False{}: Fail{TbaJsonShape{HashLength{}}}
    case True{} True{}: Done{anchor}

def tba_json_body(+members: +List<Json.PacketMember>) -> Result<&2, &2, TbaJsonError, Tba>:
  do Result<&2, &2, TbaJsonError, Tba>:
    _ : Unit <- tba_json_read(Unit, Json.capability_require(Json.capability_closed(members, ["topic", "blockHeight", "blockHash", "basmRoot", "admittedCount"]), Json.CapabilityJsonInvalid{}))
    name : String <- tba_json_read(String, Json.capability_text_field(members, "topic"))
    height : U32 <- tba_json_read(U32, Json.capability_u32(Json.packet_json_member(members, "blockHeight")))
    +block : +List<U32> <- tba_json_read(+List<U32>, Json.capability_hex(members, "blockHash"))
    +root : +List<U32> <- tba_json_read(+List<U32>, Json.capability_hex(members, "basmRoot"))
    count : U64.U64 <- tba_json_read(U64.U64, tba_json_count(Json.packet_json_member(members, "admittedCount")))
    +topic : +List<U32> <- tba_json_utf8(Common.utf8_encode(Json.json_codepoints(name)))
    anchor : Tba <- tba_json_anchor(topic_bytes_ok(topic), Common.hash32_ok(block) && Common.hash32_ok(root),
      Tba{topic, height, display_to_internal(block), display_to_internal(root), count})
    return anchor

def decode_tba_json.fits(allowed: Bool, wire: +List<U32>) -> Result<&2, &2, TbaJsonError, Tba>:
  match allowed:
    case False{}: Fail{TbaJsonLimit{}}
    case True{}:
      do Result<&2, &2, TbaJsonError, Tba>:
        members : +List<Json.PacketMember> <- tba_json_read(+List<Json.PacketMember>,
          Json.capability_json_result.r(+List<Json.PacketMember>, Json.packet_json_body_utf8(Json.PacketBrc192{}, Common.utf8_decode(wire))))
        anchor : Tba <- tba_json_body(members)
        return anchor

def decode_tba_json(+wire: +List<U32>) -> Result<&2, &2, TbaJsonError, Tba>:
  decode_tba_json.fits(notb(Validated.count_at_least(8193n, wire)), wire)

type ShipToken is Data:
  ShipToken{identity_key: +List<U32>, host_base_url: String, topic: String}

type SlapToken is Data:
  SlapToken{identity_key: +List<U32>, host_base_url: String, service: String}

type AdvertiserState is Data:
  AdvertiserState{txid_ref: +List<U32>, host_base_url: String, generation: U32, last_advertised: Maybe<&2, U32>}

type ShipTokenOk is Data:
  ShipTokenOk{}

# --- token validation chains ---

def ship_token_ok.topic(topic_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match topic_ok:
    case False{}:
      Fail{TopicPrefix{}}
    case True{}:
      Done{ShipTokenOk{}}

def ship_token_ok.url(url_ok: Bool, topic_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match url_ok:
    case False{}:
      Fail{HostUrlRule{}}
    case True{}:
      ship_token_ok.topic(topic_ok)

def ship_token_ok.go(id_ok: Bool, url_ok: Bool, topic_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match id_ok:
    case False{}:
      Fail{IdentityKeyLength{}}
    case True{}:
      ship_token_ok.url(url_ok, topic_ok)

def ship_token_ok(+t: ShipToken) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match t:
    case ShipToken{identity_key, host_base_url, topic}:
      +id_ok = exactly_n(33n, identity_key)
      +url_ok = host_url_ok(host_base_url)
      +topic_ok = starts_with_tm(topic)
      ship_token_ok.go(id_ok, url_ok, topic_ok)

def slap_token_ok.service(service_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match service_ok:
    case False{}:
      Fail{ServicePrefix{}}
    case True{}:
      Done{ShipTokenOk{}}

def slap_token_ok.url(url_ok: Bool, service_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match url_ok:
    case False{}:
      Fail{HostUrlRule{}}
    case True{}:
      slap_token_ok.service(service_ok)

def slap_token_ok.go(id_ok: Bool, url_ok: Bool, service_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match id_ok:
    case False{}:
      Fail{IdentityKeyLength{}}
    case True{}:
      slap_token_ok.url(url_ok, service_ok)

def slap_token_ok(+t: SlapToken) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match t:
    case SlapToken{identity_key, host_base_url, service}:
      +id_ok = exactly_n(33n, identity_key)
      +url_ok = host_url_ok(host_base_url)
      +service_ok = starts_with_ls(service)
      slap_token_ok.go(id_ok, url_ok, service_ok)

def tip_anchor_response_ok.tac(tac_ok: Bool) -> Result<&2, &2, SyncError, TbaOk>:
  match tac_ok:
    case False{}:
      Fail{HashLength{}}
    case True{}:
      Done{TbaOk{}}

def tip_anchor_response_ok.go(+t_ok: Bool, +tac_ok: Bool) -> Result<&2, &2, SyncError, TbaOk>:
  match t_ok:
    case False{}:
      Fail{TopicEncoding{}}
    case True{}:
      tip_anchor_response_ok.tac(tac_ok)

def tip_anchor_response_ok(+r: TipAnchorResponse) -> Result<&2, &2, SyncError, TbaOk>:
  match r:
    case TipAnchorResponse{topic, tip_height, tac}:
      tip_anchor_response_ok.go(topic_bytes_ok(topic), exactly_n(32n, tac))

def advertiser_state_ok.txid(txid_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match txid_ok:
    case False{}:
      Fail{HashLength{}}
    case True{}:
      Done{ShipTokenOk{}}

# ==============================================================================
# Host ports
# ==============================================================================

def advertiser_state_ok.go(url_ok: Bool, txid_ok: Bool) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match url_ok:
    case False{}:
      Fail{HostUrlRule{}}
    case True{}:
      advertiser_state_ok.txid(txid_ok)

def advertiser_state_ok(+s: AdvertiserState) -> Result<&2, &2, SyncError, ShipTokenOk>:
  match s:
    case AdvertiserState{txid_ref, host_base_url, generation, last_advertised}:
      +url_ok = host_url_ok(host_base_url)
      +txid_ok = exactly_n(32n, txid_ref)
      advertiser_state_ok.go(url_ok, txid_ok)

type AuthenticatedAnnouncement is Data:
  AuthenticatedShip{token: ShipToken}
  AuthenticatedSlap{token: SlapToken}

def admit_discovery_output.verified(r: Result<&2, &2, Advert.DiscoveryError, Advert.VerifiedDiscovery>) -> Result<&2, &2, Advert.DiscoveryError, AuthenticatedAnnouncement>:
  match r:
    case Fail{error}: Fail{error}
    case Done{Advert.VerifiedDiscovery{Advert.Ship{}, identity, url, name, _}}:
      Done{AuthenticatedShip{ShipToken{identity, url, name}}}
    case Done{Advert.VerifiedDiscovery{Advert.Slap{}, identity, url, name, _}}:
      Done{AuthenticatedSlap{SlapToken{identity, url, name}}}

def admit_discovery_output.amount(amount: Result<&2, &2, TBytes.TxWireError, U64.U64>, kind: Advert.DiscoveryKind, mode: Advert.DiscoveryVerification, local_http: Bool, script: +List<U32>) -> Result<&2, &2, Advert.DiscoveryError, AuthenticatedAnnouncement>:
  match amount:
    case Fail{_}: Fail{Advert.InvalidDiscoveryValue{}}
    case Done{satoshis}:
      admit_discovery_output.verified(Advert.verify_discovery_advert(kind, mode, local_http, satoshis, script))

# Topic policy can use this with a transaction output from the admission
# pipeline. The announcement says which service the authenticated signer claims.
def admit_discovery_output(kind: Advert.DiscoveryKind, mode: Advert.DiscoveryVerification, local_http: Bool, +output: TBytes.TxOutBytes) -> Result<&2, &2, Advert.DiscoveryError, AuthenticatedAnnouncement>:
  match output:
    case TBytes.TxOutBytes{_, script}:
      admit_discovery_output.amount(TBytes.sat64(output), kind, mode, local_http, script)

# BRC-136. Leaves retain their original in-block offsets and internal-order
# digests. The caller supplies the subset admitted by its topic manager.
type AdmittedTx is Data:
  AdmittedTx{offset: U64.U64, txid: +List<U32>}

type BasmSummary is Data:
  BasmSummary{root: +List<U32>, count: U64.U64}

type BasmError is Data:
  BasmMalformedTxid{}
  BasmInvalidOrder{}
  BasmCountOverflow{}
  BasmMalformedAnchor{}
  BasmAnchorMismatch{}
  BasmBadBlock{}
  BasmUnexpectedProof{}
  BasmMissingProof{}
  BasmMissingMember{}
  BasmBumpFailure{error: Bump.BumpError}
  BasmSpvFailure{error: Spv.SpvError}
  BasmUntrustedAnchor{}
  BasmTacWrongPosition{}

type VerifiedTba is Data:
  VerifiedTba{anchor: Tba, members: +List<AdmittedTx>}

def basm_zero_hash() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def basm_ordered(previous: Maybe<&2, U64.U64>, offset: U64.U64) -> Bool:
  match previous:
    case None{}: True{}
    case Some{old}: Common.u64_lt(old, offset)

def basm_require(ok: Bool, error: BasmError) -> Result<&2, &2, BasmError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def basm_count(r: Result<&2, &2, Common.Diagnostic, U64.U64>) -> Result<&2, &2, BasmError, U64.U64>:
  match r:
    case Fail{_}: Fail{BasmCountOverflow{}}
    case Done{count}: Done{count}

type BasmLeaves is Data:
  BasmLeaves{txids: +List<+List<U32>>, count: U64.U64}

def basm_leaves(entries: +List<AdmittedTx>, previous: Maybe<&2, U64.U64>, count: U64.U64, reversed: +List<+List<U32>>) -> Result<&2, &2, BasmError, BasmLeaves>:
  match entries:
    case Nil{}: Done{BasmLeaves{List.reverse(&2, +List<U32>, reversed), count}}
    case AdmittedTx{+offset, +txid} <> tail:
      do Result<&2, &2, BasmError, BasmLeaves>:
        _ : Unit <- basm_require(Common.hash32_ok(txid), BasmMalformedTxid{})
        _ : Unit <- basm_require(basm_ordered(previous, offset), BasmInvalidOrder{})
        n : U64.U64 <- basm_count(Common.u64_add_checked(count, U64.U64{1, 0}))
        leaves : BasmLeaves <- basm_leaves(tail, Some{offset}, n, txid <> reversed)
        return leaves

def basm_merkle_root(root: Maybe<+List<U32>>) -> +List<U32>:
  match root:
    case None{}: basm_zero_hash()
    case Some{hash}: hash

def basm_summarize(leaves: BasmLeaves) -> BasmSummary:
  match leaves:
    case BasmLeaves{txids, count}: BasmSummary{basm_merkle_root(Tree.root_seq_of(txids)), count}

def basm_summary(entries: +List<AdmittedTx>) -> Result<&2, &2, BasmError, BasmSummary>:
  do Result<&2, &2, BasmError, BasmSummary>:
    leaves : BasmLeaves <- basm_leaves(entries, None{}, U64.U64{0, 0}, Nil{})
    return basm_summarize(leaves)

def basm_leaf_cmp(proof: +List<Bump.Leaf>, claims: +List<AdmittedTx>) -> Cmp:
  match proof claims:
    case Con{Bump.Leaf{offset, _, _}, _} Con{AdmittedTx{wanted, _}, _}: U64.cmp_u64(offset, wanted)
    case _ _: GT{}

def basm_members_proved(proof: +List<Bump.Leaf>, +claims: +List<AdmittedTx>, c: Cmp) -> Bool:
  match proof claims c:
    case _ Nil{} _: True{}
    case Nil{} _ _: False{}
    case Con{_, +tail} _ LT{}:
      basm_members_proved(tail, claims, basm_leaf_cmp(tail, claims))
    case Con{Bump.Leaf{_, flag, hash}, +tail} Con{AdmittedTx{_, txid}, +rest} EQ{}:
      U32.is_eq(flag, Bump.flag_txid()) && Common.bytes_eq(hash, txid) &&
        basm_members_proved(tail, rest, basm_leaf_cmp(tail, rest))
    case _ _ GT{}: False{}

def basm_spv(r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>) -> Result<&2, &2, BasmError, Unit>:
  match r:
    case Fail{error}: Fail{BasmSpvFailure{error}}
    case Done{Spv.UntrustedAnchor{}}: Fail{BasmUntrustedAnchor{}}
    case Done{Spv.VerifiedHeaderChain{_}}: Done{Unit{}}

def basm_verified_block(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, block_hash: +List<U32>) -> Result<&2, &2, BasmError, Unit>:
  match r:
    case Fail{error}: Fail{BasmSpvFailure{error}}
    case Done{header}: basm_require(Common.bytes_eq(Spv.header_id(header), block_hash), BasmBadBlock{})

def basm_proof_levels(levels: +List<+List<Bump.Leaf>>, +entries: +List<AdmittedTx>) -> Bool:
  match levels:
    case Nil{}: False{}
    case +leaves <> _:
      basm_members_proved(leaves, entries, basm_leaf_cmp(leaves, entries))

def basm_bump_check(parsed: Result<&2, &2, Bump.BumpError, Bump.Bump>, +height: U64.U64, entries: +List<AdmittedTx>, view: Spv.ChainView) -> Result<&2, &2, BasmError, Unit>:
  match parsed:
    case Fail{error}: Fail{BasmBumpFailure{error}}
    case Done{+proof}:
      match proof:
        case Bump.Bump{block_height, _, levels}:
          do Result<&2, &2, BasmError, Unit>:
            _ : Unit <- basm_require(u64_eq(height, block_height) && basm_proof_levels(levels, entries), BasmMissingMember{})
            validated : Unit <- basm_spv(Spv.spv_verify_pow(proof, view))
            return validated

def basm_evidence(entries: +List<AdmittedTx>, proof: Maybe<&2, +List<U32>>, +height: U64.U64, block: Spv.BlockHeader, +view: Spv.ChainView) -> Result<&2, &2, BasmError, Unit>:
  match entries proof block view:
    case Nil{} None{} Spv.BlockHeader{_, _, root, _, _, _} Spv.ChainView{anchor, base, headers}:
      basm_spv(Spv.spv_pow.start(anchor, base, headers, height, root))
    case Nil{} Some{_} _ _: Fail{BasmUnexpectedProof{}}
    case _ None{} _ _: Fail{BasmMissingProof{}}
    case _ Some{bytes} _ _: basm_bump_check(Bump.parse_bump(bytes), height, entries, view)

def basm_matches(given: BasmSummary, root: +List<U32>, count: U64.U64) -> Bool:
  match given:
    case BasmSummary{computed, actual}: Common.bytes_eq(computed, root) && u64_eq(actual, count)

# The block argument selects a Merkle root. The actual block ID must match
# the anchored view at the claimed height, even if another block has that root.
def verify_tba(+anchor: Tba, +entries: +List<AdmittedTx>, proof: Maybe<&2, +List<U32>>, +block: Spv.BlockHeader, +view: Spv.ChainView) -> Result<&2, &2, BasmError, VerifiedTba>:
  match anchor block view:
    case Tba{topic, h, +block_hash, +root, count} Spv.BlockHeader{_, _, merkle, _, _, _} Spv.ChainView{_, base, headers}:
      do Result<&2, &2, BasmError, VerifiedTba>:
        +height : U64.U64 = U64.U64{h, 0}
        _ : Unit <- basm_require(topic_bytes_ok(topic) && Common.hash32_ok(block_hash) && Common.hash32_ok(root), BasmMalformedAnchor{})
        actual : BasmSummary <- basm_summary(entries)
        _ : Unit <- basm_require(basm_matches(actual, root, count), BasmAnchorMismatch{})
        _ : Unit <- basm_verified_block(Spv.bind_root(headers, base, height, merkle), block_hash)
        _ : Unit <- basm_evidence(entries, proof, height, block, view)
        return VerifiedTba{anchor, entries}
    case _ _ Spv.CanonicalChainView{_}: Fail{BasmMalformedAnchor{}}

type TacState is Data:
  TacState{topic: +List<U32>, next_height: Maybe<&2, U32>, digest: +List<U32>}

def begin_tac(topic: +List<U32>, first_height: U32) -> TacState:
  TacState{topic, Some{first_height}, basm_zero_hash()}

def tac_next_height(height: U32, maximum: Bool) -> Maybe<&2, U32>:
  match maximum:
    case True{}: None{}
    case False{}: Some{U32.add(height, 1)}

def advance_tac(state: TacState, checked: VerifiedTba) -> Result<&2, &2, BasmError, TacState>:
  match state checked:
    case TacState{+topic, Some{expected}, +previous} VerifiedTba{Tba{selected, +height, block_hash, root, _}, _}:
      do Result<&2, &2, BasmError, TacState>:
        _ : Unit <- basm_require(Common.hash32_ok(previous) && Common.bytes_eq(topic, selected) && U32.is_eq(expected, height), BasmTacWrongPosition{})
        next : Maybe<&2, U32> = tac_next_height(height, U32.is_eq(height, 4294967295))
        return TacState{topic, next, Hash.hash256(List.append(&2, U32, previous, List.append(&2, U32, block_hash, root)))}
    case _ _: Fail{BasmTacWrongPosition{}}

type BasmDifference is Data:
  BasmDifference{missing_locally: +List<AdmittedTx>, missing_remotely: +List<AdmittedTx>}

def basm_difference_order(local: +List<AdmittedTx>, remote: +List<AdmittedTx>) -> Cmp:
  match local remote:
    case Con{AdmittedTx{left, _}, _} Con{AdmittedTx{right, _}, _}: U64.cmp_u64(left, right)
    case _ _: EQ{}

def basm_difference_add_remote(entry: AdmittedTx, different: BasmDifference) -> BasmDifference:
  match different:
    case BasmDifference{local, remote}: BasmDifference{local, entry <> remote}

def basm_difference_add_local(entry: AdmittedTx, different: BasmDifference) -> BasmDifference:
  match different:
    case BasmDifference{local, remote}: BasmDifference{entry <> local, remote}

def basm_difference(+local: +List<AdmittedTx>, +remote: +List<AdmittedTx>, order: Cmp) -> Result<&2, &2, BasmError, BasmDifference>:
  match local remote order:
    case Nil{} _ _: Done{BasmDifference{remote, Nil{}}}
    case _ Nil{} _: Done{BasmDifference{Nil{}, local}}
    case Con{entry, +tail} _ LT{}:
      do Result<&2, &2, BasmError, BasmDifference>:
        different : BasmDifference <- basm_difference(tail, remote, basm_difference_order(tail, remote))
        return basm_difference_add_remote(entry, different)
    case _ Con{entry, +tail} GT{}:
      do Result<&2, &2, BasmError, BasmDifference>:
        different : BasmDifference <- basm_difference(local, tail, basm_difference_order(local, tail))
        return basm_difference_add_local(entry, different)
    case Con{AdmittedTx{_, left}, +a} Con{AdmittedTx{_, right}, +b} EQ{}:
      do Result<&2, &2, BasmError, BasmDifference>:
        _ : Unit <- basm_require(Common.bytes_eq(left, right), BasmAnchorMismatch{})
        different : BasmDifference <- basm_difference(a, b, basm_difference_order(a, b))
        return different

def reconcile_tba(local: VerifiedTba, remote: VerifiedTba) -> Result<&2, &2, BasmError, BasmDifference>:
  match local remote:
    case VerifiedTba{Tba{lt, lh, lb, _, _}, +left} VerifiedTba{Tba{rt, rh, rb, _, _}, +right}:
      do Result<&2, &2, BasmError, BasmDifference>:
        _ : Unit <- basm_require(Common.bytes_eq(lt, rt) && U32.is_eq(lh, rh) && Common.bytes_eq(lb, rb), BasmAnchorMismatch{})
        different : BasmDifference <- basm_difference(left, right, basm_difference_order(left, right))
        return different

type SyncPortAvailability is Data:
  SyncUnavailable{}
  SyncAvailable{}

def token_admit_availability() -> SyncPortAvailability:
  SyncAvailable{}

def sparse_tree_availability() -> SyncPortAvailability:
  SyncAvailable{}

def reconcile_availability() -> SyncPortAvailability:
  # The peer exchange driver is a host port. reconcile_tba is the pure step.
  SyncUnavailable{}

def anchor_verify_availability() -> SyncPortAvailability:
  SyncAvailable{}

def sync_port_str(+p: SyncPortAvailability) -> String:
  match p:
    case SyncUnavailable{}:
      "unavailable"
    case SyncAvailable{}:
      "available"
