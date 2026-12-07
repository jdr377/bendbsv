import Base
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/bytes.bend as Bytes
import ../wallet/amounts.bend as Amounts
import ./common.bend as Common

# ==============================================================================
# Outpoint / origin / provenance-remittance records for the 1Sat Ordinals
# family (bsv-plan-cat-ordinal-provenance)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/tokens/0045.md   BRC-45  (UTXOs as Bitcoin tokens; scope)
#   ReferenceRepos/BRCs/tokens/0147.md   BRC-147 (1Sat basket profile, basket `1sat`)
#   ReferenceRepos/BRCs/tokens/0150.md   BRC-150 (provenance remittance, schema v2)
#   ReferenceRepos/BRCs/tokens/0159.md   BRC-159 (origin & outpoint theory)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction (interop evidence only)
#
# WHAT THIS MODULE IS
#   The named, typed boundary for:
#     1. Outpoints in their two interoperable string forms and in binary form:
#          <64 hex><_><decimal vout>   ("underscore", common in 1Sat tooling)
#          <64 hex><.><decimal vout>   ("dot", common in BRC-100 / overlay APIs)
#        BRC-159 requires implementations that accept external references to
#        treat the two forms as equal after normalization. Both forms are
#        parsed here to the SAME Outpoint record; comparisons go through the
#        record, never through the raw string. vout is a non-negative decimal
#        integer that travels as U32; a value >= 2^32 is rejected here rather
#        than wrapped. The hex case is accepted (BRC text does not pin hex
#        case for outpoint strings); no case normalization is applied or
#        needed because equality is on parsed bytes.
#        The canonical-decimal rule: no leading zeros, except the single
#        character "0" itself (AMBIGUITY A3 in the ledger).
#     2. Origin claims: an OriginClaim is a typed record wrapping the
#        outpoint the caller CLAIMS is the chain origin. A claim is data,
#        never proof. The proof that a tip's origin is what it claims lives
#        in the provenance remittance (this module, structural part) and in
#        the separate graph validator (ancestry part); it is never inferred
#        from parse success here.
#     3. Single-satoshi identity fields: SatOutput carries the satoshis as a
#        checked two-word U64 and enforces exactly 1 satoshi (BRC-147
#        eligibility rule 1 / BRC-159 token definition).
#     4. Provenance remittances (BRC-150, schema v2): the `provenance` field
#        of the basket profile's customInstructions JSON object. This module
#        checks the STRUCTURAL contract only: v === 2, origin/tip/path
#        elements are well-formed outpoints, path is nonempty, tip === the
#        first path element, origin === the last, and beefB64 is canonical
#        RFC 4648 base64 that decodes to at least one byte.
#     5. Basket remittances (BRC-147 customInstructions for basket `1sat`):
#        origin / content must be well-formed outpoints when present (the
#        BRC pins underscore form for writers; this reader normalizes both
#        forms per BRC-147's reader rule), name / app are opaque case-
#        preserving strings (BRC-147), and an embedded provenance object is
#        validated by the same v2 structural check (section 5).
#
# WHAT THIS MODULE IS NOT (delegated, never reimplemented here)
#   * Ancestry / sat-ordering validation on a path hop, BEEF / AtomicBEEF
#     structural checks, the "Finding origin from an outpoint" walk, the
#     tip->origin graph: these are the separate GRAPH VALIDATOR's duty
#     (BRC-62/95/96 packages). This module exposes an explicit
#     graph_validator_port_availability() port instead. Never enumerates
#     individual satoshis.
#   * The first `ord` envelope rule on the origin (BRC-150 receiver step 9):
#     that is the inscriptions boundary (bsv-plan-cat-inscriptions). Port:
#     ord_envelope_port_availability().
#   * BEEF merkle header confirmation against a chain tracker
#     (BRC-150 receiver step 10, RECOMMENDED): port chain_tracker_port_availability().
#   * BEEF parsing itself (base64 -> transactions): the graph validator.
#     This module only checks that beefB64 is well-formed canonical base64
#     with at least one decoded byte; it does NOT check that the bytes are a
#     valid BEEF, and it says so.
#   * Sender-side package construction, indexer-assisted discovery,
#     settle-style parent remittance inheritance, burn rules (BRC-159
#     transfer ends at a multi-sat output): host/adapter and wallet-policy
#     duties.
#   * Permissioning, basket grants, tags (BRC-46), payment separation: the
#     wallet's job, out of scope here.
#
# EFFECTS
#   Every externally performed operation (ancestry graph validation,
#   envelope parse at the origin, header confirmation) is an explicit typed
#   port whose availability this module reports as Unavailable. No
#   caller-supplied booleans ever stand in for those operations.
#
# NUMERIC CONTRACT
#   vout travels as U32 (JSON-number bound 2^32-1 enforced at the text
#   boundary). Satoshi values travel as checked two-word U64. No Nat is used
#   as a value; Nat only as a structural count over type-bounded lists.
# ==============================================================================

type OrdinalError is Data:
  BadTxid{}                # txid must be exactly 32 bytes
  BadOutpointText{}        # <64 hex><_|.><canonical decimal U32 vout> required; anything else rejected
  BadPath{}                # provenance path: empty, unparseable element, tip != path[0], origin != path[last]
  UnsupportedVersion{}     # provenance v !== 2 (BRC-150: non-2 is not a conforming v2 package)
  BadBeefBase64{}          # beefB64 is not canonical RFC 4648 base64, or decodes to zero bytes
  BadOneSatoshi{}          # satoshis field is not exactly 1 (checked two-word U64)
  Bad1SatBasket{}          # basket name is not exactly `1sat` after the BRC-46 normalization rule
  BadRemittance{}          # customInstructions origin/content present but not a well-formed outpoint, or embedded provenance invalid
  MissingDependency{}

type Outpoint is Data:
  Outpoint{txid: +List<U32>, vout: U32}

type OriginClaim is Data:
  OriginClaim{outpoint: Outpoint}

type SatOutput is Data:
  SatOutput{txid: +List<U32>, vout: U32, satoshis: U64.U64}

# BRC-150 schema v2 `provenance` object, as carried by customInstructions.
# Outpoint fields travel as strings (the JSON boundary carries strings);
# they are parsed and compared by the validators below.
type Provenance is Data:
  Provenance{v: U32, origin: String, tip: String, path: +List<String>, beef_b64: String, +content_type: Maybe<&2, String>}

# BRC-147 customInstructions object shape for basket `1sat`, restricted to
# the display/provenance contract. name and app are opaque case-preserving
# strings; origin/content are outpoint strings (any form accepted on read;
# writers MUST use underscore form); provenance is the BRC-150 v2 object
# when present.
type BasketRemittance is Data:
  BasketRemittance{+origin: Maybe<&2, String>, +content: Maybe<&2, String>, +name: Maybe<&2, String>, +app: Maybe<&2, String>, +provenance: Maybe<&2, Provenance>}

# Result of scanning the provenance path in one pass.
type PathScan is Data:
  PathScan{count: Nat, parse_ok: Bool, +head: Maybe<&2, String>, +last: Maybe<&2, String>, all: +List<String>}

# Result of parsing the decimal vout tail of an outpoint string.
type VoutScan is Data:
  VoutScan{count: Nat, value: U32, first_zero: Bool, ok: Bool}

# Threaded results for the optional remittance fields (values flow through,
# checks are not re-derived).
type OutpointGate is Data:
  OutpointGate{ok: Bool, +value: Maybe<&2, String>}

type ProvenanceGate is Data:
  ProvenanceGate{ok: Bool, +value: Maybe<&2, Provenance>}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def count_len_bytes(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      count_len_bytes(t, (acc + 1n : Nat))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, ok: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      ok
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> t1 +y <> t2:
      bytes_eq.go(t1, t2, ok && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def is_dec_digit(+x: U32) -> Bool:
  U32.is_ge(x, 48) && U32.is_le(x, 57)

def is_hex_digit(+x: U32) -> Bool:
  (U32.is_ge(x, 48) && U32.is_le(x, 57)) || (U32.is_ge(x, 97) && U32.is_le(x, 102)) || (U32.is_ge(x, 65) && U32.is_le(x, 70))

# ==============================================================================
# 1. Binary outpoints
# ==============================================================================

def outpoint_eq(+a: Outpoint, +b: Outpoint) -> Bool:
  match a b:
    case Outpoint{txid_a, vout_a} Outpoint{txid_b, vout_b}:
      bytes_eq(txid_a, txid_b) && U32.is_eq(vout_a, vout_b)

def outpoint.go(ok: Bool, +txid: +List<U32>, +vout: U32) -> Result<&2, &2, OrdinalError, Outpoint>:
  match ok:
    case True{}:
      Done{Outpoint{txid, vout}}
    case False{}:
      Fail{BadTxid{}}

def outpoint(+txid: +List<U32>, +vout: U32) -> Result<&2, &2, OrdinalError, Outpoint>:
  outpoint.go(exactly(32n, txid), txid, vout)

# Claimed chain origin. A claim is data, never proof.
def origin_claim.go(+r: Result<&2, &2, OrdinalError, Outpoint>) -> Result<&2, &2, OrdinalError, OriginClaim>:
  match r:
    case Done{o}:
      Done{OriginClaim{o}}
    case Fail{e}:
      Fail{e}

def origin_claim(+txid: +List<U32>, +vout: U32) -> Result<&2, &2, OrdinalError, OriginClaim>:
  origin_claim.go(outpoint(txid, vout))

# ==============================================================================
# 2. String outpoints: <64 hex><_|.><canonical decimal vout>
# ==============================================================================

def string_hex_ok(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          string_hex_ok(rest, ok && is_hex_digit(x))
        case _:
          False{}

type TakeScan is Data:
  TakeScan{hex: String, rest: String, ok: Bool}

def hex.take(n: Nat, +s: String, +acc: String) -> TakeScan:
  match n:
    case 0n:
      TakeScan{acc, s, True{}}
    case 1n+p:
      match s:
        case SCon{c, rest}:
          hex.take(p, rest, acc ++ SCon{c, SNil{}})
        case SNil{}:
          TakeScan{acc, SNil{}, False{}}

def hex_bytes.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, OrdinalError, +List<U32>>:
  match r:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      # Pre-validated hex digits cannot fail here; rejected defensively.
      Fail{BadOutpointText{}}

def hex_bytes(+h: String) -> Result<&2, &2, OrdinalError, +List<U32>>:
  hex_bytes.go(Common.hex_decode(h))

# The vout tail: non-empty, decimal digits only, no leading zeros except the
# single character "0", checked U32 range.
def vout.go(+s: String, +count: Nat, +acc: U32, +first_zero: Bool, +ok: Bool) -> VoutScan:
  match s:
    case SNil{}:
      VoutScan{count, acc, first_zero, ok}
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          vout.go(rest, (count + 1n : Nat),
            U32.add(U32.mul(acc, 10), U32.sub(x, 48)),
            first_zero || (Nat.is_eq(count, 0n) && U32.is_eq(x, 48)),
            ok && is_dec_digit(x) && (U32.is_lt(acc, 429496729) || (U32.is_eq(acc, 429496729) && U32.is_le(U32.sub(x, 48), 5))))
        case _:
          VoutScan{count, acc, first_zero, False{}}

def vout.parse.gate(ok: Bool, value: U32) -> Result<&2, &2, OrdinalError, U32>:
  match ok:
    case True{}:
      Done{value}
    case False{}:
      Fail{BadOutpointText{}}

def vout.parse.test(+count: Nat, +first_zero: Bool, +ok: Bool) -> Bool:
  Nat.is_le(1n, count) && ok && (notb(first_zero) || Nat.is_eq(count, 1n))

def vout.parse.go(scan: VoutScan) -> Result<&2, &2, OrdinalError, U32>:
  match scan:
    case VoutScan{count, value, first_zero, ok}:
      vout.parse.gate(vout.parse.test(count, first_zero, ok), value)

def vout.parse(+s: String) -> Result<&2, &2, OrdinalError, U32>:
  vout.parse.go(vout.go(s, 0n, 0, False{}, True{}))

def outpoint_sep.go(+c: Char, +rest2: String) -> Maybe<&2, String>:
  match c:
    case Chr{95}:
      Some{rest2}
    case Chr{46}:
      Some{rest2}
    case _:
      None{}

def outpoint_sep(+rest: String) -> Maybe<&2, String>:
  match rest:
    case SCon{c, rest2}:
      outpoint_sep.go(c, rest2)
    case SNil{}:
      None{}

def outpoint_check.finish(+h: Result<&2, &2, OrdinalError, +List<U32>>, value: U32) -> Result<&2, &2, OrdinalError, Outpoint>:
  match h:
    case Done{bs}:
      Done{Outpoint{bs, value}}
    case Fail{e}:
      Fail{e}

def outpoint_check.vout(+v: Result<&2, &2, OrdinalError, U32>, +hex: String) -> Result<&2, &2, OrdinalError, Outpoint>:
  match v:
    case Done{value}:
      outpoint_check.finish(hex_bytes(hex), value)
    case Fail{e}:
      Fail{e}

def outpoint_check.ok(+ok: Bool, +v: Result<&2, &2, OrdinalError, U32>, +hex: String) -> Result<&2, &2, OrdinalError, Outpoint>:
  match ok:
    case True{}:
      outpoint_check.vout(v, hex)
    case False{}:
      Fail{BadOutpointText{}}

def outpoint_check.gate(+ok: Bool, +hex_ok: Bool, +v: Result<&2, &2, OrdinalError, U32>, +hex: String) -> Result<&2, &2, OrdinalError, Outpoint>:
  match hex_ok:
    case True{}:
      outpoint_check.ok(ok, v, hex)
    case False{}:
      Fail{BadOutpointText{}}

def outpoint_check.sep(+m: Maybe<&2, String>, +hex: String, +hex_ok: Bool, +ok: Bool) -> Result<&2, &2, OrdinalError, Outpoint>:
  match m:
    case None{}:
      Fail{BadOutpointText{}}
    case Some{vout_s}:
      outpoint_check.gate(ok, hex_ok, vout.parse(vout_s), hex)

def outpoint_from_string.go(+t: TakeScan) -> Result<&2, &2, OrdinalError, Outpoint>:
  match t:
    case TakeScan{hex, rest, ok}:
      outpoint_check.sep(outpoint_sep(rest), hex, string_hex_ok(hex, True{}), ok)

def outpoint_from_string(+s: String) -> Result<&2, &2, OrdinalError, Outpoint>:
  outpoint_from_string.go(hex.take(64n, s, SNil{}))

def is_outpoint_text.go(+r: Result<&2, &2, OrdinalError, Outpoint>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def is_outpoint_text(+s: String) -> Bool:
  is_outpoint_text.go(outpoint_from_string(s))

def outpoint_text_eq.b(+r: Result<&2, &2, OrdinalError, Outpoint>, +oa: Outpoint) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{ob}:
      outpoint_eq(oa, ob)

def outpoint_text_eq.a(+r: Result<&2, &2, OrdinalError, Outpoint>, +b: String) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{oa}:
      outpoint_text_eq.b(outpoint_from_string(b), oa)

def outpoint_text_eq(+a: String, +b: String) -> Bool:
  outpoint_text_eq.a(outpoint_from_string(a), b)

# ==============================================================================
# 3. Single-satoshi identity outputs (BRC-147 eligibility rule 1 / BRC-159)
# ==============================================================================

def one_sat(+sats: U64.U64) -> Bool:
  match sats:
    case U64.U64{lo, hi}:
      U32.is_eq(lo, 1) && U32.is_eq(hi, 0)

def sat_output.go(+txid_ok: Bool, +one: Bool, +txid: +List<U32>, +vout: U32, +satoshis: U64.U64) -> Result<&2, &2, OrdinalError, SatOutput>:
  match txid_ok:
    case False{}:
      Fail{BadTxid{}}
    case True{}:
      match one:
        case False{}:
          Fail{BadOneSatoshi{}}
        case True{}:
          Done{SatOutput{txid, vout, satoshis}}

def sat_output(+txid: +List<U32>, +vout: U32, +satoshis: U64.U64) -> Result<&2, &2, OrdinalError, SatOutput>:
  sat_output.go(exactly(32n, txid), one_sat(satoshis), txid, vout, satoshis)

# ==============================================================================
# 4. The `1sat` basket identifier (BRC-147; after BRC-46 normalization)
# ==============================================================================

def basket_1sat.go(ok: Bool, +norm: String) -> Result<&2, &2, OrdinalError, String>:
  match ok:
    case True{}:
      Done{norm}
    case False{}:
      Fail{Bad1SatBasket{}}

def basket_1sat(+s: String) -> Result<&2, &2, OrdinalError, String>:
  +norm = Amounts.normalize_brc46_name(s)
  +ok = String.eq(norm, "1sat")
  basket_1sat.go(ok, norm)

# ==============================================================================
# 5. Provenance remittance (BRC-150 schema v2) — structural contract only
# ==============================================================================

def head_or(+h: Maybe<&2, String>, +x: String) -> Maybe<&2, String>:
  match h:
    case None{}:
      Some{x}
    case Some{y}:
      Some{y}

def path_scan.go(+path: +List<String>, count: Nat, ok: Bool, head: Maybe<&2, String>, last: Maybe<&2, String>, +acc: +List<String>) -> PathScan:
  match path:
    case Nil{}:
      PathScan{count, ok, head, last, acc}
    case +h <> +t:
      +ok2 = ok && is_outpoint_text(h)
      path_scan.go(t, (count + 1n : Nat), ok2, head_or(head, h), Some{h}, List.append(&2, String, acc, [h]))

def path_scan(+path: +List<String>) -> PathScan:
  path_scan.go(path, 0n, True{}, None{}, None{}, Nil{})

def tip_binds(+tip: String, +h: Maybe<&2, String>) -> Bool:
  match h:
    case None{}:
      False{}
    case Some{x}:
      outpoint_text_eq(tip, x)

def origin_binds(+origin: String, +l: Maybe<&2, String>) -> Bool:
  match l:
    case None{}:
      False{}
    case Some{x}:
      outpoint_text_eq(origin, x)

def beef_b64_ok.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bytes}:
      Nat.is_le(1n, count_len_bytes(bytes, 0n))
    case Fail{_}:
      False{}

def beef_b64_ok(+b64: String) -> Bool:
  beef_b64_ok.go(Common.b64_decode(b64))

def provenance.gate(+v_ok: Bool, +structure_ok: Bool, +tip_ok: Bool, +origin_ok: Bool, +beef_ok: Bool, +v: U32, +origin: String, +tip: String, +all: +List<String>, +beef_b64: String, +content_type: Maybe<&2, String>) -> Result<&2, &2, OrdinalError, Provenance>:
  match v_ok:
    case False{}:
      Fail{UnsupportedVersion{}}
    case True{}:
      match structure_ok:
        case False{}:
          Fail{BadPath{}}
        case True{}:
          match tip_ok:
            case False{}:
              Fail{BadPath{}}
            case True{}:
              match origin_ok:
                case False{}:
                  Fail{BadPath{}}
                case True{}:
                  match beef_ok:
                    case False{}:
                      Fail{BadBeefBase64{}}
                    case True{}:
                      Done{Provenance{v, origin, tip, all, beef_b64, content_type}}

def provenance.scan(+scan: PathScan, +v: U32, +origin: String, +tip: String, +beef_b64: String, +content_type: Maybe<&2, String>) -> Result<&2, &2, OrdinalError, Provenance>:
  match scan:
    case PathScan{count, parse_ok, head, last, all}:
      provenance.gate(U32.is_eq(v, 2), Nat.is_le(1n, count) && parse_ok, tip_binds(tip, head), origin_binds(origin, last), beef_b64_ok(beef_b64), v, origin, tip, all, beef_b64, content_type)

def provenance.check(+p: Provenance) -> Result<&2, &2, OrdinalError, Provenance>:
  match p:
    case Provenance{v, origin, tip, path, beef_b64, content_type}:
      provenance.scan(path_scan(path), v, origin, tip, beef_b64, content_type)

# ==============================================================================
# 6. Basket remittances (BRC-147 customInstructions for basket `1sat`)
# ==============================================================================

def optional_outpoint.pt(+m: Maybe<&2, String>) -> OutpointGate:
  match m:
    case None{}:
      OutpointGate{True{}, None{}}
    case Some{s}:
      OutpointGate{is_outpoint_text(s), Some{s}}

def optional_provenance.gate(+r: Result<&2, &2, OrdinalError, Provenance>) -> ProvenanceGate:
  match r:
    case Done{p2}:
      ProvenanceGate{True{}, Some{p2}}
    case Fail{_}:
      ProvenanceGate{False{}, None{}}

def optional_provenance.pt(+m: Maybe<&2, Provenance>) -> ProvenanceGate:
  match m:
    case None{}:
      ProvenanceGate{True{}, None{}}
    case Some{p}:
      optional_provenance.gate(provenance.check(p))

def remittance.provenance(+p_ok: Bool, +origin: Maybe<&2, String>, +content: Maybe<&2, String>, +provenance: Maybe<&2, Provenance>, name: Maybe<&2, String>, app: Maybe<&2, String>) -> Result<&2, &2, OrdinalError, BasketRemittance>:
  match p_ok:
    case False{}:
      Fail{BadRemittance{}}
    case True{}:
      Done{BasketRemittance{origin, content, name, app, provenance}}

def remittance.content(+c_ok: Bool, +origin: Maybe<&2, String>, +content: Maybe<&2, String>, +p_ok: Bool, +provenance: Maybe<&2, Provenance>, name: Maybe<&2, String>, app: Maybe<&2, String>) -> Result<&2, &2, OrdinalError, BasketRemittance>:
  match c_ok:
    case False{}:
      Fail{BadRemittance{}}
    case True{}:
      remittance.provenance(p_ok, origin, content, provenance, name, app)

def remittance.origin(+o_ok: Bool, +origin: Maybe<&2, String>, +c_ok: Bool, +content: Maybe<&2, String>, +p_ok: Bool, +provenance: Maybe<&2, Provenance>, name: Maybe<&2, String>, app: Maybe<&2, String>) -> Result<&2, &2, OrdinalError, BasketRemittance>:
  match o_ok:
    case False{}:
      Fail{BadRemittance{}}
    case True{}:
      remittance.content(c_ok, origin, content, p_ok, provenance, name, app)

def remittance.go(+o: OutpointGate, +c: OutpointGate, +pg: ProvenanceGate, name: Maybe<&2, String>, app: Maybe<&2, String>) -> Result<&2, &2, OrdinalError, BasketRemittance>:
  match o c pg:
    case OutpointGate{o_ok, origin} OutpointGate{c_ok, content} ProvenanceGate{p_ok, provenance}:
      remittance.origin(o_ok, origin, c_ok, content, p_ok, provenance, name, app)

def remittance.check(+r: BasketRemittance) -> Result<&2, &2, OrdinalError, BasketRemittance>:
  match r:
    case BasketRemittance{origin, content, name, app, provenance}:
      remittance.go(optional_outpoint.pt(origin), optional_outpoint.pt(content), optional_provenance.pt(provenance), name, app)

# ==============================================================================
# 7. Explicit ports with typed unavailable results
# ==============================================================================

type OrdinalPort is Data:
  Available{}
  Unavailable{}

def graph_validator_port_availability() -> OrdinalPort:
  # Ancestry / sat-ordering validation on path hops (BRC-150 receiver
  # steps 5 and 7; the BRC-159 walk; BEEF / AtomicBEEF structural checks)
  # live in the separate graph validator, never here.
  Unavailable{}

def ord_envelope_port_availability() -> OrdinalPort:
  # The first `ord` envelope rule on the origin output (BRC-150 receiver
  # step 9) is the inscriptions boundary (bsv-plan-cat-inscriptions).
  Unavailable{}

def chain_tracker_port_availability() -> OrdinalPort:
  # BEEF merkle header confirmation (BRC-150 receiver step 10,
  # RECOMMENDED) requires a host chain tracker (BRC-67).
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, OrdinalError, Unit>:
  Fail{MissingDependency{}}
