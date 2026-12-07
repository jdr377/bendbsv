import Base
import ../primitives/bytes.bend as Bytes
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_validate.bend as Graph
import ../transactions/beef_wire.bend as Wire
import ../transactions/validate.bend as Value
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ./common.bend as Common
import ../primitives/u64.bend as U64
import ../transactions/tx_bytes.bend as TBytes
import ./overlay_adverts.bend as Advert

# ==============================================================================
# BRC-22 / BRC-24 / BRC-64 overlay network core boundaries (bsv-plan-cat-overlay-core)
# References: ReferenceRepos/BRCs/overlays/0022.md (Overlay Network Data Sync)
#             ReferenceRepos/BRCs/overlays/0024.md (Lookup Services)
#             ReferenceRepos/BRCs/overlays/0064.md (Transaction History Tracking)
#
# WHAT THIS MODULE IS
#   * BRC-22 (Overlay Network Data Synchronization): the named framing and
#     admission-instruction boundary. Two submission body forms are modeled:
#       - plain BEEF: the whole request body is the BEEF transaction;
#       - the explicit length-prefixed form used with
#         `x-includes-off-chain-values: true`:
#           VarInt(beefByteLength) || beef || offChainValueBytes
#     The VarInt length prefix is decoded with the checked CompactSize codec.
#     Topic-name expectations (`tm_` prefix, nonempty) are checked. The
#     structured JSON acknowledgment is modeled as typed AdmittanceInstructions
#     records: outputsToAdmit (output indices), coinsToRetain (input indices,
#     BRC-64), coinsRemoved (input indices, BRC-64) — the input-index and
#     output-index namespaces are kept strictly distinct.
#   * BRC-24 (Lookup Services): the named lookup boundary. The `{service,
#     query}` request is modeled as a typed request; the service name must
#     start with `ls_` and be nonempty. The answer is modeled both as an
#     `output-list` (outputs carrying beef + outputIndex + optional context)
#     and as the compact octet-stream alternative's typed records (count +
#     per-output txid/index/context + shared BEEF). Lookup identifiers
#     and service context are carried by the response. SPV validation resolves
#     each referenced output and derives the returned internal txid from its tx.
#   * BRC-64 (Transaction History Tracking): `coinsToRetain` input indices
#     are modeled and validated independently of `outputsToAdmit` — retained
#     predecessors may remain queryable for history traversal, and admitted
#     outputs are never a proxy for them.
#   * Topic admission policy, topic semantics and lookup execution are NOT
#     performed here; both are supplied adapters (ports below).
#   * JSON decoding and topic policy are adapter inputs. Compact BRC-24
#     bytes use the BRC-178 CompactSize layout. Chain and script checks
#     are delegated to the SPV package verifier.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type OverlayError is Data:
  BadTopicPrefix{}
  BadLookupPrefix{}
  BadBeef{}
  TruncatedBeef{}
  DuplicateIndex{}
  CompactTxid{}
  CompactCount{}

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

def rev_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_bytes.go(t, Con{h, acc})

def rev_bytes(+xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  rev_bytes.go(xs, acc)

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

# ==============================================================================
# BRC-22 (Overlay Network Data Synchronization) — submission framing
# ==============================================================================

type SubmitBody is Data:
  PlainBeef{beef: +List<U32>}
  LengthPrefixedBeef{beef: +List<U32>, off_chain: +List<U32>}

type TopicAdmittance is Data:
  TopicAdmittance{topic: String, outputs_admit: +List<U32>, coins_retain: +List<U32>, coins_removed: +List<U32>}

type AdmittanceOk is Data:
  AdmittanceOk{}

def magic_byte4(+t3: +List<U32>, d: U32) -> Bool:
  match t3:
    case Nil{}:
      False{}
    case +h4 <> _:
      U32.is_eq(h4, d)

def magic_walk.byte3(+t3: +List<U32>, +a: U32, +b: U32, +c: U32, +d: U32, h1: U32, h2: U32, h3: U32) -> Bool:
  andb(U32.is_eq(h1, a), andb(U32.is_eq(h2, b), andb(U32.is_eq(h3, c), magic_byte4(t3, d))))

def magic_walk.byte2(+t2: +List<U32>, +a: U32, +b: U32, +c: U32, +d: U32, h1: U32, h2: U32) -> Bool:
  match t2:
    case Nil{}:
      False{}
    case +h3 <> t3:
      magic_walk.byte3(t3, a, b, c, d, h1, h2, h3)

def magic_walk.byte1(+t: +List<U32>, +a: U32, +b: U32, +c: U32, +d: U32, h1: U32) -> Bool:
  match t:
    case Nil{}:
      False{}
    case +h2 <> t2:
      magic_walk.byte2(t2, a, b, c, d, h1, h2)

def magic_walk(+xs: +List<U32>, +a: U32, +b: U32, +c: U32, +d: U32) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h1 <> t:
      magic_walk.byte1(t, a, b, c, d, h1)

def has_beef_magic(+bs: +List<U32>) -> Bool:
  magic_walk(bs, 1, 0, 190, 239) || magic_walk(bs, 2, 0, 190, 239) ||
    magic_walk(bs, 1, 1, 1, 1)

def submit_plain(+body: +List<U32>, ok: Bool) -> Result<&2, &2, OverlayError, SubmitBody>:
  match ok:
    case False{}:
      Fail{BadBeef{}}
    case True{}:
      Done{PlainBeef{body}}

def decode_len.require_magic.chk(ok: Bool, +beef: +List<U32>, +off_chain: +List<U32>) -> Result<&2, &2, OverlayError, SubmitBody>:
  match ok:
    case False{}:
      Fail{BadBeef{}}
    case True{}:
      Done{LengthPrefixedBeef{beef, off_chain}}

def decode_len.require_magic(+beef: +List<U32>, +off_chain: +List<U32>) -> Result<&2, &2, OverlayError, SubmitBody>:
  decode_len.require_magic.chk(has_beef_magic(beef), beef, off_chain)

def decode_len.pair(pair: (+List<U32> & +List<U32>)) -> Result<&2, &2, OverlayError, SubmitBody>:
  match pair:
    case (beef, off_chain):
      decode_len.require_magic(beef, off_chain)

def decode_len.fits(+bytes: +List<U32>, +lo: U32, +ok: Bool) -> Result<&2, &2, OverlayError, SubmitBody>:
  match ok:
    case False{}:
      Fail{TruncatedBeef{}}
    case True{}:
      decode_len.pair(Cursor.split_take(lo, bytes))

def decode_len.take(+lo: U32, +rest: Cursor.Cursor) -> Result<&2, &2, OverlayError, SubmitBody>:
  match rest:
    case Cursor.Cursor{bytes}:
      decode_len.fits(bytes, lo, Cursor.fits(bytes, lo))

def decode_len.hi3(+hi: U32, +lo: U32, +rest: Cursor.Cursor, zero: Bool) -> Result<&2, &2, OverlayError, SubmitBody>:
  match zero:
    case False{}:
      Fail{TruncatedBeef{}}
    case True{}:
      decode_len.take(lo, rest)

def decode_len.hi2(+hi: U32, +lo: U32, +rest: Cursor.Cursor) -> Result<&2, &2, OverlayError, SubmitBody>:
  decode_len.hi3(hi, lo, rest, U32.is_eq(hi, 0))

def decode_len.hi(value: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, OverlayError, SubmitBody>:
  match value:
    case U64.U64{lo, hi}:
      decode_len.hi2(hi, lo, rest)

def decode_varint3(compact: CompactSize.CompactOut) -> Result<&2, &2, OverlayError, SubmitBody>:
  match compact:
    case CompactSize.CompactOut{value, rest}:
      decode_len.hi(value, rest)

def decode_varint2(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, OverlayError, SubmitBody>:
  match r:
    case Fail{_}:
      Fail{TruncatedBeef{}}
    case Done{compact}:
      decode_varint3(compact)

def decode_varint(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, OverlayError, SubmitBody>:
  match m:
    case None{}:
      Fail{TruncatedBeef{}}
    case Some{cursor}:
      decode_varint2(CompactSize.decode(cursor))

def decode_length_prefixed(+bs: +List<U32>) -> Result<&2, &2, OverlayError, SubmitBody>:
  decode_varint(Cursor.new_cursor(bs))

def submit_body(+body: +List<U32>, includes_offchain: Bool) -> Result<&2, &2, OverlayError, SubmitBody>:
  match includes_offchain:
    case True{}:
      decode_length_prefixed(body)
    case False{}:
      submit_plain(body, has_beef_magic(body) && Common.bytes_ok(body))

def topic_prefix_ok(+s: String) -> Bool:
  Advert.tm_name_ok(s)

# --- topics ---

def every_topic(+xs: +List<String>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      every_topic(t, andb(ok, topic_prefix_ok(h)))

def topics_ok(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{_, _}:
      every_topic(xs, True{})

def indices_contains(+xs: +List<U32>, +v: U32) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(U32.is_eq(h, v), indices_contains(t, v))

def dedup_indices(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(notb(indices_contains(t, h)), dedup_indices(t))

def admittance_topic_ok(+t: String) -> Bool:
  starts_with_tm(t)

def outputs_admit_ok.fourth(rem_ok: Bool) -> Result<&2, &2, OverlayError, AdmittanceOk>:
  match rem_ok:
    case False{}:
      Fail{DuplicateIndex{}}
    case True{}:
      Done{AdmittanceOk{}}

def outputs_admit_ok.third(ret_ok: Bool, rem_ok: Bool) -> Result<&2, &2, OverlayError, AdmittanceOk>:
  match ret_ok:
    case False{}:
      Fail{DuplicateIndex{}}
    case True{}:
      outputs_admit_ok.fourth(rem_ok)

def outputs_admit_ok.second(ou_ok: Bool, ret_ok: Bool, rem_ok: Bool) -> Result<&2, &2, OverlayError, AdmittanceOk>:
  match ou_ok:
    case False{}:
      Fail{DuplicateIndex{}}
    case True{}:
      outputs_admit_ok.third(ret_ok, rem_ok)

def outputs_admit_ok.go(pref_ok: Bool, ou_ok: Bool, ret_ok: Bool, rem_ok: Bool) -> Result<&2, &2, OverlayError, AdmittanceOk>:
  match pref_ok:
    case False{}:
      Fail{BadTopicPrefix{}}
    case True{}:
      outputs_admit_ok.second(ou_ok, ret_ok, rem_ok)

def outputs_admit_ok(+a: TopicAdmittance) -> Result<&2, &2, OverlayError, AdmittanceOk>:
  match a:
    case TopicAdmittance{topic, outputs_admit, coins_retain, coins_removed}:
      +pref_ok = topic_prefix_ok(topic)
      +ou_ok = dedup_indices(outputs_admit)
      +ret_ok = dedup_indices(coins_retain)
      +rem_ok = dedup_indices(coins_removed)
      outputs_admit_ok.go(pref_ok, ou_ok, ret_ok, rem_ok)

# ==============================================================================
# BRC-24 (Lookup Services) — /lookup boundary
# ==============================================================================

type LookupRequest is Data:
  LookupRequest{service: String, query: +List<U32>}

type LookupOutput is Data:
  LookupOutput{beef: +List<U32>, output_index: U32, context: Maybe<&2, +List<U32>>}

type LookupCompactEntry is Data:
  LookupCompactEntry{txid: +List<U32>, output_index: U32, context: Maybe<&2, +List<U32>>}

type LookupAnswer is Data:
  LookupOutputList{outputs: +List<LookupOutput>}
  LookupCompact{count: Nat, outputs: +List<LookupCompactEntry>, shared_beef: +List<U32>}

type LookupOk is Data:
  LookupOk{}

def lookup_request_ok.name(valid: Bool) -> Result<&2, &2, OverlayError, LookupOk>:
  match valid:
    case False{}:
      Fail{BadLookupPrefix{}}
    case True{}:
      Done{LookupOk{}}

def lookup_request_ok(+service: String) -> Result<&2, &2, OverlayError, LookupOk>:
  lookup_request_ok.name(Advert.ls_name_ok(service))

def every_beef_ok(+xs: +List<LookupOutput>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case LookupOutput{beef, output_index, context}:
          every_beef_ok(t, andb(ok, has_beef_magic(beef)))

def every_compact_entry_ok(+xs: +List<LookupCompactEntry>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case LookupCompactEntry{txid, output_index, context}:
          every_compact_entry_ok(t, andb(ok, Common.hash32_ok(txid)))

def lookup_answer_shape_ok.beef(beef_ok: Bool) -> Result<&2, &2, OverlayError, LookupOk>:
  match beef_ok:
    case False{}: Fail{BadBeef{}}
    case True{}: Done{LookupOk{}}

def lookup_answer_shape_ok.compact(entries_ok: Bool, count_ok: Bool, beef_ok: Bool) -> Result<&2, &2, OverlayError, LookupOk>:
  match entries_ok count_ok:
    case False{} _: Fail{CompactTxid{}}
    case True{} False{}: Fail{CompactCount{}}
    case True{} True{}: lookup_answer_shape_ok.beef(beef_ok)

def lookup_answer_shape_ok(+answer: LookupAnswer) -> Result<&2, &2, OverlayError, LookupOk>:
  match answer:
    case LookupOutputList{outputs}:
      lookup_answer_shape_ok.beef(every_beef_ok(outputs, True{}))
    case LookupCompact{count, +outputs, shared_beef}:
      +entries_ok = every_compact_entry_ok(outputs, True{})
      +count_ok = eq_nat(List.length(&2, LookupCompactEntry, outputs), count)
      lookup_answer_shape_ok.compact(entries_ok, count_ok, has_beef_magic(shared_beef))

# The output bytes and identifier come from the checked transaction. Context
# is opaque response data and carries no chain or admission evidence.
type VerifiedLookupOutput is Data:
  VerifiedLookupOutput{txid: +List<U32>, output_index: U32, output: TBytes.TxOutBytes, context: Maybe<&2, +List<U32>>}

type LookupVerificationError is Data:
  InvalidLookupAnswer{error: OverlayError}
  InvalidLookupContext{}
  LookupPackageFailed{error: Package.PackageError}
  MissingLookupTransaction{}
  MissingLookupOutput{}
  LookupCompactNumber{error: CompactSize.CompactError}
  LookupCompactRead{error: Cursor.ParseError}
  LookupCompactOverflow{}
  LookupCompactLimit{}

def lookup_context_ok(context: Maybe<&2, +List<U32>>) -> Bool:
  match context:
    case None{}: True{}
    case Some{bytes}: Common.bytes_ok(bytes)

def lookup_sources(records: +List<Wire.BeefV2Record>) -> +List<Value.SourceOutput>:
  match records:
    case Nil{}: Nil{}
    case Wire.TxidOnlyV2{_} <> rest: lookup_sources(rest)
    case Wire.RawBeefV2{+tx, _} <> rest:
      match tx:
        case TBytes.TransactionBytes{_, _, outputs, _}:
          Value.SourceOutput{TBytes.txid(tx), outputs} <> lookup_sources(rest)

def lookup_output.found(found: Maybe<TBytes.TxOutBytes>, txid: +List<U32>, index: U32, context: Maybe<&2, +List<U32>>) -> Result<&2, &2, LookupVerificationError, VerifiedLookupOutput>:
  match found:
    case None{}: Fail{MissingLookupOutput{}}
    case Some{output}: Done{VerifiedLookupOutput{txid, index, output, context}}

def lookup_output.source(source: Maybe<Value.SourceOutput>, +index: U32, context: Maybe<&2, +List<U32>>) -> Result<&2, &2, LookupVerificationError, VerifiedLookupOutput>:
  match source:
    case None{}: Fail{MissingLookupTransaction{}}
    case Some{Value.SourceOutput{txid, outputs}}:
      lookup_output.found(Value.find_output_at(outputs, index, 0), txid, index, context)

def lookup_output.context(ok: Bool, sources: +List<Value.SourceOutput>, txid: +List<U32>, index: U32, context: Maybe<&2, +List<U32>>) -> Result<&2, &2, LookupVerificationError, VerifiedLookupOutput>:
  match ok:
    case False{}: Fail{InvalidLookupContext{}}
    case True{}: lookup_output.source(Value.find_source(sources, txid), index, context)

def lookup_output(sources: +List<Value.SourceOutput>, txid: +List<U32>, index: U32, +context: Maybe<&2, +List<U32>>) -> Result<&2, &2, LookupVerificationError, VerifiedLookupOutput>:
  lookup_output.context(lookup_context_ok(context), sources, txid, index, context)

def lookup_package.verified(verified: Result<&2, &2, Package.PackageError, Package.PackageResult>, beef: Wire.BeefV2) -> Result<&2, &2, LookupVerificationError, LookupPackage>:
  match verified:
    case Fail{error}: Fail{LookupPackageFailed{error}}
    case Done{Package.FullSpvVerified{subject, _}}:
      match beef:
        case Wire.BeefV2{_, records}: Done{LookupPackage{subject, records}}

type LookupPackage is Data:
  LookupPackage{subject: +List<U32>, records: +List<Wire.BeefV2Record>}

def lookup_package.ordinary(result: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, LookupPackage>:
  match result:
    case Fail{error}: Fail{LookupPackageFailed{Package.WireFailure{error}}}
    case Done{+beef}: lookup_package.verified(Package.verify_beef_v2(beef, view, policy), beef)

def lookup_package.v1(result: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>) -> Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>:
  match result:
    case Fail{error}: Fail{error}
    case Done{beef}: Done{Graph.project_v1(beef)}

def lookup_package.atomic(result: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, LookupPackage>:
  match result:
    case Fail{error}: Fail{LookupPackageFailed{Package.AtomicFailure{error}}}
    case Done{+parts}:
      match parts:
        case Atomic.AtomicParts{_, beef}:
          lookup_package.verified(Package.verify_atomic_wire(Done{parts}, view, policy), beef)

def lookup_package(+bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, LookupPackage>:
  match bytes:
    case Con{1, Con{1, Con{1, Con{1, _}}}}:
      lookup_package.atomic(Atomic.atomic_parse(bytes), view, policy)
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      lookup_package.ordinary(lookup_package.v1(Wire.deserialize_checked(bytes)), view, policy)
    case _:
      lookup_package.ordinary(Wire.deserialize_v2_checked(bytes), view, policy)

def verify_lookup_list.output(package: Result<&2, &2, LookupVerificationError, LookupPackage>, index: U32, context: Maybe<&2, +List<U32>>) -> Result<&2, &2, LookupVerificationError, VerifiedLookupOutput>:
  match package:
    case Fail{error}: Fail{error}
    case Done{LookupPackage{subject, records}}: lookup_output(lookup_sources(records), subject, index, context)

def verify_lookup_list(outputs: +List<LookupOutput>, +view: Spv.ChainView, +policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  match outputs:
    case Nil{}: Done{Nil{}}
    case LookupOutput{beef, index, context} <> rest:
      do Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
        output : VerifiedLookupOutput <- verify_lookup_list.output(lookup_package(beef, view, policy), index, context)
        tail : +List<VerifiedLookupOutput> <- verify_lookup_list(rest, view, policy)
        return (output <> tail)

def resolve_compact_outputs(outputs: +List<LookupCompactEntry>, +sources: +List<Value.SourceOutput>) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  match outputs:
    case Nil{}: Done{Nil{}}
    case LookupCompactEntry{txid, index, context} <> rest:
      do Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
        output : VerifiedLookupOutput <- lookup_output(sources, Bytes.reverse(txid), index, context)
        tail : +List<VerifiedLookupOutput> <- resolve_compact_outputs(rest, sources)
        return (output <> tail)

def verify_lookup_compact.sources(package: Result<&2, &2, LookupVerificationError, LookupPackage>, outputs: +List<LookupCompactEntry>) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  match package:
    case Fail{error}: Fail{error}
    case Done{LookupPackage{_, records}}: resolve_compact_outputs(outputs, lookup_sources(records))

def verify_lookup_compact(outputs: +List<LookupCompactEntry>, beef: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  match outputs beef:
    case Nil{} Con{2, Con{0, Con{190, Con{239, Con{0, Con{0, Nil{}}}}}}}: Done{Nil{}}
    case Nil{} Con{1, Con{0, Con{190, Con{239, Con{0, Con{0, Nil{}}}}}}}: Done{Nil{}}
    case entries data:
      verify_lookup_compact.sources(lookup_package(data, view, policy), entries)

# The caller supplies the trusted chain view and a Script/finality policy.
# JSON uses the package subject. The compact carrier names each target in
# display txid order. VerifiedLookupOutput uses the internal transaction order.
def verify_lookup_answer.shape(shape: Result<&2, &2, OverlayError, LookupOk>, answer: LookupAnswer, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  match shape answer:
    case Fail{error} _: Fail{InvalidLookupAnswer{error}}
    case Done{_} LookupOutputList{outputs}: verify_lookup_list(outputs, view, policy)
    case Done{_} LookupCompact{_, outputs, beef}:
      verify_lookup_compact(outputs, beef, view, policy)

def verify_lookup_answer(+answer: LookupAnswer, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  verify_lookup_answer.shape(lookup_answer_shape_ok(answer), answer, view, policy)

# BRC-24's compact octet-stream answer. The BRC-178 overlay-lookup encoding
# specifies the three CompactSize fields. The caller bounds entries and context.
type CompactLookupLimits is Data:
  CompactLookupLimits{max_outputs: U32, max_context_bytes: U32}

type CompactLookupEntryRead is Data:
  CompactLookupEntryRead{entry: LookupCompactEntry, rest: Cursor.Cursor}

def compact_lookup_number.fits(fits: Bool, lo: U32, rest: Cursor.Cursor) -> Result<&2, &2, LookupVerificationError, Cursor.CursorU32>:
  match fits:
    case False{}: Fail{LookupCompactOverflow{}}
    case True{}: Done{Cursor.CursorU32{lo, rest}}

def compact_lookup_number(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, LookupVerificationError, Cursor.CursorU32>:
  match r:
    case Fail{error}: Fail{LookupCompactNumber{error}}
    case Done{CompactSize.CompactOut{U64.U64{lo, hi}, rest}}:
      compact_lookup_number.fits(U32.is_eq(hi, 0), lo, rest)

def compact_lookup_read(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, LookupVerificationError, Cursor.CursorExact>:
  match r:
    case Fail{Cursor.ResourceLimit{}}: Fail{LookupCompactLimit{}}
    case Fail{error}: Fail{LookupCompactRead{error}}
    case Done{chunk}: Done{chunk}

def compact_lookup_context(empty: Bool, bytes: +List<U32>) -> Maybe<&2, +List<U32>>:
  match empty:
    case True{}: None{}
    case False{}: Some{bytes}

def compact_lookup_exact_rest(chunk: Cursor.CursorExact) -> Cursor.Cursor:
  match chunk:
    case Cursor.CursorExact{_, rest}: rest

def compact_lookup_number_rest(chunk: Cursor.CursorU32) -> Cursor.Cursor:
  match chunk:
    case Cursor.CursorU32{_, rest}: rest

def read_compact_lookup_entry.finish(r: Result<&2, &2, LookupVerificationError, Cursor.CursorExact>, txid: +List<U32>, index: U32, empty: Bool) -> Result<&2, &2, LookupVerificationError, CompactLookupEntryRead>:
  match r:
    case Fail{error}: Fail{error}
    case Done{Cursor.CursorExact{context, rest}}:
      Done{CompactLookupEntryRead{LookupCompactEntry{txid, index, compact_lookup_context(empty, context)}, rest}}

def read_compact_lookup_entry.context(txid: Cursor.CursorExact, index: Cursor.CursorU32, length: Cursor.CursorU32, limit: U32) -> Result<&2, &2, LookupVerificationError, CompactLookupEntryRead>:
  match txid index length:
    case Cursor.CursorExact{id, _} Cursor.CursorU32{n, _} Cursor.CursorU32{+count, cursor}:
      read_compact_lookup_entry.finish(compact_lookup_read(Cursor.read_exact(limit, count, cursor)), id, n, U32.is_eq(count, 0))

def read_compact_lookup_entry(cursor: Cursor.Cursor, max_context: U32) -> Result<&2, &2, LookupVerificationError, CompactLookupEntryRead>:
  do Result<&2, &2, LookupVerificationError, CompactLookupEntryRead>:
    +txid : Cursor.CursorExact <- compact_lookup_read(Cursor.read_exact(32, 32, cursor))
    +index : Cursor.CursorU32 <- compact_lookup_number(CompactSize.decode(compact_lookup_exact_rest(txid)))
    length : Cursor.CursorU32 <- compact_lookup_number(CompactSize.decode(compact_lookup_number_rest(index)))
    entry : CompactLookupEntryRead <- read_compact_lookup_entry.context(txid, index, length, max_context)
    return entry

def compact_lookup_entry_value(read: CompactLookupEntryRead) -> LookupCompactEntry:
  match read:
    case CompactLookupEntryRead{entry, _}: entry

def compact_lookup_entry_rest(read: CompactLookupEntryRead) -> Cursor.Cursor:
  match read:
    case CompactLookupEntryRead{_, rest}: rest

def read_compact_lookup_outputs(fuel: +List<U32>, zero: Bool, +remaining: U32, cursor: Cursor.Cursor, +max_context: U32, reversed: +List<LookupCompactEntry>) -> Result<&2, &2, LookupVerificationError, LookupAnswer>:
  match fuel zero cursor:
    case _ True{} Cursor.Cursor{beef}:
      +outputs = List.reverse(&2, LookupCompactEntry, reversed)
      Done{LookupCompact{List.length(&2, LookupCompactEntry, outputs), outputs, beef}}
    case Nil{} False{} _: Fail{LookupCompactRead{Cursor.UnexpectedEof{}}}
    case _ <> rest False{} cur:
      do Result<&2, &2, LookupVerificationError, LookupAnswer>:
        +read : CompactLookupEntryRead <- read_compact_lookup_entry(cur, max_context)
        +next : U32 = U32.sub(remaining, 1)
        answer : LookupAnswer <- read_compact_lookup_outputs(rest, U32.is_eq(next, 0), next, compact_lookup_entry_rest(read), max_context, compact_lookup_entry_value(read) <> reversed)
        return answer

def read_compact_lookup_count.within(ok: Bool, +n: U32, cursor: Cursor.Cursor, max_context: U32) -> Result<&2, &2, LookupVerificationError, LookupAnswer>:
  match ok cursor:
    case False{} _: Fail{LookupCompactLimit{}}
    case True{} Cursor.Cursor{+bytes}:
      read_compact_lookup_outputs(bytes, U32.is_eq(n, 0), n, Cursor.Cursor{bytes}, max_context, Nil{})

def read_compact_lookup_count(r: Result<&2, &2, LookupVerificationError, Cursor.CursorU32>, limits: CompactLookupLimits) -> Result<&2, &2, LookupVerificationError, LookupAnswer>:
  match r limits:
    case Fail{error} _: Fail{error}
    case Done{Cursor.CursorU32{+n, cursor}} CompactLookupLimits{max_outputs, max_context}:
      read_compact_lookup_count.within(U32.is_le(n, max_outputs), n, cursor, max_context)

def decode_compact_lookup_answer.cursor(cursor: Maybe<Cursor.Cursor>, limits: CompactLookupLimits) -> Result<&2, &2, LookupVerificationError, LookupAnswer>:
  match cursor:
    case None{}: Fail{LookupCompactRead{Cursor.BadByte{}}}
    case Some{c}: read_compact_lookup_count(compact_lookup_number(CompactSize.decode(c)), limits)

def decode_compact_lookup_answer(bytes: +List<U32>, limits: CompactLookupLimits) -> Result<&2, &2, LookupVerificationError, LookupAnswer>:
  decode_compact_lookup_answer.cursor(Cursor.new_cursor(bytes), limits)

def verify_compact_lookup_answer(bytes: +List<U32>, limits: CompactLookupLimits, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
  do Result<&2, &2, LookupVerificationError, +List<VerifiedLookupOutput>>:
    answer : LookupAnswer <- decode_compact_lookup_answer(bytes, limits)
    outputs : +List<VerifiedLookupOutput> <- verify_lookup_answer(answer, view, policy)
    return outputs

# ==============================================================================
# Host ports (network, admission policy, storage, clock, UI — never performed here)
# ==============================================================================

type OverlayPortAvailability is Data:
  OverlayUnavailable{}
  OverlayAvailable{}

def topic_admit_availability() -> OverlayPortAvailability:
  OverlayUnavailable{}

def lookup_execute_availability() -> OverlayPortAvailability:
  OverlayUnavailable{}

def overlay_deliver_availability() -> OverlayPortAvailability:
  OverlayUnavailable{}

def overlay_port_str(+p: OverlayPortAvailability) -> String:
  match p:
    case OverlayUnavailable{}:
      "unavailable"
    case OverlayAvailable{}:
      "available"
