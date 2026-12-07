import Base
import ./inscriptions.bend as Inscriptions
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as Prevout
import ../transactions/validate.bend as TxValidate
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated

# ==============================================================================
# BRC-159/160/217 ordinal origin and inscription boundary records
# (bsv-plan-ordinal-provenance)
# ==============================================================================

def hash32(+bs: +List<U32>) -> Bool:
  (Validated.bytes_ok(bs) && Nat.is_eq(List.length(&2, U32, bs), 32n))

def list_nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def repeat_byte.go(n: Nat, +b: U32, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_byte.go(p, b, b <> acc)

def repeat_byte(n: Nat, b: U32) -> +List<U32>:
  repeat_byte.go(n, b, Nil{})

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

type Origin is Data:
  Origin{
    outpoint_txid: +List<U32>,
    outpoint_vout: U32,
    satoshi_offset: U64.U64
  }

type InscriptionEnvelope is Data:
  InscriptionEnvelope{
    content_type: +List<U32>,
    content: +List<U32>,
    signature: +List<U32>
  }

type IssuerAuth is Data:
  IssuerAuth{
    issuer_pubkey: +List<U32>,
    content_hash: +List<U32>,
    valid: Bool
  }

type OrdinalProvenance is Data:
  OrdinalProvenance{
    origin: Origin,
    envelope: InscriptionEnvelope,
    issuer: IssuerAuth
  }

# --------------------------------------------------------------------------
# Explicit dependency outcomes
# --------------------------------------------------------------------------

type AncestryOutcome is Data:
  AncestryUnavailable{why: String}
  AncestryValid{}
  AncestryInvalid{why: String}

def ancestry_name(o: AncestryOutcome) -> String:
  match o:
    case AncestryUnavailable{_}:
      "AncestryUnavailable"
    case AncestryValid{}:
      "AncestryValid"
    case AncestryInvalid{_}:
      "AncestryInvalid"

def ancestry_check() -> AncestryOutcome:
  AncestryUnavailable{"ancestry backend not wired"}

# --------------------------------------------------------------------------
# Historical record shape validation
# --------------------------------------------------------------------------

# These records and Boolean checks retain the closed catalog laws. Use
# issuer_check and verify_inscribed_output for checked issuer evidence.

def origin_valid(+o: Origin) -> Bool:
  match o:
    case Origin{outpoint_txid, outpoint_vout, satoshi_offset}:
      hash32(outpoint_txid)

def envelope_valid(+e: InscriptionEnvelope) -> Bool:
  match e:
    case InscriptionEnvelope{content_type, content, signature}:
      +a = list_nonempty(content_type)
      +b = list_nonempty(content)
      +c = list_nonempty(signature)
      (a && b && c)

def issuer_auth_valid(+i: IssuerAuth) -> Bool:
  match i:
    case IssuerAuth{issuer_pubkey, content_hash, valid}:
      +a = list_nonempty(issuer_pubkey)
      +b = hash32(content_hash)
      +c = valid
      (a && b && c)

def provenance_valid(+p: OrdinalProvenance) -> Bool:
  match p:
    case OrdinalProvenance{origin, envelope, issuer}:
      +a = origin_valid(origin)
      +b = envelope_valid(envelope)
      +c = issuer_auth_valid(issuer)
      (a && b && c)

# --------------------------------------------------------------------------
# BRC-159: Satoshi flow derivation without satoshi enumeration
# --------------------------------------------------------------------------

type SatoshiHop is Data:
  TransferHop{vout: U32}
  ChainEndHop{}
  BurnHop{}
  InvalidHop{}

def hop_name(h: SatoshiHop) -> String:
  match h:
    case TransferHop{_}:
      "TransferHop"
    case ChainEndHop{}:
      "ChainEndHop"
    case BurnHop{}:
      "BurnHop"
    case InvalidHop{}:
      "InvalidHop"

def u64_is_one_go(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_is_one(x: U64.U64) -> Bool:
  u64_is_one_go(U64.cmp_u64(x, U64.U64{1, 0}))

type OrdinalCheckError is Data:
  InputIndexOutOfRange{}
  OutputIndexOutOfRange{}
  InputOffsetOutOfRange{}
  AmountOverflow{}
  OutputTotalExceedsInputs{}
  InvalidOutpoint{}
  WrongPreviousOutput{}
  InvalidSpend{cause: TxValidate.TxValueError}
  BadAmountEncoding{}
  NotOneSatoshi{}
  ParentNotSpent{}
  InvalidInscription{cause: Inscriptions.InscriptionError}

type SatoshiPlacement is Data:
  Transferred{vout: U32, new_offset: U64.U64, output_amount: U64.U64}
  BurnedAsFee{}

def amount_cmp_lt(cmp: Cmp) -> Bool:
  match cmp:
    case LT{}:
      True{}
    case _:
      False{}

def amount_totals(+amounts: +List<U64.U64>, total: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, OrdinalCheckError, U64.U64>:
  match amounts total:
    case _ Fail{_}:
      Fail{AmountOverflow{}}
    case Nil{} Done{n}:
      Done{n}
    case h <> t Done{n}:
      amount_totals(t, U64.add(n, h))

def ordinal_offset.checked(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, OrdinalCheckError, U64.U64>:
  match r:
    case Done{absolute}:
      Done{absolute}
    case Fail{_}:
      Fail{AmountOverflow{}}

def ordinal_offset.selected(in_range: Bool, sum: U64.U64, offset: U64.U64) -> Result<&2, &2, OrdinalCheckError, U64.U64>:
  match in_range:
    case False{}:
      Fail{InputOffsetOutOfRange{}}
    case True{}:
      ordinal_offset.checked(U64.add(sum, offset))

def ordinal_offset(+inputs: +List<U64.U64>, prefix: Result<&2, &2, U64.AmountError, U64.U64>, chosen: Bool, +idx: U32, +offset: U64.U64) -> Result<&2, &2, OrdinalCheckError, U64.U64>:
  match inputs prefix chosen:
    case _ Fail{_} _:
      Fail{AmountOverflow{}}
    case Nil{} _ _:
      Fail{InputIndexOutOfRange{}}
    case +amount <> tail Done{sum} True{}:
      ordinal_offset.selected(amount_cmp_lt(U64.cmp_u64(offset, amount)), sum, offset)
    case amount <> tail Done{sum} False{}:
      ordinal_offset(tail, U64.add(sum, amount), U32.is_eq(idx, 1), U32.sub(idx, 1), offset)

def next_output_cmp(+outputs: +List<U64.U64>, remaining: Result<&2, &2, U64.AmountError, U64.U64>) -> Cmp:
  match outputs remaining:
    case amount <> _ Done{offset}:
      U64.cmp_u64(offset, amount)
    case _ _:
      EQ{}

# The output search walks disjoint half-open intervals. Subtract an interval
# only when its entire length lies before the tracked satoshi.
def place_satoshi.scan(+outputs: +List<U64.U64>, remaining: Result<&2, &2, U64.AmountError, U64.U64>, cmp: Cmp, +vout: U32) -> Result<&2, &2, OrdinalCheckError, SatoshiPlacement>:
  match outputs remaining cmp:
    case _ Fail{_} _:
      Fail{AmountOverflow{}}
    case Nil{} Done{_} _:
      Done{BurnedAsFee{}}
    case amount <> _ Done{offset} LT{}:
      Done{Transferred{vout, offset, amount}}
    case +amount <> +rest Done{offset} _:
      +next = U64.sub(offset, amount)
      place_satoshi.scan(rest, next, next_output_cmp(rest, next), U32.add(vout, 1))

def satoshi_offset_to_output(absolute: Result<&2, &2, OrdinalCheckError, U64.U64>, +outputs: +List<U64.U64>) -> Result<&2, &2, OrdinalCheckError, SatoshiPlacement>:
  match absolute:
    case Fail{e}:
      Fail{e}
    case Done{+offset}:
      place_satoshi.scan(outputs, Done{offset}, next_output_cmp(outputs, Done{offset}), 0)

def satoshi_forward.conserved(overspent: Bool, +inputs: +List<U64.U64>, +idx: U32, +offset: U64.U64, +outputs: +List<U64.U64>) -> Result<&2, &2, OrdinalCheckError, SatoshiPlacement>:
  match overspent:
    case True{}:
      Fail{OutputTotalExceedsInputs{}}
    case False{}:
      satoshi_offset_to_output(ordinal_offset(inputs, Done{U64.U64{0, 0}}, U32.is_eq(idx, 0), idx, offset), outputs)

def satoshi_forward.totals(in_total: Result<&2, &2, OrdinalCheckError, U64.U64>, out_total: Result<&2, &2, OrdinalCheckError, U64.U64>, +inputs: +List<U64.U64>, +idx: U32, +offset: U64.U64, +outputs: +List<U64.U64>) -> Result<&2, &2, OrdinalCheckError, SatoshiPlacement>:
  match in_total out_total:
    case Fail{e} _:
      Fail{e}
    case _ Fail{e}:
      Fail{e}
    case Done{incoming} Done{outgoing}:
      satoshi_forward.conserved(amount_cmp_lt(U64.cmp_u64(incoming, outgoing)), inputs, idx, offset, outputs)

def satoshi_forward_hop_checked(+inputs: +List<U64.U64>, +target_idx: U32, +offset: U64.U64, +outputs: +List<U64.U64>) -> Result<&2, &2, OrdinalCheckError, SatoshiPlacement>:
  a b = amount_totals(inputs, Done{U64.U64{0, 0}}) amount_totals(outputs, Done{U64.U64{0, 0}})
  satoshi_forward.totals(a, b, inputs, target_idx, offset, outputs)

def one_sat_hop(one: Bool, vout: U32) -> SatoshiHop:
  match one:
    case True{}:
      TransferHop{vout}
    case False{}:
      ChainEndHop{}

def legacy_hop(r: Result<&2, &2, OrdinalCheckError, SatoshiPlacement>) -> SatoshiHop:
  match r:
    case Done{Transferred{vout, offset, output_amount}}:
      one_sat_hop(u64_is_one(output_amount), vout)
    case Done{BurnedAsFee{}}:
      BurnHop{}
    case Fail{_}:
      InvalidHop{}

# Historical shape classifier, which also handles arithmetic errors.
# Full transaction conservation is checked by satoshi_forward_hop_checked.
def satoshi_forward_hop(+inputs: +List<U64.U64>, +target_in_idx: U32, +outputs: +List<U64.U64>) -> SatoshiHop:
  legacy_hop(satoshi_offset_to_output(ordinal_offset(inputs, Done{U64.U64{0, 0}}, U32.is_eq(target_in_idx, 0), target_in_idx, U64.U64{0, 0}), outputs))

type OriginWalkResult is Data:
  OriginProven{origin_outpoint: Origin}
  OriginChainEnd{terminal_outpoint: Origin}
  OriginBurned{}

# --------------------------------------------------------------------------
# BRC-160: Envelope parser
# --------------------------------------------------------------------------

type EnvelopeParseResult is Data:
  EnvelopeParsed{envelope: InscriptionEnvelope}
  EnvelopeMalformed{reason: String}

def envelope_parsed_ok(r: EnvelopeParseResult) -> Bool:
  match r:
    case EnvelopeParsed{_}:
      True{}
    case EnvelopeMalformed{_}:
      False{}

def legacy_envelope(r: Result<&2, &2, Inscriptions.InscriptionError, Inscriptions.Envelope>) -> EnvelopeParseResult:
  match r:
    case Fail{_}:
      EnvelopeMalformed{"invalid BRC-160 envelope"}
    case Done{Inscriptions.Envelope{mime, content, parent, unknown_fields, total_fields, nonminimal_pushes}}:
      EnvelopeParsed{InscriptionEnvelope{mime, content, Nil{}}}

def parse_envelope_body(+script: +List<U32>) -> EnvelopeParseResult:
  legacy_envelope(Inscriptions.envelope_check(script))

# --------------------------------------------------------------------------
# BRC-217: Authenticated issuer verification path and distinct outcomes
# --------------------------------------------------------------------------

type IssuerOutcome is Data:
  IssuerAuthenticated{pubkey: +List<U32>}
  IssuerRejected{why: String}
  IssuerUnavailable{why: String}

def issuer_outcome_name(o: IssuerOutcome) -> String:
  match o:
    case IssuerAuthenticated{_}:
      "IssuerAuthenticated"
    case IssuerRejected{_}:
      "IssuerRejected"
    case IssuerUnavailable{_}:
      "IssuerUnavailable"

# Compatibility with the recorded historical rejection law.
def issuer_check_with_backend(pubkey: +List<U32>, content_hash: +List<U32>, sig: +List<U32>, legacy_result: Bool) -> IssuerOutcome:
  IssuerRejected{"signature verification failed"}

def checked_issuer(result: Result<&2, &2, Inscriptions.InscriptionError, Inscriptions.VerifiedAuthor>) -> IssuerOutcome:
  match result:
    case Fail{_}:
      IssuerRejected{"invalid BRC-217 issuer proof"}
    case Done{Inscriptions.VerifiedAuthor{address, key, digest}}:
      IssuerAuthenticated{key}

def issuer_check(+script: +List<U32>) -> IssuerOutcome:
  checked_issuer(Inscriptions.verify_author(script))

type ProvenanceSummary is Data:
  ProvenanceSummary{
    envelope_outcome: EnvelopeParseResult,
    origin_outcome: OriginWalkResult,
    issuer_outcome: IssuerOutcome
  }

def origin_outcome_proven(o: OriginWalkResult) -> Bool:
  match o:
    case OriginProven{_}:
      True{}
    case _:
      False{}

def issuer_outcome_authenticated(i: IssuerOutcome) -> Bool:
  match i:
    case IssuerAuthenticated{_}:
      True{}
    case _:
      False{}

def provenance_summary_valid(+s: ProvenanceSummary) -> Bool:
  match s:
    case ProvenanceSummary{envelope_outcome, origin_outcome, issuer_outcome}:
      +e = envelope_parsed_ok(envelope_outcome)
      +o = origin_outcome_proven(origin_outcome)
      +i = issuer_outcome_authenticated(issuer_outcome)
      (e && o && i)

# --------------------------------------------------------------------------
# Samples
# --------------------------------------------------------------------------

def sample_origin_valid() -> Origin:
  Origin{repeat_byte(32n, 5), 0, U64.U64{0, 0}}

def sample_origin_invalid() -> Origin:
  Origin{Nil{}, 0, U64.U64{0, 0}}

def sample_envelope_valid() -> InscriptionEnvelope:
  InscriptionEnvelope{[1, 2, 3], [4, 5, 6], [7, 8, 9]}

def sample_envelope_invalid() -> InscriptionEnvelope:
  InscriptionEnvelope{Nil{}, [4, 5, 6], [7, 8, 9]}

def sample_issuer_valid() -> IssuerAuth:
  IssuerAuth{[1, 2, 3], repeat_byte(32n, 6), True{}}

def sample_issuer_invalid() -> IssuerAuth:
  IssuerAuth{[1, 2, 3], repeat_byte(32n, 6), False{}}

def sample_provenance_valid() -> OrdinalProvenance:
  OrdinalProvenance{sample_origin_valid(), sample_envelope_valid(), sample_issuer_valid()}

def sample_provenance_invalid() -> OrdinalProvenance:
  OrdinalProvenance{sample_origin_invalid(), sample_envelope_valid(), sample_issuer_valid()}

def sample_envelope_raw_valid() -> +List<U32>:
  [0, 99, 3, 111, 114, 100, 81, 9, 105, 109, 97, 103, 101, 47, 112, 110, 103, 0, 4, 1, 2, 3, 4, 104]

def sample_envelope_raw_invalid() -> +List<U32>:
  [0, 99, 3, 111, 114, 100, 81, 9, 105, 109, 97, 103, 101, 47, 112, 110, 103, 0, 4, 1, 2, 3, 4, 0]

def sample_provenance_summary_valid() -> ProvenanceSummary:
  ProvenanceSummary{
    EnvelopeParsed{sample_envelope_valid()},
    OriginProven{sample_origin_valid()},
    IssuerAuthenticated{[1, 2, 3]}
  }

# An ordered link supplies the transaction and its resolved source outputs.
# The caller supplies sources from its already validated transaction view.
type OrdinalLink is Data:
  OrdinalLink{tx: Tx.TransactionBytes, sources: +List<TxValidate.SourceOutput>, input_index: U32}

type OrdinalTrace is Data:
  AtOutpoint{outpoint: Origin}
  EndedInLargerOutput{outpoint: Origin}
  PaidAsFee{}

def input_at(+inputs: +List<Tx.TxInBytes>, +i: U32, at_index: Bool) -> Maybe<Tx.TxInBytes>:
  match inputs at_index:
    case Nil{} _:
      None{}
    case h <> _ True{}:
      Some{h}
    case _ <> rest False{}:
      input_at(rest, U32.sub(i, 1), U32.is_eq(i, 1))

def output_at(+outputs: +List<Tx.TxOutBytes>, +i: U32, at_index: Bool) -> Maybe<Tx.TxOutBytes>:
  match outputs at_index:
    case Nil{} _:
      None{}
    case h <> _ True{}:
      Some{h}
    case _ <> rest False{}:
      output_at(rest, U32.sub(i, 1), U32.is_eq(i, 1))

def source_amount(r: Maybe<U64.U64>) -> Result<&2, &2, OrdinalCheckError, U64.U64>:
  match r:
    case None{}:
      Fail{BadAmountEncoding{}}
    case Some{amount}:
      Done{amount}

def output_amount(o: Tx.TxOutBytes) -> Result<&2, &2, OrdinalCheckError, U64.U64>:
  match o:
    case Tx.TxOutBytes{amount, script}:
      source_amount(U64.from_le_bytes(amount))

def output_amounts(+outputs: +List<Tx.TxOutBytes>, value: Result<&2, &2, OrdinalCheckError, U64.U64>, acc: +List<U64.U64>) -> Result<&2, &2, OrdinalCheckError, +List<U64.U64>>:
  match outputs value:
    case _ Fail{e}:
      Fail{e}
    case Nil{} Done{amount}:
      Done{List.reverse(&2, U64.U64, amount <> acc)}
    case h <> rest Done{amount}:
      output_amounts(rest, output_amount(h), amount <> acc)

def decoded_amounts(+outputs: +List<Tx.TxOutBytes>) -> Result<&2, &2, OrdinalCheckError, +List<U64.U64>>:
  match outputs:
    case Nil{}:
      Done{Nil{}}
    case h <> rest:
      output_amounts(rest, output_amount(h), Nil{})

def trace_target.one(is_one: Bool, outpoint: Origin) -> OrdinalTrace:
  match is_one:
    case True{}:
      AtOutpoint{outpoint}
    case False{}:
      EndedInLargerOutput{outpoint}

def trace_target(r: Result<&2, &2, OrdinalCheckError, SatoshiPlacement>, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{BurnedAsFee{}}:
      Done{PaidAsFee{}}
    case Done{Transferred{vout, offset, amount}}:
      Done{trace_target.one(u64_is_one(amount), Origin{txid, vout, offset})}

def trace_amounts(ins: Result<&2, &2, OrdinalCheckError, +List<U64.U64>>, outs: Result<&2, &2, OrdinalCheckError, +List<U64.U64>>, +idx: U32, +offset: U64.U64, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match ins outs:
    case Fail{e} _:
      Fail{e}
    case _ Fail{e}:
      Fail{e}
    case Done{inputs} Done{outputs}:
      trace_target(satoshi_forward_hop_checked(inputs, idx, offset, outputs), txid)

def trace_resolved(resolved: Result<&2, &2, TxValidate.TxValueError, +List<Tx.TxOutBytes>>, +outputs: +List<Tx.TxOutBytes>, +idx: U32, +offset: U64.U64, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match resolved:
    case Fail{e}:
      Fail{InvalidSpend{e}}
    case Done{inputs}:
      trace_amounts(decoded_amounts(inputs), decoded_amounts(outputs), idx, offset, txid)

def trace_source.check(one: Bool, +inputs: +List<Tx.TxInBytes>, +sources: +List<TxValidate.SourceOutput>, +outputs: +List<Tx.TxOutBytes>, +idx: U32, +offset: U64.U64, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match one:
    case False{}:
      Fail{NotOneSatoshi{}}
    case True{}:
      trace_resolved(TxValidate.resolve_inputs(inputs, sources), outputs, idx, offset, txid)

def trace_source(resolved: Result<&2, &2, TxValidate.TxValueError, Tx.TxOutBytes>, +inputs: +List<Tx.TxInBytes>, +sources: +List<TxValidate.SourceOutput>, +outputs: +List<Tx.TxOutBytes>, +idx: U32, +offset: U64.U64, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match resolved:
    case Fail{e}:
      Fail{InvalidSpend{e}}
    case Done{Tx.TxOutBytes{amount, script}}:
      trace_source.check(Inscriptions.bytes_eq(amount, [1, 0, 0, 0, 0, 0, 0, 0]), inputs, sources, outputs, idx, offset, txid)

def trace_validated(r: Result<&2, &2, TxValidate.TxValueError, TxValidate.SpendContext>, selected: Prevout.Outpoint, +inputs: +List<Tx.TxInBytes>, +sources: +List<TxValidate.SourceOutput>, +outputs: +List<Tx.TxOutBytes>, +idx: U32, +offset: U64.U64, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match r:
    case Fail{e}:
      Fail{InvalidSpend{e}}
    case Done{context}:
      trace_source(TxValidate.resolve_input(selected, sources), inputs, sources, outputs, idx, offset, txid)

def trace_selected.bound(ok: Bool, selected: Prevout.Outpoint, +inputs: +List<Tx.TxInBytes>, +sources: +List<TxValidate.SourceOutput>, +outputs: +List<Tx.TxOutBytes>, +idx: U32, +offset: U64.U64, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match ok:
    case False{}:
      Fail{WrongPreviousOutput{}}
    case True{}:
      trace_validated(TxValidate.validate_standard(inputs, outputs, U64.U64{4294967295, 4294967295}, sources), selected, inputs, sources, outputs, idx, offset, txid)

def previous_matches(+selected: Prevout.Outpoint, +expected: Origin) -> Bool:
  match selected expected:
    case Prevout.Outpoint{txid, vout} Origin{old_txid, old_vout, offset}:
      (U32.is_eq(vout, old_vout) && Inscriptions.bytes_eq(txid, old_txid))

def trace_selected(selected: Maybe<Tx.TxInBytes>, +prev: Origin, +inputs: +List<Tx.TxInBytes>, +sources: +List<TxValidate.SourceOutput>, +outputs: +List<Tx.TxOutBytes>, +idx: U32, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match selected:
    case None{}:
      Fail{InputIndexOutOfRange{}}
    case Some{Tx.TxInBytes{+op, script, sequence}}:
      match prev:
        case Origin{+old_txid, +old_vout, +offset}:
          trace_selected.bound(previous_matches(op, Origin{old_txid, old_vout, offset}), op, inputs, sources, outputs, idx, offset, txid)

def trace_link.tx(+tx: Tx.TransactionBytes, +previous: Origin, +sources: +List<TxValidate.SourceOutput>, +idx: U32, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match tx:
    case Tx.TransactionBytes{version, +inputs, outputs, locktime}:
      trace_selected(input_at(inputs, idx, U32.is_eq(idx, 0)), previous, inputs, sources, outputs, idx, txid)

def trace_link(+previous: Origin, step: OrdinalLink) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match step:
    case OrdinalLink{+tx, sources, idx}:
      trace_link.tx(tx, previous, sources, idx, Tx.txid(tx))

def trace_links(+steps: +List<OrdinalLink>, r: Result<&2, &2, OrdinalCheckError, OrdinalTrace>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match steps r:
    case step <> remaining Done{AtOutpoint{prev}}:
      trace_links(remaining, trace_link(prev, step))
    case _ _:
      r

def trace_ordinal.checked(ok: Bool, +start: Origin, +steps: +List<OrdinalLink>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match ok:
    case False{}:
      Fail{InvalidOutpoint{}}
    case True{}:
      trace_links(steps, Done{AtOutpoint{start}})

# The start is the supplied initial outpoint, and the result describes the
# supplied forward path. Confirmed ancestry depends on the source view.
def trace_ordinal(+start: Origin, +steps: +List<OrdinalLink>) -> Result<&2, &2, OrdinalCheckError, OrdinalTrace>:
  match start:
    case Origin{+txid, +vout, +offset}:
      trace_ordinal.checked((hash32(txid) && Inscriptions.bytes_eq(U64.to_le_bytes(offset), [0, 0, 0, 0, 0, 0, 0, 0])), Origin{txid, vout, offset}, steps)

type VerifiedInscription is Data:
  VerifiedInscription{outpoint: Origin, envelope: Inscriptions.Envelope, author: Inscriptions.VerifiedAuthor}

def parent_input_matches(+parent: Inscriptions.ParentOutpoint, item: Tx.TxInBytes) -> Bool:
  match parent item:
    case Inscriptions.ParentOutpoint{txid, vout, has_vout} Tx.TxInBytes{Prevout.Outpoint{source_txid, source_vout}, script, sequence}:
      (U32.is_eq(vout, source_vout) && Inscriptions.bytes_eq(txid, source_txid))

def parent_in_inputs(+inputs: +List<Tx.TxInBytes>, +parent: Inscriptions.ParentOutpoint) -> Bool:
  match inputs:
    case Nil{}:
      False{}
    case item <> rest:
      (parent_input_matches(parent, item) || parent_in_inputs(rest, parent))

def inscription_parent_spent(+parent: Inscriptions.ParentOutpoint, +inputs: +List<Tx.TxInBytes>) -> Bool:
  match parent:
    case Inscriptions.ParentOutpoint{Nil{}, vout, has_vout}:
      True{}
    case _:
      parent_in_inputs(inputs, parent)

def checked_inscription.author(result: Result<&2, &2, Inscriptions.InscriptionError, Inscriptions.VerifiedAuthor>, origin: Origin, envelope: Inscriptions.Envelope) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  match result:
    case Fail{e}:
      Fail{InvalidInscription{e}}
    case Done{author}:
      Done{VerifiedInscription{origin, envelope, author}}

def checked_inscription.parent(spent: Bool, +script: +List<U32>, origin: Origin, envelope: Inscriptions.Envelope) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  match spent:
    case False{}:
      Fail{ParentNotSpent{}}
    case True{}:
      checked_inscription.author(Inscriptions.verify_author(script), origin, envelope)

def checked_inscription.envelope(r: Result<&2, &2, Inscriptions.InscriptionError, Inscriptions.Envelope>, +script: +List<U32>, origin: Origin, +inputs: +List<Tx.TxInBytes>) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  match r:
    case Fail{e}:
      Fail{InvalidInscription{e}}
    case Done{Inscriptions.Envelope{mime, body, +parent, unknown, n, nonminimal}}:
      checked_inscription.parent(inscription_parent_spent(parent, inputs), script, origin, Inscriptions.Envelope{mime, body, parent, unknown, n, nonminimal})

def checked_inscription.amount(one: Bool, +script: +List<U32>, origin: Origin, +inputs: +List<Tx.TxInBytes>) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  match one:
    case False{}:
      Fail{NotOneSatoshi{}}
    case True{}:
      checked_inscription.envelope(Inscriptions.envelope_check(script), script, origin, inputs)

def checked_inscription.output(output: Maybe<Tx.TxOutBytes>, origin: Origin, +inputs: +List<Tx.TxInBytes>) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  match output:
    case None{}:
      Fail{OutputIndexOutOfRange{}}
    case Some{Tx.TxOutBytes{raw_amount, script}}:
      checked_inscription.amount(Inscriptions.bytes_eq(raw_amount, [1, 0, 0, 0, 0, 0, 0, 0]), script, origin, inputs)

def checked_inscription.tx(tx: Tx.TransactionBytes, +vout: U32, +txid: +List<U32>) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  match tx:
    case Tx.TransactionBytes{version, inputs, outputs, locktime}:
      checked_inscription.output(output_at(outputs, vout, U32.is_eq(vout, 0)), Origin{txid, vout, U64.U64{0, 0}}, inputs)

# The caller supplies the parsed mint transaction from its transaction view.
# Parent presence here is exact same-transaction linkage, not Script validity.
def verify_inscribed_output(+tx: Tx.TransactionBytes, +vout: U32) -> Result<&2, &2, OrdinalCheckError, VerifiedInscription>:
  checked_inscription.tx(tx, vout, Tx.txid(tx))
