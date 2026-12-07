import Base
import messages_real.bend as Msg
import ../primitives/validated.bend as Validated
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../transactions/beef_wire.bend as Wire
import ../transactions/beef_validate.bend as Graph
import ../transactions/tx_bytes.bend as Tx
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../merkle/bump_validate.bend as Validate

# ==============================================================================
# Evidence envelopes and payment evidence statements
# (bsv-plan-cat-subject-evidence)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/transactions/0158.md   BRC-158 (Outpoint BEEF)
#   ReferenceRepos/BRCs/transactions/0233.md   BRC-233 (Subject BEEF)
#   ReferenceRepos/BRCs/transactions/0237.md   BRC-237 (Payment Evidence
#                                    Statements; canonical form; reading;
#                                    Electrum-form branch conversion)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction
#
# WHAT THIS MODULE IS
#   The named, typed boundary for three linked surfaces:
#
#     1. BRC-233 Subject BEEF — `5709beef` (4 bytes) + 32-byte subject TXID
#        (internal byte order) + a BEEF V2 body. Body framing and content are
#        BRC-62/BRC-96's (DEPENDENCY); this module checks the envelope frame,
#        then carries the body opaquely.
#     2. BRC-158 Outpoint BEEF — `16a7beef` + 32-byte subject TXID + 4-byte
#        little-endian uint32 vout + a BEEF body (V1 or V2). Same opaque-body
#        rule.
#     3. BRC-237 Payment Evidence Statement — the typed record for the
#        statement's section-3 fields, the pure binding rules of section 5
#        (every identifier tied exactly to its counterpart), and the section-4
#        CANONICAL FORM ENCODER: bytes of the canonical object, keys sorted by
#        their bytes at every level, no whitespace, `,` and `:` separators,
#        integers in decimal 0..2^53-1, ASCII only. The published S1 and S6
#        statements are pinned byte-for-byte as fixtures and laws.
#
#   ENVELOPE ↔ EVIDENCE binding: an envelope is valid ONLY for the selector
#   it names. `envelope_matches_selector` / `envelope_matches_outpoint` accept
#   a matching attachment and reject one for a different txid or vout
#   (`SubjectMismatch{}` / `OutpointMismatch{}`).
#
#   The attachment verifiers decode the complete BEEF body and call the
#   strict package verifier. They bind the raw transaction to its subject
#   identifier and check output existence for BRC-158.
#
# WHAT THIS MODULE IS NOT
#   * The maker builds the statement from its material. The module validates
#     and encodes typed records and verifies BRC-77 signatures over received bytes.
#   * It does not interpret anchors beyond the binding rules: an anchor is
#     whatever the caller says it is; nothing here checks a Merkle path.
#     ANCHOR_MISMATCH/ANCHOR validity is the BEEF/SPV boundary's duty
#     (DEPENDENCY).
#   * No JSON parsing: the host decodes the statement object; this module
#     validates the typed record and emits canonical bytes.
#   * txids and block hashes are carried as raw bytes: the envelope side is
#     internal (wire) byte order; the statement side is DISPLAY byte order
#     (byte-reverse of internal), matching the statement's 64-lowercase-hex
#     display form. The two record families never mix orders; the fixture
#     provenance records which is which.
#   * No bounds on statement size are enforced here — those are reader/maker
#     policy (ADAPTER); section 5's reader bound is a policy value.
# ==============================================================================

type SubjectEvidenceError is Data:
  Truncated{}               # input ended before a complete frame
  Trailing{}                # bytes remain after a complete frame (unused by the strict envelopes; kept for symmetry)
  BadBytes{}                # a byte with value > 255 (the cursor refuses the domain)
  BadPrefix{}               # not a recognized evidence attachment prefix (must not be Atomic BEEF)
  UnsupportedBody{}         # body version not 0100beef (V1) or 0200beef (V2) — for Subject BEEF, any V1 body
  BadVout{}                 # vout encoding malformed (4-byte LE required)
  SubjectMismatch{}         # the attachment names a different subject txid than the caller's selector
  OutpointMismatch{}        # the attachment names a different outpoint (txid or vout) than the caller's selector
  BadAnchor{}               # an anchor entry is malformed (not 32-byte txid/blockHash)
  BadBinding{}              # an identifier-binding rule of BRC-237 §5 fails (the catch-all for the agreement rules)
  BadValidation{}           # validation must be one of none/partial/all
  BadStatusEvent{}          # status.event not in the §2.5 table
  BadDistance{}             # distance null/integer rule violated (null exactly when not fully anchored / anchors empty; min <= max)
  BadVersion{}              # version is not bsv-payment-evidence/v1
  NonAscending{}            # an array not in strictly ascending order (txids / (txid, vout) entries)
  NonCanonicalInteger{}     # an integer field exceeds 2^53-1 (the canonical form's legal integer range)
  MalformedStatement{}      # any structural violation this module pins down (kept for future codes)

type BodyVersion is Data:
  BeefV1{}
  BeefV2{}

# BRC-233 / BRC-158 envelopes. The body is opaque.
type SubjectBeef is Data:
  SubjectBeef{txid: +List<U32>, version: BodyVersion, body: +List<U32>}

type OutpointBeef is Data:
  OutpointBeef{txid: +List<U32>, vout: U32, version: BodyVersion, body: +List<U32>}

# The caller's selector against which an attachment binds.
type StatementSelector is Data:
  SubjectOnly{txid: +List<U32>}                    # BRC-233: only the txid matters
  Outpoint{txid: +List<U32>, vout: U32}            # BRC-158: txid + vout

# ==============================================================================
# BRC-237 statement record types
# ==============================================================================

type Anchor is Data:
  Anchor{block_hash: +List<U32>, height: U64.U64, txid: +List<U32>}

type StatusEvent is Data:
  Received{}
  SignedLocally{}
  HandedToBroadcaster{}
  SeenByNetwork{}
  Mined{}

type Status is Data:
  Status{event: StatusEvent, depth: Maybe<&2, U64.U64>}

type ConflictKind is Data:
  OwnNode{}
  ThirdParty{}

type ConflictScope is Data:
  Payment{}
  Unconfirmed{}

type Conflicts is Data:
  ConflictsUnchecked{}
  ConflictsChecked{at: U64.U64, found: Bool, kind: ConflictKind, scope: ConflictScope}

type Tip is Data:
  Tip{block_hash: +List<U32>, height: U64.U64}

type LowestFeeRate is Data:
  LowestFeeRate{bytes: U64.U64, satoshis: U64.U64}

type Validation is Data:
  ValidationNone{}
  ValidationPartial{}
  ValidationAll{}

type UnresolvedEntry is Data:
  UnresolvedEntry{txid: +List<U32>, vout: U32}

type EvidenceStatement is Data:
  EvidenceStatement{anchors: +List<Anchor>, conflicts: Conflicts, distance_min: Maybe<&2, U64.U64>, distance_max: Maybe<&2, U64.U64>, fully_anchored: Bool, lowest_fee_rate: Maybe<&2, LowestFeeRate>, made_at: U64.U64, status: Status, tip: Tip, txid: +List<U32>, unconfirmed: +List<+List<U32>>, unresolved: +List<UnresolvedEntry>, validated: +List<+List<U32>>, validation: Validation, version: String}

# ==============================================================================
# Ports with typed unavailable results (never booleans)
# ==============================================================================

type SubjectEvidencePort is Data:
  Available{}
  Unavailable{}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def u64_eq.chk(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def u64_le.chk(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def u64_le(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_le.chk(U64.cmp_u64(a, b))

def u64_lt.chk(+c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_lt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def u64_is_zero(+x: U64.U64) -> Bool:
  u64_eq(x, U64.U64{0, 0})

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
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

def is_32(+xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), 32n)

def u32_from_le4(+b0: U32, +b1: U32, +b2: U32, +b3: U32) -> U32:
  U32.or(U32.or(U32.or(b0, U32.shln(b1, 8n)), U32.shln(b2, 16n)), U32.shln(b3, 24n))

def u32_to_le4(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]


# ==============================================================================
# Envelope framing (BRC-233 Subject BEEF / BRC-158 Outpoint BEEF)
# ==============================================================================

def subject_prefix(+xs: +List<U32>) -> Bool:
  bytes_eq(xs, [87, 9, 190, 239])

def outpoint_prefix(+xs: +List<U32>) -> Bool:
  bytes_eq(xs, [22, 167, 190, 239])

def v1_version(+xs: +List<U32>) -> Bool:
  bytes_eq(xs, [1, 0, 190, 239])

def v2_version(+xs: +List<U32>) -> Bool:
  bytes_eq(xs, [2, 0, 190, 239])

def prefix_gate(+ok: Bool) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadPrefix{}}

def body_version.go(+v2: Bool, +v1: Bool) -> Maybe<&2, BodyVersion>:
  match v2:
    case True{}:
      Some{BeefV2{}}
    case False{}:
      match v1:
        case True{}:
          Some{BeefV1{}}
        case False{}:
          None{}

def body_version(+m: +List<U32>) -> Maybe<&2, BodyVersion>:
  body_version.go(v2_version(m), v1_version(m))

def subject_v2_only.go(+version: BodyVersion) -> Result<&2, &2, SubjectEvidenceError, BodyVersion>:
  match version:
    case BeefV2{}:
      Done{BeefV2{}}
    case BeefV1{}:
      Fail{UnsupportedBody{}}

def subject_version_gate(+v: Maybe<&2, BodyVersion>) -> Result<&2, &2, SubjectEvidenceError, BodyVersion>:
  match v:
    case Some{version}:
      # BRC-233 pins the Subject BEEF body to BEEF V2 ("Body | BEEF V2")
      subject_v2_only.go(version)
    case None{}:
      Fail{UnsupportedBody{}}

def outpoint_version_gate(+v: Maybe<&2, BodyVersion>) -> Result<&2, &2, SubjectEvidenceError, BodyVersion>:
  match v:
    case Some{version}:
      # BRC-158 says "BEEF (same rules)" without pinning a body version; V1 and V2 both admitted
      Done{version}
    case None{}:
      Fail{UnsupportedBody{}}

def drain(c: Cursor.Cursor) -> +List<U32>:
  match c:
    case Cursor.Cursor{+bytes}:
      bytes

def vout_le(+bs: +List<U32>) -> U32:
  match bs:
    case Con{b0, Con{b1, Con{b2, Con{b3, Nil{}}}}}:
      u32_from_le4(b0, b1, b2, b3)
    case _:
      0

def read_exact_4(rest: Cursor.Cursor) -> Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>:
  Cursor.read_exact(4, 4, rest)

def subject_beef.gate_version(+r: Result<&2, &2, SubjectEvidenceError, BodyVersion>, +txid: +List<U32>, +rest: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{version}:
      Done{SubjectBeef{txid, version, drain(rest)}}

def subject_beef.take_version(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +txid: +List<U32>) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{version_bytes, rest2}:
          subject_beef.gate_version(subject_version_gate(body_version(version_bytes)), txid, rest2)

def subject_beef.after_txid(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +rest: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{txid, rest2}:
          subject_beef.take_version(read_exact_4(rest2), txid)

def subject_beef.magic_gate(+r: Result<&2, &2, SubjectEvidenceError, Unit>, +rest: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      subject_beef.after_txid(Cursor.read_exact(32, 32, rest), rest)

# ---- BRC-233 Subject BEEF ----

def subject_beef.after_magic(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +c: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{magic, rest}:
          subject_beef.magic_gate(prefix_gate(subject_prefix(magic)), rest)

def subject_beef.begin(+c: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  subject_beef.after_magic(read_exact_4(c), c)

def parse_subject_beef.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  match m:
    case None{}:
      Fail{BadBytes{}}
    case Some{c}:
      subject_beef.begin(c)

def parse_subject_beef(+bs: +List<U32>) -> Result<&2, &2, SubjectEvidenceError, SubjectBeef>:
  parse_subject_beef.go(Cursor.new_cursor(bs))

def outpoint_beef.gate_version(+r: Result<&2, &2, SubjectEvidenceError, BodyVersion>, +txid: +List<U32>, +vout: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{version}:
      Done{OutpointBeef{txid, vout, version, drain(rest)}}

def outpoint_beef.take_version(+vout: U32, +r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +txid: +List<U32>) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{version_bytes, rest2}:
          outpoint_beef.gate_version(outpoint_version_gate(body_version(version_bytes)), txid, vout, rest2)

def outpoint_beef.after_vout(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +txid: +List<U32>) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{vout_bytes, rest2}:
          outpoint_beef.take_version(vout_le(vout_bytes), read_exact_4(rest2), txid)

def outpoint_beef.after_txid(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +rest: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{txid, rest2}:
          outpoint_beef.after_vout(read_exact_4(rest2), txid)

def outpoint_beef.magic_gate(+r: Result<&2, &2, SubjectEvidenceError, Unit>, +rest: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      outpoint_beef.after_txid(Cursor.read_exact(32, 32, rest), rest)

# ---- BRC-158 Outpoint BEEF ----

def outpoint_beef.after_magic(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +c: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{magic, rest}:
          outpoint_beef.magic_gate(prefix_gate(outpoint_prefix(magic)), rest)

def outpoint_beef.begin(+c: Cursor.Cursor) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  outpoint_beef.after_magic(read_exact_4(c), c)

def parse_outpoint_beef.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  match m:
    case None{}:
      Fail{BadBytes{}}
    case Some{c}:
      outpoint_beef.begin(c)

def parse_outpoint_beef(+bs: +List<U32>) -> Result<&2, &2, SubjectEvidenceError, OutpointBeef>:
  parse_outpoint_beef.go(Cursor.new_cursor(bs))

def body_version_bytes(v: BodyVersion) -> +List<U32>:
  match v:
    case BeefV1{}:
      [1, 0, 190, 239]
    case BeefV2{}:
      [2, 0, 190, 239]

def subject_beef_to_bytes(+env: SubjectBeef) -> +List<U32>:
  match env:
    case SubjectBeef{+txid, version, +body}:
      List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, [87, 9, 190, 239], txid), body_version_bytes(version)), body)

def outpoint_beef_to_bytes(+env: OutpointBeef) -> +List<U32>:
  match env:
    case OutpointBeef{+txid, vout, version, +body}:
      List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, [22, 167, 190, 239], txid), u32_to_le4(vout)), body_version_bytes(version)), body)

def envelope_matches.gate(+ok: Bool) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{SubjectMismatch{}}

def envelope_matches_selector(+env: SubjectBeef, +txid: +List<U32>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match env:
    case SubjectBeef{etxid, _, _}:
      envelope_matches.gate(bytes_eq(etxid, txid))

def envelope_matches_outpoint.gate(+ok: Bool) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{OutpointMismatch{}}

def envelope_matches_outpoint(+env: OutpointBeef, +txid: +List<U32>, +vout: U32) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match env:
    case OutpointBeef{etxid, evout, _, _}:
      envelope_matches_outpoint.gate(bytes_eq(etxid, txid) && U32.is_eq(evout, vout))

def network_port_availability() -> SubjectEvidencePort:
  Unavailable{}

# BRC-233 and BRC-158. Structural decoding stays available to callers that
# only route attachments. This path also verifies the exact selected subject.
type AttachmentError is Data:
  EnvelopeFailure{error: SubjectEvidenceError}
  PackageFailure{error: Package.PackageError}
  SubjectMissing{}
  OutputMissing{}

def attachment_subject.pick(hit: Bool, tx: Tx.TransactionBytes, rest: Maybe<&2, Tx.TransactionBytes>) -> Maybe<&2, Tx.TransactionBytes>:
  match hit:
    case True{}:
      Some{tx}
    case False{}:
      rest

def attachment_subject(records: +List<Wire.BeefV2Record>, +id: +List<U32>) -> Maybe<&2, Tx.TransactionBytes>:
  match records:
    case Nil{}:
      None{}
    case Wire.TxidOnlyV2{_} <> rest:
      attachment_subject(rest, id)
    case Wire.RawBeefV2{+tx, _} <> rest:
      attachment_subject.pick(bytes_eq(Tx.txid(tx), id), tx, attachment_subject(rest, id))

def attachment_verified(result: Result<&2, &2, Package.PackageError, Package.PackageResult>, tx: Tx.TransactionBytes) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  match result:
    case Fail{err}:
      Fail{PackageFailure{err}}
    case Done{_}:
      Done{tx}

def attachment_verify_subject(subject: Maybe<&2, Tx.TransactionBytes>, beef: Wire.BeefV2, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  match subject:
    case None{}:
      Fail{SubjectMissing{}}
    case Some{tx}:
      attachment_verified(Package.verify_beef_v2(beef, view, policy), tx)

def attachment_beef(beef: Wire.BeefV2, id: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  match beef:
    case Wire.BeefV2{+bumps, +records}:
      attachment_verify_subject(attachment_subject(records, id), Wire.BeefV2{bumps, records}, view, policy)

def attachment_v2(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, id: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  match parsed:
    case Fail{err}:
      Fail{PackageFailure{Package.WireFailure{err}}}
    case Done{beef}:
      attachment_beef(beef, id, view, policy)

def attachment_v1(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>, id: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  match parsed:
    case Fail{err}:
      Fail{PackageFailure{Package.WireFailure{err}}}
    case Done{beef}:
      attachment_beef(Graph.project_v1(beef), id, view, policy)

def verify_subject_envelope(parsed: Result<&2, &2, SubjectEvidenceError, SubjectBeef>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  match parsed:
    case Fail{err}:
      Fail{EnvelopeFailure{err}}
    case Done{SubjectBeef{id, version, body}}:
      attachment_v2(Wire.deserialize_v2_checked(List.append(&2, U32, body_version_bytes(version), body)), id, view, policy)

def verify_subject_beef(bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TransactionBytes>:
  verify_subject_envelope(parse_subject_beef(bytes), view, policy)

def attachment_output_pick(+outputs: +List<Tx.TxOutBytes>, +vout: U32, here: Bool) -> Result<&2, &2, AttachmentError, Tx.TxOutBytes>:
  match outputs:
    case Nil{}:
      Fail{OutputMissing{}}
    case output <> rest:
      match here:
        case True{}:
          Done{output}
        case False{}:
          +next = U32.sub(vout, 1)
          attachment_output_pick(rest, next, U32.is_eq(next, 0))

def attachment_output(tx: Result<&2, &2, AttachmentError, Tx.TransactionBytes>, +vout: U32) -> Result<&2, &2, AttachmentError, Tx.TxOutBytes>:
  match tx:
    case Fail{err}:
      Fail{err}
    case Done{Tx.TransactionBytes{_, _, outputs, _}}:
      attachment_output_pick(outputs, vout, U32.is_eq(vout, 0))

def verify_outpoint_version(version: BodyVersion, body: +List<U32>, id: +List<U32>, vout: U32, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TxOutBytes>:
  match version:
    case BeefV1{}:
      attachment_output(attachment_v1(Wire.deserialize_checked(List.append(&2, U32, body_version_bytes(BeefV1{}), body)), id, view, policy), vout)
    case BeefV2{}:
      attachment_output(attachment_v2(Wire.deserialize_v2_checked(List.append(&2, U32, body_version_bytes(BeefV2{}), body)), id, view, policy), vout)

def verify_outpoint_envelope(parsed: Result<&2, &2, SubjectEvidenceError, OutpointBeef>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TxOutBytes>:
  match parsed:
    case Fail{err}:
      Fail{EnvelopeFailure{err}}
    case Done{OutpointBeef{id, vout, version, body}}:
      verify_outpoint_version(version, body, id, vout, view, policy)

def verify_outpoint_beef(bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, AttachmentError, Tx.TxOutBytes>:
  verify_outpoint_envelope(parse_outpoint_beef(bytes), view, policy)

def beef_verification_port_availability() -> SubjectEvidencePort:
  Available{}

def chars_eq(+c1: Char, +c2: Char) -> Bool:
  match c1 c2:
    case Chr{x} Chr{y}:
      U32.is_eq(x, y)

# ==============================================================================
# BRC-237 §5 — reading a statement: the pure binding rules
# ==============================================================================

def string_eq.go(+a: String, +b: String, eq: Bool) -> Bool:
  match a b:
    case SNil{} SNil{}:
      eq
    case SNil{} _:
      False{}
    case _ SNil{}:
      False{}
    case SCon{c1, t1} SCon{c2, t2}:
      string_eq.go(t1, t2, eq && chars_eq(c1, c2))

def string_eq(+a: String, +b: String) -> Bool:
  string_eq.go(a, b, True{})

def all_32(+xs: +List<+List<U32>>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      all_32(t, acc && is_32(h))

def all_anchors_32(+xs: +List<Anchor>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case Anchor{block_hash, _, txid}:
          all_anchors_32(t, acc && is_32(block_hash) && is_32(txid))

def all_unresolved_32(+xs: +List<UnresolvedEntry>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case UnresolvedEntry{txid, _}:
          all_unresolved_32(t, acc && is_32(txid))

def bytes_lt.pick(+eq: Bool, +this_lt: Bool, +recurse: Bool) -> Bool:
  match eq:
    case True{}:
      recurse
    case False{}:
      this_lt

def bytes_lt.go(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      False{}
    case Nil{} _:
      True{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_lt.pick(U32.is_eq(x, y), U32.is_lt(x, y), bytes_lt.go(xt, yt))

def bytes_lt(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_lt.go(a, b)

# Strictly ascending bytewise order over txid lists (no duplicates).
def ascending.go(+xs: +List<+List<U32>>, +prev: +List<U32>, +ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      ascending.go(t, h, ok && bytes_lt(prev, h))

def ascending.rest(+xs: +List<+List<U32>>, +prev: +List<U32>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      ascending.rest(t, h, ok && bytes_lt(prev, h))

def ascending(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      ascending.rest(t, h, True{})

def anchor_txid(+a: Anchor) -> +List<U32>:
  match a:
    case Anchor{_, _, txid}:
      txid

def anchor_height(+a: Anchor) -> U64.U64:
  match a:
    case Anchor{_, height, _}:
      height

def singleton_height(+xs: +List<Anchor>) -> U64.U64:
  match xs:
    case Con{h, Nil{}}:
      anchor_height(h)
    case _:
      U64.U64{0, 0}

def anchor_block_hash(+a: Anchor) -> +List<U32>:
  match a:
    case Anchor{block_hash, _, _}:
      block_hash

def anchor_height_le(+xs: +List<Anchor>, +limit: U64.U64) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      u64_le(anchor_height(h), limit) && anchor_height_le(t, limit)

def ascending_anchors.rest(+xs: +List<Anchor>, +prev: +List<U32>, +ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case Anchor{_, _, txid}:
          ascending_anchors.rest(t, txid, ok && bytes_lt(prev, txid))

def ascending_anchors(+xs: +List<Anchor>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      ascending_anchors.rest(t, anchor_txid(h), True{})

def unresolved_txid(+e: UnresolvedEntry) -> +List<U32>:
  match e:
    case UnresolvedEntry{txid, _}:
      txid

def unresolved_vout(+e: UnresolvedEntry) -> U32:
  match e:
    case UnresolvedEntry{_, vout}:
      vout

def entry_lt.go(+lt: Bool, +eq: Bool, +pv: U32, +v: U32) -> Bool:
  match lt:
    case True{}:
      True{}
    case False{}:
      match eq:
        case True{}:
          U32.is_lt(pv, v)
        case False{}:
          False{}

def entry_lt(+pt: +List<U32>, +pv: U32, +t: +List<U32>, +v: U32) -> Bool:
  entry_lt.go(bytes_lt(pt, t), bytes_eq(pt, t), pv, v)

def ascending_unresolved.rest(+xs: +List<UnresolvedEntry>, +prev_txid: +List<U32>, +prev_vout: U32, +ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      match h:
        case UnresolvedEntry{txid, vout}:
          ascending_unresolved.rest(t, txid, vout, ok && entry_lt(prev_txid, prev_vout, txid, vout))

def ascending_unresolved(+xs: +List<UnresolvedEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      ascending_unresolved.rest(t, unresolved_txid(h), unresolved_vout(h), True{})

def has_txid(+xs: +List<+List<U32>>, +txid: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      bytes_eq(h, txid) || has_txid(t, txid)

def anchor_has_txid(+xs: +List<Anchor>, +txid: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      match h:
        case Anchor{_, _, atxid}:
          bytes_eq(atxid, txid) || anchor_has_txid(t, txid)

def unconfirmed_contains_txid(+xs: +List<+List<U32>>, +txid: +List<U32>) -> Bool:
  has_txid(xs, txid)

def shared_anchor_unconfirmed(+anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>) -> Bool:
  match anchors:
    case Nil{}:
      False{}
    case +h <> t:
      unconfirmed_contains_txid(unconfirmed, anchor_txid(h)) || shared_anchor_unconfirmed(t, unconfirmed)

# ==============================================================================
# BRC-237 §5 — the agreement/coherence gates (groups A/B/C)
# ==============================================================================

def gate_unit(+ok: Bool, +e: SubjectEvidenceError) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{e}

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def lists_bytes_eq.go(+a: +List<+List<U32>>, +b: +List<+List<U32>>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      lists_bytes_eq.go(xt, yt, eq && bytes_eq(x, y))

def lists_bytes_eq(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> Bool:
  lists_bytes_eq.go(a, b, True{})

def u64_inc.go(+lo: U32, +hi: U32, carry: Bool) -> U64.U64:
  match carry:
    case True{}:
      U64.U64{0, U32.add(hi, 1)}
    case False{}:
      U64.U64{U32.add(lo, 1), hi}

def u64_inc(+x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{lo, hi}:
      u64_inc.go(lo, hi, U32.is_eq(lo, 4294967295))

def sub_plus_one.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> U64.U64:
  match r:
    case Done{v}:
      u64_inc(v)
    case Fail{_}:
      U64.U64{0, 0}

def sub_plus_one(+a: U64.U64, +b: U64.U64) -> U64.U64:
  sub_plus_one.go(U64.sub(a, b))

# ---- Group B: membership / binding rules of §5 ----

def unresolved_empty_gate(+eq: Bool, +fully_anchored: Bool) -> Bool:
  match eq:
    case True{}:
      fully_anchored
    case False{}:
      notb(fully_anchored)

def unresolved_empty_of(+xs: +List<UnresolvedEntry>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _ <> _:
      False{}

def validated_subset_of(+validated: +List<+List<U32>>, +unconfirmed: +List<+List<U32>>) -> Bool:
  match validated:
    case Nil{}:
      True{}
    case +h <> t:
      has_txid(unconfirmed, h) && validated_subset_of(t, unconfirmed)

def unresolved_bind_of(+unresolved: +List<UnresolvedEntry>, +anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +validated: +List<+List<U32>>) -> Bool:
  match unresolved:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case UnresolvedEntry{txid, _}:
          notb(anchor_has_txid(anchors, txid)) && notb(has_txid(unconfirmed, txid)) && notb(has_txid(validated, txid)) && unresolved_bind_of(t, anchors, unconfirmed, validated)

def payment_validated_ok.go(+in_validated: Bool, +eq: Bool, +fully_anchored: Bool) -> Bool:
  match in_validated:
    case True{}:
      eq && fully_anchored
    case False{}:
      True{}

# BRC-237 §5 — the payment is in `validated` only if `validated` equals
# `unconfirmed` and `fullyAnchored` is true.
def payment_validated_ok(+validated: +List<+List<U32>>, +unconfirmed: +List<+List<U32>>, +txid: +List<U32>, +fully_anchored: Bool) -> Bool:
  payment_validated_ok.go(has_txid(validated, txid), lists_bytes_eq(validated, unconfirmed), fully_anchored)

# ==============================================================================
# BRC-237 §3/§5 — driver: per-field gates over the three groups
# ==============================================================================

def version_ok(+v: String) -> Bool:
  string_eq(v, "bsv-payment-evidence/v1")

# ---- Group A: shape of every array + version + anchor heights ----

def statement_a.go(+r_version: Result<&2, &2, SubjectEvidenceError, Unit>, +r_anchors: Result<&2, &2, SubjectEvidenceError, Unit>, +r_unconfirmed: Result<&2, &2, SubjectEvidenceError, Unit>, +r_validated: Result<&2, &2, SubjectEvidenceError, Unit>, +r_unresolved: Result<&2, &2, SubjectEvidenceError, Unit>, +r_tip: Result<&2, &2, SubjectEvidenceError, Unit>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match r_version:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match r_anchors:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match r_unconfirmed:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match r_validated:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  match r_unresolved:
                    case Fail{e}:
                      Fail{e}
                    case Done{_}:
                      r_tip

def statement_a(+version: String, +anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +validated: +List<+List<U32>>, +unresolved: +List<UnresolvedEntry>, +tip_height: U64.U64) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  statement_a.go(
    gate_unit(version_ok(version), BadVersion{}),
    gate_unit(ascending_anchors(anchors) && all_anchors_32(anchors, True{}), NonAscending{}),
    gate_unit(ascending(unconfirmed) && all_32(unconfirmed, True{}), NonAscending{}),
    gate_unit(ascending(validated) && all_32(validated, True{}), NonAscending{}),
    gate_unit(ascending_unresolved(unresolved) && all_unresolved_32(unresolved, True{}), NonAscending{}),
    gate_unit(anchor_height_le(anchors, tip_height), BadAnchor{}))

def statement_b.go(+r_disjoint: Result<&2, &2, SubjectEvidenceError, Unit>, +r_located: Result<&2, &2, SubjectEvidenceError, Unit>, +r_by_anchor: Result<&2, &2, SubjectEvidenceError, Unit>, +r_unres_empty: Result<&2, &2, SubjectEvidenceError, Unit>, +r_subset: Result<&2, &2, SubjectEvidenceError, Unit>, +r_unres_bind: Result<&2, &2, SubjectEvidenceError, Unit>, +r_payment_validated: Result<&2, &2, SubjectEvidenceError, Unit>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match r_disjoint:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match r_located:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match r_by_anchor:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match r_unres_empty:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  match r_subset:
                    case Fail{e}:
                      Fail{e}
                    case Done{_}:
                      match r_unres_bind:
                        case Fail{e}:
                          Fail{e}
                        case Done{_}:
                          r_payment_validated

def anchored_b.located(+not_in_unconfirmed: Bool, +in_anchors: Bool) -> Bool:
  match in_anchors:
    case True{}:
      True{}
    case False{}:
      notb(not_in_unconfirmed)

def anchored_b.anchor_ok(+unconfirmed_empty: Bool, +distances_zero: Bool) -> Bool:
  unconfirmed_empty && distances_zero

def unconfirmed_is_empty(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _ <> _:
      False{}

def maybe_zero(+m: Maybe<&2, U64.U64>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{v}:
      u64_is_zero(v)

def anchored_b.by_anchor(+in_anchors: Bool, +anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>) -> Bool:
  match in_anchors:
    case False{}:
      True{}
    case True{}:
      anchored_b.anchor_ok(unconfirmed_is_empty(unconfirmed), maybe_zero(distance_min) && maybe_zero(distance_max))

def statement_b(+anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +validated: +List<+List<U32>>, +unresolved: +List<UnresolvedEntry>, +txid: +List<U32>, +distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>, +fully_anchored: Bool) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  statement_b.go(
    gate_unit(notb(shared_anchor_unconfirmed(anchors, unconfirmed)), BadBinding{}),
    gate_unit(anchored_b.located(notb(has_txid(unconfirmed, txid)), anchor_has_txid(anchors, txid)), BadBinding{}),
    gate_unit(anchored_b.by_anchor(anchor_has_txid(anchors, txid), anchors, unconfirmed, distance_min, distance_max), BadBinding{}),
    gate_unit(unresolved_empty_gate(unresolved_empty_of(unresolved), fully_anchored), BadBinding{}),
    gate_unit(validated_subset_of(validated, unconfirmed), BadBinding{}),
    gate_unit(unresolved_bind_of(unresolved, anchors, unconfirmed, validated), BadBinding{}),
    gate_unit(payment_validated_ok(validated, unconfirmed, txid, fully_anchored), BadBinding{}))

def min_present_ok(+m: Maybe<&2, U64.U64>, +unconfirmed: +List<+List<U32>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{v}:
      notb(u64_is_zero(v)) && u64_le(v, U64.U64{U32.from_nat(List.length(&2, List<&2, U32>, unconfirmed)), 0})

def max_present_ok(+m: Maybe<&2, U64.U64>, +unconfirmed: +List<+List<U32>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{v}:
      notb(u64_is_zero(v)) && u64_le(v, U64.U64{U32.from_nat(List.length(&2, List<&2, U32>, unconfirmed)), 0})

def is_none(+m: Maybe<&2, U64.U64>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

# ---- Group C: coherence rules of §2/§5 ----

def validation_match(+v: Validation, +is_all: Bool, +is_none: Bool) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match v:
    case ValidationAll{}:
      gate_unit(is_all, BadValidation{})
    case ValidationNone{}:
      gate_unit(is_none, BadValidation{})
    case ValidationPartial{}:
      gate_unit(notb(is_all || is_none), BadValidation{})

def statement_c2(+is_all: Bool, +is_none: Bool, +actual: Validation) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  validation_match(actual, is_all, is_none)

def min_ok(+distance_min: Maybe<&2, U64.U64>, +anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>) -> Bool:
  match anchors:
    case Nil{}:
      # distanceMin MUST be null exactly when anchors is empty; if anchors empty, min must be None
      is_none(distance_min)
    case _ <> _:
      # anchors present: min must be Some{v}, with 1 <= v <= len(unconfirmed)
      min_present_ok(distance_min, unconfirmed)

def max_ok(+distance_max: Maybe<&2, U64.U64>, +unconfirmed: +List<+List<U32>>, +fully_anchored: Bool) -> Bool:
  match fully_anchored:
    case True{}:
      # distanceMax must be Some{v}, 1 <= v <= len(unconfirmed)
      max_present_ok(distance_max, unconfirmed)
    case False{}:
      is_none(distance_max)

def min_le_max(+distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>) -> Bool:
  match distance_min:
    case None{}:
      True{}
    case Some{mn}:
      match distance_max:
        case None{}:
          True{}
        case Some{mx}:
          u64_le(mn, mx)

def distance_rules.go(+min_ok: Bool, +max_ok: Bool, +min_le_max: Bool) -> Bool:
  min_ok && max_ok && min_le_max

def distance_rules(+distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>, +anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +fully_anchored: Bool) -> Bool:
  distance_rules.go(
    min_ok(distance_min, anchors, unconfirmed),
    max_ok(distance_max, unconfirmed, fully_anchored),
    min_le_max(distance_min, distance_max))

def statement_c3.go(+r: Result<&2, &2, SubjectEvidenceError, Unit>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{Unit{}}

def statement_c3(+anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +txid: +List<U32>, +distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>, +fully_anchored: Bool) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  statement_c3.go(gate_unit(distance_rules(distance_min, distance_max, anchors, unconfirmed, fully_anchored), BadDistance{}))

def validated_is_empty(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _ <> _:
      False{}

def lowest_fee_rate_ok(+m: Maybe<&2, LowestFeeRate>, +validated: +List<+List<U32>>) -> Bool:
  match m:
    case None{}:
      validated_is_empty(validated)
    case Some{rate}:
      match rate:
        case LowestFeeRate{bytes, satoshis}:
          notb(validated_is_empty(validated)) && notb(u64_is_zero(bytes))

def conflicts_ok(+conflicts: Conflicts, +made_at: U64.U64) -> Bool:
  match conflicts:
    case ConflictsUnchecked{}:
      True{}
    case ConflictsChecked{at, found, kind, scope}:
      u64_le(at, made_at)

def statement_c1(+r_conflicts: Result<&2, &2, SubjectEvidenceError, Unit>, +r_fee: Result<&2, &2, SubjectEvidenceError, Unit>, +r_event: Result<&2, &2, SubjectEvidenceError, Unit>, +r_depth: Result<&2, &2, SubjectEvidenceError, Unit>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match r_conflicts:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match r_fee:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match r_event:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              r_depth

def event_ok(+status: Status, +anchors: +List<Anchor>, +txid: +List<U32>) -> Bool:
  match status:
    case Status{event, depth}:
      match event:
        case Mined{}:
          anchor_has_txid(anchors, txid)
        case _:
          notb(anchor_has_txid(anchors, txid))

def is_mined(+e: StatusEvent) -> Bool:
  match e:
    case Mined{}:
      True{}
    case _:
      False{}

def depth_ok.go(+mined: Bool, +depth: Maybe<&2, U64.U64>, +anchors: +List<Anchor>, +tip_height: U64.U64, +txid: +List<U32>) -> Bool:
  match mined:
    case True{}:
      match depth:
        case None{}:
          False{}
        case Some{n}:
          u64_eq(n, sub_plus_one(tip_height, singleton_height(anchors)))
    case False{}:
      is_none(depth)

def depth_ok(+status: Status, +anchors: +List<Anchor>, +tip_height: U64.U64, +txid: +List<U32>) -> Bool:
  match status:
    case Status{event, depth}:
      depth_ok.go(is_mined(event), depth, anchors, tip_height, txid)

def statement_c.go(+r_c1: Result<&2, &2, SubjectEvidenceError, Unit>, +r_c2: Result<&2, &2, SubjectEvidenceError, Unit>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match r_c1:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      r_c2

def statement_c(+anchors: +List<Anchor>, +unconfirmed: +List<+List<U32>>, +validated: +List<+List<U32>>, +unresolved: +List<UnresolvedEntry>, +txid: +List<U32>, +validation: Validation, +status: Status, +conflicts: Conflicts, +lowest_fee_rate: Maybe<&2, LowestFeeRate>, +made_at: U64.U64, +tip_height: U64.U64, +fully_anchored: Bool, +distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  statement_c.go(
    statement_c1(
      gate_unit(conflicts_ok(conflicts, made_at), BadBinding{}),
      gate_unit(lowest_fee_rate_ok(lowest_fee_rate, validated), BadBinding{}),
      gate_unit(event_ok(status, anchors, txid), BadStatusEvent{}),
      gate_unit(depth_ok(status, anchors, tip_height, txid), BadStatusEvent{})),
    statement_c2(lists_bytes_eq(validated, unconfirmed) && fully_anchored, validated_is_empty(validated) && notb(unconfirmed_is_empty(unconfirmed)), validation))

def validate_statement.go(+r_a: Result<&2, &2, SubjectEvidenceError, Unit>, +r_b: Result<&2, &2, SubjectEvidenceError, Unit>, +r_c: Result<&2, &2, SubjectEvidenceError, Unit>, +r_d: Result<&2, &2, SubjectEvidenceError, Unit>) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match r_a:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match r_b:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match r_c:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              r_d

def tip_height_of(+t: Tip) -> U64.U64:
  match t:
    case Tip{_, height}:
      height


def validate_statement(+s: EvidenceStatement) -> Result<&2, &2, SubjectEvidenceError, Unit>:
  match s:
    case EvidenceStatement{+anchors, +conflicts, +distance_min, +distance_max, +fully_anchored, +lowest_fee_rate, +made_at, +status, +tip, +txid, +unconfirmed, +unresolved, +validated, +validation, +version}:
      validate_statement.go(
        statement_a(version, anchors, unconfirmed, validated, unresolved, tip_height_of(tip)),
        statement_b(anchors, unconfirmed, validated, unresolved, txid, distance_min, distance_max, fully_anchored),
        statement_c(anchors, unconfirmed, validated, unresolved, txid, validation, status, conflicts, lowest_fee_rate, made_at, tip_height_of(tip), fully_anchored, distance_min, distance_max),
        statement_c3(anchors, unconfirmed, txid, distance_min, distance_max, fully_anchored))












# ==============================================================================
# BRC-237 §4 — canonical-form encoder
# ==============================================================================

def u32_decimal.go(+fuel: Nat, +n: U32, +started: Bool, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+q:
      match n:
        case 0:
          match started:
            case True{}:
              acc
            case False{}:
              SCon{Chr{48}, SNil{}}
        case _:
          u32_decimal.go(q, U32.div(n, 10), True{}, SCon{Chr{U32.add(U32.mod(n, 10), 48)}, acc})

def u32_decimal(+n: U32) -> String:
  u32_decimal.go(10n, n, False{}, SNil{})

def nib.go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(n, 48)}
    case False{}:
      Chr{U32.add(n, 87)}

def nib(+n: U32) -> Char:
  nib.go(n, U32.is_lt(n, 10))

def byte_hex(+b: U32) -> String:
  SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.and(b, 15)), SNil{}}}

def hex_lower(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> t:
      byte_hex(h) ++ hex_lower(t)

def bool_json(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def validation_string(v: Validation) -> String:
  match v:
    case ValidationNone{}:
      "none"
    case ValidationPartial{}:
      "partial"
    case ValidationAll{}:
      "all"

def status_event_string(+e: StatusEvent) -> String:
  match e:
    case Received{}:
      "received"
    case SignedLocally{}:
      "signed-locally"
    case HandedToBroadcaster{}:
      "handed-to-broadcaster"
    case SeenByNetwork{}:
      "seen-by-network"
    case Mined{}:
      "mined"

def conflicts_kind_string(+k: ConflictKind) -> String:
  match k:
    case OwnNode{}:
      "own-node"
    case ThirdParty{}:
      "third-party"

def conflicts_scope_string(+s: ConflictScope) -> String:
  match s:
    case Payment{}:
      "payment"
    case Unconfirmed{}:
      "unconfirmed"

def u32_is_zero_checked(+x: U64.U64) -> Bool:
  u64_le(x, U64.U64{4294967295, 0})

def anchor_heights_ok(+anchors: +List<Anchor>) -> Bool:
  match anchors:
    case Nil{}:
      True{}
    case +h <> t:
      u32_is_zero_checked(anchor_height(h)) && anchor_heights_ok(t)

def conflicts_at_ok(+c: Conflicts) -> Bool:
  match c:
    case ConflictsUnchecked{}:
      True{}
    case ConflictsChecked{at, _, _, _}:
      u32_is_zero_checked(at)

def distance_ok(+m: Maybe<&2, U64.U64>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{v}:
      u32_is_zero_checked(v)

def fee_rate_ok(+m: Maybe<&2, LowestFeeRate>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{rate}:
      match rate:
        case LowestFeeRate{bytes, satoshis}:
          u32_is_zero_checked(bytes) && u32_is_zero_checked(satoshis)

# Integer gates: every integer field must fit 2^53-1 (canonical form) AND U32 (this module renders U32 only).
def int_ok_all(+anchors: +List<Anchor>, +tip_height: U64.U64, +made_at: U64.U64, +conflicts: Conflicts, +distance_min: Maybe<&2, U64.U64>, +distance_max: Maybe<&2, U64.U64>, +lowest_fee_rate: Maybe<&2, LowestFeeRate>) -> Bool:
  u32_is_zero_checked(tip_height) && u32_is_zero_checked(made_at) && anchor_heights_ok(anchors) && conflicts_at_ok(conflicts) && distance_ok(distance_min) && distance_ok(distance_max) && fee_rate_ok(lowest_fee_rate)

def u32_decimal_result.go(+hi_is_zero: Bool, +lo: U32) -> String:
  match hi_is_zero:
    case True{}:
      u32_decimal(lo)
    case False{}:
      "4294967295"

def u32_decimal_result(+x: U64.U64) -> String:
  match x:
    case U64.U64{lo, hi}:
      u32_decimal_result.go(U32.is_eq(hi, 0), lo)

def conflict_json(+c: Conflicts) -> String:
  match c:
    case ConflictsUnchecked{}:
      "{\"checked\":false}"
    case ConflictsChecked{at, found, kind, scope}:
      "{\"at\":" ++ u32_decimal_result(at) ++ ",\"checked\":true,\"found\":" ++ bool_json(found) ++ ",\"kind\":\"" ++ conflicts_kind_string(kind) ++ "\",\"scope\":\"" ++ conflicts_scope_string(scope) ++ "\"}"

def tip_json(+t: Tip) -> String:
  match t:
    case Tip{+block_hash, height}:
      "{\"blockHash\":\"" ++ hex_lower(block_hash) ++ "\",\"height\":" ++ u32_decimal_result(height) ++ "}"

def anchor_json(+a: Anchor) -> String:
  match a:
    case Anchor{+block_hash, height, +txid}:
      "{\"blockHash\":\"" ++ hex_lower(block_hash) ++ "\",\"height\":" ++ u32_decimal_result(height) ++ ",\"txid\":\"" ++ hex_lower(txid) ++ "\"}"

def join_anchors(+xs: +List<Anchor>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case Con{h, Con{h2, rest}}:
      anchor_json(h) ++ "," ++ join_anchors(Con{h2, rest})
    case Con{h, Nil{}}:
      anchor_json(h)

def anchors_json(+xs: +List<Anchor>) -> String:
  match xs:
    case Nil{}:
      "[]"
    case Con{h, Nil{}}:
      "[" ++ anchor_json(h) ++ "]"
    case Con{h, Con{_, _}}:
      "[" ++ join_anchors(xs) ++ "]"

def join_txid_list(+xs: +List<+List<U32>>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case Con{h, Nil{}}:
      "\"" ++ hex_lower(h) ++ "\""
    case Con{h, Con{h2, rest}}:
      "\"" ++ hex_lower(h) ++ "\"," ++ join_txid_list(Con{h2, rest})
    case Con{h, Nil{}}:
      "\"" ++ hex_lower(h) ++ "\""

def txid_list_json(+xs: +List<+List<U32>>) -> String:
  match xs:
    case Nil{}:
      "[]"
    case Con{h, Nil{}}:
      "[\"" ++ hex_lower(h) ++ "\"]"
    case Con{h, Con{_, _}}:
      "[" ++ join_txid_list(xs) ++ "]"

def unresolved_entry_json(+e: UnresolvedEntry) -> String:
  match e:
    case UnresolvedEntry{+txid, vout}:
      "{\"txid\":\"" ++ hex_lower(txid) ++ "\",\"vout\":" ++ u32_decimal(vout) ++ "}"

def join_unresolved(+xs: +List<UnresolvedEntry>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case Con{h, Con{h2, rest}}:
      unresolved_entry_json(h) ++ "," ++ join_unresolved(Con{h2, rest})
    case Con{h, Nil{}}:
      unresolved_entry_json(h)

def unresolved_json(+xs: +List<UnresolvedEntry>) -> String:
  match xs:
    case Nil{}:
      "[]"
    case Con{h, Nil{}}:
      "[" ++ unresolved_entry_json(h) ++ "]"
    case Con{h, Con{_, _}}:
      "[" ++ join_unresolved(xs) ++ "]"

def depth_json(+m: Maybe<&2, U64.U64>) -> String:
  match m:
    case None{}:
      "null"
    case Some{v}:
      u32_decimal_result(v)

def status_json(+s: Status) -> String:
  match s:
    case Status{event, depth}:
      "{\"depth\":" ++ depth_json(depth) ++ ",\"event\":\"" ++ status_event_string(event) ++ "\"}"

def lowest_fee_json(+m: Maybe<&2, LowestFeeRate>) -> String:
  match m:
    case None{}:
      "null"
    case Some{rate}:
      match rate:
        case LowestFeeRate{bytes, satoshis}:
          "{\"bytes\":" ++ u32_decimal_result(bytes) ++ ",\"satoshis\":" ++ u32_decimal_result(satoshis) ++ "}"

def opt_u64_json(+m: Maybe<&2, U64.U64>) -> String:
  match m:
    case None{}:
      "null"
    case Some{v}:
      u32_decimal_result(v)

def emit_statement(+s: EvidenceStatement) -> String:
  match s:
    case EvidenceStatement{+anchors, +conflicts, +distance_min, +distance_max, +fully_anchored, +lowest_fee_rate, +made_at, +status, +tip, +txid, +unconfirmed, +unresolved, +validated, +validation, +version}:
      "{\"anchors\":" ++ anchors_json(anchors) ++ ",\"conflicts\":" ++ conflict_json(conflicts) ++ ",\"distanceMax\":" ++ opt_u64_json(distance_max) ++ ",\"distanceMin\":" ++ opt_u64_json(distance_min) ++ ",\"fullyAnchored\":" ++ bool_json(fully_anchored) ++ ",\"lowestFeeRate\":" ++ lowest_fee_json(lowest_fee_rate) ++ ",\"madeAt\":" ++ u32_decimal_result(made_at) ++ ",\"status\":" ++ status_json(status) ++ ",\"tip\":" ++ tip_json(tip) ++ ",\"txid\":\"" ++ hex_lower(txid) ++ "\",\"unconfirmed\":" ++ txid_list_json(unconfirmed) ++ ",\"unresolved\":" ++ unresolved_json(unresolved) ++ ",\"validated\":" ++ txid_list_json(validated) ++ ",\"validation\":\"" ++ validation_string(validation) ++ "\",\"version\":\"" ++ version ++ "\"}"

def statement_to_canonical_json.int_gate(+ok: Bool, +s: EvidenceStatement) -> Result<&2, &2, SubjectEvidenceError, String>:
  match ok:
    case False{}:
      Fail{NonCanonicalInteger{}}
    case True{}:
      Done{emit_statement(s)}

def statement_to_canonical_json.anchors_of(+s: EvidenceStatement) -> +List<Anchor>:
  match s:
    case EvidenceStatement{+anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      anchors

def statement_to_canonical_json.tip_height(+s: EvidenceStatement) -> U64.U64:
  match s:
    case EvidenceStatement{anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      tip_height_of(tip)

def statement_to_canonical_json.made_at(+s: EvidenceStatement) -> U64.U64:
  match s:
    case EvidenceStatement{anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      made_at

def statement_to_canonical_json.conflicts(+s: EvidenceStatement) -> Conflicts:
  match s:
    case EvidenceStatement{anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      conflicts

def statement_to_canonical_json.distance_min(+s: EvidenceStatement) -> Maybe<&2, U64.U64>:
  match s:
    case EvidenceStatement{anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      distance_min

def statement_to_canonical_json.distance_max(+s: EvidenceStatement) -> Maybe<&2, U64.U64>:
  match s:
    case EvidenceStatement{anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      distance_max

def statement_to_canonical_json.lowest_fee_rate(+s: EvidenceStatement) -> Maybe<&2, LowestFeeRate>:
  match s:
    case EvidenceStatement{anchors, conflicts, distance_min, distance_max, fully_anchored, lowest_fee_rate, made_at, status, tip, txid, unconfirmed, unresolved, validated, validation, version}:
      lowest_fee_rate

def statement_to_canonical_json.ints_ok.go(+s: EvidenceStatement) -> Bool:
  int_ok_all(statement_to_canonical_json.anchors_of(s), statement_to_canonical_json.tip_height(s), statement_to_canonical_json.made_at(s), statement_to_canonical_json.conflicts(s), statement_to_canonical_json.distance_min(s), statement_to_canonical_json.distance_max(s), statement_to_canonical_json.lowest_fee_rate(s))

def statement_to_canonical_json.go(+r: Result<&2, &2, SubjectEvidenceError, Unit>, +s: EvidenceStatement) -> Result<&2, &2, SubjectEvidenceError, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      statement_to_canonical_json.int_gate(statement_to_canonical_json.ints_ok.go(s), s)

def statement_to_canonical_json(+s: EvidenceStatement) -> Result<&2, &2, SubjectEvidenceError, String>:
  statement_to_canonical_json.go(validate_statement(s), s)

# BRC-237 §7. Statement validity and trust in the signer are caller checks.
type StatementSignatureError is Data:
  BadStatementBytes{}
  SignatureFailure{error: Msg.MsgError}

def statement_signature_result(checked: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> Result<&2, &2, StatementSignatureError, Msg.AuthenticatedSigned>:
  match checked:
    case Fail{err}:
      Fail{SignatureFailure{err}}
    case Done{signed}:
      Done{signed}

def verify_statement_signature.parsed(env: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, +statement_bytes: +List<U32>, recipient_key: +List<U32>) -> Result<&2, &2, StatementSignatureError, Msg.AuthenticatedSigned>:
  match env:
    case Fail{err}:
      Fail{SignatureFailure{err}}
    case Done{envelope}:
      statement_signature_result(Msg.verify_signed(statement_bytes, envelope, recipient_key))

def verify_statement_signature.bytes(ok: Bool, statement_bytes: +List<U32>, signature_wire: +List<U32>, recipient_key: +List<U32>) -> Result<&2, &2, StatementSignatureError, Msg.AuthenticatedSigned>:
  match ok:
    case False{}:
      Fail{BadStatementBytes{}}
    case True{}:
      verify_statement_signature.parsed(Msg.parse_signed(signature_wire), statement_bytes, recipient_key)

def verify_statement_signature(+statement_bytes: +List<U32>, signature_wire: +List<U32>, recipient_key: +List<U32>) -> Result<&2, &2, StatementSignatureError, Msg.AuthenticatedSigned>:
  verify_statement_signature.bytes(Validated.bytes_ok(statement_bytes), statement_bytes, signature_wire, recipient_key)
