import Base
import ../wallet/amounts.bend as Amounts
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../crypto/aes_gcm.bend as Aes
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_wire.bend as Wire
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as Tx
import ./common.bend as Common
import ./private_remittance.bend as Remittance

# ==============================================================================
# Outpoint records, user-wallet rows, encrypted-envelope header and sync cursor
# (bsv-plan-cat-outpoint-metadata)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/outpoints/0036.md   BRC-36 (base outpoint object; binary profile)
#   ReferenceRepos/BRCs/outpoints/0037.md   BRC-37 (basket + customInstructions extension)
#   ReferenceRepos/BRCs/outpoints/0038.md   BRC-38 (user wallet data format)
#   ReferenceRepos/BRCs/outpoints/0039.md   BRC-39 (encrypted export envelope, wallet.brc39)
#   ReferenceRepos/BRCs/outpoints/0040.md   BRC-40 (user wallet data synchronization)
#   ReferenceRepos/ts-stack/packages/sdk/src/storage
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#
# WHAT THIS MODULE IS
#   The named, typed boundary for four tightly-scoped families:
#
#     1. BRC-36/37 outpoint records — a BRC-36 base object (outpoint = 32-byte
#        txid + vout as U32, satoshis as U64, optional-absent locking script
#        handled by the host, required Atomic BEEF `tx` payload treated as
#        OPAQUE bytes) extended per BRC-37 with `basket` (BRC-46-normalized
#        name) and optional `customInstructions` (basket-defined, opaque text
#        preserved unchanged — BRC-37 pins no schema and this module
#        invents none).
#     2. BRC-38 user-wallet records — the `outputs` portable row (§7.7,
#        load-bearing fields only) and the §4 top-level export header
#        (`brc == 38`, `title == "User Wallet Data Format"`,
#        `formatVersion == 1`). Timestamps are checked against the §5.1
#        exact form `YYYY-MM-DDTHH:MM:SS.sssZ`.
#     3. BRC-39 encrypted envelope — the §5/§6 fixed 33-byte header and the
#        §11/§11.1 pre-derivation validation rules. ALL checks happen BEFORE
#        Argon2id work when the wallet first uses parse_envelope to validate
#        the header. Opening verifies AES-256-GCM under a supplied derived key
#        before releasing the plaintext. The fixtures use the BRC-39 §14 files.
#     4. BRC-40 sync cursor/delta fields — the §Request Rules offsets list
#        (exactly the twelve spec-ordered entity names), the consumer-side
#        sync cursor (inclusive `since` watermark as an RFC 3339
#        `YYYY-MM-DDTHH:MM:SS.sssZ` timestamp, exactly-12 per-entity offset
#        counts, `Maybe<&2, String>` for "no watermark yet"), the §Consumer
#        Merge Behavior idMap consistency rule (a producer ID that remaps
#        to a different local ID MUST fail), and the cycle-completion rule
#        (all twelve entity-array properties present and empty).
#
#   CROSS-CUTTING INVARIANT (the bead's binding): every record and every
#   update binds to the EXACT outpoint it belongs to — `(txid: 32 bytes,
#   vout: U32)`, byte-equality on the txid, order-sensitive. Updates whose
#   outpoint differs are rejected with `OutpointMismatch{}` and the returned
#   record preserves the record's exact outpoint identity.
#
# WHAT THIS MODULE IS NOT
#   * BRC-39 password NFC, Argon2id, export construction and BRC-38 document
#     validation are wallet dependencies. The derived key must belong to
#     this file's salt and work factors.
#   * No storage, no transport, no network — BRC-38 import/export,
#     `.brc38.json` JCS serialization, BRC-39 file emission, BRC-40 chunk
#     production/consumption are ADAPTER duties. The sync network port is
#     `network_sync_port_availability`.
#   * Basket association carries structurally checked fields. The BRC-36
#     evidence verifier separately binds verified Atomic BEEF to an output
#     and the wallet supplies the chain view and spendability state.
#   * No `null` JSON handling and no JCS canonicalization — JSON framing is
#     the host's; this module validates the typed records the host decoded.
#   * No universal schema for `customInstructions` (BRC-37 forbids one) and
#     no schema for BRC-38's `syncMap`/`history`/`notify` JSON-in-string
#     fields (DEPENDENCY/ADAPTER: the host decodes them; they are not
#     inspected here).
#   * The §8/§9 export-closure and relationship-integrity rules of BRC-38
#     (foreign-key closure over `tables`, monitor_events exclusion,
#     ordering rules) are NOT enforceable at this row-level boundary —
#     recorded as GAP in the ledger.
#
# NUMERIC WIRE CONTRACT (unchanged from the rest of the tree):
#   satoshis, output IDs and user IDs travel as checked two-word U64
#   (`U64.U64`); vout travels as U32; sync offsets travel as U32; entity
#   counts travel as Nat in list walkers. Nothing here is converted to
#   `Nat` for arithmetic on magnitudes.
# ==============================================================================

type OutpointMetaError is Data:
  BadOutpoint{}              # txid not exactly 32 bytes
  BadBasketName{}            # after BRC-46 normalization: invalid (empty / >300 UTF-8 bytes / `p ` prefix)
  BadTxPayload{}             # BRC-36 `tx` field absent or zero-length
  BadExportHeader{}          # BRC-38 §4: brc != 38, title mismatch, or formatVersion != 1
  BadTimestamp{}             # not the BRC-38 §5.1 exact form YYYY-MM-DDTHH:MM:SS.sssZ (or range violation)
  BadEnvelopeMagic{}         # BRC-39 §6.1: file does not begin with `WDAT`
  UnsupportedEnvelopeVersion{}  # BRC-39 §6.2: format version != 1
  UnsupportedProtector{}     # BRC-39 §6.3: protector type != 0x01
  UnsupportedInnerFormat{}   # BRC-39 §6.4: inner format != 38 (0x26)
  UnsupportedKdfType{}       # BRC-39 §6.5/§9: KDF type != 0x01 (Argon2id)
  BadFlags{}                 # BRC-39 §6.6: flags != 0x00
  BadSaltLength{}            # BRC-39 §11: salt length < 8 (RFC 9106 reference floor)
  BadNonceLength{}           # BRC-39 §11: nonce length == 0
  BadArgon2Params{}          # BRC-39 §11: iterations/memoryKiB/parallelism == 0, hashLength != 32, memoryKiB < 8*parallelism (RFC 9106 §3.1)
  Argon2ParamsOutOfBounds{}  # BRC-39 §11.1: iterations > 14, memoryKiB > 262144 (256 MiB), parallelism > 4 — refused BEFORE key derivation
  ReservedBytesNonZero{}     # BRC-39 §6.7: any of the 12 reserved bytes non-zero
  TruncatedEnvelope{}        # file shorter than the header-implied length (header + salt + nonce + 16-byte tag)
  BadEnvelopeByte{}          # an untrusted U32 is outside the octet domain
  BadOffsetOrder{}           # BRC-40 §Request Rules: offsets missing/duplicated/out of order (exactly the twelve spec names, spec order)
  BadCursor{}                # BRC-40 §Sync State: counts list not exactly twelve entries, or cycle-state list malformed
  IdMapConflict{}            # BRC-40 §Consumer Merge Behavior: producer ID already mapped to a different local ID
  OutpointMismatch{}         # update names a different outpoint than the record (txid bytes or vout)
  MissingDependency{}        # an explicit dependency is not satisfiable inside this module

# ==============================================================================
# Record types
# ==============================================================================

# BRC-37 association object: BRC-36 base (outpoint, satoshis, opaque Atomic
# BEEF `tx` payload) + BRC-37 basket association + optional opaque
# customInstructions. The exact outpoint identity is (txid, vout).
type BasketAssociation is Data:
  BasketAssociation{txid: +List<U32>, vout: U32, satoshis: U64.U64, basket: String, custom_instructions: Maybe<&2, String>, tx_payload: +List<U32>}

# The update a caller supplies to re-basket an outpoint or change its
# custom instructions. The merge is full-field for the two BRC-37 fields
# only; satoshis and the `tx` payload are NOT rewritten by this update.
type AssociationUpdate is Data:
  AssociationUpdate{txid: +List<U32>, vout: U32, basket: String, custom_instructions: Maybe<&2, String>}

# BRC-38 §7.7 outputs portable row (load-bearing fields only; see ledger for
# the GAP'd remainder). `spent_by` carries the BRC-38 `spentBy` reference as
# a numeric U64; `custom_instructions` is the BRC-37 field, carried opaquely.
type WalletOutputRow is Data:
  WalletOutputRow{output_id: U64.U64, user_id: U64.U64, transaction_id: U64.U64, basket_id: U64.U64, spendable: Bool, change: Bool, vout: U32, satoshis: U64.U64, txid: +List<U32>, custom_instructions: Maybe<&2, String>, spent_by: Maybe<&2, U64.U64>}

# The update a local user action supplies to re-flag an output row (spend,
# unspend, re-label). Only the mutable fields may change; identity is
# preserved.
type WalletOutputUpdate is Data:
  WalletOutputUpdate{txid: +List<U32>, vout: U32, spendable: Bool, spent_by: Maybe<&2, U64.U64>, custom_instructions: Maybe<&2, String>}

# BRC-38 §4 top-level export header. `title` is the exact required string.
type ExportHeader is Data:
  ExportHeader{brc: U64.U64, title: String, format_version: U64.U64}

# BRC-39 §5/§6 parsed envelope. The wallet uses the salt and work factors
# to derive the key. The opener uses the nonce and authenticated ciphertext.
type EnvelopeHeader is Data:
  EnvelopeHeader{protector_type: U32, inner_format: U32, kdf_type: U32, salt_length: U32, nonce_length: U32, argon_iterations: U32, argon_memory_kib: U32, argon_parallelism: U32, argon_hash_length: U32, salt: +List<U32>, nonce: +List<U32>, ciphertext_and_tag: +List<U32>}

# BRC-40 §Request Rules offsets entry: `{ "name": ..., "offset": ... }`.
type SyncOffset is Data:
  SyncOffset{name: String, offset: U32}

# BRC-40 §Sync State consumer cursor. `since == None{}` means the initial
# full sync (per §Request Rules, `since` MUST be omitted). `counts` is
# exactly twelve entries in spec order.
type SyncCursor is Data:
  SyncCursor{since: Maybe<&2, String>, counts: +List<U32>}

# BRC-40 §Consumer Merge Behavior: idMap entry mapping a producer-local
# numeric ID to the consumer-local numeric ID.
type IdMapEntry is Data:
  IdMapEntry{producer_id: U64.U64, local_id: U64.U64}

# BRC-40 output-entity delta as decoded by the host from a chunk. The
# binding rule (exact outpoint) is what this module enforces.
type OutputDelta is Data:
  OutputDelta{output_id: U64.U64, transaction_id: U64.U64, vout: U32, satoshis: U64.U64, txid: +List<U32>}

# ==============================================================================
# 5. Explicit ports with typed unavailable results (never booleans)
# ==============================================================================

type OutpointMetaPort is Data:
  Available{}
  Unavailable{}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def exactly_str(+n: Nat, +xs: +List<String>) -> Bool:
  Nat.is_eq(List.length(&2, String, xs), n)

def nonempty(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _ <> _:
      True{}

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

def all_zero(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      U32.is_eq(h, 0) && all_zero(t)

def chars_eq(+c1: Char, +c2: Char) -> Bool:
  match c1 c2:
    case Chr{x} Chr{y}:
      U32.is_eq(x, y)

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

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> codepoints(t)

def take_n.go(+n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      List.reverse(&2, U32, acc)
    case 1n+p:
      match xs:
        case Nil{}:
          List.reverse(&2, U32, acc)
        case +h <> t:
          take_n.go(p, t, h <> acc)

def take_n(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  take_n.go(n, xs, Nil{})

def drop_n(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_n(p, t)

def byte_at.go(+dropped: +List<U32>) -> U32:
  match dropped:
    case Nil{}:
      0
    case +h <> _:
      h

def byte_at(+i: Nat, +xs: +List<U32>) -> U32:
  byte_at.go(drop_n(i, xs))

# Big-endian 4-byte read (BRC-39 §5: all integers big-endian).
def be4(+b0: U32, +b1: U32, +b2: U32, +b3: U32) -> U32:
  U32.add(U32.add(U32.add(U32.shln(b0, 24n), U32.shln(b1, 16n)), U32.shln(b2, 8n)), b3)

def u64_eq.chk(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

# ==============================================================================
# BRC-38 §5.1 timestamp validator — exact form YYYY-MM-DDTHH:MM:SS.sssZ
# ==============================================================================

def is_digit(+x: U32) -> Bool:
  U32.is_ge(x, 48) && U32.is_le(x, 57)

def d2(+a: U32, +b: U32) -> U32:
  U32.add(U32.mul(U32.sub(a, 48), 10), U32.sub(b, 48))

# Two decimal digits a b, interpreted as a value in [lo, hi].
def d2_in(+a: U32, +b: U32, +lo: U32, +hi: U32) -> Bool:
  is_digit(a) && is_digit(b) && U32.is_ge(d2(a, b), lo) && U32.is_le(d2(a, b), hi)

def all_digit(+xs: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      all_digit(t, acc && is_digit(h))

# Fixed-window check of the BRC-38 §5.1 timestamp shape: exactly 24
# code points, separators at fixed offsets, range-checked fields.
def ts_windows(+cs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, cs), 24n)
    && all_digit(take_n(4n, cs), True{})
    && U32.is_eq(byte_at(4n, cs), 45)
    && d2_in(byte_at(5n, cs), byte_at(6n, cs), 1, 12)
    && U32.is_eq(byte_at(7n, cs), 45)
    && d2_in(byte_at(8n, cs), byte_at(9n, cs), 1, 31)
    && U32.is_eq(byte_at(10n, cs), 84)
    && d2_in(byte_at(11n, cs), byte_at(12n, cs), 0, 23)
    && U32.is_eq(byte_at(13n, cs), 58)
    && d2_in(byte_at(14n, cs), byte_at(15n, cs), 0, 59)
    && U32.is_eq(byte_at(16n, cs), 58)
    && d2_in(byte_at(17n, cs), byte_at(18n, cs), 0, 59)
    && U32.is_eq(byte_at(19n, cs), 46)
    && all_digit(take_n(3n, drop_n(20n, cs)), True{})
    && U32.is_eq(byte_at(23n, cs), 90)

def valid_timestamp(+s: String) -> Bool:
  ts_windows(codepoints(s))

# ==============================================================================
# Exact outpoint binding (shared by every record/update family)
# ==============================================================================

def outpoint_eq(+rtx: +List<U32>, +rv: U32, +utx: +List<U32>, +uv: U32) -> Bool:
  bytes_eq(rtx, utx) && U32.is_eq(rv, uv)

# ==============================================================================
# 1. BRC-36/37 — outpoint basket association records and updates
# ==============================================================================

def basket_association.gates(+txid_ok: Bool, +basket_ok: Bool, +payload_ok: Bool, +norm: String, +txid: +List<U32>, +vout: U32, +satoshis: U64.U64, +custom_instructions: Maybe<&2, String>, +tx_payload: +List<U32>) -> Result<&2, &2, OutpointMetaError, BasketAssociation>:
  match txid_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match basket_ok:
        case False{}:
          Fail{BadBasketName{}}
        case True{}:
          match payload_ok:
            case False{}:
              Fail{BadTxPayload{}}
            case True{}:
              Done{BasketAssociation{txid, vout, satoshis, norm, custom_instructions, tx_payload}}

def basket_association(+txid: +List<U32>, +vout: U32, +satoshis: U64.U64, +basket: String, +custom_instructions: Maybe<&2, String>, +tx_payload: +List<U32>) -> Result<&2, &2, OutpointMetaError, BasketAssociation>:
  basket_association.gates(
    exactly(32n, txid),
    Amounts.valid_brc46_name(basket),
    nonempty(tx_payload),
    Amounts.normalize_brc46_name(basket),
    txid, vout, satoshis, custom_instructions, tx_payload)

def association_update.gates(+txid_ok: Bool, +basket_ok: Bool, +bound_ok: Bool, +norm: String, +rtx: +List<U32>, +rv: U32, +satoshis: U64.U64, +custom_instructions: Maybe<&2, String>, +tx_payload: +List<U32>) -> Result<&2, &2, OutpointMetaError, BasketAssociation>:
  match txid_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match basket_ok:
        case False{}:
          Fail{BadBasketName{}}
        case True{}:
          match bound_ok:
            case False{}:
              Fail{OutpointMismatch{}}
            case True{}:
              Done{BasketAssociation{rtx, rv, satoshis, norm, custom_instructions, tx_payload}}

def apply_association_update(+record: BasketAssociation, +update: AssociationUpdate) -> Result<&2, &2, OutpointMetaError, BasketAssociation>:
  match record:
    case BasketAssociation{rtx, rv, satoshis, _, _, tx_payload}:
      match update:
        case AssociationUpdate{utx, uv, basket, custom_instructions}:
          association_update.gates(
            exactly(32n, utx),
            Amounts.valid_brc46_name(basket),
            outpoint_eq(rtx, rv, utx, uv),
            Amounts.normalize_brc46_name(basket),
            rtx, rv, satoshis, custom_instructions, tx_payload)

# BRC-36 Semantics. The typed claim uses the wire-order transaction ID.
type OutpointClaim is Data:
  OutpointClaim{outpoint: Prevout.Outpoint, satoshis: U64.U64, locking_script: Maybe<&2, +List<U32>>}

type VerifiedOutpoint is Data:
  VerifiedOutpoint{outpoint: Prevout.Outpoint, satoshis: U64.U64, locking_script: +List<U32>}

type OutpointEvidenceError is Data:
  OutpointEvidenceBadClaim{}
  OutpointEvidenceBadBytes{}
  OutpointEvidencePackage{error: Package.PackageError}
  OutpointEvidenceWrongSubject{}
  OutpointEvidenceMissingOutput{}
  OutpointEvidenceWrongSatoshis{}
  OutpointEvidenceWrongScript{}

def outpoint_script_bytes(claimed: Maybe<&2, +List<U32>>) -> Bool:
  match claimed:
    case None{}: True{}
    case Some{bytes}: Validated.bytes_ok(bytes)

def outpoint_script_matches(claimed: Maybe<&2, +List<U32>>, actual: +List<U32>) -> Bool:
  match claimed:
    case None{}: True{}
    case Some{expected}: Common.bytes_eq(expected, actual)

def outpoint_evidence_match(sats_ok: Bool, script_ok: Bool, +point: Prevout.Outpoint, +amount: U64.U64, +script: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match sats_ok script_ok:
    case False{} _: Fail{OutpointEvidenceWrongSatoshis{}}
    case True{} False{}: Fail{OutpointEvidenceWrongScript{}}
    case True{} True{}: Done{VerifiedOutpoint{point, amount, script}}

def outpoint_evidence_amount(result: Result<&2, &2, Tx.TxWireError, U64.U64>, +claim: OutpointClaim, +script: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match result claim:
    case Fail{_} _: Fail{OutpointEvidenceWrongSatoshis{}}
    case Done{+amount} OutpointClaim{point, expected, locking_script}:
      outpoint_evidence_match(Common.u64_eq(amount, expected), outpoint_script_matches(locking_script, script), point, amount, script)

def outpoint_evidence_output(found: Maybe<&2, Tx.TxOutBytes>, +claim: OutpointClaim) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match found:
    case None{}: Fail{OutpointEvidenceMissingOutput{}}
    case Some{+output}:
      match output:
        case Tx.TxOutBytes{_, script}: outpoint_evidence_amount(Tx.sat64(output), claim, script)

def outpoint_evidence_tx(found: Maybe<&2, Tx.TransactionBytes>, index: U32, +claim: OutpointClaim) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match found:
    case None{}: Fail{OutpointEvidencePackage{Package.MissingRecords{}}}
    case Some{Tx.TransactionBytes{_, _, outputs, _}}:
      outpoint_evidence_output(Remittance.nth_output.go(outputs, 0, index, None{}), claim)

def outpoint_evidence_verified(verified: Result<&2, &2, Package.PackageError, Package.PackageResult>, beef: Wire.BeefV2, +claim: OutpointClaim) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match verified beef claim:
    case Fail{error} _ _: Fail{OutpointEvidencePackage{error}}
    case Done{Package.FullSpvVerified{subject, _}} Wire.BeefV2{_, records} OutpointClaim{Prevout.Outpoint{_, index}, _, _}:
      outpoint_evidence_tx(Remittance.find_subject_tx(records, subject), index, claim)

def outpoint_evidence_subject(same: Bool, +parts: Atomic.AtomicParts, +claim: OutpointClaim, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match same:
    case False{}: Fail{OutpointEvidenceWrongSubject{}}
    case True{}:
      match parts:
        case Atomic.AtomicParts{_, beef}:
          outpoint_evidence_verified(Package.verify_atomic_wire(Done{parts}, view, policy), beef, claim)

def outpoint_evidence_atomic(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +claim: OutpointClaim, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match parsed claim:
    case Fail{error} _: Fail{OutpointEvidencePackage{Package.AtomicFailure{error}}}
    case Done{Atomic.AtomicParts{+subject, beef}} OutpointClaim{Prevout.Outpoint{txid, _}, _, _}:
      outpoint_evidence_subject(Common.bytes_eq(subject, txid), Atomic.AtomicParts{subject, beef}, claim, view, policy)

def outpoint_evidence_checked(claim_ok: Bool, wire_ok: Bool, +claim: OutpointClaim, bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match claim_ok wire_ok:
    case False{} _: Fail{OutpointEvidenceBadClaim{}}
    case True{} False{}: Fail{OutpointEvidenceBadBytes{}}
    case True{} True{}: outpoint_evidence_atomic(Atomic.atomic_parse(bytes), claim, view, policy)

# The caller supplies trusted chain data and the package policy. This proves
# the creation of the output and returns the actual script even if omitted.
def verify_outpoint_evidence(+claim: OutpointClaim, +bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match claim:
    case OutpointClaim{Prevout.Outpoint{txid, vout}, _, script}:
      outpoint_evidence_checked(Common.outpoint_ok(txid, vout) && outpoint_script_bytes(script), Validated.bytes_ok(bytes), claim, bytes, view, policy)

# ==============================================================================
# 2. BRC-38 — user-wallet outputs rows and the export header
# ==============================================================================

def wallet_output_row.gates(+txid_ok: Bool, +output_id: U64.U64, +user_id: U64.U64, +transaction_id: U64.U64, +basket_id: U64.U64, +spendable: Bool, +change: Bool, +vout: U32, +satoshis: U64.U64, +txid: +List<U32>, +custom_instructions: Maybe<&2, String>, +spent_by: Maybe<&2, U64.U64>) -> Result<&2, &2, OutpointMetaError, WalletOutputRow>:
  match txid_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      Done{WalletOutputRow{output_id, user_id, transaction_id, basket_id, spendable, change, vout, satoshis, txid, custom_instructions, spent_by}}

def wallet_output_row(+output_id: U64.U64, +user_id: U64.U64, +transaction_id: U64.U64, +basket_id: U64.U64, +spendable: Bool, +change: Bool, +vout: U32, +satoshis: U64.U64, +txid: +List<U32>, +custom_instructions: Maybe<&2, String>, +spent_by: Maybe<&2, U64.U64>) -> Result<&2, &2, OutpointMetaError, WalletOutputRow>:
  wallet_output_row.gates(exactly(32n, txid), output_id, user_id, transaction_id, basket_id, spendable, change, vout, satoshis, txid, custom_instructions, spent_by)

def row_update.gates(+txid_ok: Bool, +bound_ok: Bool, +oid: U64.U64, +uid: U64.U64, +tid: U64.U64, +bid: U64.U64, +vout: U32, +satoshis: U64.U64, +txid: +List<U32>, +change: Bool, +spendable: Bool, +custom_instructions: Maybe<&2, String>, +spent_by: Maybe<&2, U64.U64>) -> Result<&2, &2, OutpointMetaError, WalletOutputRow>:
  match txid_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match bound_ok:
        case False{}:
          Fail{OutpointMismatch{}}
        case True{}:
          Done{WalletOutputRow{oid, uid, tid, bid, spendable, change, vout, satoshis, txid, custom_instructions, spent_by}}

def apply_row_update(+row: WalletOutputRow, +update: WalletOutputUpdate) -> Result<&2, &2, OutpointMetaError, WalletOutputRow>:
  match row:
    case WalletOutputRow{output_id, user_id, transaction_id, basket_id, _, change, rv, satoshis, rtx, _, _}:
      match update:
        case WalletOutputUpdate{utx, uv, spendable, spent_by, custom_instructions}:
          row_update.gates(
            exactly(32n, utx),
            outpoint_eq(rtx, rv, utx, uv),
            output_id, user_id, transaction_id, basket_id, rv, satoshis, rtx, change, spendable, custom_instructions, spent_by)

# BRC-38 §4 top-level export header. The `title` is the exact required
# string; `formatVersion` MUST equal 1 for this version of the format.
def export_header.gates(+brc_ok: Bool, +title_ok: Bool, +version_ok: Bool, +brc: U64.U64, +title: String, +format_version: U64.U64) -> Result<&2, &2, OutpointMetaError, ExportHeader>:
  match brc_ok:
    case False{}:
      Fail{BadExportHeader{}}
    case True{}:
      match title_ok:
        case False{}:
          Fail{BadExportHeader{}}
        case True{}:
          match version_ok:
            case False{}:
              Fail{BadExportHeader{}}
            case True{}:
              Done{ExportHeader{brc, title, format_version}}

def export_header(+brc: U64.U64, +title: String, +format_version: U64.U64) -> Result<&2, &2, OutpointMetaError, ExportHeader>:
  export_header.gates(
    u64_eq(brc, U64.U64{38, 0}),
    string_eq(title, "User Wallet Data Format"),
    u64_eq(format_version, U64.U64{1, 0}),
    brc, title, format_version)

# ==============================================================================
# 3. BRC-39 — encrypted envelope (wallet.brc39) header + pre-derivation rules
# ==============================================================================

# Sequential pre-derivation validation, in header order (§5/§6), then the
# §11 zero-check rules, then the §11.1 interoperability bounds. NOTHING here
# performs or triggers key derivation — by construction, this def is pure.
# §11.1: an importer MUST refuse a file whose parameters are outside the
# interoperability bounds, BEFORE deriving any key; and MUST NOT refuse a
# file whose parameters are within them.

def envelope.magic_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadEnvelopeMagic{}}

def envelope.version_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UnsupportedEnvelopeVersion{}}

def envelope.protector_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UnsupportedProtector{}}

def envelope.inner_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UnsupportedInnerFormat{}}

def envelope.kdf_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UnsupportedKdfType{}}

def envelope.flags_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadFlags{}}

def envelope.salt_len_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadSaltLength{}}

def envelope.nonce_len_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadNonceLength{}}

def envelope.zero_params.go(+iter_zero: Bool, +mem_zero: Bool, +par_zero: Bool, +hash_ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match iter_zero:
    case True{}:
      Fail{BadArgon2Params{}}
    case False{}:
      match mem_zero:
        case True{}:
          Fail{BadArgon2Params{}}
        case False{}:
          match par_zero:
            case True{}:
              Fail{BadArgon2Params{}}
            case False{}:
              match hash_ok:
                case True{}:
                  Done{Unit{}}
                case False{}:
                  Fail{BadArgon2Params{}}

def envelope.zero_params_gate(+iterations: U32, +memory_kib: U32, +parallelism: U32, +hash_length: U32) -> Result<&2, &2, OutpointMetaError, Unit>:
  envelope.zero_params.go(
    U32.is_eq(iterations, 0),
    U32.is_eq(memory_kib, 0),
    U32.is_eq(parallelism, 0),
    U32.is_eq(hash_length, 32))

# memoryKiB >= 8 * parallelism (RFC 9106 §3.1, cited by BRC-39 §11),
# checked after the zero-check gate.
def envelope.memory_floor_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadArgon2Params{}}

def envelope.bounds.go(+it_ok: Bool, +mem_ok: Bool, +par_ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match it_ok:
    case False{}:
      Fail{Argon2ParamsOutOfBounds{}}
    case True{}:
      match mem_ok:
        case False{}:
          Fail{Argon2ParamsOutOfBounds{}}
        case True{}:
          match par_ok:
            case False{}:
              Fail{Argon2ParamsOutOfBounds{}}
            case True{}:
              Done{Unit{}}

# §11.1 interoperability bounds: iterations <= 14, memoryKiB <= 262144
# (256 MiB), parallelism <= 4.
def envelope.bounds_gate(+iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, OutpointMetaError, Unit>:
  envelope.bounds.go(
    U32.is_le(iterations, 14),
    U32.is_le(memory_kib, 262144),
    U32.is_le(parallelism, 4))

def envelope.reserved_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ReservedBytesNonZero{}}

def envelope.tail_len_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{TruncatedEnvelope{}}

def envelope.min_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{TruncatedEnvelope{}}

def envelope.assemble(+salt: +List<U32>, +nonce: +List<U32>, +ciphertext_and_tag: +List<U32>, +salt_length: U32, +nonce_length: U32, +iterations: U32, +memory_kib: U32, +parallelism: U32, +hash_length: U32) -> EnvelopeHeader:
  EnvelopeHeader{1, 38, 1, salt_length, nonce_length, iterations, memory_kib, parallelism, hash_length, salt, nonce, ciphertext_and_tag}

def envelope.iters(+bytes: +List<U32>) -> U32:
  be4(byte_at(11n, bytes), byte_at(12n, bytes), byte_at(13n, bytes), byte_at(14n, bytes))

def envelope.memkib(+bytes: +List<U32>) -> U32:
  be4(byte_at(15n, bytes), byte_at(16n, bytes), byte_at(17n, bytes), byte_at(18n, bytes))

def envelope.slices.nonce(+salt: +List<U32>, +rest: +List<U32>, +nonce_length: Nat) -> (+List<U32> & +List<U32> & +List<U32>):
  (salt, take_n(nonce_length, rest), drop_n(nonce_length, rest))

def envelope.slices.rest(+rest: +List<U32>, +salt_length: Nat, +nonce_length: Nat) -> (+List<U32> & +List<U32> & +List<U32>):
  envelope.slices.nonce(take_n(salt_length, rest), drop_n(salt_length, rest), nonce_length)

def envelope.slices(+bytes: +List<U32>, +salt_length: U32, +nonce_length: U32) -> (+List<U32> & +List<U32> & +List<U32>):
  envelope.slices.rest(drop_n(33n, bytes), U32.to_nat(salt_length), U32.to_nat(nonce_length))

def parse_envelope.finish(parts: (+List<U32> & +List<U32> & +List<U32>), +bytes: +List<U32>) -> EnvelopeHeader:
  match parts:
    case (salt, nonce, ct):
      envelope.assemble(salt, nonce, ct, byte_at(9n, bytes), byte_at(10n, bytes), envelope.iters(bytes), envelope.memkib(bytes), byte_at(19n, bytes), byte_at(20n, bytes))

def parse_envelope.go(+r_min: Result<&2, &2, OutpointMetaError, Unit>, +r_magic: Result<&2, &2, OutpointMetaError, Unit>, +r_ver: Result<&2, &2, OutpointMetaError, Unit>, +r_prot: Result<&2, &2, OutpointMetaError, Unit>, +r_inner: Result<&2, &2, OutpointMetaError, Unit>, +r_kdf: Result<&2, &2, OutpointMetaError, Unit>, +r_flags: Result<&2, &2, OutpointMetaError, Unit>, +r_salt: Result<&2, &2, OutpointMetaError, Unit>, +r_nonce: Result<&2, &2, OutpointMetaError, Unit>, +r_zero: Result<&2, &2, OutpointMetaError, Unit>, +r_floor: Result<&2, &2, OutpointMetaError, Unit>, +r_bounds: Result<&2, &2, OutpointMetaError, Unit>, +r_reserved: Result<&2, &2, OutpointMetaError, Unit>, +r_tail: Result<&2, &2, OutpointMetaError, Unit>, +bytes: +List<U32>) -> Result<&2, &2, OutpointMetaError, EnvelopeHeader>:
  match r_min:
    case Fail{e}: Fail{e}
    case Done{_}:
      match r_magic:
        case Fail{e}: Fail{e}
        case Done{_}:
          match r_ver:
            case Fail{e}: Fail{e}
            case Done{_}:
              match r_prot:
                case Fail{e}: Fail{e}
                case Done{_}:
                  match r_inner:
                    case Fail{e}: Fail{e}
                    case Done{_}:
                      match r_kdf:
                        case Fail{e}: Fail{e}
                        case Done{_}:
                          match r_flags:
                            case Fail{e}: Fail{e}
                            case Done{_}:
                              match r_salt:
                                case Fail{e}: Fail{e}
                                case Done{_}:
                                  match r_nonce:
                                    case Fail{e}: Fail{e}
                                    case Done{_}:
                                      match r_zero:
                                        case Fail{e}: Fail{e}
                                        case Done{_}:
                                          match r_floor:
                                            case Fail{e}: Fail{e}
                                            case Done{_}:
                                              match r_bounds:
                                                case Fail{e}: Fail{e}
                                                case Done{_}:
                                                  match r_reserved:
                                                    case Fail{e}: Fail{e}
                                                    case Done{_}:
                                                      match r_tail:
                                                        case Fail{e}: Fail{e}
                                                        case Done{_}:
                                                          Done{parse_envelope.finish(envelope.slices(bytes, byte_at(9n, bytes), byte_at(10n, bytes)), bytes)}

def parse_envelope_header(+bytes: +List<U32>) -> Result<&2, &2, OutpointMetaError, EnvelopeHeader>:
  parse_envelope.go(
    envelope.min_gate(Validated.count_at_least(33n, bytes)),
    envelope.magic_gate(bytes_eq(take_n(4n, bytes), [87, 68, 65, 84])),
    envelope.version_gate(U32.is_eq(byte_at(4n, bytes), 1)),
    envelope.protector_gate(U32.is_eq(byte_at(5n, bytes), 1)),
    envelope.inner_gate(U32.is_eq(byte_at(6n, bytes), 38)),
    envelope.kdf_gate(U32.is_eq(byte_at(7n, bytes), 1)),
    envelope.flags_gate(U32.is_eq(byte_at(8n, bytes), 0)),
    envelope.salt_len_gate(U32.is_ge(byte_at(9n, bytes), 8)),
    envelope.nonce_len_gate(U32.is_ge(byte_at(10n, bytes), 1)),
    envelope.zero_params_gate(envelope.iters(bytes), envelope.memkib(bytes), byte_at(19n, bytes), byte_at(20n, bytes)),
    envelope.memory_floor_gate(U32.is_ge(envelope.memkib(bytes), U32.mul(8, byte_at(19n, bytes)))),
    envelope.bounds_gate(envelope.iters(bytes), envelope.memkib(bytes), byte_at(19n, bytes)),
    envelope.reserved_gate(all_zero(take_n(12n, drop_n(21n, bytes)))),
    envelope.tail_len_gate(Validated.count_at_least(U32.to_nat(U32.add(U32.add(U32.add(33, byte_at(9n, bytes)), byte_at(10n, bytes)), 16)), bytes)),
    bytes)

def parse_envelope_octets(ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, OutpointMetaError, EnvelopeHeader>:
  match ok:
    case False{}: Fail{BadEnvelopeByte{}}
    case True{}: parse_envelope_header(bytes)

def parse_envelope(+bytes: +List<U32>) -> Result<&2, &2, OutpointMetaError, EnvelopeHeader>:
  parse_envelope_octets(Validated.bytes_ok(bytes), bytes)

type EnvelopeOpenError is Data:
  InvalidEnvelope{error: OutpointMetaError}
  EnvelopeCryptoFailure{error: Aes.GcmError}

def opened_envelope(opened: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  match opened:
    case Fail{error}: Fail{EnvelopeCryptoFailure{error}}
    case Done{plaintext}: Done{plaintext}

# BRC-39 §4.4 fixes the supplied content key to AES-256.
def open_content(valid_width: Bool, tail: +List<U32>, nonce: +List<U32>, key: +List<U32>) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  match valid_width:
    case False{}: Fail{EnvelopeCryptoFailure{Aes.BadKeyLength{}}}
    case True{}:
      +reversed = List.reverse(&2, U32, tail)
      +tag = List.reverse(&2, U32, List.take(&2, U32, reversed, 16n))
      +ciphertext = List.reverse(&2, U32, List.drop(&2, U32, reversed, 16n))
      opened_envelope(Aes.aes_gcm_decrypt(ciphertext, tag, nonce, key, []))

def open_parsed_envelope(parsed: Result<&2, &2, OutpointMetaError, EnvelopeHeader>, +key: +List<U32>) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  match parsed:
    case Fail{error}: Fail{InvalidEnvelope{error}}
    case Done{EnvelopeHeader{_, _, _, _, _, _, _, _, _, _, nonce, tail}}:
      open_content(Validated.exactly_32(key), tail, nonce, key)

# BRC-39 §§8 and 11. The caller supplies the Argon2id key derived from the
# checked header and validates the authenticated plaintext as BRC-38.
def open_envelope(+bytes: +List<U32>, +key: +List<U32>) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  open_parsed_envelope(parse_envelope(bytes), key)

# ==============================================================================
# 4. BRC-40 — sync cursor, offsets order, idMap consistency, cycle completion,
#             and the output-entity delta binding
# ==============================================================================

# The twelve entity names, in the exact spec order (BRC-40 §Record Model /
# §Request Rules). The producer MUST reject an offsets list that is missing,
# duplicated or out of order; `validate_offsets` implements that rule.
def sync_entity_names() -> +List<String>:
  ["provenTx", "outputBasket", "outputTag", "txLabel", "transaction", "output", "txLabelMap", "outputTagMap", "certificate", "certificateField", "commission", "provenTxReq"]

# Extract the entity name from one offsets entry (argument-position helper;
# a pattern binder may not be a match scrutinee after a multi-scrutinee match).
def offset_name(+o: SyncOffset) -> String:
  match o:
    case SyncOffset{name, _}:
      name

# Parallel fold over the supplied offsets and the spec order; True iff every
# name matches positionally and the lengths agree exactly.
def offsets_check.go(+offsets: +List<SyncOffset>, +names: +List<String>, ok: Bool) -> Bool:
  match offsets names:
    case Nil{} Nil{}:
      ok
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +o <> ot +n <> nt:
      offsets_check.go(ot, nt, ok && string_eq(offset_name(o), n))

def offsets_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadOffsetOrder{}}

def validate_offsets(+offsets: +List<SyncOffset>) -> Result<&2, &2, OutpointMetaError, Unit>:
  offsets_gate(offsets_check.go(offsets, sync_entity_names(), True{}))

def states_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadCursor{}}

def exactly_bool(+n: Nat, +xs: +List<Bool>) -> Bool:
  Nat.is_eq(List.length(&2, Bool, xs), n)

def fold_and(+xs: +List<Bool>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      fold_and(t, acc && h)

# BRC-40 §Completion Condition: a sync cycle is complete only when every
# entity-array property is present and each is empty. `entity_states[i]` is
# True iff property i of the twelve was present and empty. Exactly twelve
# booleans are required; anything else is `BadCursor{}`.
def sync_cycle_complete.go(+r: Result<&2, &2, OutpointMetaError, Unit>, +entity_states: +List<Bool>) -> Result<&2, &2, OutpointMetaError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{fold_and(entity_states, True{})}

def sync_cycle_complete(+entity_states: +List<Bool>) -> Result<&2, &2, OutpointMetaError, Bool>:
  sync_cycle_complete.go(states_gate(exactly_bool(12n, entity_states)), entity_states)

def counts_gate(+ok: Bool) -> Result<&2, &2, OutpointMetaError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadCursor{}}

def since_gate(+ok: Bool, +ts: String) -> Result<&2, &2, OutpointMetaError, Maybe<&2, String>>:
  match ok:
    case True{}:
      Done{Some{ts}}
    case False{}:
      Fail{BadTimestamp{}}

def since_check(+since: Maybe<&2, String>) -> Result<&2, &2, OutpointMetaError, Maybe<&2, String>>:
  match since:
    case None{}:
      Done{None{}}
    case Some{ts}:
      since_gate(valid_timestamp(ts), ts)

def sync_cursor.go(+r_counts: Result<&2, &2, OutpointMetaError, Unit>, +r_since: Result<&2, &2, OutpointMetaError, Maybe<&2, String>>, +counts: +List<U32>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:
  match r_counts:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match r_since:
        case Fail{e}:
          Fail{e}
        case Done{watermark}:
          Done{SyncCursor{watermark, counts}}

def sync_cursor(+since: Maybe<&2, String>, +counts: +List<U32>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:
  sync_cursor.go(counts_gate(exactly(12n, counts)), since_check(since), counts)

def id_map_decide(+same: Bool, +producer_id: U64.U64, +local_id: U64.U64) -> Result<&2, &2, OutpointMetaError, IdMapEntry>:
  match same:
    case True{}:
      Done{IdMapEntry{producer_id, local_id}}
    case False{}:
      Fail{IdMapConflict{}}

# BRC-40 §Consumer Merge Behavior (item 3): record the producer-local ->
# consumer-local ID mapping. An already-known producer ID MUST map to the
# same local ID; a different local ID fails with `IdMapConflict{}`. Callers
# supply `producer_id` from the chunk and the `local_id` they assigned.
def id_map_advance(+existing: Maybe<&2, IdMapEntry>, +producer_id: U64.U64, +local_id: U64.U64) -> Result<&2, &2, OutpointMetaError, IdMapEntry>:
  match existing:
    case None{}:
      Done{IdMapEntry{producer_id, local_id}}
    case Some{entry}:
      match entry:
        case IdMapEntry{_, cur_local}:
          id_map_decide(u64_eq(cur_local, local_id), producer_id, local_id)

# BRC-40 output-entity delta binding: the delta's (txid, vout) MUST be the
# exact outpoint of the local row; otherwise `OutpointMismatch{}`. On a
# match, the remote-carried linkage facts (transaction_id, satoshis) refresh
# the row; local identity (output_id, user_id, basket_id, change,
# spendable, spent_by, custom_instructions) are preserved. Freshness
# arbitration between competing remotes is NOT decidable at this boundary
# (the delta carries no timestamp) and is an ADAPTER duty; see ledger A6.
def merge_output_delta.gates(+txid_ok: Bool, +bound_ok: Bool, +rtx: +List<U32>, +rv: U32, +output_id: U64.U64, +user_id: U64.U64, +transaction_id: U64.U64, +basket_id: U64.U64, +spendable: Bool, +change: Bool, +satoshis: U64.U64, +custom_instructions: Maybe<&2, String>, +spent_by: Maybe<&2, U64.U64>) -> Result<&2, &2, OutpointMetaError, WalletOutputRow>:
  match txid_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match bound_ok:
        case False{}:
          Fail{OutpointMismatch{}}
        case True{}:
          Done{WalletOutputRow{output_id, user_id, transaction_id, basket_id, spendable, change, rv, satoshis, rtx, custom_instructions, spent_by}}

def merge_output_delta(+row: WalletOutputRow, +delta: OutputDelta) -> Result<&2, &2, OutpointMetaError, WalletOutputRow>:
  match row:
    case WalletOutputRow{output_id, user_id, _, basket_id, spendable, change, rv, _, rtx, custom_instructions, spent_by}:
      match delta:
        case OutputDelta{_, transaction_id, dv, satoshis, dtxid}:
          merge_output_delta.gates(
            exactly(32n, dtxid),
            outpoint_eq(rtx, rv, dtxid, dv),
            rtx, rv, output_id, user_id, transaction_id, basket_id, spendable, change, satoshis, custom_instructions, spent_by)

def argon2id_port_availability() -> OutpointMetaPort:
  Unavailable{}

def aes_gcm_port_availability() -> OutpointMetaPort:
  Available{}

def network_sync_port_availability() -> OutpointMetaPort:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, OutpointMetaError, Unit>:
  Fail{MissingDependency{}}




# ==============================================================================
# BRC-40 §Advancing Sync State (cursor transition after a chunk cycle)
# ==============================================================================

def twelve_zeros() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def advance_max_gate(+ok: Bool, +ts: String) -> Result<&2, &2, OutpointMetaError, SyncCursor>:
  match ok:
    case True{}:
      Done{SyncCursor{Some{ts}, twelve_zeros()}}
    case False{}:
      Fail{BadTimestamp{}}

def advance_max(+since: Maybe<&2, String>, +cycle_max: Maybe<&2, String>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:
  match cycle_max:
    case None{}:
      Done{SyncCursor{since, twelve_zeros()}}
    case Some{ts}:
      advance_max_gate(valid_timestamp(ts), ts)

def advance_complete(+complete: Bool, +since: Maybe<&2, String>, +counts: +List<U32>, +cycle_max: Maybe<&2, String>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:
  match complete:
    case False{}:
      Done{SyncCursor{since, counts}}
    case True{}:
      advance_max(since, cycle_max)

# BRC-40 §Advancing Sync State:
#   * If the current chunk does not complete the sync cycle: the consumer
#     retains the current `since` and the updated per-entity count offsets.
#   * If the current chunk completes the sync cycle: `since` is set to the
#     maximum `updated_at` observed during the cycle (if any), and every
#     entity count offset is reset to 0.
#   * If a completed cycle produced no merged records and no new maximum
#     timestamp, the consumer MAY leave `since` unchanged.
# The supplied cycle maximum is validated against the §5.1 timestamp form;
# an invalid watermark is `BadTimestamp{}`.
def sync_cursor_advance(+cursor: SyncCursor, +complete: Bool, +cycle_max_updated: Maybe<&2, String>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:
  match cursor:
    case SyncCursor{since, counts}:
      advance_complete(complete, since, counts, cycle_max_updated)

