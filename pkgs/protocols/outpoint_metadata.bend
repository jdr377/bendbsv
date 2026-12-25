import Base
import ../wallet/amounts.bend as Amounts
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/cursor.bend as Cursor
import ../primitives/compactsize.bend as CompactSize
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

def d4(+a: U32, +b: U32, +c: U32, +d: U32) -> U32:
  U32.add(U32.add(U32.mul(U32.sub(a, 48), 1000), U32.mul(U32.sub(b, 48), 100)), U32.add(U32.mul(U32.sub(c, 48), 10), U32.sub(d, 48)))

def ts_leap_ok(v400: Bool, v4: Bool, v100: Bool) -> Bool:
  match v400 v4 v100:
    case True{} _ _: True{}
    case _ True{} False{}: True{}
    case _ _ _: False{}

def ts_leap(+year: U32) -> Bool:
  ts_leap_ok(U32.is_eq(U32.mod(year, 400), 0), U32.is_eq(U32.mod(year, 4), 0), U32.is_eq(U32.mod(year, 100), 0))

def ts_days_ok.go(m2: Bool, m4: Bool, m6: Bool, m9: Bool, m11: Bool, day: U32, leap: Bool) -> Bool:
  match m2 m4 m6 m9 m11:
    case True{} _ _ _ _:
      match leap:
        case True{}: U32.is_le(day, 29)
        case False{}: U32.is_le(day, 28)
    case _ True{} _ _ _: U32.is_le(day, 30)
    case _ _ True{} _ _: U32.is_le(day, 30)
    case _ _ _ True{} _: U32.is_le(day, 30)
    case _ _ _ _ True{}: U32.is_le(day, 30)
    case _ _ _ _ _: U32.is_le(day, 31)

def ts_calendar_ok(+year: U32, +month: U32, +day: U32) -> Bool:
  U32.is_ge(year, 1) && ts_days_ok.go(U32.is_eq(month, 2), U32.is_eq(month, 4), U32.is_eq(month, 6), U32.is_eq(month, 9), U32.is_eq(month, 11), day, ts_leap(year))

# Fixed-window check of the BRC-38 §5.1 timestamp shape + Gregorian calendar validity:
# exactly 24 code points, separators at fixed offsets, range-checked fields and days/month.
def ts_windows(+cs: +List<U32>) -> Bool:
  +y = d4(byte_at(0n, cs), byte_at(1n, cs), byte_at(2n, cs), byte_at(3n, cs))
  +mo = d2(byte_at(5n, cs), byte_at(6n, cs))
  +dy = d2(byte_at(8n, cs), byte_at(9n, cs))
  Nat.is_eq(List.length(&2, U32, cs), 24n)
    && all_digit(take_n(4n, cs), True{})
    && U32.is_eq(byte_at(4n, cs), 45)
    && d2_in(byte_at(5n, cs), byte_at(6n, cs), 1, 12)
    && U32.is_eq(byte_at(7n, cs), 45)
    && d2_in(byte_at(8n, cs), byte_at(9n, cs), 1, 31)
    && ts_calendar_ok(y, mo, dy)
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
# 1b. BRC-36 — Portable Binary & Canonical JSON Records (bsv-av1e.28)
#
# Reference: ReferenceRepos/BRCs/outpoints/0036.md (lines 35-173)
# Aligned with BRC-100 lines 1685 & 1980:
#   * TXID orientation: `Prevout.Outpoint.txid` and Atomic BEEF subjects use
#     32-byte internal wire order (SHA-256d). BRC-36 JSON (`<txid>.<vout>`) and
#     the BRC-36 binary `outpoint` field carry the 32-byte TXID in display byte
#     order (reversed internal wire order), matching BRC-100 Wallet Wire.
#   * Absent `lockingScript` uses the BRC-100 `-1` sentinel (`0xff` + 8*`0xff`),
#     strictly distinct from an empty script (`0x00`, length 0).
#   * `tx` is mandatory and non-empty (Atomic BEEF).
# ==============================================================================

type Brc36Record is Data:
  Brc36Record{outpoint: Prevout.Outpoint, satoshis: U64.U64, locking_script: Maybe<&2, +List<U32>>, tx: +List<U32>}

type Brc36ScriptOut is Data:
  Brc36ScriptOut{script: Maybe<&2, +List<U32>>, rest: Cursor.Cursor}

def brc36_rev_go(+xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}: acc
    case h <> t: brc36_rev_go(t, h <> acc)

def brc36_rev_bytes(+xs: +List<U32>) -> +List<U32>:
  brc36_rev_go(xs, [])

def brc36_max_satoshis() -> U64.U64:
  U64.U64{1510424576, 488944}

def brc36_absent_sentinel() -> U64.U64:
  U64.U64{4294967295, 4294967295}

def brc36_satoshis_ok(+sats: U64.U64) -> Bool:
  Common.u64_le(sats, brc36_max_satoshis())

def brc36_encode_script(script: Maybe<&2, +List<U32>>) -> +List<U32>:
  match script:
    case None{}:
      CompactSize.encode(brc36_absent_sentinel())
    case Some{+bs}:
      List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, bs)), 0}), bs)

def brc36_encode_binary.checked(ok: Bool, +txid: +List<U32>, +vout: U32, +sats: U64.U64, script: Maybe<&2, +List<U32>>, +tx: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, +List<U32>>:
  match ok:
    case False{}:
      Fail{OutpointEvidenceBadClaim{}}
    case True{}:
      tx_len = CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, tx)), 0})
      part4 = List.append(&2, U32, tx_len, tx)
      part3 = List.append(&2, U32, brc36_encode_script(script), part4)
      part2 = List.append(&2, U32, CompactSize.encode(sats), part3)
      part1 = List.append(&2, U32, CompactSize.encode(U64.U64{vout, 0}), part2)
      Done{List.append(&2, U32, brc36_rev_bytes(txid), part1)}

def brc36_encode_binary(+rec: Brc36Record) -> Result<&2, &2, OutpointEvidenceError, +List<U32>>:
  match rec:
    case Brc36Record{Prevout.Outpoint{txid, vout}, sats, script, tx}:
      brc36_encode_binary.checked(
        nonempty(tx) && Common.outpoint_ok(txid, vout) && brc36_satoshis_ok(sats) && outpoint_script_bytes(script) && Validated.bytes_ok(tx),
        txid, vout, sats, script, tx)

def brc36_decode_tx_eof(tx: +List<U32>, rest: Cursor.Cursor, txid: +List<U32>, vout: U32, sats: U64.U64, script: Maybe<&2, +List<U32>>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match rest:
    case Cursor.Cursor{Nil{}}:
      Done{Brc36Record{Prevout.Outpoint{txid, vout}, sats, script, tx}}
    case Cursor.Cursor{Con{_, _}}:
      Fail{OutpointEvidenceBadBytes{}}

def brc36_decode_tx_bytes(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, txid: +List<U32>, vout: U32, sats: U64.U64, script: Maybe<&2, +List<U32>>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{Cursor.CursorExact{tx, rest}}:
      brc36_decode_tx_eof(tx, rest, txid, vout, sats, script)

def brc36_decode_tx_len_ok(non_zero: Bool, +n: U32, rest: Cursor.Cursor, txid: +List<U32>, vout: U32, sats: U64.U64, script: Maybe<&2, +List<U32>>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match non_zero:
    case False{}: Fail{OutpointEvidenceBadBytes{}}
    case True{}:
      brc36_decode_tx_bytes(Cursor.read_exact(1048576, n, rest), txid, vout, sats, script)

def brc36_decode_tx_count(r: Result<&2, &2, CompactSize.CompactError, U32>, rest: Cursor.Cursor, txid: +List<U32>, vout: U32, sats: U64.U64, script: Maybe<&2, +List<U32>>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{+n}:
      brc36_decode_tx_len_ok(U32.is_gt(n, 0), n, rest, txid, vout, sats, script)

def brc36_decode_tx(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, txid: +List<U32>, vout: U32, sats: U64.U64, script: Maybe<&2, +List<U32>>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{CompactSize.CompactOut{len, rest}}:
      brc36_decode_tx_count(CompactSize.to_count(len, 1048576), rest, txid, vout, sats, script)

def brc36_decode_script_bytes(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, OutpointEvidenceError, Brc36ScriptOut>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{Cursor.CursorExact{bs, rest}}:
      Done{Brc36ScriptOut{Some{bs}, rest}}

def brc36_decode_script_count(r: Result<&2, &2, CompactSize.CompactError, U32>, rest: Cursor.Cursor) -> Result<&2, &2, OutpointEvidenceError, Brc36ScriptOut>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{n}:
      brc36_decode_script_bytes(Cursor.read_exact(1048576, n, rest))

def brc36_decode_script_pick(is_absent: Bool, len: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, OutpointEvidenceError, Brc36ScriptOut>:
  match is_absent:
    case True{}: Done{Brc36ScriptOut{None{}, rest}}
    case False{}: brc36_decode_script_count(CompactSize.to_count(len, 1048576), rest)

def brc36_decode_script_out(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, OutpointEvidenceError, Brc36ScriptOut>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{CompactSize.CompactOut{+len, rest}}:
      brc36_decode_script_pick(Common.u64_eq(len, brc36_absent_sentinel()), len, rest)

def brc36_decode_script(c: Cursor.Cursor) -> Result<&2, &2, OutpointEvidenceError, Brc36ScriptOut>:
  brc36_decode_script_out(CompactSize.decode(c))

def brc36_decode_after_script(r: Result<&2, &2, OutpointEvidenceError, Brc36ScriptOut>, txid: +List<U32>, vout: U32, sats: U64.U64) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Brc36ScriptOut{script, rest}}:
      brc36_decode_tx(CompactSize.decode(rest), txid, vout, sats, script)

def brc36_decode_sats_ok(ok: Bool, sats: U64.U64, rest: Cursor.Cursor, txid: +List<U32>, vout: U32) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match ok:
    case False{}: Fail{OutpointEvidenceBadBytes{}}
    case True{}:
      brc36_decode_after_script(brc36_decode_script(rest), txid, vout, sats)

def brc36_decode_sats(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, txid: +List<U32>, vout: U32) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{CompactSize.CompactOut{+sats, rest}}:
      brc36_decode_sats_ok(brc36_satoshis_ok(sats), sats, rest, txid, vout)

def brc36_decode_vout_u32(hi_zero: Bool, lo: U32, rest: Cursor.Cursor, txid: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match hi_zero:
    case False{}: Fail{OutpointEvidenceBadBytes{}}
    case True{}:
      brc36_decode_sats(CompactSize.decode(rest), txid, lo)

def brc36_decode_vout(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, txid: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{CompactSize.CompactOut{U64.U64{lo, hi}, rest}}:
      brc36_decode_vout_u32(U32.is_eq(hi, 0), lo, rest, txid)

def brc36_decode_txid(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match r:
    case Fail{_}: Fail{OutpointEvidenceBadBytes{}}
    case Done{Cursor.CursorExact{disp_txid, rest}}:
      brc36_decode_vout(CompactSize.decode(rest), brc36_rev_bytes(disp_txid))

def brc36_decode_cursor(mc: Maybe<Cursor.Cursor>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match mc:
    case None{}: Fail{OutpointEvidenceBadBytes{}}
    case Some{c}: brc36_decode_txid(Cursor.read_exact(32, 32, c))

def brc36_decode_binary(+bytes: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  brc36_decode_cursor(Cursor.new_cursor(bytes))

# --- Exact U64 / U32 decimal formatting and strict JSON codec (no Nat magnitudes) ---

def brc36_u64_dec_go(fuel: Nat, done_z: Bool, +lo: U32, +hi: U32, +acc: String) -> String:
  match fuel done_z:
    case _ True{}: acc
    case 0n False{}: acc
    case 1n+p False{}:
      +r_hi = (hi % 10 : U32)
      +q_hi = (hi / 10 : U32)
      +rem = ((r_hi * 6) + (lo % 10) : U32)
      digit = (rem % 10 : U32)
      carry = (rem / 10 : U32)
      +q_lo = (((r_hi * 429496729) + (lo / 10)) + carry : U32)
      brc36_u64_dec_go(p, U32.is_eq(q_hi, 0) && U32.is_eq(q_lo, 0), q_lo, q_hi, SCon{Chr{(48 + digit : U32)}, acc})

def brc36_u64_to_decimal(+v: U64.U64) -> String:
  match v:
    case U64.U64{+lo, +hi}:
      brc36_u64_dec_go(21n, False{}, lo, hi, SNil{})

def brc36_str_app(+a: String, b: String) -> String:
  match a:
    case SNil{}: b
    case SCon{h, t}: SCon{h, brc36_str_app(t, b)}

def brc36_hex_nibble_hi(is_letter: Bool, +n: U32) -> U32:
  match is_letter:
    case True{}: (87 + n : U32)
    case False{}: (48 + n : U32)

def brc36_hex_nibble(+n: U32) -> U32:
  brc36_hex_nibble_hi(U32.is_ge(n, 10), n)

def brc36_hex_encode(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}: SNil{}
    case +b <> t:
      SCon{Chr{brc36_hex_nibble((b / 16 : U32))}, SCon{Chr{brc36_hex_nibble((b % 16 : U32))}, brc36_hex_encode(t)}}

def brc36_json_script_part(script: Maybe<&2, +List<U32>>) -> String:
  match script:
    case None{}: ""
    case Some{bs}:
      brc36_str_app(",\"lockingScript\":\"", brc36_str_app(brc36_hex_encode(bs), "\""))

def brc36_encode_json.checked(ok: Bool, +txid: +List<U32>, +vout: U32, +sats: U64.U64, script: Maybe<&2, +List<U32>>, +tx: +List<U32>) -> Result<&2, &2, OutpointEvidenceError, String>:
  match ok:
    case False{}:
      Fail{OutpointEvidenceBadClaim{}}
    case True{}:
      op_str = brc36_str_app(brc36_hex_encode(brc36_rev_bytes(txid)), brc36_str_app(".", brc36_u64_to_decimal(U64.U64{vout, 0})))
      sat_str = brc36_u64_to_decimal(sats)
      scr_part = brc36_json_script_part(script)
      tx_part = brc36_str_app(",\"tx\":\"", brc36_str_app(brc36_hex_encode(tx), "\"}"))
      Done{brc36_str_app("{\"outpoint\":\"", brc36_str_app(op_str, brc36_str_app("\",\"satoshis\":", brc36_str_app(sat_str, brc36_str_app(scr_part, tx_part)))))}

def brc36_encode_json(+rec: Brc36Record) -> Result<&2, &2, OutpointEvidenceError, String>:
  match rec:
    case Brc36Record{Prevout.Outpoint{txid, vout}, sats, script, tx}:
      brc36_encode_json.checked(
        nonempty(tx) && Common.outpoint_ok(txid, vout) && brc36_satoshis_ok(sats) && outpoint_script_bytes(script) && Validated.bytes_ok(tx),
        txid, vout, sats, script, tx)

# --- Strict BRC-36 JSON object decoder ---

type Brc36JsonTok is Data:
  JTokStr{val: String, rest: String}
  JTokU64{val: U64.U64, rest: String}

type Brc36JStrSt is Data:
  JStrRun{acc: String}
  JStrDone{val: String, rest: String}
  JStrBad{}

type Brc36JU64St is Data:
  JU64Run{acc: U64.U64}
  JU64Done{val: U64.U64, rest: String}
  JU64Bad{}

type Brc36JsonAcc is Data:
  Brc36JsonAcc{
    outpoint: Maybe<&2, Prevout.Outpoint>,
    satoshis: Maybe<&2, U64.U64>,
    script: Maybe<&2, +List<U32>>,
    tx: Maybe<&2, +List<U32>>
  }

type Brc36JsonPairOut is Data:
  Brc36JsonPairOut{acc: Brc36JsonAcc, rest: String}

type Brc36JLoopSt is Data:
  JLoopNext{s: String, acc: Brc36JsonAcc}
  JLoopDone{rec: Brc36Record}
  JLoopBad{}

def brc36_is_ws(+c: U32) -> Bool:
  (U32.is_eq(c, 32) || U32.is_eq(c, 9) || U32.is_eq(c, 10) || U32.is_eq(c, 13))

def brc36_skip_ws_go(+s: String, keep: Bool, h: Char) -> String:
  match s keep:
    case rest True{}: SCon{h, rest}
    case SNil{} False{}: SNil{}
    case SCon{Chr{+c}, t} False{}:
      brc36_skip_ws_go(t, Bool.not(brc36_is_ws(c)), Chr{c})

def brc36_skip_ws(+s: String) -> String:
  brc36_skip_ws_go(s, False{}, Chr{0})

def brc36_str_rev_go(+s: String, acc: String) -> String:
  match s:
    case SNil{}: acc
    case SCon{h, t}: brc36_str_rev_go(t, SCon{h, acc})

def brc36_str_eq(+a: String, +b: String) -> Bool:
  match a b:
    case SNil{} SNil{}: True{}
    case SCon{Chr{x}, ta} SCon{Chr{y}, tb}:
      (U32.is_eq(x, y) && brc36_str_eq(ta, tb))
    case _ _: False{}

def brc36_jstr_step(is_q: Bool, is_bad: Bool, +c: U32, t: String, acc: String) -> Brc36JStrSt:
  match is_q is_bad:
    case True{} _: JStrDone{brc36_str_rev_go(acc, SNil{}), t}
    case False{} True{}: JStrBad{}
    case False{} False{}: JStrRun{SCon{Chr{c}, acc}}

def brc36_read_jstr_go(+s: String, st: Brc36JStrSt) -> Maybe<&2, Brc36JsonTok>:
  match s st:
    case _ JStrDone{val, rest}: Some{JTokStr{val, rest}}
    case _ JStrBad{}: None{}
    case SNil{} JStrRun{_}: None{}
    case SCon{Chr{+c}, +t} JStrRun{acc}:
      brc36_read_jstr_go(t, brc36_jstr_step(U32.is_eq(c, 34), U32.is_lt(c, 32) || U32.is_eq(c, 92), c, t, acc))

def brc36_read_jstr_start(is_q: Bool, t: String) -> Maybe<&2, Brc36JsonTok>:
  match is_q:
    case True{}: brc36_read_jstr_go(t, JStrRun{SNil{}})
    case False{}: None{}

def brc36_read_jstr(+s: String) -> Maybe<&2, Brc36JsonTok>:
  match s:
    case SCon{Chr{c}, t}: brc36_read_jstr_start(U32.is_eq(c, 34), t)
    case SNil{}: None{}

def brc36_u64_mul10_add_ok(ok: Bool, v: U64.U64) -> Maybe<&2, U64.U64>:
  match ok:
    case True{}: Some{v}
    case False{}: None{}

def brc36_u64_mul10_add5(a: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match a:
    case Fail{_}: None{}
    case Done{+res}:
      brc36_u64_mul10_add_ok(brc36_satoshis_ok(res), res)

def brc36_u64_mul10_add4(a: Result<&2, &2, U64.AmountError, U64.U64>, +d: U32) -> Maybe<&2, U64.U64>:
  match a:
    case Fail{_}: None{}
    case Done{x10}:
      brc36_u64_mul10_add5(U64.add(x10, U64.U64{d, 0}))

def brc36_u64_mul10_add3(a: Result<&2, &2, U64.AmountError, U64.U64>, x2: U64.U64, +d: U32) -> Maybe<&2, U64.U64>:
  match a:
    case Fail{_}: None{}
    case Done{x8}:
      brc36_u64_mul10_add4(U64.add(x8, x2), d)

def brc36_u64_mul10_add2(a: Result<&2, &2, U64.AmountError, U64.U64>, x2: U64.U64, +d: U32) -> Maybe<&2, U64.U64>:
  match a:
    case Fail{_}: None{}
    case Done{+x4}:
      brc36_u64_mul10_add3(U64.add(x4, x4), x2, d)

def brc36_u64_mul10_add1(a: Result<&2, &2, U64.AmountError, U64.U64>, +d: U32) -> Maybe<&2, U64.U64>:
  match a:
    case Fail{_}: None{}
    case Done{+x2}:
      brc36_u64_mul10_add2(U64.add(x2, x2), x2, d)

def brc36_u64_mul10_add(+acc: U64.U64, +d: U32) -> Maybe<&2, U64.U64>:
  brc36_u64_mul10_add1(U64.add(acc, acc), d)

def brc36_ju64_cont(mv: Maybe<&2, U64.U64>) -> Brc36JU64St:
  match mv:
    case None{}: JU64Bad{}
    case Some{v}: JU64Run{v}

def brc36_ju64_step(is_dig: Bool, +c: U32, t: String, acc: U64.U64) -> Brc36JU64St:
  match is_dig:
    case True{}: brc36_ju64_cont(brc36_u64_mul10_add(acc, (c - 48 : U32)))
    case False{}: JU64Done{acc, SCon{Chr{c}, t}}

def brc36_read_ju64_go(+s: String, st: Brc36JU64St) -> Maybe<&2, Brc36JsonTok>:
  match s st:
    case _ JU64Done{val, rest}: Some{JTokU64{val, rest}}
    case _ JU64Bad{}: None{}
    case SNil{} JU64Run{acc}: Some{JTokU64{acc, SNil{}}}
    case SCon{Chr{+c}, +t} JU64Run{acc}:
      brc36_read_ju64_go(t, brc36_ju64_step(U32.is_ge(c, 48) && U32.is_le(c, 57), c, t, acc))

def brc36_read_ju64_zero_next(is_dig: Bool, h: Char, t: String) -> Maybe<&2, Brc36JsonTok>:
  match is_dig:
    case True{}: None{}
    case False{}: Some{JTokU64{U64.U64{0, 0}, SCon{h, t}}}

def brc36_read_ju64_zero(+t: String) -> Maybe<&2, Brc36JsonTok>:
  match t:
    case SNil{}: Some{JTokU64{U64.U64{0, 0}, SNil{}}}
    case SCon{Chr{+c}, t2}:
      brc36_read_ju64_zero_next(U32.is_ge(c, 48) && U32.is_le(c, 57), Chr{c}, t2)

def brc36_read_ju64_first(is_z: Bool, is_nz: Bool, +c: U32, t: String) -> Maybe<&2, Brc36JsonTok>:
  match is_z is_nz:
    case True{} _: brc36_read_ju64_zero(t)
    case False{} True{}: brc36_read_ju64_go(t, JU64Run{U64.U64{(c - 48 : U32), 0}})
    case False{} False{}: None{}

def brc36_read_ju64(+s: String) -> Maybe<&2, Brc36JsonTok>:
  match s:
    case SNil{}: None{}
    case SCon{Chr{+c}, t}:
      brc36_read_ju64_first(U32.is_eq(c, 48), U32.is_ge(c, 49) && U32.is_le(c, 57), c, t)

def brc36_parse_vout_fin(ok: Bool, lo: U32) -> Maybe<&2, U32>:
  match ok:
    case True{}: Some{lo}
    case False{}: None{}

def brc36_parse_vout_tok(mt: Maybe<&2, Brc36JsonTok>) -> Maybe<&2, U32>:
  match mt:
    case Some{JTokU64{U64.U64{lo, hi}, SNil{}}}:
      brc36_parse_vout_fin(U32.is_eq(hi, 0), lo)
    case _: None{}

def brc36_parse_outpoint_len(ok: Bool, disp: +List<U32>, vout: U32) -> Maybe<&2, Prevout.Outpoint>:
  match ok:
    case True{}: Some{Prevout.Outpoint{brc36_rev_bytes(disp), vout}}
    case False{}: None{}

def brc36_parse_outpoint_join(tx_r: Result<&2, &2, Common.Diagnostic, +List<U32>>, mv: Maybe<&2, U32>) -> Maybe<&2, Prevout.Outpoint>:
  match tx_r mv:
    case Done{+disp} Some{vout}:
      brc36_parse_outpoint_len(exactly(32n, disp), disp, vout)
    case _ _: None{}

def brc36_parse_outpoint_dot(is_dot: Bool, tx_hex: String, vout_str: String) -> Maybe<&2, Prevout.Outpoint>:
  match is_dot:
    case False{}: None{}
    case True{}:
      brc36_parse_outpoint_join(Common.hex_decode(tx_hex), brc36_parse_vout_tok(brc36_read_ju64(vout_str)))

def brc36_parse_outpoint_split(+n: Nat, +s: String, acc: String) -> Maybe<&2, Prevout.Outpoint>:
  match n s:
    case 0n SCon{Chr{c}, rest}:
      brc36_parse_outpoint_dot(U32.is_eq(c, 46), brc36_str_rev_go(acc, SNil{}), rest)
    case 1n+p SCon{h, rest}:
      brc36_parse_outpoint_split(p, rest, SCon{h, acc})
    case _ _: None{}

def brc36_parse_outpoint(+s: String) -> Maybe<&2, Prevout.Outpoint>:
  brc36_parse_outpoint_split(64n, s, SNil{})

def brc36_json_expect_colon(is_col: Bool, t: String) -> Maybe<&2, String>:
  match is_col:
    case True{}: Some{brc36_skip_ws(t)}
    case False{}: None{}

def brc36_json_colon_go(s: String) -> Maybe<&2, String>:
  match s:
    case SCon{Chr{c}, t}: brc36_json_expect_colon(U32.is_eq(c, 58), t)
    case SNil{}: None{}

def brc36_json_colon(+s: String) -> Maybe<&2, String>:
  brc36_json_colon_go(brc36_skip_ws(s))

def brc36_json_set_outpoint(mp: Maybe<&2, Prevout.Outpoint>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonAcc>:
  match mp acc:
    case Some{p} Brc36JsonAcc{None{}, sa, sc, tx}:
      Some{Brc36JsonAcc{Some{p}, sa, sc, tx}}
    case _ _: None{}

def brc36_json_set_sats(v: U64.U64, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonAcc>:
  match acc:
    case Brc36JsonAcc{op, None{}, sc, tx}:
      Some{Brc36JsonAcc{op, Some{v}, sc, tx}}
    case _: None{}

def brc36_json_set_script(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonAcc>:
  match r acc:
    case Done{bs} Brc36JsonAcc{op, sa, None{}, tx}:
      Some{Brc36JsonAcc{op, sa, Some{bs}, tx}}
    case _ _: None{}

def brc36_json_set_tx_ne(ne: Bool, bs: +List<U32>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonAcc>:
  match ne acc:
    case True{} Brc36JsonAcc{op, sa, sc, None{}}:
      Some{Brc36JsonAcc{op, sa, sc, Some{bs}}}
    case _ _: None{}

def brc36_json_set_tx(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonAcc>:
  match r:
    case Done{+bs}: brc36_json_set_tx_ne(nonempty(bs), bs, acc)
    case Fail{_}: None{}

def brc36_json_pair_wrap(ma: Maybe<&2, Brc36JsonAcc>, rest: String) -> Maybe<&2, Brc36JsonPairOut>:
  match ma:
    case None{}: None{}
    case Some{a}: Some{Brc36JsonPairOut{a, rest}}

def brc36_json_val_outpoint(mt: Maybe<&2, Brc36JsonTok>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match mt:
    case Some{JTokStr{v, rest}}: brc36_json_pair_wrap(brc36_json_set_outpoint(brc36_parse_outpoint(v), acc), rest)
    case _: None{}

def brc36_json_val_sats(mt: Maybe<&2, Brc36JsonTok>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match mt:
    case Some{JTokU64{v, rest}}: brc36_json_pair_wrap(brc36_json_set_sats(v, acc), rest)
    case _: None{}

def brc36_json_val_script(mt: Maybe<&2, Brc36JsonTok>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match mt:
    case Some{JTokStr{v, rest}}: brc36_json_pair_wrap(brc36_json_set_script(Common.hex_decode(v), acc), rest)
    case _: None{}

def brc36_json_val_tx(mt: Maybe<&2, Brc36JsonTok>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match mt:
    case Some{JTokStr{v, rest}}: brc36_json_pair_wrap(brc36_json_set_tx(Common.hex_decode(v), acc), rest)
    case _: None{}

def brc36_json_dispatch_key(k1: Bool, k2: Bool, k3: Bool, k4: Bool, val_s: String, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match k1 k2 k3 k4:
    case True{} _ _ _: brc36_json_val_outpoint(brc36_read_jstr(val_s), acc)
    case False{} True{} _ _: brc36_json_val_sats(brc36_read_ju64(val_s), acc)
    case False{} False{} True{} _: brc36_json_val_script(brc36_read_jstr(val_s), acc)
    case False{} False{} False{} True{}: brc36_json_val_tx(brc36_read_jstr(val_s), acc)
    case False{} False{} False{} False{}: None{}

def brc36_json_after_colon(+key: String, mv: Maybe<&2, String>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match mv:
    case None{}: None{}
    case Some{vs}:
      brc36_json_dispatch_key(
        brc36_str_eq(key, "outpoint"),
        brc36_str_eq(key, "satoshis"),
        brc36_str_eq(key, "lockingScript"),
        brc36_str_eq(key, "tx"),
        vs, acc)

def brc36_json_read_pair_tok(mt: Maybe<&2, Brc36JsonTok>, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  match mt:
    case Some{JTokStr{key, rest}}:
      brc36_json_after_colon(key, brc36_json_colon(rest), acc)
    case _: None{}

def brc36_json_read_pair(s: String, acc: Brc36JsonAcc) -> Maybe<&2, Brc36JsonPairOut>:
  brc36_json_read_pair_tok(brc36_read_jstr(brc36_skip_ws(s)), acc)

def brc36_json_finish_eof_go(s: String, acc: Brc36JsonAcc) -> Brc36JLoopSt:
  match s acc:
    case SNil{} Brc36JsonAcc{Some{op}, Some{sa}, sc, Some{tx}}:
      JLoopDone{Brc36Record{op, sa, sc, tx}}
    case _ _:
      JLoopBad{}

def brc36_json_after_pair_char(is_comma: Bool, is_close: Bool, t: String, acc: Brc36JsonAcc) -> Brc36JLoopSt:
  match is_comma is_close:
    case True{} _: JLoopNext{t, acc}
    case False{} True{}: brc36_json_finish_eof_go(brc36_skip_ws(t), acc)
    case False{} False{}: JLoopBad{}

def brc36_json_after_pair_ws(s: String, acc: Brc36JsonAcc) -> Brc36JLoopSt:
  match s:
    case SCon{Chr{+c}, t}:
      brc36_json_after_pair_char(U32.is_eq(c, 44), U32.is_eq(c, 125), t, acc)
    case SNil{}:
      JLoopBad{}

def brc36_json_after_pair(mp: Maybe<&2, Brc36JsonPairOut>) -> Brc36JLoopSt:
  match mp:
    case None{}: JLoopBad{}
    case Some{Brc36JsonPairOut{acc, rest}}:
      brc36_json_after_pair_ws(brc36_skip_ws(rest), acc)

def brc36_json_loop(fuel: Nat, st: Brc36JLoopSt) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match fuel st:
    case _ JLoopDone{rec}: Done{rec}
    case _ JLoopBad{}: Fail{OutpointEvidenceBadBytes{}}
    case 0n JLoopNext{_, _}: Fail{OutpointEvidenceBadBytes{}}
    case 1n+p JLoopNext{s, acc}:
      brc36_json_loop(p, brc36_json_after_pair(brc36_json_read_pair(s, acc)))

def brc36_json_open(is_open: Bool, t: String) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match is_open:
    case False{}: Fail{OutpointEvidenceBadBytes{}}
    case True{}:
      brc36_json_loop(5n, JLoopNext{t, Brc36JsonAcc{None{}, None{}, None{}, None{}}})

def brc36_decode_json_go(s: String) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  match s:
    case SCon{Chr{c}, t}: brc36_json_open(U32.is_eq(c, 123), t)
    case SNil{}: Fail{OutpointEvidenceBadBytes{}}

def brc36_decode_json(+json: String) -> Result<&2, &2, OutpointEvidenceError, Brc36Record>:
  brc36_decode_json_go(brc36_skip_ws(json))

def verify_brc36_record(+rec: Brc36Record, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match rec:
    case Brc36Record{op, sats, script, tx}:
      verify_outpoint_evidence(OutpointClaim{op, sats, script}, tx, view, policy)

def verify_brc36_decoded(r: Result<&2, &2, OutpointEvidenceError, Brc36Record>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  match r:
    case Fail{e}: Fail{e}
    case Done{rec}: verify_brc36_record(rec, view, policy)

def verify_brc36_binary(+bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  verify_brc36_decoded(brc36_decode_binary(bytes), view, policy)

def verify_brc36_json(+json: String, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, OutpointEvidenceError, VerifiedOutpoint>:
  verify_brc36_decoded(brc36_decode_json(json), view, policy)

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

# BRC-39 §§5, 7, 11.1 pure sealer (bsv-79e9.11):
# Validates all parameters within §11.1 interoperability bounds BEFORE sealing,
# constructs the exact 33-byte big-endian WDAT header, encrypts with AES-256-GCM
# (empty AAD, 16-byte tag), and returns `header || salt || nonce || ct || tag`.
def be4_encode(+v: U32) -> +List<U32>:
  [U32.and(U32.shrn(v, 24n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 8n), 255), U32.and(v, 255)]

def seal_header(+salt_len: U32, +nonce_len: U32, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> +List<U32>:
  List.append(&2, U32,
    [87, 68, 65, 84, 1, 1, 38, 1, 0, salt_len, nonce_len],
    List.append(&2, U32,
      List.append(&2, U32, be4_encode(iterations), be4_encode(memory_kib)),
      [parallelism, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))

def seal_envelope.encrypted(enc: Result<&2, &2, Aes.GcmError, Aes.GcmBundle>, +prefix: +List<U32>) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  match enc:
    case Fail{error}:
      Fail{EnvelopeCryptoFailure{error}}
    case Done{Aes.GcmBundle{ct, tag}}:
      Done{List.append(&2, U32, prefix, List.append(&2, U32, ct, tag))}

def seal_envelope.checked(r_salt: Result<&2, &2, OutpointMetaError, Unit>, r_nonce: Result<&2, &2, OutpointMetaError, Unit>, r_zero: Result<&2, &2, OutpointMetaError, Unit>, r_floor: Result<&2, &2, OutpointMetaError, Unit>, r_bounds: Result<&2, &2, OutpointMetaError, Unit>, key_ok: Bool, +plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +salt_len: U32, +nonce_len: U32, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  match r_salt:
    case Fail{e}: Fail{InvalidEnvelope{e}}
    case Done{_}:
      match r_nonce:
        case Fail{e}: Fail{InvalidEnvelope{e}}
        case Done{_}:
          match r_zero:
            case Fail{e}: Fail{InvalidEnvelope{e}}
            case Done{_}:
              match r_floor:
                case Fail{e}: Fail{InvalidEnvelope{e}}
                case Done{_}:
                  match r_bounds:
                    case Fail{e}: Fail{InvalidEnvelope{e}}
                    case Done{_}:
                      match key_ok:
                        case False{}: Fail{EnvelopeCryptoFailure{Aes.BadKeyLength{}}}
                        case True{}:
                          +hdr = seal_header(salt_len, nonce_len, iterations, memory_kib, parallelism)
                          +prefix = List.append(&2, U32, hdr, List.append(&2, U32, salt, nonce))
                          seal_envelope.encrypted(Aes.aes_gcm_encrypt(plaintext, nonce, key, []), prefix)

def seal_len_u32.go(+xs: +List<U32>, +acc: U32, stop: Bool) -> U32:
  match xs stop:
    case Nil{} _: acc
    case _ True{}: acc
    case _ <> t False{}:
      +next = U32.add(acc, 1)
      seal_len_u32.go(t, next, U32.is_ge(next, 256))

def seal_len_u32(+xs: +List<U32>) -> U32:
  seal_len_u32.go(xs, 0, False{})

def seal_envelope.octets(ok: Bool, +plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  match ok:
    case False{}:
      Fail{InvalidEnvelope{BadEnvelopeByte{}}}
    case True{}:
      +slen = seal_len_u32(salt)
      +nlen = seal_len_u32(nonce)
      seal_envelope.checked(
        envelope.salt_len_gate(U32.is_ge(slen, 8) && U32.is_le(slen, 255)),
        envelope.nonce_len_gate(U32.is_ge(nlen, 1) && U32.is_le(nlen, 255)),
        envelope.zero_params_gate(iterations, memory_kib, parallelism, 32),
        envelope.memory_floor_gate(U32.is_ge(memory_kib, U32.mul(8, parallelism))),
        envelope.bounds_gate(iterations, memory_kib, parallelism),
        Validated.exactly_32(key),
        plaintext, key, salt, nonce, slen, nlen, iterations, memory_kib, parallelism)

def seal_envelope(+plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, EnvelopeOpenError, +List<U32>>:
  seal_envelope.octets(
    Validated.bytes_ok(plaintext) && Validated.bytes_ok(salt) && Validated.bytes_ok(nonce),
    plaintext, key, salt, nonce, iterations, memory_kib, parallelism)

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

