# BRC-36: Format for Bitcoin Outpoints — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/outpoints/0036.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `7995bd19829f273083ba8f2d06f2e050fc8cea3dd85af5db41b77c32799ad276`)
- **Normative dependencies read:** BRC-95 Atomic BEEF (`tx` field),
  BRC-100 byte representation (binary profile delegation, lines 118–119),
  BRC-37 (basket extension boundary, lines 80–93).
- **Bend modules reviewed:** `pkgs/protocols/outpoint_metadata.bend`
  (semantic verifier), `pkgs/transactions/outpoint.bend` (type only —
  5 lines, "BRC-12 transaction input reference", not a codec),
  `pkgs/wallet/interface100.bend` (adjacent string shape check only).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**semantic core strong;
  both wire formats missing; filed evidence cites the wrong bead**).

## 1. What the BRC requires

Canonical JSON object (lines 37–47): `outpoint` (required
`<txid>.<vout>` string), `satoshis` (required), `lockingScript`
(optional hex), `tx` (required BRC-95 Atomic BEEF whose subject is the
outpoint's txid, with sufficient data to validate the subject,
lines 59–64). Wallet-internal state explicitly out of scope (80–93);
BRC-8-era formats excluded (68–76). **Binary profile** (lines 95–126):
`outpoint`(32B txid + index) ‖ `satoshis` VarInt ‖ `lockingScript`
VarInt-length+bytes encoded `-1` if absent ‖ `tx` VarInt-length +
Atomic BEEF; MUST use BRC-100 byte representation, satoshis MUST be
VarInt, absent script MUST be `-1`, tx MUST be present+valid, binary
MUST carry identical semantics with no transport framing.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Identity txid+vout | `Outpoint{txid, vout}` type (`outpoint.bend:3-5`); `Common.outpoint_ok` 32B octet txid (`common.bend:805-814`) | Type only, no codec |
| `<txid>.<vout>` text form | **Never parsed** in BRC-36 path (ledger: "we never parse the text form"). Adjacent BRC-100 `outpoint_in` shape-checks string (64hex`.`decimal, overflow/leading-zero rejects) but extracts nothing and is not a BRC-36 codec (`interface100.bend:966-1052`) | Host duty |
| `satoshis` required, exact | `OutpointClaim.satoshis:U64` (`outpoint_metadata.bend:399-400`); full-amount equality vs verified output else `WrongSatoshis` (`:430-434`) | Implemented (typed) |
| `lockingScript` optional | `Maybe` claim; `None` passes, `Some` must byte-equal actual (`:400, 419-428`); verified result always carries actual | Hex decoding host-side |
| `tx` Atomic BEEF of the subject, SPV-valid | `verify_outpoint_evidence` (`:477-480`, verified): `Atomic.atomic_parse`, subject byte-equals claimed txid else `OutpointEvidenceWrongSubject`, then full SPV ancestry `verify_atomic_wire` under caller `ChainView`/`PackagePolicy` (`:455-477`) | Implemented, delegates to SPV package |
| Output exists at vout | `nth_output` selection; missing → `OutpointEvidenceMissingOutput` (`:436-447`) | Implemented |
| Binary profile (all clauses) | **Unimplemented** — ledger GAP G6 ("no binary codec… `-1` encoding unrepresentable"); assembly nowhere in `pkgs/` | §5.1 |
| Canonical JSON object | No JSON handling by design ("validates typed records the host decoded", `:73-74`) | Adapter |

Note: BRC-37 `basket_association` checks only nonempty tx payload
(`:363-369`) — chain evidence comes solely from this separate
`verify_outpoint_evidence` path.

## 3. Correctness argument

Semantics are strong: parse Atomic BEEF → subject identity byte-binding
→ full SPV ancestry under caller's anchored view → exact output at
claimed index → satoshis equality + script byte-equality (when claimed).
That discharges every semantic MUST in the spec (subject is the txid,
sufficient validation data used, amount/script faithful). What it cannot
discharge is *serialization*: neither the JSON object nor the binary
profile is constructed or parsed anywhere in Bend, so wire-level
conformance (field forms, VarInt rules, `-1` encoding, JSON↔binary
parity) is unevidenced.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `OutpointClaim`/`VerifiedOutpoint` + closed evidence errors | No wire representation |
| Vectors | **Compiled 19 lanes** (`conformance/fixtures/outpoint-metadata/verified_outpoint.mjs:55-75`): atomic V1/V2, script-omitted, zero-value, mined-genesis positives; subject-mismatch (incl. reversed byte order), vout-past-end/U32-max, wrong-script, amount-mismatch, nonbyte/short rejects, ordinary-BEEF rejection, txid-only, untrusted-anchor, ancestry-script-failure negatives | Strong semantic evidence — **not cited** in capability-evidence (see below) |
| General proof | **No laws for `verify_outpoint_evidence`** (law block covers association/row/envelope/sync only, `LAWS.bend:6720-6803`) | Semantic core is fixture-evidenced only |
| Kernel | n/a for this path; manifest bounded | Inspection-level verdict only |

Repo cross-check (discrepancy): clause `36/outpoint-validation` cites
the *tx-values* bead (raw/EF lanes + tx-values laws), not the
outpoint-metadata evidence — the 19 compiled lanes above appear nowhere
in `capability-evidence.json`. Implementation is stronger than its
filed evidence; the filing should be corrected to cite it.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Binary profile entirely unimplemented** (GAP G6): field order,
   VarInt satoshis, `-1` absent-script encoding, JSON↔binary parity —
   all unverified/absent.
2. **No `<txid>.<vout>` parse/format** and no canonical JSON codec
   (hex script/tx, JSON number satoshis) — host/adapter (GAP G7).
3. **Txid byte order is host convention:** order-sensitive byte equality,
   no endianness normalization (ambiguity A10).
4. **Evidence filing defect:** clause cites wrong bead; strongest lanes uncited.
5. Adjacent BRC-100 string shape-check extracts nothing — do not credit
   it as a BRC-36 parser.

## 6. Verdict

**Partial (delivered-bounded typed semantics; wire formats missing).**
The semantic core — exact subject binding, verified amount/script, full
Atomic BEEF/SPV validation — is implemented and compiled-fixture-proven
(19 lanes incl. strong negatives). Neither canonical wire format (JSON
object nor binary profile) is implemented in Bend. Filed evidence
understates the implementation by citing tx-values instead of the
outpoint lanes; correct the filing before quoting strength either way.

## 7. Suggested follow-ups (separate tasks, not done here)

- Recite clause 36 evidence to `verified_outpoint.mjs` lanes + association lanes.
- Implement the binary profile codec (or record permanently host-side)
  with `-1`/VarInt/parity lanes; add a `<txid>.<vout>` text codec lane.
