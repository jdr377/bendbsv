# BRC-62: Background Evaluation Extended Format (BEEF) Transactions — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0062.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bfd8343fdd46f5ac4e82837df474ad0bab58480dbf047cecdb8b44cec6d5029c`. V2 is BRC-96, tracked
  separately; spot-checked here as the same codec's other version.)
- **Normative dependencies read:** BRC-96 (V2 layout), BRC-12 (rawtx
  records inside), BRC-74 (BUMP blobs).
- **Bend modules reviewed:** `pkgs/transactions/beef_wire.bend`
  (V1 `:506`, V2 `:1117, 1146` entries verified), graph gate in
  `beef_validate.bend` + `spv_package.bend` dispatch (integration).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**format conformance PASS
  bounded; syntax layer deliberately permissive**).

## 1. What the BRC requires

**V1** (`0100beef`, version 4022206465 LE): `version ‖ nBUMPs VarInt ‖
BUMP×n ‖ nTransactions VarInt ‖ per-tx: RawTx(BRC-12) ‖ presence byte
(01+VarInt bumpIndex | 00)` (lines 59–69). Ordering: evaluated tx last,
ancestors above (Kahn topological recommended, line 74). Published
example at lines 151–169 (block 814435). Validation (§174–191): txid =
SHA256d(raw); BUMP-anchored txs checked via level-0 leaf→root→header
service; others locally (parent valid, scripts TRUE, in>out+fee).
**V2** (BRC-96): version `0200beef`; per-tx **format byte first**:
00 raw, 01 raw-with-index (index VarInt *before* rawtx per table rows
59–60 — prose row 58 wording tensions), 02 txid-only 32B reversed
(lines 54–69). Txid-only = implicitly valid, parents before children.

## 2. Bend implementation map (`beef_wire.bend`)

| Wire element | Bend definition (`file:line`) | Notes |
|---|---|---|
| V1 version/counts/BUMPs/records/EOF | `deserialize_checked` (`:506`, verified): exact version `U32.is_eq`, CompactSize counts, BRC-74 BUMP parse, rawtx-then-presence (`0⇒none, 1⇒index, _⇒BadPresenceFlag`), exact-remainder else `Trailing{}` | No `check_eof` function — inline finish pair |
| V2 version/format-first records | `deserialize_v2_checked` (`:1117`, verified): `0` raw, `1` index-then-raw, `2` txid-only exact-32, else `BadFormatFlag`; cross-version ⇒ `BadVersion{}` | Follows table order over prose tension |
| Serialize (both) | `serialize`/`serialize_v2` (`:1146` verified) mirror parse; BUMPs first, input order preserved | **No re-sorting** (TS writer re-sorts; Bend preserves) |
| Count narrowing | Hi-word-zero only ⇒ `TooLong{}` (`:177-205`); canonical CompactSize (NonMinimal rejected) | **No fits-remaining cap** at BEEF level (§5.3); >2³²−1 bumpIndex stricter-than-TS (documented `:56-61`) |
| Bump-index range / known-txid | **Separate checks** `check_bump_indices(_v2)`, `check_txid_only_known` (`:605-608, 1212-1294`) | Syntax layer accepts out-of-range indices, duplicates, forward refs |
| Graph/SPV integration | Prefix rule (inputs resolve to earlier records only; duplicates/conflicts typed), `BumpAt` = marked leaf + validate + anchored SPV/PoW (`beef_validate.bend:21-41, 278-513`); `spv_package` dispatches V1/V2, only `GraphVerified` proceeds (`spv_package.bend:386-426`) | Real acceptance lives here, not in wire layer |
| V1↔V2 projection | `project_v1` preserves semantics (BUMPs/txs/indices/order); **byte-lossy** (format byte + index placement differ); no V2→V1 downgrade; bridges/Atomic always emit V2 | §5.1 |

## 3. Correctness argument

Format correctness is byte-exactness: parse∘serialize identity on the
published BRC-62 vector (block 814435, 1 BUMP/2 txs/idx0) plus minimal
synthetic V1/V2/txid-only vectors, correct rejection classes
(BadVersion/BadPresence/BadFormat/Truncated/Trailing/NonMinimal), and
canonical-CompactSize enforcement throughout. Semantic acceptance is
deliberately layered *above* syntax: indices-in-range, txid-known,
graph prefix/dedup/spend-conflict, BUMP validation, and anchored SPV
are separate gates the caller (production `spv_package`) must run —
syntax alone accepts empty BEEFs, zero-in/out txs, unused BUMPs, forged
leaves, arbitrary 32B txid-only records.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed V1/V2 records + closed error taxonomy; separate index/known/graph gates | Syntax≠acceptance boundary must be caller-known |
| Vectors | Wire lanes: V1 minimal/bump/published-BRC62 roundtrips, bad-presence/index/trailing/version/truncated, empty `0100beef0000`; V2 minimal/multi-bump/txid-only roundtrips + bad-format/truncated-txid/trailing, shape/indices observes, paired graph-PoW lanes for same txs in V1 and V2 (`fixtures.jsonl:58-69,81-82,109-116`); merge lanes (BeefOps, beyond wire) | **No published V2 byte vector** (all synthetic; index placement rests on TS citation + self-consistency given spec wording tension). Generator notes mislabel V2 minimal lanes as "txid-only" (bytes correct) |
| General proof | Closed laws: V1 minimal roundtrip/presence/version rejects; V2 minimal/index/txid-only roundtrips + format/truncation/trailing/known-txid rejects (`LAWS.bend:1959-2178`); graph short-circuit laws | **677B published roundtrip has no law** (normalizer budget, executor-verified — header admits); no quantified parse∘serialize law either version |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clauses `62/beef-v1` and `96/beef-v2` are
`delivered-bounded` with assumptions honestly stating merge-consistency
(no consensus replay claim) and no fuzz corpus. Consistent.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Projection fidelity is semantic-only:** V1→V2 changes bytes
   necessarily; no downgrade path. Paired graph-PoW fixtures evidence
   canonical transform for the example, but no fixture/law asserts
   `serialize_v2(project(parse_v1(x)))` byte equality (impossible — different layout; semantics is the claim).
2. **Syntax-layer permissiveness (sharp edge):** checked parse alone
   accepts semantically invalid envelopes (§3 list). Bare syntax users
   who skip index/known/graph passes get no protection.
3. **Count-policy divergence:** BEEF counts lack remaining-bytes fits cap
   (huge counts fail `Truncated` on exhaustion, not `TooLong` upfront);
   no hi≠0/huge-fit BEEF lanes. Inner tx counts share unfitted reader.
4. **Serialize-side unchecked constructors:** txid-only emits any byte
   list (32B asserted in comment only); bump-index `from_nat` unguarded.
   Hand-built objects can emit unparseable streams.
5. **EF interplay: none inside BEEF** — records parse as raw BRC-12 only;
   EF must be projected via `to_raw` first (matches BRC-62 rawtx table).
6. Evidence thin spots: no V2 published vector, no fuzz corpus, some
   existing lanes uncited in capability lists.

## 6. Verdict

**Format conformance PASS (bounded) — matches recorded
`delivered-bounded`.** V1 parse/serialize byte-exact on published
BRC-62 vector + minimal laws; V2 (format-first, index-before-raw,
txid-only) byte-exact on synthetic vectors with correct rejection
classes and canonical varints. Not claimed: quantified roundtrip proof,
fuzz coverage, syntax-layer semantic acceptance, byte-preserving
V1↔V2 conversion, EF-in-BEEF mode. Quote acceptance claims only through
the graph/SPV gates, never from `deserialize_checked` alone.

## 7. Suggested follow-ups (separate tasks, not done here)

- Quantified `serialize(parse(x)) == x` laws (or budget-scoped equivalents)
  for both versions; BEEF-level count-bound lanes (hi≠0, huge-fit).
- Guard txid-only length + bump-index range in serializers, or document
  caller obligation at those constructors.
