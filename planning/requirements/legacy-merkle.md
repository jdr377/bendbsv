# Legacy Merkle paths — requirements ledger

Bead: `bsv-plan-cat-legacy-merkle` (Batch VIII, worker lane).
Contract module: `pkgs/protocols/legacy_merkle.bend`.
Fixture suite: `conformance/fixtures/legacy-merkle/contract_fixtures.jsonl`
(runner: `conformance/legacy_merkle_contract_runner.bend`; generator:
`conformance/fixtures/legacy-merkle/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
the three legacy path formats — BRC-58 (legacy JSON), BRC-71 (Merkle Path
Binary Format), BRC-61 (Compound Merkle Path) — and their conversion to
the checked compound-path model (`BumpWire.Bump`, consumed by
`pkgs/merkle/bump_validate.bend`). **Contract coverage is not whole-BRC
conformance.** Every normative statement below is assigned to exactly one
of:

- **IMPLEMENTED** — checked by `pkgs/protocols/legacy_merkle.bend` and/or
  cited fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (hashing,
  network, storage, JSON framing, chain tracking).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

Parsing signed bytes never proves authentication. No root is computed in
this module: folding the path is the checked reducer's duty (DEPENDENCY).
Every host-affecting port here returns `Unavailable{}`; the needed backend
returns `Fail{MissingDependency{}}`. The three formats are kept strictly
distinct — nothing here treats a legacy record as BUMP.

**Clause-coverage counts** (§2 rows whose Status cell begins with the keyword;
combined rows count once under their leading keyword): **IMPLEMENTED 35,
DEPENDENCY 5, ADAPTER 4, GAP 2, AMBIGUITY 2**. Rows carry qualifiers;
"IMPLEMENTED" here never implies a whole-BRC claim and never implies an
ADAPTER's unperformed operation.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-58 | `{index, path}` record | `index: U64.U64` (caller/host binds the txid; it is NOT part of the object); `path` entries exactly 32 bytes (`BadHash{}`); zero-length path is a legal record | JSON parsing/framing (**ADAPTER**); JSON Number > 2^64-1 (unrepresentable; host precision above 2^53 — **A2**); the "Merkle Proof" envelope (**GAP G3**) |
| 2 | BRC-58 | deterministic emission | `legacy_path_to_json` emits `{"index":<dec>,"path":[<reversed-hex>,...]}` byte-exactly (fixture + law-pinned) | per-tool JSON formatting (**ADAPTER**) |
| 3 | BRC-58 §Use | conversion to checked model | `legacy_to_bump`: level 0 = txid leaf + first sibling; sibling offset `(index >> h) ^ 1`; level h ≥ 1 = sibling only; `treeHeight` = path length as `U32`; `block_height` caller-supplied (**A7**); path length 1..65 (`EmptyPath{}` / `PathTooLong{}`) | root computation (**DEPENDENCY**); duplicate-case duplication handling is the reducer's (**DEPENDENCY**) |
| 4 | BRC-71 | binary parse | `VarInt index` (strict canonical CompactSize, non-minimal rejected), `VarInt nLeaves`, then exactly `nLeaves` × 32-byte hash (`Cursor.read_exact`); exact consumption — trailing bytes → `Trailing{}`; truncated → `Truncated{}`; non-minimal → `NonMinimal{}`; `nLeaves == 0` is a legal record | hashing/reduction (**DEPENDENCY**) |
| 5 | BRC-71 | canonical re-encode | `binary_path_to_bytes`; parse→re-encode reproduces the published 130-byte example **byte-identically** (law-pinned) | — |
| 6 | BRC-61 | compound parse | 1-byte height ≤ 64 (`UnsupportedHeight{}` above); per level (maximum first, wire order): `VarInt nLeaves`, then `nLeaves` × (`VarInt offset`, 32-byte hash); strict canonical CompactSize; exact consumption (`Trailing{}`); truncated → `Truncated{}`; empty level (nLeaves == 0) is legal (**A8**) | root computation (**DEPENDENCY**); JSON encoding (**GAP G2**) |
| 7 | BRC-61 | canonical re-encode | `compound_path_to_bytes`; parse→re-encode reproduces the published 235-byte example **byte-identically** (law-pinned) | — |
| 8 | BRC-61 §Derivation | per-index sibling extraction | `extract_siblings`/`extract_path` implement exactly the published algorithm (sibling offset `(index >> h) ^ 1`); the published JSON derivation answer for index 3 is pinned **byte-for-byte** (ascending height order, which is BUMP order) | the answer printed top-first by the spec's array (recorded **A6**) |
| 9 | BRC-61 §Specification | height-0 txid presence | "We must include the txid and offset within a block at height 0" — the height-0 leaf at the caller's index must exist (`MissingIndex{}`) and equal the caller's txid (`TxidMismatch{}`) | what the txid *is* (**ADAPTER** — the caller's identity) |
| 10 | BRC-61 | derivation failure | no hash for the index at some height → `MissingSibling{}` (the reference implementation throws) | — |
| 11 | BRC-61 | conversion to checked model | `compound_to_bump`: derivation + level-0 txid-leaf construction into `BumpWire.Bump` | root computation (**DEPENDENCY**) |
| 12 | cross | distinctness | the three formats are separate types/validators; cross-feeding either example into the others' parsers is rejected (MPB parser on CMP bytes → `Trailing{}`; CMP parser on MPB bytes → `UnsupportedHeight{}`) | format *sniffing* (nothing detects a format; each parser accepts only its own shape — **A4**) |
| 13 | cross | explicit ports | network fetch is host work (`Unavailable{}`); the checked reducer is an explicit dependency (`Fail{MissingDependency{}}`) | network, storage, chain tracking (**ADAPTER**) |

## 2. Clause ledger

### 2.1 BRC-58 — Merkle Path Data Model (transactions/0058.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "A Merkle Path needs to indicate the txid of the transaction in question, but this is assumed to be the key of the object rather than contained within the object itself" | **IMPLEMENTED** | the record carries no txid; the host binds it; conversion takes the txid as a parameter |
| "Also needed is an index number which indicates position with a block" | **IMPLEMENTED** | `LegacyPath.index: U64.U64`; BRC-58 example index 657813 pinned |
| JSON object example `{"index": 12, "path": [...]}` (§Specification) | **IMPLEMENTED (record shape)** | `LegacyPath`; validation = exactly 32-byte hashes (`BadHash{}`); the object's JSON *text* is host framing (**ADAPTER**); the index JSON Number has no MAX in the spec — carried as two-word U64 (**A2**) |
| "path: … // hex string 32 bytes" (§Specification) | **IMPLEMENTED** | `is_32` on every entry |
| "Convert all hex string into reverse bytes, txid and all leaves" (§Use 1) | **DEPENDENCY / ADAPTER** | byte order conventions are the host's; this module never reverses on the wire path and displays reversed hex in JSON emission only (**A1**) |
| "Calculate the Merkle root by hashing the txid with each element in the path" (§Use 2) | **DEPENDENCY** | hashing fold is `pkgs/merkle/bump_validate.bend` (checked reducer); this module builds the model, never the root |
| "Checking the last bit of the index number… Right shift the index number" (§Use 2.1–2.3) | **IMPLEMENTED** | `sibling_leaf` uses `u64_shr_n(h, index) ^ 1`; level 0 sibling = `index ^ 1`; verified by law `bsv_plan_cat_legacy_merkle_legacy_to_bump_fixture` |
| "Once all leaves are accumulated into a single hash … Merkle root … used to look up a block header" (§Use 4–6) | **DEPENDENCY** | root lookup against a header chain is SPV/chain-tracker work; not this boundary |
| "The order of items in the JSON is not strict" (§Order) | **ADAPTER** | member order is the host's JSON writer; the emitter pins index-then-path deterministically |
| Label change `txOrId` → `txid` (§Discussion) | **IMPLEMENTED (absence)** | no `txOrId` anywhere in this module |
| `nodes` → `path` rename (§Discussion) | **IMPLEMENTED** | the field is `path` |
| Merkle Proof JSON envelope (§Merkle Proof JSON: txid, index, path, block header, hash, work, height) | **GAP G3** | presentation/evidence form with an entire block-header validation surface; out of this boundary by design; SPV boundary owns it |

### 2.2 BRC-71 — Merkle Path Binary Format (transactions/0071.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`index` … `VarInt` tx index number from within a block" (§Data Types) | **IMPLEMENTED** | `CompactSize.decode` (strict, canonical only); two-word U64 |
| "`nLeaves` … `VarInt` number of leaves which follow" (§Data Types) | **IMPLEMENTED** | same decode; `nLeaves == 0` legal (single-tx block) |
| "`leaf` … Each leaf of the path is a 32 byte hash" (§Data Types) | **IMPLEMENTED** | `Cursor.read_exact(32, 32, c)` per leaf |
| "followed by nLeaves being the number of leaves to follow, followed by 32 byte leaves" (§Specification) | **IMPLEMENTED** | parse order exactly index → nLeaves → leaves; exact consumption; `Trailing{}` on remainder; `Truncated{}` on short input |
| "index 136 (0x88) … the example" (§Bytewise Breakdown) | **IMPLEMENTED** | the published 130-byte example parses; round-trips byte-identically (law `bsv_plan_cat_legacy_merkle_binary_path_roundtrip_fixture`) |
| "const leaf = reader.read(32).reverse().toString('hex')" (§Implementation) | **ADAPTER / A1** | the byte-reverse is a display convention; the wire path never reverses |
| "uintVarInt … no oddities in it for future extensions" (§Motivation) | **IMPLEMENTED (by construction)** | no version/flags/extensions exist in this format; nothing is re-interpreted |
| — (no version marker exists) | **AMBIGUITY A4** | see A4; unsupported-form rejection is covered by non-minimal/trailing/truncation/cross-format lanes |

### 2.3 BRC-61 — Compound Merkle Path (CMP) Format (transactions/0061.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "height … The height of the tree up to a max 64 … 1 byte" (§Data Types) | **IMPLEMENTED** | byte 0 is read; `> 64` → `UnsupportedHeight{}`; the published example's height 2 parses |
| "nLeaves … `VarInt` number of leaves at this height" (§Data Types) | **IMPLEMENTED** | strict canonical CompactSize per level; `VarInt` decode identical to MPB |
| "offset … `VarInt` offset from left hand side within tree" (§Data Types) | **IMPLEMENTED** | `CompoundLeaf.offset: U64.U64`, canonical CompactSize |
| "leaf … Each leaf is a 32 byte hash" (§Data Types) | **IMPLEMENTED** | `Cursor.read_exact(32, 32, c)` |
| Formatting Syntax 1: "`offset` and `leaf` are repeated for `nLeaves` at each height" | **IMPLEMENTED** | per-level leaf loop, fuel-bounded by remaining bytes |
| Formatting Syntax 2: height starts at max and decrements; "Once `height === -1` we stop parsing" | **IMPLEMENTED** | the parser derives exactly `height+1` levels from the height byte; `Trailing{}` if one remains after the last level |
| Formatting Syntax 3: "`nLeaves` is repeated for each height, followed by the corresponding `offset` and `leaf`" | **IMPLEMENTED** | levels parse exactly in §Bytewise Breakdown order (maximum height first) |
| "height does not need to be repeated" (§Formatting Syntax 2 note) | **IMPLEMENTED** | no per-level height field is parsed or emitted |
| "We must include the txid and offset within a block at height 0" (§Important Note) | **IMPLEMENTED** | conversion requires the height-0 leaf at the caller's index (`MissingIndex{}`) and its bytes must equal the caller's txid (`TxidMismatch{}`) |
| "By convention we reverse the bytes of a txid hex string so these sequences will be seen in their inverse endian form below" (§Bytewise Breakdown) | **IMPLEMENTED (opaque carrier) / ADAPTER (display)** | wire bytes are carried opaquely and never reversed in this module |
| The published 235-byte example (§Hex / §Bytewise Breakdown) | **IMPLEMENTED** | parses to exactly `CompoundPath{max_height = 2, levels = [[{1, cd73…}], [{0, 3470…}, {1, c58e…}], [{0, 8c00…}, {1, da25…}, {2, b4c8…}, {3, e5b3…}]]}`; re-encode reproduces the example byte-identically (law `bsv_plan_cat_legacy_merkle_compound_path_roundtrip_fixture`); the root node sits at offset 1, as published |
| "Reading index 3 from the Compound Merkle Path" (§Derivation example) | **IMPLEMENTED** | `extract_siblings` implements `index >> h ^ 1` exactly; the **published** derivation answer ([3b6ea708…, 1e81e396…, efac0f07…] printed top-first) is the asc-reverse of ours; pinned by fixture `lm-compound-extract-json-ok` (ascending order) and law `bsv_plan_cat_legacy_merkle_compound_extract_json_fixture` |
| "We do not have a hash for this index at height" (§Derivation, error branch) | **IMPLEMENTED** | `MissingSibling{}` when no leaf carries the sibling offset at some height |
| "If you attempt to run the algo above for any other indices, an error would be thrown" (§Derivation) | **IMPLEMENTED** | for any index whose path is not fully present, `MissingSibling{}` (e.g. index 5) / `MissingIndex{}` (index absent at height 0, e.g. index 7) |
| §JSON Encoding of a Compound Merkle Path (array position == height ascending; `{[hash]: offset}` objects) | **GAP G2 / AMBIGUITY A6** | JSON encoding is not modeled (opposite level order from the binary wire order); the typed record pins the binary order |
| §Implementation (reader loop; `compoundPath[height][hash] = offset`) | **IMPLEMENTED (semantics match)** | offsets are per-level node positions; the parser preserves them verbatim |
| §Merkle Proof (deriveRootFromPath + `lookupHeaderByRoot`) | **DEPENDENCY** | root folding is the checked reducer (`bump_validate.bend`); chain tracking is host work |
| — (no version marker exists) | **AMBIGUITY A4** | unsupported-form rejection = height > 64, non-minimal/truncated/trailing bytes, cross-format lanes |

### 2.4 Cross-cutting requirements

| Clause | Status | Where / note |
|---|---|---|
| The three formats are independent and unmergable | **IMPLEMENTED** | separate types/validators/converters; cross-feeding rejected by fixture |
| Exact input consumption (no trailing garbage) | **IMPLEMENTED** | `Trailing{}` in MPB/CMP parsers; `Cursor.remaining == 0` required |
| Canonical (minimal) CompactSize only | **IMPLEMENTED** | `NonMinimal{}` (MPB roundtrip with 0xfd 0x88 0x00 pinned) |
| Truncation is an error, never silent | **IMPLEMENTED** | `Truncated{}`; lanes pinned for MPB and CMP |
| Conversion to the checked compound-path model (`BumpWire.Bump`) | **IMPLEMENTED** | `legacy_to_bump` / `binary_to_bump` / `compound_to_bump`; level 0 = txid leaf + sibling; sibling offset `(index >> h) ^ 1`; `block_height` caller-supplied (**A7**) |
| Paths longer than any real tree height are rejected | **IMPLEMENTED** | 65-sibling cap (`PathTooLong{}`); 2^64-leaf trees fit under the height convention |
| Root computation / SPV inclusion verification | **DEPENDENCY** | `pkgs/merkle/bump_validate.bend`; no root is computed in this module; no chain is consulted |
| Network fetch of path bytes | **ADAPTER** | `network_port_availability() -> Unavailable{}` |
| Store/lookup of paths | **ADAPTER** | storage is a host duty; this module is pure validation/codec |
| Signed-byte parsing never proves authentication | **IMPLEMENTED (by construction)** | no authentication check exists here; the ports report `Unavailable{}` |

## 3. Laws, proofs, fixtures

Laws in `LAWS.bend` (block `bsv-plan-cat-legacy-merkle`), proofs in
`PROOF.bend` (`{==}` against Base):

| Law | What it pins |
|---|---|
| `bsv_plan_cat_legacy_merkle_binary_path_roundtrip_fixture` | MPB codec round-trip: parse→re-encode is the identity on the published 130-byte example |
| `bsv_plan_cat_legacy_merkle_compound_path_roundtrip_fixture` | CMP codec round-trip: parse→re-encode is the identity on the published 235-byte example |
| `bsv_plan_cat_legacy_merkle_compound_extract_json_fixture` | the published JSON derivation answer for index 3, ascending order |
| `bsv_plan_cat_legacy_merkle_legacy_to_json_fixture` | deterministic JSON emission of the BRC-58 object |
| `bsv_plan_cat_legacy_merkle_legacy_to_bump_fixture` | §Use algorithm end-to-end: exact leaf offsets at levels 0..3 and the txid leaf |
| `bsv_plan_cat_legacy_merkle_binary_truncated_fixture` | truncated MPB rejected |
| `bsv_plan_cat_legacy_merkle_compound_truncated_fixture` | truncated CMP rejected |
| `bsv_plan_cat_legacy_merkle_compound_height_too_big_fixture` | height byte > 64 rejected |
| `bsv_plan_cat_legacy_merkle_compound_missing_sibling_fixture` | sibling absent at some height → `MissingSibling{}` |
| `bsv_plan_cat_legacy_merkle_compound_txid_mismatch_fixture` | height-0 leaf ≠ caller txid → `TxidMismatch{}` |
| `bsv_plan_cat_legacy_merkle_legacy_to_bump_empty_fixture` | zero-length path → `EmptyPath{}` |

**29/29 fixtures PASS** under the **interpreter** backend
(`--backend interpreter`, exit 0; `cache_hit=false`; `run_seconds≈9.3`;
`peak_rss_kb≈659 MB`). Under the **native** backend the fixtures also pass
honestly: `backend=native`, `cache_hit=false`, `compiler_seconds≈27.2`,
`run_seconds≈0.56`, `peak_rss_kb≈10,120`, `native_threads=1`, `exit_code=0`,
29/29 PASS (clang at `/usr/bin/clang`; toolchain `bend 2.0.40`). **Both
backends are recorded; the interpreter result is not relabeled native, and
the native result is taken at face value.** (Contrast with bead
`bsv-plan-cat-outpoint-metadata`, where native emission deterministically
overflows the machine stack on this host; this runner's native emission
succeeded — the native stack limit appears content-dependent, e.g. literal
size. Recorded as an observation, not evaluated here.)

| Proofs | `PROOF.bend`, block `bsv-plan-cat-legacy-merkle` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/legacy-merkle/contract_fixtures.jsonl` | runner `conformance/legacy_merkle_contract_runner.bend` |
| Generator | `conformance/fixtures/legacy-merkle/generate_contract_fixtures.py` | deterministic; provenance per lane |

Verification receipts:
- `bend pkgs/protocols/legacy_merkle.bend --check-only` → **ALL PROOFS CHECK** (exit 0, <1 s).
- Targeted law-group probes `bend .scratch/proof_groups/group_59_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0, ≈3 s) and
  `bend .scratch/proof_groups/group_60_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0, ≈1 s), 61 groups emitted total (12 new law names accounted for).
- Direct runner batch: **RESULT ok** (29/29).
- No existing law weakened or deleted; `LAWS.bend`/`PROOF.bend` only appended to (CRLF preserved).

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | Root computation / SPV inclusion verification for any of the three formats | `pkgs/merkle/bump_validate.bend` owns the checked reducer; nothing here computes hashes, by design |
| G2 | BRC-61 §JSON Encoding (ascending-height array of `{[hash]: offset}` objects) | JSON framing is host scope; the binary wire order is pinned instead; the derivation answer is pinned in ascending (BUMP-native) order |
| G3 | BRC-58 "Merkle Proof" JSON envelope (txid + block header + hash/work/height) | a presentation/evidence form with a full block-header validation surface; belongs to the SPV boundary |
| G4 | Canonical JSON emission for BRC-61 (the mirror of the binary format) | the §JSON encoding is a different serialization with the levels ascending; pinning it would require a second codec; nothing pins it instead |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | Hashes are carried and compared as wire bytes end-to-end; the only reversal happens at JSON emission (display convention, inherited from sibling modules). No law or fixture depends on display order | module header; `hex_reversed`; this row |
| A2 | BRC-58's `index` is a JSON Number with no MAX (§Specification note); it is carried as two-word `U64.U64` (≤ 2^64-1). Host JS numbers lose exactness above 2^53 — a host-boundary note, not a module property | `LegacyPath.index`; §2.1; this row |
| A3 | A zero-length path / `nLeaves == 0` is a **legal record** in all three formats (the single-transaction block case); conversion to the checked model rejects it (`EmptyPath{}`). No BRC text forbids the empty record; none permits it either — recorded as a decision | `legacy_path` / `parse_binary_path` / `parse_compound_path`; fixtures `lm-legacy-empty-path-ok`, `lm-binary-path-empty-ok`, `lm-binary-to-bump-empty` |
| A4 | No format carries a version marker, so there is no "unsupported version" to detect structurally. Unsupported-form rejection exists as: height byte > 64 (CMP), non-minimal CompactSize, truncated input, trailing bytes, or cross-format input. Nothing here ever treats a foreign blob as valid | §2.4; fixtures |
| A5 | The published examples' internal hashes are **not** a self-consistent Bitcoin merkle tree of their published txids (verified externally: pair-hashes do not reproduce any level). The module therefore never claims a root for any fixture; the anchors are (a) byte-identical round-trip of the published bytes and (b) the published derivation answer. The JSON and binary examples are different datasets | §2.3; this row |
| A6 | The spec's derivation walk collects siblings top-first (its array is maximum-first); this module returns the sibling list in height-ascending order, which is the BUMP level order the conversion consumes. The published answer is pinned in our order | `extract_siblings`; law `bsv_plan_cat_legacy_merkle_compound_extract_json_fixture`; §2.3 |
| A7 | `block_height` is caller-supplied for every conversion: **none** of the three formats carries one (BRC-58/BRC-71/CMP are all headerless). Callers that know the height pass it; the checked reducer ignores it regardless | `legacy_to_bump` / `binary_to_bump` / `compound_to_bump` signatures; §2.2 |
| A8 | A present-but-empty level (`nLeaves == 0` at some height) parses: the text repeats `nLeaves` per level without forbidding 0. Sibling derivation at that height would yield `MissingSibling{}`. Pinned by fixture `lm-compound-empty-level-ok` | `parse_compound_path`; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| BRC-58 example | index 657813; path = the four §Merkle Proof-example hashes (leaf wire bytes = byte-reverse of the printed hex; the stored order equals the MPB example leaves) |
| BRC-71 example | index 136 (0x88); nLeaves 4; 130 bytes, SHA-256 `0c5402330ff2fced945cd3475f3a4c8c392f8fb29984637ec7da35a2c39144e0` (recorded here; the fixture re-derives lengths from the pinned constants) |
| BRC-61 example | height 2; 235 bytes; levels max-first; root node at offset 1 (as published), SHA-256 `8ae8ceca185243638e414e388e17bd7041fcffca01ebc3e2d34c22fb37ddcb4e` (recorded here likewise) |
| JSON example record | the §JSON Encoding example pinned as a typed `CompoundPath` (levels max-first, hashes as printed) |
| JSON derivation answer | `[efac0f077fca2a10730400da62ebaebaba852bd5fc3fb7770e090a1919d9c8b4, 1e81e396da7f63e3989a8bc9bdbefddf95c75da1eb3936944b6a55cf82d87034, 3b6ea708d7b84a078179b53cf2cb2f0636162ffd60a96f81815564bbc6c073cd]` (§Derivation answer, ascending) |
| Rejections | MPB truncated (10 bytes), CMP truncated (20 bytes), CMP height byte 65, CMP trailing byte, MPB non-minimal varint (`0xfd 0x88 0x00`), MPB↔CMP cross-feeds |
| Zero hash | 32 × `0x00` (mismatch fixture only) |

## 7. Base decisions

| Decision | Effect |
|---|---|
| Separate types per format; never a shared "path" type | the formats cannot be confused; conversions are explicit and named per target format |
| Conversion targets `BumpWire.Bump`, not `bump.bend`'s `BumpPath` | `BumpWire.Bump` is the value the checked reducer (`bump_validate.bend`) consumes; one less translation layer |
| Levels stored in WIRE order (maximum height first) for CMP, ascending BUMP layer order for siblings | matches each format's own serialization; conversions do the reordering in memory |
| `block_height` is a caller parameter, never invented | every format is headerless; a silent default would be a fabricated height |
| Exact-consumption everywhere | no partial parses; no silent trailing acceptance |
| Strict canonical CompactSize (no minimal-encoding slack) | `NonMinimal{}` is data, not a warning |


## Verified checks & byte-domain hardening (`bsv-plan-protocol-p2p-wire`)

- Hardened `is_32` with `Validated.exactly_32 && Validated.bytes_ok` so every raw BRC-58, BRC-61, and BRC-71 hash/txid input fails closed on non-byte words (`>= 256`).
- Added real checked double-SHA256 Merkle root computation and 80-byte block header + PoW verification reusing `Hash.hash256`, `Spv.parse_header`, `Spv.header_id`, and `Spv.check_header_pow`:
  - `compute_legacy_merkle_root`: folds `(index, txid, path)` level-by-level with Bitcoin odd/even ordering and BRC-58 `*` (`Nil{}`) duplicate-sibling handling.
  - `verify_brc58_path_against_header`, `verify_brc71_binary_against_header`, `verify_brc61_compound_against_header`: parse/validate each legacy format, compute the Merkle root, verify against `header.merkle_root` and optional PoW, and return the verified 32-byte block hash.
- Compiled verification suite: `conformance/fixtures/legacy-merkle/verified_legacy_merkle.mjs` (13 cases including Bitcoin mainnet genesis PoW, 4 altered controls) registered in `conformance/check_receipts_and_positions.mjs`.
- Quantified law added: `bsv_plan_cat_legacy_merkle_is_32_rejects_nonbyte`.
- Genuine host/network port unchanged (`Unavailable{}`): `network_port_availability` (fetching headers/blocks from peers or chain trackers).
