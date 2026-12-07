# Baskets — requirements ledger

Bead: `bsv-plan-cat-baskets` (Batch VI, worker lane).
Contract module: `pkgs/protocols/baskets.bend`.
Fixture suite: `conformance/fixtures/baskets/contract_fixtures.jsonl`
(runner: `conformance/baskets_contract_runner.bend`; generator:
`conformance/fixtures/baskets/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
BRC-66 removal/deletion records and BRC-112 listing/balance results and
query grammar. **Contract coverage is not whole-BRC conformance.** Every
normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/baskets.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (storage,
  permissions, wallet entitlement, module aggregation, JSON/BEEF framing).
- **GAP** — a normative requirement not implemented and not modeled behind
  a port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated removal/deletion record is **never** an performed removal; a
balance is **never** visible until the host reads storage under policy. Every
port here returns `Unavailable{}` or `Fail{MissingDependency{}}`.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-66 | Output Basket Removal Request | `txid` exactly 32 bytes; `vout` travels as `U32`; `basket` BRC-46-normalized (trim + lowercase) 1..300 UTF-8 bytes, no `p ` prefix, **never** a normalized `balance `-prefixed name | permission checks (**ADAPTER**); actual removal (**ADAPTER**); txid's byte order vs chain convention (host boundary) |
| 2 | BRC-66 | Output Basket Removal Response | success shape `BasketRemovalResult{removed: Bool}` (BRC-66 text pins no body) | JSON framing (**ADAPTER**); error code/description values (**ADAPTER**) |
| 3 | BRC-66 | Certificate Deletion Request | `certifier` 33-byte compressed SEC (02/03 prefix); `serialNumber` exactly 32 bytes; `certificateType` exactly 32 bytes. Selector is SEPARATE from #1 | certifier on-curve / certificate content / disuse (**DEPENDENCY**: certificates contract); permission checks (**ADAPTER**) |
| 4 | BRC-66 | Certificate Deletion Response | success shape `CertificateDeletionResult{deleted: Bool}` — DISTINCT type from #2 | JSON framing (**ADAPTER**); the `ERR_CERTIFICATE_NOT_FOUND` envelope (**ADAPTER**) |
| 5 | BRC-46 | Basket naming (reused) | `Amounts.normalize_brc46_name` (leading/trailing whitespace consumed; internal spacing kept; ASCII A-Z lowered) and `Amounts.valid_brc46_name` (1..300 UTF-8 bytes; `p ` prefix rejected) | no additional normalization was invented (bead constraint); BRC-100 namespace rules beyond `p ` are the wallet layer's concern |
| 6 | BRC-112 | Query grammar | one dispatcher classifies the raw string: `balance <target>` (lowercase prefix + single space) → `OrdinaryBalance`; `balance p …` → reject `BalancePrefixForbidden{}`; `p <module> balance <basket>` (exactly four tokens) → `ModuleBalance`; otherwise → `OrdinaryListing` (normalized) | the host's dispatch routing for its listOutputs plumbing (**ADAPTER**); permission semantics of the target basket (**ADAPTER**) |
| 7 | BRC-112 | Ordinary listing result | `ListOutputsResult{total_outputs: U64, outputs}`; each output a 32-byte `txid`, `vout`, `satoshis` U64; empty listing legal | optional members (lockingScript, customInstructions, tags, labels, BEEF attachment) (**GAP G2**); limit/offset pagination semantics (**GAP G3**); permission filtering (**ADAPTER**) |
| 8 | BRC-112 | Ordinary balance result | `BalanceResult{total_satoshis: U64}`: no outputs, no BEEF by construction; empty basket → `U64{0,0}` | aggregation itself (**DEPENDENCY**: host storage + `Amounts.sum_wide`); sums above 2^64-1 → `BalanceOverflow{}` (**this module**, never wrapped) |
| 9 | BRC-112 | Module balance profile | `ModuleProfile::{SupportedModule, UnsupportedModule}` supplied by the host; `module_profile_supported` returns the module name or explicit `UnsupportedModuleProfile{}` | module units/eligibility/permission semantics (**ADAPTER**, module-defined); the module's actual aggregation (**ADAPTER**) |
| 10 | BRC-112 | VarInt wire contract | `total_varint` uses the in-tree checked `CompactSize.encode`; `U64 max` encodes as `ff` + 8 LE bytes; values ≥ 2^64 unrepresentable (`sum_balance` overflows first) | JS-number exactness > 2^53 (**ADAPTER** note, ledger only); canonical decode (host's decode boundary) |

## 2. Clause ledger

### 2.1 BRC-46 — Wallet Transaction Output Tracking (wallet/0046.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "basket identifiers are normalized by trimming whitespace and lowercasing" | **IMPLEMENTED** | `Amounts.normalize_brc46_name` (reused, not re-implemented); removal request normalizes the stored name |
| "must be between 1 and 300 UTF-8 bytes" | **IMPLEMENTED** | `Amounts.valid_brc46_name` (bytes, not codepoints) |
| "Basket names beginning with `p ` are reserved" | **IMPLEMENTED** | `valid_brc46_name` rejects the `p ` prefix; fixture `bk-removal-p-prefixed` |
| "new implementations MUST use BRC-100 createAction… `relinquishOutput({basket, output})` semantics" | **ADAPTER** | the relinquish path is the BRC-100/BRC-66 stack; this module checks the record only |
| Listing response body (`outpoint`, `satoshis`, …) | **IMPLEMENTED (minimal)** | `BasketOutput{txid, vout, satoshis}`; extras are G2 |
| "Spending an output stored in a basket removes it" | **ADAPTER** | storage semantics; not a record check |

### 2.2 BRC-66 — Output Basket Removal and Certificate Deletion (wallet/0066.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| Removal request: `txid`, `vout`, `basket` (Specification) | **IMPLEMENTED** | `removal_request`; identity selector A; law `bsv_plan_cat_baskets_removal_request_fixture` |
| Removal: "The wallet will validate the request and remove the requested output from the specified basket if it exists" | **ADAPTER** | removal is the wallet's operation; unavailability is reported by the port |
| Removal response: success message; error on denial/not-found | **IMPLEMENTED (shape)** | `BasketRemovalResult{removed: Bool}`; error codes/descriptions are host JSON (**ADAPTER**) |
| Deletion request: `certifier`, `serialNumber`, `certificateType` (Specification) | **IMPLEMENTED** | `deletion_request`; identity selector B; law `bsv_plan_cat_baskets_deletion_request_fixture`; 33-byte SEC (02/03), exactly-32 serial/type |
| Deletion response: success message; error on denial/not-found | **IMPLEMENTED (shape)** | `CertificateDeletionResult{deleted: Bool}` (distinct type); error codes/descriptions host JSON (**ADAPTER**) |
| "output could not be found → error" / "certificate could not be found → error" | **ADAPTER** | existence is a storage fact; not decidable here |
| Legacy BRC-56 framing and BRC-56 extension messages | **GAP G1** | BRC-66 Status Note: BRC-1/BRC-56 framing is historical |
| Certificate type/serial byte encoding: exactly 32 raw bytes (JSON Base64 is a host concern) | **IMPLEMENTED (bytes)** | the Base64 text form is the host's; binary is what is signed (BRC-52) |

### 2.3 BRC-112 — Balance Baskets (wallet/0112.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`balance ` prefix … lowercase 'balance' followed by a single space" (§Balance Basket Prefix) | **IMPLEMENTED** | `starts_balance` (raw prefix, case-sensitive lowercase, single 0x20); law `bsv_plan_cat_baskets_query_balance_fixture` |
| "The remainder of the basket string is treated as the target basket name" | **IMPLEMENTED** | remainder validated against the BRC-46 rules (trim + lowercase + 1..300 + no `p ` + no `balance ` prefix) |
| "The wallet must return no outputs in the results array" | **IMPLEMENTED (by construction)** | `BalanceResult` carries no outputs/BEEF fields |
| "must re-purpose `totalOutputs` to contain the sum (in satoshis) … that match any provided tag filters" | **PARTIAL / ADAPTER** | the sum is computed over *supplied* candidates (`sum_balance` reuses `Amounts.sum_wide`); tag filtering, storage reads and aggregation eligibility are the host's (**ADAPTER**) |
| "No regard is given to the `limit` or `offset` parameters" | **IMPLEMENTED (absence)** | no limit/offset fields exist on the balance path |
| "`balance p <module> <basket>` is never allowed and must be rejected" | **IMPLEMENTED** | `balance_target` rejects a normalized remainder beginning with `p `; fixture `bk-query-balance-forbidden-p`; law `bsv_plan_cat_baskets_query_forbidden_p_fixture` |
| "`p <module> balance <basket>` may be implemented at the module's discretion" | **IMPLEMENTED (grammar + explicit support gate)** | exactly four tokens; `ModuleProfile::{Supported, Unsupported}`; fixture pair `bk-query-module-balance-unsupported` / `-supported-ok`; law `bsv_plan_cat_baskets_query_module_balance_fixture` |
| "Every supported `p <module> balance <basket>` query MUST use this profile … `outputs: []`, no `BEEF`, the nonnegative aggregate in `totalOutputs` as a **number**" | **IMPLEMENTED** | `BalanceResult` + `TotalOutputs: U64` + `total_varint` (binary VarInt); JSON-number boundary documented (A5) |
| "The number MUST be a finite nonnegative integer. … exact through 2^53 and may be rounded above" | **ADAPTER (documented)** | JS conversion semantics are the host's; this module stores U64, never a double |
| "In the BRC-100 binary response, this field is the numeric VarInt … A numeric value of 2^64 or more does not fit the VarInt and MUST be answered with an error, including a smaller exact aggregate that rounds to 2^64 before serialization" | **IMPLEMENTED** | sums are two-word checked U64; >U64-max → `BalanceOverflow{}`; only encodable values reach `total_varint`; fixtures `bk-balance-overflow`, `bk-balance-supported-limit-ok`, `bk-balance-varint-max` |
| "Canonical CompactSize decoding is required; a valid uint64 frame may round when converted to a JavaScript Number" | **ADAPTER** | decode is the host's; encode is tested here (`total_varint`, `balance-varint-252/253/max` laws) |
| "Unsupported module profiles, incapable adapters or exceeded implementation resource limits MUST produce explicit errors, never wrapped, saturated or partial balances" | **IMPLEMENTED** | `UnsupportedModuleProfile{}` (profile gate) and `BalanceOverflow{}` (checked sum); ports report `Unavailable{}` for module aggregation |
| "Limits on individual outputs remain the module's concern" | **GAP G4** | module profile contents are module-defined |
| "Implementations MUST document any resource limits; these do not make larger holdings invalid" | **ADAPTER** | this module imposes no resource ceiling beyond checked U64 arithmetic; hosts document theirs |
| "Ordinary output counts, including P-basket inventories, and all non-P basket responses retain their existing API types and wire formats" | **IMPLEMENTED (shape)** | `ListOutputsResult` retains the listing body; P-basket inventories follow the same listing shape |
| "The `balance ` prefix must be lowercase and followed by a single space" | **IMPLEMENTED** | only lowercase tag + one 0x20 dispatches; `Balance ` / `balance\t` are ordinary names (see A2) |
| "The target basket name … must conform to the basket naming rules … If the target basket does not exist or is not accessible, the wallet must return the appropriate error" | **PARTIAL / ADAPTER** | target name validity is checked; existence/accessibility is storage (**ADAPTER**) |

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/baskets.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-baskets` | closed-vector laws; U64 aggregates, VarInt codec |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-baskets` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/baskets/contract_fixtures.jsonl` | runner `conformance/baskets_contract_runner.bend` |
| Generator | `conformance/fixtures/baskets/generate_contract_fixtures.py` | deterministic; provenance per lane |

Receipts: 36/36 fixtures PASS under **both** backends — interpreter
(`--backend interpreter`, exit 0) and native (`--backend native`, exit 0,
compile cache-hit, run_seconds ≈ 0.47 s, peak_rss ≈ 10 MiB). Module check
`bend pkgs/protocols/baskets.bend --check-only` → ALL PROOFS CHECK. Bounded
isolated law probe (`.scratch/bk_laws_proof.bend`, laws-only minimization) →
ALL PROOFS CHECK in <1 s. No existing law weakened or deleted.

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | BRC-66 legacy BRC-56 framing and migration | BRC-66 Status Note marks it historical; relinquish semantics are BRC-100's; nothing to model here |
| G2 | Listing response extras (lockingScript, spendable, customInstructions, tags, labels, BEEF attachments, `include` modes) | the ordinary-listing result records the load-bearing fields only; the rest are additive host/adapter concerns |
| G3 | `limit`/`offset` semantics for ordinary listings (default 10; max 10 000; negative-offset-from-end) | pagination behavior is a storage concern; JSON wire numbers are host-encoded |
| G4 | Module profile contents (units, eligible records, permission and filter rules, P-basket inventory encoding) | module-defined by BRC-112; only the support gate and the numeric wire are contractable here |
| G5 | Certificate deletion's semantic checks (on-curve certifier, certificate existence, revocation state) | the deletion selector is shape-checked; existence/validity are storage + certificates-contract duties |
| G6 | `tagQueryMode` filtering on balance queries | tag matching is a storage/query concern (ADAPTER) |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | Tracked-basket identifiers beginning with normalized lowercase `balance ` are rejected in **both** families (BRC-66 records and ordinary listings). BRC-112 reserves the prefix on the query side; a `balance savings` tracked basket would be indistinguishable from the balance query for `savings` | module header; `tracked_name`; fixtures `bk-removal-balance-prefixed(-casefold)`; this row |
| A2 | The prefix match is raw and case-sensitive: only `balance ` (lowercase + one 0x20) dispatches to a balance query. `Balance `/`balance\t` are ordinary listing inputs and are rejected by the tracked-side rule after normalization | `starts_balance`; §2.3 row 13; this row |
| A3 | A remainder beginning with `p ` on a balance query is `BalancePrefixForbidden{}` (the BRC-112 "never allowed" case), **not** `BadBasketName{}`; other invalid remainders are `BadBasketName{}` | `balance_target`; §2.3 rows 8/11; this row |
| A4 | `p <module> balance <basket>` requires exactly four single-space-separated nonempty tokens and a target not beginning with `balance ` (which is reserved). Multiple spaces, a missing basket or an empty module/target are `BadModuleQuery{}`; nothing is re-lexed | `module_query`; §2.3 row 9; this row |
| A5 | JSON boundary for the totals: exact through 2^53, May-round above; this module stores U64 and never a double. The binary boundary is canonical CompactSize via the in-tree `CompactSize.encode`; values ≥ 2^64 cannot be constructed as sums here | `total_varint`; §2.3 rows 14/15; this row |
| A6 | `"balance  savings"` (double space) is accepted; the remainder ` savings` trims to `savings` under the BRC-46 rule. The BRC-112 text says the prefix is `balance ` + a single space — the extra space belongs to the remainder and is consumed by normalization, not by the prefix check | `starts_balance` + `drop_balance`; fixture `bk-query-balance-double-space-ok`; this row |
| A7 | Certificate deletion serial/type are exactly 32 **raw** bytes; the JSON/Base64 text forms are the host's. `vout` travels as `U32`; the JSON number bound (≤ 2^32-1) is enforced by construction, wider bounds are host-side | `deletion_request`; `removal_request`; this row |
| A8 | `p <module> …` with a tracked-side target beginning with `balance ` (`p foo balance balance bar`) is rejected as a malformed module query (the module target would be untrackable) | `module_query`; fixture `bk-query-module-balance-balance-target`; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| Removal txid | `01` × 32 (synthetic pinned constant; shape only) |
| Certificate deletion certifier | `0248c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1`-style 02/03-prefixed 33-byte SEC shape (synthetic, shape only) |
| serialNumber / certificateType | 32 raw bytes each (shape-only constants) |
| U64 max | `U64{lo: 4294967295, hi: 4294967295}` = 2^64−1 (BRC-112 supported ceiling) |
| VarInt encodings | `fc` (252), `fd fd 00` (253), `ff` ‖ 8×`ff` (2^64−1) — re-derived in `generate_contract_fixtures.py` and in the runner inline |

Backend: fixtures executed under **both** the interpreter (`--backend
interpreter`) and the native backend (`--backend native`, clang present,
run_seconds ≈ 0.47, exit 0). Reports: `.scratch/baskets-report.json`,
`.scratch/baskets-native.json`, `.scratch/baskets-native2.json` (scratch,
gitignored).

## 7. Base decisions

| Decision | Effect |
|---|---|
| Reuse `Amounts` (BRC-46 normalized names + `sum_wide` checked U64) and the in-tree `CompactSize` codec | No duplicated normalization or arithmetic; the wider U64/VarInt wire stays consistent with the rest of the tree |
| `BalanceResult` carries no outputs field at all | "balance result ⇒ outputs []" is a type invariant, not a runtime check |
| Distinct result types for the two BRC-66 families | The identity selectors and success shapes can never be confused |
| BRC-112 module profile is supplied typed data with an explicit Unsupported outcome | No fabricated module semantics; explicit errors, never partial balances |
| VarInt encode tested here; canonical decode left to the host | The boundary this module can check is pinned; the rest is recorded |

## Wallet input evidence

BRC-66 removal and deletion requests and BRC-112 listing results check the octet domain of fixed-width identifiers. Deletion also checks the compressed SEC prefix and byte shape of the certifier. The local `byte_boundaries.mjs` vectors inject 256 without changing field widths. Basket writes, certificate deletion and module aggregation use typed `BasketsPort` boundaries.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.
