# Native assets — requirements ledger

Bead: `bsv-plan-cat-native-assets` (Batch VII, worker lane).
Contract module: `pkgs/protocols/native_assets.bend`.
Fixture suite: `conformance/fixtures/native-assets/contract_fixtures.jsonl`
(runner: `conformance/native_assets_contract_runner.bend`; generator:
`conformance/fixtures/native-assets/generate_contract_fixtures.py`).
Laws: `LAWS.bend`, block `bsv-plan-cat-native-assets`; proofs `PROOF.bend`
(`Laws.bsv_plan_cat_native_assets_*_fixture`).

**Coverage statement.** This ledger records the exact named boundary for
BNT/IPT compact output forms (BRC-255), BRC-253 countersign clauses, the
BRC-251 wallet-duties / IPT distinction, the asset-id derivation and the
BRC-252 step-proof fields. **Contract coverage is not whole-BRC conformance.**
Every normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/native_assets.bend` and/or
  cited fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named module/bead owns the backing. Nothing is closed by
  this bead.
- **ADAPTER** — an external operation performed by a host (chain reads,
  script interpretation, storage, wallet policy, UI).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated record is **never** a performed action and **never** a proven
claim: an `AssetOutput` binds only its prefix shape, an `AssetId` binds only
its derivation, a `StepClaim` binds only its byte shape, a `StepProof` binds
an envelope, a `ProofPackage` binds a framing. No validator in this module
can return "verified", "admitted" or "spent legally". The SP1/Groth16 proof
system (BRC-252), all signature checks (holder, issuer, release), the deploy
signature (BRC-255 §Deploy), the issuer set ordering and the full walk with
conservation are **not** implemented here and are **not** modeled as
plausible approximations; they are DEPENDENCY/GAP/PORT boundaries, never
caller-supplied booleans.

## 0. Scope directives (from the bead)

Line in the sand, kept honestly throughout:

- **The marker alone decides the class.** `bnt` (62 6e 74) vs `ipt`
  (69 70 74) is read before anything else; the clause shape must match the
  class marker or the output rejects (`BadCountersign{}` for IPT-shaped BNT
  and vice versa). A BNT output cannot be IPT and vice versa.
- **Conservation is out of scope; the shape is not.** The prefix structure,
  the amount domain, the id form, the drops and the clause tail are all
  checked here. The walk's conservation sums, authority validity, deploy
  signature (§Deploy/§3) and the UTXO set are the transaction layer's cut.
- **No signature verification anywhere.** The holder's signature presence at
  spend time, the issuer's co-signature, the release-secret spend and the
  deploy's issuer signature are all host/script-engine duties.
- **No SP1 verification.** `ProofPackage` frames — `v` exactly 1, subject 32
  bytes, `txs` nonempty hex with `txs[0] == subject` hex, `deploys` hex
  (may be empty). The `proof` in `StepProof` is opaque bytes.
- **Amounts are token quantities,** never satoshis. The one-satoshi convention
  is recorded, never enforced.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-251/255 | Asset id | HASH160(deploy txid ‖ index byte); byte derivation (`asset_id_derive`) and hex rendering (`asset_id_hex`); the id on the wire is the raw 20 bytes | the outpoint's existence; reversal for display (the BRCs pin no reversal; emitted as-is) |
| 2 | BRC-255 | Marker | first push is a direct push of `bnt`/`ipt` (3 bytes) for deploys, or `bnt|ipt` + 20-byte id (23 bytes) for held/authority/capped | nothing is inferred from the marker beyond the class dispatch |
| 3 | BRC-255 | Amount slot | minimally encoded, non-negative, ≤ 8 bytes (or 9-byte explicit positive sign); domain `0..2^64-1`; zero = authority (OP_0); OP_1..OP_16 minimal | value conservation; `auth`/`max`/`size` policy crossing transactions |
| 4 | BRC-255 | Deploy shape | `<marker> <positive supply> <opaque payload push> OP_2DROP OP_DROP <clause>`; payload ≤ anything, opaque, verbatim | payload JSON semantics, `col`, `mode`, `auth`, `max`, `size` (BRC-207 profiles) |
| 5 | BRC-255 | Held / authority | held: id + amount > 0 + OP_2DROP + clause; authority: id + OP_0 + OP_2DROP + clause | authority lineage (§3), caps (§4) |
| 6 | BRC-255 | Capped | id + OP_0 + `<units>` + `<members>` + OP_2DROP ×2 + clause; members may be OP_0..OP_16 or minimal push | the cap policy arithmetic (issue vs cap check), collection walk |
| 7 | BRC-255 | Clause tail | every output carries a clause; and its shape depends on the class marker | the signature semantics; key ownership |
| 8 | BRC-253 | IPT one-key | `<holder> OP_CHECKSIGVERIFY OP_IF <issuer> OP_CHECKSIG ELSE <release> OP_ENDIF` | issuer's willingness; the release branch's shape is checked per below |
| 9 | BRC-253 | IPT shared set | `OP_m <m SEC keys> OP_n OP_CHECKMULTISIG`, 1≤m≤n≤5, 2m>n, keys unique, SEC-shaped | key ORDER vs deploy order (see Ambiguity A6) |
| 10 | BRC-253 | IPT release | (a) `OP_HASH160 <20 bytes> OP_EQUAL` (release secret); or (b) `OP_k <k SEC keys> OP_j OP_CHECKMULTISIG`, 1≤k≤j≤5, keys unique, SEC-shaped, **disjoint from the issuer keys** | which branch is "the" release for this asset (deploy payload decides — host data) |
| 11 | BRC-252 | Claim (`A4`) | `txid ‖ count u16 LE ‖ assets ascending by id`; flags: bit0 item, bit1 auth, bit2 max, bit3 size; unknown bits reject; max/size present iff flag bits set; u64 LE | the claim's semantic validity (asset rules) |
| 12 | BRC-252 | `bnt-step-1` | `u16 LE public-values length ‖ public values ‖ proof`; truncated constant-length rejected | SP1 Groth16 verification (PORT, never performed) |
| 13 | BRC-255 | Proof package | `v` == 1; subject 32 bytes; `txs` nonempty hex; `txs[0]` == subject hex; `deploys` hex (may be empty) | walk, Extended Format parse (BRC-30 = dependency), BEEF verification |

## 2. Clause ledger

### 2.1 BRC-251 — Bitcoin Native Tokens (wallet duties/definitions)

| Clause (source) | Status | Where / note |
|---|---|---|
| "A Bitcoin Native Token ... its amount is in the locking script, its validity follows from transaction bodies alone, only its holder moves it, and only Bitcoin settles it" | **CONTEXT** | the BNT definition used as the bifurcating fact for the whole BRC-255 format; never a law |
| §Wallet duties: a wallet MUST treat outputs with the asset id and another clause as not holdings | **CONTEXT** | "another clause" is exactly the ambiguity layer this module exists to defeat (`BadCountersign{}` / `BadHolderKey{}`); the wallet interpretation is the host's |
| The IPT class: issuer co-signs every transfer; IPT versus BNT distinguished by marker | **IMPLEMENTED** | `ASSET` class from marker (`class_of_bytes`); BNT clause validated as `<holder> OP_CHECKSIG`, IPT clause validated as the countersign shapes (§2 below) |

### 2.2 BRC-255 — BNT Compact Format

| Clause (source) | Status | Where / note |
|---|---|---|
| §Terms: marker `bnt` = `62 6e 74` (ipt `69 70 74`); the first push of a deploy is exactly 3 bytes; held/authority/capped push is exactly 23 | **IMPLEMENTED** | `asset_output_check.walk.*`; fixture `native-assets-output-bad-marker` / `native-assets-output-id-24-push`; law `bsv_plan_cat_native_assets_output_bad_marker_fixture` |
| §Terms: "A deploy, a held output and an authority output are ..." push-layout table; `OP_2DROP` required; `OP_DROP` after payload | **IMPLEMENTED** | `walk_deploy` (marker, supply, payload, OP_2DROP, OP_DROP, clause), `walk_marked` (held/authority via the OP_0-or-push split), `walk_capped` (OP_0, units, members, OP_2DROP ×2) — `Bad2Drop{}` / `DropMismatch{}`; fixtures `native-assets-output-held-bad-2drop`, `native-assets-output-capped-one-drop` |
| §Terms: "A deploy's `supply` is a positive script number" | **IMPLEMENTED** | `amount_slot_positive`; a zero supply deploy rejects |
| §Terms: "Amounts are minimally encoded script numbers"; "the amount is minimally encoded; a trailing 0x00 requires a set 0x80 in the preceding byte" (A1); "at most nine bytes with the last (byte 9, if any) exactly 0x00" (A2) | **IMPLEMENTED** | `script_num.*`; boundary law `bsv_plan_cat_native_assets_output_over_max_amount_fixture` |
| §Terms: "Every output of an asset carries at least 1 satoshi, and the satoshi has no meaning" | **CONTEXT** | convention, not a validity rule; not modeled |
| §2 Deploy: the deploy is an asset only if the issuer signed it; the asset id of each deploy output is its own outpoint | **DEPENDENCY** | signature check + outpoint out of scope |
| §2 Deploy JSON payload: `{ "v": 1, "kind": "token"|"item", "supply": ..., "mode": ..., "max": uint, "size": uint, "auth": bool, "col": ... }` | **ADAPTER** | payload is opaque in this module (`Deploy.payload: Maybe<&2, +List<U32>>`); JSON is the host's boundary |
| §4 Capped: `units issued` positive; `members issued` a script number of zero or more; both OP_, both totals state the issuance including the deploy's supply | **IMPLEMENTED (shape only)** | `walk_capped_*`; conserved totals policy is the §Validation rules' job (DEPENDENCY) |
| §6 Delivery (`A6`): the package — `v` exactly 1, `subject` 32 bytes txid, `txs[0] == subject` | **IMPLEMENTED** | `proof_package_check`; law `bsv_plan_cat_native_assets_proof_package_ok_fixture` |
| §6 Delivery: `txs` each hex of an Extended Format transaction | **IMPLEMENTED (framing only)** | `proof_package_check` hex + emptiness rules; Extended Format parse is DEPENDENCY (BRC-30) |
| §7 Walk: stop at deploy or at accepted step proof | **GAP** | walk is not implemented here; the SP1 verification is a PORT |
| §8 Security: issuer destroys asset by forgetting the key; a batch deploy is one signing pass per transaction | **CONTEXT** | security posture, recorded |

### 2.3 BRC-252 — Short Proofs (only framing sides)

| Clause (source) | Status | Where / note |
|---|---|---|
| §4 Step proof (`A4`): the claim — `txid`, `count u16 LE`, `assets ascending by id` | **IMPLEMENTED** | `step_claim_check` (single-byte-opcode fixture/laws prove exact records, plus a two-asset ascending case in the probe) |
| §4 flags: bits — item=0x01, auth=0x02, max=0x04, size=0x08 (and unknown bits rejected); max/size present iff flag bits set | **IMPLEMENTED** | `has_flag`, unknown-mask reject (`BadStepClaim{}`), fixtures `native-assets-claim-unknown-flag`; law `bsv_plan_cat_native_assets_claim_unknown_flag_fixture` |
| §4 flags max/size semantics (the cap interactions) | **DEPENDENCY** | the arithmetic cap rule is BRC-255's §4 space's job (DEPENDENCY); this module records values, verifies framing only |
| §4 max/size: u64 LE present iff flag bits set | **IMPLEMENTED** | `step_claim.*`; exact-u64 law `bsv_plan_cat_native_assets_claim_ok_fixture` |
| §4 "bnt-step-1": `u16 LE public-values length ‖ public values ‖ proof` | **IMPLEMENTED** | `step_envelope_check`; law `bsv_plan_cat_native_assets_envelope_ok_fixture` |
| §4 the step proof proves "a transaction follows the BRC-255 rules back to a deploy" | **DEPENDENCY/PORT** | the SP1/Groth16 verify is never performed here; never a caller boolean |
| §Security: "verifying a proof ... never the deploy's emission" | **CONTEXT** | out of scope |

### 2.4 BRC-253 — Issuer-Permissioned Tokens

| Clause (source) | Status | Where / note |
|---|---|---|
| §2: one issuer key: `<holder> OP_CHECKSIGVERIFY OP_IF <issuer> OP_CHECKSIG ELSE OP_HASH160 <20> OP_EQUAL OP_ENDIF` | **IMPLEMENTED** | `clause_ipt.one_key`; fixture `native-assets-ipt-one-key-ok`; law `bsv_plan_cat_native_assets_ipt_one_key_fixture` |
| §2: shared issuer set: `OP_m <keys> OP_n OP_CHECKMULTISIG`; 1≤m≤n≤5; **2m>n**; keys in deploy order; unique | **PARTIAL** | `clause_ipt.multisig`: shape, SEC shape, uniqueness, 2m>n and 1≤m≤n≤5 enforced | — key ORDER vs deploy order not enforced (see Ambiguity A6) |
| §2 key-set release: `OP_k <keys> OP_j OP_CHECKMULTISIG`; 1≤k≤j≤5; no release key an issuer key | **IMPLEMENTED** | `clause_ipt.release.keyset`: shape, SEC shape, uniqueness, 1≤k≤j≤5, disjoint-from-issuer-keys enforced |
| §3 Countersign fields: `sig` DER-encoded, `sighash` byte 0x41 / 0xC1 / 0xC3 | **GAP** | sighash presence at unlocking time is the script engine's concern; nothing in the clause byte layout distinguishes it; the release/spend path is out of scope |
| §3: a transfer is valid only when the issuer co-signed | **CONTEXT** | the acceptance rule is the wallet's; this module checks shape only |

### 2.5 Cross-cutting

| Clause (source) | Status | Where / note |
|---|---|---|
| NUMERIC CONTRACT (this bead) | **IMPLEMENTED** | amounts as checked two-word U64; 128-bit accumulators elsewhere; Nat never holds magnitudes |
| Effects via typed ports | **IMPLEMENTED** | `needed_backend_result()` → `MissingDependency{}` (unconditional sentinel law `bsv_plan_cat_native_assets_needed_backend_fixture` retired in `bsv-vrp6`; retained in `contract_fixtures.jsonl`) |

## 3. Pinned constants and decisions (provenance)

The pinned BEEF/BRCs pin **no byte-level test vectors for the BNT/IPT format
itself** (BRC-255 examples are illustrative, not verdict vectors). Every
pinned value below is either (a) a named constant from the BRC prose, or
(b) a boundary of a pinned rule:

- `bnt` = `62 6e 74`, `ipt` = `69 70 74` — the two class markers (BRC-255 §Terms, BRC-253 §2).
- Marker-push lengths — 3 (deploy) / 23 (held/authority/capped) — BRC-255 §Terms.
- `OP_2DROP` = `0x6d`, `OP_DROP` = `0x75`, `OP_CHECKSIGVERIFY` = `0xad`, `OP_IF` = `0x63`, `OP_ELSE` = `0x67`, `OP_ENDIF` = `0x68`, `OP_HASH160` = `0xa9`, `OP_EQUAL` = `0x87`, `OP_CHECKMULTISIG` = `0xae`, `OP_CHECKMULTISIG` = `0xae` — standard script opcodes used by the BRC-255/253 clause shapes.
- `2^64 - 1` — the amount domain bound (BRC-255 §Amounts); boundary encodes as 9 bytes with a trailing `0x00` sign byte — law `bsv_plan_cat_native_assets_output_over_max_amount_fixture`.
- Asset id = `HASH160(deploy txid ‖ index)` (BRC-251/255 Terms). The three pinned derivation pairs (recomputed live from `Hash.ripemd160(Hash.sha256(...))` and byte-pinned in the laws):
  - `asset_id_derive(0xaa×32, 0)` = `4de45add9f5f0b6887081cfcfe3aca6da9eb3365`
  - `asset_id_derive(0xaa×32, 5)` = `237babac460aada6d57b7d4e37fbc401d7f5b3fc`
  - `asset_id_derive(0x01×32, 0)` = `faad84a5405c8723c523167dd3c0d319baeba8b9` (second pin)
- Fresh spend output tag `bnt`-vs-`ipt` is decided from the first 3 bytes of
  the first push, nothing else.

## 4. Ambiguities

- **A1 — "Deploy order" for the shared issuer set.** BRC-253 §2 requires the
  shared-set keys in deploy order. The only source of "deploy order" is the
  deploy transaction (a dependency this module never sees). Uniqueness,
  2m>n, 1≤m≤n≤5 and SEC shape are enforced; order is recorded here, not
  enforced. Enforcing order without the deploy would be an invented rule.
- **A2 — Amount-zero as authority (OP_0).** The amount slot on an authority
  output is OP_0 (script number 0). A push of `[0x00]` is rejected as
  non-minimal (A4 of the amounts ledger applies verbatim).
- **A3 — Capped members count.** `members` may be OP_1..OP_16 as minimal
  script numbers, or a data push for larger counts. The member count is
  capped at 2^64-1 by the domain; supply policy and the `size` cap are the
  container's rules, not shape checks.
- **A4 — The `ipt` deploy with `col`.** A member deploy (BRC-255 §Collection)
  names its collection via `col`; the deploy spends the collection authority.
  The deploy payload is opaque to this module; membership is a walk rule
  (DEPENDENCY).
- **A5 — The `bnt-step-1` proof type.** The type names SP1/Groth16; this
  module frames the byte envelope and checks nothing inside it.
- **A6 — Key order enforcement.** See A1: not enforced; recorded, not
  resolved by silence. The release set's key order is likewise not enforced
  for the same reason.
- **A7 — `OP_1NEGATE` in the member/amount slots.** Invalid (negative);
  rejected consistently.
- **A8 — 128-bit sums for claim's u64 max.** Max and size fields are
  bounded u64s (≤ 9 bytes); nothing wider.
- **A9 — `count` 0.** A claim with zero assets is structurally legal
  (no rule violated) but is not a proof of anything; the SP1 check would
  decide. Kept permissive; recorded here.
- **A10 — Display form of the asset id.** No reversal is pinned by the
  BRCs; the raw 20 wire bytes render as 40 lowercase hex unchanged
  (`asset_id_hex`). Wallets that display reversed forms are exercising a
  local convention, not a BRC rule.

## 5. Gaps

- **G1** — SP1/Groth16 verification of `bnt-step-1` proofs (BRC-252 §4); the
  whole short-proof machinery (A3 of BRC-252).
- **G2** — The walk: ancestry, conservation, mint policy, deploy signature
  (BRC-255 §Deploy/§7), authority validity (§3), capped totals arithmetic
  (§4), collection acceptance (§5). Indexer/transaction-layer.
- **G3** — Signature verification of holder/issuer/release signatures at
  spend time (script engine).
- **G4** — Bitcoin script interpretation generally (BRC-159/validation of
  the `<rest of script>` the compact form precedes).
- **G5** — Extended Format parsing (BRC-30) for the proof package's `txs`
  contents; BEEF verification (BRC-62/96/233/158) for anything attempting
  to establish ordering or acceptance.
- **G6** — Deploy signature existence (§3, "A deploy not signed per §3 is no
  asset"); the payload JSON's `col`, `mode`, `auth`, `max`, `size` fields
  (BRC-255 §2); any meaning of `sym`/`name`/`dec`.
- **G7** — The issuer's ability to revoke an IPT at will (asymmetry of the
  model, per BRC-253's own motivation): out of reach of any local check.
- **G8** — Release branch validation for the one-key case: which release
  branch applies (secret vs key set) is decided by the deploy payload;
  this module checks whichever is present in the clause bytes.
- **G9** — BRC-251 §Wallet duties beyond clause shape: walk, acceptance
  policy, the CI derivation replay. Wallet layer.

## 6. Laws and fixtures

Laws (`LAWS.bend`, block `bsv-plan-cat-native-assets`; proofs `PROOF.bend`):

| Law | Pin |
|---|---|
| `bsv_plan_cat_native_assets_asset_id_derive_aa_0_fixture` | derivation pin 1 (`4de45add…`) |
| `bsv_plan_cat_native_assets_asset_id_derive_aa_5_fixture` | derivation pin 2, index 5 |
| `bsv_plan_cat_native_assets_asset_id_derive_one_0_fixture` | derivation pin 3 |
| `bsv_plan_cat_native_assets_output_deploy_fixed_fixture` | fixed-supply deploy full parse |
| `bsv_plan_cat_native_assets_output_held_fixture` | held output full parse |
| `bsv_plan_cat_native_assets_output_capped_fixture` | capped authority full parse |
| `bsv_plan_cat_native_assets_output_over_max_amount_fixture` | the 2^64 boundary is unreachable to the 10-byte parser |
| `bsv_plan_cat_native_assets_output_bad_marker_fixture` | non-`bnt`/`ipt` marker → `BadMarker{}` |
| `bsv_plan_cat_native_assets_bnt_ipt_marker_disjoint_fixture` | BNT clause under ipt marker → `BadCountersign{}` |
| `bsv_plan_cat_native_assets_ipt_one_key_fixture` | one-key IPT held output parses |
| `bsv_plan_cat_native_assets_claim_ok_fixture` | single-auth claim exact record |
| `bsv_plan_cat_native_assets_claim_descending_fixture` | out-of-order assets → `BadStepClaim{}` |
| `bsv_plan_cat_native_assets_claim_unknown_flag_fixture` | flags `0x10` → `BadStepClaim{}` |
| `bsv_plan_cat_native_assets_envelope_ok_fixture` | `bnt-step-1` envelope exact record |
| `bsv_plan_cat_native_assets_proof_package_ok_fixture` | BRC-255 §A6 package frames (`v=1`, `txs[0]==subject`) |

Fixtures (`conformance/fixtures/native-assets/contract_fixtures.jsonl`) — 28 lanes, one cited positive plus one meaningful rejection per boundary:

id-derive-aa-0 / id-derive-aa-5 / id-derive-one-0 (the three pinned HASH160 derivations),
output-deploy-fixed-ok, output-deploy-authority-ok, output-held-ok, output-authority-ok, output-capped-ok,
output-max-amount-ok, output-over-max-amount (BadAmount), output-bad-marker (BadMarker),
output-id-24-push (BadMarker), output-capped-one-drop (DropMismatch), output-held-bad-2drop (Bad2Drop),
bnt-ipt-marker-disjoint (BadCountersign),
ipt-one-key-ok, ipt-shared-2of3-ok, ipt-release-secret-ok, ipt-release-keyset-ok,
ipt-release-keyset-issuer-dup (BadCountersign),
claim-ok, claim-ascending-ok, claim-descending (BadStepClaim), claim-unknown-flag (BadStepClaim),
bnt-step-1-envelope-ok,
proof-package-ok, proof-package-bad-v (BadProofPackage),
needed-backend-missing (MissingDependency).

Provenance: BNT/IPT pin no byte-level test vectors; the three asset-id pins
were recomputed locally with `HASH160` and locked in; the output vectors are
the pinned tag/opcode §Terms layouts; the claim vectors follow the §4
shuffle script exactly. No vector was invented.

## 7. Receipts

Commands (all from the repository root):

| Receipt | Command | Result |
|---|---|---|
| Module type-check | `bend pkgs/protocols/native_assets.bend --check-only` | `ALL PROOFS CHECK` (chain: marker/packets/clause/walk) |
| Isolated laws probe | `bend .scratch/native_proof_min.bend --check-only` | `ALL PROOFS CHECK` |
| Fixture suite — interpreter | `python3 scripts/conformance.py --fixtures conformance/fixtures/native-assets/contract_fixtures.jsonl --runner conformance/native_assets_contract_runner.bend --backend interpreter --report .scratch/native-report.json` | 28/28 PASS, exit 0, run_seconds ≈ 8.7, peak_rss_kb ≈ 645948, toolchain `bend 2.0.40` |
| Law-by-law evaluation | the isolated probe evaluates every law above against the cited vectors; the claimed ascending/descending boundary parses exactly per §4 | verified by probe exit code 0 |
| LAWS/PROOF append | no `bend PROOF.bend` run (the global gate is reserved) | appended `bsv-plan-cat-native-assets` block; no existing law weakened or deleted (`git diff --stat LAWS.bend PROOF.bend` = 16 laws / 16 proofs added, additive-only) |

Integrity: fixtures regenerate via
`python conformance/fixtures/native-assets/generate_contract_fixtures.py`
(deterministic; the runner carries the constants inline and the generator
documents every constant's source clause).

## 8. Out of scope by design

- Walk, conservation, authority validity, mint policy (BRC-255 §Walk/§4/§5/§7).
- SP1/Groth16 proof verification; the `proof` bytes are opaque here.
- Signature verification (holder, issuer, release, deploy signature).
- Extended Format (BRC-30) parsing; BEEF verification (BRC-62/96/233/158).
- Issuer-set deploy-order comparison (see Ambiguity A1/A6).
- JSON payload parsing anywhere (`col`, `mode`, `auth`, ...).
- Wallet machinery (baskets, tags, CI, watch-only, BRC-100 flows).

## 9. Law provenance appendix

All law IDs `bsv_plan_cat_native_assets_*_fixture` are closed-vector laws:
the quantification is exactly the cited BRC rules and the pinned constants of
§3; no universal claim is made or implied. `bsv-plan-cat-native-assets` is a
bead id, not a BRC id.

## 10. Real proof & countersignature validation boundary (`bsv-plan-native-assets`)

- **Module:** [`pkgs/protocols/native_assets_validate.bend`](../../pkgs/protocols/native_assets_validate.bend) (`bend --check-only`: `ALL PROOFS CHECK`, exit 0).
- **Explicit capabilities (`supported_capabilities()`):**
  - Asset payload / package version: `1` only (`v != 1 -> UnsupportedAssetVersion{v}`).
  - Asset classes: `Bnt{}` (`"bnt"`, BRC-255) and `Ipt{}` (`"ipt"`, BRC-253).
  - Proof modes:
    - `"bnt-walk-v1"`: full BRC-30 Extended Format (`Ef.deserialize_transaction`) backward DAG walk from subject transfer to issuer-signed deploy with real BRC-42 issuer key derivation (`[2, "bnt issuer"]`, key ID `"1"`, counterparty `anyone`), real Bitcoin Script + BIP-143 FORKID + strict low-S ECDSA verification (`SpvPkg.script_eval`) on the deploy issuer input (`0x41`) and every asset transfer input, parent-claim binding (`verify_parent_claim` against actual parent outputs), duplicate-input rejection, exact 128-bit `Sum128` conservation, capped/uncapped authority & cap enforcement, deploy-not-transfer guard, cycle detection, and bounded hop fuel.
    - `"ipt-accepted-v1"`: offline BRC-30 EF validation of a live IPT transfer requiring issuer-branch (`<issuer_sig 0x41> OP_1 <holder_sig 0xC1|0xC3>`) unlocking verified via real `SpvPkg.script_eval` over `<holder> OP_CHECKSIGVERIFY OP_IF <issuer> OP_CHECKSIG ELSE OP_HASH160 <rel> OP_EQUAL OP_ENDIF`, exact deploy countersign-clause closure on every IPT output, and 128-bit conservation; release-branch (`OP_0`) unlocks fail closed with `ReleaseBranchRequiresWalk{idx}` so a live IPT validator never treats a post-release spend as issuer-accepted.
    - `"bnt-step-1-commitment-only"`: parses and checks BRC-252 §4 `bnt-step-1` commitment framing, non-zero 32-byte pinned `vk_digest` prefix match, `txid` match, strictly ascending asset IDs, and target asset membership, with `can_skip_walk = False{}`. Per BRC-252 §4 (*"The program and its verifying key are pinned in a revision of this document when the program is frozen. Until then no proof of this type skips a walk."*), `request_step_proof_walk_skip` universally fails closed with `StepProofVerifierUnavailable{}`.
  - Signed IPT statement version: `"ipt\nv1"` (BRC-253 §7 `refused` / `cancelled` decisions and §8 `terms`), verified with explicit caller-supplied `trusted_issuers`, BRC-42 `[2, "ipt decision"]` key ID `"1"` counterparty `anyone` derived public key, and real strict low-S DER ECDSA (`Ecl.ecdsa_verify(..., True{})`) over `SHA-256(preimage)`, plus BRC-253 §5 recipient linkage verification (`identity + offset*G == holder`).
- **Four-category evidence:**
  - **Contract:** Named BRC-251/252/253/255/30 rules translated into typed `NativeValidError`, `CapabilityProfile`, `DeployPolicy`, `ValidatedNativeTransfer`, `VerifiedIptDecision`, `VerifiedIptTerms`, and `VerifiedStepCommitment`. Mining, headers, and proving-service discovery remain external adapter inputs; issuer trust is explicit caller input.
  - **Vectors:** 40 compiled ESM real-Script/real-ECDSA fixtures (`conformance/native_assets_validate_runner.bend`, `conformance/native_assets_validate_driver.mjs`, `conformance/fixtures/native-assets-validate/{generate_fixtures.mjs,fixtures.jsonl}`), wired into `scripts/verify.ps1`: 40/40 PASS (exit 0); altered-expectation negative control on `bnt-walk-valid-2hop` exits 1 (`FAIL bnt-walk-valid-2hop`).
  - **General proof:** 14 `bsv_plan_native_assets_*` laws in `LAWS.bend` / `PROOF.bend` checked via `python3 scripts/proof_groups.py --check-prefix bsv_plan_native_assets_` (`PASS group_130 (22 laws) wall=9.0s group_rss_hwm_kb=872452`, exit 0).
  - **Kernel:** Pending batch/corpus `--verdict` run (not required per commit per `AGENTS.md §7`).
- **Resolved (`bsv-8619`):** Fixed `pkgs/protocols/native_assets.bend:772` `classify_slot` in place so `OP_1..OP_16` (`81..96`) classify as held amounts (`1n`), `OP_0` (`0`) stays authority (`0n`), and `OP_1NEGATE` (`79`) stays invalid (`2n`). Verified with 2 new laws (`bsv_plan_native_assets_classify_slot_small_ints`, `bsv_plan_native_assets_classify_slot_small_1_to_16_held`) and 2 new compiled ESM fixtures (`bnt-walk-valid-item-nft-op1`, `ipt-terms-valid-small-fee-op5`; 42/42 PASS).
