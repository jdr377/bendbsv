# BRC-161: BSV-21 Fungible Tokens (JSON / Legacy) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0161.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ed24719b13b792c97a3477cc5ecf3729168b3ce33412ca06be4f78518605d85f`)
- **Normative dependencies read:** BRC-160 inscription carrier, BRC-162
  1Color binary form, BRC-163 basket profile (docs 0160/0162/0163).
- **Bend modules reviewed:** `pkgs/protocols/bsv21.bend`
  (`operation_check :536` — verified) + `bsv21_validate.bend`
  (inscription decode/conservation per research). Public cap 33
  (`library.bend:159`, grouped 161/162/163).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded, strongest of token group; signing/icon/SPV-trust host-side, two-layer split**).

## 1. What the BRC requires

Token id = deploy outpoint `<64hex>_<vout>` fixed for life (47–50).
Carrier `ord` inscription, CT MUST `application/bsv-20`, body JSON,
`"p"` MUST `"bsv-20"`, unknown keys ignored (58–64). `deploy+mint`:
amt required decimal ≤2⁶⁴−1, dec optional 0–18 default 0 (78–86).
`deploy+auth`: amt MUST NOT present (104–111). Mint requires ≥1 valid
authority input same token (178–189,250–253); auth no value amt
prohibited (191–207); transfer/burn carry id+amt (209–229).
Conservation: admit iff `I ≥ O_t+O_b` (I valid-value inputs only;
auth/burn inputs 0); over-output burns inputs (260–269). 1-sat carrier
convention not consensus (281–283); `"p":"bsv-21"` MUST NOT required
(285–287).

## 2. Bend implementation map

Two layers: typed-record (`bsv21.bend`, header `:51-58` no JSON/BEEF/
conservation, Sigma port) and wire validator (`bsv21_validate.bend`
binary-first + BRC-160 inscription + strict JSON + DAG prove).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Operation record/`p` gate | `operation_check :536` (verified), `"p"=="bsv-20"` (`:533-534`); deploy/mint/auth/transfer/burn kinds | Typed layer shapes only |
| Inscription+JSON decode | Validate layer: `decode_inscription` (`:1406-1407`), CT check (`:1238-1242`), extracts p/op/id/amt (`:195-201`) | `dec/sym/icon` only typed-layer (presence rejection stricter than spec malformed-display tolerance 131–132 — split semantics) |
| Conservation | DAG prove 128-bit sums (`:41-49`), gate `I>=O_t+O_b` (`:375-380`); binary-wins (`:1427-1432`) | Real core; core inequality itself closed-vector law, surroundings quantified |
| Signing (Sigma) | **Absent:** `Unavailable{}` (`bsv21.bend:645-646`) | Issuer attestation host/custom |
| SPV/trust | Caller ChainView/anchors (`bsv21_validate.bend:31-35`) | Trusted-anchor duty |
| Icon resolution | Host (B-protocol/OrdFS 152–162) | Display only |

## 3. Correctness argument

Validate-layer pipeline (binary-first decode → inscription → strict
JSON ops → 128-bit conservation → DAG checks) is the batch's strongest
token implementation, with quantified fail-closed laws (overflow,
cycle/fuel/dedup, auth-never-relaxes, burn-zero, Atomic rejection,
indexer-never-proof). Core `I≥O` bound itself is closed-gate pinned,
not for-all-I/O theorem — cite tiers precisely. Two-layer split means
typed-record acceptance ≠ wire acceptance (different field strictness).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed ops + inscription/DAG records, public cap 33 | No Sigma/icon types |
| Vectors | 27 contract lanes (spec pins no byte vectors) + 40 wire-faithful synthetic lanes (real txids/BUMPs/regtest PoW), spec-derived oracles | No published vectors exist to test against |
| General proof | Closed op/basket laws + quantified validate family (`LAWS.bend:12466-12565`); core I≥O closed (`:12521-12522`) | Mixed tiers — name per claim |
| Kernel | Corpus pass recorded generically; per-BRC `kernel_checked:false`; not re-run here | Inspection-level verdict only |

Repo cross-check: clauses `161/cl-161-op` + `cl-161-conservation-real`
(`delivered-bounded`; assumptions recorded-boundary/SIGMA external,
caller BEEF+anchors) accurate. Strongest flags in group
(contract/validated/quantified true) — still `fully_conformant:false`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Signing absent** (Sigma port) — issuer attestation host-side.
2. **Layer split strictness:** typed dec/sym/icon presence vs validate extraction-only; spec display-malformed tolerance (131–132) honored in neither uniformly — document which layer is authoritative per claim.
3. Host: SPV anchors/ChainView, icon fetch, indexer admission (by-design none, 243,323), wallet flows (163).

## 6. Verdict

**Delivered-bounded; strongest of the four (161/162/163/175).** Contract +
validated + quantified flags true, but `fully_conformant:false`: no
signing, icon/SPV trust host-side, core conservation bound closed-pinned.
Cite validate-layer laws for DAG properties, closed vectors for I≥O gate.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add quantified conservation law (∀I/O) if proof budget allows; document layer authority (validate vs typed) in ledger.
