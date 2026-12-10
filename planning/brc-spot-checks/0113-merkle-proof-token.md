# BRC-113: Merkle Proof Token (MPT) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0113.md`
  (579 lines incl. license; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `1a801606b6220970434a5c9bc96e98053e5c3781b603531bdd7b80df1fa504ea`.
  Registry title is just "0113" — should read "Merkle Proof Token".)
- **Normative dependencies read:** BRC-92/107/108 (lineage), OP_PUSH_TX
  script rules (297), generic SPV/BUMP machinery (adjacent, §5).
- **Bend modules reviewed:** `pkgs/protocols/proof_tokens.bend`
  (`token_id_derive :72`, `merkle_token_claim_valid :85`,
  `verify_proof_token_signature :168` — verified). Not in public
  `library.bend` (verified: no matches).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**only Token ID clause implemented; capability clause centers a signature the spec never defines**).

## 1. What the BRC requires

Thesis (29): P2PKH ownership + OP_RETURN metadata, validity "exclusively
through Merkle proofs and block headers (SPV), no UTXO lookups/indexers/
trusted third parties". Modes: NFT (1-sat, unique Token ID per genesis
index) vs fungible (1 sat=1 unit, shared ID at index 1, basket
split/merge) (32–33). **Token ID** (41–53):
`SHA256(genesisTxId ∥ outputIndex LE ∥ immutableChunkBytes)`,
chunk=`tokenName+tokenScript+tokenRules` raw pushes, index from 1
(output 0 = OP_RETURN), attributes mutable/excluded. Encoder chunks
[2..5] vs parser [0..3] trap (57–61). **SPV** (37, 65–77): fold
double-SHA256 path to Merkle root, compare header `hashMerkleRoot` +
PoW target; genesis-only (transfers need no header check). Lifecycle:
genesis Output0 OP_RETURN `"MPT"|version|name|script|rules|attributes|
stateData`, outputs 1..N 1-sat P2PKH (99–116); transfers embed
newest-first proofChain in OP_RETURN (149–166, 270–287); fungible
v05_10 basket/quarantine `getSafeUtxos` (305–388); import gate
recompute-ID → proof → fold → header (394–410). In-spec ambiguities:
no MUST-strength formal spec (only descriptive "required"), version
drift `"MPT"+v0x02` (193) vs v05_10 (301), proofChain/chunk schemas
diagram-only.

## 2. Bend implementation map

| Requirement | Bend disposition (`proof_tokens.bend`) | Notes |
|---|---|---|
| Token ID derivation | **Implemented exactly:** `token_id_derive :72` (verified) = SHA256(txid∥LE32(index)∥chunk); `merkle_token_claim_valid :85` (verified) checks 32B/index>0/nonempty/derived==claimed | One opaque chunk input — no name/script/rules segmentation |
| OP_RETURN MPT codec/chunks | **Absent** (grep-verified: no OP_RETURN/proofChain/genesis parsing) | Chunk-offset trap unhandled (single opaque bytes) |
| Genesis/transfer construction | **Absent** | No tx building/signing/broadcast |
| Proof-chain embed/parse/growth | **Absent** | Newest-first chain unrepresented |
| Merkle-fold + header/PoW SPV gate | **Absent** (ledger DEPENDENCY/ADAPTER, `proof-tokens.md:13`) | Generic BUMP/SPV suites are not MPT evidence (§5) |
| Fungible basket/split/merge, divisibility, quarantine | **Absent** | §299–410 core missing |
| Issuer signature over Token ID | **Non-spec addition:** `verify_proof_token_signature :168` (verified) does real DER-ECDSA over claimed token_id | BRC-113 defines no such signature; generic wiring (ledger `:41-44`) |

## 3. Correctness argument

Token ID itself is implemented precisely (LE32 index, SHA-256 preimage,
derived==claimed) — that clause conforms. Everything downstream of the
ID (the SPV thesis) is absent, so "validity exclusively through Merkle
proofs" is unimplemented: a claim can pass `merkle_token_claim_valid`
with no proof chain, header, or ownership evidence whatsoever. The
signature check proves a key signed the ID — a property the spec never
requires — while the properties it does require go unchecked.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed claim record, exact derivation | Single opaque chunk; no script/proof types |
| Vectors | 2 native batch lanes (sample records); cited ECDSA lanes `pt-merkle-sig-valid/forged` whose provenance notes say **"BRC-114 Merkle token"** (generator `:460-468`) | Cited fixtures test non-spec signature, mislabeled number |
| General proof | 2 closed sample equalities (`LAWS.bend:10576-10580`) | No quantified TokenID/SPV law |
| Kernel | `kernel_checked:false`, `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check (**clause overstates/miscenters**):
`113` clause ("validate claim structure and real DER-ECDSA issuer
signatures", `delivered-bounded`) centers the non-spec signature;
assumption ("live overlay indexing remains host") misframes a spec
whose thesis is *no indexer needed* (29). Registry title "0113"
invites number confusion.

## 5. Gaps, divergences, and adapter-delegated parts

1. **SPV/codec/fungible core absent** (main finding, §2): MPT codec, proof-chain, genesis fold, basket/quarantine all missing.
2. **Non-spec signature centered** in clause + mislabeled BRC-114 fixtures (§4).
3. Host: network/header/proof fetch, wallet scan/quarantine/import/verify, genesis/transfer build/sign/broadcast, OP_PUSH_TX enforcement.
4. Mis-credit risks: BRC-115/117 share module (cert fixtures ≠113); generic SPV/BUMP suites prove folds generally, not MPT genesis-only verification.

## 6. Verdict

**Full spot-check needed; bounded TokenID claim only.** Only the Token ID
derivation clause is implemented/evidenced; capability clause overstates
by centering non-spec issuer signatures with BRC-114-labeled provenance,
while SPV/codec/fungible/quarantine core is absent. Fence accordingly;
fix registry title to "Merkle Proof Token".

## 7. Suggested follow-ups (separate tasks, not done here)

- Rewrite clause 113 around TokenID derivation; relabel/replace sig fixtures.
- If MPT required: OP_RETURN codec + proof-chain parse + genesis SPV fold on existing BUMP substrate, with spec-diagram-derived vectors.
