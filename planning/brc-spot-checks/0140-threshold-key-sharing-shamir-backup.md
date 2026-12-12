# BRC-140: Threshold Key Sharing and Backup via Shamir's Secret Sharing — Spot Check

> Follow-up on 2026-12-12. See [compiled coverage and remaining limits](../evidence/brc-wallet-baselines.md) for changes since this spot check.

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0140.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bc0140ee806eeeab5052f29c6b7ceaa9e26279d255dbdb685dde140d1831b9f8`.
  Field is secp256k1 prime 𝔽_p — **not** GF(256).)
- **Normative dependencies read:** BRC-154 (vault consumer, doc 0154),
  BRC-75 mnemonic hashing conventions (adjacent recovery surface).
- **Bend modules reviewed:** `pkgs/protocols/recovery.bend` (envelope
  only; absence search-verified). Not in public `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**text-envelope validator only; 𝔽_p Shamir math absent proven by search + module header; title overstates without assumption**).

## 1. What the BRC requires

Prime `p=0xFFFF…FFFEFFFFFC2F` (coordinate prime, not group order n);
secret k with `f(0)=k` (21–35). Polynomial from n points `(0,k),(xᵢ,yᵢ)`
(fresh 32B random mod p); Lagrange
`f(x)=Σ yᵢ·Π_{j≠i}(x−xⱼ)(xᵢ−xⱼ)⁻¹ mod p` (39–50). Coordinates: 64B
CSPRNG seed HMAC key; `x=HMAC-SHA512(seed,[i,attempt,r0..31]) mod p`,
retry x=0/collision, abort after 5 (54–62). Integrity: first 8 hex of
`HASH160(compressedPubKey)` (68–74). Serialization
`<x>.<y>.<threshold>.<integrity>` Base58 BE no checksum; parser MUST
reject ≠4 fields + mixed threshold/integrity sets (78–99); published
(3,5) example (94–96). Reconstruction `|S|≥n`, dup-x reject, interpolate
0, compare tag (103–114); `n≥2,m≥2,n≤m` (118–123).

## 2. Bend implementation map

Module excludes itself (`recovery.bend:12-16`): "No field arithmetic in
𝔽_p, no polynomial evaluation, no HMAC-SHA512 coordinate generation or
Lagrange interpolation."

| Requirement | Bend disposition | Notes |
|---|---|---|
| 𝔽_p split/reconstruct, coord generation | **Absent** — repo grep `lagrange|toBackupShares|fromBackupShares|toKeyShares|fromKeyShares` = 1 hit (the exclusion comment) | Normative core missing |
| Share record/shape | `ShareRecord{x_b58,y_b58,threshold,integrity_hex}` (`:28-29`); threshold≥2 (`:205-214`), pair `n≥2,m≥2,n≤m` (`:216-217`), exactly-3-dots (`:272-277`), Base58 charset x/y + 8-hex integrity (`:299-333`) | Charset only, **no Base58 decode** (ledger `:36,105`) |
| Set consistency | Equal threshold/integrity, distinct x (`:371-379`) | Matches parser MUSTs (78–99) at text level |
| Integrity/reconstruction | `recover_entropy` verifies **caller-supplied candidate key** vs `HASH160(pub)[0:4]` tag (`:553-582`) | Interpolation adapter-side; JS-oracle lane supplies candidate |
| Bounds | Threshold checks ≤99 shares via unary Nat (ledger `:38,104`) | Local cap |

## 3. Correctness argument

Envelope predicates (field split, threshold rules, charset, set
consistency, tag-vs-candidate check) are sound as text validation.
No arithmetic exists to argue: shares cannot be created, decoded to
scalars, or interpolated in Bend — recovery is entirely oracle/adapter
computation feeding a tag comparison. Spec's published (3,5) example
validates charset behavior only through this layer.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed ShareRecord + pair/set predicates | Scalar values unrepresentable (strings only) |
| Vectors | Bound: share-ok/threshold-one/duplicate/integrity-mismatch; corpus uses spec published shares. Unbound JS lane interpolates independently (BigInt) then checks Bend tag fn | Math is oracle-side, not Bend |
| General proof | Closed laws duplicate/dots/threshold (`LAWS.bend:8849-8859`) | Text-level pins |
| Kernel | No clause binds kernel (repo doctrine); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `140/…` ("<x>.<y>.<threshold>.<integrity> split
pinned; threshold≥2; tag+dup rejected", `delivered-bounded`; assumption
"shape only; 𝔽_p backend dependent beads") honest. Capability *title*
"Threshold Key Sharing and Recovery" overstates if read sans assumption.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Core math absent** (main finding, §2): 𝔽_p arithmetic, Lagrange, HMAC-SHA512 coords, Base58 decode, |S|≥n fold — all adapter/dependent beads.
2. CSPRNG entropy (seed, poly coefficients) host duty.
3. ≤99-share unary cap local.
4. BRC-154 vault depends on this missing split/reconstruct (see doc 0154).

## 6. Verdict

**Delivered-bounded only as text-envelope + pair-consistency validator**
— capability assumption says so honestly. Normative core (𝔽_p Shamir
split, coordinate generation, Lagrange reconstruction) absent, proven
by search and module header. Never cite envelope lanes as sharing conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- If SSS required: implement 𝔽_p (reuse scalar256/field substrate) + HMAC512 coords + Lagrange with spec (3,5) vector end-to-end in Bend.
- Scope capability title to "backup serialization envelope" to match clause.
