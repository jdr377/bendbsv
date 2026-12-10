# BRC-138: Single-Use Signed Proofs for Request Authentication — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0138.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7a9a65e5257910a8e5f95e37daa3316aed7cf1d6f2d94d98ebb547299bf892b4`)
- **Normative dependencies read:** BRC-42/43 (child derivation per proof),
  BRC-100 (signing mechanism), BRC-103/104 (adjacent auth — fenced).
- **Bend modules reviewed:** `pkgs/protocols/auth.bend`
  (`proof_data_ok :670`, `sign_brc138_proof :1290`,
  `verify_brc138_proof :1294` — verified). Public via `library.bend:68-69` auth imports.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded as cited; real sign/verify exceed claim but unbound by laws/evidence — stale signer port**).

## 1. What the BRC requires

Proof JSON `{data,signature}`; `data={action,identityKey,expiresAt,nonce}`
all present+signed (37–53); nonce=b64(32 random bytes), expiresAt int ms
(48–53). Canonical `S=action\nidentityKey\ndecimal(expiresAt)\nnonce`
UTF-8; bound payload appends `VarInt(len(P))‖P` (61–66). Params protocol
`[2,name]`, RECOMMENDED window 120000ms, skew 30000ms (74–76). Client:
BRC-100 sign, `keyID=nonce`, counterparty=verifierKey — distinct child
per proof (90–96). Verifier order: shape→action→freshness
(`now<expiresAt ∧ expiresAt−now≤window+skew`)→signature (any error=fail)
→single-use atomic insert-if-absent **only after signature passes**
(100–108). Store MUST atomic+shared, evictable after expiry (112–116).

## 2. Bend implementation map

| Requirement | Bend disposition (`auth.bend`) | Notes |
|---|---|---|
| Typed data/shape | `ProofData :395-396`; `proof_data_ok :670` (verified): action 1..64B charset (≤64 cap **local**, spec none), identity 66 lower-hex→33B, canonical expiry digits, nonce b64=32B (`:517-629`) | Exact-shape + one invented cap |
| Canonical bytes | LF-joined; payload branch CompactSize(len)+payload (`:673-688`) | Matches 61–66 incl empty-vs-none distinction |
| Freshness/action | `proof_fresh` both inequalities (`:704-725`); `proof_action_matches` (`:737-740`) | Recommended window/skew are caller inputs, defaults unenforced (ledger) |
| Signer (real) | `sign_brc138_proof :1290` (verified): binds claimed identityKey to derived pubkey, BRC-43 L2 child keyID=nonce cp=verifier, signs SHA256(canonical) (`:1276-1291`) | **Port stale:** `proof_signing_availability=Unavailable` (`:1101`) contradicts signer |
| Verifier (real, spec order) | `verify_brc138_proof :1294` (verified): shape→action→fresh→sig→single-use membership; returns `VerifiedProof{...,seen++}` caller persists (`:1314`) | Atomic shared store = adapter (`:1107` Unavailable) |
| JSON framing | **Absent:** typed record only (ledger `auth.md:64,171`); RNG/nonce/expiry generation caller-supplied | Adapter surface |

## 3. Correctness argument

Verifier ordering is spec-exact including signature-before-single-use
(no nonce burned on bad sig — lane-pinned), and signer binds identity
claim to derived key with per-nonce child derivation. Freshness uses
checked U64 span arithmetic. Residual trust: wall clock, store atomicity/
sharing/TTL, verifier-key distribution — all correctly external.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed ProofData/canonical/freshness/single-use predicates | No JSON/store types |
| Vectors | Cited: data-ok/bad-action-LF/replay. Full contract corpus pins canonical hex + payload-bound VarInt + fresh/stale/far-future. **Unbound stronger:** Node-oracle compiled suite 10 cases (node/bend-signed valid, payload tamper, presence mismatch, wrong action/verifier, expired, bad-sig-before-replay, replayed) (`verified_auth.mjs:76-250`) | Real sig path fixture-proven, **uncited in capability-evidence** |
| General proof | Closed fresh/far-future/replay/single-use/action-LF laws (`LAWS.bend:5369-5386`); quantified only non-byte identity guard (`:5417-5419`); **no law touches sign/verify fns** (grep) | Signature path proof-unbound |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `138/…` ("canonical formatting, freshness,
replay rejection, non-byte guards", `delivered-bounded`; assumption
clock+store host adapters) accurate for cited contract tier. Real
sign/verify exceed it without evidence binding — rebind, don't upgrade
claim wording beyond tiers.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Evidence-binding gap** (main finding, §4): cite verified_auth lanes + add laws for sign/verify paths.
2. **Stale signer port** (§2): flip to Available or document legacy port.
3. Local action ≤64B cap (spec none) — label provenance.
4. Host: JSON framing, RNG, clock/defaults, atomic shared store+eviction, verifier-key distribution.
5. Recommended window/skew defaults unenforced — caller policy.

## 6. Verdict

**Delivered-bounded claim accurate for cited validation contract.**
Real BRC-43/ECDSA sign+verify in spec order exist with Node-oracle
suite, but at record tiers they are Vectors-only (no law, uncited);
freshness/replay/shape rest on closed laws. Cite tiers separately;
never claim quantified signature-path proof.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 138 to verified_auth lanes; fix stale signing port; add sign/verify laws (at least tamper/replay-order quantified).
