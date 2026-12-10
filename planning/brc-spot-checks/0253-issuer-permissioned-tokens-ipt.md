# BRC-253: Issuer-Permissioned Tokens (IPT) — Countersigned Tokens and Items — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0253.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `f63d0b3f653d98cdb018981c3917d927b7dfbe40d052f7744be8297f544e4f8c`)
- **Normative dependencies read:** BRC-251 BNT contrast (distinct class,
  MUST NOT present/label IPT as BNT, 19), BRC-255 compact forms, BRC-257
  audit (§11 walk consumer — absent doc 0257).
- **Bend modules reviewed:** shape in `native_assets.bend`, real validation
  in `native_assets_validate.bend` (`verify_ipt_decision :512`,
  `validate_ipt_transfer :1756` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded validated slice — strongest trio member; acceptor/beacon/delivery/audit/filing adapter-side, clause under-cites validator**).

## 1. What the BRC requires

Distinct class wallet MUST NOT present/label IPT as BNT (19); every output
holder+issuer signatures (11). Forms marker ipt 697074, id HASH160(deploy‖
index) (74–83). Countersign shapes one-key, shared 1≤m≤n≤5 2m>n deploy-order
keys (98), key-set release 1≤k≤j≤5 disjoint issuer (100); holder sighash
0xC1/0xC3 issuer 0x41 clause MUST parse exactly canonical re-encode (111).
Deploy payload bcn/sil/rel/relk/k clause MUST match iss/m/rel|relk no URL
(123–135); closure every asset-id output deploy clause (139). Transfer sender
builds holder signs 0xC1 request=SHA256(EF bytes) (145–151); recipient linkage
identityKey+linkage·G==holderKey (174); sender MUST list every output incl
change (178), MUST NOT double-spend outstanding (184). Acceptor accept-once
durable countersigning every asset input + own fee input never twice (190–197);
shared cosigners 2m>n (211–223); sender-funded trades 0xC3 bound output
(225–234). Decisions refused/cancelled signed
`ipt\nv1\n{t}\n{asset}\n{request}\n{reason}` codes enumerated (252–254); terms
signed `ipt\nv1\nterms\n…` (264–270). Beacon refresh ≥sil/2 (284) phases
live/ended/released beacon chain (290–296) release only after ended (302–304).
Resolution §11 offline steps audit walk (336), filing iptft/iptnft (342–351),
app scopes (355–368), registry (374–378).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Clause shapes | Codec (`native_assets:13,31-48,80-82`): one-key/shared/keyset-release, sighashes; **no sig verify at codec layer** (`:51`) | Shape slice |
| Live validation §11 | Validator (`:42-55`): ipt-accepted-v1 live issuer-branch + signed ipt\nv1 statements; `validate_ipt_transfer :1756` (verified) single-tx live IPT + EF/Script/ECDSA (`:1724-1759`) | Real crypto core |
| Decisions/terms/linkage | BRC-42 `[2,"ipt issuer"]`/`[2,"ipt decision"]` (`:419-423`); preimages/refusal codes (`:432-441`); `verify_ipt_decision :512` (verified) trusted list low-S DER (`:512-569`); terms verify; recipient linkage (`:571-594`) | Real where invoked |
| Deploy-order A6 constraint | **Not enforced** (clause `:5331` recorded; ledger `:122,154-158`) | Ordering gap |
| Acceptor service (durable accept-once, fee input, broadcast/replacement, cosign coordination) | **Absent** host-side (§§6 :188-223) | Core service missing |
| Beacon/release (refresh sil/2, phases, Shamir/key-disclosure) | Absent host duties | Custody external |
| Transport (78/246/33 request+delivery), audit walk 257, filing/app-access beyond registry constants | Absent (registry rows modules `:562-572` only) | Wallet layers missing |
| Sighash/acceptance ledger layering | Shape ledger GAP/CONTEXT (`native-assets.md:124-125`) — validator supersedes partially | Layer naming required |

## 3. Correctness argument

Live-transfer equalities hold where validator invoked: EF lineage to deploy,
issuer-branch Script/ECDSA with per-role sighashes, decision/terms preimage
recomputation + trusted-issuer binding, recipient linkage point equation,
exact clause re-encode. Stateful guarantees (accept-once durability, no
double-countersign, beacon freshness, double-spend-outstanding prohibition)
are service composition duties Bend stateless validation cannot prove.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed shapes + validator records | No acceptor/beacon types |
| Vectors | Shape lanes one-key/shared-2of3/release-secret/keyset/dup (BRC-253 §2 oracles) + compiled live countersigned lane real-curve/BIP143/Script/EF/BRC-42 Node oracle (40-fixture suite recorded) | Recorded, not re-run here |
| General proof | Quantified: version≠1 reject, BNT-under-IPT reject, invalid refusal-reason reject (`LAWS.bend:15056-15176`); closed inventory/preimage/sighash (`:15044-15197`) | Strong pockets; capability cites only closed fixture laws — under-cites validator |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `253/cl-253-ipt` ("one-key/shared/release branches;
issuer continuation not enforced here; deploy order recorded not enforced",
`delivered-bounded`; assumption SP1 port) accurate for codec slice but
understates validate slice. Rebind quantified laws + live lane.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Acceptor/beacon/delivery/audit/filing absent** (main bound, §2).
2. Deploy-order constraint unenforced (§2).
3. Host: durable countersign store, cosigner coordination, beacon following, Shamir release custody, BRC-78/246/33 transport, filing/access wallet duties.

## 6. Verdict

**Delivered-bounded validated slice — strongest of trio.** Clause shapes,
live countersigned-transfer validation with real Script/ECDSA,
decisions/terms/linkage, quantified class/version/reason laws + real-curve
fixtures. Not whole-BRC conformance: acceptor/beacon/release resolution/
delivery/audit service/wallet filing remain adapters.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 253 to quantified validator laws + ipt-live lane.
- Enforce deploy-order key constraint in clause parser.
