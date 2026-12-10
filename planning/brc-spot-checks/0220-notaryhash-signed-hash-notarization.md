# BRC-220: NotaryHash — Privacy-Preserving Signed-Hash Notarization with SPV-Verifiable Certificates — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0220.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `f49aa5a1b58a145c2653ca499a7db0fb05e6c5bdd887ab47512df27e2505609c`)
- **Normative dependencies read:** BRC-222 consent (shared module, distinct
  section), BRC-9/74 SPV substrates (TSC/BUMP paths).
- **Bend modules reviewed:** Notary section of
  `pkgs/protocols/documents.bend` (`notary_proof_hash :185`,
  `spv_check :352` — verified; headed BRC-220/222 `:17-20`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded-delivered direct ECDSA full/hybrid SPV verifier slice; clause overstates via shape laws, PQ/batch/BEEF/direct absent**).

## 1. What the BRC requires

Signer signs 32B payloadHash directly (ECDSA BE digest H not rehashed);
families ECDSA-secp256k1 + ML-DSA-44/65/87 + 12 SLH-DSA SHA-256 sets
(28–34). Canonical `proofHash=SHA256(lp("NotaryHash/1.0")‖u8(1)‖lp(alg)‖
lp(hashAlg)‖lp(payload)‖lp(key)‖lp(sig)‖u64be(createdAt))`, lp=u32be‖x,
never JSON (38–47). On-chain OP_FALSE OP_RETURN: full mode0 / hybrid mode1
(last pushes SHA256(key),SHA256(sig)) / batch kind2 RFC6962 root leaf
SHA256(0x00‖proofHash) (51–57). Certificate 12 required fields lowercase hex,
version "1.0" MUST reject if unimplemented, strict hex/b64, ISO8601
createdAt advisory (61–76); ECDSA key 33/65B sig 64B r‖s or DER S not
normalized (78); batched merkle{root,leafIndex,leafCount,path} (91–100).
SPV additive (TSC; BUMP/BEEF via format) never canonical bytes (143–159).
Valid iff sig verifies AND proofHash recomputes AND anchor matches
(SPV-preferred own-trusted header or direct provider) (163–171). Verifier
MUST NOT silently ignore defined unsigned members (protocol/mode/anchor/
merkle/spv): check/refuse/state-unchecked; uncheckable=indeterminate≠
invalid (179–181).

## 2. Bend implementation map

| Requirement | Bend disposition (`documents.bend`) | Notes |
|---|---|---|
| Types/transport | Decoded cert/SPV/proof(Tsc\|Bump\|Unsupported) (`:147-171`); transport decode adapter (`:147-149`) | No JSON/hex/b64 parser in module |
| Canonical hash | `notary_proof_hash :185` (verified) lp-transcript exact (`:185-190`) | ✓ never-JSON |
| Record pushes | Full/hybrid (`:212-220`), OP_FALSE OP_RETURN match (`:206-210`) | ✓ |
| SPV gate | `spv_check :352` (verified): protocol/SHA-256 check, ECDSA-only supported else Unsupported (`:340-358`); key 33/65 sig 8–72 (`:345-347`); raw r‖s vs DER (`:192-197`); proofHash eq (`:334-338`)→sig (`:321-332`)→txid/output (`:296-311`)→TSC/BUMP trusted chain (`:232-284`) returns timestamp | Real core; order proofHash→sig per code |
| Fail-closed | Missing SPV MissingDependency (`:352-354`); batch Unsupported (`:313-315`); bad format Unsupported (`:283-284`) | Indeterminate conflated into errors (see below) |
| PQ families ML-DSA/SLH-DSA | **Absent:** supported ECDSA-only (`:357`) | Families unimplemented |
| Batch RFC6962, BEEF envelope, direct-provider | **Absent** typed Unsupported (ledger open) | Profiles missing |
| Unchecked-member reporting | **Absent:** bare Result timestamp/diagnostic — no checked/unchecked/indeterminate report (179–181 unmet as API) | Verdict taxonomy gap |
| Shape helpers cited | `document_hash_valid`/`spv_payload_valid` width only — no content hashing/SPV verify (`:452-484`) | Clause overstatement source |

## 3. Correctness argument

Direct-mode equalities hold on supplied decoded certs: canonical lp
transcript byte-exact, mode/key/sig width + raw/DER dual acceptance,
proofHash equality before signature (code order — note spec valid-iff
conjunction order-insensitive for acceptance), txid/output binding,
TSC/BUMP path to caller-trusted view. Batch/PQ/direct profiles and
member-reporting taxonomy have no code; missing-SPV as MissingDependency
collapses spec's indeterminate distinction into generic error.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed cert/proof records + spv_check | No transport/PQ/batch types |
| Vectors | Published-cert vectors hybrid/high-S/wrong txid/vout/mode/header (compiled suite 73-case documents, Node oracle) — **fixtures_cited:[] uncited** | Recorded, not re-run here |
| General proof | Cited laws: closed shape singletons document_hash/spv_payload + quantified missing-key (actually 222 law!) + missing-SPV (`LAWS.bend:10760-10796`) | Clause overstates via shape/misbound laws |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `220/…` ("validates hash widths, SPV payloads,
fails closed missing keys/proofs", `delivered-bounded`; assumption storage/
broadcast host) understates real verifier + overstates via shape laws.
Rebind to notary_spv lanes; fix missing-key misbinding (222's law).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Profiles absent** (main bound, §2): ML-DSA/SLH-DSA, batch fold, BEEF envelope, direct-provider lookup.
2. **Member-reporting absent** (§2): no checked/unchecked/indeterminate verdicts.
3. Host: strict transport decode + ISO→unix conversion, header-source trust establishment, original-document hashing by app (ledger `:51`).
4. Creation/anchoring (signing/broadcast) host duties.

## 6. Verdict

**Bounded-delivered (direct ECDSA full/hybrid SPV verifier slice).**
Implementation stronger than cited laws; clause overstates via shape
helpers. Full-spec conformance not claimed. Rebind evidence; add member
reporting before PQ/batch claims.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind notary_spv suite under clause 220; correct missing-key law attribution.
- Implement indeterminate/check-report taxonomy + batch fold if profiles required.
