# BRC-97: Extensible Proof-Type Format for Specific Key Linkage Claims — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0097.md`
  (116 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `154f8afca46c0fc8a441ca7d9c53a2589bd6bf1d6a169a097d5da5b58362da63`)
- **Normative dependencies read:** BRC-69 Method 2, BRC-72 (encryption),
  BRC-94 (Schnorr counterparty format), BRC-93 (limits).
- **Bend modules reviewed:** `pkgs/crypto/key_linkage.bend`
  (`parse_proof_envelope :536-562` per research; verified presence of
  `NoProofZero :100`, `UnverifiedSpecificLinkage :102-103`,
  `decrypt_and_check_specific_revelation :959`) + structural
  `pkgs/protocols/linkage.bend`. **Neither in public `library.bend`**
  (verified: no key_linkage/linkage import).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded for framing; clause under-cites strongest evidence — same defect as 94**).

## 1. What the BRC requires

All proofs BRC-72-encrypted (37–40, confidentiality "must" `:95`):
counterparty = shared secret + Schnorr proof; specific = offset +
proof payload. Counterparty format (48–54): `R` 33B compressed DER ‖
`S'` 33B ‖ `z` variable BE, encrypted alongside secret. Specific format
(60–65): `Proof-Type` 1B unsigned ‖ `Proof` variable, encrypted
alongside offset. **Type 0** = no proof, payload **empty**, verifier
must trust prover (71,78–79,96). **Types 1–255 reserved**, none assigned
(72,90,100–103). Wallets *Should* include type+payload; verifiers
*Should* parse per supported scheme; extensible design (85–86,91).
Non-interactive schemes only; external verification expected (15,19–20).
Spec nowhere normatively requires rejecting unknown types — rejection is
Bend's fail-closed policy.

## 2. Bend implementation map

Two layers claim 97; neither public.

| Clause | Bend disposition | Notes |
|---|---|---|
| Type 0 ⇔ empty payload | `parse_proof_envelope` (`key_linkage.bend:536-562`): tag0+empty⇒`NoProofZero{}`, tag0+nonempty⇒`BadProofPayload`, nonzero⇒`UnsupportedProofType{tag}`; `SpecificProofEnvelope` has **only** `NoProofZero{}` variant (`:99-103`) | Types 1–255 unrepresentable as success — by design fail-closed |
| Serialize framing | `serialize_proof_envelope(tag,payload)=tag<>payload` (`:564-565`) | **Unchecked:** tag>255/type0+payload emit freely (parse rejects) |
| Counterparty format (97-C) | Parse 67–98B, slices 33/33/rest, compressed shape on R/S′ (`:160-291`); `z` BE range via scalar parse (`:222-255`) | Shape-only at parse; curve/equations are BRC-94 verify layer (0094 doc) |
| Specific e2e decrypt | `decrypt_and_check_specific_revelation :959` (verified): decrypts offset+proof (BRC-72), parses envelope, returns **`UnverifiedSpecificLinkage`** only (`:849-855`); self rejected (`:902-919`) | Offset never recomputed — trust explicit in type (97-E honored) |
| Structural layer | `SpecificRec` separate `proof_type:U32`+`proof` fields (`linkage.bend:99`); `proof_type_supported(t)⇔t==0` (`:114-115`); type0 requires empty proof (`:292-297`) | Structural `LinkageOk{}` ≠ verification — e2e needs crypto bridge (`:611-630`) |
| Producer (wallet Should) | **None:** no encrypted-specific-revelation builder; only unchecked pieces (`serialize_proof_envelope`, `brc2_encrypt`) | Adapter composes manually |

## 3. Correctness argument

Framing invariants hold by construction + quantified laws (§4):
type-0-nonempty rejected ∀, every nonzero tag rejected ∀, non-byte
envelope rejected ∀. Type safety carries the trust semantics: specific
results are *unrepresentable* as verified (only `UnverifiedSpecificLinkage`
with `NoProofZero`), so no caller can accidentally upgrade trust.
Extensibility (97-G) is structural only — future type needs new variant
+ dispatch code; spec assigns none now, so boundedness, not divergence.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed envelope/result/errors both layers | Structural Ok ≠ verified (layer-confusion hazard) |
| Vectors | Structural lanes (type0 ok, type1 unsupported, type0-nonempty) + **independent-oracle crypto lanes** (`fixtures.jsonl:24-27`: type0-ok→`unverified:`, nonempty→reject, types 1/255→unsupported; JS secp256k1/BRC-2 oracle vs published BRC-72 vectors) + counterparty width lanes | Crypto lanes **uncited by clause 97** |
| General proof | **Quantified** envelope laws (`LAWS.bend:14957-14982`); closed zero/empty (`:14947-14955`); counterparty boundaries (`:14984-15022`) | No law that type-0 offset honestly derived (impossible by design) |
| Kernel | Quantified = explicit Equal constructions (`PROOF.bend:10839-10859`), groups 129/130 recorded; not re-run here | No library kernel scope (no capability) |

Repo cross-check (**citation defect**, main finding): clause
`97/cl-097-proof-type-envelope` (`delivered-bounded`, assumption:
unsupported errors deliberately typed, never silent trust) cites only
2 structural predicate fixtures + 2 closed single-point laws
(`proof_type_supported(0/255)`). Quantified theorems + oracle e2e
suite exist uncited (one quantified law cited under 93 instead).
Same pattern as 0094.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Evidence linkage defect** (§4): re-cite quantified laws + crypto lanes under clause 97.
2. **Not public surface:** import `pkgs/` modules directly; no descriptor.
3. **No producer/dispatch:** wallet-side generation + future-type support are adapter/new-code duties; serializer unchecked.
4. **Layer confusion:** quote only crypto path for any 97 claim; structural `LinkageOk` is shape.
5. 97-C parse ≠ verify: width/format conformance from parse alone overclaims (equations in 0094).

## 6. Verdict

**PASS (bounded) for proof-type framing; no verified specific-linkage
claim exists or is made.** Type 0 ⇔ empty ⇒ explicit unverified type;
1–255 ⇒ typed rejection; BRC-72 encryption enforced on crypto path;
counterparty format bounded — backed by quantified laws + oracle e2e.
Quote 97 only as framing + explicit-trust semantics, never as proof of
a specific offset.

## 7. Suggested follow-ups (separate tasks, not done here)

- Re-cite clause 97 to quantified envelope laws + `brc72-brc97-*` lanes.
- Validate tag/payload in `serialize_proof_envelope`; document structural-vs-crypto layer rule at call sites.
