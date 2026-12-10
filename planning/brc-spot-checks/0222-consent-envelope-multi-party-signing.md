# BRC-222: Consent Envelope — Verifiable Multi-Party Document Signing with On-Chain Signing Order — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0222.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `59a179d654d6e0743ae5b8b7f4c7f62484712f7d8d8177ddadbe10be481225e5`)
- **Normative dependencies read:** BRC-220 NotaryHash (step cert substrate,
  same module distinct section), BRC-42/43 step keys, BRC-52 identity.
- **Bend modules reviewed:** consent fragments in
  `pkgs/protocols/documents.bend` (`consent_envelope_valid :469` —
  verified; roster `:46-477`, step fragment `:94-145` per research).
  No consent/state-token module exists.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded-delivered abstract fragments only — weakest of trio; no composed on-chain-order verifier**).

## 1. What the BRC requires

Versioning reject unimplemented major, ignore unknown, on-chain v≠1 reject
(81–85); lp/u8/u16be/u32be/u64be tags `consent envelope v1` (87). Salted
commitments per-envelope 32B salt never on-chain; docCommit/docsRoot/
definitionCommit/finalCommit/finalRoot (113–138); raw H(D) MUST NOT
on-chain (121). Definition 1–30 docs ≤64 parties partyId ascending 0
(party0 sender), stages/thresholds, allowDelegation, publicDisclosure,
fields, payment, supersedes (180–195); stages ascending, no act before
stage/twice, witnesses/copy excluded (199–202). Step keys BRC-42/43
`[1,"consent envelope step"]` keyID `<envelopeId>-<partyId>` cp self;
controller likewise (208–221). State token BRC-48 PushDrop 10 fields 1sat
stepIndex/state/definitionCommit/docsRoot/chainHash/progress/finalRoot;
origin=envelope identity; each spends exactly one creates exactly one
successor stepIndex+1 carries BRC-220 hybrid over stepDigest; chainHash
chaining (237–285). Step digest commits envelopeId/origin/successor/type/
partyId/commits/prevOutpoint/prevStepDigest/fields-evidence hashes/signedAt
— signature unmovable (292–307); 10 types role constraints (controller 65535,
VOID sender-only) (311–326); step cert BRC-220 over stepDigest (330–339).
Parties MUST verify full history §15 checks4–7 pre-act (356–358); identity
evidence/linkage/certs/revocation-at-time (362–390); coordinator delay-only
(394–399); evidence bundle in PDF with BEEF (542–559); verifier ordered
E-BUNDLE,E-DOC,E-DEF,E-SPV,E-STEP,E-POLICY,E-ID… valid iff 1–6 (588–599).

## 2. Bend implementation map

Same file as 220, no consent module.

| Requirement | Bend disposition (`documents.bend`) | Notes |
|---|---|---|
| Roster/stage model | `Party/SigningStage/SigningOrder` (`:46-66`); party_valid id<64 id0-iff-Sender (`:397-400`), ascending roster (`:402-408`), stage replay distinct actions (`:410-450`); `consent_envelope_valid :469` (verified) doc-shape + roster-equality two lists + nonempty spv (`:469-477`) | Abstract only; "party-signature binding" law checks roster equality not signature (trap) |
| Step digest fragment | `ConsentStep` fields (`:94-101`), width/idx>0/type1–10/party≤65535 (`:111-116`), transcript recompute (`:118-130`), low-S DER vs **caller-supplied expected key** (`:132-145`) | Fragment; caller key association explicit (`:142-144`) |
| Salted commitments/docCommit/definitionCommit/finalRoot | **Absent:** no computation anywhere | §113–138 missing |
| chainHash/state-token PushDrop build/admission/spend-successor | **Absent** | On-chain order unenforced |
| Step-key BRC-42 derivation | Absent | §208–221 missing |
| Type↔party authority (controller65535/VOID sender-only) | **Not checked** by signature_check (`:144-145`) | Role constraints missing |
| Sequence↔step binding | `sequence` bare U32 party-ids never bound to ConsentStep sigs in composed fn | Order asserted, not proven |
| Definition/JCS parse, identity evidence/linkage, org/DNS/rotation, email mapping, encrypted delivery, PDF bundle, §15 composed verifier | **Absent** (ledger open `:6,27,51`) | Protocol composition missing |

## 3. Correctness argument

Roster invariants (distinct ascending ids, sender-zero, stage consumption
distinctness) and step-transcript recomputation + low-S verify against
supplied key are locally sound. On-chain ordering — the spec's core
(token spend chain, chainHash progression, step-key derivation binding,
history verification before acting) — has no representation: Bend-valid
envelopes are consistent with arbitrary/missing on-chain histories,
and sequence lists are unbound assertions.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed party/stage/order/step fragments | No commitment/token types |
| Vectors | Uncited compiled: step digests/sigs + moved-sig negative, §3.1/3.2 order cases (73-case suite); spec commitment/key/token/finalisation/rotation/email vectors (780–884) no counterpart | Recorded, not re-run here |
| General proof | Closed party/order/binding-reject (`LAWS.bend:10754-10767,10853-10857`) + quantified duplicate-id (`:10769-10772`); binding law = roster equality only | Weakest tier in trio |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `222/…` ("unique IDs, signing order invariants,
party-signature bindings", `delivered-bounded`; assumption messaging/storage
host) overstates: no signature binding composition exists. `fixtures_cited:[]`
despite compiled suite. Rebind + rescope.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Composed verifier absent** (main finding, §2): commitments, chainHash, PushDrop token admission, step-key derivation, type-authority, history checks §15, PDF bundle.
2. Host: wallet step signing, coordinator funding/relay/overlay, header/BEEF verify, encrypted delivery/display, identity/domain evidence.
3. Trap: roster-equality law named "party-signature binding" — rename/scope.

## 6. Verdict

**Bounded-delivered only for abstract roster/stage-order + step-digest/
signature fragments — weakest of trio. No composed on-chain-order verifier
exists**, so full BRC-222 claim unevidenced. Cite fragments only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement commitment/chainHash/state-token verification composition (§15 checks) reusing 220 hybrid verifier.
- Bind consent_steps/signing_order suites under clause 222; fix binding-law naming.
