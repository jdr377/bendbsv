# BRC-203: BRC-52 Encrypted Certificate Profile for Verifiable Credential Interoperability — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0203.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ea2e96b07729cb2e37ff49057702afac02c1ec092829ba53385c754675d97605`)
- **Normative dependencies read:** BRC-52 binary certs (doc 0052),
  BRC-53 revelation (doc 0053), BRC-202 DID (issuer/subject IDs — absent,
  doc 0202), BRC-103 disclosure transport.
- **Bend modules reviewed:** prerequisite keyring checks in
  `certificates.bend`/`certificates_real.bend`; VC projection explicitly
  unmodelled (`certificates.bend:51-53` verified by research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT implemented as BRC-203: signature-preserving VC envelope absent; only BRC-52 keyring prerequisites delivered under its clause**).

## 1. What the BRC requires

Envelope UTF-8 JSON exactly `profile`(=fixed P), `certificateBinary`
(canonical b64 original BRC-52 binary), `credential` (exact §3 graph),
optional disclosure; duplicates/noncanonical-b64/unknown MUST reject,
finite limits (58–67); exporter MUST preserve bytes/sig, MUST NOT re-sign
or JSON-as-preimage (69). Parser MUST field-order read, retain original
unsigned prefix B + sig S, verify on B not reserialization; field values
b64 ciphertext ≥48B decoded, order/text preserved no normalization
(73–77). Graph exactly `@context`, type [VerifiableCredential,
brc:BRC52EncryptedCertificate], issuer=D(certifier),
credentialSubject={id:D(subject),encryptedFields}, certificateType,
serialNumber, revocationOutpoint, credentialStatus only non-sentinel; no
id/validity/plaintext additions (97–121); verifier MUST compare received
vs independently computed graph pre-JSON-LD, reject substitutions (123).
`verifyBRC52Envelope` MUST return verified/verifiedDocument/mediaType/
errors; verify via derived key `[2,"certificate signature"]` keyID
type+" "+serial cp=certifier anyone, MUST NOT root-key or DataIntegrity/
JOSE/COSE convert (139–149). Disclosure exactly subject/verifier/keyring,
binding+subset, master rejected; live-control via BRC-103-authenticated
delivery; decrypted reported separately disclosedFields never in
verifiedDocument (157–175). Status revoked|notRevokedAsOf|unknown|
disabled over exact signed outpoint privacy-preserving retrieval; per-
presentation issuer lookup prohibited (179–196); artifact
`../media/0203-envelope.json` (353B preimage, 424B binary) (217).

## 2. Bend implementation map

Explicit non-implementation: "NOT MODELLED HERE … W3C VC projection
(BRC-203)" (`certificates.bend:51-53`); zero hits for envelope/graph/
verify names repo-wide in `*.bend`.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Envelope parse (dup/noncanonical/unknown/limits) | **Absent:** no JSON layer | §1 unimplemented |
| Original-bytes verification | Primitives exist: binary parse (`certificates_real:787-788`), derived-key sig verify (`:579-611`), field reveal boundary (`:644`) | Substrate only, no envelope composition/verifier API |
| Graph compute/compare | **Absent** (no graph type/functions) | §123 substitution defense missing |
| verifyBRC52Envelope result | **Absent** | No verifiedDocument/errors taxonomy |
| Disclosure composition | Keyring prerequisites only: ≥48B values (`certificates:363-365`), master coverage (`:610-703`), verifier subset (`:739-756`) | BRC-52 checks, not §6 disclosure |
| Status evaluator | Absent (supplied-policy trust in certificates_real per 189 doc) | Privacy retrieval host-side |

GAP G5 verbatim in ledger: projection is ADAPTER duty explicitly not
implemented (`certificates.md:125-127,182`).

## 3. Correctness argument

Prerequisite keyring arithmetic (widths/coverage/subset) is sound
BRC-52 validation. Envelope invariants — byte preservation, graph
equality, derived-key-only verification path as public API, disclosure
separation, status taxonomy — have no code: a Bend "valid keyring"
verdict is consistent with arbitrary/missing VC envelopes.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | BRC-52 keyring predicates | No envelope/graph types |
| Vectors | keyring 48B-ok/47B-reject lanes, oracle **BRC-52** (not 203); no envelope/graph/status fixture, spec artifact absent | Prerequisite tier |
| General proof | Closed master-coverage + quantified empty-keyring reject + closed subset (`LAWS.bend:5300-5317`, subset uncited) | No envelope law |
| Kernel | No clause binds kernel beyond prerequisites; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `203/…` ("keyring coverage/widths; empty keyring
reject", `delivered-bounded`; assumption VC exchange host adapters,
scope validation narrower than spec) accurately scoped — title-overread
is the risk. Keep clause tier explicit.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Entire projection absent** (main finding, §2): JSON/b64 strict parse, DID conversion (depends absent 202 decoder), graph compute/compare, mechanism dispatch, 103 disclosure transport, status evaluator, relying-party validation (200–204).
2. Host: VC exchange protocols, JSON-LD processing, DID resolution, chain status queries.
3. Prereq trap: BRC-52 lanes must never cite as 203 envelope evidence.

## 6. Verdict

**Not implemented as BRC-203.** `delivered-bounded` covers only BRC-52
keyring validation prerequisites; signature-preserving VC envelope — the
BRC — absent. Cite keyring laws/fixture as BRC-52 evidence only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement envelope parser + graph comparator reusing certificates_real verifier (needs 202 DID decode first); bind spec artifact as fixture.
