# BRC-63: Genealogical Identity Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0063.md`
  (273 lines prose, almost no RFC-2119 keywords; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `11a3e31f1cdda0024eb2ab2c4f6219648c16785d5a0a6bec586d7167157f813f`)
- **Normative dependencies read:** BRC-52 (certificate substrate the
  filed clause actually exercises).
- **Bend modules reviewed:** `pkgs/protocols/certificates.bend` +
  `certificates_real.bend` (generic single-certificate machinery;
  genealogical search: only a header citation at `certificates.bend:11-20`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT implemented as a
  genealogical protocol; generic BRC-52 substrate only**).

## 1. What the BRC requires

GEDCOM as versioned identity dossier: each version independently
authenticated with signature levels, timestamped snapshots forming a
chronological archive (lines 38–44). Verification via longest unbroken
ancestor chain / LCS across GEDCOM versions (46, 146). Hash-dependency
signing loop: individual signs GEDCOM → parents integrate child's hash,
sign, return → child incorporates parent's signed hash, resigns;
replicated across generations (56–62). Proof of Ancestor via on-chain
lineage encoding (140–144). Identity verification via Merkle proofs of
field subsets corroborated by family trees; PKI-signed certificates;
deterministic hash chains (82, 90). Selective disclosure via
context-dependent signing identities (68–76). Duties: GEDCOM
creation/management with validation, attestation collection + version
traversal, cross-verification against reliable sources (165–249).

No certificate-parent field or chain format is defined anywhere — the
signing loop is described in prose only.

## 2. Bend implementation map

| Spec mechanism | Bend disposition |
|---|---|
| Certificate record (generic) | `Certificate{type,serial,subject,certifier,revocation,fields,signature}` — exactly BRC-52's 8 fields, no parent/version/GEDCOM/dependency fields (`certificates_real.bend:36-46`) |
| Widths/on-curve keys | Enforced in generic layer (`certificates.bend:786-808`; `_real` preimage checks) — the only thing the filed clause evidences |
| Sign GEDCOM / parent↔child hash exchange (line 62) | **Absent as genealogy.** Generic single-cert ECDSA sign/verify exists (BRC-52 doc); `child_priv` identifiers are BRC-42 derivation children, not genealogical children |
| Longest unbroken chain / LCS (46, 146) | **Absent** — no LCS/longest-chain function in `pkgs/` (search-verified) |
| Hash-dependency graph / dynamic edges / circular-version resolution (56–60) | **Absent** — no version type, dependency graph, or resolution |
| Proof of Ancestor (140–148) | **Absent** — trust is caller-supplied single-certifier list membership (`certificates_real.bend:125-130`) |
| Merkle-subset portfolio proofs (82) | **Absent** — `ProofRequest` is field names + verifier key only (`certificates.bend:545-546`) |
| Selective disclosure (68–76) | Generic BRC-53 reveal exists (see 0053 doc); GEDCOM hash could ride as opaque field, nothing interprets it |
| Trust graph/storage/chain source | Typed `Unavailable` ports (`certificates.bend:311-321`) |

Ledger is explicit: "No genealogical link types, derivation or
verification are implemented… GAP G3" (`certificates.md:116-119`).

## 3. Correctness argument

There is no genealogical semantics to argue about: no linkage type to
validate, no chain to traverse, no LCS to compute. The only correct
statements available are generic BRC-52 ones (shape/on-curve/signature —
see 0052 doc), which the filed clause's evidence actually exercises
despite its BRC-63 label. Chain completeness is untestable in-library
because trust is a caller-supplied list and ancestors are never fetched.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Generic certificate record/validators (BRC-52) | No genealogy representation exists |
| Vectors | Cited lanes `certificate-type-ok`, `identity-key-uncompressed` — provenance cites **BRC-52**, not BRC-63 (`contract_fixtures.jsonl:9,18`) | Evidence is generic-cert evidence re-badged |
| General proof | Closed identity-key shape law + 1 quantified nonbyte law (`LAWS.bend:5276-5342`) | **No law touches genealogy** (no types exist to quantify over) |
| Kernel | Reflexivity proofs for generic laws; manifest `fully_conformant: false` | Inspection-level verdict only |

Repo cross-check: clause `63/genealogical-certificate-validation` is
`delivered-bounded` ("fields, identity keys, serial widths, non-byte
rejection"; assumption: trust-graph storage host). Accurate only for
that generic slice — every distinctive BRC-63 mechanism is absent.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No genealogical chain validation at all** (main finding): no
   parent/child linkage type, traversal, cycle/version resolution, LCS.
2. **Completeness untestable:** trust = caller list; ancestors never fetched.
3. **Shape-only cited layer:** `identity_key` checks compressed shape;
   cited law's accepted key `[2,4,4,…]` need not be on-curve.
4. Host duties: trust-graph storage, revocation chain source,
   network/storage/UI (typed unavailable ports).

## 6. Verdict

**Not implemented as a genealogical protocol (delivered-bounded generic
BRC-52 substrate only).** The status is accurate only for its narrow
clause text (fields/keys/widths/non-byte rejection). GEDCOM files,
versioning, the hash-dependency signing loop, LCS ancestor proof,
Merkle-subset proofs, and the trust graph are all absent — ledger GAP G3.
No BRC-63 conformance claim is supportable. If genealogy is ever
required, the parent-pointer/version types + chain verifier are new builds.

## 7. Suggested follow-ups (separate tasks, not done here)

- Retitle clause 63 to name the generic-cert slice (or bind genuinely
  genealogical lanes once types exist).
