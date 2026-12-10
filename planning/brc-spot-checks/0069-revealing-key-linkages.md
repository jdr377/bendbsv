# BRC-69: Revealing Key Linkages — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0069.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `123426e94870a41c9a20f28792e0091f1b44f01e73bd924839e1dfacd8a3de82`)
- **Normative dependencies read:** BRC-42 (shared point = HMAC key),
  BRC-43 (invoice), BRC-93/94 (correctness deferrals — Method 1 proof
  is BRC-94 Schnorr), BRC-72 (transit records — absent from BRC-69 itself).
- **Bend modules reviewed:** `pkgs/crypto/key_linkage.bend` (real crypto),
  `pkgs/protocols/linkage.bend` (structural claim binding).
  `key_protocols.bend` linkage surface is BRC-44 classification + BRC-84
  derivation — **not** BRC-69 evidence (different offset derivation).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**verifier-complete;
  Method-2 trust-based by design; prover extractors and `anyone` gap**).

## 1. What the BRC requires

Method 1: reveal root ECDH shared point `S = a·B` (compressed = HMAC key
for child derivation) (lines 17–21). Destroys BRC-2 confidentiality for
that pair across all protocols/keyIDs — MUST NOT be described as
confidentiality-preserving or scope-limited; BRC-94 proof verifies
correctness, doesn't reduce scope (19–21). Must never be used for
`self`; ineffective for `anyone` (privkey publicly 1) (23).
Method 2: reveal only per-invoice offset (HMAC output) under specified
protocol/keyID/counterparty; root secret stays hidden, but offset is
sensitive material and `anyone` breaks the argument (27–31).
Payload protection is BRC-72 transit-only (35). No JSON claim record in
BRC-69 itself (records are BRC-72's).

## 2. Bend implementation map

**Crypto layer** (`key_linkage.bend`, header `:30-68`):
Method 1 prove/verify — `schnorr_prove` (`:526`, verified) computes
`S=a·B`, returns bundle+proof; verifier checks both Schnorr equations
`zG == R+eA`, `zB == S'+eS` with `e=SHA256(A‖B‖S‖S'‖R) mod n`, all points
decoded/on-curve (`:302-429`); public entry `verify_counterparty_linkage`
(`:426`, verified). Child derivation from revealed S:
`derive_offset_from_shared_secret` = `HMAC-SHA256(SEC(S), invoice)`
(`:571-586`, verified `:585`). Method 2 consumption:
`derive_child_public_from_offset` (32B offset → tweak → `target+tweak·G`)
(`:588-605`). Self-linkage rejected at prover, public verifier, BRC-72
decrypt paths, and structural pre-dispatch — **except** raw verifier
variant hardcodes `reject_self=False` (`:421-424`, exported unguarded).

**Structural layer** (`linkage.bend`): claim-kind tags +
`CounterpartyClaim`/`SpecificClaim` context binding (kind gates →
`KindMismatch`), specific-record level/protocol/keyID context gates
(`:83-446` per research). Record-layer SEC check is prefix/length only —
off-curve points pass `record_ok`; full decode only in crypto layer.

`key_protocols.bend` contributes only BRC-44 classification (Linkage/
RootLinkage = private ops) — correct gate, no revelation.

## 3. Correctness argument

Method 1 is genuinely proven revelation: disclosed `S` is bound to
prover/counterparty identities by two Schnorr equations over the real
curve with fully validated points — forgery requires breaking Schnorr
soundness or ECDH. Method 2 has **no correctness proof by design**
(type-0 → `UnverifiedSpecificLinkage`, never conflated with ZKP;
envelope parser rejects type-0 payloads and types 1–255) — matching
BRC-93's trust-forcing design, but any "Method 2 verified" claim would
be false. Offset derivation matches spec example exactly.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Claim-kind/context binding gates (`linkage.bend`); type-level unverified marking for Method 2 | Record layer shape-only SEC checks |
| Vectors | Structural 12 lanes (cp/spc ok, self-linkage, kind mismatch, level/protocol/keyID mismatches, proof-type) + crypto 27-lane independent-oracle suite (`brc69-reject-self-linkage`, Method-2 offset consumption via BRC-97 type-0 lane) + catalog lane (self → `SelfLinkage`, wrong-kind) | Method-2 consumption indirect; no `anyone` lane |
| General proof | Quantified BRC-97 envelope laws (type-0-nonempty, unsupported types, bad bytes) + scalar/width boundaries (`LAWS.bend:14938-15029`); closed linkage shape laws (`:8501-8526`, header stale "arithmetic behind port") | **No quantified Schnorr/self-linkage/offset law** — crypto is fixture-tier |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `69/cl-069-claim-kind` is `delivered-bounded`
(assumption: method scope undecided here; identity auth host duty) but
cites **no** key-linkage fixture/law — under-evidences shipped crypto.
Coverage registry still `planned` (lag).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Method 2 unverified by design** (§3) — trust-forcing, spec-faithful.
2. **No standalone prover extractors:** no `getRootKeyLinkage`/`getKeyLinkage`
   equivalent; Method 1 fused inside `schnorr_prove`, Method 2 needs
   caller composition of S-extraction + offset derivation.
3. **`anyone` not rejected:** no generator-point check anywhere (searched);
   counterparty=G passes unless prover also G — contradicts spec :23/:31
   at library boundary; wallet policy assignment (ledger).
4. **`schnorr_verify_raw` bypass:** exported entry with `reject_self=False`
   while public verifier rejects self — guarded path is convention.
5. **Dead privacy gate:** `privacy_method_gate` defined, never called; no
   executable WARNING/scope enforcement for Method-1 disclosure (spec :21
   is documentation-only here). Stale law header similarly.
6. Capability clause under-cites shipped crypto (§4).

## 6. Verdict

**Delivered-bounded (verifier-complete; prover-API and `anyone` incomplete).**
Method 1 prove+verify and Method 2 offset consumption are real-curve
implemented and oracle-fixture-backed; Method 2 correctness is
explicitly trust-based by spec design; standalone extractors, `anyone`
rejection, and privacy gates are absent (adapter-assigned). The
bounded status is honest for the binding slice it names, but it
under-evidences the crypto that now exists — cite the key-linkage lanes.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add `anyone` (generator-point) rejection at prover/verifier entries;
  guard or remove `schnorr_verify_raw`'s self bypass.
- Add prover convenience extractors; bind `brc69-*`/`keylink_*` evidence in clause 69.
