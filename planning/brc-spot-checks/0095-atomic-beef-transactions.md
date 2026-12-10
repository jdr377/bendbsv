# BRC-95: Atomic BEEF Transactions — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0095.md`
  (80 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `fd78fbab40717284461b165484767d534c9baf5804716bd41b06f2f7ef83ae18`)
- **Normative dependencies read:** BRC-62 (V1 `0100beef` semantics),
  BRC-96 (V2 `0200beef` — extension beyond 0095 text, §5).
- **Bend modules reviewed:** `pkgs/transactions/atomic_beef.bend`
  (`atomic_parse :436`, `atomic_serialize :439`, `verify_atomic :617`
  — verified); production surface `verify_atomic_spv` in
  `pkgs/merkle/spv_package.bend:531-539`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded; strongest
  evidence in this batch, with two-surface and V2-extension caveats**).

## 1. What the BRC requires

Atomic BEEF = BEEF variant tied to a **single subject transaction**;
unrelated transactions disallowed (7–9). Wire: `01010101` (29–37) ‖
32-byte subject TXID (32) ‖ standard BEEF (`0100beef` example 73–80).
Inclusion (39–45): each record is subject or ancestor required to
validate its inputs. Validation (51–63): (1) extract subject TXID —
fail if subject absent or unrelated present; (2) contain *all* needed
ancestors recursively "up to the point where each input can be
confirmed with a Merkle proof", nothing outside subject's graph;
(3) mined records carry BUMP, roots verified vs local header service;
(4) complete only with all transactions incl. script evaluations +
proofs. Named errors (65–71): exactly **Missing Subject Transaction**
and **Unrelated Transactions**. Text silent on: truncation/trailing,
duplicates, ordering, count limits, V2 bodies.

## 2. Bend implementation map

| Wire/rule element | Bend definition (`file:line`) | Notes |
|---|---|---|
| Prefix `01010101` + 32B subject | `prefix_ok` exact (`atomic_beef.bend:385-390`); split take/drop 4/32/36 (`:416-424`); len<36 ⇒ `Truncated{}` first (`:426-437`) | Short bad-prefix reports Truncated, not BadPrefix (precedence local) |
| Inner BEEF dispatch | V1 iff `[1,0,190,239]` else V2 path (`:406-414`); checked deserialize exact-remainder (`beef_wire.bend:483-507,1094-1118`) | V1→V2 projection preserves bumps/order/indices (byte-lossy layout) |
| Serialize | `[1,1,1,1]‖subject‖serialize_v2(inner)` (`:439-440`, verified) | **Always V2**; subject len/content unchecked on emit side |
| Duplicates | `build_index` ⇒ `DuplicateTxid{}` pre-subject (`:197-226`) | Precedence local (cell §5) |
| Subject presence | Seed vertex missing ⇒ `MissingSubject{}` (`:588-593`) | Any vertex kind seeds (incl. txid-only/agreement — see gaps) |
| Ordering/spends | `ordered_spends` in serialized order + outpoint tracking (`:512-547`) | Before closure walk |
| Ancestor closure | Fuel DFS from subject; stop at bump-verified (`Spv.VerifiedHeaderChain`); txid-only/absent parents need caller `known` else `MissingDependency{}`; raw-parent vout range (`:264-367`) | Implements S6 "up to Merkle proof" cut literally |
| Unrelated = outside closure | Any unvisited record ⇒ `UnrelatedTransaction{}` (`:481-510`, runs last) | Missing-ancestor error wins precedence — local |
| Status trichotomy | Unverified bump⇒`AtomicUntrustedAnchor`; 0 anchored⇒`AtomicStructural`; else `AtomicVerified` (`:460-496`) | `verify_atomic` Done can carry Structural/Untrusted — acceptance = status inspection (CLI maps to missing-context) |
| Production gate | `verify_atomic_spv`: `graph_verify` (known=∅) first, then atomic closure, then value/script (`spv_package.bend:513-539`) | Stricter: agreement/txid-only ancestors rejected; raw parents everywhere |

Errors observed beyond spec's two (BadPrefix/Truncated/Duplicate/
MissingDependency/OutOfRangeVout/Bump*/Inner) are defensive taxonomy;
`Trailing{}` constructor (`:53`) is **never constructed** (surfaces as
`Inner{Trailing{}}`) — dead arm, CLI still maps it.

## 3. Correctness argument

Closure-equality is the core invariant: DFS from subject following
input refs, terminating at PoW+BUMP-verified records, must visit
exactly the record set minus terminal ancestors' excluded parents —
any record outside visited set is unrelated by definition (S4/S6);
any needed-but-absent parent fails MissingDependency (S6 completeness);
seed absence is MissingSubject (S5). BUMP authentication delegates to
shared SPV machinery (strict PoW in `verify_atomic`, linkage-only in
fixture entry — must not quote linkage lanes as PoW evidence, §4).
Ordering/double-spend pre-pass ensures serialized topology spends only
earlier outputs, matching graph semantics.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Checked inner codec (exact remainder, count narrowing), closed error/status taxonomy | No count caps beyond natural exhaustion; DFS fuel exhaustion masquerades as MissingDependency |
| Vectors | Wire lane 27: lanes1–21 linkage-only (synthetic headers) incl. verified/untrusted/agreement/diamond-extract/duplicate/missing-subject/bad-bump/forged-bump/bad-root; lanes22–23 **published BRC-95/62 example PoW pair V1+V2** (block 814435 header, AtomicVerified); lanes24–27 ten-input, reversed-topology, duplicate-input-reject, synthetic-fail-PoW (proves 1–21 linkage-only). SPV-package suite: multi-hop V1/V2 atomic, proof-heights atomic V1/V2, sparse atomic + tampered-bump | PoW claims rest only on lanes22–27 + spv suite; README lane count stale (21 vs 27); lanes9/10 duplicate |
| General proof | Exactly 1 closed law: `missing_subject` (`LAWS.bend:2301-2303`); section header candid: deep lanes "exceed isolated-law budget", scratch probe not retained evidence | No quantified closure/roundtrip law |
| Kernel | Not re-run here; manifest `delivered-bounded` | Inspection-level verdict only |

Repo cross-check (**citation lag**): clause `95/atomic-beef`
(`delivered-bounded`; assumptions: no tx execution, SPV-input completeness
caller's assertion) cites 8 *linkage* lanes + wrong law (BEEF-V1 minimal
roundtrip), omitting PoW lanes22–23/24–27 and the actual atomic law.
One lane also exercises agreement acceptance (`atomic-agreement`
Structural) that production `verify_atomic_spv` rejects — surfaces differ (§5).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Two acceptance surfaces** (main caveat): standalone `verify_atomic`
   honors caller `known` agreement + returns Done w/ Structural/Untrusted;
   `verify_atomic_spv` rejects both regimes. Claims must name surface;
   `library.bend:168` capability text accurate for package surface only.
2. **V2-in-Atomic beyond literal text:** 0095 shows only `0100beef`;
   V2 acceptance defensible via BRC-96 + TS interop + paired PoW lanes,
   but not derivable from 0095 alone. Serialize always V2, no V1 emitter.
3. **Subject-mismatch classes:** txid-only subject ∉known ⇒
   MissingDependency (not MissingSubject); ancestor above verified bump
   ⇒ Unrelated (spec-conformant per S6 cut, stricter than naive reading);
   duplicate subject ⇒ DuplicateTxid precedence.
4. **Partial range check:** `OutOfRangeVout` only vs raw in-BEEF parents;
   known/txid-only parents unchecked; verified records' inputs unchecked.
5. **Dead `Trailing{}`** + serialize-side subject unchecked (can emit
   unparseable bytes); no roundtrip law.
6. **Evidence thin spots:** single closed law; citation lag (§4);
   duplicate lanes; stale README count.
7. EF interplay: none (correct per spec silence; EF inside BEEF rejects in inner parser).

## 6. Verdict

**PASS (bounded) — conformant with BRC-95 as implemented, consistent
with `delivered-bounded`.** Wrapper, both spec-named errors, recursive
closure to Merkle-proof termination, and BUMP/header verification map
to code; evidence is fixture-driven (27 wire lanes incl. published
example PoW pair + spv-package atomic suite) with honestly stated
assumptions. Quote with verbatim assumptions, name the surface
(standalone vs `verify_atomic_spv`), and rest PoW claims only on
lanes22–27/spv suite — never linkage lanes1–21.

## 7. Suggested follow-ups (separate tasks, not done here)

- Re-cite clause 95 to PoW lanes + `missing_subject` law; refresh fixture README count; dedupe lanes9/10.
- Remove or construct `AtomicError.Trailing{}`; validate subject on serialize; add quantified closure law if budget allows.
