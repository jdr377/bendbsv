# BRC-225: Animated-QR Air-Gap Transport (TKQR1) — Spot Check

> Follow-up on 2026-12-12. See [compiled coverage and remaining limits](../evidence/brc-wallet-baselines.md) for changes since this spot check.

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0225.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `6e456748f0b0df72be2e6c1e2a25a82222f7e197e9e19f3647cde77fe369eb5d`.
  Distinct from BRC-141 fountain — collector here must not credit there.)
- **Normative dependencies read:** BRC-141 (same module, different
  protocol — fence §5), RFC4648 §5 base64url.
- **Bend modules reviewed:** TKQR1 section of
  `pkgs/protocols/airgap.bend` (`parse_frame :1510`,
  `collect_add :995`, `collect_finalize :1068` — verified; defects traced
  per research lines).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded §§2–5 codec as claimed; collector exists unexercised with parser defects breaking round-trip — NOT conformant transport**).

## 1. What the BRC requires

Grammar `frame=PREFIX "|" tag "|" seq "|" total "|" chunk64`,
PREFIX TKQR1 case-sensitive, tag 16*lowerhex, seq zero-based<total no
leading zeros, total≥1 no leading zeros, chunk MAY empty only empty-
payload frame (31–42). Single line; canonical no trailing NL/ws decoder
SHOULD strip edges (47); parser MUST split exactly 5 fields after-4th-|
is chunk (48), reject field-count/prefix (49); no extensions (50). Tag
lowerhex SHA256(payload)[0:8] identical every frame, not authenticator
(54–60). Chunk RFC4648§5 base64url **including padding**, encoders MUST
pad, decoders MUST accept padded SHOULD unpadded (64–66); independent
each (67). Encode max_chunk>0 else fail loud (73); empty→single `…|0|1|`
(75); raw slicing total=ceil(len/m) byte boundaries (76–80). Collector
any-order/duplicate; first-seen tag/total mismatches MUST fail (88–91);
complete iff total≥1 missing empty MUST NOT emit early (94–95); finalize
MUST name missing indices (98), concat order (99), recompute tag require
equal mandatory gate (100–103). Fail-loud table (107–119). Guidance 800B
default (123), QR byte-mode MUST (125), presentation out scope (127).
Interop byte-identical + round-trip shared vectors sole oracle (133).
Tag not auth payload layer integrity (204), no confidentiality (205),
MUST NOT partial (206), SHOULD bound total reject seq≥total (207).

## 2. Bend implementation map

Header claims boundary + pure collector/encoder, transport disclaimed,
4096 cap local (`airgap.bend:20-56` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Encoder/tag | `frame_tag` first8 SHA256 (`:547-548`), padded b64url (`:567-568`), empty single (`:616-621`), ceil/split (`:560-614`), m=0 BadChunkSize (`:628-636`) | ✓ shape |
| Parser | `parse_frame :1510` (verified) edge strip, exactly-5 (`:1500-1508`), TKQR1 check (`:1474`), tag len (`:864`), seq<total (`:1408`), total 0/>4096 reject (`:1431-1432`) | **Defects below** |
| Collector | `collect_add :995` (verified) first-seen Tag/TotalMismatch, dup replace (`:892-1002`); `collect_finalize :1068` (verified) concat order + tag re-verify (`:1035-1075`); missing helper (`:1101-1108`) | Exists, **zero fixture/law/capability coverage** |
| Defect 1: leading-zero | `leading_zero_inner` flags **any** non-final 0 (`:721-728`) → valid `"100"`/`"101"` seq/total rejected | **Breaks encode→decode round-trip** (37–38) for common totals |
| Defect 2: tag case | `hex16_step` accepts uppercase A–F (`:782-807`) vs lowercase-only (36,58) | Non-canonical accepted |
| Collector divergences | Dup ingest decrements cap (`:958-970`) vs idempotent (91); finalize missing = payload-less MissingSlots (`:1054-1059`) vs MUST name indices (98, helper unwired); tag fail returns TagMismatch vs defined CrcMismatch (`:1043-1048` vs spec `:127`); collect_add no seq<total on constructed frames (parse-only) | §6 divergences |
| Cap asymmetry | Parser total≤4096 local; encoder uncapped (`:616-626`) | Round-trip break >4096 |
| Transport | Ports camera/screen/peer Unavailable (`:45-56`); header no-render/cadence/IO (`:27-30`) | Host duties correct |

Later BEEF/ECDSA payload helpers (`:1514-1570`) are payload-layer, not transport.

## 3. Correctness argument

Frame grammar/tag/chunk math correct for small inputs (hello lane).
Soundness fails at spec interop points: leading-zero defect rejects
canonical encoder output for totals containing interior zeros (round-trip
MUST 133 violated in common case), uppercase tags accepted contrary to
lowercase MUST, duplicate-capacity + missing-naming diverge §6.
Collector logic otherwise (first-seen binding, completeness gate, ordered
concat, tag re-verify) is structurally right but entirely unexercised.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed frame/collector records | No transport types |
| Vectors | encode-hello/parse-done/bad-tag/bad-seq/field-count/bad-chunk/interior-space; **no collect_add/finalize case in runner/fixtures**; spec Vectors A–D not reproduced (hello uses m=64/1-frame vs Vector B m=8/2-frame) | §§2–5 boundary only |
| General proof | Closed frame laws (`LAWS.bend:9297-9319,9824-9825` header concedes decoder-side); **no quantified TKQR1 law** (sole quantified is payload byte-domain, not frame/collect) | Collector proof-zero |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `225/…` ("§§2–5 frame layout, b64url bytes, parsed
boundaries", `delivered-bounded`; assumption "vectors cover frame boundary")
accurate narrowly — §§6–9 (collector/fail-loud/rendering/interop) unclaimed
in capability though ledger marks §6/§7 in-scope (`airgap.md:42-47`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Parser defects** (main finding, §2): leading-zero round-trip break, uppercase tag acceptance, cap asymmetry.
2. **Collector unexercised + divergences** (§2): dup-capacity, missing-naming, CrcMismatch naming, constructed-frame seq check.
3. Host: QR byte-mode rendering, camera capture, animation cadence/screen/peer IO (ports typed).
4. Payload authenticity/confidentiality application-layer duties (204–205) — BEEF/ECDSA helpers separate, never transport credit.

## 6. Verdict

**Accurate only as bounded §§2–5 frame codec. Not conformant animated-QR
transport** until parser fixed, collector vectors (empty/multi/mixed/
missing/final-tag) pinned, host QR ports wired. Cite frame lanes only;
141 collector cross-credit strictly forbidden.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix leading-zero (only first char zero with len>1), lowercase-tag rejection, dup-capacity idempotence, MissingSlots naming, CrcMismatch error.
- Add collector fixture lanes + Vector B m=8 case; bind under clause (extend to §§6–7).
