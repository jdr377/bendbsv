# BRC-212: Compact Wallet Feature Flags in `getVersion` — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0212.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `00687599af3b6b74ccb69bc2d9fe871990bbf7db9746c07858a783d85a09efed`)
- **Normative dependencies read:** BRC-205 version attributes (outer
  grammar — loader adapter, §5), BRC-100 getVersion (execution absent).
- **Bend modules reviewed:** decoder in `pkgs/protocols/features.bend`
  (`decide_flag :830` — verified; alphabet/registry `:381-436,812-831`
  per research). **Not** in interface100 getVersion execution.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL decoder only; no emitter, no getVersion wiring, no laws**).

## 1. What the BRC requires

One BRC-205 attribute `brc212`, 1–256 chars; omission≠no features
(40–51). LE base64url digits, 6 flags/char, index i at floor(i/6) bit
i mod 6 (61–73). Sender MUST set exactly advertised, MUST omit when none
(75–80). Reader MUST out-of-alphabet⇒attribute-absent (others usable),
beyond-length clear, trailing A accepted, unknown ignored (82–87).
Semantics: flag-or-equivalent-attribute suffices; clear≠proof-unsupported;
set≠authorization; MUST NOT encode balances/grants (121–132). Registry
0–3 (brc207-color=4, brc207-color-attested=1, brc175-offline=2,
brc177-nosend=2), 4+ unassigned (138–144); allocation (148–154). 30B
SHOULD budget (158–166); privacy MUST NOT send flags analytics/logs
(172–174); conformance incl 205 generic failures (180–199).

## 2. Bend implementation map

| Requirement | Bend disposition (`features.bend`) | Notes |
|---|---|---|
| Decode math | Alphabet (`:381-382`); `flag_is_set` floor/mod (`:812-813`); `decide_flag :830` (verified): alphabet + 1..256 → FlagInvalid (`:815-831`) | Exact decode |
| Registry pins | Indexes 0..3 + names (`:416-436`) | ✓ |
| Encoder/emitter | **Absent:** no encode/emit search hits | Sender MUSTs unimplemented |
| getVersion wiring | **Absent:** interface100 execution unsupported all-28 (host_call); Req/Resp schema only; version validator BRC-100 shape no brc212 (`interface100:60-64,492-522,2051-3109` per research) | Hypothesis confirmed |
| Flag-or-attribute consumer semantics | Untouched (ledger AMBIGUITY `:65`, adapter fallback `:88`) | Clear≠unsupported unenforced |
| Outer 205 grammar (dup/percent/generic fail) | Loader-adapter (ledger `:52,54,69`) | Attribute-absent composition missing |
| Laws | **None cite decide_flag** (grep LAWS: no matches); `law_refs:[]`, `validated:false` recorded | Evidence gap |

## 3. Correctness argument

Bit-extraction arithmetic is correct by construction (index decomposition
matches spec). Reader robustness rules (absent-on-invalid composition,
beyond-length clear) are partially in decoder (length/alphabet gates)
but attribute-level absent semantics requires 205 loader composition
that doesn't exist in Bend path; emitter-side exactness (set exactly
advertised, omit-when-none, 30B budget) wholly unimplemented.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed flag decision | No emitter/attribute types |
| Vectors | ft-flag-set/clear/invalid(`+` rejected) 3 lanes | Decode predicates |
| General proof | **None** (no decide_flag law) | Zero proof tier |
| Kernel | `kernel_refs:0` implicit; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `212/…` ("decoding: b64url, 6b/char LE, 1..256,
unknown clear", `delivered-bounded`; assumption registry pins) accurate
for decoder slice. Capabilities validated:false inconsistent w/ fixtures — fix flag.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No advertising path** (main bound, §2): wallet getVersion emission host-side; consumer flag-or-attribute semantics adapter.
2. No laws (§4) — add decode boundary laws.
3. Privacy (no analytics) host duty; 205 loader composition adapter.

## 6. Verdict

**PARTIAL (delivered-bounded decoder).** No claim for end-to-end
getVersion flag advertising or consumption. Cite decode lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add encoder + omit-when-none + budget checks; wire into getVersion adapter with 205-composition lanes.
- Bind decide_flag laws under clause 212.
