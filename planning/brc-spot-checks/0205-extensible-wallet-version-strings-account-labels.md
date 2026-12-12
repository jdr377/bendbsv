# BRC-205: Extensible Wallet Version Strings and Account Labels — Spot Check

> Follow-up on 2026-12-12. See [version parsing and limits](../requirements/features.md) for changes since this spot check.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0205.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `98c508f8555c3c000ae3620b53f5eb46fdfcdcf539c6d8f8b8f90db1efe905ea`)
- **Normative dependencies read:** BRC-100 getVersion (shape extended),
  BRC-212 feature flags (attribute consumer, doc 0212).
- **Bend modules reviewed:** base validator in
  `pkgs/protocols/features.bend` (`decide_version_string :739` —
  verified; helpers unwired §2); live validator
  `version_shape :2051` in `interface100.bend` (verified, **rejects
  extended strings**).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial base-only; decide rejects normal extended strings, attribute helpers dead code, account-label absent**).

## 1. What the BRC requires

Extends getVersion `{version}` shape unchanged, limit 30→2048B; optional
metadata not auth/negotiation/permission (9,21). Grammar
`vendor-major.minor.patch; key=value; …` ABNF (33–51); base 7–30 ASCII,
**last** hyphen separates vendor/version (55); SemVer core no leading
zeroes/prerelease/build (56). Complete ≤2048B, ≤24 attrs, key 1–64B,
decoded value 1–256 UTF-8B, unknown included in limits; omit rather than
truncate (57). Keys lowercase case-sensitive ≤once (repeat invalidates
whole section), order meaningless (58). Exactly one SP after nonterminal
`;`, no spaces around `=`, no leading/trailing ws/tabs/folding/quotes/
backslash; final `;` optional readers mandatory senders-with-attrs
(59–60). Encoding UTF-8 outside unreserved percent `%HH` upper, `+`
literal-plus (64). Split ASCII before decode exactly once, reject
malformed/lowerhex/encoded-unreserved/invalid-UTF8 no JSON/HTML unescaping
(66). Parse bound first, base then attrs; any failure⇒all attrs unavailable
(valid base usable); >2048/invalid base⇒no metadata; parse≠auth failure
(70). Unknown ignored post-validation; known failing own semantics absent
others usable; never display raw/unknown label (72). Legacy opaque no
guessing (74). account-label sole initial ≤1, decoded+NFC 1–128 UTF-8B
(82–84,109); sender MUST NFC; consumer absent if non-NFC/Cc/separators≠
U+0020/bidi controls/lead-trail space/no non-CM Z non-default-ignorable
(Unicode17) validate never trim/repair (87); no PII/secrets/history;
omission≠locked (89); current-only may change w/o base change, no writeback
(91). Consumption SHOULD on-used-connection MUST NOT probe all/unlock/
prompt/key-retrieve (97); discard disconnect/account-change/sign-out/
switch, ignore late retired (99); render untrusted plain text bidi-isolated
never HTML/MD/URL/code (103); MUST NOT analytics/logs default (105).
Future attrs `brc<num>-<name>` spec requirements, no reinterpretation,
`p ` hints only all 28 mandatory (111–121). Conformance table + boundaries
2048/2049, 24/25, 256/257, 128/129 (149–173).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Live getVersion validator | `version_shape :2051` (verified) 7–30B no-controls + vendor lower/digit/hyphen `first` hyphen transition (`interface100:1912-1930` per research); patch non-digit⇒VerBad (`:1960-1965`) | **Rejects spec-valid extended + multi-hyphen vendors** (`wallet-brc100-1.0.0` fails) — stricter BRC-100 base |
| features decision | `decide_version_string :739` (verified): total≤2048 AND `base_ok`+`base_shape` only; `base_ok` reimposes 7–30 on **whole input** (`:343-538,739-740`) | **>30B extended strings rejected outright** — tighter than clause |
| Attribute helpers | Exist (pct_ok/key grammar/dup/last-hyphen `:301-783` per research) but **never invoked by decision** (ledger ADAPTER `:45-49`; decoded≤256 GAP `:50`) | Dead code w.r.t. decision |
| account-label | **Absent repo-wide** (string only backlog.json) — no decode/NFC/Unicode17/strip-path | Initial attribute unimplemented |
| Sender/consumer rules (freshness/privacy/rendering/unknown semantics) | Absent (getVersion execution unsupported per 0100 doc; features not imported by interface100) | Wallet behavior host-side |

## 3. Correctness argument

Base grammar fragments (last-hyphen helper exists, SemVer leading-zero
reject lane) are correct in isolation. Composition fails twice: live
validator uses first-hyphen + 30B cap rejecting spec-valid extended
strings, and features decision caps whole input at 30B so attributes
can never pass — helpers' correct pct/dup logic is unreachable. No
path accepts a conforming BRC-205 string with attributes.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Base-shape predicates both modules | No attribute/label types wired |
| Vectors | 5 base-only lanes (ok/too-long/empty-vendor/leading-zero/bad-tail), spec-text oracle; **none** of attribute/label/boundary cases (149–173) | Base tier only |
| General proof | 2 closed laws example ok / leading-zero reject (`LAWS.bend:7741-7744`); no quantified law | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `205/cl-205-version` ("base grammar, key/value
section, 2048 cap", `delivered-bounded`; assumption dup/global caller-state)
overstates decision (helpers unwired, whole-input 30B cap contradicts
2048). `fully_conformant:false` correct — bound tighter than stated.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Extended acceptance broken** (main finding, §2): fix decide to split base/attrs, apply 7–30 to base only, invoke helpers; align live validator (last-hyphen, 2048).
2. **account-label absent** (§2): decode-once pct, UTF-8 strict, NFC + category/bidi/space validation (Unicode 17) entirely owed.
3. Host: getVersion emission on used connection, snapshot discard rules, plain-text bidi rendering, privacy non-logging.

## 6. Verdict

**Partial, base-only. Not conformant as wallet getVersion producer or
consumer parser.** `delivered-bounded` accurate-ish but tighter than
stated. Cite base lanes only; attribute/label claims unevidenced.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire attribute validation into decide_version_string + conformance table lanes (2048/24/256/128 boundaries, Café NFC, double-encoding).
- Replace live version_shape with features decision (last-hyphen + split).
