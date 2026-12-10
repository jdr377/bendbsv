# BRC-217: Authenticated 1Sat Inscription — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0217.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7382822bf82d0cfd226daf9f3b6ec460da4927bf7c9985cbd291e4c479e602f2`)
- **Normative dependencies read:** BRC-160 envelope (doc 0160 — coupled
  path), BRC-52 identity binding (out of scope, 27,45).
- **Bend modules reviewed:** `pkgs/protocols/inscriptions.bend`
  (`transcript_check :1364`, `verify_author :1627` — verified) +
  coupling in `ordinal_validate.bend:334-342,590-640` per research.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded verifier delivered/transcript+checked-author clauses accurate; builder/R4/R16/isolated validity external — strongest trio member**).

## 1. What the BRC requires

One output exactly 1 sat `<lock><envelope>OP_RETURN<metadata?><author?>`;
lock before envelope, ≤1 OP_RETURN (74–80). OP_RETURN bare `0x6a` MUST NOT
OP_FALSE OP_RETURN (84,93); executed prefix single true stack item R4 (95);
SHOULD relay-confirm pre-funding R5 (99). Metadata MAP immediately after
OP_RETURN no leading pipe; verifier MUST NOT require unlisted keys (111).
Author order `[pipe iff prior] PUSH(AIP) PUSH(address) PUSH("BITCOIN_ECDSA")
PUSH(65B raw sig) PUSH("-1")`; address before algorithm (1Sat order),
sig MUST NOT b64, selector ASCII `-1` (130–134,160). Signed range raw bytes
before author delimiter incl 0x6a excl pipe+author pushes; pipe ambiguity
named failing case (138–145,263). BSM `VARINT(24)‖"Bitcoin Signed
Message:\n"‖VARINT(len(M))‖M` double-SHA256 low-S recoverable header
0x1b..0x22 compressed SHOULD (149–156); nonce unpredictable/non-repeating
RFC6979 RECOMMENDED R19 (156,197). Verifier MUST locate author structurally
(not AIP scan), fail closed header outside range/r,s∉[1,n−1]/s>n/2/failed-
identity recovery; reject OP_FALSE OP_RETURN even if sig verifies
R14/R15/R17 (164–173,192–195). Builder minimal pushes exactly one envelope
R16 (194); value exactly1 R18 (196). R1–R19 (179–197).

## 2. Bend implementation map

Header distinct 160/217/370 validators; AUTHENTICITY contract one bare
return stranded rejected from-end walk signed-range incl 6a excl pipe
header/r/s/lowS (`inscriptions.bend:17-50`); non-goals no Base58Check
decode/script R4/AIP scan (`:64-72`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Transcript parse | Errors (`:90-105`); `transcript_check :1364` (verified): stranded/>1-return reject (`:1286-1311`), selector-first from-end `"-1"` walk (`:1248-1253`) | Structural locate ✓ not scan |
| Checked recovery | Header range, r/s/low-S gates (`:1527-1558`); R-recovery r⁻¹(sR−zG) (`:1427-1431`); ECDSA verify + recovered==claimed (`:1513-1558`); address Base58Check(0x00‖HASH160) (`:1503-1504`); `verify_author :1627` (verified) envelope→transcript (`:1604-1628`) | Real crypto core |
| BSM framing | Helpers (`:878,916`) VARINT24+msg double-SHA in recovery path | ✓ |
| Builder/author signing | **Absent:** no signing fn (verifier only); RFC6979 nonce duty creator-side R19 | Creation host-side |
| R4 execution / relay | Deferred script-engine port Unavailable (`:615-618`); legacy recovery port Unavailable historical superseded (`:607-610`) | Execution external |
| R16 minimal pushes | **Counted never enforced** (`:42-43`) vs builder MUST (194) | Divergence |
| R18 sat=1 isolated | Only coupled ordinal_validate path (amount bytes→envelope→parent spend→verify_author `:590-640`); inscriptions module no sat arithmetic (`:77-79`) | No pure-217 entrypoint |
| Live indexer order/relay | Outstanding per spec (280) | Host duties |

Ordinal coupling: `issuer_check=verify_author` (`ordinal_validate:334-342`),
header admits linkage-not-Script-validity (`:637-640`) — same pattern as 160.

## 3. Correctness argument

Verifier equalities are exact: signed-range byte slicing (incl 6a excl
pipe), BSM double-hash, header/r/s/low-S fail-closed gates, recovery
r⁻¹(sR−zG) + address equality, stranded/double-return rejection,
OP_FALSE-OP_RETURN rejected by stranded logic even with valid sig.
Builder-side MUSTs (minimal pushes counted-only, single envelope emission,
RFC6979 nonce unpredictability, relay pre-check) are unverifiable in
verifier-only codeR4 stack semantics deferred to script engine.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed transcript/verified-author records, two clauses | No builder types |
| Vectors | Transcript Case A/B stranded reversed bad-selector (160/217 oracles) + checked-author published vectors exact address:SEC:digest Case A/B + pipe-in-range/wrong-author/changed-content mismatches (BRC-217 oracle rev99ee) | Recorded, not re-run here; old recovery-port lane now legacy-only |
| General proof | Closed Case-A/stranded laws (`LAWS.bend:6378-6400` "no universal claim"); checked clause cites fixtures only no law; no quantified 217 law | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clauses transcript + checked-author both `delivered-bounded`
(assumption inclusion/Script/third-party separate) accurate at verifier scope;
separation stated in capabilities (`:12417-12420`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Builder absent** (main bound, §2): author signing/RFC6979, minimal-push emission enforcement, relay pre-confirm.
2. R4 execution + R18 isolated validity external (§2); identity-to-person is 52/202 scope.
3. Host: inscription creation wallet, script engine, indexer discovery.

## 6. Verdict

**Bounded verifier delivered — strongest of trio, still not complete.**
Transcript parsing, stranded rejection, checked BSM recovery/address
binding vs published Case A/B pass/fail are real. Builder, R4/R16
enforcement, isolated 1-sat validity, live-indexer/identity external.
`wire_compatible:false/quantified:false/fully_conformant:false` correctly reflect.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add builder (minimal pushes + RFC6979 sign) with Case A/B emission lanes; enforce R16 in builder checker.
- Extract isolated sat=1+envelope+author entrypoint from ordinal coupling.
