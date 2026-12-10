# BRC-173: Bitcoin Script to and from Bitcoin BASIC (Compiler/Decompiler) — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/scripts/0173.md` (421 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `e13f91c30f16ec80a209cf170b61cd1e168a2abf643147c9309d6a21037a50ce`)
- **Normative dependencies read:** BRC-15 `.basm` + BRC-106 ASM (**distinct
  grammars below BASIC**, 49–61; trap §5), BRC-171 `DIM` width.
- **Bend modules reviewed:** `pkgs/protocols/basic.bend`
  (`expression_script :555`, `compile_expression :586`,
  `decompile :670` — verified). `.basm` in `asm.bend:700-985` fenced.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE (bounded): faithful parser + table + one-shape compile/decompile profile; general compiler/decompiler absent**).

## 1. What the BRC requires

No runtime; constructs emit opcodes or resolve compile-time (85–87).
Dialect MUSTs: LET/assignment, both IF spellings byte-identical, VERIFY,
unrolled FOR, `DIM name%w/name$w` (1..75 state-layout only), SPLIT,
line numbers, `&H` literals (91–105); decompiler must not emit
unparseable (107–108). 35 opcode correspondences MUST use; `=`
(OP_NUMEQUAL) ≠ SAMEBYTES (OP_EQUAL) (112–146). MUST balance branch
stacks (152–154), unroll+bound loops (158–160) — MUST NOT invent loop
recovery in decompile (163–164), DIM width=script width rebuild-by-name
(168–179), refuse inexpressible (183–190). Decompiler MUST work foreign
scripts, modify nothing, report stack loss (200–210); round-trip MUST
semantic-identical, SHOULD byte-identical (309–315).

## 2. Bend implementation map

| Requirement | Bend disposition (`basic.bend`) | Notes |
|---|---|---|
| Opcode table/AST | Table (`:49-104`) incl `=`→156, `SAMEBYTES`→135; AST (`:8-32`) | Correspondence ✓ at table level |
| Parser | Real lexer/precedence/right-assoc `^` (`:247-406`); DIM parse 1..75 (`:424-463`) | Genuine front-end |
| Lowering | **One hardcoded shape:** `expression_script :555` (verified) returns spec §6 bytes; `compile_expression :586` (verified) accepts only exact `a+b/c` assignment; else `Unsupported` (`:602-609`) | General lowering absent |
| Constructs | SPLIT unsupported (`:469-470`); IF/FOR source parser absent (`:489-492`); multiline absent (`:533-536`); DIM Standalone+StateLayout/peel-rebuild unsupported (`:593-600`) | Dialect MUSTs mostly unimplemented |
| Decompiler | Only exact sequence recovery (`:647-671`, `decompile :670` verified); chain/deploy `MissingDependency` (`:673-674`) | Foreign-script MUST unmet |
| Branch balancing/loop unroll/DIM rebuild | Absent (no code paths) | |

## 3. Correctness argument

For the single pinned shape, compile→bytes→decompile→recompile
round-trips (closed laws incl `=`/SAMEBYTES distinction + precedence).
For every other program the implementation *refuses* (`Unsupported`) —
fail-closed correct, but spec MUSTs (general lowering, balancing,
depth recovery limits) are simply not implemented; parser fidelity
does not transfer to compiler completeness.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed AST/table + closed errors | No general lowering types |
| Vectors | Compiled runner incl unsupported-shape probes (`basic/runner.bend:19-49`, recorded not re-run) | Single-shape + refusal lanes |
| General proof | Closed vectors compile/precedence/correspondence/recompile (`LAWS.bend:10462-10495`) | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `bitcoin-basic-compile-decompile-codec`
(`delivered-bounded`) — read strictly as single-shape profile; any
general-compiler reading would overclaim.

## 5. Gaps, divergences, and adapter-delegated parts

1. **General compiler/decompiler absent** (main finding, §2): branch balancing, loop unroll/bound, expression lowering beyond one shape, DIM peel/rebuild, foreign decompile.
2. **Central trap:** `.basm` is BRC-15 ("TWO GRAMMARS, NEVER UNIFIED", `asm.bend:18-29`), implemented separately — its completeness is not BASIC evidence. `basm_root` (overlay sync) unrelated vocabulary.
3. Host: REPL/workbench, chain retrieval/deployment.

## 6. Verdict

**FENCE (bounded).** Faithful parser + opcode table + one-example
compile/decompile/recompile profile; not a general compiler or
decompiler. Cite single-shape lanes only; keep BRC-15 fence explicit.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement general expression lowering + IF/FOR/DIM paths incrementally with spec §6 vector extensions, or scope clause title to single-shape profile.
