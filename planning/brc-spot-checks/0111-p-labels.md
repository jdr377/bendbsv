# BRC-111: P Labels — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0111.md` (84 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8d2c426f95aafa09f2767ec13c1fdebb99ee6407a039ef998bbf4fd7c1981c77`)
- **Normative dependencies read:** BRC-65 (labels/listActions, doc 0065),
  BRC-100 (length limits it defers to), BRC-98/99 siblings.
- **Bend modules reviewed:** `pkgs/protocols/modules.bend`
  (`parse_label :442` — verified; grammar `:381-386`),
  `pkgs/protocols/labels.bend`, `pkgs/wallet/permissions.bend`,
  `pkgs/wallet/interface100.bend`. No 111 descriptor in `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**not delivered as spec behaviour; parser only**).

## 1. What the BRC requires

Reservation + delegation spec amending BRC-65/100: reject `p ` labels
unless module supported (23,74–76); exact grammar — `p `, module ID
≥1 char/no spaces, single space, payload ≥1 char, plus BRC-100 length
limits (44–48); no global registry, installed modules decide (52);
unsupported ⇒ *must reject*, supported ⇒ *must defer to module*, which
may override default checks (56–59) and may transform/filter
`listActions` results (63–68).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Grammar parse | `Modulos.parse_label :442` (verified), grammar `:381-386`; payload nonempty | Invented `[a-z0-9]{1,30}` caps both module ID and payload — BRC-100 limits not enforced in parse |
| Reject unsupported | **Absent:** no wallet gate — `permissions.bend` has no label operation (`OperationScope :282-287`), `unknown_extension` ignores labels (`:864-871`); `Labels.classify_label` treats `p …` as `Ordinary` (`labels.bend:356-362,543-544`) | Unsupported `p ` labels **accepted as ordinary** publicly |
| Defer to module / override checks | **Absent** (no module dispatch for labels) | |
| Transform/filter listActions | **Absent:** Interface100 labels pass generic 1..300 string-list check and match bytewise in Queries100 (`interface100.bend:1106-1121`) | Opposite of spec behavior |
| Reachability | `modules.bend`/`labels.bend` imported only by LAWS/PROOF/runners | Parser unreachable from public execution |

## 3. Correctness argument

Parser correctly recognizes the `p <module> <payload>` shape as a
boundary predicate. Everything normative beyond parsing — reject,
defer, override, transform — has no code on any path public or internal
(except the parser itself): the wallet engine cannot distinguish
supported from unsupported `p ` labels because it never asks. This is
the weakest of the P-family: not even a fail-closed gate exists at
execution layer (contrast 98/99 reject-all name layers).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed parse result/errors | No module/deferral types |
| Vectors | `label-ok-module` etc. (`modules/contract_fixtures.jsonl:22-28`) | Parser predicates only |
| General proof | Closed `parse_label_ok` (`LAWS.bend:6017-6019`); cited `parse_too_long` is actually a *basket* law | No behavioral law possible (no behavior) |
| Kernel | None bound; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `111/cl-111-label` ("parse with module-id
grammar… Other ordinary labels pass through unchanged",
`delivered-bounded`; assumption: no module fetch/evaluation) is
honestly parse-scoped — the gap is spec-vs-clause scope, undisclosed
as "not delivered" in status terms.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Every behavioral MUST missing** (main finding, §2): reject-unsupported, defer, override, transform.
2. **Grammar caps invented** (`[a-z0-9]{1,30}`) vs spec (≥1 char, BRC-100 limits).
3. Host: installed-module registry/decision, listActions transform plumbing.
4. Cross-cutting P-pattern: boundary delivered, delegation adapter-side — here boundary doesn't even gate.

## 6. Verdict

**Not delivered as spec behaviour.** Only the grammar boundary is
evidenced; clause honestly parse-scoped, but BRC-111's normative wallet
behaviour is missing on every public path (unsupported `p ` labels pass
as ordinary). Do not cite parser lanes as enforcement.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add label operation to wallet permission gate: reject unsupported, defer supported (module callback port).
- Align parse grammar with spec/BRC-100 limits or label caps as local policy.
