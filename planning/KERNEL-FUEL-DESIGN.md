> **Design reference.** This document records earlier work. Follow [AGENTS.md](../AGENTS.md) for current rules
> and the [release review](RELEASE-REVIEW.md) for current status.

# KERNEL-FUEL-DESIGN — BendTT kernel fuel: reproduction, mechanism, repair options

> Status: design decision (bead `bsv-plan-kernel-plan`). No code, no laws, no
> kernel binaries were changed by this document. Nothing is validated beyond
> what is quoted below. `bend PROOF.bend --verdict` remains advisory until the
> repair this document scopes is built, validated and merged upstream.

## 1. Executive decision

The `--verdict` gate fails at exactly one law because the BendTT kernel's
hard-coded step budget is exhausted. The law itself is correct in
Bend's normalizer (`ALL PROOFS CHECK`, 26/26 modules PASS); the kernel
infrastructure reports its own limit as a "mismatch between the TypeScript
implementation, and the formalized BendTT kernel". Do **not** delete or
shorten the law, do **not** weaken the proposition, and do **not** chase a
green verdict by substituting a shorter vector. The cheapest correct repair
is a bounded, configurable kernel fuel with a conservative default and an
upstreamable patch, validated by the checklist in §7 before any
gate-promotion task. A compositional-proof repair (§6 Option B) eliminates
the toolchain dependency permanently but costs substantial proof work. Both
keep `LAWS.bend` byte-identical.

## 2. Failure to reproduce (exact commands, exit codes, versions)

All runs via `scripts/run_bounded.py` (dedicated WSL process group,
RLIMIT_AS cap, wall-clock cap, SIGKILL + wait4 reap on timeout). Platform:
WSL2 (Ubuntu), Linux kernel `6.18.58.1-microsoft-standard-WSL2`, x86_64.

**Passing small anchor (isolated 2-block law, rc=0):**

```
$ python3 scripts/run_bounded.py --label kernel-x119-12g --timeout 120 \
    --mem-mb 12288 -- bend .scratch/x119_probe_proof.bend --verdict
wall=14.730s user_seconds=17.745 sys_seconds=1.483 peak_rss_kb=208368
timed_out=false exit_code=0 (ALL PROOFS CHECK for that file)
```

Note: at the default `--mem-mb 2048` the same command aborts in the kernel —
see §5. The 2 GiB cap does not reflect kernel memory need (peak 208 MB); it
reflects the kernel child's virtual-address-space demand.

**Full failing command (rc=1):**

```
$ python3 scripts/run_bounded.py --label kernel-full-failing --timeout 1500 \
    --mem-mb 12288 -- bend PROOF.bend --verdict
wall=616.171s user_seconds=832.124 sys_seconds=77.491 peak_rss_kb=799068
timed_out=false exit_code=1
stderr (342 bytes, verbatim):
  SOME PROOFS FAIL
  In LAWS_3a_bsv__hash__ripemd160__x1000:
  out of fuel
  Sorry - this is a mismatch between the TypeScript implementation, and the formalized BendTT kernel. Your proofs may or may not be correct, and we cannot validate them yet. This will be addressed in a future update. Meanwhile, feel free to open an issue to report this bug.
```

The kernel stops at the first def whose checking exhausts fuel:
`bsv_hash_ripemd160_x1000` (mangled `LAWS_3a_bsv__hash__ripemd160__x1000`),
matching AGENTS.md's 2026-11-10 record. `x119` (2-block anchor) and all
earlier laws are kernel-checked before this stop; they are a passing *subset*
(see §8), not whole-gate validation.

**Versions pinned (this reproduction):**

| Component | Pin |
|---|---|
| bend | `bend 2.0.40` (`~/.bend/bin/bend`, sha256 `983e306459db3e3a1bc6b8452f964440301d4ec4fb2d8fe4d399b14e5edc3bd4`; `~/.bend/check.json` = `{"t":1794373455589,"ver":"2.0.40","notice":""}`, sha256 `8b0fc44b8220c5d2458922ec98e0d1995486b13aa241a5042bdfd6d984a158ef`) |
| kernel source | `~/.bend/bend2/bendtt.lean` (177,085 bytes, mtime 2026-11-06; sha256 `776bfba6f08e9cbebb26fb3d43fa892b80d1d74b0a57698db4bc5d6b5db5b567`) |
| kernel binary | `~/.bend/bendtt/a3833940d171cdc9/bendtt` (sha256 `b8833793dd6a2fa9c9a580c8de4423fcccea8e4ada4ac38a3702ff6c90bb9ba6`) — precompiled; translation cache path includes content hash `a3833940d171cdc9` |
| Lean | `leanprover/lean4:v4.34.0` via elan directory override on the repo root; `lean --version` → 4.34.0 (commit `293d5d0c0c3f3dded4688b3ccd6a33939ac5102b`); `~/.elan/bin/lean` sha256 `e0f4b30b29c565625189744847dfef5f132b6322c5e452dbebfeae780c9749e5`; `ELAN_NO_OVERRIDE_NOTICE=1` suppresses the override note |
| Repo | `bsv-plan-restore-ripemd-x200` merged as `0e947a1` (x200 restored append-only); `PROOF.bend` imports `LAWS.bend` |
| Pre-existing | normal gate green: `scripts\verify.cmd` exit 0 (ALL PROOFS CHECK, 26/26 modules PASS) |

## 3. The exact fuel mechanism (as shipped in 2.0.40)

Source: `~/.bend/bend2/bendtt.lean` (installed copy; treat as the
pinned upstream revision for this design. Upstream repository is
`bend-lang/bend`, tag `v2.0.40`; the repair task must diff the two before
patching.)

Line 158:

```lean
-- constants
-- the step budget of each wnf, conv and check (a comparison's rigid and
-- full passes get one each); a native build at -O3 runs it within a 4 GB
-- stack (LEAN_STACK_SIZE_KB=4194304)
def FUEL : Nat := 400000000
```

`FUEL` is one global natural, threaded as a parameter, not an environment
setting:

- `Def.check` (≈line 1455) calls `Term.check ck FUEL [] d.T T1` and
  `Term.check ck FUEL [] d.v d.T` — the type and the value each get FUEL
  steps per definition; `Def.check` also checks closedness and the affine
  live-code guard.
- `Term.wnf ck cl : Nat → Term → List Arg → Term × Nat` (≈line 868) takes
  and returns fuel; a `0` first argument short-circuits (`| 0, t, xs =>
  (Term.spine t xs, 0)`). `wnf` reduces a head on a spine; comment at
  ≈line 862: each def "takes fuel and returns the fuel it left, so one
  budget bounds all the work. A caller goes on with min m n".
- `Term.conv` / comparison machinery: `Ctx.need` (≈line 1056) converts a
  comparison result to Unit; the `0` fuel case throws `"out of fuel"`
  (`| (_, 0) => throw "out of fuel"`). Every `Term.rigid Term.conv ck ...
  FUEL` call site (e.g. `Eql a b` ≈line 1231, `Term.rigid Term.fits`
  ≈line 1066) receives one full FUEL per pass (rigid and full each get one).
- `Book.check_from` wraps a per-def failure as `"In " ++ d.k ++ ":\n" ++ e`
  — producing the `In LAWS_3a_...__x1000:\nout of fuel` prefix seen in §2.
- `Term.check ck FUEL [] d.v d.T` is what fails for x1000: its reflexivity
  reduction (`{==}` over a 16-block RIPEMD-160 over 1000 bytes) needs more
  than FUEL steps in the kernel's reduction semantics, even though Bend's
  own normalizer accepts it. x200 (4-block) is the same class of failure
  (recorded 2026-11-10: "x200/4-block also exceeded fuel").

**Stale note:** the 2026-11-10 remark (`agent-logs/remarks/2026-11-10.md`)
describes the constant as `FOLD_FUEL=8192, hard-coded` and it does not exist
in the installed 2.0.40 source (no `FOLD_FUEL` anywhere; `FUEL :=
400000000` instead). The remark is superseded by §3; do not cite it as
current mechanism. The AGENTS.md roster note (x119 passes, x1000 fuel)
remains correct as far as it goes.

**Testing artifact availability:** `bend PROOF.bend -o PROOF.bendtt` (the
translation the kernel reads) did NOT complete within the 120 s probe cap
(`rc=124`, SIGKILLed at 120.0 s, peak_rss 99 MB). Translation appears to go
through the same heavy checking path; treat artifact generation as part of
the repair's validation at an appropriate budget, not as a probe. Per
`bend guide`, `--verdict` "prints ALL PROOFS CHECK only when every def
outside Base is a valid proof, which bend2 and the kernel both accept".

## 4. Trusted boundary (what this verdict does and does not establish)

Trusted, on a green verdict:

1. Lean 4.34.0's kernel semantics as constrained by `bendtt.lean`'s own
   theorems (no `Empty` def accepted; live code halts — see the `Sees`/`chk`
   section ≈line 2496 and the module header notes).
2. The pinned `bendtt.lean` itself (hash above) as the formalisation this
   binary implements — trust in the unreviewed source until upstream
   provenance is confirmed for v2.0.40.

Not established, even on a green verdict:

1. The Bend→BendTT translation is not proven; the error text itself warns
   of a possible "mismatch between the TypeScript implementation, and the
   formalized BendTT kernel". A green verdict validates proofs *as
   translated*; translation soundness is an assumption.
2. The prebuilt kernel binary is not built from source here (no rebuild
   performed; binary hash pinned above).
3. The normal gate (`verify.cmd`) validates with Bend's internal checker,
   which is more permissive (no fuel cap) — it is evidence of internal
   consistency, not kernel soundness.
4. Kernel validation of ANY subset (today: everything before x1000, i.e.
   most laws minus x1000/x119-order-limited ones) is a subset result and
   must be reported as such.

## 5. Infrastructure finding: kernel child and address-space caps

Under `scripts/run_bounded.py` with the default `--mem-mb 2048`, the x119
anchor's kernel child aborts:

```
exit_code=1  stderr="Error: BendTT infrastructure: kernel terminated by SIGABRT"
timed_out=false  wall=44.55s  peak_rss_kb=84172
```

At `--mem-mb 12288` the identical command succeeds (rc=0, wall 14.73 s,
peak RSS 208 MB, whole run ≤ 1 GiB resident). RLIMIT_AS counts reserved
virtual space; the kernel child (like bend's native runtime, which reserves
~8 GiB `MAP_NORESERVE` corpus + 2 GiB stack pool) demands a large virtual
arena.

## 6. Repair options (for `bsv-plan-kernel-repair`, not this bead)

Both options keep `LAWS.bend` / `PROOF.bend` byte-identical and keep the
fail-closed kernel as the checker.

### Option A — Bounded configurable fuel (recommended first)

Patch location (all inside `bend2/bendtt.lean`, mirroring its existing
structure):

1. Replace the literal in line 158 with a definition that reads a
   configuration value *at kernel launch*, e.g. `def FUEL : Nat :=
   (BENDTT_FUEL).getD 400000000` where `BENDTT_FUEL` is parsed from a CLI
   flag `--fuel N` and/or env var; or thread an extra parameter `fuel :
   Nat` through `Def.check` with the default bound to `FUEL`.
2. Add a hard ceiling (e.g. `4294967296` or Lean `Nat` max configurable but
   logged) so no silent unbounded search is possible; log the chosen value
   on every run.
3. Keep the default `FUEL` at 400000000 so existing behavior, and the
   x119-passing subset, are unchanged.
4. Upstream PR against `bend-lang/bend` at `v2.0.40`; until merged, carry
   the patch in a user-local build tree (build with the elan-pinned Lean
   4.34.0 only — do NOT reinstall Lean; the stock kernel stays at the
   pinned hash in §2 for recovery).

Properties: monotone — raising fuel cannot flip a *sound* term to
unsound; it can only let the kernel finish reductions it was already on.
Rust-vs-Lean mismatch risks are unaffected; the failure mode stays "out of
fuel", just at a higher (explicit, logged) budget. Cost: ~1 local patch +
user-local binary + validation §7.

### Option B — Compositional proof for the heavy laws

Replace the single reflexivity reduction of each fuel-exceeded law with a
chain of small equations, each closed by fuel-trivial checks, e.g. for
`bsv_hash_ripemd160_x1000`: padding lemma (`msg ++ pad(len) == ...`),
per-block compression equivalence lemmas (16 applications of one proven
`compress` lemma), final equality by transitivity via `Equal.trans`. The
law's statement is untouched; only the proof body in `PROOF.bend` grows
(new supporting `def`s). This eliminates the dependency on kernel fuel for
these laws permanently, but is substantial proof work on the hottest,
most failure-prone path; estimate by first doing it for
`bsv_hash_ripemd160_x200` (4 blocks) and re-using there.

### Option C — explicitly rejected

Enlarging `FUEL` in the installed file directly without a config gate,
or deleting/weakening the law, or substituting a shorter test vector —
all three rejected: silent budget change, violation of the
no-weakened-law rule, substitution = different proposition.

## 7. Validation before any gate-promotion task

1. **Artifact identity:** translate `PROOF.bend` to `.bendtt` before and
   after the patch (`bend PROOF.bend -o PROOF.bendtt` — run at a budget
   that completes, unlike the 120 s probe); the only diff must be the fuel
   constant line (or flag plumbing); the translated law text for
   `LAWS_3a_bsv__hash__ripemd160__x1000` must be byte-identical.
2. **Passing subset preserved:** isolated `x119` verdict rc=0 (same as
   §2), identical output hash trajectory. Any regression blocks merge.
3. **Failing law now passes:** `bend PROOF.bend --verdict` at default
   fuel prints ALL PROOFS CHECK (rc=0) — or, at the configured higher
   fuel, stops at the NEXT fuel-bound law, which must be recorded and
   reported as the new frontier (expected: x200 then deeper Merkle/SHA
   folds); never silently accepted.
4. **Determinism:** three consecutive full verdicts agree bit-for-bit on
   the pass/stop point; fuel consumption (if instrumented) logged and
   stable across runs.
5. **No proposition changes:** `git diff` over `LAWS.bend` and
   `PROOF.bend` for the repair must be empty (Option A) or purely
   additive lemmas with the original laws re-stated verbatim (Option B).
6. **Gate unchanged:** `scripts\verify.cmd` exit 0, 26/26 PASS, wall
   within +30 s of the 472.28 s post-x200 baseline.
7. **Smoke on a deliberately false law:** patch a scratch copy
   (`.scratch/`) with a deliberately wrong closed vector (e.g. x55 with
   one byte flipped); the kernel must still REJECT it (out of fuel does
   not mean anything passes); record output.
8. **Kernel subset accounting:** report precisely which defs the kernel
   accepted (run log), not "ALL PROOFS CHECK" alone.
9. **Recovery drill:** restore the stock kernel from the pinned hash
   (`~/.bend/bendtt/a3833940d171cdc9/bendtt`), re-run §2 failing command,
   confirm rc=1 fuel message reproduces exactly; then re-apply.
10. **Escalation:** upstream review of the PR; verdict leaves advisory
    status in AGENTS.md only after maintainer sign-off and two green full
    runs on a fresh checkout.

## 8. Subsets, limits and honesty ledger

- Passing subset today: all defs the kernel checks before the x1000 stop —
  i.e. `LAWS_3a_*` in file order up to that point, including `x119`
  (2-block) and everything cheaper (SHA vectors, byte/stack/script/wallet
  laws). x1000 and x200 are NOT kernel-validated; they are
  Bend-checker-validated only (`ALL PROOFS CHECK`, normalizer).
- `--verdict` is advisory (AGENTS.md 2026-11-10) until Option A/B merges
  and §7 passes; this bead does not promote it.
- The 2026-11-10 `FOLD_FUEL=8192` note is stale (§3).
- Kernel runs need `--mem-mb 12288` (§5); the 2 GiB default fails the
  kernel child with SIGABRT (rc=1).
- Recovery: stock kernel binary at pinned sha256 (§2/§9); no Lean
  reinstall was performed; `elan` override untouched
  (`ELAN_NO_OVERRIDE_NOTICE=1` only suppresses the note).
- Patch upstream pinned: `bend-lang/bend` tag `v2.0.40` — verify diff
  against installed `bendtt.lean` before building; the installed file is
  the reference of record for this design.

## 9. Recovery path

1. Keep the stock kernel binary (`sha256 b8833793dd6a2fa9c9a580c8de4423fcccea8e4ada4ac38a3702ff6c90bb9ba6`)
   and `bendtt.lean` (`sha256 776bfba6f08e9cbebb26fb3d43fa892b80d1d74b0a57698db4bc5d6b5db5b567`)
   copied to a read-only evidence location before any patch (suggested:
   `.scratch/kernel-stock-<date>/`).
2. Any patched kernel is produced in a user-local build tree with the
   elan-pinned Lean 4.34.0; the live `~/.bend` is never modified by the
   repair task without explicit human approval.
3. Rollback = revert the tree and re-run §2's failing command; expected
   output is exactly the §2 stderr.
4. AGENTS.md and this document are the authority that verdict is
   advisory; do not edit AGENTS.md status lines as part of the repair
   without the upstream sign-off in §7.10.

## 10. What this bead hands to `bsv-plan-kernel-repair`

- Exact failure reproduction (commands, exit codes, wall times, peak RSS).
- Pinned toolchain and binary hashes; trusted-boundary analysis.
- Fuel mechanism map with source lines; stale-note correction.
- Option A patch specification (files, functions, defaults, ceiling,
  logging) and Option B compositional-proof route.
- Pre-gate-promotion validation checklist (§7) and recovery path (§9).
