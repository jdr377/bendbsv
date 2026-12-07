# Bend native fixture backend — runtime assessment and decision (2026-11-16)

bsv-plan-native-fixtures outcome for the "If a runtime patch is necessary,
store a pinned reproducible patch/build path inside this repository" line.

## Decision: NO RUNTIME PATCH IS APPLIED

The native fixture failure mode is a VIRTUAL ADDRESS-SPACE reservation,
not a resident memory problem and not a language/proof limitation. No
toolchain, runtime or kernel patch was required or is present. What was
changed is the *invocation* (pinned `+RTS --threads 1`) and the evidence
(this note, conformance/native_runner.bend, scripts/native_fixture_build.ps1,
and the bounded-runner path already used by the gate).

## Measured calibration (WSL2 Ubuntu, kernel 6.18.58.1-microsoft-standard-WSL2,
## bend 2.0.40, clang 18.1.3, 12-CPU vCPU, 16 GiB RAM, 2026-11-16)

Applies to `bend <file>.bend -o <artifact>` compiled binaries run under
`scripts/run_bounded.py` (RLIMIT_AS in MiB; RSS is the resident high-water
mark of the bounded process group):

| binary (source) | size | 1024 | 2048 | 4096 | 8192 | 12288 | 65536 |
|---|---|---|---|---|---|---|---|
| hello_probe (45 KB, hello world) | ~45 KB | reservation failed | reservation failed | reservation failed | reservation failed | PASS rc=0 | — |
| conformance native runner (base, run.bend) | ~528 KB class | reservation failed | — | reservation failed | reservation failed | PASS (gate) | — |
| crypto_runner-tree_probe (scratch, 63 lanes) | ~385 KB | reservation failed | — | reservation failed | reservation failed | reservation failed (default 12 threads only) | PASS rc=0 |
| tree_probe with +RTS --threads 1 | ~385 KB | reservation failed | — | reservation failed | reservation failed | PASS rc=0 | — |

Notes

1. EVERY Bend 2.0.40 native binary measured fails below an ~8-12 GiB
   virtual span (the smallest, a hello world, fails at 8192). The pass
   floor on this toolchain is 12288 MiB. Resident usage stays ~10 MiB
   throughout; the failure message is `bend: reservation failed` from the
   runtime's mmap of its arena at startup, printed before `main` runs.
2. `--threads N` (worker threads, 1..128, default = host CPU count) IS a
   supported runtime option but does not shrink the fixed span. What the
   default thread count does is multiply the per-thread share of the
   reservation: lane-heavy binaries (the tree-shape probe) fail at 12288
   with 12 threads and pass at 12288 with `+RTS --threads 1`. Small
   binaries pass at 12288 either way; the gate pins `--threads 1`
   everywhere for margin.
3. `--gpu` / `+RTS --gpu on|off|<size>` changes nothing observable on
   this build (tried `--gpu off`, `--gpu 1GB`, `--gpu 4GB`; reservation
   unchanged). "the GPU span is under the rings, stacks and a page per
   lane" is a fixed layout term in the binary's strings, not a tunable
   that avoids it.
4. Plain `--threads 1` WITHOUT a `+RTS ... -RTS` block on the command
   line is silently swallowed as *program arguments*; the runtime only
   reads its options inside the `+RTS ... -RTS` block. This is why the
   naive reproduction attempt "fails with --threads 1" while the pinned
   invocation works.
5. ESM (host node) has no such reservation issue; ESM execution is
   per-fixture via the artifact's `run_fixture_line` entry (see
   scripts/native_fixture_build.ps1 step [5/6]).
6. Compile-to-native itself is cheap here: 0.5-16 s per runner,
   ~10 MiB RSS. The reproduced class of problem is start-up reservation,
   not compile time.

## Consequences adopted in the repository

- `scripts/conformance.py`: the native backend invokes the artifact as
  `<artifact> +RTS --threads 1 -RTS <batch>` with `--native-threads`
  (default 1, 1..128) recorded in the report as `native_threads`. The
  compile step and the 12288 MiB RLIMIT_AS for native runs are unchanged
  (lowering them breaks every Bend native binary on this toolchain — see
  the table; raising them is unjustified for 10 MiB resident workloads).
- `scripts/run_bounded.py`: UNCHANGED. The 8192 MiB group RSS watchdog
  (`--max-rss-mb`) and the 120 s fixture-batch wall clock stay; address
  space (a VA reservation) and resident RSS are different axes and are
  measured separately in every probe above.
- `conformance/native_runner.bend`: retained minimal end-to-end fixture;
  compiles in ~2 s; runs byte-exact against an independent sha256 oracle.
- `scripts/native_fixture_build.ps1`: fresh (cache-bypassed) builds of
  all four runners from checked-in sources; native execution under the
  pinned invocation; native/ESM per-fixture outcome parity; golden
  sha256 lane; exits nonzero on any failure.
- The ESM backend stays a first-class sibling of native for the retained
  corpus; native is the default only where it is proven green.

## Why not a patch

A patch to the native runtime to shrink its startup arena would (a) fork
a vendored toolchain we cannot verify end-to-end, (b) be invisible to the
gate's fresh-checkout evidence path, and (c) not be necessary: resident
memory is already ~10 MiB against an 8192 MiB watchdog, and wall clocks
are milliseconds. The honest bound for this backend on Bend 2.0.40 is
"virtual reservation: unfixable, work around it with the cap; resident:
tiny".

## Reproduction

```powershell
.\scripts\native_fixture_build.ps1
```

Exit 0 iff fresh native+ESM builds succeed, native execution passes the
retained corpus (5/103/64 lanes), native/ESM outcomes agree byte-exactly,
and the native_runner golden lane passes. Two consecutive runs produced
identical artifact sha256s (e7d4778aafc6…, 1fa31e391443…, 5d45bbfb5c85…,
f64e314b2793…), i.e. the native compile is deterministic on this
toolchain.
