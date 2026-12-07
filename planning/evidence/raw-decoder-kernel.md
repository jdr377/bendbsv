# BRC-12 raw decoder kernel verdict

Bend 2.0.40 with Lean 4.34.0 passed `bsv_plan_raw_decoder_deserialize_checked_sound`
and its 32 transitive law dependencies. The proof harness used the canonical
statements, proof bodies and production modules. The bounded replay directly
observed the BendTT executable as a descendant of the checker.

## Claim and source

For every `List<U32>` input `wire` and every `TransactionBytes` record `tx`,
an equality witnessing `TxBytes.deserialize_checked(wire) == Done{tx}` entails
that some `RawPayloadSpec.PayloadSpans` witness makes
`RawPayloadSpec.holds(wire, tx, spans) == True{}`. The verdict covers this
success implication at the public source entry point.

The [BRC-12 ledger](../requirements/raw-decoder.md) uses revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`, `transactions/0012.md`,
**Specification** and **Variable Integers**.

| Ledger ID | Part of the witnessed relation |
|---|---|
| RD-01 | Version and locktime are the four-byte little-endian words at their positions in the payload. |
| RD-02 | CompactSize counts match the exact number and order of input and output records. |
| RD-03 | Inputs retain the original 32 hash bytes and unlocking script, with the index and sequence read as four-byte little-endian words. |
| RD-04 | Outputs retain the original eight value bytes and the exact length-delimited locking script. |
| RP-01 | **LOCAL POLICY.** Successful reads use minimal CompactSize encodings. |
| RP-02 | **LOCAL POLICY.** Counts and script lengths fit U32 and are bounded by their consumed spans. The closure includes the canonical nine-byte width rejection lemma. |
| RP-03 | **LOCAL POLICY.** The relation checks that every U32 element is in the byte domain. |
| RP-04 | **LOCAL POLICY.** Success consumes one complete payload with an empty final suffix. The separate `bsv_plan_raw_decoder_trailing` law and typed rejection fixtures have their [existing Bend and ESM evidence](raw-decoder-esm.md). |

The implementation is `0edd94a3e15234bb6856c6c3142bab2fbce3f2ed`
(tree `3cdd3bf19d9090b31e2fc5bfa49f05e2dc3cf0dc`). The run used
`65133d8d2e9bc5c56243df29e1b5b51f894bddc1`
(tree `15beebff4ff34ae52d82897114129ed0f17b3819`), whose sole change from
the implementation tree is the existing ESM evidence document. Package
modules and the grouped verification gate have their results recorded there.

## Results

Run on WSL2 (`6.18.58.1-microsoft-standard-WSL2`, x86-64)
with Python 3.12.3. The replay admitted one VM proof slot for each attempt and
required the grouped gate's 5 GiB `MemAvailable` floor. Start headroom was
12,659,936 KiB for the positive attempt and 12,566,052 KiB for the control.
The runner enforced 120 s wall time, 3,072 MiB process-group RSS and 12,288 MiB
virtual address space per attempt. Each process group exited within its limits.

| Attempt | Laws / proof bodies | Exit | Terminal result | Wall (s) | Peak group RSS (KiB) | Peak child RSS (KiB) |
|---|---:|---:|---|---:|---:|---:|
| Canonical closure | 33 / 33 | 0 | `ALL PROOFS CHECK`; BendTT process observed | 2.580 | 358,852 | 328,428 |
| Required witness proof omitted | 33 / 32 | 1 | `SOME PROOFS FAIL`; missing witness proof at the public theorem | 0.931 | 153,636 | 155,924 |

The control retains the witness law and removes only its definition in the
generated proof file. Bend rejects `Laws.bsv_plan_raw_decoder_build_payload_witness`
at `Location: Laws.bsv_plan_raw_decoder_deserialize_checked_sound`, reporting
that the proof must be implemented before use. The control checks dependency
enforcement at Bend's front end. The positive run launched
`$HOME/.bend/bendtt/a3833940d171cdc9/bendtt`.

| Input or executable | SHA-256 |
|---|---|
| `LAWS.bend` | `5e0306ec9738f990f972f16973994382345e6b05d54dd0e3f0dc9850110cff8b` |
| `PROOF.bend` | `7b488ff0d6e9b13881143e40dec5e79d361bbe797586d0f7b54a826ae8cafb9f` |
| `scripts/proof_groups.py` | `b274a76b81597965b6f39a9cc3b8aa7991f5393f0ceb398f166f1215e3a5f39f` |
| `scripts/run_bounded.py` | `29b2b964ac50ba9c344f6447b5360070ead79e5d6e8ea766a3a4f0a242d403ae` |
| `public_laws.bend` and `negative_laws.bend` | `d16373161778cf1a49371f2ca30c3d40f6cef7c1b12417b8cb5221658031f2bd` |
| `public_proof.bend` | `c5fc65d6d825dcd9f710eec389d0220239255511dc47d74ae8426600071379c1` |
| `negative_proof.bend` | `946852ff7f999cd4b14930e07432f01e3ddda1a9bf04d4f690ee260589342344` |
| Bend 2.0.40 executable | `983e306459db3e3a1bc6b8452f964440301d4ec4fb2d8fe4d399b14e5edc3bd4` |
| Bend `Base` | `ff90fb27ed19d5c7a6165170f28ad81562bf345b9a9e6134e5c2e326beff9de4` |
| Observed BendTT executable | `b8833793dd6a2fa9c9a580c8de4423fcccea8e4ada4ac38a3702ff6c90bb9ba6` |

Lean `leanprover/lean4:v4.34.0` reported commit
`293d5d0c0c3f3dded4688b3ccd6a33939ac5102b`. The fresh replay log prints the
SHA-256 of every repository module in the production import closure.

## Law roster

Canonical order, with the public theorem last (updated 2026-12-01 in
`bsv-plan-law-apply-core-legacy-merkle` when duplicate aliases
`bsv_plan_proof_cursor_append_assoc` and `bsv_plan_proof_cursor_append_nil_right`
were retired in favour of the identical retained theorems
`bsv_bytes_append_assoc` and `bsv_bytes_append_nil`).

```text
bsv_bytes_append_nil
bsv_bytes_append_assoc
bsv_plan_proof_word_cmp_refl
bsv_plan_proof_u32_cmp_refl
bsv_plan_proof_u32_is_eq_refl
bsv_plan_raw_decoder_cursor_prepend_assoc
bsv_plan_raw_decoder_cursor_split_forward
bsv_plan_raw_decoder_cursor_prepend_empty
bsv_plan_raw_decoder_cursor_split_take_forward
bsv_plan_raw_decoder_cursor_exact_dispatch
bsv_plan_raw_decoder_cursor_actual_exact
bsv_plan_raw_decoder_cursor_read_le32_spec
bsv_plan_raw_decoder_cursor_width_step
bsv_plan_raw_decoder_cursor_split_width
bsv_plan_raw_decoder_compactsize_fin_bound
bsv_plan_raw_decoder_compactsize_max_word_bound
bsv_plan_raw_decoder_compactsize_wide_when_canonical_helper
bsv_plan_raw_decoder_compactsize_canonical_nine_byte_is_wide
bsv_plan_raw_decoder_split_consumes
bsv_plan_raw_decoder_exact_read_evidence
bsv_plan_raw_decoder_compact_prefix_evidence
bsv_plan_raw_decoder_read_script_evidence
bsv_plan_raw_decoder_output_sound
bsv_plan_raw_decoder_word_model
bsv_plan_raw_decoder_word_evidence
bsv_plan_raw_decoder_input_sound
bsv_plan_raw_decoder_input_fold
bsv_plan_raw_decoder_inputs_sound
bsv_plan_raw_decoder_output_fold
bsv_plan_raw_decoder_outputs_sound
bsv_plan_raw_decoder_count_evidence
bsv_plan_raw_decoder_build_payload_witness
bsv_plan_raw_decoder_deserialize_checked_sound
```

### 2026-12-01 alias-consolidation re-verification

After redirecting `bsv_plan_raw_decoder_cursor_prepend_assoc` and
`bsv_plan_raw_decoder_cursor_split_forward` to `bsv_bytes_append_assoc` and
`bsv_bytes_append_nil` (`bsv-plan-law-apply-core-legacy-merkle`), the 33-law
closure (`closure_sha256` `da052fe83dcf9d4927a760187c4b1cb93b932ecd80aa891b412d52511db36239`)
was replayed under `scripts/run_bounded.py` defaults (WSL2, Bend 2.0.40,
Lean `leanprover/lean4:v4.34.0`, observed BendTT
`b8833793dd6a2fa9c9a580c8de4423fcccea8e4ada4ac38a3702ff6c90bb9ba6`):

- Canonical closure (`33 / 33`, `public_laws.bend` `ce623ef8d011ec390158e97958465f8f667a0e4ba5512c08173f6e3eef8ed132`, `public_proof.bend` `f9d71044f27a4a5f89b0260c709cac02af8625cbc926ce19cb1900321227c9bd`): exit `0`, `ALL PROOFS CHECK`, `1.473 s`, peak group RSS `215,636 KiB`, `0 KiB` swap.
- Negative control omitting `bsv_plan_raw_decoder_build_payload_witness` (`33 / 32`, `negative_proof.bend` `2d2f3d1033d4334606f811e5fd2874337479ef2a09d732ab98dc4fa875901c5a`): exit `1`, `SOME PROOFS FAIL`, `0.837 s`, peak group RSS `142,632 KiB`, `0 KiB` swap.

### 2026-12-04 shared byte traversal re-verification

The `bsv-shea` change replayed the 33-law public decoder closure with the original statements, the updated reversal and validation proof bodies, and the current production modules. Bend 2.0.40 ran `--verdict` with Lean 4.34.0 under the current bounded-runner defaults. The closure SHA-256 was `3fbcd78420b2b678ba2def001c76876ce156d0f3dcde84a05936354f6e54e5b6`. The replay observed the same BendTT executable fingerprint listed above.

| Attempt | Exit | Wall | Peak group RSS | Proof-file SHA-256 |
| --- | --- | --- | --- | --- |
| Canonical replay | 0, `ALL PROOFS CHECK` | 2.508 s | 470,136 KiB | `3e02241c8677cd83980b3e16fe4298e3feb4a500f9cd956ec9418f05a791d659` |
| Witness definition omitted | 1, missing required witness | 1.058 s | 187,052 KiB | `8e71fece08e6b9c5327657b56780339c9b0ef87e5569e6c2b76f7e80cae92471` |

Both runs used zero swap. The existing replay below describes the extraction and the exact witness omission.

### 2026-12-05 transaction reserialization replay

`bsv-6x1q` replayed the public decoder closure on the production module
after transaction reserialization changed. Bend 2.0.40 with Lean 4.34.0
observed the same BendTT executable fingerprint listed above. The emitted
law and proof files matched the 2026-12-04 replay. The production closure
SHA-256 was `0dac6cb8e69761c183d4a9bf0e6588e0eabde00398128899de38432325bcacc4`.

| Attempt | Exit | Wall | Peak group RSS |
| --- | --- | --- | --- |
| Canonical replay | 0, `ALL PROOFS CHECK` | 2.419 s | 263,008 KiB |
| Witness definition omitted | 1, missing required witness | 1.249 s | 183,492 KiB |

Both runs used the current bounded-runner defaults with zero swap.

## Replay

Use a WSL login shell in the integration worktree (for example, start
`wsl.exe bash -l` from PowerShell). Use the implementation sources
and retain this evidence file at its worktree path. The replay uses the grouped
extractor's parity, source-block, dependency and module-import routines.
It checks the emitted blocks against the canonical blocks, preserves production
module targets and aliases, and varies only the direct witness definition and
the generated law-module filename for the control. The log lists direct edges,
harness and module fingerprints, admission, kernel execution and runner reports.

```bash
cd <repo>
set -e -o pipefail
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:/usr/local/bin:/usr/bin:/bin"
export ELAN_NO_OVERRIDE_NOTICE=1 ELAN_TOOLCHAIN=leanprover/lean4:v4.34.0
"$HOME/.bend/bin/bend" version
lean --version
sha256sum LAWS.bend PROOF.bend scripts/proof_groups.py scripts/run_bounded.py
mkdir -p .scratch/raw-decoder-kernel
tr -d '\r' < planning/evidence/raw-decoder-kernel.md |
  awk '/^```python$/ { copy=1; next } /^```$/ { copy=0 } copy' \
  > .scratch/raw-decoder-kernel/replay.py
python3 -u .scratch/raw-decoder-kernel/replay.py | tee .scratch/raw-decoder-kernel/replay.log
```

The verdict arguments for each attempt are equivalent to the following after
one VM proof slot is acquired (using `scripts/run_bounded.py` repository
defaults per `AGENTS.md` §8 — no `--timeout`, `--mem-mb`, or `--max-rss-mb`
overrides). Use `public` and `negative` as the two stem values.

```bash
python3 scripts/run_bounded.py --label "raw-decoder-$stem" \
  --max-output 262144 -- \
  "$HOME/.bend/bin/bend" ".scratch/raw-decoder-kernel/${stem}_proof.bend" --verdict
```

```python
import json
import re
import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path("scripts").resolve()))
import proof_groups as g

target = "bsv_plan_raw_decoder_deserialize_checked_sound"
required = "bsv_plan_raw_decoder_build_payload_witness"
out = Path(".scratch/raw-decoder-kernel")
out.mkdir(parents=True, exist_ok=True)
laws_src = g._read(g.LAWS_FILE)
proof_src = g._read(g.PROOF_FILE)
err, law_blocks, proofs = g._parity_report(laws_src, proof_src)
if err:
    raise SystemExit(err)
laws = dict(law_blocks)

def uncomment(body):
    return re.sub(r"(?m)#.*$", "", body)

def dependencies(name):
    body = uncomment(proofs[name])
    found = set(g._LAW_DEP_RE.findall(body)) | set(g._LAW_PLAIN_DEP_RE.findall(body))
    assert found == set(re.findall(r"\bLaws\.([A-Za-z][A-Za-z0-9_]*)", body))
    return found

def closure(seed):
    selected = set()
    pending = [seed]
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        if name not in laws or name not in proofs:
            raise SystemExit(f"Missing canonical dependency: {name}")
        selected.add(name)
        pending.extend(dependencies(name))
    return selected

def emit(seed, prefix, omit=None):
    selected = closure(seed)
    names = [name for name in laws if name in selected]
    assert omit is None or (omit in selected and omit in dependencies(seed))
    proof_names = [name for name in proofs if name in selected and name != omit]
    law_file = out / f"{prefix}_laws.bend"
    proof_file = out / f"{prefix}_proof.bend"
    used_modules = set()

    def write(path, canonical, blocks, picked, peer=None):
        used_aliases = g._referenced_aliases(uncomment("\n".join(blocks[n] for n in picked)))
        imports = ["import Base"]
        if peer:
            imports.append(f"import ./{peer.name} as Laws")
        for alias, spec in g._canonical_alias_map(canonical).items():
            if alias == "Laws" or alias not in used_aliases:
                continue
            module = g._resolve_relative(g.LAWS_FILE, spec)
            assert module is not None, spec
            used_modules.add(module)
            imports.append(f"import {g._repo_relative_path(out.resolve(), module)} as {alias}")
        path.write_bytes(("\n".join(imports) + "\n\n" +
                          "\n\n".join(blocks[n] for n in picked) + "\n").encode("utf-8"))

    write(law_file, laws_src, laws, names)
    write(proof_file, proof_src, proofs, proof_names, law_file)
    assert g._law_blocks(g._read(law_file)) == [(n, laws[n]) for n in names]
    assert g._proof_blocks(g._read(proof_file)) == [(n, proofs[n]) for n in proof_names]
    print(f"{prefix}: {len(names)} laws, {len(proof_names)} proofs")
    for path in (law_file, proof_file):
        print(sha256(path.read_bytes()).hexdigest(), path)
    for name in names:
        print(name, "->", ", ".join(sorted(dependencies(name) - {name})))
    for path in sorted(g._module_closure(sorted(used_modules))):
        print(sha256(path.read_bytes()).hexdigest(), path.relative_to(g.REPO))


def descendants(pid):
    children = Path(f"/proc/{pid}/task/{pid}/children")
    try:
        child_pids = children.read_text().split()
    except (FileNotFoundError, ProcessLookupError):
        return
    for child in child_pids:
        yield child
        yield from descendants(child)

def verdict(stem):
    result_path = out / f"{stem}--verdict.json"
    bend = Path.home() / ".bend/bin/bend"
    slots = g.VmSlotPool(1)
    admitted, message = slots.acquire()
    print(message, flush=True)
    if not admitted:
        raise SystemExit(3)
    kernels = set()
    try:
        available = g._mem_available_kb()
        print(f"MemAvailable: {available} KiB", flush=True)
        if available is None or available < g._MEM_FLOOR_KB:
            raise SystemExit(3)
        with result_path.open("w", encoding="utf-8") as result_file:
            job = subprocess.Popen([
                sys.executable, "scripts/run_bounded.py", "--label", f"raw-decoder-{stem}",
                "--max-output", "262144", "--", str(bend),
                str(out / f"{stem}_proof.bend"), "--verdict",
            ], stdout=result_file)
            while job.poll() is None:
                for pid in descendants(job.pid):
                    try:
                        exe = Path(f"/proc/{pid}/exe").readlink()
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                    if exe.name == "bendtt":
                        kernels.add(exe)
                time.sleep(0.01)
            status = job.wait()
    finally:
        slots.release()
    for exe in sorted(kernels):
        print(f"Observed BendTT descendant: {exe} {sha256(exe.read_bytes()).hexdigest()}")
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert not result["timed_out"] and not result["killed_for_rss"]
    assert status == result["exit_code"]
    print(json.dumps(result, indent=2), flush=True)
    return result, kernels

emit(target, "public")
emit(target, "negative", omit=required)
positive, kernels = verdict("public")
assert positive["exit_code"] == 0 and "ALL PROOFS CHECK" in positive["stdout"]["head"]
assert kernels, "BendTT process was not observed"
negative, _ = verdict("negative")
diagnostic = negative["stderr"]["head"]
assert negative["exit_code"] == 1
assert all(text in diagnostic for text in ("SOME PROOFS FAIL", f"Laws.{required}",
                                          f"Location: Laws.{target}"))
```

## Defaults-aligned replay (`bsv-04ya`, 2026-12-07)

The active replay recipe and embedded script above were updated to use
`scripts/run_bounded.py` repository defaults (`timeout=0`, `mem_mb=65536`,
`max_rss_mb=12288`, `max_swap_mb=512`) per `AGENTS.md` §8, while retaining the
original historical run results above verbatim. Re-running the extracted script
under defaults reproduced both outcomes with zero swap:

| Attempt | Laws / proof bodies | Exit | Terminal result | Wall (s) | Peak group RSS (KiB) | Peak child RSS (KiB) | Swap (KiB) |
|---|---:|---:|---|---:|---:|---:|---:|
| Canonical closure (`raw-decoder-public`) | 33 / 33 | 0 | `ALL PROOFS CHECK`; BendTT `b8833793...` observed | 2.633 | 259,120 | 243,400 | 0 |
| Required witness proof omitted (`raw-decoder-negative`) | 33 / 32 | 1 | `SOME PROOFS FAIL`; missing `Laws.bsv_plan_raw_decoder_build_payload_witness` | 1.473 | 188,036 | 189,212 | 0 |
