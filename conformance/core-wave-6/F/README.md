# Wave 6 Track F — BEEF and Atomic BEEF (bsv-av1e.34)

Frozen acceptance inputs for F01–F06. Expectations are computed by the
independent Python stdlib generator (`generate_fixtures.py`, reusing the
retained transaction-packages witness builder) from the pinned
BRC-62 (`bfd8343f…`), BRC-95 (`fd78fbab…`) and BRC-96 (`a926b715…`)
tables — never from Bend output. ReferenceRepos is absent from this
worktree; the three pins above match `planning/brc-coverage.json` and
the text was read from the main checkout `E:\bendbsv\ReferenceRepos`
(read-only) with hashes verified locally.

| Card | Lanes |
|---|---|
| F01 | CLI graph dispatch: genuine V1 (`0100beef`) + V2 + Atomic controls, unknown/short versions, V1 bad presence, V1 forward reference; BRC-62 published example wire1 shape |
| F02 | Checked V2 serializer: wire-parsed out-of-range indices (252/253 boundaries), typed txid-only widths 31/32/33/non-byte, typed bump-index bounds, typed non-representable raw tx |
| F03 | Atomic: subject widths (typed), parse diagnostics (Trailing/Truncated/BadPrefix/Inner), verify (MissingSubject/Unrelated/MissingDependency), valid V1/V2 |
| F04 | Terminal-record preservation: 1/several records, mixed proof presence, CompactSize index 252/253; J03 index-first encoding kept, prose-order counterexample rejected |
| F05 | Graph validation: V1/V2 genuine, forward references, missing parent, multi-root permitted in bare BEEF |
| F06 | Fresh `cli/verify_core.bend` artifact via `scripts/conformance.py --prepare-artifact`, retained `test-cli.mjs` driver (exact IDs incl. certificate cases), C/JS boundary comparison in the track report |

Run (serial, bounded harness defaults; never `verify.ps1`):

```sh
python -B conformance/core-wave-6/F/generate_fixtures.py   # regenerate (must be byte-stable)
python -B conformance/core-wave-6/F/check_f.py --stage all
python -B conformance/core-wave-6/F/check_f.py --self-test  # altered-expectation controls
```

`proposed_laws.bend` (integrator-owned LAWS/PROOF text, not compiled here)
carries the proposed quantified laws for F05.
