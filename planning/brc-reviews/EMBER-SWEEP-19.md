# Sweep 19 — close the GAP1 decoding gap

## Prompt A — implementation and handoff

One lead, one repair, one final consumer build. No new wallet features. Start from a checked descendant of 97f3517. Read AGENTS.md, W18 REPORT.md and the pinned BRC-155 lines 65–107. GAP1 wire canonicality is a local ABI contract. The BRC supplies the stop rule. Record both clean HEADs. Use a WSL shell in /mnt/e/bendbsv for the entire execution.

~~~bash
bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label tags -- node conformance/core-wave-19/check_gap_tags.mjs .scratch/w18/consumer-build
~~~

Baseline on W18 build ea48767 (wallet.mjs 756e64b8…) exits 1 with three FAIL IDs for 2, 255 and 1, each reporting ok recovered. One empty observation, gap limit three, then no new observations. Only byte 4 changes. Unknown tags must fail. A stopped frame with scanning fields still set conflicts with the encoder. Keep the valid incomplete and complete controls. A canonical stopped frame remains supported. Progress is host-supplied and unauthenticated. Do not claim the codec independently proves a scan happened.

1. Fix decode_gap_progress in adapters/consumer/wallet_bridge.bend at the source. Currently U32.is_eq(tag, 0) collapses every other byte into stopped. Require exact tags and canonical fields in Bend and align public JS helpers. Check scanning and stopped boundary fields, unknown observation bytes, framing, exact end and hit-count representability across resumed chunks. Keep errors typed and outputs empty. No JS-only filtering. Keep op 65 unchanged.
2. Add equivalent controls to compiled bridge, independent public C and JS tests. Run the unchanged probe. Add lightweight proof obligations for the local decoder where appropriate, with ledger and evidence checks per AGENTS.md. Preserve the original 6/8/9 distinctions. Check the exact-stop law comment against the actual cursor in its statement. A general theorem is a separate task. Correct the report's call paths. JS calls wallet_core.mjs directly. C uses host.c and the worker.
3. Keep a single run directory under an ignored path. Use mktemp -d for fresh runs. Never clear shared directories, discard local edits or regenerate the global law inventory for a count. Use git show for prior versions, git archive for sibling snapshots. A full local clone is needed only if a check requires Git history and cannot use the existing clean checkout. Keep the same HEAD during the measured build. Record implementation SHA, commit scoped source and tests first, then build into a fresh ignored path and capture stdout there. Use the W18 replay with explicit absolute paths to the new build, manifest and a fresh ignored run directory. Keep the old manifest and baseline unchanged. Retain concise decisive evidence outside scratch once. If the build inputs change, rebuild.
4. Use job (600s) and standard resource guards, no overrides, one heavy job at a time. Require successful exit AND exact success marker, reject failure banners. Run changed modules, affected proof prefixes and fixtures plus strict controls and the bounded W18 replay. Do not run verify.ps1, --verdict, pushes, live wallets, network or installs. Leave sibling untouched. No Beads remote. Record first unmet criteria and commit locally.

## Prompt B — audit and repair

Preserve the first submission SHA. Try to falsify your claims before leaving. Compare the same raw malformed frames at all three boundaries. Can a decoder or op 69 still publish on an unknown tag, inconsistent stopped fields, a truncated resume, or a wrapped count? Which valid cases still work? Confirm the exact IDs and absence of output on rejection. Demonstrate that a bypass at the Bend boundary is caught even if the JS helper rejects the frame. Inspect actual artifact hashes and fresh replay paths.

Repair every achievable in-scope omission while context is available. Retain the original failure, rerun the unchanged test and affected neighbours, update evidence and commit corrections separately. Report tested and final revisions, remaining limits and both statuses. Freeze only the final evidence.
