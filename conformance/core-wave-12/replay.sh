#!/usr/bin/env bash
# Sweep 12 single replay command (after one bounded build).
#
#   bash conformance/core-wave-12/replay.sh <build-dir> <build-json>
#
# <build-dir> is the directory passed to adapters/consumer/build.py --out and
# <build-json> is that command's stdout file. The manifest is the final JSON
# line of <build-json>; scripts/check_wallet_snapshot.py re-verifies every JS
# artifact hash, the clean source status and the sibling snapshot before use.
#
# It runs, in order:
#   1. the native S08/S13 path regression (relative-path negative controls,
#      absolute-path pass, C/JS parity),
#   2. the wallet suites on a clean sibling snapshot with the Sweep 11
#      fixtures + receive-bridge patches and the Sweep 12 atomicity patch
#      (reconciler, recoverable flow, bridge, projection, crash, store
#      contract, compiled Bend receipt transitions),
#   3. the W10 C/JS demo (S09 baseline + S10 extension).
#
# This never edits the real sibling checkout and never broadcasts.
set -eu
cd "$(dirname "$0")/../.."
build=${1:?usage: replay.sh <build-dir> <build-json>}
records=${2:?usage: replay.sh <build-dir> <build-json>}
manifest=$(mktemp)
trap 'rm -f "$manifest"' EXIT
tail -1 "$records" > "$manifest"

bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label native-i07 -- \
  python3 -B conformance/core-wave-11/native_replay.py "$build" "$manifest"
bash scripts/agent_job.sh job -- python3 -B scripts/check_wallet_snapshot.py \
  "$build" "$manifest" --fixture-patch --integration-patch --sweep12-patch
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-10/demo.py \
  --esm "$build/js/esm" --manifest "$manifest"
