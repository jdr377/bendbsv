#!/usr/bin/env bash
# Sweep 11 single replay command (after one bounded build).
#
#   bash conformance/core-wave-11/replay.sh <build-dir> <build-json>
#
# <build-dir> is the directory passed to adapters/consumer/build.py --out and
# <build-json> is that command's stdout file. The manifest is the final JSON
# line of <build-json>; scripts/check_wallet_snapshot.py re-verifies every JS
# artifact hash, the clean source status and the sibling snapshot before use.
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
  "$build" "$manifest" --fixture-patch --integration-patch
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-10/demo.py \
  --esm "$build/js/esm" --manifest "$manifest"
