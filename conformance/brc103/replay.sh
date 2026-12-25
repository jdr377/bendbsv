#!/usr/bin/env bash
# Repository root, Linux or WSL. Each heavy job has its own 600s deadline.
set -euo pipefail
mkdir -p .scratch
run=$(mktemp -d .scratch/brc103.XXXXXXXX)
echo "Local receipt directory $run"
if [[ $# == 0 ]]; then
  build="$run/build"
  manifest="$run/manifest.json"
  bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out "$build" > "$run/build.log"
  tail -n 1 "$run/build.log" > "$manifest"
elif [[ $# == 2 ]]; then
  build=$1
  manifest=$2
else
  echo 'Usage: bash conformance/brc103/replay.sh [BUILD_DIR MANIFEST]' >&2
  exit 2
fi
bash scripts/agent_job.sh job -- python3 -B conformance/brc103/proofs.py
rc=0
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label brc103 -- \
  python3 -B conformance/brc103/check.py "$build" "$manifest" > "$run/result.json" || rc=$?
python3 -B - "$run/result.json" "$rc" <<'PY'
import json, sys
from pathlib import Path
r = json.loads(Path(sys.argv[1]).read_bytes())
out = r["stdout"]["head"] + r["stdout"]["tail"]
print(out, end="")
print(r["stderr"]["head"] + r["stderr"]["tail"], file=sys.stderr, end="")
if int(sys.argv[2]) or r["exit_code"] or r["stdout"]["truncated"] or not out.splitlines() or \
        not out.splitlines()[-1].startswith("BRC103_OK "):
    raise SystemExit("BRC-103 failed or incomplete")
PY
