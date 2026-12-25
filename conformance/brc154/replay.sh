#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
BUILD="${1:-.scratch/wave3_build}"
MANIFEST="${2:-.scratch/wave3_manifest.json}"
bash scripts/agent_job.sh job -- python3 -B conformance/brc154/proofs.py
bash scripts/agent_job.sh job -- python3 -B conformance/brc154/check.py "$BUILD" "$MANIFEST"
