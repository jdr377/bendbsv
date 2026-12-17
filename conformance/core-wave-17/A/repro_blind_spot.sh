#!/usr/bin/env bash
# Sweep 17 lane A step 1: reproduce the W16 wallet-test blind spot.
# The W16 mock selects its indexer response from progress.at(-1), not from the
# address argument, so changing the address handed to scanAndAbsorb is invisible.
#
#   bash conformance/core-wave-17/A/repro_blind_spot.sh <staged-archive> <fresh-out-dir>
set -euo pipefail
archive=$(realpath "${1:?staged archive}")
out=$(realpath -m "${2:?fresh output directory}")
mkdir -p "$out"
cd "$archive"
if node test/w16_b_gap_scan_wallet.mjs > "$out/baseline.log" 2>&1; then
  echo "BASELINE_EXIT=0"
else
  echo "BASELINE_EXIT=$?"
fi
tail -n 1 "$out/baseline.log"
cp src/runtime/wallet_runtime.mjs "$out/wallet_runtime.orig.mjs"
python3 - "$out" <<'PY'
import sys
from pathlib import Path
out = Path(sys.argv[1])
p = Path("src/runtime/wallet_runtime.mjs")
s = p.read_text()
needle = "scanAndAbsorb({ address: derived.address, deriv: derived.deriv })"
assert s.count(needle) == 1, s.count(needle)
p.write_text(s.replace(
    needle,
    "scanAndAbsorb({ address: 'wrong-address', deriv: derived.deriv })",
))
print("MUTATED unique indexed call -> 'wrong-address'")
PY
grep -n "wrong-address" src/runtime/wallet_runtime.mjs || true
if node test/w16_b_gap_scan_wallet.mjs > "$out/wrong-address.log" 2>&1; then
  echo "WRONG_ADDRESS_EXIT=0"
else
  echo "WRONG_ADDRESS_EXIT=$?"
fi
tail -n 1 "$out/wrong-address.log"
cp "$out/wallet_runtime.orig.mjs" src/runtime/wallet_runtime.mjs
