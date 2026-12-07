#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

out=.scratch/c-abi
source_dir=conformance/c-abi
mkdir -p "$out"
export JSC_maxPerThreadStackUsage=50331648
bend="$HOME/.bend/bin/bend"
cc="clang"

"$bend" version
python3 scripts/run_bounded.py --label c-abi-prototype -- \
    "$bend" "$source_dir/bridge.bend" -o "$out/bridge.generated.c" > "$out/emit-c.json"
"$cc" -std=c99 -O2 -fvisibility=hidden -pthread -I "$out" \
    -c "$source_dir/shim.c" -o "$out/shim.o"
ar rcs "$out/libbendbsv.a" "$out/shim.o"
"$cc" -std=c99 -O2 -Wall -Wextra -Werror \
    -c "$source_dir/consumer.c" -o "$out/consumer.o"
"$cc" "$out/consumer.o" -L "$out" -lbendbsv -pthread -lm -ldl -o "$out/consumer"
python3 scripts/run_bounded.py --label c-abi-public-js -- \
    "$bend" library.bend -o "$out/library.mjs" > "$out/emit-js.json"
