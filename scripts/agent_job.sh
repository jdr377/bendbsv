#!/usr/bin/env bash
# Run from the repository root. Keep all Linux descendants inside the deadline.
set -euo pipefail
export PATH="$HOME/.local/share/bendbsv/node-v22.23.5-linux-x64/bin:$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
if [[ ${1:-} == doctor && $# == 1 ]]; then
    exec python3 -B scripts/agent_deadline.py probe -- bash -euc '
        for name in python3 python node npm bend git cc c++ make; do
            path=$(type -P "$name") || { echo "Missing Linux tool: $name" >&2; exit 1; }
            printf "%s -> %s\n" "$name" "$path"
            case "$path" in
                /mnt/[a-z]/*|*.exe) echo "Expected a Linux tool" >&2; exit 1 ;;
            esac
        done
        python -c "import sys; sys.exit(sys.version_info.major != 3)"
        python3 -V
        node -e "console.log(process.platform,process.version); if(process.platform!==\"linux\" || process.versions.node.split(\".\")[0]!==\"22\") process.exit(1)"
        npm --version
        node -e "require(\"node:child_process\").execFileSync(\"python\",[\"-V\"],{stdio:\"inherit\"})"
        echo "PASS Linux tool resolution"
    '
fi
exec python3 -B scripts/agent_deadline.py "$@"
