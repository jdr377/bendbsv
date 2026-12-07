#!/bin/sh
# Install the repo-local hooks path so every commit in this repo runs
# scripts/hooks/pre-commit. Idempotent; safe to run again.
set -e
cd "$(git rev-parse --show-toplevel)"
git config core.hooksPath scripts/hooks
chmod +x scripts/hooks/pre-commit
echo "core.hooksPath = $(git config core.hooksPath)"
echo "Hook active. Bypass (discouraged): git commit --no-verify"
