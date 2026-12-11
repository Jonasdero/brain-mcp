#!/usr/bin/env bash
# The quality gate that runs inside the dev container (scripts/dev.sh): lock
# check, lint, format, types, shell syntax, tests. `scripts/full-gate.sh` wraps
# it with shellcheck, the container build and the container smoke test. CI runs
# the same two scripts.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== uv lock --check"
uv lock --check
echo "== ruff check"
uv run --frozen ruff check .
echo "== ruff format --check"
uv run --frozen ruff format --check .
echo "== mypy"
uv run --frozen mypy
echo "== shell syntax (bash -n)"
for f in scripts/*.sh scripts/ops/*.sh; do
  [ -e "$f" ] || continue
  bash -n "$f"
done
echo "== pytest"
uv run --frozen pytest tests -q
echo "GATE OK"
