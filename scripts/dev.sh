#!/usr/bin/env bash
# Run a command inside the throwaway dev container (digest-pinned python 3.12 + uv).
# The host has neither Python 3.12 nor uv. The repo is mounted at /app, the uv
# cache at /uvcache. Container rules: --rm, unique name, label,
# memory limit.
#
#   scripts/dev.sh uv sync --frozen
#   scripts/dev.sh ./scripts/gate.sh
#
# The image brain-mcp-dev:local is built from the `dev` stage of the Dockerfile.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .uvcache
if ! docker image inspect brain-mcp-dev:local >/dev/null 2>&1; then
  docker build -q --target dev -t brain-mcp-dev:local . >/dev/null
fi
exec docker run --rm --name "brain-mcp-dev-$$" --label brain-mcp.test=dev --memory 1g \
  -v "$PWD":/app -v "$PWD/.uvcache":/uvcache -w /app \
  -e UV_PROJECT_ENVIRONMENT=/app/.venv \
  brain-mcp-dev:local "$@"
