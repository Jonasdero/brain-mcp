#!/usr/bin/env bash
# The full gate on the host: shellcheck, in-container gate (lock, lint, format,
# types, tests), compose invariants (once docker-compose.yml exists), container build,
# container checks. Prints FULL GATE OK.
#
#   ./scripts/full-gate.sh
#
# Needs docker, curl, python3 and openssl on the host. Builds the image tag brain-mcp:dev, or the tag in
# IMAGE_TAG (a second worktree uses its own tag); remove it only by exact tag with `docker rmi <tag>`.
# The smoke test (scripts/smoke.sh) runs the built image with test containers.
set -euo pipefail
cd "$(dirname "$0")/.."
IMG="${IMAGE_TAG:-brain-mcp:dev}"

echo "=== shellcheck"
./scripts/shellcheck.sh
echo "=== gate (dev container)"
./scripts/dev.sh uv sync --frozen
./scripts/dev.sh ./scripts/gate.sh
if [ -f docker-compose.yml ]; then
  echo "=== docker compose config"
  PUBLIC_BASE_URL=https://brain.example.org OAUTH_CLIENT_ID=c \
    docker compose -f docker-compose.yml config -q
  PUBLIC_BASE_URL=https://brain.example.org OAUTH_CLIENT_ID=c \
    docker compose -f docker-compose.yml config --format json | python3 scripts/check_compose.py
fi
echo "=== docker build"
docker build -t "$IMG" .
echo "=== sqlite-vec loads in the runtime image"
docker run --rm --name "brain-mcp-sqlite-$$" --label brain-mcp.test=sqlite --memory 256m \
  --entrypoint /app/.venv/bin/python "$IMG" -c \
  "import sqlite3,sqlite_vec;c=sqlite3.connect(':memory:');c.enable_load_extension(True);sqlite_vec.load(c);print(c.execute('select vec_version()').fetchone()[0])"
if [ -x scripts/smoke.sh ]; then
  echo "=== smoke"
  ./scripts/smoke.sh "$IMG"
fi
echo "FULL GATE OK"
