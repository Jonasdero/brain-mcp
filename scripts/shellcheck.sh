#!/usr/bin/env bash
# Lint every shell script with shellcheck from a digest-pinned container
# (host script: needs docker; the in-container gate only runs `bash -n`).
set -euo pipefail
cd "$(dirname "$0")/.."
mapfile -t files < <(find scripts -name '*.sh' | sort)
exec docker run --rm --name "brain-mcp-shellcheck-$$" --label brain-mcp.test=shellcheck --memory 512m \
  -v "$PWD":/mnt -w /mnt \
  koalaman/shellcheck:v0.10.0@sha256:2097951f02e735b613f4a34de20c40f937a6c8f18ecb170612c88c34517221fb \
  -x -S style "${files[@]}"
