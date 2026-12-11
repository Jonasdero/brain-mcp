#
# One image, one entrypoint: /app/.venv/bin/brain-mcp-server (public MCP server, OAuth 2.1).
# The same image also provides the one-shot helpers brain-mcp-hash-password and
# brain-mcp-revoke-tokens, and ssh-keygen for the deploy-key helper script.
#
# Base and uv are pinned by exact tag + digest (multi-arch index digest). Pin rules:
# every pinned artifact is at least 14 days old when pinned.
#   python: curl -sI -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.oci.image.index.v1+json" \
#           https://registry-1.docker.io/v2/library/python/manifests/3.12.14-slim-trixie | grep -i docker-content-digest
#   uv:     curl -sI -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.oci.image.index.v1+json" \
#           https://ghcr.io/v2/astral-sh/uv/manifests/0.12.19 | grep -i docker-content-digest
# Debian trixie is required: its git (>= 2.46) provides GIT_NO_LAZY_FETCH, which the partial-clone
# read path of later phases depends on.
ARG PYTHON_IMAGE=python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f
# Debian packages, exact versions seen on 2026-10-10 (trixie). Debian drops superseded versions from
# the archive, so a build fails loudly once one of them is replaced: bump the two ARGs together with a
# new base digest. Their dependencies (libraries) are not pinned individually; the
# base digest fixes the package index state only while the archive still serves it.
ARG GIT_VERSION=1:2.47.3-0+deb13u1
ARG SSH_VERSION=1:10.0p1-7+deb13u4
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.12.19@sha256:04d046b13e60d6bcec73cbc5e1cad25d680dea90c8573340950a0ac2d1aef424

# COPY --from does not expand ARGs, so uv gets its own named stage.
FROM ${UV_IMAGE} AS uv

# ---- dev: python + uv + git + curl, used by scripts/dev.sh (lint, types, tests) ----
FROM ${PYTHON_IMAGE} AS dev
ARG GIT_VERSION
ARG SSH_VERSION
COPY --from=uv /uv /usr/local/bin/uv
# git: the integration tests run real git against a local bare remote. curl: the ops-script tests
# call it. openssh-client: the known_hosts check of REPO_URL runs ssh-keygen -F. Dev image only, never shipped.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl "git=${GIT_VERSION}" "openssh-client=${SSH_VERSION}" \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' git)" ge 1:2.46 \
    && rm -rf /var/lib/apt/lists/*
ENV UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_LINK_MODE=copy \
    UV_CACHE_DIR=/uvcache
WORKDIR /app

# ---- builder: locked, production-only virtualenv ----
FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_HTTP_TIMEOUT=120 \
    UV_CONCURRENT_DOWNLOADS=4
WORKDIR /app
# README.md is needed because pyproject.toml declares it as the readme.
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project
COPY src ./src
# UV_NO_BUILD_ISOLATION only on this step: the project is built in-process with
# the uv_build backend (pinned equal to uv in pyproject.toml); if the two ever
# diverge the build fails instead of fetching a backend from PyPI.
RUN --mount=type=cache,target=/root/.cache/uv \
    UV_NO_BUILD_ISOLATION=1 uv sync --frozen --no-dev --no-editable

# ---- runtime: virtualenv + git + ssh client, non-root ----
FROM ${PYTHON_IMAGE} AS runtime
ARG GIT_VERSION
ARG SSH_VERSION
# git and openssh-client come from Debian trixie, pinned exactly above; the build fails if git is older
# than 2.46 (GIT_NO_LAZY_FETCH). No curl or wget (a test checks that).
RUN apt-get update \
    && apt-get install -y --no-install-recommends "git=${GIT_VERSION}" "openssh-client=${SSH_VERSION}" \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' git)" ge 1:2.46 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 app \
    && useradd -u 10001 -g app -d /app -s /usr/sbin/nologin app \
    && mkdir -p /data /repo /secrets \
    && chown app:app /data /repo /secrets \
    && chmod 700 /data /repo /secrets
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
# Pinned GitHub host keys for the deploy-key ssh connection (StrictHostKeyChecking=yes).
# Root-owned and read-only for the app user; docker/github_known_hosts documents the fingerprints.
COPY --chmod=0444 docker/github_known_hosts /app/github_known_hosts
# Optional vault rules for the server instructions (VAULT_RULES_FILE, default /app/config/vault-rules.md;
# config/vault-rules.example.md shows the format). Without that file the instructions carry no vault rules.
COPY --chmod=0555 config/ /app/config/
# /data holds auth.db (and later the index), /repo the vault clone, /secrets the secret files (a
# read-only mount in production). All three must be owned by `app` and 0700; this matters for NAMED
# volumes (they inherit the image ownership on first create).
ENV BRAIN_MCP_PORT=8080 \
    DATA_DIR=/data \
    HOME=/tmp \
    TZ=UTC \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
VOLUME /data
USER app
EXPOSE 8080

# python-slim has neither curl nor wget, so a platform HTTP healthcheck stays OFF
# and the compose healthcheck is used. The check sends the origin header read from the secrets file: while the secret
# files are missing the server answers 503 (or the file read fails) and the container is unhealthy. Liveness
# only; the sync age is `brain-mcp-healthcheck --sync-age` (src/brain_mcp/healthcheck.py), run by a host monitor.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/brain-mcp-healthcheck"]

ENTRYPOINT ["/app/.venv/bin/brain-mcp-server"]
