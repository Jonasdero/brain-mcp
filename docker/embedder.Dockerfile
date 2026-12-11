#
# The embedder: Ollama with the embedding model baked into the image.
# Runtime needs no network, no volume and no published port; it runs as uid 10002 with a
# read-only root filesystem and a tmpfs on /tmp (Ollama writes its key and scratch files under
# HOME=/tmp):
#
#   docker run --read-only --tmpfs /tmp:size=64m,mode=1777 --network none --memory 3g \
#     brain-mcp-embedder:p3
#
# Build (on a host without IPv4, the model download needs the host network):
#   docker build --network host -f docker/embedder.Dockerfile -t brain-mcp-embedder:p3 docker
#
# Pins: the base image by tag and digest (ollama 0.34.4 was published on
# 2026-09-24, older than 14 days when pinned); the model by the sha256 of its manifest and of the
# weights layer. The build fails if the registry serves anything else.
#   base:  curl -sI -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.oci.image.index.v1+json" \
#          https://registry-1.docker.io/v2/ollama/ollama/manifests/0.34.4 | grep -i docker-content-digest
#   model: curl -s -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
#          https://registry.ollama.ai/v2/library/bge-m3/manifests/567m | sha256sum
ARG OLLAMA_IMAGE=ollama/ollama:0.34.4@sha256:8262851b2846b87c649eddf3e76beb270c52f4d1bc94559f47efde16b0841551
ARG MODEL=bge-m3
ARG MODEL_TAG=567m
ARG MODEL_MANIFEST_SHA256=7907646426070047a77226ac3e684fbbe8410524f7b4a74d02837e43f2146bab
ARG MODEL_WEIGHTS_SHA256=daec91ffb5dd0c27411bd71f29932917c49cf529a641d0168496c3a501e3062c

# ---- models: pull the model once, verify it, keep only /models ----
FROM ${OLLAMA_IMAGE} AS models
ARG MODEL
ARG MODEL_TAG
ARG MODEL_MANIFEST_SHA256
ARG MODEL_WEIGHTS_SHA256
ENV OLLAMA_MODELS=/models \
    HOME=/root
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN ollama serve >/tmp/ollama-build.log 2>&1 & \
    for _ in $(seq 1 60); do ollama list >/dev/null 2>&1 && break; sleep 1; done; \
    ollama pull "${MODEL}:${MODEL_TAG}"; \
    manifest="/models/manifests/registry.ollama.ai/library/${MODEL}/${MODEL_TAG}"; \
    echo "${MODEL_MANIFEST_SHA256}  ${manifest}" | sha256sum -c -; \
    echo "${MODEL_WEIGHTS_SHA256}  /models/blobs/sha256-${MODEL_WEIGHTS_SHA256}" | sha256sum -c -; \
    ollama cp "${MODEL}:${MODEL_TAG}" "${MODEL}"; \
    echo "${MODEL_MANIFEST_SHA256}  /models/manifests/registry.ollama.ai/library/${MODEL}/latest" | sha256sum -c -; \
    kill %1; wait || true; \
    find /models -type f -name '*.partial*' -delete; \
    chmod -R a+rX /models

# ---- runtime ----
FROM ${OLLAMA_IMAGE} AS runtime
ARG OLLAMA_IMAGE
ARG MODEL
ARG MODEL_MANIFEST_SHA256
LABEL org.opencontainers.image.base.name="${OLLAMA_IMAGE}" \
      brain-mcp.embedder.base="${OLLAMA_IMAGE}" \
      brain-mcp.embedder.model="${MODEL}" \
      brain-mcp.embedder.model_manifest_sha256="${MODEL_MANIFEST_SHA256}"
COPY --from=models /models /models
ENV OLLAMA_MODELS=/models \
    OLLAMA_NOPRUNE=1 \
    OLLAMA_HOST=0.0.0.0:11434 \
    OLLAMA_KEEP_ALIVE=-1 \
    OLLAMA_NUM_PARALLEL=1 \
    OLLAMA_MAX_LOADED_MODELS=1 \
    OLLAMA_NO_CLOUD=1 \
    HOME=/tmp
USER 10002:10002
EXPOSE 11434
