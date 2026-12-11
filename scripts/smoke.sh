#!/usr/bin/env bash
# Smoke test for the production image: runs it read-only and non-root the way docker-compose.yml does
# and checks the externally visible security properties.
#
#   ./scripts/smoke.sh [image-tag]     (default: brain-mcp:dev)
#
# Needs docker, curl, python3 and openssl on the host. Prints SMOKE OK on success.
# Container rules: --rm, unique names, label brain-mcp.test=smoke, --memory limit, at
# most two containers at a time, removal only by exact name, no prune. The server container has no
# route to GitHub (github.com is mapped to loopback inside it), so no request leaves the host.
#
# Covered: deploy key generated in the volume (only the public key is printed), secrets installed over
# stdin (0600, uid 10001), 503 until the secrets exist and then 200 without a restart, 403 without the
# origin header, 401 / 404 behaviour, uid, read-only root, read-only /secrets, pinned GitHub host keys,
# git >= 2.46, no curl/wget, logs without request data, forbidden secret environment variables refused,
# test switches refused, no secret in the container environment, and verify-deploy.sh --oauth against
# the running container (full OAuth flow, tools/list == expected tools), and the second OAuth client
# "hermes" (ADR 0007): off until its secret file is installed, then on without a restart, with its own
# redirect URI that the claude.ai client does not accept.
set -euo pipefail
cd "$(dirname "$0")/.."

IMG="${1:-brain-mcp:dev}"
NAME="brain-mcp-smoke-$$"
SEC="brain-mcp-smoke-secrets-$$"
DATA="brain-mcp-smoke-data-$$"
REPO="brain-mcp-smoke-repo-$$"
PORT="${SMOKE_PORT:-18082}"
BASE="http://127.0.0.1:${PORT}"
LABEL="brain-mcp.test=smoke"
PASSWORD="smoke-pw-$$-$(head -c 6 /dev/urandom | base64 | tr -d '/+=\n')"
WORK="$(mktemp -d)"
chmod 700 "$WORK"

cleanup() {
  # By exact name only (this run's containers and volumes), never by broad listing.
  for n in "$NAME" "${NAME}-hash" "${NAME}-inst" "${NAME}-env" "${NAME}-sw" "${NAME}-sh" "${NAME}-chk" \
    "${NAME}-count" "${NAME}-root" "${NAME}-hinst"; do
    docker rm -f "$n" >/dev/null 2>&1 || true
  done
  docker volume rm -f "$SEC" "$DATA" "$REPO" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  echo "SMOKE FAIL: $*" >&2
  docker logs "$NAME" 2>&1 | tail -30 >&2 || true
  exit 1
}
ok() { echo "ok - $*"; }

# A one-shot container of the image (no network, own volumes). usage: once NAME [docker run args...]
once() {
  local n="$1"
  shift
  docker run --rm --label "$LABEL" --memory 256m --name "${NAME}-${n}" "$@"
}

CLIENT_ID="smoke-client"
HERMES_ID="smoke-hermes"
HERMES_REDIRECT="http://localhost:47813/callback"
HERMES_SECRET="$(head -c 36 /dev/urandom | base64 | tr -d '\n')"
CLIENT_SECRET="$(head -c 36 /dev/urandom | base64 | tr -d '\n')"
ORIGIN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
HASH="$(printf '%s\n' "$PASSWORD" | once hash -i --network none --entrypoint /app/.venv/bin/brain-mcp-hash-password "$IMG")"
case "$HASH" in scrypt\$32768\$*) ;; *) fail "password hash generation failed" ;; esac

# (1) the deploy key is generated INSIDE the volume; only the public key is printed
# The public tree has no scripts/ops (docs/SELF_HOSTING.md): there the key comes from ssh-keygen directly.
OPS=0
[ -x scripts/ops/make-deploy-key.sh ] && OPS=1
OPS_ENV=(env BRAIN_MCP_SSH="" BRAIN_MCP_IMAGE="$IMG" BRAIN_MCP_SECRETS_VOLUME="$SEC")
if [ "$OPS" = 1 ]; then
  out="$("${OPS_ENV[@]}" ./scripts/ops/make-deploy-key.sh --apply 2>&1)" || fail "make-deploy-key.sh failed: $out"
  printf '%s\n' "$out" | grep -q '^STATUS=created$' || fail "deploy key was not created: $out"
  printf '%s\n' "$out" | grep -q '^PUBLIC_KEY=ssh-ed25519 ' || fail "no public key printed"
  printf '%s\n' "$out" | grep -q '^FINGERPRINT=SHA256:' || fail "no fingerprint printed"
  case "$out" in *PRIVATE*) fail "the private key was printed" ;; esac
  fp1="$(printf '%s\n' "$out" | sed -n 's/^FINGERPRINT=//p')"
else
  once keygen --network none -v "$SEC":/secrets --entrypoint ssh-keygen "$IMG" \
    -q -t ed25519 -N "" -C brain-mcp -f /secrets/deploy_key || fail "ssh-keygen in the volume failed"
fi
perm="$(once chk --network none -v "$SEC":/secrets:ro --entrypoint /app/.venv/bin/python "$IMG" -c \
  'import os;s=os.stat("/secrets/deploy_key");print(oct(s.st_mode & 0o777), s.st_uid)')"
[ "$perm" = "0o600 10001" ] || fail "deploy_key has '$perm', expected '0o600 10001'"
if [ "$OPS" = 1 ]; then
  out2="$("${OPS_ENV[@]}" ./scripts/ops/make-deploy-key.sh --apply 2>&1)" || fail "second make-deploy-key.sh failed"
  printf '%s\n' "$out2" | grep -q '^STATUS=exists$' || fail "second run did not keep the key"
  [ "$(printf '%s\n' "$out2" | sed -n 's/^FINGERPRINT=//p')" = "$fp1" ] || fail "the key changed on the second run"
  ok "deploy key generated in the volume (0600, uid 10001), only the public key printed, second run keeps it"
else
  ok "deploy key generated in the volume with ssh-keygen (0600, uid 10001)"
fi

# (2) start the server like the compose file does: read-only, tmpfs, repo/data rw, secrets ro. The
# secrets are not installed yet. github.com resolves to loopback inside the container (no egress).
docker run -d --rm --label "$LABEL" --memory 512m --name "$NAME" --init --read-only --tmpfs /tmp:size=64m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$DATA":/data -v "$REPO":/repo -v "$SEC":/secrets:ro -p "127.0.0.1:${PORT}:8080" \
  --add-host github.com:127.0.0.1 --add-host ssh.github.com:127.0.0.1 \
  --health-interval 5s --health-start-period 5s --health-timeout 3s --health-retries 3 \
  -e PUBLIC_BASE_URL="$BASE" -e OAUTH_CLIENT_ID="$CLIENT_ID" -e HERMES_OAUTH_CLIENT_ID="$HERMES_ID" -e TRUST_PROXY_HOPS=0 \
  -e REPO_URL=git@github.com:your-org/your-vault.git -e WRITE_TOOLS_ENABLED=0 \
  "$IMG" >/dev/null

code=""
for _ in $(seq 1 40); do
  code="$(curl -sS -o /dev/null -w '%{http_code}' "${BASE}/.well-known/oauth-protected-resource/mcp" 2>/dev/null || true)"
  [ "$code" = "503" ] && break
  sleep 1
done
[ "$code" = "503" ] || fail "without secret files the server answered '$code', expected 503"
started_before="$(docker inspect --format '{{.State.StartedAt}}' "$NAME")"
sleep 6
status="$(docker inspect --format '{{.State.Health.Status}}' "$NAME")"
[ "$status" != "healthy" ] || fail "container is healthy although the secrets are missing"
ok "no secrets installed: 503 on the metadata, container not healthy ($status)"

# (3) install the secrets over stdin into the volume, the way scripts/ops/install-secrets.sh does
inst() { # name value
  printf '%s\n' "$2" | once inst -i --network none -v "$SEC":/secrets --entrypoint /app/.venv/bin/brain-mcp-install-secret "$IMG" "$1"
}
for pair in "oauth_client_secret:$CLIENT_SECRET" "admin_password_hash:$HASH" "origin_secret:$ORIGIN"; do
  res="$(inst "${pair%%:*}" "${pair#*:}")"
  [ "$res" = "INSTALLED ${pair%%:*}" ] || fail "installing ${pair%%:*} gave '$res'"
done
listing="$(once chk --network none -v "$SEC":/secrets:ro --entrypoint /app/.venv/bin/brain-mcp-install-secret "$IMG" --list)"
for n in oauth_client_secret admin_password_hash origin_secret; do
  printf '%s\n' "$listing" | grep -q "^$n present mode=0600 uid=10001$" || fail "$n is not 0600 uid 10001: $listing"
done
# the installer refuses to run as root (the files must belong to the server user)
if printf '%s\n' "$ORIGIN" | once root -i --network none --user 0 -v "$SEC":/secrets \
  --entrypoint /app/.venv/bin/brain-mcp-install-secret "$IMG" origin_secret >/dev/null 2>&1; then
  fail "the secret installer ran as root"
fi
ok "secrets installed over stdin: 0600, uid 10001; the installer refuses root"

# (4) the same running container serves 200 within the poll interval, without a restart
code=""
for _ in $(seq 1 40); do
  code="$(curl -sS -o /dev/null -w '%{http_code}' -H "X-Main-Auth: $ORIGIN" "${BASE}/.well-known/oauth-protected-resource/mcp" 2>/dev/null || true)"
  [ "$code" = "200" ] && break
  sleep 1
done
[ "$code" = "200" ] || fail "metadata is '$code' 40 s after the secrets were installed, expected 200"
[ "$(docker inspect --format '{{.State.StartedAt}}' "$NAME")" = "$started_before" ] || fail "the container restarted"
ok "503 turned into 200 without a restart"

# (5) the origin header is mandatory; 401 and 404 behaviour with it
code="$(curl -sS -o /dev/null -w '%{http_code}' "${BASE}/.well-known/oauth-protected-resource/mcp")"
[ "$code" = "403" ] || fail "request without the origin header returned $code, expected 403"
code="$(curl -sS -o /dev/null -w '%{http_code}' -H "X-Main-Auth: wrong-$ORIGIN" "${BASE}/healthz")"
[ "$code" = "403" ] || fail "wrong origin header returned $code, expected 403 before routing"
headers="$(curl -sS -o /dev/null -D - -X POST -H "X-Main-Auth: $ORIGIN" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d '{}' "${BASE}/mcp")"
printf '%s\n' "$headers" | head -1 | grep -q ' 401' || fail "/mcp without token is not 401"
printf '%s\n' "$headers" | grep -qi '^www-authenticate:.*resource_metadata=' || fail "no resource_metadata challenge"
for path in /healthz /sse /register /secret-path-xyz; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' -H "X-Main-Auth: $ORIGIN" "${BASE}${path}")"
  [ "$code" = "404" ] || fail "$path returned $code, expected 404"
done
ok "403 without origin header; /mcp without token -> 401 with resource_metadata; unknown paths -> 404"

# (5b) the second client "hermes": configured by env, but off until its secret file is installed; then on
# without a restart. Each client has its own redirect URI; the claude.ai client never accepts Hermes's.
CH="$(printf 'smoke-verifier' | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
authz() { # client_id redirect_uri -> HTTP status of GET /authorize
  curl -sS -o /dev/null -w '%{http_code}' -H "X-Main-Auth: $ORIGIN" -G "${BASE}/authorize" \
    --data-urlencode response_type=code --data-urlencode client_id="$1" --data-urlencode redirect_uri="$2" \
    --data-urlencode code_challenge="$CH" --data-urlencode code_challenge_method=S256
}
CLAUDE_REDIRECT="https://claude.ai/api/mcp/auth_callback"
[ "$(authz "$CLIENT_ID" "$CLAUDE_REDIRECT")" = "200" ] || fail "claude.ai client cannot start the OAuth flow"
[ "$(authz "$HERMES_ID" "$HERMES_REDIRECT")" = "400" ] || fail "the Hermes client is on before its secret is installed"
res="$(printf '%s\n' "$HERMES_SECRET" | once hinst -i --network none -v "$SEC":/secrets --entrypoint /app/.venv/bin/brain-mcp-install-secret "$IMG" hermes_oauth_client_secret)"
[ "$res" = "INSTALLED hermes_oauth_client_secret" ] || fail "installing the Hermes secret gave '$res'"
listing="$(once chk --network none -v "$SEC":/secrets:ro --entrypoint /app/.venv/bin/brain-mcp-install-secret "$IMG" --list)"
printf '%s\n' "$listing" | grep -q '^hermes_oauth_client_secret present mode=0600 uid=10001$' ||
  fail "the Hermes secret is not 0600 uid 10001: $listing"
code=""
for _ in $(seq 1 20); do
  code="$(authz "$HERMES_ID" "$HERMES_REDIRECT")"
  [ "$code" = "200" ] && break
  sleep 2
done
[ "$code" = "200" ] || fail "the Hermes client is not on 40 s after its secret was installed (got '$code')"
[ "$(docker inspect --format '{{.State.StartedAt}}' "$NAME")" = "$started_before" ] || fail "the container restarted"
[ "$(authz "$HERMES_ID" "$CLAUDE_REDIRECT")" = "400" ] || fail "Hermes accepted claude.ai's redirect URI"
[ "$(authz "$CLIENT_ID" "$HERMES_REDIRECT")" = "400" ] || fail "claude.ai accepted Hermes's redirect URI"
[ "$(authz "$HERMES_ID" "http://localhost:47814/callback")" = "400" ] || fail "Hermes accepted another port"
ok "Hermes client: off without its secret, on within the poll interval without a restart, own redirect URI only"

# (6) container healthy (the healthcheck reads /secrets/origin_secret)
status=""
for _ in $(seq 1 60); do
  status="$(docker inspect --format '{{.State.Health.Status}}' "$NAME")"
  [ "$status" = "healthy" ] && break
  sleep 1
done
[ "$status" = "healthy" ] || fail "health status is '$status' after 60 s"
ok "healthcheck healthy"

# (7) uid, read-only filesystems, pinned host keys, git and ssh, no download tools
[ "$(docker exec "$NAME" id -u)" = "10001" ] || fail "not running as uid 10001"
if docker exec "$NAME" python -c 'open("/etc/probe","w")' >/dev/null 2>&1; then fail "root filesystem is writable"; fi
if docker exec "$NAME" python -c 'open("/secrets/probe","w")' >/dev/null 2>&1; then fail "/secrets is writable in the server"; fi
docker exec "$NAME" python -c 'open("/data/probe","w").close();open("/repo/probe","w").close();open("/tmp/probe","w").close()' ||
  fail "/data, /repo or /tmp is not writable"
docker exec "$NAME" python -c 'import os;assert os.path.exists("/data/auth.db")' || fail "no auth.db in /data"
ok "uid 10001; root fs and /secrets read-only; /data, /repo, /tmp writable"

known="$(docker exec "$NAME" ssh-keygen -lf /app/github_known_hosts)"
for fp in 'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU' 'SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM' \
  'SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s'; do
  printf '%s\n' "$known" | grep -qF "$fp" || fail "pinned GitHub host key $fp missing in /app/github_known_hosts"
done
printf '%s\n' "$known" | grep -qF '[ssh.github.com]:443' || fail "no pinned key for ssh.github.com:443"
if docker exec "$NAME" python -c 'open("/app/github_known_hosts","a")' >/dev/null 2>&1; then fail "known_hosts is writable"; fi
gitv="$(docker exec "$NAME" git --version | sed -n 's/^git version \([0-9]*\.[0-9]*\).*/\1/p')"
[ "$(printf '%s\n2.46\n' "$gitv" | sort -V | head -1)" = "2.46" ] || fail "git $gitv is older than 2.46"
docker exec "$NAME" ssh -V >/dev/null 2>&1 || fail "ssh is missing"
ok "GitHub host keys pinned (ed25519, ecdsa, rsa; port 22 and 443); git $gitv >= 2.46; ssh present"
if once sh --network none --entrypoint sh "$IMG" -c 'command -v curl || command -v wget' >/dev/null 2>&1; then
  fail "curl or wget present in the image"
fi
ok "no curl/wget in the image"

# (8) the container environment holds no secret
env_json="$(docker inspect --format '{{json .Config.Env}}' "$NAME")"
for secret in "$CLIENT_SECRET" "$HASH" "$ORIGIN" "$PASSWORD" "$HERMES_SECRET"; do
  case "$env_json" in *"$secret"*) fail "a secret value is in the container environment" ;; esac
done
ok "no secret in the container environment"

# (9) the allowlist log line and logs without request data
COUNTS="$(once count --network none --entrypoint /app/.venv/bin/python "$IMG" -c \
  'from brain_mcp.allowlist import LOCAL_WRITE_TOOLS, READ_TOOLS; print(len(READ_TOOLS), len(LOCAL_WRITE_TOOLS))')"
read -r NREAD NLOCAL <<<"$COUNTS"
[ -n "${NREAD:-}" ] && [ -n "${NLOCAL:-}" ] || fail "could not read the tool counts from the image: '$COUNTS'"
curl -sS -o /dev/null -H "X-Main-Auth: $ORIGIN" "${BASE}/secret-path-xyz" || true
curl -sS -o /dev/null -X POST -H "X-Main-Auth: $ORIGIN" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d 'leaked-body-marker-777' "${BASE}/mcp?q=leaked-query-marker-777" || true
sleep 1
logs="$(docker logs "$NAME" 2>&1)"
printf '%s\n' "$logs" | grep -q "Tool allowlist: ${NREAD} read-only + ${NLOCAL} local-write + 0 write" ||
  fail "'Tool allowlist: ${NREAD} read-only + ${NLOCAL} local-write + 0 write' not in the logs (writes must be off)"
for marker in 'secret-path-xyz' 'leaked-.*-marker-777' "$ORIGIN" "$CLIENT_SECRET" "$PASSWORD" "$HERMES_SECRET"; do
  hits="$(printf '%s\n' "$logs" | grep -c -e "$marker" || true)"
  [ "$hits" = "0" ] || fail "request data or a secret appeared in the container logs"
done
ok "allowlist ${NREAD} read-only + ${NLOCAL} local-write + 0 write; no request path, query, body or secret in the logs"

# (10) the full OAuth flow and tools/list against the running container, with the real ops script
CREDS="$WORK/credentials.txt"
(
  umask 077
  printf 'PUBLIC_BASE_URL=%s\nOAUTH_CLIENT_ID=%s\nOAUTH_CLIENT_SECRET=%s\nADMIN_LOGIN_PASSWORD=%s\nBRAIN_MAIN_AUTH=%s\n' \
    "$BASE" "$CLIENT_ID" "$CLIENT_SECRET" "$PASSWORD" "$ORIGIN" >"$CREDS"
)
if [ "$OPS" = 1 ]; then
  vout="$(env BRAIN_MCP_SSH="" BRAIN_MCP_CONTAINER="$NAME" ./scripts/ops/verify-deploy.sh --url "$BASE" --oauth \
    --credentials "$CREDS" --origin-from-credentials 2>&1)" || fail "verify-deploy.sh failed: $vout"
  printf '%s\n' "$vout" | grep -q '^VERIFY OK$' || fail "verify-deploy.sh did not print VERIFY OK"
  ok "verify-deploy.sh --oauth: full OAuth flow, tools/list == expected tools"
else
  echo "skip - (10) needs scripts/ops/verify-deploy.sh; tests/test_oauth_flow.py covers the OAuth flow"
fi

# (11) forbidden secret environment variables and test switches abort startup (the server runs: 2 containers)
for var in GIT_SSH_KEY GIT_SSH_COMMAND OAUTH_CLIENT_SECRET HERMES_OAUTH_CLIENT_SECRET ADMIN_PASSWORD_HASH BRAIN_MAIN_AUTH X_MAIN_AUTH; do
  set +e
  out="$(timeout 30 docker run --rm --label "$LABEL" --memory 256m --name "${NAME}-env" -e "$var=x" \
    -e PUBLIC_BASE_URL="$BASE" -e OAUTH_CLIENT_ID=c -e REPO_URL=git@github.com:your-org/your-vault.git "$IMG" 2>&1)"
  rc=$?
  set -e
  [ "$rc" -ne 124 ] || fail "container with $var set did not exit within 30 s"
  [ "$rc" -ne 0 ] || fail "container started with $var set"
  printf '%s\n' "$out" | grep -q "$var" || fail "startup error does not name $var"
done
ok "GIT_SSH_KEY, GIT_SSH_COMMAND, OAUTH_CLIENT_SECRET, HERMES_OAUTH_CLIENT_SECRET, ADMIN_PASSWORD_HASH, BRAIN_MAIN_AUTH, X_MAIN_AUTH refused"
set +e
out="$(timeout 30 docker run --rm --label "$LABEL" --memory 256m --name "${NAME}-sw" \
  -e BRAIN_MCP_TEST_SECRETS_DIR=/tmp/x -e PUBLIC_BASE_URL="$BASE" -e OAUTH_CLIENT_ID=c \
  -e REPO_URL=git@github.com:your-org/your-vault.git "$IMG" 2>&1)"
rc=$?
set -e
[ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] || fail "test switch accepted without BRAIN_MCP_TEST_ALLOW (rc=$rc)"
printf '%s\n' "$out" | grep -q 'BRAIN_MCP_TEST_' || fail "refusal does not name the test switch"
ok "BRAIN_MCP_TEST_* refused by the production image"

echo "SMOKE OK"
