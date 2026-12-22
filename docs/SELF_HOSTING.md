# Self-hosting

This guide runs brain-mcp with Docker Compose behind your own TLS reverse proxy. The examples use
`brain.example.com` as the public host name and `your-org/your-vault` as the vault repository. Replace both.

- [What you need](#what-you-need)
- [Deployment overview](#deployment-overview)
- Install: [1. Configure](#1-configure) · [2. Start](#2-start) · [3. Install the secrets](#3-install-the-secrets) ·
  [4. Create the deploy key](#4-create-the-deploy-key) ·
  [5. Configure the reverse proxy](#5-configure-the-reverse-proxy) · [6. Check the server](#6-check-the-server)
- [Configuration reference](#configuration-reference)
- [Sync and index](#sync-and-index)
- Operate: [Upgrade](#upgrade) · [Backup and restore](#backup-and-restore) ·
  [Secret rotation and token revocation](#secret-rotation-and-token-revocation) · [Troubleshooting](#troubleshooting)
- Options: [Hidden notes](#hidden-notes) · [Write tools](#write-tools) · [Vault rules](#vault-rules)

## What you need

- A host with Docker and Docker Compose. The embedder needs about 3 GB of memory, the server at most 512 MB.
- A DNS name for the server and a reverse proxy that terminates TLS (Caddy, Traefik, nginx).
- Your vault as a git repository on a server you reach over SSH: GitHub, Forgejo, Gitea, GitLab or another
  git server. The server uses a deploy key. GitHub's host keys are pinned in the image
  (`docker/github_known_hosts`). For another git server you pin its host key yourself
  ([Other git servers](#other-git-servers)).
- `openssl` on the host, to make random secrets.

## Deployment overview

```mermaid
flowchart TB
    internet(["Internet"])
    subgraph proxynet["Network brain_default"]
        proxy["Reverse proxy<br/>TLS for brain.example.com<br/>sets X-Main-Auth"]
        server["Service brain-mcp<br/>port 8080, not published<br/>uid 10001, read-only root"]
    end
    subgraph embednet["Network brain_embed (internal, no internet)"]
        embedder["Service embedder<br/>Ollama with bge-m3<br/>port 11434, not published"]
    end
    repo[("Volume brain_repo<br/>vault clone, a cache")]
    data[("Volume brain_data<br/>index.db, auth.db, stats.db")]
    secrets[("Volume brain_secrets<br/>secret files, deploy key<br/>mounted read-only")]
    github[("Vault repository<br/>on your git server")]

    internet -- "HTTPS 443" --> proxy
    proxy -- "HTTP" --> server
    server -- "HTTP /api/embed" --> embedder
    server --- repo
    server --- data
    server --- secrets
    server -- "SSH 22 or 443" --> github
```

- `docker-compose.yml` defines two services. `brain-mcp` is the MCP server. `embedder` is Ollama with the
  embedding model built into the image.
- Neither service publishes a port. Only your reverse proxy reaches `brain-mcp`. Only `brain-mcp` reaches the
  embedder, over the internal network `embed`.
- Docker Compose prefixes the names with the project name. With `COMPOSE_PROJECT_NAME=brain` the volumes are
  `brain_brain_repo`, `brain_brain_data` and `brain_brain_secrets`, and the image is `brain-brain-mcp`.

## 1. Configure

Create `.env` next to `docker-compose.yml`. It holds configuration only, never secrets:

```bash
COMPOSE_PROJECT_NAME=brain
PUBLIC_BASE_URL=https://brain.example.com
OAUTH_CLIENT_ID=claude-connector
REPO_URL=git@github.com:your-org/your-vault.git   # or ssh://git@git.example.com:2222/you/your-vault.git
GIT_AUTHOR_NAME=Brain MCP Bot
GIT_AUTHOR_EMAIL=brain-mcp-bot@users.noreply.github.com
```

`.env.example` lists every option with its default. The [configuration reference](#configuration-reference)
explains each one. `REPO_URL` must have one of the two forms above. The server refuses other URLs at startup.
Use the second form when your host cannot reach port 22.

## 2. Start

```bash
docker compose up -d --build
docker compose ps
```

The first build downloads and verifies the embedding model. Until the secret files exist, the server answers
every request with 503 and the container is unhealthy. This is expected.

## 3. Install the secrets

Secrets are files in the volume `brain_brain_secrets`, never environment variables. The server refuses to start
when a secret is in its environment. The helper `brain-mcp-install-secret` reads each value from stdin and
writes it with mode 0600 as the server user. The `helper` function below runs one tool of the image in a
one-shot container without network access:

```bash
IMG=brain-brain-mcp
VOL=brain_brain_secrets
helper() {
  docker run --rm -i --network none --user 10001:10001 --cap-drop ALL --read-only \
    -v "$VOL:/secrets" --entrypoint "$1" "$IMG" "${@:2}"
}

umask 077
openssl rand -hex 32 > oauth_client_secret.txt   # you need this value in the client
openssl rand -hex 32 > origin_secret.txt         # you need this value in the reverse proxy
helper /app/.venv/bin/brain-mcp-install-secret oauth_client_secret < oauth_client_secret.txt
helper /app/.venv/bin/brain-mcp-install-secret origin_secret < origin_secret.txt
# The admin password protects the consent page. Only its scrypt hash goes into the volume.
read -rs -p 'Admin password: ' PW; echo
printf '%s\n' "$PW" | helper /app/.venv/bin/brain-mcp-hash-password \
  | helper /app/.venv/bin/brain-mcp-install-secret admin_password_hash
unset PW
helper /app/.venv/bin/brain-mcp-install-secret --list
```

`--list` must show `oauth_client_secret`, `origin_secret` and `admin_password_hash`. Keep the two `.txt` files
in a password manager and delete them from the host. The server picks up the files without a restart.

## 4. Create the deploy key

```bash
helper ssh-keygen -q -t ed25519 -N "" -C brain-mcp -f /secrets/deploy_key
helper ssh-keygen -y -f /secrets/deploy_key
```

Add the printed public key as a deploy key to the vault repository on your git server (on GitHub and Forgejo:
Settings, Deploy keys). Keep it read-only for the
read tools. Allow write access only when you enable the [write tools](#write-tools).

### Other git servers

The image pins only GitHub's host keys. For another git server, pin its host key in a known_hosts file in the
secrets volume:

```bash
ssh-keyscan -p 2222 git.example.com > known_hosts   # leave out -p for port 22
ssh-keygen -lf known_hosts                          # compare with the fingerprints your server shows
helper sh -c 'umask 077; cat > /secrets/known_hosts' < known_hosts
```

Then set `KNOWN_HOSTS_PATH=/secrets/known_hosts` and `REPO_URL=ssh://git@git.example.com:2222/you/your-vault.git`.
Compare the fingerprints over a channel you trust, for example the admin page of your server. The server refuses
to start when ssh finds no key for the host of `REPO_URL` in that file (`ssh-keygen -F`). The SSH user
must be `git`, which is the default of GitHub, Forgejo, Gitea and GitLab.

## 5. Configure the reverse proxy

The service `brain-mcp` publishes no port. Put your proxy on the compose network (`brain_default`) and forward
`https://brain.example.com` to `brain-mcp:8080`. The proxy must:

- keep the `Host` header,
- set the header `X-Main-Auth` to the value of `origin_secret` (and replace a value that the client sent).

The server refuses every request without this header with 403. Thus nobody can bypass the proxy and its
rate limits. A Caddy example, with the origin secret in the environment variable `BRAIN_ORIGIN_SECRET` of
the Caddy container:

```caddyfile
brain.example.com {
  reverse_proxy brain-mcp:8080 {
    header_up X-Main-Auth {env.BRAIN_ORIGIN_SECRET}
  }
}
```

When the proxy appends to `X-Forwarded-For`, set `TRUST_PROXY_HOPS` to the number of proxies that you trust.
Behind a Cloudflare Tunnel, set `CLIENT_IP_HEADER=Cf-Connecting-Ip`; Cloudflare overwrites that header. Leave it
empty behind a proxy that passes client headers through, because a client could set it to dodge the rate limits.
Configure ingress rate limits, request-size caps, and read timeouts on your reverse proxy: the container has a
512 MiB memory limit and relies on the reverse proxy for connection-level throttling and body-size enforcement.

Each request passes these checks in this order:

```mermaid
flowchart TD
    req["Request at brain-mcp:8080"] --> s{"Secret files<br/>installed?"}
    s -- no --> e503["503 Service Unavailable"]
    s -- yes --> o{"X-Main-Auth equals<br/>origin_secret?"}
    o -- no --> e403["403 Forbidden"]
    o -- yes --> p{"Path"}
    p -- "/.well-known/*, /authorize, /token" --> oauth["OAuth endpoints"]
    p -- "/mcp" --> org{"Origin header absent<br/>or in ALLOWED_ORIGINS?"}
    p -- other --> e404["404 Not Found"]
    org -- no --> e403b["403 origin not allowed"]
    org -- yes --> t{"Valid bearer token?"}
    t -- no --> ra{"Limit per client<br/>address OK?"}
    ra -- no --> e429a["429 Too Many Requests"]
    ra -- yes --> e401["401 with WWW-Authenticate"]
    t -- yes --> r{"Limit of<br/>the client OK?"}
    r -- no --> e429["429 Too Many Requests"]
    r -- yes --> tools["MCP tools, filtered<br/>by the client policy"]
```

## 6. Check the server

```bash
docker compose ps                                                                  # brain-mcp: healthy
curl -s https://brain.example.com/.well-known/oauth-protected-resource/mcp         # JSON with the resource URL
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://brain.example.com/mcp     # 401 without a token
```

Then connect a client ([client setup](./CLIENT_SETUP.md)) and call `get_status`:

| Field | Expected value |
|---|---|
| `repo_ok` | `true` after the first clone |
| `embedder_ok` | `true` when the embedder answers |
| `embeddings_pending` | Falls to `0` after the first full index. Search uses partial embeddings while they become ready |
| `writes_enabled` | `false` unless you set `WRITE_TOOLS_ENABLED=1` |
| `last_error_class` | `null` when the last sync worked |

## Configuration reference

Set these variables in `.env`. `docker-compose.yml` passes them to the server. Secrets are never variables.

| Variable | Default | Purpose |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | name of the folder | Prefix of the volume, network and image names. The examples use `brain` |
| `PUBLIC_BASE_URL` | none, required | Public HTTPS origin, for example `https://brain.example.com`. The OAuth issuer and the resource `<PUBLIC_BASE_URL>/mcp` come from it |
| `OAUTH_CLIENT_ID` | none, required | Client id of the main OAuth client. You enter it in the client |
| `REPO_URL` | `git@github.com:your-org/your-vault.git` | SSH URL of the vault repository: `git@host:path.git` or `ssh://git@host[:port]/path.git` |
| `KNOWN_HOSTS_PATH` | `/app/github_known_hosts` | known_hosts file with the pinned host key of the git server. The server refuses to start when the host of `REPO_URL` is not in it |
| `REPO_BRANCH` | `main` | Branch that the server reads and writes |
| `GIT_AUTHOR_NAME` | `Brain MCP Bot` | Author name of the commits of the write tools |
| `GIT_AUTHOR_EMAIL` | `brain-mcp-bot@users.noreply.github.com` | Author email of the commits of the write tools |
| `ALLOWED_REDIRECT_URIS` | `https://claude.ai/api/mcp/auth_callback,http://localhost:33418/callback` | Exact redirect URIs of the main client: claude.ai and Claude Code |
| `ALLOWED_ORIGINS` | `https://claude.ai` | Browser origins that may call `/mcp`. A request without an `Origin` header is not affected |
| `HERMES_OAUTH_CLIENT_ID` | empty (off) | Optional second confidential client. Its secret is the file `hermes_oauth_client_secret` |
| `PUBLIC_OAUTH_CLIENT_ID` | empty (off) | Optional public client without a secret (PKCE S256) |
| `PUBLIC_REDIRECT_URIS` | `http://localhost:4310/api/apps/callback` | Exact redirect URIs of the public client |
| `MCP_RATE_LIMIT_PER_MIN` | `60` | Requests per minute and client address before a token is checked. A signed-in client gets four times this value |
| `TRUST_PROXY_HOPS` | `0` | Number of trusted proxies that append to `X-Forwarded-For` |
| `CLIENT_IP_HEADER` | empty (off) | Header with the real client address, for example `Cf-Connecting-Ip` behind a Cloudflare Tunnel |
| `EXCLUDE_GLOBS` | `.obsidian/**,.trash/**,.git/**,.claude/**,.serena/**,.github/**` | Notes hidden from reads, search and writes. See [Hidden notes](#hidden-notes) |
| `WRITE_TOOLS_ENABLED` | `0` | `1` registers the write tools. See [Write tools](#write-tools) |
| `WRITE_ALLOWED_PREFIXES` | empty (whole vault) | Folders that the write tools may change, for example `Journal/,Resources/` |
| `APPEND_ONLY_NOTES` | empty (none) | Notes that only `append_note` may change. See [Append-only notes](#append-only-notes) |
| `VAULT_RULES_FILE` | `/app/config/vault-rules.md` if present | Vault rules for the server instructions. See [Vault rules](#vault-rules) |
| `EMBED_MODEL` | `bge-m3` | Embedding model. The embedder image contains only `bge-m3`. Change it only together with `docker/embedder.Dockerfile` |
| `TZ` | `UTC` | Time zone of the container |

The server stops at startup with `Invalid configuration: ...` when a value is not valid. Read the message with
`docker compose logs brain-mcp`.

## Sync and index

The server keeps a git clone of the vault and an SQLite index of the clone. The clone and `index.db` are caches.
The server builds them again when they are lost.

```mermaid
flowchart TB
    subgraph triggers["Triggers"]
        read["A read tool call<br/>(at most every 30 s)"]
        timer["Scheduler<br/>(every 10 min)"]
        rx["reindex tool<br/>(at most every 10 min)"]
    end
    fetch["git fetch<br/>merge --ff-only"]
    head["New HEAD commit"]
    recon["Reconcile tree with index<br/>parse new and changed notes,<br/>remove deleted notes"]
    fts[("FTS5 text, tags,<br/>wikilinks")]
    embed["Embed phase<br/>(background, in batches)"]
    ollama["embedder<br/>bge-m3"]
    vec[("sqlite-vec vectors<br/>cached by content hash")]

    read --> fetch
    timer --> fetch
    rx --> fetch
    fetch --> head --> recon --> fts
    recon --> embed
    embed <--> ollama
    embed --> vec
```

- One sync runs at a time. A failed sync does not fail a read: the answer comes from the last known state and
  has `stale: true`.
- The text index moves to a new commit first. The vectors follow in the background. Until then `search` can
  answer `degraded: "fts_only"`, and `embeddings_pending` counts the chunks without a vector.
- When the embedder is down, the next scheduler round tries the pending chunks again.
- A changed line embeds only its chunk again. A moved note embeds nothing again.

## Upgrade

```bash
git pull
docker compose up -d --build
docker compose ps
```

- The clients stay connected. The server is stateless, and the tokens are in `auth.db` on the volume
  `brain_brain_data`.
- The secret files and the deploy key are on their own volume. An upgrade does not change them.
- Read the commit log of the new version before you upgrade. A change to `.env.example` can need a new setting.
- After the upgrade, call `get_status` from a client.

## Backup and restore

| What | Where | Back it up? |
|---|---|---|
| Your notes | The vault repository on your git server | Yes, as for any git repository. The server keeps no other copy of your notes |
| OAuth tokens and grants | `auth.db` in `brain_brain_data` | Optional. Without it, each client must sign in again |
| Usage statistics | `stats.db` in `brain_brain_data` | Optional. It keeps 30 days only |
| Index | `index.db` in `brain_brain_data` | No. The server builds it again |
| Vault clone | `brain_brain_repo` | No. The server clones the vault again |
| Secret files and deploy key | `brain_brain_secrets` | Yes, or make new ones as in steps 3 and 4 |

Stop the server first, so that SQLite writes nothing during the copy:

```bash
docker compose stop brain-mcp
docker run --rm -v brain_brain_data:/data:ro -v "$PWD:/backup" debian:stable-slim \
  tar -czf /backup/brain-data.tgz -C /data auth.db stats.db
docker compose start brain-mcp
```

The archive contains SHA-256 hashes of the tokens, not the tokens. Keep it private. To restore, stop `brain-mcp`, extract the
archive into the volume with the same kind of container, and make the files owned by uid 10001:

```bash
docker compose stop brain-mcp
docker run --rm -v brain_brain_data:/data -v "$PWD:/backup:ro" debian:stable-slim \
  sh -c 'tar -xzf /backup/brain-data.tgz -C /data && chown 10001:10001 /data/auth.db /data/stats.db'
docker compose start brain-mcp
```

If you lose the secrets volume, do steps 3 and 4 again. Then enter the new client secret in each client, add the
new deploy key on your git server and remove the old one.

## Secret rotation and token revocation

Secrets are read from `/secrets` at startup. To rotate a secret (`oauth_client_secret`, `origin_secret`,
`admin_password_hash`, or `hermes_oauth_client_secret`), install the new file as in step 3, restart `brain-mcp`,
and revoke existing OAuth tokens if the old credential may have been exposed:

```bash
docker compose exec brain-mcp /app/.venv/bin/brain-mcp-revoke-tokens --all
docker compose restart brain-mcp
```

After a rotation of `origin_secret`, also change the value in the reverse proxy. After a rotation of the client
secret, enter the new value in each client.

## Troubleshooting

Look at the server log first: `docker compose logs --tail 100 brain-mcp`. The log has no request paths, tokens
or note text, so you can share it after you remove host names.

| Symptom | Cause | Fix |
|---|---|---|
| Every request gets 503, container unhealthy | A secret file is missing | Run `helper /app/.venv/bin/brain-mcp-install-secret --list` and install the missing file (step 3) |
| The container restarts at once, log says `Invalid configuration` | A setting is not valid, or a secret is in the environment | Fix `.env`. Remove variables such as `OAUTH_CLIENT_SECRET` or `GIT_SSH_KEY` from the environment |
| Every request gets 403 `Forbidden` | The proxy does not send `X-Main-Auth`, or the value is wrong | Set the header to the value of `origin_secret` (step 5) |
| `/mcp` gets 403 `origin not allowed` | The browser origin is not in `ALLOWED_ORIGINS` | Add the origin of your client to `ALLOWED_ORIGINS` |
| `/mcp` gets 401 | No token, or the token expired | Connect or authorize the client again |
| 429 `Too Many Requests` for all users | All requests seem to come from the proxy address | Set `TRUST_PROXY_HOPS` or `CLIENT_IP_HEADER` (step 5) |
| Consent page says `Unknown client_id.` | The client id in the client differs from `OAUTH_CLIENT_ID` | Enter the same id in the client |
| Consent page says `redirect_uri is not registered for this client.` | The callback of the client is not in `ALLOWED_REDIRECT_URIS` | Use `--callback-port 33418` in Claude Code, or add the exact callback URI |
| `get_status` shows `repo_ok: false` | The deploy key is missing on the git server, or `REPO_URL` is wrong | Add the key (step 4). On GitHub, use `ssh://git@ssh.github.com:443/...` if port 22 is blocked |
| Answers have `stale: true` | The last sync failed | Read `last_error_class` in `get_status`. Check the network and the deploy key |
| Tools answer `INDEX_NOT_READY` | The first index build is still running | Wait and try again |
| `search` answers `degraded: "fts_only"` | The embedder is down or vectors are still pending | Run `docker compose ps embedder`. Wait until `embeddings_pending` is `0` |
| Write tools are missing in the client | Write tools are off | See [Write tools](#write-tools) |
| A write answers `FORBIDDEN_PATH` | The folder is not in `WRITE_ALLOWED_PREFIXES`, or the note is an agent instruction file | Change `WRITE_ALLOWED_PREFIXES` or write somewhere else |
| A write answers `FORBIDDEN_CONTENT` | The new text or the note has a marker of executable content (`dataviewjs`, inline `$=`, `<script`, `javascript:`, `<%`), also in prose | Rephrase the text. A note that has a marker is read-only for the server: edit it in Obsidian |
| A write answers `GIT_UNAVAILABLE` | The deploy key has no write access, or the git server is not reachable | Allow write access for the deploy key on the git server. Read the note again before you try again |

## Hidden notes

`EXCLUDE_GLOBS` (comma-separated relative globs) hides notes from reads, search and writes. A set value
replaces the default `.obsidian/**,.trash/**,.git/**,.claude/**,.serena/**,.github/**`, so repeat those
entries, for example `EXCLUDE_GLOBS=.obsidian/**,.trash/**,.git/**,.claude/**,.serena/**,.github/**,Private/**`.
In a pattern, `*` also matches `/`, and a pattern also hides what is below a match: `Private`, `Private/` and
`Private/**` hide the folder `Private`, and `**/Private` hides it at any depth.
`/**/` also stands for `/`, and a `[` also matches itself: `Notes [old]/**` hides that folder.
To use a class such as `[Pp]` and a literal `[` in one pattern, write the literal one as `[[]`.
A change takes effect at the next start; newly hidden notes are removed from the index then.

## Append-only notes

`APPEND_ONLY_NOTES` (comma-separated) names notes that only `append_note` may change: `write_note` and
`edit_note` answer `FORBIDDEN_PATH` for them. Use it for logs and memory notes of agents, so that an agent
cannot remove earlier entries. The match ignores case. An entry with a `/` is a path or a glob for the
whole path, for example `Journal/agent-memory.md`. An entry without a `/` is a glob for the file name in
every folder, for example `* memory log.md`. A path that is exactly equal to an entry may also have the
name of an agent instruction file (for example `claude-notes.md`); all other agent instruction files stay
refused.

## Write tools

Write tools are off by default. To enable them:

1. Read ADR 0004 ([write tools](./adr/0004-write-tools.md)).
2. Give the deploy key write access on the git server (Settings, Deploy keys).
3. Set `WRITE_TOOLS_ENABLED=1` and `WRITE_ALLOWED_PREFIXES` in `.env`, for example
   `WRITE_ALLOWED_PREFIXES=Journal/,Resources/`.
4. Run `docker compose up -d`. `get_status` then shows `writes_enabled: true`.

Always set `WRITE_ALLOWED_PREFIXES` explicitly: leaving it empty allows writes to every non-hidden,
non-excluded note in the vault. If you sync the vault to a desktop Obsidian instance, disable plugins that
execute code embedded in notes (such as Dataview JS or Templater) as the primary boundary against untrusted
note edits. [Client setup](./CLIENT_SETUP.md#write-tools) shows how a write call is checked.

## Vault rules

The server instructions can carry rules of your vault, for example the structure of project notes. Put them as
a Markdown list into `config/vault-rules.md` before you build the image, or mount a file and set
`VAULT_RULES_FILE`. `config/vault-rules.example.md` shows the format. The limit is 16 KB.
