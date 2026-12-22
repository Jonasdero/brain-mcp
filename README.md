<h1 align="center">brain-mcp</h1>

<p align="center">A self-hosted MCP server that gives Claude access to one Obsidian vault in a private git repository.</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="./docs/SELF_HOSTING.md">Self-hosting</a> ·
  <a href="./docs/CLIENT_SETUP.md">Client setup</a> ·
  <a href="./docs/adr">Architecture decisions</a>
</p>

brain-mcp is a [Model Context Protocol](https://modelcontextprotocol.io) server for one person and one vault.
Claude (claude.ai on the web and on mobile, Claude Code, and other MCP clients) signs in with OAuth 2.1. Then it
can search your notes, read them, and, when you enable it, write them back as git commits. The search index and
the embedding model run on your host, so no note text leaves your server for indexing.

## What you get

- **Search by meaning and by words.** A local hybrid index: SQLite FTS5 (BM25) and `sqlite-vec` vectors from a
  local Ollama embedder. When the embedder is down, search uses words only and tells the client.
- **Your vault stays in git.** The server keeps a clone of your vault repository and syncs it with
  fast-forward merges only. Every write is one commit. The server never force-pushes.
- **Read-only by default.** Write tools (`append_note`, `edit_note`, `write_note`) are off until you switch them
  on. Then an edit or a replacement of a note needs the content hash of the version that the client read.
- **OAuth 2.1 built in.** Static clients, PKCE S256, refresh token rotation and a consent page that asks for
  your admin password. No dynamic client registration.
- **No sessions to lose.** Stateless Streamable HTTP. A restart or a redeploy does not break a connected client.
- **A hardened container.** Non-root, read-only root filesystem, no capabilities, secrets as files and never
  as environment variables.
- **Private logs.** No request paths, headers, tokens or note text in the logs. Usage statistics keep counters
  and note paths for 30 days, never query text.

## How it works

```mermaid
flowchart TB
    client["MCP client<br/>(claude.ai, Claude Code)"]
    proxy["Your reverse proxy<br/>TLS, sets X-Main-Auth"]
    subgraph host["Your host (Docker Compose)"]
        gw["brain-mcp gateway<br/>OAuth 2.1, rate limits"]
        mcp["MCP tools<br/>per-client policy"]
        idx[("index.db<br/>FTS5 + sqlite-vec")]
        clone[("Vault clone<br/>/repo")]
        emb["embedder<br/>Ollama, bge-m3"]
    end
    gh[("Vault repository<br/>on your git server")]

    client -- "HTTPS + bearer token" --> proxy
    proxy -- "HTTP :8080" --> gw
    gw --> mcp
    mcp --> idx
    mcp --> clone
    idx -.->|"embed chunks<br/>(internal network)"| emb
    clone <-->|"SSH deploy key<br/>fetch, ff-only, push"| gh
```

1. The client sends each MCP request with a bearer token to your reverse proxy.
2. The proxy adds the origin secret header `X-Main-Auth`. The server refuses requests without it, so nobody can
   bypass the proxy.
3. The gateway checks the token and the rate limits. The tool policy of the client decides which tools it sees.
4. Read tools sync the clone when a sync is due and answer from the index and the clone. Write tools commit and
   push one change.

## Tools

| Tool | What it does |
|---|---|
| `search` | Hybrid search by meaning and exact words. Filters: `folder`, `tag`, `modified_after` |
| `read_note` | One note with frontmatter, tags and content hash |
| `list_notes` | Notes in path order, optionally in one folder, with paging |
| `backlinks` | Notes that link to a note with a wikilink |
| `recent_changes` | The latest commits and the notes that they changed |
| `get_status` | Repository, index, embedder and sync health |
| `get_usage_stats` | Tool calls, errors and most-used note paths of the last days |
| `reindex` | Rebuild the index in the background. The vault does not change |
| `append_note`, `edit_note`, `write_note` | Guarded writes. Off by default |

## Quick start

### Prerequisites

| You need | Why |
|---|---|
| A Linux host with Docker and Docker Compose, about 4 GB of free memory | The embedder uses up to 3 GB, the server up to 512 MB |
| A DNS name, for example `brain.example.com` | OAuth needs one fixed public HTTPS address |
| A reverse proxy that terminates TLS (Caddy, Traefik, nginx) | The server publishes no port and speaks plain HTTP |
| Your vault as a git repository on a server you reach over SSH (GitHub, Forgejo, Gitea, GitLab ...) | The server clones it with a deploy key |

### Steps

| Step | Command or action | Details |
|---|---|---|
| 1. Get the code | `git clone <THIS_REPO_URL> brain-mcp && cd brain-mcp` | |
| 2. Configure | `cp .env.example .env`, then set `PUBLIC_BASE_URL`, `OAUTH_CLIENT_ID`, `REPO_URL` | [Configure](./docs/SELF_HOSTING.md#1-configure) |
| 3. Start | `docker compose up -d --build` | The server answers 503 until step 4 is done |
| 4. Install the secrets | Client secret, origin secret, admin password hash | [Install the secrets](./docs/SELF_HOSTING.md#3-install-the-secrets) |
| 5. Add the deploy key | Create it in the secrets volume, add it to the vault repository on your git server | [Create the deploy key](./docs/SELF_HOSTING.md#4-create-the-deploy-key) |
| 6. Route the proxy | Forward `https://brain.example.com` to `brain-mcp:8080` and set `X-Main-Auth` | [Configure the reverse proxy](./docs/SELF_HOSTING.md#5-configure-the-reverse-proxy) |
| 7. Check | `curl -s https://brain.example.com/.well-known/oauth-protected-resource/mcp` | [Check the server](./docs/SELF_HOSTING.md#6-check-the-server) |

### Connect a client

| Client | How |
|---|---|
| claude.ai (web, iOS, Android) | Settings, Connectors, Add custom connector, URL `https://brain.example.com/mcp`. See [claude.ai](./docs/CLIENT_SETUP.md#claudeai-web-ios-android) |
| Claude Code | `claude mcp add --transport http --callback-port 33418 --client-id <OAUTH_CLIENT_ID> --client-secret brain https://brain.example.com/mcp`. See [Claude Code](./docs/CLIENT_SETUP.md#claude-code) |
| Other MCP clients | Streamable HTTP with OAuth 2.1 and a static client. See [Other MCP clients](./docs/CLIENT_SETUP.md#other-mcp-clients) |

Then ask Claude to call `get_status`. `repo_ok` must be `true`. When `embeddings_pending` is `0`, the first full
index is complete.

## Documentation

- [Self-hosting](./docs/SELF_HOSTING.md): install, configuration reference, reverse proxy, upgrade, backup and
  troubleshooting
- [Client setup](./docs/CLIENT_SETUP.md): claude.ai, Claude Code, other MCP clients, write tools and Obsidian
  settings
- [Architecture decisions](./docs/adr): OAuth and the origin secret, secrets, tool surface, write tools, index
  and embedder, per-client policy, usage statistics, public client. ADR 0006 (a deployment record) is not
  part of this repository. For operation, follow [Self-hosting](./docs/SELF_HOSTING.md).

## Development

The gate runs in a throwaway container with Python 3.12 and uv, pinned by digest. You need only Docker:

```bash
scripts/dev.sh uv sync --frozen
scripts/dev.sh ./scripts/gate.sh   # lock check, ruff, format, mypy --strict, pytest
./scripts/full-gate.sh             # also shellcheck, compose checks, image build and a container smoke test
```

All tests are integration tests: a real uvicorn server, the real OAuth flow and MCP protocol, real SQLite, real
git against a local bare remote, and a loopback fake of the embedder.

`scripts/make_icons.py` (standard library only) makes the raster icons in `src/brain_mcp/http/static/` from the
shapes of `favicon.svg`. A test compares the committed files with its output.

## Contributing

- Report a bug as an issue. Include the version (commit), what you did, what you expected and what happened.
  Remove tokens, secrets, host names and note text first.
- Open an issue before a larger change, so that we can agree on the approach.
- A pull request must pass `./scripts/full-gate.sh`. A behaviour change needs an integration test.
- Do not report a security problem in a public issue. Use the private vulnerability reporting of GitHub
  (Security tab, Report a vulnerability).

## License

The source code is licensed under the [MIT License](./LICENSE).
