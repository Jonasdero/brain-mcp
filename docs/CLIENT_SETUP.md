# Client setup

This guide connects MCP clients to a running brain-mcp server. Set up the server first
([self-hosting](./SELF_HOSTING.md)).

- [Before you start](#before-you-start)
- [How a client signs in](#how-a-client-signs-in)
- Clients: [claude.ai](#claudeai-web-ios-android) · [Claude Code](#claude-code) ·
  [Other MCP clients](#other-mcp-clients)
- [Check the connection](#check-the-connection)
- [Write tools](#write-tools)
- Optional clients: [A second confidential client](#a-second-confidential-client-optional) ·
  [A public client without a secret](#a-public-client-without-a-secret-optional)
- [Obsidian with obsidian-git](#obsidian-with-obsidian-git)

## Before you start

The examples use `https://brain.example.com/mcp`. Use your `PUBLIC_BASE_URL` with the path `/mcp`.

You need three values from the server setup:

| Value | Where it comes from |
|---|---|
| Client id | `OAUTH_CLIENT_ID` in `.env` |
| Client secret | `oauth_client_secret.txt` ([self-hosting, step 3](./SELF_HOSTING.md#3-install-the-secrets)) |
| Admin password | The password that you hashed in the same step. The consent page asks for it |

Do not paste these values into a chat: chat transcripts are stored.

## How a client signs in

The server is its own OAuth 2.1 authorization server. It knows a fixed list of clients. It has no dynamic
client registration, so you enter the client id and the client secret in the client.

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant B as Your browser
    participant S as brain-mcp
    C->>S: POST /mcp (no token)
    S-->>C: 401, WWW-Authenticate with resource_metadata URL
    C->>S: GET /.well-known/oauth-protected-resource/mcp
    C->>S: GET /.well-known/oauth-authorization-server
    C->>B: Open /authorize (client_id, redirect_uri, PKCE S256 challenge, resource)
    B->>S: GET /authorize
    S-->>B: Consent page
    B->>S: POST /authorize with the admin password
    S-->>B: 302 to redirect_uri with code, state, iss
    B->>C: Code arrives at the callback
    C->>S: POST /token (code, code_verifier, client id and secret)
    S-->>C: Access token (1 hour) and refresh token (30 days)
    C->>S: POST /mcp with Authorization: Bearer
    S-->>C: MCP answer, tools filtered by the client policy
```

- The server accepts only redirect URIs that are listed exactly in `ALLOWED_REDIRECT_URIS`.
- When the access token expires, the client uses the refresh token. Each refresh gives a new refresh token.
- The consent page is rate limited. After a wrong password, the next attempt must wait, at most 60 seconds.

## claude.ai (web, iOS, Android)

1. In claude.ai, open Settings, Connectors, Add custom connector.
2. Enter:
   - URL: `https://brain.example.com/mcp`
   - Advanced settings: the client id and the client secret.
3. Select Connect. The consent page opens. Enter the admin password.
4. The connector lists the tools: `search`, `read_note`, `list_notes`, `backlinks`, `recent_changes`,
   `get_status`, `get_usage_stats`, `reindex` (and, with write tools on, `append_note`, `edit_note`,
   `write_note`).

The connector is then also available in the claude.ai apps on iOS and Android.

After a secret rotation, enter the new secret in the connector settings and authorize again with the admin
password.

## Claude Code

The server accepts exactly the redirect URIs in `ALLOWED_REDIRECT_URIS`: by default the claude.ai callback and
one fixed loopback callback for Claude Code, `http://localhost:33418/callback`. The server has no dynamic client
registration, so Claude Code must use that port and the static client.

1. Add the server:

   ```bash
   claude mcp add --transport http --callback-port 33418 --client-id <OAUTH_CLIENT_ID> --client-secret brain https://brain.example.com/mcp
   ```

   `--client-secret` prompts for the secret (or set `MCP_CLIENT_SECRET`).
2. Start a Claude Code session and run `/mcp`. Select `brain` and authenticate.
3. The browser opens the consent page. Enter the admin password.
4. `/mcp` shows `brain` as connected.

Port 33418 must be free on that machine during the sign-in.

## Other MCP clients

Any MCP client can connect when it supports:

- the Streamable HTTP transport, with POST requests only (the server answers GET and DELETE with 405),
- OAuth 2.1 authorization code with PKCE S256,
- a static client id and client secret (`client_secret_post` or `client_secret_basic`).

Steps:

1. Find the exact callback URI of the client, for example `http://localhost:8765/callback`.
2. Add it to `ALLOWED_REDIRECT_URIS` in `.env`. Keep the default entries that you still use:

   ```bash
   ALLOWED_REDIRECT_URIS=https://claude.ai/api/mcp/auth_callback,http://localhost:33418/callback,http://localhost:8765/callback
   ```

3. If the client runs in a browser, add its origin to `ALLOWED_ORIGINS`.
4. Run `docker compose up -d` on the server.
5. In the client, enter the server URL `https://brain.example.com/mcp`, the client id and the client secret.

All clients that use the main client id share one tool policy and one rate limit bucket. A client that cannot
keep a secret uses the [public client](#a-public-client-without-a-secret-optional).

## Check the connection

Ask the client these questions in this order:

1. "Call get_status." `repo_ok` must be `true`. `embeddings_pending` is `0` after the first full index.
2. "Search my notes for `<a word from your notes>`." The answer lists notes. Until the vectors are ready,
   `search` works on words only and says `degraded: "fts_only"`.
3. "Read the first result." The answer has the note text and a `content_sha`.

When a step fails, see [troubleshooting](./SELF_HOSTING.md#troubleshooting).

## Write tools

The write tools exist only when the server runs with `WRITE_TOOLS_ENABLED=1`
([self-hosting](./SELF_HOSTING.md#write-tools)).

| Tool | Use it to | `if_hash` |
|---|---|---|
| `append_note` | Add text at the end of a note or of one section (`heading`). Creates a new note | Optional |
| `edit_note` | Replace one exact piece of text (`old_str` must occur once) | Required |
| `write_note` | Create a note, or replace a whole note | Required to replace a note |

`if_hash` is the `content_sha` that `read_note` returned. When the note changed after the read, the write fails
with `HASH_MISMATCH`, and the client must read the note again.

The server checks each write call in this order:

```mermaid
flowchart TD
    call["Write tool call"] --> pol{"Client policy<br/>allows the tool?"}
    pol -- no --> unk["Unknown tool"]
    pol -- yes --> path{"Path checks:<br/>markdown, not hidden or excluded,<br/>in WRITE_ALLOWED_PREFIXES,<br/>not an agent instruction file"}
    path -- no --> fp["FORBIDDEN_PATH or INVALID_PATH"]
    path -- yes --> rate{"At most 30 writes and 2 MiB<br/>per 10 minutes and client?"}
    rate -- no --> rl["RATE_LIMITED"]
    rate -- yes --> sync{"Sync with the remote"}
    sync -- fails --> gu["GIT_UNAVAILABLE, nothing written"]
    sync -- ok --> hash{"if_hash matches<br/>the current note?"}
    hash -- no --> hm["HASH_MISMATCH"]
    hash -- yes --> content{"New note at most 256 KB,<br/>changed, old and new<br/>without executable content?"}
    content -- no --> cr["TOO_LARGE, NO_CHANGE<br/>or FORBIDDEN_CONTENT"]
    content -- yes --> push["One commit, push to the remote"]
    push -- "remote moved twice" --> cf["CONFLICT, nothing written"]
    push -- ok --> idx["Index the note"]
    idx --> ok["Answer: commit, content_sha, index_pending"]
```

- The server never writes in hidden folders (`.obsidian/`, `.github/`), non-markdown files or agent instruction
  files (for example `AGENTS.md`, `CLAUDE.md`, `MEMORY.md`).
- Executable content means text that Obsidian plugins can run: Dataview JS, script tags, Templater.
  The server looks for markers of it (`dataviewjs`, inline `$=`, `<script`, `javascript:`, `<%`), also in
  prose. A note that has a marker is read-only for the server: every write to it answers
  `FORBIDDEN_CONTENT`. Edit such a note in Obsidian.
- Each write is one commit with the message `mcp: <tool> <path>`.
- When a push fails, the server checks the remote. When the commit is not there, it resets its clone to the
  remote branch and tries once more.

## A second confidential client (optional)

Set `HERMES_OAUTH_CLIENT_ID` and install the secret file `hermes_oauth_client_secret`
([self-hosting, step 3](./SELF_HOSTING.md#3-install-the-secrets)). Its redirect URI is
`http://localhost:47813/callback`. It has the same tools and writable folders as the main client (ADR 0007).
Usage statistics show it as client `hermes`. It has its own rate limit bucket.

## A public client without a secret (optional)

ADR 0009 describes an optional public client (PKCE S256, no client secret), for desktop apps that cannot keep
a secret. Set `PUBLIC_OAUTH_CLIENT_ID` and, if needed, `PUBLIC_REDIRECT_URIS` (default
`http://localhost:4310/api/apps/callback`). The consent page still asks for the admin password.

Never reuse a retired client id as `PUBLIC_OAUTH_CLIENT_ID`: the old tokens of that id would work again.
Revoke the tokens of an id (`brain-mcp-revoke-tokens` in the image) before you retire it.

## Obsidian with obsidian-git

The server and your devices both push to the vault branch (`REPO_BRANCH`, default `main`). Settings that avoid
conflicts:

- obsidian-git: auto pull every 5 minutes, **pull before push**, auto push after commit.
- Do not track the per-device files `.obsidian/workspace*.json` (Obsidian rewrites them on every click).
- `WRITE_ALLOWED_PREFIXES` limits the writable folders, and the server instructions follow that setting.
