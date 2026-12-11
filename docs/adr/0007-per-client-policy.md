# ADR 0007: Second OAuth client `hermes` with its own policy

Status: accepted (after an independent security review). Builds on ADR 0001 (OAuth), 0002 (secrets as files), 0003 (tool surface) and
0004 (write tools).

## Context

Hermes, an autonomous agent, can be given access to the vault: it reads notes and may leave results.
claude.ai is the user's own, interactive client and may use every enabled tool. An autonomous agent that
reads untrusted content is exposed to prompt injection (T1 of ADR 0004) far more than a session in which the
user watches every call. It must not be able to rewrite the vault, change
agent files or touch the index. The boundary must sit in the server, because nothing on the Hermes side is
trusted to keep it.

## Decision

1. **A second static OAuth client, same rules as the first** (ADR 0001): single user, PKCE S256, no dynamic
   client registration, same admin password on the consent page. It exists only when the environment variable
   `HERMES_OAUTH_CLIENT_ID` is set (a non-secret id, 1 to 64 characters of `A-Z a-z 0-9 . _ -`, different from
   `OAUTH_CLIENT_ID`). Without it the server behaves exactly as before: the Hermes id is an unknown client.
2. **Its secret is a file** `hermes_oauth_client_secret` in the secrets volume (mode 0600, owner = server user,
   at least 32 characters, different from `oauth_client_secret`), installed over stdin by
   `brain-mcp-install-secret hermes_oauth_client_secret`. It is
   never an environment variable; `HERMES_OAUTH_CLIENT_SECRET` in the environment aborts startup like the
   other secrets. The file is read only when the id is configured. A present but invalid file aborts startup.
   A missing file does not stop the server: the Hermes client stays off, claude.ai is served, and the file is
   picked up within the poll interval without a restart. While the id is configured the server keeps polling
   the directory: when the file disappears, the Hermes client is switched off within the poll interval,
   without a restart (see point 4). `brain-mcp-install-secret --remove` therefore
   suspends the client at runtime; it does not revoke, because the tokens stay in the store and a re-install
   with the same secret revives them. Revocation is `brain-mcp-revoke-tokens --client hermes` (deletes every
   code and token bound to the Hermes client id, claude.ai untouched; `Store.revoke_client`), and the secret
   is rotated by installing a new one and revoking the tokens. Removing the client for good: unset the env
   var, redeploy, then remove the secret file.
3. **Its own redirect URI**: exactly `http://localhost:47813/callback` (the constant `HERMES_REDIRECT_URI`),
   valid for the Hermes client only. The claude.ai client keeps `ALLOWED_REDIRECT_URIS` (claude.ai and Claude
   Code); configuring the Hermes URI there aborts startup. The login page of each client lets its form go to
   that client's redirect origin only (`form-action`).
4. **The token carries the client.** Codes, access tokens and refresh tokens store the `client_id` (already
   the case). The policy comes from that stored value, never from the request:
   - `/token` authenticates the pair (id, secret); one client's secret never authenticates the other id. A
     code or a refresh token of one client presented by the other client is `invalid_grant` and is neither
     consumed nor revoked by the attempt (a refresh token) or is burned (a code; single use anyway).
   - **Revocation at runtime:** the client is active only while its secret file exists. If
     `hermes_oauth_client_secret` disappears, the next poll (at most `SECRET_POLL_S`, 10 s in production)
     switches the client off: its tokens answer 401 on `/mcp`, `/token` and `/authorize` refuse its id, and
     claude.ai is not affected. When the file reappears the client is on again and its (never deleted) tokens
     work again. A file that becomes invalid at runtime keeps the last good secrets (logged by name).
   - `/mcp` finds the client of the access token. A token of a client that is not active (id unset or secret
     file missing) is a 401, like an unknown token. Tokens are not deleted when the client is switched off,
     so they work again when it is switched on again with the same id.
   - Every per-client counter is separate: the authenticated `/mcp` limit, the token-endpoint limit for valid
     credentials and the write budget (30 writes and 2 MiB per 10 minutes). A runaway Hermes cannot use up
     claude.ai's budgets.
5. **Policy per client** (`allowlist.ClientPolicy`):

   | | tools | writable folders |
   |---|---|---|
   | claude.ai (`CLAUDE_POLICY`) | every enabled tool (unchanged) | `WRITE_ALLOWED_PREFIXES` (unchanged) |
   | hermes (`HERMES_POLICY`) | `READ_TOOLS` and `append_note` (7 tools) | `Inbox/Agent/` only |

   `reindex`, `edit_note` and `write_note` are not available to Hermes. `Inbox/Agent/` is a constant, not
   configuration, and is independent of `WRITE_ALLOWED_PREFIXES` (the claude.ai default does not contain it).
   Without `WRITE_TOOLS_ENABLED=1` Hermes has the six read tools only (the policy can only narrow the
   enabled set). Hermes reads the whole vault: the read tools are not limited by folder.
6. **Enforcement in three places** (an allowlist at each, no denylist):
   - `PolicyFastMCP.list_tools` shows only the tools the policy permits;
   - `PolicyFastMCP.call_tool` answers any other tool with exactly the error of a tool that does not exist
     (`Unknown tool: <name>`), so Hermes cannot learn what else exists by probing;
   - `tools/write.py` checks the policy again and takes the writable folders from it.
   The policy of a request is a context variable set by the gateway from the token record for exactly that
   request; unset means `DENY_ALL` (fail closed). The existing global rules still apply on top, unchanged:
   the path rules of `paths.check_write_path` (NFC, no traversal, no dot folders, only `.md`, no invisible
   characters, agent-file denylist, case twins), the symlink rules, the active-content guard, the size and
   rate limits, one path per commit.
7. **Symlinks are checked in the git tree.** The clone is sparse: a symlink whose name does not end in `.md`
   is not checked out, so the work-tree check alone could not see a symlinked folder (`Inbox/Agent` pointing
   to `Journal`). Before every write the transaction asks git for the entry of every folder on the way
   (`ls-tree` of each parent folder, one listing per parent, every entry of every mode); the names are compared
   after NFC normalization and case folding, because a desktop checkout can be case insensitive and treat NFC
   and NFD as one name. A symlink, a file or a submodule in place of a folder, a folder whose spelling differs
   only in case or normalization from the requested one (even if it holds no note), or a symlinked note gives
   `FORBIDDEN_PATH`. The work tree is checked the same way (existing and new folders alike). Before this ADR such a case ended in `INTERNAL` only because `git add` refused it.

## Consequences

- The server instructions are the same for both clients; they also describe `edit_note`, `write_note` and
  `reindex`. Hermes gets the same error as for an unknown tool if it calls them. Per-client instructions
  would need per-request state in the MCP initialize handshake; the enforcement does not depend on them.
- Hermes can add text to new or existing notes below `Inbox/Agent/` (append only, no hash needed, 256 KB
  per note). Its commits carry the usual `mcp: append_note <path>` message, so the path identifies them. A
  prompt injection of Hermes can fill the inbox, within the write budget. The user moves or deletes notes in
  a clone; the T10 caveat of ADR 0004 applies to the inbox as well: local pipelines must treat it as
  untrusted.
- The Hermes client id is configuration and its secret is a file in the secrets volume; nothing secret is in
  the repository.
- Adding a third client means a new policy constant, an entry in `oauth.active_clients` and tests like
  `tests/test_hermes_client.py`.

## Verification

`tests/test_hermes_client.py` (real server, real OAuth, real MCP, real git): the claude.ai surface is
byte-identical with and without the Hermes client; Hermes has exactly 7 tools; refused tools give the unknown
tool error; 45 hostile paths (outside the folder, case, traversal, backslash, NUL, newline, zero-width and
bidi characters, fullwidth letters, agent files, hidden folders) change nothing; case twins of a file and of
the folder; a symlinked folder and symlinked notes; separate write budgets; redirect URI matrix; codes and
refresh tokens across clients; removal and re-enabling of the client with the same `auth.db`; secret file
missing, installed later, invalid; no secret, token or path in the logs. `tests/test_startup.py` covers the
configuration and secret-file validation of the real process, `scripts/smoke.sh` the production image.

## Amendment: Hermes gets the same rights as claude.ai

The Hermes client has the same rights as the claude.ai client. A fixed inbox folder blocked useful writes
of the agent to project notes.

- `HERMES_POLICY` is now `ClientPolicy("hermes", None, None)`: every enabled tool (`append_note`,
  `edit_note`, `write_note`, `reindex` and the read tools) and the configured `WRITE_ALLOWED_PREFIXES`.
  The constant `Inbox/Agent/` and the 7-tool limit of section 5 no longer apply; the table in section 5 is
  superseded by this amendment.
- Unchanged: the policy is selected by the `client_id` of the access token; separate redirect URI, secret,
  rate limits and write budget per client; revocation and suspension of the Hermes client alone; the path
  protections in `paths.py` (agent instruction files, hidden paths, case and symlink checks) apply to both.
- Consequence: a prompt injection of Hermes can now change every note in the writable folders, within the
  write budget (30 writes per 10 minutes). Every change is a git commit and can be reverted. `Inbox/Agent/`
  is writable for Hermes only if it is part of `WRITE_ALLOWED_PREFIXES`.


Second part of the amendment: the writable folders are the whole vault for both clients. The
default of `WRITE_ALLOWED_PREFIXES` is now the empty prefix (every path); the value `*` means the same. A
list of folders still narrows both clients. Still refused: hidden files and folders, non-markdown files,
traversal, symlinks, and agent instruction files (`CLAUDE.md`, `AGENTS.md` and the other globs of
`paths.py`); an operator can lift the last protection only by changing `AGENT_GLOBS` in the code.
