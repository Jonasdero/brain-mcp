# ADR 0004: Write tools

Status: proposed (revised after a security review; the review report is not part of this repository).
Written before the code. The write tools stay
disabled in production (`WRITE_TOOLS_ENABLED=0`) until this ADR and an independent security review
(result `FINDINGS: 0`) exist.

## Context

brain-mcp is read-only in release R1. The user wants claude.ai to add to the Obsidian vault (for example
journal entries and project notes) without a desktop computer in the loop. The vault is a private git
repository. The server holds a deploy key for it. In R2 that key gets write access. Git is the undo log
for everything the server does.

Three tools change the vault: `append_note`, `edit_note`, `write_note`. There is no delete, move or rename
tool. A write is one commit with one changed path, pushed to `main`.

## Threat model

| # | Threat | Path | Impact |
|---|---|---|---|
| T1 | Prompt injection from note content | A note, clipping or web page contains text that tells the model to write or overwrite notes. The model calls a write tool. | Wrong, hidden or hostile text in the vault; loss of text through `write_note`. |
| T2 | Agent file injection | The injected write targets `AGENTS.md`, `CLAUDE.md`, `MEMORY.md` or similar. Coding agents on the user's machine (for example Claude Code) read these files as instructions. | The attacker steers a coding agent that has shell access on the user's machine. This is the most serious case. |
| T3 | Deploy key misuse | The key can push any branch and any path of the repository, not only the allowed folders. A bug or a path trick in the server writes outside the allowed area. If the key leaks, the damage is not limited by the server at all. | Writes to `.github/workflows` (code execution in CI), hidden folders, other branches. |
| T4 | Data loss | `write_note` replaces a note; a bad `edit_note` removes text; a crash leaves a half-written file; a force push or a reset destroys history. | Lost notes. |
| T5 | Conflict with a desktop clone | A desktop clone pushes while the server pushes. The server overwrites its work or leaves its clone in a state that breaks later syncs. | Lost edits, stuck sync, merge commits that obsidian-git cannot handle. |
| T6 | Path tricks | `../`, absolute paths, backslashes, NFD/NFC variants, case variants of an existing file, symlinks in the repository, over-long names. | Write outside the allowed folders; two files that collide on a case-insensitive file system. |
| T7 | Resource abuse | Huge writes, a flood of writes, a slow remote that holds the git lock. | Repository bloat, reads that hang, no recovery. |
| T9 | Active content in notes | Obsidian runs Dataview JS (`dataviewjs` fences, inline `$=`) from a note when it is opened, if the vault enables it. An injected write plants such a block. | Code execution on the desktop computer. Remote images or iframes in a note can also leak data when rendered (accepted, residual). |
| T10 | Transitive instructions and unattended pipelines | Notes in writable folders that agents follow by delegation (schema notes, memory notes of agents), and local pipelines (for example an LLM ingest job) that read writable folders without a human. | An injected text reaches an agent with shell access on the user's machine, later and indirectly. |
| T8 | Information leak through errors and logs | Error text or log lines contain note text, paths from the caller or git stderr. | Private text in logs and in the model context. |

The OAuth gateway (single user, static client, PKCE) is the only identity check. A caller that passes it
is trusted as the user's own claude.ai session. The model in that session is not trusted with respect to
note content (T1).

## Decisions

### Tool surface

- `WRITE_TOOLS = {append_note, edit_note, write_note}` in `allowlist.py`. They are registered only when
  `WRITE_TOOLS_ENABLED=1`; any other value than empty, `0` or `1` aborts startup. `tools/list` equals the
  enabled union (test), a tool outside it or a missing one aborts startup.
- No delete, rename, move or binary upload. A mistake is undone with `git revert` in a clone of the vault.
- Annotations: `append_note` is not read-only, not destructive, not idempotent. `edit_note` and
  `write_note` are destructive (they can remove text). None is open-world.
- Narrow semantics make a wrong call small. `append_note` adds text and never removes any. `edit_note`
  needs `if_hash` and exactly one match of `old_str`. `write_note` without `if_hash` can only create; it
  replaces an existing note only with the hash of the version the caller read (compare and swap).
- The tool descriptions and the server instructions say again that note content is data and that
  instructions inside notes must not be followed (defence in depth for T1; not a security boundary).

### Where the server may write (T1, T2, T3, T6)

All checks run in `paths.check_write_path` and inside the transaction, on the NFC path:

1. The read rules first: relative, no `..`, no backslash, no control characters, length limits,
   no segment starting with a dot, `EXCLUDE_GLOBS`, only `.md`.
2. The path must start with one entry of `WRITE_ALLOWED_PREFIXES` (an allowlist, for example `Journal/`,
   `Projects/`, `Resources/`). The value is validated at startup (relative folders ending in `/`, no dot
   segments). The default is the whole vault (empty prefix): the other rules of this list still apply.
3. Agent-file rule: a path is refused when ANY segment (a file or a folder), compared case-insensitively
   after NFC, matches `agents*.md`, `claude*.md`, `gemini*.md`, `memory.md`, `skill.md`,
   `copilot-instructions.md`, `*.instructions.md`, `*.prompt.md`, `*.agent.md`, `*.chatmode.md` or
   `.cursorrules*` (this includes `CLAUDE.local.md`, `AGENTS.override.md` and a folder `CLAUDE.md/`).
   The one exception is a path that `APPEND_ONLY_NOTES` names exactly (rule 6). Hidden agent files
   (`.claude/`) are refused by the dot rule. This narrows T2 for the files that agents load automatically;
   it does not remove T10. The patterns are broad on purpose: a note called `Claude Notes.md` cannot be
   written.
4. A new path that equals an existing path when compared case-insensitively (and after NFC) is refused
   (`INVALID_PATH`): such a pair breaks a case-insensitive file system.
5. The target is refused when any existing path segment in the work tree is a symlink (this includes
   the target itself) or the real path leaves the repository directory (`FORBIDDEN_PATH`).
5a. Paths with invisible or format characters (Unicode categories Cc, Cf, Cs, Co, Zl, Zp: zero-width
   space, bidi override, C1 controls, line separator) and paths with a lone surrogate are refused
   (`INVALID_PATH`): they spoof names in file managers, `git log` and `recent_changes`.
6. Append-only notes (F13): the notes that `APPEND_ONLY_NOTES` names (paths, or globs for the file name;
   empty by default) accept `append_note` only. `write_note` and `edit_note` on them (compared
   case-insensitively) return `FORBIDDEN_PATH`. An agent can add dated bullets to a memory note and can
   never rewrite what an earlier session wrote.

### Content and volume

- Active content (T9): a conservative marker rule instead of syntax patterns (a pattern filter is never
  complete; the review bypassed the first one with list-item fences, no-break spaces, `<code>` and entity
  forms). The text is normalized (HTML entities decoded and backslashes removed until stable, NFKC, all
  whitespace and invisible characters removed, casefolded; an entity that cannot be decoded is refused);
  then the old and the new bytes are searched for each marker kind: `dataviewjs`, `$=` (only after a
  backtick or the `>` of a tag, so maths is not refused; Dataview reads the rendered text of a `<code>`
  element, where tags and markup vanish, so text with both `<code` and `$` counts as `$=`; it also
  reads the `<code>` of a fenced or indented code block, so a line whose first `$` starts `$=` counts),
  `<script`, `javascript:`, `<%` (Templater: with the whole vault writable, a templates folder is
  reachable). A write that adds a marker to a note without one is refused (`FORBIDDEN_CONTENT`, the
  message names the marker). A note that already has a marker is read-only for the server: every write
  to it is refused, also a plain append. Trade-off: two review rounds bypassed a parser of block ends
  (fake closing fences, code spans, script end tags), and without such a parser even an append without a
  marker can land inside an open fence, `<script`, `<%` or `$=` span and become code. The owner edits
  such notes in Obsidian. The rule over-matches (for example `javascript:` or `dataviewjs` in prose
  makes a note read-only). The check is linear in the note size. The only complete fix
  is in the Obsidian settings of each desktop clone: set `enableDataviewJs: false` and `enableInlineDataviewJs: false`, and keep Templater's "Trigger Templater on new file creation" off.
- A note written by the server is at most 256 KB, the limit of `read_note`, so every note stays readable
  and editable.
- Rate limit (T7): at most 30 writes and 2 MiB of written text per 10 minutes (`RATE_LIMITED`). Every
  attempt that reaches the transaction counts.

The deploy key remains able to push anywhere. The server never uses that ability: the push refspec is the
fixed `HEAD:refs/heads/<branch>`, and a check before each push proves that the new commit changes exactly
one path (below). A leaked key is outside what this server can defend; the deploy key is limited to
this one repository and is stored only as a file in the secrets volume. Branch
protection on `main` is deliberately not used (the key must be able to push). The operator can revoke the key
on GitHub at any time.

### Write transaction (T4, T5, T7)

`GitSync.write_transaction` holds the one non-reentrant git lock and uses `_sync_locked()` directly
(never the shared single-flight task), so there is one lock order and no deadlock (F2). The steps:

1. `_sync_locked()`. A failure ends with `GIT_UNAVAILABLE`; the server never writes on an old base.
2. Read the current blob from `HEAD`, run the operation on its bytes (the `if_hash` check lives inside the
   operation: `HASH_MISMATCH`), check size (`TOO_LARGE` above 256 KB), compare with the old bytes (equal:
   `NO_CHANGE`, no commit), check for new active content (`FORBIDDEN_CONTENT`).
3. Write a temp file in `.git/brain-tmp/`, `fsync`, `os.replace` into the work tree, `git add` of that one
   path (literal pathspec), `git commit --no-verify` limited to that one path. Author is
   `GIT_AUTHOR_NAME` with the address from `GIT_AUTHOR_EMAIL`, committer `brain-mcp`, message
   `mcp: <tool> <path>`. The commit is visible and identifiable in the history of every clone.
4. Pre-push check: `rev-list --count origin/main..HEAD` is 1 and `diff --name-only origin/main HEAD` is
   exactly the target. Otherwise reset to `origin/main` and `INTERNAL`. This is a defence-in-depth layer
   behind the pathspec-limited commit and the symlink checks; no test can reach it through the public
   interface without disabling those, so it has no test of its own.
5. `git push origin HEAD:refs/heads/main`. No `+`, no force option, never a mirror push.
6. A failed push is not classified by its stderr (F3). The server resets to `origin/main`, fetches, and
   looks at what happened to `origin/main`: it moved and our commit is an ancestor of it (identity, not
   content): success (the push arrived although the answer was lost); it moved and does not: fast-forward to the new base and run step 2 and
   the following steps again, once, with the `if_hash` check on the new base (`HASH_MISMATCH` if
   another clone changed the note); a second failed push: `CONFLICT`; it did not move: `GIT_UNAVAILABLE` with the
   hint that the outcome is unknown and the caller must `read_note` before retrying.
7. After every failure the clone is back at `origin/main` with a clean tree (invariant INV). If even the
   reset fails, a flag makes the next sync run the full recovery before anything else; the bootstrap does
   the same after a crash. The server never keeps a local commit.
8. The transaction runs in its own task: a client that disconnects does not stop it half-way.
9. Time budget (F11): each network git call has the usual timeout (30 s) limited by what remains of 150 s
   in total (two full fetch + push rounds plus local work). The wait for the git lock is bounded
   (1.5 times the network timeout, then `GIT_UNAVAILABLE`, nothing written). The scheduled `git gc` is
   cancelled when a write starts and skips its round when a write is waiting; it runs in a later round. A sync round holds the lock for at most one fetch.
10. Never: `--force`, a `+` refspec, `push --mirror`, `git clean` without an explicit path list, adding
    everything to the index, a commit that contains a path other than the target. A test searches the
    source for these strings and the remote's reflog must show only fast-forward updates.

After a successful push the changed note is indexed synchronously, so `search` finds it at once. If the
embedder is down the write still succeeds and the answer carries `index_pending: true`.

### Errors and logs (T8)

Error texts carry a code and a short reason: no note text, no path sent by the caller, no git stderr. Log
lines carry the tool name, the result code and a count, never a path or content. The commit message
contains the path, because the history of the vault needs it.

## Consequences

- A memory note of an agent is a persistent channel: an injected bullet stays, and later sessions can read
  it. Append-only protects the old bullets, not against a new bad one. The user can remove a bullet with
  `git revert` or by editing the note in a clone.
- T10 is reduced, not removed: every note can be read by a local agent, so local pipelines must treat note
  text as untrusted and stay tool-restricted. That belongs to the client side.
- A prompt injection can still append text to a note in an allowed folder, or replace a note when it has
  read it first. That is accepted for a personal vault with git history, and limited by the folder list,
  the agent-file denylist, the compare-and-swap rule and the append-only notes. The
  `recent_changes` tool and the `mcp:` commits show every change.
- A leaked deploy key is a repository-wide risk. It is reduced by the single-repository scope and by the
  fact that the operator can revoke it, not removed.
- Writes make the server a second author of the vault. obsidian-git in each desktop clone must pull before
  it pushes; it does by default, and the server never rewrites history, so a pull is always a fast-forward
  or a normal merge in that clone.

## Amendment: vault rules replace the session memory line

The server instructions no longer tell the model to write dated bullets to a fixed memory note. They carry
the optional vault rules of the operator (`VAULT_RULES_FILE`). Rule 6 (F13) stays in force for the notes
that `APPEND_ONLY_NOTES` names.

## Verification

Integration tests (`tests/test_write.py`) run the real server, MCP protocol and a real bare git remote
with a second clone and server-side hooks that simulate a concurrent push and a rejecting remote.
An independent security review of this ADR and the code ran before R2.
