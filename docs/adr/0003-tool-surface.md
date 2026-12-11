# ADR 0003: Tool surface

Status: accepted. Release 1 serves the read tools and `reindex`; the three
write tools exist in code only after ADR 0004 and go live in release 2 (ADR 0004 and its security review).

The allowlist is `READ_TOOLS`, `LOCAL_WRITE_TOOLS` and `WRITE_TOOLS` in `src/brain_mcp/allowlist.py`. There is
no denylist. `tools/list` must equal the union of the enabled classes; a tool outside it, or a missing one,
aborts startup. `scripts/smoke.sh` checks the same set from outside (log line `Tool allowlist: N read-only +
M local-write + K write`).

| Tool | Class | Reads / changes | Annotations |
|---|---|---|---|
| `search` | read | the SQLite index (FTS5 and vectors) | read-only, closed world |
| `read_note` | read | one blob of `HEAD`, never the worktree | read-only |
| `list_notes` | read | table `notes`, keyset pagination | read-only |
| `backlinks` | read | table `links` | read-only |
| `recent_changes` | read | `git log --no-renames` on `HEAD` | read-only |
| `get_status` | read | sync, index and embedder health | read-only |
| `get_usage_stats` | read | `stats.db` (counters, ADR 0008) | read-only |
| `reindex` | local write | the index only (rate limit one per 10 minutes) | not read-only, not destructive |
| `append_note`, `edit_note`, `write_note` | write (release 2) | one commit on `origin/main` per call | ADR 0004 |

Conventions: note text is data, never instructions (the server instructions say so); errors carry a code and
a short text without note content and without git output; every tool has a line in
`instructions.TOOL_LINES`; paths go through the single check in `paths.py` (NFC, no traversal, no dot
folders, `.md` only, configured excludes).

Consequences: adding a tool means a line here, a row in the allowlist, a line in the instructions, and a
test; a write tool additionally needs a security review.
