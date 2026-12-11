# ADR 0008: Usage statistics

Status: accepted.

## Decision

The server counts how its tools are used and answers with the read tool `get_usage_stats`
(class read, ADR 0003). The counters live in `stats.db` in the data volume. It is a separate file
from `index.db`, because the index is a cache that is deleted and rebuilt.

## What is stored

- Per UTC day, tool and client (`claude`, `hermes`; from the token's client, as in ADR 0007):
  calls, errors, latency (sum and maximum in ms), result count of `search`, `list_notes` and
  `backlinks`, searches with zero hits, searches answered with `degraded: fts_only`.
  Errors are also counted per error code (`usage_errors`).
- Per UTC day, kind (`read` or `write`) and note path: a count (`usage_paths`). A read is a
  successful `read_note`; a write is a successful `append_note`, `edit_note` or `write_note`.
  A path is recorded only after the tool accepted it, so a mistyped or refused path is never stored.
- Nothing else: no query text, no tag or folder filter, no note content, no token, no request body.

## Retention

All rows are deleted after 30 days. The delete runs on the first record of each UTC day in a process
(cheap: three indexed deletes). `get_usage_stats` accepts `days` up to 30 and `top_paths` up to 50.

## Why paths are acceptable

The server serves one vault of one person, and the vault is already readable through the same
tools by the same two clients. A path count shows which notes the assistants use; it adds no content.
The database sits in the private data volume and is reachable only through the OAuth-protected tool.
Query text is different: it is free text that can contain anything the user typed, so it is never kept.

## Rules

- Nothing of this goes to the logs. Only the first failure of the recording logs its exception class.
- Recording never fails or slows a tool call: it is one small transaction after the call (in a worker thread, so a locked file never stalls the event loop), and every
  error is swallowed and counted (`stats_errors` in `get_status`). Without a usable `stats.db`
  the server runs normally; `get_usage_stats` then answers `INTERNAL`.
- The recording sits in `PolicyFastMCP.call_tool`, behind the policy check: calls of an unknown or
  refused tool are not counted. Result counts and the path are read from the tool's own answer.
- Both clients may call `get_usage_stats` (same rights, ADR 0007 amendment).

## Consequences

`READ_TOOLS` gains `get_usage_stats`.
Tests: `tests/test_usage_stats.py` (real server, both OAuth clients, real SQLite file).
