# ADR 0005: Index, hybrid search and the embedder

Status: accepted.

## Context

`search` has to find notes in several languages by meaning and by exact words, on a vault of some
thousand notes, on a small self-hosted server, without a paid API and without sending note text anywhere.

## Decisions

1. **One SQLite file, three structures.** `chunks` (immutable rows), `chunks_fts` (FTS5, own text copy,
   maintained by triggers) and `embeddings` (content-addressed vector cache). The index is a cache of the
   git tree and can be deleted at any time.
2. **Embedding cache key = `sha256(model, dimension, embed text)`.** The embed text is
   `title | breadcrumb | tags` plus the chunk text, without the path. A moved or renamed note, a
   duplicate chunk and an unchanged chunk embed nothing. Vectors that no chunk refers to are deleted
   after each text reconcile and each embed pass.
3. **Two commit marks.** `indexed_commit` moves when text, FTS, tags and links of a commit are in the
   index; it never waits for the embedder. `embedded_commit` moves to `indexed_commit` only when no
   chunk lacks a vector. `search` is therefore available (full-text only, `degraded: "fts_only"`) while
   the first embedding run takes hours, and `INDEX_NOT_READY` exists only before the first tree
   reconcile has finished.
4. **The embed phase is a background task.** It collects the missing hashes, embeds them in batches
   of 4 (retry 3 times with waits of 1, 4 and 16 s), and stores each batch in its own transaction. If
   the embedder is unavailable the pass stops and the next scheduler round (or the next reconcile)
   retries. A batch that is rejected is retried item by item so one bad text cannot block the rest.
   A change of model name or dimension drops all vectors, recomputes the chunk hashes and marks every
   note pending; text and FTS stay. `meta.embed_model` / `embed_dim` belong to this phase only.
5. **Writer discipline.** The indexer thread and the embed thread share the writer connection; every
   transaction (and its rollback) runs under one re-entrant lock, `Index.write_lock`.
6. **Hybrid search.** Filters (`folder`, `tag`, `modified_after`) are part of both candidate queries, so
   they apply before the cut of 50. They use `substr` comparisons, never `LIKE`: `_` and `%` are no
   wildcards, the match is case-sensitive and works on whole path segments, `tag` also matches nested
   tags (`projekt` matches `projekt/alpha`).
   - FTS side: the query is split into words (at least 2 characters, at most 16), each one quoted,
     joined with `OR`, the last also as a prefix term; a query in double quotes is one phrase. Raw text
     never reaches `MATCH`. Ordered by `bm25(chunks_fts, 5, 3, 1, 2)` (title, heading, text, path).
   - Vector side: exact cosine order over the filtered chunks. All vectors are L2-normalised, so the
     search orders by the sqlite-vec scalar function `vec_distance_l2` (same order, about half the CPU) (no vec0 table: no ANN, no orphans, filters stay exact). A synthetic test with
     10 000 chunks of 1 024 dimensions asserts a p95 below 300 ms through the whole HTTP stack.
   - Fusion: reciprocal rank fusion with k = 60, at most 2 chunks per note, `match` is `fts`, `vector`
     or `both`.
   - Embedder down at query time: the answer is full-text only with `degraded: "fts_only"`, never an
     error. The query embedding has one attempt and a 10 s timeout; a timeout does not mark the embedder as
     down (it is busy), only connection errors and 5xx do. While no chunk has a vector yet, the query is
     not embedded at all and the answer is `fts_only` at once.
   - Known trade-off: the vector side has no similarity cut-off (a threshold does not transfer between
     models), so a query with one real hit also returns weak vector-only hits after it. `limit`
     (default 8, maximum 20) bounds that; `match` tells the client which hits have word evidence.
7. **The embedder is a separate container** (`docker/embedder.Dockerfile`): `ollama/ollama` pinned by
   tag and digest, the model baked in at build time and verified by the sha256 of the manifest and of
   the weights, runtime uid 10002, read-only root filesystem with a tmpfs on `/tmp` (Ollama writes its
   key and scratch files under `HOME=/tmp`), no network and no published port needed. The brain-mcp
   server accepts only `http://embedder:11434` as `EMBED_URL` (loopback only with the test switches).
8. **Errors.** One code was added to the error list: `INVALID_ARGUMENT` (for example an unparsable
   `modified_after`).

## Test strategy

No unit tests. `tests/test_search.py` drives the real server over MCP; the embedder is the loopback
fixture `tests/fakeollama`. Its vectors are hashed bags of concepts, and rows of a synonym table
(`hund`/`dog`, `rechnung`/`invoice`, ...) share one concept, so a German query finds an English note
without a shared word, deterministically. Knobs: `down`, `slow_s`, `wrong_dim`, `fail_n`; counters for
requests and inputs (by text hash) check that only changed chunks are embedded. Two test switches exist
for the index (`BRAIN_MCP_TEST_EMBED_RETRY_S`, `BRAIN_MCP_TEST_INDEX_DELAY_S`); both are refused without
`BRAIN_MCP_TEST_ALLOW=1`.

## Sizing

The embedder runs on the CPU. With `bge-m3`, plan for about 3 GB of memory for the embedder container and
for roughly one chunk per second on 4 CPUs. The first full index of a vault with some thousand notes can
take hours. Until the first vectors exist, search is full-text only and answers at once.

A query embedding waits behind the inputs of the running batch (the Ollama queue is first-in first-out;
more parallel slots do not help). With a batch of 16 chunks, a query can wait longer than the 10 s query
timeout; with a batch of 4, it waits a few seconds and the throughput is only a little lower.
`EMBED_BATCH` is therefore 4. This matters whenever an embed pass runs, not only once: the first full
index, a model or dimension change, a rebuilt index and a large bulk import.
