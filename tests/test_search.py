"""Hybrid search through the real MCP protocol, with the loopback embedder fixture.

Everything goes through ``tools/call``: real uvicorn server, real OAuth, real git vault, real
SQLite with FTS5 and sqlite-vec. The embedder is the only fake, at the network boundary
(tests/fakeollama: deterministic vectors, synonyms such as hund/dog share a concept).
"""

from __future__ import annotations

import math
import random
import sqlite3
import struct
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .conftest import Client
from .fakeollama.server import FakeOllama
from .test_vault_read import error_of
from .vaultkit import Vault

Start = Callable[..., Client]
JOURNAL = "Journal/2026-10-01.md"
ALPHA = "Projects/Alpha.md"


def wait_embedded(
    client: Client, timeout: float = 30, head: str | None = None, interval: float = 0.1
) -> dict[str, Any]:
    """Wait until the background embedding finished (get_status does not depend on it).

    ``head``: the commit the server must have reached first (a poll that is too early would
    see the old, finished state). Slow polls (``interval``) keep clear of the rate limit.
    """
    deadline = time.monotonic() + timeout
    while True:
        status = client.call("get_status")
        done = (
            (head is None or status["head"] == head)
            and status["indexed_commit"] == status["head"]
            and status["embeddings_pending"] == 0
            and status["embedded_commit"] == status["head"]
        )
        if done:
            return status
        assert time.monotonic() < deadline, f"embedding did not finish: {status}"
        time.sleep(interval)


def wait_indexed(client: Client, timeout: float = 30) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        status = client.call("get_status")
        if status["indexed_commit"] is not None and status["indexed_commit"] == status["head"]:
            return status
        assert time.monotonic() < deadline, f"index did not finish: {status}"
        time.sleep(0.1)


def paths_of(result: dict[str, Any]) -> list[str]:
    return [r["path"] for r in result["results"]]


def test_exact_term_ranks_first(start_vault_server: Start, vault: Vault) -> None:
    vault.peer.commit_and_push("Resources/rare.md", "# Rare\n\nThe quokkaburra lives here.\n")
    client = start_vault_server()
    wait_embedded(client)
    result = client.call("search", query="quokkaburra")
    assert paths_of(result)[0] == "Resources/rare.md"
    assert result["results"][0]["match"] == "both"  # found by the words and by the vector
    assert "quokkaburra" in result["results"][0]["snippet"]
    assert result["results"][0]["title"] == "Rare"
    assert result["stale"] is False
    assert result["indexed_commit"] == vault.peer.head()
    assert result["embeddings_pending"] == 0


def test_semantic_match_without_shared_word(start_vault_server: Start) -> None:
    client = start_vault_server()
    wait_embedded(client)
    # No note contains "dog" or "Rechnung": the vector side links them to "Hund" / "invoice".
    dog = client.call("search", query="dog")
    assert paths_of(dog)[0] == JOURNAL
    assert dog["results"][0]["match"] == "vector"
    rechnung = client.call("search", query="Rechnung")
    assert paths_of(rechnung)[0] == ALPHA
    assert rechnung["results"][0]["match"] == "vector"


def test_hybrid_both_marked_both(start_vault_server: Start) -> None:
    client = start_vault_server()
    wait_embedded(client)
    result = client.call("search", query="invoice zebra")
    first = result["results"][0]
    assert first["path"] == ALPHA
    assert first["match"] == "both"
    assert first["heading"] == "Alpha"  # short sections are merged into the first
    assert 0 < first["score"] <= 0.0328  # at most 2/61: rank 1 in both lists
    assert {r["match"] for r in result["results"]} <= {"fts", "vector", "both"}


def test_filters_applied_before_cut(start_vault_server: Start, vault: Vault) -> None:
    files: dict[str, str | bytes] = {
        f"Other/n{i}.md": f"# N{i}\n\nkangaroo kangaroo kangaroo kangaroo kangaroo.\n"
        for i in range(60)
    }
    files["Target/one.md"] = "# One\n\nA kangaroo among many other words in this longer note.\n"
    files["xTemplates/t2.md"] = "# X\n\nkangaroo in the x templates folder.\n"
    files["Templates/t.md"] = "# Template\n\nkangaroo in the real templates folder.\n"
    vault.peer.commit_files(files)
    client = start_vault_server()
    wait_embedded(client)
    unfiltered = client.call("search", query="kangaroo", limit=20)
    assert "Target/one.md" not in paths_of(unfiltered)  # 60 better notes: it is cut away ...
    only = client.call("search", query="kangaroo", folder="Target")
    assert paths_of(only) == ["Target/one.md"]  # ... but found when the folder is filtered first
    templates = client.call("search", query="kangaroo", folder="Templates")
    assert paths_of(templates) == ["Templates/t.md"]  # `_` is no wildcard: not xTemplates/
    assert client.call("search", query="kangaroo", folder="journal")["results"] == []
    assert client.call("search", query="kangaroo", folder="Oth")["results"] == []
    assert all(
        p.startswith("Journal/")
        for p in paths_of(client.call("search", query="Hund", folder="Journal"))
    )


def test_tag_filter_includes_nested(start_vault_server: Start) -> None:
    client = start_vault_server()
    wait_embedded(client)
    assert set(paths_of(client.call("search", query="Hund", tag="projekt"))) == {JOURNAL}
    assert set(paths_of(client.call("search", query="Hund", tag="#Projekt/Alpha"))) == {JOURNAL}
    assert client.call("search", query="Hund", tag="proj")["results"] == []  # whole segments
    assert JOURNAL not in paths_of(client.call("search", query="Hund", tag="project"))
    assert set(paths_of(client.call("search", query="alpha", tag="project"))) == {ALPHA}


def test_modified_after_filter(start_vault_server: Start, vault: Vault) -> None:
    vault.peer.write("Resources/old.md", "# Old\n\nquokkaburra from long ago.\n")
    vault.peer.git("add", "--", "Resources/old.md")
    vault.peer.git(
        "commit",
        "-q",
        "-m",
        "peer: old note",
        extra_env={"GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z"},
    )
    vault.peer.git("push", "-q", "origin", "HEAD:main")
    vault.peer.commit_and_push("Resources/new.md", "# New\n\nquokkaburra from today.\n")
    client = start_vault_server()
    wait_embedded(client)
    recent = paths_of(client.call("search", query="quokkaburra", modified_after="2024-01-01"))
    assert "Resources/new.md" in recent
    assert "Resources/old.md" not in recent
    both = paths_of(client.call("search", query="quokkaburra", modified_after="2019-06-01T00:00"))
    assert {"Resources/new.md", "Resources/old.md"} <= set(both)
    assert client.call("search", query="quokkaburra", modified_after="2099-01-01")["results"] == []
    assert error_of(client, "search", query="x", modified_after="next tuesday").startswith(
        "INVALID_ARGUMENT:"
    )


def test_max_two_chunks_per_note(start_vault_server: Start, vault: Vault) -> None:
    sections = "".join(
        f"## Part {i}\n\n" + ("The marmot sleeps in its burrow all winter long. " * 12) + "\n\n"
        for i in range(5)
    )
    vault.peer.commit_and_push("Resources/marmot.md", f"# Marmots\n\n{sections}")
    client = start_vault_server()
    wait_embedded(client)
    result = client.call("search", query="marmot", limit=20)
    own = [r for r in result["results"] if r["path"] == "Resources/marmot.md"]
    assert len(own) == 2
    assert paths_of(result)[0] == "Resources/marmot.md"


def test_one_long_note_cannot_fill_all_full_text_candidates(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    fakeollama.down = True  # full-text only: the vector list cannot rescue the other notes
    sections = "".join(
        f"## Part {i}\n\nquuxgadget log entry {i}. " + "padding words. " * 20 + "\n\n"
        for i in range(80)
    )
    vault.peer.commit_and_push("Resources/quuxgadget log.md", f"# quuxgadget log\n\n{sections}")
    vault.peer.commit_and_push(
        "Resources/other.md",
        "# Other\n\n"
        + "filler words about the weather and more. " * 40
        + "A single quuxgadget mention.\n",
    )
    client = start_vault_server()
    wait_indexed(client)
    result = client.call("search", query="quuxgadget", limit=20)
    assert result["degraded"] == "fts_only"
    assert "Resources/other.md" in paths_of(result)


def test_fts_query_syntax_injection_is_harmless(start_vault_server: Start, vault: Vault) -> None:
    far = "invoice " * 6 + "unrelated filler words about the weather " * 3 + "process " * 6
    vault.peer.commit_and_push("Resources/far.md", f"# Far\n\n{far}\n")
    client = start_vault_server()
    wait_embedded(client)
    for query in [
        '"',
        '""',
        "*",
        "NEAR(",
        "NEAR(a b)",
        "OR",
        "AND NOT",
        "-",
        "-zebra",
        'foo"bar',
        "title:zebra",
        "(zebra",
        "zebra)",
        "^zebra",
        "zebra OR",
        "a",
        "zebra*",
        "'; DROP TABLE notes; --",
        "path:AGENTS.md",
        "\\",
    ]:
        result = client.call("search", query=query)
        assert isinstance(result["results"], list), query
    # A quoted query is a phrase: the note with both words far apart has no word evidence for it
    # (it can still come in as a vector hit), but it has for the same words unquoted.
    far_path = "Resources/far.md"

    def far_match(query: str) -> str:
        found = [r for r in client.call("search", query=query, limit=20)["results"]]
        return str(next(r["match"] for r in found if r["path"] == far_path))

    assert paths_of(client.call("search", query='"invoice process"'))[0] == ALPHA
    assert far_match('"invoice process"') == "vector"
    assert far_match("invoice process") == "both"
    assert client.call("get_status")["notes"] > 0  # the notes table is still there
    assert paths_of(client.call("search", query="zebr"))[0] == ALPHA  # prefix of the last word


def test_embedder_down_gives_fts_only_degraded(
    start_vault_server: Start, fakeollama: FakeOllama
) -> None:
    client = start_vault_server()
    wait_embedded(client)
    assert "degraded" not in client.call("search", query="zebra")
    fakeollama.down = True
    result = client.call("search", query="zebra")
    assert result["degraded"] == "fts_only"
    assert paths_of(result)[0] == ALPHA
    assert {r["match"] for r in result["results"]} == {"fts"}
    assert client.call("get_status")["embedder_ok"] is False
    fakeollama.down = False
    back = client.call("search", query="zebra")
    assert "degraded" not in back
    assert client.call("get_status")["embedder_ok"] is True


def test_first_start_with_embedder_down_serves_fts_only_not_index_not_ready(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    fakeollama.down = True
    client = start_vault_server(SYNC_INTERVAL_SEC="1")
    status = wait_indexed(client)
    result = client.call("search", query="zebra")
    assert paths_of(result)[0] == ALPHA
    assert result["degraded"] == "fts_only"
    assert result["embeddings_pending"] == status["chunks"] > 0
    assert status["embedded_commit"] is None  # text is indexed, vectors are not (F4)
    fakeollama.down = False  # the scheduled round (every second here) fills the vectors
    final = wait_embedded(client)
    assert final["embedder_ok"] is True
    assert "degraded" not in client.call("search", query="zebra")
    assert paths_of(client.call("search", query="dog"))[0] == JOURNAL


def test_status_numbers_belong_to_the_commit_they_report(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    """A status that reports indexed_commit A must carry the counts of A, even if B is indexed meanwhile.

    The status reads the commit marks and the counts; the test switch pauses between the two reads
    (after the marks), the push of commit B is indexed during that pause. Separate reads (no
    shared snapshot) or counts read before the marks would show A with the counts of B.
    """
    fakeollama.down = True
    client = start_vault_server(BRAIN_MCP_TEST_SNAPSHOT_GAP_S="2", SYNC_INTERVAL_SEC="3600")
    first = wait_indexed(client)
    commit_a, chunks_a = first["indexed_commit"], first["chunks"]
    vault.peer.commit_files({f"Bulk/b{i}.md": f"# B{i}\n\nbulk note {i}\n" for i in range(12)})
    with ThreadPoolExecutor(max_workers=2) as pool:
        racing = pool.submit(client.call, "get_status")  # reads commit A, then waits 2 s
        time.sleep(0.5)  # the status now holds commit A and sleeps
        client.advance(31)  # past the pull debounce: this read fetches B and indexes it inline
        assert client.call("list_notes", folder="Bulk")["notes"]
        status = racing.result(timeout=30)
    assert status["indexed_commit"] == commit_a
    assert status["chunks"] == chunks_a  # the counts of A, not of B
    settled = client.call("get_status")
    assert settled["indexed_commit"] != commit_a and settled["chunks"] > chunks_a


def test_index_not_ready_only_before_first_tree_reconcile(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    vault.peer.commit_files({f"Bulk/b{i}.md": f"# B{i}\n\nbulk note {i}\n" for i in range(70)})
    fakeollama.down = True
    client = start_vault_server(READ_WAIT_S="0.2", BRAIN_MCP_TEST_INDEX_DELAY_S="0.05")
    assert error_of(client, "search", query="zebra").startswith("INDEX_NOT_READY:")
    wait_indexed(client)
    result = client.call("search", query="zebra")  # no embedder, still an answer
    assert paths_of(result)[0] == ALPHA
    assert result["degraded"] == "fts_only"


def test_model_or_dim_change_triggers_reembed(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    sections = "".join(
        f"## Part {i}\n\n" + (f"Distinct words of part number {i} stay here. " * 8) + "\n\n"
        for i in range(3)
    )
    vault.peer.commit_and_push("Resources/multi.md", f"# Multi\n\n{sections}")
    first = start_vault_server()
    status = wait_embedded(first)
    chunks = status["chunks"]
    texts = len(fakeollama.inputs_by_hash)
    assert fakeollama.inputs_total == texts <= chunks
    data_dir = first.server.data_dir
    first.server.stop()
    fakeollama.models.append("other-model:latest")
    second = start_vault_server(DATA_DIR=data_dir, EMBED_MODEL="other-model")
    wait_embedded(second)
    assert fakeollama.inputs_total == 2 * texts  # every chunk embedded again, once
    assert set(fakeollama.inputs_by_hash.values()) == {2}
    assert paths_of(second.call("search", query="dog"))[0] == JOURNAL  # (one query embedding)
    # The chunk hashes were recomputed for the new model: editing one section of a note embeds
    # that one chunk, not all chunks of the note again (their cache keys would not match).
    before = fakeollama.inputs_total
    edited = sections.replace("Distinct words of part number 1", "Changed words of part number 1")
    head = vault.peer.commit_and_push("Resources/multi.md", f"# Multi\n\n{edited}")
    second.advance(31)
    second.call("list_notes")  # a read syncs and indexes
    wait_embedded(second, head=head, interval=0.5)
    assert fakeollama.inputs_total - before == 1
    second.server.stop()
    fakeollama.dim = 8
    third = start_vault_server(DATA_DIR=data_dir, EMBED_MODEL="other-model", EMBED_DIM="8")
    wait_embedded(third)
    assert fakeollama.inputs_total - before == 1 + texts  # edit, then every chunk once more
    answer = third.call("search", query="dog")  # 8 dimensions: too coarse to rank by meaning
    assert answer["results"]
    assert "degraded" not in answer
    con = sqlite3.connect(f"{data_dir}/index.db")
    try:
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
        sizes = {r[0] for r in con.execute("SELECT length(vec) FROM embeddings")}
        text_chunks = con.execute("SELECT count(*) FROM chunks").fetchone()[0]
        fts = con.execute("SELECT count(*) FROM chunks_fts").fetchone()[0]
    finally:
        con.close()
    assert meta["embed_model"] == "other-model"
    assert meta["embed_dim"] == "8"
    assert sizes == {32}  # float32 x 8
    assert text_chunks == fts == chunks  # text and FTS stayed in step


def test_chunking_headings_code_fences_overlap_via_search_snippets(
    start_vault_server: Start, vault: Vault
) -> None:
    words = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda "
    filler = (words * 4)[:250]
    fence = (
        "\n".join(["fencestartmarker = 1"] + [f"x_{n} = {n}  # padding line" for n in range(88)])
        + "\nfenceendmarker = 2"
    )
    long_a = (words * 20)[:1000]
    note = (
        f"# Chunky\n\nIntro paragraph. {filler}\n\n"
        f"## Section A\n\nSection text. {filler}\n\n"
        f"### Sub B\n\nsubbmarker {filler}\n\n"
        f"## Fence\n\nBefore the fence. {filler}\n\n```python\n{fence}\n```\n\n"
        f"## Long\n\n{long_a}\n\n{long_a}\n\noverlapmarker short closing paragraph.\n\n{long_a}\n"
    )
    assert 2200 < len(fence) < 2400
    vault.peer.commit_and_push("Resources/chunky.md", note)
    client = start_vault_server()
    wait_embedded(client)
    path = "Resources/chunky.md"
    sub = client.call("search", query="subbmarker")["results"][0]
    assert sub["path"] == path
    assert sub["heading"] == "Chunky > Section A > Sub B"
    both = [
        r
        for r in client.call("search", query="fencestartmarker fenceendmarker", limit=20)["results"]
        if r["path"] == path and r["match"] == "both"
    ]
    assert len(both) == 1  # the fence is one chunk: start and end marker are found together
    assert both[0]["heading"] == "Chunky > Fence"
    overlap = [
        r
        for r in client.call("search", query="overlapmarker", limit=20)["results"]
        if r["path"] == path and r["match"] == "both"
    ]
    assert len(overlap) == 2  # the short last paragraph is repeated in the next chunk
    assert {r["heading"] for r in overlap} == {"Chunky > Long"}


def test_transient_embedder_failures_are_retried(
    start_vault_server: Start, fakeollama: FakeOllama
) -> None:
    fakeollama.fail_n = 2
    client = start_vault_server()
    status = wait_embedded(client)
    assert fakeollama.fail_n == 0  # both failures were hit and retried
    assert status["counters"]["embed_errors"] == 0
    assert status["counters"]["chunks_embedded"] == len(fakeollama.inputs_by_hash)
    assert paths_of(client.call("search", query="dog"))[0] == JOURNAL


def test_search_latency_10k_chunks_under_300ms(start_vault_server: Start) -> None:
    client = start_vault_server()
    status = wait_embedded(client)
    rng = random.Random(7)
    dim = 1024
    blobs = [struct.pack(f"<{dim}f", *[rng.uniform(-1, 1) for _ in range(dim)]) for _ in range(256)]
    con = sqlite3.connect(f"{client.server.data_dir}/index.db", timeout=30)
    try:
        con.execute("BEGIN")
        for i in range(10_000):
            path = f"synthetic/n{i % 100}/c{i}.md"
            con.execute(
                "INSERT INTO notes(path, blob_sha, content_sha, title, folder, mtime, size, "
                "embed_state) VALUES(?, 'b', 'c', ?, 'synthetic', ?, 1, 'ok')",
                (path, f"Synthetic {i}", 1_700_000_000 + i),
            )
            con.execute(
                "INSERT INTO chunks(path, ord, heading, text, embed_hash) VALUES(?, 0, 'h', ?, ?)",
                (path, f"synthetic text number {i} with words w{i % 500}", f"synthetic-{i}"),
            )
            con.execute(
                "INSERT INTO embeddings(hash, vec) VALUES(?, ?)", (f"synthetic-{i}", blobs[i % 256])
            )
        con.execute("COMMIT")
    finally:
        con.close()
    assert client.call("get_status")["chunks"] >= 10_000 + status["chunks"] - 1
    client.call("search", query="synthetic words")  # warm-up
    timings: list[float] = []
    for i in range(20):
        started = time.perf_counter()
        result = client.call("search", query=f"synthetic text w{i}", limit=10)
        timings.append(time.perf_counter() - started)
        assert result["results"]
    timings.sort()
    p95 = timings[math.ceil(0.95 * len(timings)) - 1]
    assert p95 < 0.3, f"p95 {p95:.3f}s"


def test_moved_note_embeds_nothing_on_the_scheduler_path(
    start_vault_server: Start, fakeollama: FakeOllama, vault: Vault
) -> None:
    vault.peer.commit_and_push("Resources/mover.md", "# Mover\n\nA note that changes its folder.\n")
    # The scheduler (every second) syncs, indexes and starts an embed pass in one go: the pass
    # must not garbage-collect the vector of the old path before the new path is indexed.
    # The per-note index delay (longer than one scheduler interval) widens the window between
    # "old path removed" and "new path written": the embed pass of the next round always lands in
    # it when the order is wrong.
    client = start_vault_server(SYNC_INTERVAL_SEC="1", BRAIN_MCP_TEST_INDEX_DELAY_S="1.5")
    wait_embedded(client, timeout=120, interval=0.5)
    before = fakeollama.inputs_total
    vault.peer.git("mv", "Resources/mover.md", "Projects/mover.md")
    vault.peer.git("commit", "-q", "-m", "peer: move mover")
    vault.peer.git("push", "-q", "origin", "HEAD:main")
    status = wait_embedded(client, timeout=120, head=vault.peer.head(), interval=0.5)
    paths = {n["path"] for n in client.call("list_notes", limit=500)["notes"]}
    assert "Projects/mover.md" in paths
    assert "Resources/mover.md" not in paths
    assert status["embeddings_pending"] == 0
    assert fakeollama.inputs_total == before  # a move embeds nothing


def test_query_is_not_embedded_while_no_vector_exists(
    start_vault_server: Start, fakeollama: FakeOllama
) -> None:
    fakeollama.down = True
    client = start_vault_server()
    wait_indexed(client)
    before = fakeollama.embed_requests
    result = client.call("search", query="zebra")
    assert result["degraded"] == "fts_only"
    assert paths_of(result)[0] == ALPHA
    assert fakeollama.embed_requests == before  # nothing to compare with: no query embedding


def test_slow_query_embedding_does_not_mark_the_embedder_down(
    start_vault_server: Start, fakeollama: FakeOllama
) -> None:
    client = start_vault_server(BRAIN_MCP_TEST_QUERY_TIMEOUT_S="0.3")
    wait_embedded(client)
    assert client.call("get_status")["embedder_ok"] is True
    fakeollama.slow_s = 1.5  # busy, not down: the query times out
    result = client.call("search", query="zebra")
    assert result["degraded"] == "fts_only"
    assert paths_of(result)[0] == ALPHA
    assert client.call("get_status")["embedder_ok"] is True
    fakeollama.slow_s = 0
    assert "degraded" not in client.call("search", query="zebra")
