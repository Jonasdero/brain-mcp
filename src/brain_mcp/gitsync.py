"""The vault clone: bootstrap, freshness (single flight, debounce, backoff) and git reads.

Invariant INV: outside a write section ``HEAD == origin/<branch>`` (as of the
last fetch) and the worktree is clean. The server never keeps local commits or changes; every
recovery path ends in ``reset --hard origin/<branch>``, which is safe because there is nothing
local to lose. ``write_transaction`` (ADR 0004) takes ``_lock`` and calls
``_sync_locked`` directly, never ``ensure_fresh``.

Lock model (F2): one non-reentrant ``asyncio.Lock``. ``_sync_locked`` assumes the lock is held
and never takes it. The single-flight task of ``ensure_fresh`` is ``async with _lock:
_sync_locked()``.

Git output is never logged: only operation names, exit codes and failure classes.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import shutil
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import errors
from .config import MAX_WRITE_BYTES, SYNC_MARKER, VaultConfig
from .edits import check_no_new_active_content
from .gitcmd import KIND_OTHER, KIND_TIMEOUT, GitError, run_git

logger = logging.getLogger("brain_mcp.gitsync")

#: Sparse-checkout patterns (non-cone): only markdown outside dot folders is checked out, so a
#: blobless clone never downloads binaries. (Simpler patterns do not exclude dot
#: folders in git 2.47; these do, verified by a test.)
SPARSE_PATTERNS = ("/**/*.md", "!/**/.*/**")
_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
BACKOFF_FIRST_S = 30.0
BACKOFF_MAX_S = 600.0
LOG_MAX_COMMITS = 500
GC_TIMEOUT_S = 120.0
GC_MARKER = "brain-mcp-gc"  # in .git: its mtime is the time of the last scheduled gc
#: A write may use this many times the network timeout in total (150 s = 5 x 30 s:
#: two rounds of fetch and push plus local work) and waits this many times for the git lock.
WRITE_BUDGET_FACTOR = 5.0
WRITE_LOCK_WAIT_FACTOR = 1.5
COMMITTER_NAME = "brain-mcp"
COMMITTER_EMAIL = "brain-mcp@users.noreply.github.com"

#: What a write does with the current bytes of its target (None = the note does not exist yet);
#: it returns the new bytes or raises a tool error (``HASH_MISMATCH``, ``NOT_FOUND``, ...).
WriteOp = Callable[[bytes | None], bytes]


class RepoMismatch(Exception):
    """The existing clone belongs to a different remote than the configuration (fail closed)."""


@dataclass(frozen=True)
class TreeEntry:
    mode: str
    sha: str
    path: str  # as stored in git (may be NFD)


@dataclass(frozen=True)
class Freshness:
    """What a read tells the caller about the age of its answer."""

    stale: bool
    reason: str | None = None  # "sync_failed" | "sync_slow"
    error_class: str | None = None


@dataclass(frozen=True)
class WriteDone:
    """A write that is on the remote."""

    commit: str
    created: bool
    size: int
    content: bytes


@dataclass(frozen=True)
class LogCommit:
    sha: str
    time: int
    author_name: str
    subject: str
    paths: tuple[tuple[str, str], ...]  # (status letter, path)


def _fold(name: str) -> str:
    """Comparison key of a file name: NFC, case folded, NFC again."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def parse_log(stdout: bytes, nfields: int) -> list[tuple[list[str], list[bytes]]]:
    """Records of ``git log -z --format=%x01<f1>%x00<f2>...`` with ``--name-only/--name-status``.

    Returns ``(header fields, trailing NUL-separated tokens)`` per commit.
    """
    records: list[tuple[list[str], list[bytes]]] = []
    for raw in stdout.split(b"\x01")[1:]:
        parts = raw.split(b"\0", nfields)
        fields = [_decode(p) for p in parts[:nfields]]
        rest = parts[nfields] if len(parts) > nfields else b""
        tokens = [t for t in rest.lstrip(b"\n").split(b"\0") if t]
        records.append((fields, tokens))
    return records


class Repo:
    """Local (no network) reads of the clone; every call uses the no-lazy-fetch class."""

    def __init__(self, config: VaultConfig) -> None:
        self._cfg = config
        self._dir = config.repo_dir

    async def _git(self, *args: str, ok_codes: tuple[int, ...] = (0,)) -> bytes:
        done = await run_git(self._cfg, args, cwd=self._dir, local=True, ok_codes=ok_codes)
        return done.stdout

    async def _log(self, *args: str) -> bytes:
        """``git log`` without rename detection (it would need blobs the clone does not have)."""
        return await self._git("log", "--no-renames", *args)

    async def rev_parse(self, rev: str) -> str:
        return _decode(await self._git("rev-parse", "--verify", "--quiet", rev)).strip()

    async def tree(self, commit: str) -> list[TreeEntry]:
        """All blobs of ``commit`` (``.md`` only: nothing else is ever read)."""
        out = await self._git("ls-tree", "-r", "-z", "--full-tree", commit)
        entries: list[TreeEntry] = []
        for record in out.split(b"\0"):
            if not record:
                continue
            meta, _, raw_path = record.partition(b"\t")
            mode, kind, sha = _decode(meta).split(" ")
            path = _decode(raw_path)
            if kind == "blob" and path.endswith(".md"):
                entries.append(TreeEntry(mode, sha, path))
        return entries

    async def folder_entries(self, commit: str, folder: str) -> list[tuple[str, str]]:
        """Every entry (mode, name) directly inside ``folder`` of ``commit``, any kind of entry.
        ``""`` is the root; ``folder`` must be a folder of the tree (GitError otherwise).

        The tree is the truth: the sparse work tree does not hold every symlink. One call lists
        the whole folder, so the caller sees case and normalization twins, which a lookup of one
        exact path would not.
        """
        spec = f"{commit}:{folder}" if folder else commit
        out = await self._git("ls-tree", "-z", spec)
        entries: list[tuple[str, str]] = []
        for record in out.split(b"\0"):
            if record:
                meta, _, raw_name = record.partition(b"\t")
                entries.append((_decode(meta).split(" ")[0], _decode(raw_name)))
        return entries

    async def blob_size(self, sha: str) -> int:
        _check_sha(sha)
        return int((await self._git("cat-file", "-s", sha)).strip())

    async def blob(self, sha: str) -> bytes:
        _check_sha(sha)
        return await self._git("cat-file", "blob", sha)

    async def blobs(self, shas: list[str]) -> dict[str, bytes | None]:
        """Content of many blobs in one ``cat-file --batch``; ``None`` = not available locally."""
        for sha in shas:
            _check_sha(sha)
        if not shas:
            return {}
        done = await run_git(
            self._cfg,
            ("cat-file", "--batch"),
            cwd=self._dir,
            local=True,
            input_bytes=("\n".join(shas) + "\n").encode(),
        )
        data, pos = done.stdout, 0
        result: dict[str, bytes | None] = {}
        for _ in shas:
            end = data.index(b"\n", pos)
            header = data[pos:end].split(b" ")
            pos = end + 1
            sha = _decode(header[0])
            if len(header) == 2 and header[1] == b"missing":
                result[sha] = None
                continue
            size = int(header[2])
            result[sha] = data[pos : pos + size]
            pos += size + 1
        return result

    async def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        done = await run_git(
            self._cfg,
            ("merge-base", "--is-ancestor", ancestor, descendant),
            cwd=self._dir,
            local=True,
            ok_codes=(0, 1),
        )
        return done.returncode == 0

    async def commit_time(self, commit: str) -> int:
        return int((await self._log("-1", "--format=%ct", commit)).strip())

    async def recent(self, commit: str, max_count: int = LOG_MAX_COMMITS) -> list[LogCommit]:
        """Newest commits touching ``.md`` files, with their name-status."""
        out = await self._log(
            "-z",
            "--name-status",
            f"--max-count={max_count}",
            "--format=%x01%H%x00%ct%x00%an%x00%s",
            commit,
            "--",
            "*.md",
        )
        commits: list[LogCommit] = []
        for fields, tokens in parse_log(out, 4):
            paths = tuple(
                (_decode(tokens[i]), _decode(tokens[i + 1])) for i in range(0, len(tokens) - 1, 2)
            )
            commits.append(LogCommit(fields[0], int(fields[1]), fields[2], fields[3], paths))
        return commits

    async def path_mtime(self, commit: str, path: str) -> int | None:
        """Committer time of the newest commit that changed ``path`` (a path as stored in git)."""
        out = await self._log("-1", "--format=%ct", commit, "--", f":(literal){path}")
        text = _decode(out).strip()
        return int(text) if text else None

    async def mtimes(self, commit: str, since: str | None) -> dict[str, int]:
        """Committer time of the newest commit that changed each path (NFC path keys).

        With ``since`` (an ancestor of ``commit``) only paths changed in ``since..commit``
        appear; without it the whole history is read once.
        """
        rev = commit
        if since and since != commit and await self.is_ancestor(since, commit):
            rev = f"{since}..{commit}"
        out = await self._log("-z", "--name-only", "--format=%x01%ct", rev, "--", "*.md")
        times: dict[str, int] = {}
        for fields, tokens in parse_log(out, 1):
            when = int(fields[0])
            for token in tokens:
                times.setdefault(unicodedata.normalize("NFC", _decode(token)), when)
        return times


def _check_sha(sha: str) -> None:
    if not _SHA_RE.match(sha):
        raise ValueError("not an object id")


class GitSync:
    """Owner of the clone. ``clock`` is injectable so tests control debounce and backoff."""

    def __init__(self, config: VaultConfig, clock: Callable[[], float]) -> None:
        self._cfg = config
        self._clock = clock
        self.repo = Repo(config)
        self._lock = asyncio.Lock()
        self._inflight: asyncio.Task[None] | None = None
        self._repo_ready = False
        self._tree_cache: tuple[str, dict[str, TreeEntry]] | None = None
        self.head: str | None = None
        self.last_attempt: float | None = None
        self.last_ok: float | None = None
        self.backoff_s = 0.0
        self.backoff_until = 0.0
        self.last_error_class: str | None = None
        self.gc_runs = 0
        self._gc_task: asyncio.Task[object] | None = None
        self._gc_preempted = False
        self._writes: set[asyncio.Task[WriteDone]] = set()
        #: Set when a failed write could not restore the clone; the next sync repairs it first.
        self._needs_recover = False
        self._marker = Path(config.data_dir) / SYNC_MARKER
        self._touch_marker()  # the healthcheck allows SYNC_MAX_AGE_S from the start for a first sync

    def _touch_marker(self) -> None:
        """Mark "a sync worked just now" for the container healthcheck (a file's mtime, no content)."""
        with contextlib.suppress(OSError):
            self._marker.touch()

    @property
    def repo_ready(self) -> bool:
        return self._repo_ready

    # --- freshness ---------------------------------------------------------------

    def freshness(self) -> Freshness:
        if self._inflight is not None and not self._inflight.done():
            return Freshness(True, "sync_slow", self.last_error_class)
        if self.last_error_class is not None:
            return Freshness(True, "sync_failed", self.last_error_class)
        return Freshness(False)

    def _in_quiet_window(self, now: float) -> bool:
        if self.last_attempt is not None and now - self.last_attempt < self._cfg.pull_debounce_s:
            return True
        return now < self.backoff_until

    async def ensure_fresh(self, force: bool = False) -> Freshness:
        """Make the clone at most ``pull_debounce_s`` old, or say why it is not (never raises).

        Debounce runs on the last *attempt*, not the last success (F10), and failures back off
        30 s, 60 s, ... 600 s. All callers share one sync task (single flight) and wait at most
        ``read_wait_s`` for it; a slower sync keeps running and the answer is marked stale.
        """
        now = self._clock()
        running = self._inflight is not None and not self._inflight.done()
        if not running and not force and self._in_quiet_window(now):
            return self.freshness()
        if not running:
            self.last_attempt = now  # claim the window now: concurrent callers join this task
            self._inflight = asyncio.create_task(self._sync_task())
        task = self._inflight
        if task is None:  # pragma: no cover - set just above
            return self.freshness()
        try:
            await asyncio.wait_for(asyncio.shield(task), self._cfg.read_wait_s)
        except TimeoutError:
            return Freshness(True, "sync_slow", self.last_error_class)
        return self.freshness()

    async def _sync_task(self) -> None:
        try:
            async with self._lock:
                await self._sync_locked()
        except GitError:
            pass  # recorded by _sync_locked
        except RepoMismatch:
            logger.error("repository does not match the configured remote")
        except Exception:
            logger.exception("sync failed unexpectedly")

    async def _sync_locked(self, deadline: float | None = None) -> None:
        """One sync attempt; the caller holds ``_lock``. Records the outcome, raises on failure.

        ``deadline`` (loop time) caps the network calls of a write transaction.
        """
        self.last_attempt = self._clock()
        try:
            if not self._repo_ready:
                await self._bootstrap_locked()
            else:
                if self._needs_recover:
                    # a git killed at its timeout may have left a lock; every git call that takes
                    # one runs under ``_lock``, which the caller holds
                    self._remove_stale_locks(Path(self._cfg.repo_dir))
                    await self._recover(quiet=False)
                    self.head = await self.repo.rev_parse("HEAD")
                    self._needs_recover = False
                await self._fetch_and_advance(deadline)
        except GitError as exc:
            self._record_failure(exc.kind)
            if exc.kind in (KIND_TIMEOUT, KIND_OTHER):
                self._needs_recover = True  # repair (locks, half-done merge) before the next try
            raise
        except (OSError, RepoMismatch):
            self._record_failure("other")
            raise
        self._record_success()

    def _record_success(self) -> None:
        self._touch_marker()
        self.last_ok = self._clock()
        self.last_error_class = None
        self.backoff_s = 0.0
        self.backoff_until = 0.0

    def _record_failure(self, kind: str) -> None:
        self.last_error_class = kind
        self.backoff_s = (
            BACKOFF_FIRST_S if self.backoff_s == 0 else min(self.backoff_s * 2, BACKOFF_MAX_S)
        )
        self.backoff_until = self._clock() + self.backoff_s
        logger.warning("sync failed: class=%s backoff_s=%d", kind, self.backoff_s)

    # --- bootstrap and recovery ----------------------------------------------------

    async def bootstrap(self) -> None:
        """Clone or recover the clone. Raises ``RepoMismatch`` (fatal) or ``GitError``."""
        async with self._lock:
            await self._sync_locked()

    async def _git(
        self,
        *args: str,
        local: bool,
        ok: tuple[int, ...] = (0,),
        timeout_s: float | None = None,
        env_extra: dict[str, str] | None = None,
    ) -> bytes:
        done = await run_git(
            self._cfg,
            args,
            cwd=self._cfg.repo_dir,
            local=local,
            ok_codes=ok,
            timeout_s=timeout_s,
            env_extra=env_extra,
        )
        return done.stdout

    def _net_timeout(self, deadline: float | None) -> float | None:
        """Timeout of one network call: the usual one, but never past the write deadline."""
        if deadline is None:
            return None
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0.05:
            raise GitError("budget", "timeout")
        return min(self._cfg.network_git_timeout_s, remaining)

    async def _bootstrap_locked(self) -> None:
        repo = Path(self._cfg.repo_dir)
        await asyncio.to_thread(repo.mkdir, parents=True, exist_ok=True)
        cloned = False
        if not await asyncio.to_thread((repo / ".git").exists):
            await self._clone(repo)
            cloned = True
        else:
            url = _decode(await self._git("config", "--get", "remote.origin.url", local=True))
            if url.strip() != self._cfg.repo_url:
                raise RepoMismatch
            self._remove_stale_locks(repo)
        await self._recover(quiet=cloned)
        self._repo_ready = True
        self.head = await self.repo.rev_parse("HEAD")
        if not cloned:
            await self._fetch_and_advance()  # an existing clone may be behind

    async def _clone(self, repo: Path) -> None:
        tmp = repo / ".clone-tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        await run_git(
            self._cfg,
            (
                "clone",
                "--filter=blob:none",
                "--no-checkout",
                "--single-branch",
                "--branch",
                self._cfg.repo_branch,
                self._cfg.repo_url,
                ".clone-tmp",
            ),
            cwd=repo,
            local=False,
        )
        await run_git(
            self._cfg,
            ("sparse-checkout", "set", "--no-cone", *SPARSE_PATTERNS),
            cwd=tmp,
            local=False,
        )
        # The git directory moves into place in one rename: no half-made clone at the final path.
        os.rename(tmp / ".git", repo / ".git")
        shutil.rmtree(tmp, ignore_errors=True)
        logger.info("repository cloned")

    @staticmethod
    def _remove_stale_locks(repo: Path) -> None:
        """Lock files a crashed git left behind (this process is the only git user)."""
        git_dir = repo / ".git"
        for lock in [*git_dir.glob("*.lock"), *git_dir.glob("refs/**/*.lock")]:
            try:
                lock.unlink()
            except OSError:
                continue

    async def _recover(self, *, quiet: bool) -> None:
        """Enforce INV: remove untracked files, then reset to origin/<branch>."""
        remote_ref = f"origin/{self._cfg.repo_branch}"
        before = await self._head_or_none()
        status = await self._git(
            "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=normal", local=True
        )
        entries = [e for e in status.split(b"\0") if e]
        untracked = [_decode(e[3:]) for e in entries if e.startswith(b"?? ")]
        if untracked:
            await self._git(
                "clean", "-fd", "--", *[f":(literal){p}" for p in untracked], local=True
            )
        await self._git("reset", "--hard", remote_ref, local=False)
        after = await self.repo.rev_parse("HEAD")
        if not quiet and (entries or before != after):
            logger.warning(
                "repo_recovered: dirty_entries=%d untracked_removed=%d head_moved=%s",
                len(entries),
                len(untracked),
                before != after,
            )

    async def _head_or_none(self) -> str | None:
        try:
            return await self.repo.rev_parse("HEAD")
        except GitError:
            return None

    async def _fetch_and_advance(self, deadline: float | None = None) -> None:
        branch = self._cfg.repo_branch
        await self._git(
            "fetch",
            "--prune",
            "--no-tags",
            "origin",
            branch,
            local=False,
            timeout_s=self._net_timeout(deadline),
        )
        await self._advance()

    async def _advance(self) -> None:
        """Move HEAD to the fetched remote branch (fast-forward, or reset if it was rewritten)."""
        remote_ref = f"origin/{self._cfg.repo_branch}"
        if await self.repo.is_ancestor("HEAD", remote_ref):
            await self._git("merge", "--ff-only", "--no-stat", "--quiet", remote_ref, local=False)
        else:
            logger.warning("remote_rewritten: resetting to the remote history")
            await self._git("reset", "--hard", remote_ref, local=False)
        self.head = await self.repo.rev_parse("HEAD")

    async def maybe_gc(self) -> None:
        """``git gc`` if the last one is older than ``gc_interval_s`` (never raises).

        A partial clone gets one pack per fetch; git's own auto gc would run in the foreground
        of a fetch, so it is off (``gc.auto=0``) and this scheduled run replaces it, under the
        sync lock and with its own timeout. The time of the last run is the mtime of a marker
        file in ``.git``, so a restart does not reset it. A failed run waits for the next
        interval.
        """
        if not self._repo_ready:
            return
        marker = Path(self._cfg.repo_dir) / ".git" / GC_MARKER
        try:
            last = (await asyncio.to_thread(marker.stat)).st_mtime
        except FileNotFoundError:
            last = 0.0
        except OSError:
            return
        if time.time() - last < self._cfg.gc_interval_s:
            return
        async with self._lock:
            if self._writes:
                return  # a write is waiting behind this round: it goes first, gc is next time
            # A task of its own, so that a write which waits for the lock can cancel it.
            self._gc_preempted = False
            gc_task = asyncio.create_task(
                run_git(
                    self._cfg,
                    ("gc", "--quiet"),
                    cwd=self._cfg.repo_dir,
                    local=True,
                    timeout_s=GC_TIMEOUT_S,
                )
            )
            self._gc_task = gc_task
            try:
                await gc_task
                self.gc_runs += 1
            except asyncio.CancelledError:
                if not self._gc_preempted:
                    raise
                logger.info("git gc stopped for a write; it runs again in a later round")
                return  # no marker: the next scheduled round tries again
            except GitError as exc:
                logger.warning("git gc failed: class=%s", exc.kind)
            except OSError:
                logger.warning("git gc failed: class=other")
            finally:
                self._gc_task = None
            with contextlib.suppress(OSError):
                await asyncio.to_thread(marker.touch)
                await asyncio.to_thread(os.utime, marker)

    def _preempt_gc(self) -> None:
        task = self._gc_task
        if task is not None and not task.done():
            self._gc_preempted = True
            task.cancel()

    async def shutdown(self) -> None:
        """Cancel a running sync and writes; their git process groups get SIGTERM."""
        for write in list(self._writes):
            write.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await write
        task = self._inflight
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task

    # --- reads -----------------------------------------------------------------------

    async def tree_map(self, commit: str) -> dict[str, TreeEntry]:
        """``.md`` entries of ``commit`` keyed by NFC path (cached for the latest commit)."""
        cached = self._tree_cache
        if cached is not None and cached[0] == commit:
            return cached[1]
        entries = await self.repo.tree(commit)
        mapping = {unicodedata.normalize("NFC", e.path): e for e in entries}
        self._tree_cache = (commit, mapping)
        return mapping

    # --- writes (ADR 0004) ---------------------------------------------------------------

    async def write_transaction(self, tool: str, path: str, op: WriteOp) -> WriteDone:
        """Apply ``op`` to the note ``path`` and put the result on the remote as one commit.

        ``path`` is a validated NFC note path inside the writable folders. Raises tool errors
        only. It runs as a task of its own, so a client that goes away cannot stop it between
        the commit and the cleanup. The steps are described in ADR 0004.
        """
        self._preempt_gc()  # a scheduled gc must not make the write wait
        task = asyncio.create_task(self._write_task(tool, path, op))
        self._writes.add(task)

        def _done(finished: asyncio.Task[WriteDone]) -> None:
            self._writes.discard(finished)
            if not finished.cancelled():
                finished.exception()  # retrieved: the caller sees it, or nobody is waiting

        task.add_done_callback(_done)
        return await asyncio.shield(task)

    async def _write_task(self, tool: str, path: str, op: WriteOp) -> WriteDone:
        try:
            await asyncio.wait_for(
                self._lock.acquire(), self._cfg.network_git_timeout_s * WRITE_LOCK_WAIT_FACTOR
            )
        except TimeoutError:
            raise errors.tool_error(
                errors.GIT_UNAVAILABLE,
                "the repository is busy with another operation; nothing was written, retry soon",
            ) from None
        try:
            return await self._write_locked(tool, path, op)
        finally:
            self._lock.release()

    async def _write_locked(self, tool: str, path: str, op: WriteOp) -> WriteDone:
        deadline = asyncio.get_running_loop().time() + (
            self._cfg.network_git_timeout_s * WRITE_BUDGET_FACTOR
        )
        if not self._repo_ready:
            raise errors.tool_error(errors.GIT_UNAVAILABLE, "the vault repository is not ready")
        try:
            await self._sync_locked(deadline)
        except (GitError, OSError):
            raise errors.tool_error(
                errors.GIT_UNAVAILABLE,
                "the vault could not be refreshed from the remote; nothing was written",
            ) from None
        for _attempt in (1, 2):
            old, rel = await self._read_target(path)
            new = op(old)
            if len(new) > MAX_WRITE_BYTES:
                raise errors.tool_error(errors.TOO_LARGE, "the note would be larger than 256 KB")
            if new == old:
                raise errors.tool_error(errors.NO_CHANGE, "the note already has this content")
            check_no_new_active_content(old, new)
            commit = await self._commit_locally(tool, rel, new)
            try:
                await self._git(
                    "push",
                    "--no-verify",
                    "origin",
                    f"HEAD:refs/heads/{self._cfg.repo_branch}",
                    local=False,
                    timeout_s=self._net_timeout(deadline),
                )
            except GitError:
                pass  # not classified (F3): what happened is decided by looking at the remote
            else:
                self.head = commit
                return WriteDone(commit, old is None, len(new), new)
            if await self._reconcile_after_failed_push(commit, deadline):
                return WriteDone(commit, old is None, len(new), new)
        raise errors.tool_error(
            errors.CONFLICT,
            "the remote changed twice while writing; nothing was written, read the note again",
        )

    async def _read_target(self, path: str) -> tuple[bytes | None, str]:
        """Current bytes of the note (None if new) and its path as stored in git."""
        if self.head is None:
            raise errors.tool_error(errors.GIT_UNAVAILABLE, "the vault repository is not ready")
        try:
            # Every folder on the way must be a regular folder in git, and no entry of its parent
            # may be a twin of it (case, Unicode normalization: a desktop checkout can be case
            # insensitive and treats NFC and NFD as one name). One listing per parent.
            segments = path.split("/")
            for i, segment in enumerate(segments):
                entries = await self.repo.folder_entries(self.head, "/".join(segments[:i]))
                wanted = _fold(segment)
                exact = False
                for mode, name in entries:
                    if _fold(name) != wanted:
                        continue
                    last = i == len(segments) - 1
                    if last and mode not in ("040000", "160000"):
                        continue  # a note: the checks below (symlink, case twin) handle it
                    if mode != "040000":
                        raise errors.tool_error(
                            errors.FORBIDDEN_PATH, "a symlink or file is on the path"
                        )
                    if name != segment:
                        raise errors.tool_error(
                            errors.FORBIDDEN_PATH, "a folder with a twin spelling exists"
                        )
                    exact = True
                if not exact:
                    break  # a new folder: nothing below it exists either
            tree = await self.tree_map(self.head)
            entry = tree.get(path)
            if entry is not None:
                if entry.mode == "120000":
                    raise errors.tool_error(errors.FORBIDDEN_PATH, "a symlink is on the path")
                old: bytes | None = await self.repo.blob(entry.sha)
                rel = entry.path
            else:
                self._check_new_name(path, tree)
                old, rel = None, path
        except GitError:
            raise errors.tool_error(errors.INTERNAL, "cannot read the repository tree") from None
        await asyncio.to_thread(self._check_worktree_folders, path.split("/"))
        await asyncio.to_thread(self._check_worktree_path, rel)
        return old, rel

    def _check_worktree_folders(self, segments: list[str]) -> None:
        """The same twin and non-folder check on the work tree (one listing per parent)."""
        current = os.path.realpath(self._cfg.repo_dir)
        for segment in segments[:-1]:
            wanted = _fold(segment)
            found = False
            try:
                names = os.listdir(current)
            except OSError:
                return  # the folder does not exist yet
            for name in names:
                if _fold(name) != wanted:
                    continue
                full = os.path.join(current, name)
                if name != segment or os.path.islink(full) or not os.path.isdir(full):
                    raise errors.tool_error(
                        errors.FORBIDDEN_PATH, "a symlink, file or twin folder is on the path"
                    )
                found = True
            if not found:
                return
            current = os.path.join(current, segment)

    @staticmethod
    def _check_new_name(path: str, tree: dict[str, TreeEntry]) -> None:
        """A new note must not differ from an existing file or folder only in letter case."""
        files = {p.casefold() for p in tree}
        dirs: dict[str, str] = {}
        for existing in tree:
            parts = existing.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                folder = "/".join(parts[:i])
                dirs[folder.casefold()] = folder
        if path.casefold() in files:
            raise errors.tool_error(
                errors.INVALID_PATH, "a note whose name differs only in letter case exists"
            )
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            folder = "/".join(parts[:i])
            known = dirs.get(folder.casefold())
            if known is not None and known != folder:
                raise errors.tool_error(
                    errors.INVALID_PATH, "a folder whose name differs only in letter case exists"
                )

    def _check_worktree_path(self, rel: str) -> None:
        """No symlink on the way to the target, and the real path stays inside the clone."""
        root = os.path.realpath(self._cfg.repo_dir)
        current = root
        for segment in rel.split("/"):
            current = os.path.join(current, segment)
            if os.path.islink(current):
                raise errors.tool_error(errors.FORBIDDEN_PATH, "a symlink is on the path")
        real = os.path.realpath(current)
        if real != current or not real.startswith(root + os.sep):
            raise errors.tool_error(errors.FORBIDDEN_PATH, "the path leaves the repository")

    def _place_file(self, rel: str, data: bytes) -> None:
        """Temp file in .git (same file system), fsync, then one atomic rename into the tree."""
        repo = Path(self._cfg.repo_dir)
        tmp_dir = repo / ".git" / "brain-tmp"
        tmp_dir.mkdir(exist_ok=True)
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = tmp_dir / f"write-{os.getpid()}-{time.monotonic_ns()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    async def _commit_locally(self, tool: str, rel: str, data: bytes) -> str:
        """Write, stage and commit exactly one path; prove it is the only change to push."""
        remote_ref = f"origin/{self._cfg.repo_branch}"
        identity = {
            "GIT_AUTHOR_NAME": self._cfg.author_name,
            "GIT_AUTHOR_EMAIL": self._cfg.author_email,
            "GIT_COMMITTER_NAME": COMMITTER_NAME,
            "GIT_COMMITTER_EMAIL": COMMITTER_EMAIL,
        }
        spec = f":(literal){rel}"
        try:
            await asyncio.to_thread(self._place_file, rel, data)
            await self._git("add", "--", spec, local=True)
            await self._git(
                "commit",
                "--no-verify",
                "--quiet",
                "-m",
                f"mcp: {tool} {rel}",
                "--",
                spec,
                local=True,
                env_extra=identity,
            )
            ahead = await self._git("rev-list", "--count", f"{remote_ref}..HEAD", local=True)
            changed = await self._git(
                "diff", "--name-only", "--no-renames", "-z", remote_ref, "HEAD", local=True
            )
            paths = [_decode(p) for p in changed.split(b"\0") if p]
            if ahead.strip() != b"1" or paths != [rel]:
                raise errors.tool_error(errors.INTERNAL, "the commit does not match the request")
            return await self.repo.rev_parse("HEAD")
        except BaseException as exc:
            await asyncio.shield(self._restore())
            if isinstance(exc, GitError | OSError):
                raise errors.tool_error(errors.INTERNAL, "could not commit the change") from None
            raise

    async def _restore(self) -> None:
        """Back to INV after a failure before the push: drop the commit and the staged file.

        A leftover untracked file (a failure before ``add``) is removed by the recovery of the
        next sync (``_needs_recover``) or at startup.
        """
        self._needs_recover = True  # the next sync checks the clone (and removes leftover files)
        with contextlib.suppress(GitError, OSError):
            await self._git("reset", "--hard", f"origin/{self._cfg.repo_branch}", local=False)

    async def _reconcile_after_failed_push(self, commit: str, deadline: float) -> bool:
        """The push failed (reason unknown): look at the remote. True if our commit is on it.

        "On it" means our commit is an ancestor of ``origin/<branch>`` after a fresh fetch (by
        identity, not by content: a later change of the same note in another clone does not hide it).

        Returns False when the remote moved without our result (HEAD is on the new base, the
        caller applies the operation again); raises ``GIT_UNAVAILABLE`` with an unknown outcome
        when the remote did not move or cannot be asked. Ends in INV in every case.
        """
        remote_ref = f"origin/{self._cfg.repo_branch}"
        unknown = errors.tool_error(
            errors.GIT_UNAVAILABLE,
            "the push failed and the outcome is unknown; use read_note before you retry",
        )
        try:
            before = await self.repo.rev_parse(remote_ref)
            await self._git("reset", "--hard", remote_ref, local=False)
        except (GitError, OSError):
            self._needs_recover = True
            raise unknown from None
        try:
            await self._git(
                "fetch",
                "--no-tags",
                "origin",
                self._cfg.repo_branch,
                local=False,
                timeout_s=self._net_timeout(deadline),
            )
            if await self.repo.rev_parse(remote_ref) == before:
                raise unknown
            landed = await self.repo.is_ancestor(commit, remote_ref)
            await self._advance()
        except (GitError, OSError):
            self._needs_recover = True
            raise unknown from None
        return landed
