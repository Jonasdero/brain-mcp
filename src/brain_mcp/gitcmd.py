"""Run git as a child process with a timeout, its own process group and a clean environment.

Rules:

* every call has a timeout; on timeout (or cancellation) the whole process group gets
  SIGTERM, then SIGKILL, so a hanging remote can never keep the repository lock;
* ``local`` commands run with ``GIT_NO_LAZY_FETCH=1``: in a partial clone a command that
  needs a missing object fails at once instead of contacting the remote;
* ``diff.renames=false`` globally (rename detection reads blobs, which a blobless clone does
  not have), and callers pass ``--no-renames`` to ``log`` and ``diff`` as well;
* stderr is never logged and never leaves this module: it can contain URLs and paths. A
  failure is reported as an operation name, an exit code and a class
  (``network | auth | conflict | timeout | other``).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .config import VaultConfig

logger = logging.getLogger("brain_mcp.git")

KIND_NETWORK = "network"
KIND_AUTH = "auth"
KIND_CONFLICT = "conflict"
KIND_TIMEOUT = "timeout"
KIND_OTHER = "other"

_GLOBAL_ARGS = (
    "-c",
    "diff.renames=false",
    "-c",
    "core.quotepath=false",
    "-c",
    "gc.autoDetach=false",
    "-c",
    "maintenance.autoDetach=false",
    # No automatic gc or maintenance inside a fetch (it would run in the foreground, inside the
    # 30 s budget of the fetch). ``GitSync.maybe_gc`` runs gc on a schedule with its own timeout.
    "-c",
    "gc.auto=0",
    "-c",
    "maintenance.auto=false",
)
_AUTH_MARKERS = (
    b"permission denied",
    b"authentication failed",
    b"host key verification failed",
    b"could not read username",
    b"publickey",
)
_NETWORK_MARKERS = (
    b"could not read from remote",
    b"does not appear to be a git repository",
    b"unable to access",
    b"could not resolve",
    b"connection",
    b"network is unreachable",
    b"timed out",
    b"unable to connect",
    b"remote end hung up",
    b"early eof",
    b"repository not found",
    b"no such file or directory",
    b"fatal: unable to read",
)
_CONFLICT_MARKERS = (b"non-fast-forward", b"rejected", b"conflict", b"cannot lock ref")


class GitError(Exception):
    """A git call failed. Carries the operation, the exit code and the failure class only."""

    def __init__(self, op: str, kind: str, returncode: int | None = None) -> None:
        super().__init__(f"git {op} failed: {kind}")
        self.op = op
        self.kind = kind
        self.returncode = returncode


@dataclass(frozen=True)
class GitResult:
    returncode: int
    stdout: bytes


def classify(stderr: bytes) -> str:
    low = stderr.lower()
    if any(marker in low for marker in _AUTH_MARKERS):
        return KIND_AUTH
    if any(marker in low for marker in _CONFLICT_MARKERS):
        return KIND_CONFLICT
    if any(marker in low for marker in _NETWORK_MARKERS):
        return KIND_NETWORK
    return KIND_OTHER


def git_env(config: VaultConfig, *, local: bool) -> dict[str, str]:
    """Environment of a git child: no user or system config, no prompts, fixed locale."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",  # noqa: S108  (git needs a writable HOME only for its own scratch files)
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if local:
        env["GIT_NO_LAZY_FETCH"] = "1"
    if not config.repo_url.startswith("file://"):
        # Paths only, no secret: the deploy key stays in the (read-only) secrets volume.
        env["GIT_SSH_COMMAND"] = (
            f"ssh -F /dev/null -i {config.ssh_key_path} -o IdentitiesOnly=yes -o BatchMode=yes"
            f" -o StrictHostKeyChecking=yes -o UserKnownHostsFile={config.known_hosts_path}"
            " -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10"
            " -o ServerAliveInterval=10 -o ServerAliveCountMax=3"
        )
    return env


async def _stop(proc: asyncio.subprocess.Process) -> None:
    """Terminate the whole process group of ``proc`` and reap it."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        await asyncio.wait_for(proc.wait(), 2)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()


async def run_git(
    config: VaultConfig,
    args: Sequence[str],
    *,
    cwd: str | Path,
    local: bool,
    input_bytes: bytes | None = None,
    ok_codes: Sequence[int] = (0,),
    env_extra: dict[str, str] | None = None,
    timeout_s: float | None = None,
) -> GitResult:
    """Run ``git <args>``; ``local`` selects the 15 s no-lazy-fetch class, else the 30 s one.

    ``timeout_s`` replaces the class timeout (the scheduled gc has its own budget).
    """
    op = args[0]
    timeout = timeout_s or (config.local_git_timeout_s if local else config.network_git_timeout_s)
    env = git_env(config, local=local)
    if env_extra:
        env.update(env_extra)
    proc = await asyncio.create_subprocess_exec(
        "git",
        *_GLOBAL_ARGS,
        *args,
        cwd=str(cwd),
        env=env,
        stdin=asyncio.subprocess.PIPE if input_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(input_bytes), timeout)
    except TimeoutError:
        await _stop(proc)
        logger.warning("git %s timed out after %.0f s", op, timeout)
        raise GitError(op, KIND_TIMEOUT) from None
    except BaseException:
        await _stop(proc)
        raise
    if proc.returncode not in ok_codes:
        raise GitError(op, classify(stderr), proc.returncode)
    return GitResult(proc.returncode or 0, stdout)
