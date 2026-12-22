"""Process-wide settings outside the HTTP gateway: the test switches.

Test switches exist only so the integration tests can drive the real server
(secrets directory in a temp dir, a short secrets poll interval). Every
``BRAIN_MCP_TEST_*`` variable is refused unless ``BRAIN_MCP_TEST_ALLOW=1`` is
set, and the container smoke test checks that the production image refuses
them. Error messages name the variable and never its value.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

TEST_PREFIX = "BRAIN_MCP_TEST_"
TEST_ALLOW = "BRAIN_MCP_TEST_ALLOW"
TEST_SECRETS_DIR = "BRAIN_MCP_TEST_SECRETS_DIR"
TEST_POLL_S = "BRAIN_MCP_TEST_SECRET_POLL_S"
TEST_GIT_TIMEOUT_S = "BRAIN_MCP_TEST_GIT_TIMEOUT_S"
TEST_EMBED_RETRY_S = "BRAIN_MCP_TEST_EMBED_RETRY_S"
TEST_INDEX_DELAY_S = "BRAIN_MCP_TEST_INDEX_DELAY_S"
TEST_QUERY_TIMEOUT_S = "BRAIN_MCP_TEST_QUERY_TIMEOUT_S"
TEST_GC_INTERVAL_S = "BRAIN_MCP_TEST_GC_INTERVAL_S"
TEST_SNAPSHOT_GAP_S = "BRAIN_MCP_TEST_SNAPSHOT_GAP_S"
_KNOWN_SWITCHES = frozenset(
    {
        TEST_ALLOW,
        TEST_SECRETS_DIR,
        TEST_POLL_S,
        TEST_GIT_TIMEOUT_S,
        TEST_EMBED_RETRY_S,
        TEST_INDEX_DELAY_S,
        TEST_QUERY_TIMEOUT_S,
        TEST_GC_INTERVAL_S,
        TEST_SNAPSHOT_GAP_S,
    }
)

DEFAULT_SECRETS_DIR = "/secrets"
DEFAULT_SECRET_POLL_S = 10.0
DEFAULT_GC_INTERVAL_S = 86400.0
REINDEX_MIN_INTERVAL_S = 600.0


@dataclass(frozen=True)
class DevSwitches:
    """Values of the test switches, or the production defaults when none is set."""

    secrets_dir: str = DEFAULT_SECRETS_DIR
    secret_poll_s: float = DEFAULT_SECRET_POLL_S
    #: Replaces both git timeouts (local 15 s, network 30 s) when set; None = production values.
    git_timeout_s: float | None = None
    #: ``file://`` remotes are accepted only with the test flag.
    allow_file_remote: bool = False
    #: Base of the embedder retry backoff (production 1 s: waits of 1, 4 and 16 s).
    embed_retry_base_s: float = 1.0
    #: Pause per indexed note (tests make the first index build slow enough to observe).
    index_delay_s: float = 0.0
    #: Replaces the 10 s timeout of a query embedding when set.
    query_timeout_s: float = 10.0
    #: Replaces the one-day interval of the scheduled git gc when set.
    gc_interval_s: float = DEFAULT_GC_INTERVAL_S
    #: Pause inside the status snapshot between the commit marks and the counts (tests).
    snapshot_gap_s: float = 0.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> DevSwitches:
        env = os.environ if env is None else env
        present = sorted(name for name in env if name.startswith(TEST_PREFIX) and env[name])
        if not present:
            return cls()
        if env.get(TEST_ALLOW) != "1":
            raise ValueError(
                f"test switches are refused without {TEST_ALLOW}=1: {', '.join(present)}"
            )
        unknown = [name for name in present if name not in _KNOWN_SWITCHES]
        if unknown:
            raise ValueError(f"unknown test switch: {', '.join(unknown)}")
        poll = _positive_float(env, TEST_POLL_S, DEFAULT_SECRET_POLL_S)
        git_timeout = _positive_float(env, TEST_GIT_TIMEOUT_S, 0.0) or None
        return cls(
            secrets_dir=env.get(TEST_SECRETS_DIR) or DEFAULT_SECRETS_DIR,
            secret_poll_s=poll,
            git_timeout_s=git_timeout,
            allow_file_remote=True,
            embed_retry_base_s=_positive_float(env, TEST_EMBED_RETRY_S, 1.0),
            index_delay_s=_positive_float(env, TEST_INDEX_DELAY_S, 0.0),
            query_timeout_s=_positive_float(env, TEST_QUERY_TIMEOUT_S, 10.0),
            gc_interval_s=_positive_float(env, TEST_GC_INTERVAL_S, DEFAULT_GC_INTERVAL_S),
            snapshot_gap_s=_positive_float(env, TEST_SNAPSHOT_GAP_S, 0.0),
        )


_MAX_GLOBSTARS = 4


def _expand_excludes(globs: tuple[str, ...]) -> tuple[str, ...]:
    """``EXCLUDE_GLOBS`` as ``paths._excluded`` matches them (fnmatch on the NFC path).

    NFC like the paths, without a leading ``./``. Each pattern ``X`` also hides what is below a
    match (``X/**``); ``X/`` hides only that (so ``*/`` hides every folder, not every note).
    A ``**`` part also stands for no folder (``A/**/B`` also as ``A/B``, ``**/X`` also as ``X``),
    in every combination, so a pattern has at most ``_MAX_GLOBSTARS`` of them. A pattern with
    ``[`` also matches with ``[`` as a plain character (``Notes [old]``). More is hidden, never
    less. An empty, ``.`` or ``..`` part would match no path, so it stops the start.
    """
    out: list[str] = []
    for raw in globs:
        glob = unicodedata.normalize("NFC", raw)
        while glob.startswith("./"):
            glob = glob[2:]
        folder = glob.endswith("/")
        parts = glob.rstrip("/").split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError(
                "EXCLUDE_GLOBS: patterns must be relative paths without empty, . or .. parts"
            )
        # a last ``**`` stays: dropping it would turn ``Notes*/**`` into ``Notes*`` (hides notes)
        stars = [i for i, part in enumerate(parts[:-1]) if part == "**"]
        if parts.count("**") > _MAX_GLOBSTARS:
            raise ValueError(f"EXCLUDE_GLOBS: at most {_MAX_GLOBSTARS} ** parts in a pattern")
        for mask in range(1 << len(stars)):
            gone = {stars[k] for k in range(len(stars)) if mask >> k & 1}
            kept = "/".join(part for i, part in enumerate(parts) if i not in gone)
            for variant in (kept, kept.replace("[", "[[]")) if "[" in kept else (kept,):
                below = variant if variant.endswith("/**") else variant + "/**"
                out += [below] if folder or below == variant else [variant, below]
    return tuple(dict.fromkeys(v for v in out if v and v != "/**"))


def _positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name, "")
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name}: must be a positive number") from None
    if not value > 0 or value == float("inf"):
        raise ValueError(f"{name}: must be a positive number")
    return value


def _positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "")
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name}: must be a positive integer") from None
    if value <= 0:
        raise ValueError(f"{name}: must be a positive integer")
    return value


#: Production remotes: a git server over SSH as user ``git`` (GitHub, Forgejo, Gitea, GitLab ...),
#: scp form ``git@host:path.git`` or ``ssh://git@host[:port]/path.git``. The host must be pinned in the
#: known_hosts file (KNOWN_HOSTS_PATH); the image ships GitHub's keys only.
_HOST = r"(?P<host>[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*)"
_SEG = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,99}"
_PATH = rf"(?P<path>{_SEG}(?:/{_SEG}){{0,4}}\.git)"
_SCP_RE = re.compile(rf"git@{_HOST}:{_PATH}")
_SSH_RE = re.compile(rf"ssh://git@{_HOST}(?::(?P<port>[0-9]{{1,5}}))?/{_PATH}")


def parse_ssh_remote(url: str) -> tuple[str, int] | None:
    """(host, port) of an allowed SSH remote, or None. No ``..`` path segment, no option-like host."""
    match = _SCP_RE.fullmatch(url) or _SSH_RE.fullmatch(url)
    if match is None or ".." in match.group("path"):
        return None
    port = int(match.groupdict().get("port") or 22)
    if not 1 <= port <= 65535:
        return None
    return match.group("host").lower(), port


def known_hosts_name(host: str, port: int) -> str:
    """The name ssh looks up in known_hosts: ``host`` for port 22, ``[host]:port`` otherwise."""
    return host if port == 22 else f"[{host}]:{port}"


def _host_is_pinned(path: str, name: str) -> bool:
    """True when ssh's own lookup (``ssh-keygen -F``) finds a key for ``name`` in ``path`` that is
    not revoked and not a CA marker. ssh does the matching (wildcards, hashed names, negation)."""
    keygen = shutil.which("ssh-keygen")
    if keygen is None:
        return False
    try:
        # name passed parse_ssh_remote (no option-like text); path is the configured file.
        done = subprocess.run(  # noqa: S603
            [keygen, "-F", name, "-f", path],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    lines = [line for line in done.stdout.splitlines() if line and not line.startswith("#")]
    return done.returncode == 0 and any(not line.startswith("@") for line in lines)


DEFAULT_EXCLUDE_GLOBS = ".obsidian/**,.trash/**,.git/**,.claude/**,.serena/**,.github/**"
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$")
#: File in DATA_DIR whose mtime is the last successful sync (read by the container healthcheck).
SYNC_MARKER = "sync-ok"
DEFAULT_REPO_DIR = "/repo"
DEFAULT_KNOWN_HOSTS = "/app/github_known_hosts"
LOCAL_GIT_TIMEOUT_S = 15.0
NETWORK_GIT_TIMEOUT_S = 30.0


#: Folders the write tools may use: the whole vault by default. The empty prefix
#: matches every path; hidden paths, non-markdown files, traversal, symlinks and agent instruction
#: files stay refused by ``paths.check_write_path``. ``WRITE_ALLOWED_PREFIXES=*`` means the same.
DEFAULT_WRITE_PREFIXES = ("",)
#: Same as the read limit of ``read_note``: every note a write produces can be read and edited.
MAX_WRITE_BYTES = 256 * 1024
#: Write volume limits per window (RATE_LIMITED above them).
WRITE_WINDOW_S = 600.0
WRITE_MAX_COUNT = 30
WRITE_MAX_BYTES_PER_WINDOW = 2 * 1024 * 1024
DEFAULT_AUTHOR_NAME = "Brain MCP Bot"
DEFAULT_AUTHOR_EMAIL = "brain-mcp-bot@users.noreply.github.com"
#: Optional vault rules appended to the server instructions; the image looks here unless
#: ``VAULT_RULES_FILE`` names another file.
DEFAULT_VAULT_RULES_FILE = "/app/config/vault-rules.md"
MAX_VAULT_RULES_BYTES = 16 * 1024
_IDENT_RE = re.compile(r"^[^<>\n\r\x00]{1,100}$")

DEFAULT_EMBED_URL = "http://embedder:11434"
_EMBED_HOSTS = frozenset({"embedder"})
_TEST_EMBED_HOSTS = frozenset({"127.0.0.1", "localhost"})


def _embed_url(raw: str, allow_loopback: bool) -> str:
    """The embedder is the compose service ``embedder`` (plain http, no credentials, no path)."""
    parsed = urlparse(raw)
    hosts = _EMBED_HOSTS | (_TEST_EMBED_HOSTS if allow_loopback else frozenset())
    ok = (
        parsed.scheme == "http"
        and parsed.hostname in hosts
        and not parsed.username
        and parsed.path in ("", "/")
        and not parsed.query
    )
    if not ok:
        raise ValueError("EMBED_URL: not an allowed embedder URL")
    return f"http://{parsed.hostname}:{parsed.port or 11434}"


def _write_switch(env: Mapping[str, str]) -> bool:
    """``WRITE_TOOLS_ENABLED``: empty or 0 = off, 1 = on, anything else aborts (fail closed)."""
    raw = env.get("WRITE_TOOLS_ENABLED", "")
    if raw in ("", "0"):
        return False
    if raw == "1":
        return True
    raise ValueError("WRITE_TOOLS_ENABLED: must be 0 or 1")


def _write_prefixes(env: Mapping[str, str]) -> tuple[str, ...]:
    raw = env.get("WRITE_ALLOWED_PREFIXES")
    if not raw or raw.strip() == "*":
        return DEFAULT_WRITE_PREFIXES
    prefixes = tuple(unicodedata.normalize("NFC", p.strip()) for p in raw.split(",") if p.strip())
    if not prefixes:
        raise ValueError("WRITE_ALLOWED_PREFIXES: no folder given")
    for prefix in prefixes:
        segments = prefix.split("/")
        bad = (
            not prefix.endswith("/")
            or prefix.startswith("/")
            or "\\" in prefix
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in prefix)
            or any(seg in (".", "..") or seg.startswith(".") for seg in segments[:-1])
            or "" in segments[:-1]
            or len(prefix) > 200
        )
        if bad:
            raise ValueError(
                "WRITE_ALLOWED_PREFIXES: each entry must be a relative folder ending in /"
            )
    return prefixes


def _identity(env: Mapping[str, str], name: str, default: str) -> str:
    value = env.get(name) or default
    if not _IDENT_RE.match(value):
        raise ValueError(f"{name}: not a valid git identity")
    return value


def _vault_rules(env: Mapping[str, str], forbidden_dirs: tuple[str, ...] = ()) -> str:
    """Text of the vault rules file; a missing default file means no rules, a named one must exist."""
    named = env.get("VAULT_RULES_FILE", "")
    if named == "none":
        return ""
    path = named or DEFAULT_VAULT_RULES_FILE
    resolved = os.path.realpath(path)
    for forbidden in forbidden_dirs:
        root = os.path.realpath(forbidden)
        if resolved == root or resolved.startswith(root + os.sep):
            raise ValueError("VAULT_RULES_FILE: path inside forbidden directory")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if named:
            raise ValueError("VAULT_RULES_FILE: file not found") from None
        return ""
    except OSError:
        raise ValueError("VAULT_RULES_FILE: file not readable") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("VAULT_RULES_FILE: must be a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_VAULT_RULES_BYTES + 1)
    except OSError:
        raise ValueError("VAULT_RULES_FILE: file not readable") from None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_VAULT_RULES_BYTES:
        raise ValueError("VAULT_RULES_FILE: file larger than 16 KB")
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ValueError("VAULT_RULES_FILE: not UTF-8") from None


@dataclass(frozen=True)
class VaultConfig:
    """Settings of the vault clone, the index and the sync timing (no secrets)."""

    repo_url: str
    repo_branch: str
    repo_dir: str
    data_dir: str
    exclude_globs: tuple[str, ...]
    pull_debounce_s: float
    sync_interval_s: float
    read_wait_s: float
    local_git_timeout_s: float
    network_git_timeout_s: float
    ssh_key_path: str
    known_hosts_path: str
    embed_model: str
    embed_dim: int
    embed_url: str = DEFAULT_EMBED_URL
    embed_retry_base_s: float = 1.0
    index_delay_s: float = 0.0
    embed_query_timeout_s: float = 10.0
    #: Changes of more than this many files make a read-triggered index run a background job.
    inline_index_max_files: int = 50
    #: Run ``git gc`` at most this often (the clone gets one pack per fetch).
    gc_interval_s: float = DEFAULT_GC_INTERVAL_S
    #: Test switch: pause inside the status snapshot (0 in production).
    snapshot_gap_s: float = 0.0
    #: The ``reindex`` tool is allowed once per this many seconds.
    reindex_min_interval_s: float = REINDEX_MIN_INTERVAL_S
    #: Write tools (ADR 0004): registered only when this is true.
    write_tools_enabled: bool = False
    write_allowed_prefixes: tuple[str, ...] = DEFAULT_WRITE_PREFIXES
    #: Notes that only ``append_note`` may change (``APPEND_ONLY_NOTES``; ``paths.check_write_path``).
    append_only_notes: tuple[str, ...] = ()
    author_name: str = DEFAULT_AUTHOR_NAME
    author_email: str = DEFAULT_AUTHOR_EMAIL
    vault_rules: str = ""

    @property
    def index_path(self) -> str:
        return os.path.join(self.data_dir, "index.db")

    @property
    def stats_path(self) -> str:
        return os.path.join(self.data_dir, "stats.db")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> VaultConfig:
        env = os.environ if env is None else env
        switches = DevSwitches.from_env(env)
        url = env.get("REPO_URL", "")
        if not url:
            raise ValueError("Missing required env var: REPO_URL")
        is_file = url.startswith("file://")
        remote = None if is_file else parse_ssh_remote(url)
        if not (remote or (is_file and switches.allow_file_remote)):
            raise ValueError("REPO_URL: not an allowed repository URL")
        branch = env.get("REPO_BRANCH") or "main"
        if not _BRANCH_RE.match(branch) or ".." in branch:
            raise ValueError("REPO_BRANCH: not a valid branch name")
        globs = tuple(
            g.strip() for g in (env.get("EXCLUDE_GLOBS") or DEFAULT_EXCLUDE_GLOBS).split(",")
        )
        globs = tuple(g for g in globs if g)
        if any(g.startswith("/") or "\x00" in g for g in globs):
            raise ValueError("EXCLUDE_GLOBS: patterns must be relative paths")
        globs = _expand_excludes(globs)
        notes = tuple(n.strip() for n in env.get("APPEND_ONLY_NOTES", "").split(","))
        notes = tuple(n for n in notes if n)
        if any(n.startswith("/") or "\x00" in n for n in notes):
            raise ValueError("APPEND_ONLY_NOTES: entries must be relative paths or file names")
        local_t = switches.git_timeout_s or LOCAL_GIT_TIMEOUT_S
        net_t = switches.git_timeout_s or NETWORK_GIT_TIMEOUT_S
        repo_dir = env.get("REPO_DIR") or DEFAULT_REPO_DIR
        data_dir = env.get("DATA_DIR") or "/data"
        config = cls(
            repo_url=url,
            repo_branch=branch,
            repo_dir=repo_dir,
            data_dir=data_dir,
            exclude_globs=globs,
            pull_debounce_s=_positive_float(env, "PULL_DEBOUNCE_SEC", 30.0),
            sync_interval_s=_positive_float(env, "SYNC_INTERVAL_SEC", 600.0),
            read_wait_s=_positive_float(env, "READ_WAIT_S", 8.0),
            local_git_timeout_s=local_t,
            network_git_timeout_s=net_t,
            ssh_key_path=os.path.join(switches.secrets_dir, "deploy_key"),
            known_hosts_path=env.get("KNOWN_HOSTS_PATH") or DEFAULT_KNOWN_HOSTS,
            embed_model=env.get("EMBED_MODEL") or "bge-m3",
            embed_dim=_positive_int(env, "EMBED_DIM", 1024),
            embed_url=_embed_url(
                env.get("EMBED_URL") or DEFAULT_EMBED_URL, switches.allow_file_remote
            ),
            embed_retry_base_s=switches.embed_retry_base_s,
            index_delay_s=switches.index_delay_s,
            embed_query_timeout_s=switches.query_timeout_s,
            gc_interval_s=switches.gc_interval_s,
            snapshot_gap_s=switches.snapshot_gap_s,
            write_tools_enabled=_write_switch(env),
            write_allowed_prefixes=_write_prefixes(env),
            append_only_notes=notes,
            author_name=_identity(env, "GIT_AUTHOR_NAME", DEFAULT_AUTHOR_NAME),
            author_email=_identity(env, "GIT_AUTHOR_EMAIL", DEFAULT_AUTHOR_EMAIL),
            vault_rules=_vault_rules(
                env, forbidden_dirs=(switches.secrets_dir, data_dir, repo_dir)
            ),
        )
        if remote and not _host_is_pinned(config.known_hosts_path, known_hosts_name(*remote)):
            raise ValueError(
                "REPO_URL: its host has no pinned key in the known_hosts file (KNOWN_HOSTS_PATH)"
            )
        return config
